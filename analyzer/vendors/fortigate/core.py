"""Shared helpers for the FortiGate audits: values, block extraction, severities, findings.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

import re
from pathlib import Path
from typing import Any, Dict, List, Tuple
from . import legacy as _legacy

__version__ = "4.1.0"  # FortiGate audit version shown in reports

# ─────────────────────────────────────────────────────────────────────────────
# Generic Helpers
# ─────────────────────────────────────────────────────────────────────────────

def read_config(path: str) -> str:
    return read_config_checked(path)[0]

def read_config_checked(path: str) -> Tuple[str, int, int]:
    """Read a config as UTF-8. Returns (text, dropped_bytes, first_bad_offset).

    Undecodable bytes are dropped (the historical behaviour), but the caller is
    told how many and where, so a damaged backup is not audited silently.
    """
    raw = Path(path).read_bytes()
    try:
        return raw.decode("utf-8"), 0, -1
    except UnicodeDecodeError as exc:
        first = exc.start
    text = raw.decode("utf-8", errors="ignore")
    return text, len(raw) - len(text.encode("utf-8")), first

def nv(v: Any) -> str:
    """Normalize a config value to a clean string."""
    if v is None:
        return ""
    s = str(v).strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    return s

def nv_list(v: Any) -> List[str]:
    """Split a multi-value config field into names, honouring quotes.

    FortiGate writes lists as ``"addr1" "Web Servers"``. Plain ``split()``
    turned that into ``addr1"`` and ``"Web`` and made used objects look unused.
    """
    import shlex
    if v is None:
        return []
    s = str(v).strip()
    if not s:
        return []
    if '"' not in s and "'" not in s and "\\" not in s:
        return s.split()
    try:
        return shlex.split(s)
    except ValueError:
        return [t.strip('"') for t in s.split() if t.strip('"')]

def parse_set_line(line: str) -> Tuple[str, str]:
    m = re.match(r"set\s+(\S+)\s+(.+)", line.strip())
    if not m:
        return "", ""
    return m.group(1), m.group(2).strip()

def extract_block(text: str, block_name: str) -> List[Dict[str, Any]]:
    """
    Generic parser for:
      config <block_name>
          edit <id>
              set key value
          next
      end

    Served from the shared parse tree; the text scan below is the fallback
    for configs the parser could not read cleanly.
    """
    index = _legacy.index_for(text)
    if index is not None:
        return index.block(block_name)
    return scan_block(text, block_name)


def scan_block(text: str, block_name: str) -> List[Dict[str, Any]]:
    """Original text scanner behind extract_block (fallback; kept for parity tests)."""
    lines = text.splitlines()
    objects, in_block, depth, current = [], False, 0, None
    for raw in lines:
        line = raw.strip()
        if line == f"config {block_name}":
            in_block, depth, current = True, 0, None
            continue
        if not in_block:
            continue
        if line.startswith("config ") and not line.startswith("config " + block_name):
            depth += 1
            continue
        if line == "end":
            if depth > 0:
                depth -= 1
                continue
            if current:
                objects.append(current)
            break
        if depth > 0:
            if current is not None and line.startswith("set "):
                k, v = parse_set_line(line)
                if k:
                    current[f"_sub_{k}"] = v
            continue
        if line.startswith("edit "):
            if current:
                objects.append(current)
            obj_id = line.split(None, 1)[1].strip().strip('"')
            current = {"_id": obj_id}
            continue
        if line == "next":
            if current:
                objects.append(current)
            current = None
            continue
        if current is None:
            continue
        if line.startswith("set "):
            k, v = parse_set_line(line)
            if k:
                current[k] = v
    return objects

def extract_flat_block(text: str, block_name: str) -> Dict[str, Any]:
    """Parser for flat single-object blocks like 'config system global'."""
    index = _legacy.index_for(text)
    if index is not None:
        return index.flat(block_name)
    return scan_flat_block(text, block_name)


def scan_flat_block(text: str, block_name: str) -> Dict[str, Any]:
    """Original text scanner behind extract_flat_block (fallback; kept for parity tests)."""
    lines = text.splitlines()
    in_block, depth, cfg = False, 0, {}
    for raw in lines:
        line = raw.strip()
        if line == f"config {block_name}":
            in_block, depth, cfg = True, 0, {}
            continue
        if not in_block:
            continue
        if line.startswith("config "):
            depth += 1
            continue
        if line == "end":
            if depth > 0:
                depth -= 1
                continue
            break
        if depth > 0:
            continue
        if line.startswith("set "):
            k, v = parse_set_line(line)
            if k:
                cfg[k] = v
    return cfg

def extract_nested_block(text: str, outer: str, inner: str) -> Dict[str, Any]:
    """{_id: settings} for rows of 'config <inner>' inside the first 'config <outer>'."""
    index = _legacy.index_for(text)
    if index is not None:
        return index.nested(outer, inner)
    return scan_nested_block(text, outer, inner)


def scan_nested_block(text: str, outer: str, inner: str) -> Dict[str, Any]:
    """
    Extract a named nested sub-block inside a flat outer block.
    e.g. 'config system ntp' -> 'config ntpserver'
    Returns dict of {_id: {key: val}}.
    """
    lines = text.splitlines()
    in_outer = False
    in_inner = False
    result: Dict[str, Any] = {}
    current = None
    for raw in lines:
        line = raw.strip()
        if line == f"config {outer}":
            in_outer = True
            continue
        if not in_outer:
            continue
        if line == f"config {inner}":
            in_inner = True
            continue
        if in_inner:
            if line.startswith("edit "):
                if current:
                    result[current["_id"]] = current
                obj_id = line.split(None, 1)[1].strip().strip('"')
                current = {"_id": obj_id}
            elif line == "next":
                if current:
                    result[current["_id"]] = current
                current = None
            elif line == "end":
                if current:
                    result[current["_id"]] = current
                in_inner = False
            elif line.startswith("set ") and current is not None:
                k, v = parse_set_line(line)
                if k:
                    current[k] = v
        elif line == "end":
            break
    return result

# ─────────────────────────────────────────────────────────────────────────────
# Severity constants
# ─────────────────────────────────────────────────────────────────────────────

C, H, M, I = "CRITICAL", "HIGH", "MEDIUM", "INFO"

def f(sev: str, msg: str) -> str:
    return f"{sev}: {msg}"


class Finding(str):
    """Compatible severity string with optional structured, non-secret evidence."""
    def __new__(cls, severity, title, **details):
        obj = str.__new__(cls, '{}: {}'.format(severity, title))
        obj.details = details
        return obj


class FindingList(list):
    """One audit area's findings plus, per finding, the object it is about.

    ``objects[i]`` is an ``(object, object_type)`` tuple shared by every
    finding about that object, or ``None``. Keeping it beside the findings
    costs one list slot per finding; a large config yields hundreds of
    thousands of findings, so a dict per finding would cost about 100 MB.
    Concatenation and ``extend`` keep the two lists aligned.
    """
    __slots__ = ("objects",)

    def __init__(self, items=(), objects=None):
        super().__init__(items)
        self.objects = list(objects) if objects is not None else [None] * len(self)

    def __add__(self, other):
        return FindingList(list(self) + list(other), self.objects + objects_of(other))

    def __radd__(self, other):
        return FindingList(list(other) + list(self), objects_of(other) + self.objects)

    def append(self, item, ref=None):
        super().append(item)
        self.objects.append(ref)

    def extend(self, items):
        items = list(items) if not isinstance(items, list) else items
        refs = objects_of(items)
        super().extend(items)
        self.objects.extend(refs)


def objects_of(items):
    """The object references of a findings list (all ``None`` for a plain list)."""
    return list(items.objects) if isinstance(items, FindingList) else [None] * len(items)


def finding_details(item, ref):
    """Details of one finding, with the object from ``ref`` unless it names its own."""
    details = dict(getattr(item, "details", None) or {})
    if ref is not None and not details.get("object"):
        details["object"], _ = ref
        details.setdefault("object_type", ref[1])
    return details


def per_object(objects, check, object_type):
    """Run ``check`` on each parsed object and record which object each finding is about."""
    out = FindingList()
    for o in objects:
        ref = (str(o.get("_id", "")), object_type)
        for fd in check(o):
            out.append(fd, ref)
    return out


def on_settings(findings, section):
    """Record the configuration section a single-section check read."""
    ref = (section, "settings")
    return FindingList(findings, [ref] * len(findings))


def label_vdom(finding: str, vdom: str, ref=None) -> "Finding":
    """Tag a legacy finding with the VDOM it came from (text and details)."""
    severity, _, title = str(finding).partition(": ")
    details = finding_details(finding, ref)
    details.setdefault("vdom", vdom)
    return Finding(severity, title if vdom == "global" else "[VDOM {}] {}".format(vdom, title), **details)
