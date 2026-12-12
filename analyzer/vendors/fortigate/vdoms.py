"""Splitting a multi-VDOM configuration into global and per-VDOM text.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

import re

def vdom_coverage_note(cfg_text: str) -> str:
    """Warn when legacy (first-block-only) audits will skip VDOMs."""
    legacy_blocks = ("firewall policy", "firewall address", "system admin", "firewall vip",
                     "firewall ssl-ssh-profile", "antivirus profile", "ips sensor")
    repeated = [b for b in legacy_blocks
                if len(re.findall(r'^\s*config ' + re.escape(b) + r'\s*$', cfg_text, re.M)) > 1]
    if not repeated and not re.search(r'^\s*config vdom\s*$', cfg_text, re.M):
        return ""
    msg = "Multi-VDOM config: legacy audit domains read only the first VDOM's blocks"
    if repeated:
        msg += " (repeated: " + ", ".join(repeated) + ")"
    return msg + ". Use -pa for VDOM-aware policy analysis; -bgp/-auth are VDOM-aware too."

def split_vdoms(text: str):
    """Split a multi-VDOM backup into (global_text, {vdom: text}).

    Returns None for a single-VDOM backup. The global text holds the contents
    of ``config global`` plus any top-level lines; each VDOM text holds the
    contents of its ``edit <vdom>`` entry. Multi-line quoted values (PEM keys,
    certificates) are copied through without being read as keywords.
    """
    if not re.search(r'^\s*config vdom\s*$', text, re.M):
        return None
    glob, vdoms = [], {}
    depth, mode, current, in_quote = 0, None, None, False
    for raw in text.splitlines():
        s = raw.strip()
        if in_quote:
            target = vdoms.setdefault(current, []) if (mode == "vdom" and current) else glob
            target.append(raw)
            if re.sub(r'\\.', '', s).count('"') % 2:
                in_quote = False
            continue
        word = s.split(None, 1)[0] if s else ""
        opening = word in ("config", "edit")
        closing = s in ("end", "next")
        if closing:
            depth = max(depth - 1, 0)
        if depth == 0 and s == "config global" and mode is None:
            mode = "global"; depth = 1; continue
        if depth == 0 and s == "config vdom" and mode is None:
            mode = "vdom"; depth = 1; continue
        if closing and depth == 0:
            mode = None; continue
        if mode == "vdom" and depth == 1:
            if opening and word == "edit":
                current = nv(s.split(None, 1)[1]) if len(s.split(None, 1)) > 1 else ""
                depth = 2
            elif closing:
                current = None
            continue
        if mode == "vdom" and current:
            vdoms.setdefault(current, []).append(raw)
        else:
            glob.append(raw)
        if opening:
            depth += 1
        if re.sub(r'\\.', '', s).count('"') % 2:
            in_quote = True
    vdoms = {name: "\n".join(lines) for name, lines in vdoms.items() if any(l.strip() for l in lines)}
    if not vdoms:
        return None
    return "\n".join(glob), vdoms


# Used inside functions only; imported last so modules can refer to each other.
from .core import nv  # noqa: E402,F401
