"""Legacy block views: utm.py's ``extract_block`` results, served from the parse tree.

utm.py's original audit domains read dictionaries produced by scanning the
raw text once per block type (about 70 scans per config, per VDOM). This
module builds the same dictionaries from the single parse tree, so every
audit reads one parse of the configuration.

Semantics kept exactly (the golden-output test enforces them):

* the *first* ``config <name>`` block in document order is used, at any depth;
* ``block()``: one dict per ``edit``, ``_id`` plus its own raw ``set`` values,
  and every ``set`` inside nested sub-tables flattened as ``_sub_<key>``;
* ``flat()``: the block's own settings plus the settings of its top-level
  ``edit`` entries; nested sub-tables are ignored.

The section-specific readers below (SSL/SSH and antivirus profiles with
per-protocol sub-blocks, DoS policies with anomalies, NTP servers, SD-WAN)
return what utm.py's hand-written text scanners returned for well-formed
configs; tests compare the two on every fixture. SD-WAN is the exception:
the text scanner stopped at the first unexpected nested block (``config
zone``, which FortiOS 6.4+ lists first), so this reader is a fix.

``index_for`` returns ``None`` when the tree is not a faithful copy of what
the text scanner would read (any parse error or warning, or ``unset`` /
``append`` / ``select`` statements, which the scanner ignored). Callers then
fall back to the original text scanner, so malformed input behaves as before.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .parser import Node, Tree, parse_cached

_EDITING_STATEMENT = re.compile(r"^[ \t]*(?:unset|append|select|unselect)[ \t]", re.M)


class BlockIndex:
    """First ``config`` node per block name, in document order."""

    def __init__(self, tree: Tree):
        self._root = tree.root
        self._first: Dict[str, Node] = {}
        for node in tree.root.walk():
            if node.kind == "config" and node.name not in self._first:
                self._first[node.name] = node

    def block(self, name: str) -> List[Dict[str, Any]]:
        node = self._first.get(name)
        if node is None:
            return []
        objects = []
        for entry in node.children:
            if entry.kind != "edit":
                continue
            obj: Dict[str, Any] = {"_id": entry.name}
            obj.update(entry.settings)
            for sub in entry.walk():
                for key, value in sub.settings.items():
                    obj["_sub_" + key] = value
            objects.append(obj)
        return objects

    def flat(self, name: str) -> Dict[str, Any]:
        node = self._first.get(name)
        if node is None:
            return {}
        cfg = dict(node.settings)
        for entry in node.children:
            if entry.kind == "edit":
                cfg.update(entry.settings)
        return cfg


    # ── section-specific readers ────────────────────────────────────────────

    def _outermost(self, name: str) -> List[Node]:
        """Every ``config <name>`` block not nested inside another one, in order."""
        found, stack = [], list(reversed(self._root.children))
        while stack:
            node = stack.pop()
            if node.kind == "config" and node.name == name:
                found.append(node)
                continue
            stack.extend(reversed(node.children))
        return found

    def ssl_profiles(self) -> List[Dict[str, Any]]:
        """All SSL/SSH profile blocks (every VDOM); ``<protocol>.<key>`` for
        per-protocol sub-blocks one level down, including their table rows."""
        profiles = []
        for block in self._outermost("firewall ssl-ssh-profile"):
            for entry in block.children:
                if entry.kind != "edit":
                    continue
                prof: Dict[str, Any] = {"_id": entry.name}
                prof.update(entry.settings)
                for sub in entry.children:
                    if sub.kind == "config" and sub.name in SSL_PROTOCOLS:
                        rows = [sub] + [c for c in sub.children if c.kind == "edit"]
                        for row in rows:
                            for key, value in row.settings.items():
                                prof["{}.{}".format(sub.name, key)] = value
                profiles.append(prof)
        return profiles

    def av_profiles(self) -> List[Dict[str, Any]]:
        """First antivirus profile block; ``<protocol>.<key>`` for every setting
        under a per-protocol sub-block (any depth)."""
        node = self._first.get("antivirus profile")
        if node is None:
            return []
        profiles = []
        for entry in node.children:
            if entry.kind != "edit":
                continue
            prof: Dict[str, Any] = {"_id": entry.name}
            prof.update(entry.settings)
            for sub in entry.children:
                if sub.kind == "config" and sub.name in AV_PROTOCOLS:
                    for row in [sub] + list(sub.walk()):
                        for key, value in row.settings.items():
                            prof["{}.{}".format(sub.name, key)] = value
            profiles.append(prof)
        return profiles

    def dos_policies(self) -> List[Dict[str, Any]]:
        """First DoS-policy block, with ``_anomalies`` {name: {_name, settings}}."""
        node = self._first.get("firewall DoS-policy")
        if node is None:
            return []
        policies = []
        for entry in node.children:
            if entry.kind != "edit":
                continue
            pol: Dict[str, Any] = {"_id": entry.name, "_anomalies": {}}
            pol.update(entry.settings)
            for sub in entry.children:
                if sub.kind == "config" and sub.name == "anomaly":
                    for row in sub.children:
                        if row.kind == "edit":
                            anomaly = {"_name": row.name}
                            anomaly.update(row.settings)
                            pol["_anomalies"][row.name] = anomaly
            policies.append(pol)
        return policies

    def nested(self, outer: str, inner: str) -> Dict[str, Dict[str, Any]]:
        """{_id: settings} for the rows of ``config <inner>`` inside the first ``config <outer>``."""
        node = self._first.get(outer)
        result: Dict[str, Dict[str, Any]] = {}
        if node is None:
            return result
        for sub in node.children:
            if sub.kind == "config" and sub.name == inner:
                for row in sub.children:
                    if row.kind == "edit":
                        obj = {"_id": row.name}
                        obj.update(row.settings)
                        result[row.name] = obj
                break
        return result

    def sdwan(self) -> Dict[str, Any]:
        """First SD-WAN block: its settings plus _members, _health_checks, _rules."""
        cfg: Dict[str, Any] = {"_members": [], "_health_checks": [], "_rules": []}
        node = self._first.get("system sdwan")
        if node is None:
            return cfg
        cfg.update(node.settings)
        tables = {"members": "_members", "health-check": "_health_checks", "service": "_rules"}
        for sub in node.children:
            key = tables.get(sub.name) if sub.kind == "config" else None
            if key is None:
                continue
            for row in sub.children:
                if row.kind == "edit":
                    obj = {"_id": row.name}
                    obj.update(row.settings)   # nested tables are not flattened ...
                    if key == "_health_checks":  # ... but SLA entries hold the thresholds
                        obj["_sla"] = [dict(r.settings, _id=r.name)
                                       for sla in row.blocks("sla") for r in sla.children if r.kind == "edit"]
                    cfg[key].append(obj)
        return cfg


SSL_PROTOCOLS = frozenset(("https", "ftps", "imaps", "pop3s", "smtps", "ssh",
                           "dot", "quic", "ftp", "imap", "pop3", "smtp"))
AV_PROTOCOLS = frozenset(("http", "https", "ftp", "smtp", "pop3", "imap", "mapi",
                          "nntp", "cifs", "ssh", "websocket", "content-disarm", "nac-quar"))

_INDEXES: List[tuple] = []


def index_for(text: str) -> Optional[BlockIndex]:
    """Block index for ``text``, or ``None`` if the text scanner must be used."""
    for cached_text, index in _INDEXES:
        if cached_text is text:
            return index
    tree = parse_cached(text)
    index = None
    if tree.clean and not _EDITING_STATEMENT.search(text):
        index = BlockIndex(tree)
    _INDEXES.insert(0, (text, index))
    del _INDEXES[2:]
    return index


def clear_cache() -> None:
    del _INDEXES[:]
