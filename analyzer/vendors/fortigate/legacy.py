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
