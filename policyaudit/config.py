"""Compatibility re-export: the parser now lives in ``analyzer.vendors.fortigate.parser``."""

from analyzer.vendors.fortigate.parser import (  # noqa: F401
    Node, Scope, Tree, iter_settings, parse, read_text, scopes, split_values,
)
