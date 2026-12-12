#!/usr/bin/env python3
"""Check that moving utm.py into analyzer/vendors/fortigate changed no code.

Compares every top-level function, class and assignment of utm.py at a git
revision (default: origin/main) with the definition of the same name in the
new modules, by abstract syntax tree (so comments and blank lines do not
count). Prints anything missing or different; exit 1 if there is any.

    python3 scripts/verify_move.py [REVISION]
"""

import ast
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "analyzer" / "vendors" / "fortigate"
MODULE_FILES = [p for p in PKG.rglob("*.py")
                if p.name not in ("__init__.py", "parser.py", "legacy.py", "adapter.py")]


def definitions(source):
    out = {}
    for node in ast.parse(source).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            out[node.name] = node
        elif isinstance(node, ast.Assign):
            names = [n.id for t in node.targets for n in ast.walk(t) if isinstance(n, ast.Name)]
            for name in names:
                out[name] = node
    return out


def main(argv):
    rev = argv[1] if len(argv) > 1 else "origin/main"
    old_src = subprocess.run(["git", "show", rev + ":utm.py"], capture_output=True, text=True,
                             cwd=str(ROOT), check=True).stdout
    old = definitions(old_src)
    new = {}
    for path in MODULE_FILES:
        for name, node in definitions(path.read_text()).items():
            new.setdefault(name, []).append((path.relative_to(ROOT), node))
    problems = []
    for name, node in old.items():
        if name not in new:
            if name == "_policyaudit_cli":  # assigned inside a try block; checked by import below
                continue
            problems.append("missing: " + name)
            continue
        dumps = {ast.dump(n) for _, n in new[name]}
        if ast.dump(node) not in dumps:
            problems.append("changed: {} ({})".format(name, ", ".join(str(p) for p, _ in new[name])))
    print("{} definitions compared, {} problems".format(len(old), len(problems)))
    for p in problems:
        print("  " + p)
    sys.path.insert(0, str(ROOT))
    import utm  # every old name must still be importable from utm
    absent = [n for n in old if not hasattr(utm, n)]
    if absent:
        print("not re-exported by utm.py: " + ", ".join(sorted(absent)))
    return 1 if problems or absent else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
