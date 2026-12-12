"""``python3 -m analyzer``: one entry point for every engine.

    python3 -m analyzer fortigate -c FILE --all ...   # same options as utm.py
    python3 -m analyzer policy   -c FILE ...          # policy analysis (python3 -m policyaudit)
    python3 -m analyzer fortiweb -c FILE ...          # FortiWeb audit (python3 -m fwbaudit)
    python3 -m analyzer model    FILE [--vdom NAME]   # vendor-neutral model as JSON

``serve`` (the web application) arrives in build plan step 3.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__

_ROOT = Path(__file__).resolve().parents[1]

USAGE = __doc__.split("\n\n")[1]


def _run_fortigate(argv: List[str]) -> int:
    sys.path.insert(0, str(_ROOT))
    import utm
    saved = sys.argv
    sys.argv = ["analyzer fortigate"] + argv
    try:
        utm.main()
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        sys.argv = saved
    return 0


def _run_model(argv: List[str]) -> int:
    from .vendors.fortigate import adapter, parser
    ap = argparse.ArgumentParser(prog="python3 -m analyzer model",
                                 description="Print the vendor-neutral model of a FortiGate config as JSON.")
    ap.add_argument("config")
    ap.add_argument("--vdom", help="only this VDOM")
    args = ap.parse_args(argv)
    device = adapter.from_text(parser.read_text(args.config))
    data = device.to_dict()
    if args.vdom:
        data["vdoms"] = [v for v in data["vdoms"] if v["name"] == args.vdom]
        if not data["vdoms"]:
            ap.error("no VDOM named {!r} (have: {})".format(
                args.vdom, ", ".join(v.name for v in device.vdoms)))
    for vdom in data["vdoms"]:
        for pol in vdom["policies"]:
            pol.pop("vendor_settings", None)  # raw settings: large, and may hold secrets
    json.dump(data, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0 if device.complete else 2


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print("FortiGate UTM Analyzer {}\n\n{}".format(__version__, USAGE))
        return 0
    if argv[0] == "--version":
        print(__version__)
        return 0
    command, rest = argv[0], argv[1:]
    if command == "fortigate":
        return _run_fortigate(rest)
    if command == "policy":
        sys.path.insert(0, str(_ROOT))
        from policyaudit.cli import main as policy_main
        return policy_main(rest)
    if command == "fortiweb":
        sys.path.insert(0, str(_ROOT))
        from fwbaudit.cli import main as fwb_main
        return fwb_main(rest)
    if command == "model":
        return _run_model(rest)
    print("unknown command {!r}\n\n{}".format(command, USAGE), file=sys.stderr)
    return 2
