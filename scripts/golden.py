#!/usr/bin/env python3
"""Record or check golden outputs of utm.py.

The restructure (build plan step 1) must not change any finding. This script
runs utm.py on fixed fixtures and CLI cases, normalises the parts that change
from run to run (timestamps, elapsed times, output paths) and compares every
output file with the copies recorded under ``tests/golden/``.

    python3 scripts/golden.py            # check; exit 1 and print diffs on drift
    python3 scripts/golden.py --update   # re-record after an intentional change
    python3 scripts/golden.py --list     # show the cases

Large HTML reports are stored as the decoded, pretty-printed report data (the
JSON the dashboard renders) rather than the whole page, so diffs stay readable.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "tests" / "golden"

# name -> (fixture, utm.py arguments)
CASES = {
    "sample-all": ("sample_config.conf", ["--all", "--html", "--summary", "-pa"]),
    "sample-all-noredact": ("sample_config.conf", ["--all", "--summary", "--no-redact"]),
    "multivdom-all": ("tests/fixtures/golden/multi_vdom.conf", ["--all", "--html", "--summary", "-pa"]),
    "relationships-all": ("tests/fixtures/relationships.conf", ["--all", "--summary", "-pa"]),
}

_MASKS = [
    (re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?"), "<TIMESTAMP>"),
    (re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?::\d{2})? UTC"), "<TIMESTAMP>"),
    (re.compile(r'("(?:elapsed|duration|seconds)[a-z_]*"\s*:\s*)[0-9.]+'), r"\1<ELAPSED>"),
    (re.compile(r"(Analysis time\s*:\s*)[0-9.]+"), r"\1<ELAPSED>"),
    (re.compile(r"(Finished in )[0-9.]+( s)"), r"\1<ELAPSED>\2"),
]
_REPORT_DATA = re.compile(r'<script id="report-data" type="application/json">(.*?)</script>', re.S)


def normalise(text: str, out_dir: Path) -> str:
    text = text.replace(str(out_dir), "<OUT>").replace(str(out_dir.parent), "<TMP>")
    for pattern, repl in _MASKS:
        text = pattern.sub(repl, text)
    return text


def run_case(name: str, dest: Path) -> None:
    """Run one case and write its normalised outputs into ``dest``."""
    fixture, args = CASES[name]
    with tempfile.TemporaryDirectory() as tmp:
        out_dir = Path(tmp) / "out"
        cfg = Path(tmp) / Path(fixture).name
        shutil.copy(ROOT / fixture, cfg)
        r = subprocess.run([sys.executable, str(ROOT / "utm.py"), "-c", str(cfg), *args,
                            "--out-dir", str(out_dir)],
                           capture_output=True, text=True, cwd=tmp, timeout=600)
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "_exit_code.txt").write_text("{}\n".format(r.returncode))
        (dest / "_stdout.txt").write_text(normalise(r.stdout, out_dir))
        for path in sorted(out_dir.iterdir()):
            text = path.read_text(encoding="utf-8")
            target = path.name
            if path.suffix == ".html":
                m = _REPORT_DATA.search(text)
                if m:
                    data = json.loads(m.group(1))
                    text = json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
                    target = path.name + ".data.json"
            (dest / target).write_text(normalise(text, out_dir), encoding="utf-8")


def compare(expected: Path, actual: Path) -> list:
    problems = []
    names = sorted({p.name for p in expected.iterdir()} | {p.name for p in actual.iterdir()})
    for n in names:
        e, a = expected / n, actual / n
        if not e.exists():
            problems.append("new output file: {}".format(n))
            continue
        if not a.exists():
            problems.append("missing output file: {}".format(n))
            continue
        et, at = e.read_text(encoding="utf-8"), a.read_text(encoding="utf-8")
        if et != at:
            diff = list(difflib.unified_diff(et.splitlines(), at.splitlines(), "golden/" + n, "now/" + n,
                                             lineterm="", n=1))
            problems.append("\n".join(diff[:60]) + ("\n... ({} diff lines)".format(len(diff)) if len(diff) > 60 else ""))
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--update", action="store_true", help="re-record the golden outputs")
    ap.add_argument("--list", action="store_true", help="list the cases")
    ap.add_argument("--case", help="comma-separated case names (default: all)")
    args = ap.parse_args(argv)
    if args.list:
        for name, (fixture, a) in CASES.items():
            print("{:22} {} {}".format(name, fixture, " ".join(a)))
        return 0
    names = args.case.split(",") if args.case else list(CASES)
    failed = 0
    for name in names:
        if args.update:
            shutil.rmtree(GOLDEN / name, ignore_errors=True)
            run_case(name, GOLDEN / name)
            print("recorded", name)
            continue
        with tempfile.TemporaryDirectory() as tmp:
            run_case(name, Path(tmp))
            problems = compare(GOLDEN / name, Path(tmp))
        if problems:
            failed += 1
            print("DRIFT in {}:".format(name))
            for p in problems:
                print(p)
        else:
            print("ok", name)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
