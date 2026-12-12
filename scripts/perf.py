#!/usr/bin/env python3
"""Time utm.py on generated configs and report wall time and peak memory.

    python3 scripts/perf.py                 # 5,000 and 20,000 policies
    python3 scripts/perf.py 5000            # one size

Uses the same generator as tests/test_scale.py (seed 7). Linux/macOS only
(peak memory comes from ``resource``).
"""

import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from pa_helpers import random_config  # noqa: E402


def measure(n: int, args=("--all", "--html", "-pa")) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "p{}.conf".format(n)
        cfg.write_text(random_config(n, seed=7, broad_every=500))
        before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        start = time.time()
        r = subprocess.run([sys.executable, str(ROOT / "utm.py"), "-c", str(cfg), *args,
                            "--out-dir", str(Path(tmp) / "out")], capture_output=True, text=True)
        elapsed = time.time() - start
        peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        if r.returncode != 0:
            print(r.stderr[-2000:])
        html = Path(tmp) / "out" / (cfg.name + "_REPORT.html")
        size = html.stat().st_size / 1e6 if html.exists() else 0
        scale = 1 if sys.platform == "darwin" else 1024  # bytes on macOS, KB on Linux
        mem = max(peak, before) / scale / (1024 if scale == 1 else 1)
        print("{:>6} policies: {:6.1f} s  peak {:6.0f} MB  HTML {:5.1f} MB  exit {}".format(
            n, elapsed, mem, size, r.returncode))


if __name__ == "__main__":
    for size in [int(a) for a in sys.argv[1:]] or [5000, 20000]:
        measure(size)
