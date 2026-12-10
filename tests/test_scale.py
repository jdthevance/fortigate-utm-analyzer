"""End-to-end scale test: a 5,000-policy config through every audit plus HTML.

Budgets are set well above the measured values (about 5 s, 310 MB and 14 MB on
a 2026 laptop) so slower CI runners pass, while a quadratic check or a
ballooning report still fails.
"""

import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))
from pa_helpers import random_config  # noqa: E402
import utm  # noqa: E402

POLICIES = 5000
MAX_SECONDS = 60
MAX_RSS_MB = 800
MAX_HTML_MB = 25


class ScaleTests(unittest.TestCase):
    def test_5000_policies_all_audits_with_html(self):
        try:
            import resource
        except ImportError:  # Windows
            resource = None
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "scale.conf"
            cfg.write_text(random_config(POLICIES, seed=7, broad_every=500))
            start = time.time()
            r = subprocess.run([sys.executable, str(ROOT / "utm.py"), "-c", str(cfg), "--all", "--html",
                                "--out-dir", str(Path(tmp) / "out")],
                               capture_output=True, text=True, timeout=MAX_SECONDS * 3)
            elapsed = time.time() - start
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            self.assertLess(elapsed, MAX_SECONDS, "5,000 policies took {:.1f} s".format(elapsed))
            if resource is not None and sys.platform.startswith("linux"):
                rss_mb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
                self.assertLess(rss_mb, MAX_RSS_MB, "peak memory {:.0f} MB".format(rss_mb))
            page_path = Path(tmp) / "out" / "scale.conf_REPORT.html"
            size_mb = page_path.stat().st_size / 1e6
            self.assertLess(size_mb, MAX_HTML_MB, "HTML report {:.1f} MB".format(size_mb))
            page = page_path.read_text(encoding="utf-8")
            payload = re.search(r'<script id="report-data" type="application/json">(.*?)</script>',
                                page, re.S).group(1)
            data = utm.expand_html_data(json.loads(payload))
            summary = json.loads((Path(tmp) / "out" / "scale.conf_SUMMARY.json").read_text())
            self.assertEqual(len(data["findings"]), summary["summary"]["total"])


if __name__ == "__main__":
    unittest.main()
