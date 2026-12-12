"""Golden-output test: utm.py output must match tests/golden/ exactly.

If a change is meant to alter output, re-record with
``python3 scripts/golden.py --update`` and explain the diff in the pull request.
"""

import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import golden  # noqa: E402


class GoldenOutputTests(unittest.TestCase):
    def test_outputs_match_golden(self):
        for name in golden.CASES:
            with self.subTest(case=name):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = golden.main(["--case", name])
                self.assertEqual(rc, 0, buf.getvalue()[-6000:])


if __name__ == "__main__":
    unittest.main()
