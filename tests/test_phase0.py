"""Phase 0 tests: per-VDOM legacy audits, report redaction, --fail-on, damaged input."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import utm  # noqa: E402

OPEN_POLICY = ("config firewall policy\n    edit 7\n        set name \"wide-open\"\n"
               "        set srcintf \"port1\"\n        set dstintf \"port2\"\n"
               "        set srcaddr \"all\"\n        set dstaddr \"all\"\n"
               "        set service \"ALL\"\n        set action accept\n    next\nend\n")
TIGHT_POLICY = ("config firewall policy\n    edit 1\n        set name \"web\"\n"
                "        set srcintf \"port1\"\n        set dstintf \"port2\"\n"
                "        set srcaddr \"lan\"\n        set dstaddr \"srv\"\n"
                "        set service \"HTTPS\"\n        set action accept\n"
                "        set logtraffic all\n    next\nend\n")

MULTI_VDOM = (
    "#config-version=FGVM64-7.4.5-FW-build2702-240000:opmode=0:vdom=1\n"
    "config vdom\nedit root\nnext\nedit dmz\nnext\nend\n"
    "config global\n"
    "config system global\n    set hostname \"fw1\"\nend\n"
    "config system snmp community\n    edit 1\n        set name \"Sup3rS3cretComm\"\n    next\nend\n"
    "config vpn certificate local\n    edit \"k\"\n        set private-key \"-----BEGIN PRIVATE KEY-----\n"
    "end\nnext\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\"\n    next\nend\n"
    "end\n"
    "config vdom\nedit root\n" + TIGHT_POLICY + "next\nedit dmz\n" + OPEN_POLICY + "next\nend\n")


def run_cli(tmp, *args):
    return subprocess.run([sys.executable, str(ROOT / "utm.py"), *args],
                          capture_output=True, text=True, cwd=tmp, timeout=300)


class SplitVdomTests(unittest.TestCase):
    def test_single_vdom_is_not_split(self):
        self.assertIsNone(utm.split_vdoms("config system global\n    set hostname a\nend\n" + OPEN_POLICY))

    def test_split_separates_global_and_each_vdom(self):
        glob, vdoms = utm.split_vdoms(MULTI_VDOM)
        self.assertEqual(list(vdoms), ["root", "dmz"])
        self.assertIn("set hostname", glob)
        self.assertNotIn("config firewall policy\n    edit", glob)
        self.assertIn("wide-open", vdoms["dmz"])
        self.assertNotIn("wide-open", vdoms["root"])

    def test_quoted_multiline_value_is_not_parsed_as_keywords(self):
        glob, vdoms = utm.split_vdoms(MULTI_VDOM)
        # The PEM body contains bare "end" and "next" lines.
        self.assertIn("-----END PRIVATE KEY-----", glob)
        self.assertEqual(set(vdoms), {"root", "dmz"})


class PerVdomAuditTests(unittest.TestCase):
    def test_second_vdom_policy_is_audited_and_labelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "mv.conf"
            cfg.write_text(MULTI_VDOM)
            r = run_cli(tmp, "-c", str(cfg), "-f", "-s", "--summary")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Multi-VDOM", r.stderr)
            out = Path(tmp) / "mv"
            self.assertTrue((out / "mv.conf_vdom-dmz_firewall_policy_report.txt").exists())
            self.assertTrue((out / "mv.conf_vdom-root_firewall_policy_report.txt").exists())
            self.assertTrue((out / "mv.conf_global_system_report.txt").exists())
            data = json.loads((out / "mv.conf_SUMMARY.json").read_text())
            fw = data["findings"]["Firewall Policies"]
            self.assertTrue(any(fn.startswith(("CRITICAL:", "HIGH:")) and "[VDOM dmz]" in fn for fn in fw), fw)
            self.assertFalse(any("[VDOM root]" in fn and "wide-open" in fn for fn in fw))
            # Global findings appear once, not once per VDOM.
            hostnames = [fn for fn in data["findings"].get("Global Hardening", [])]
            self.assertEqual(len(hostnames), len(set(hostnames)))

    def test_html_carries_vdom(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "mv.conf"
            cfg.write_text(MULTI_VDOM)
            r = run_cli(tmp, "-c", str(cfg), "-f", "--html")
            self.assertEqual(r.returncode, 0, r.stderr)
            html = (Path(tmp) / "mv" / "mv.conf_REPORT.html").read_text()
            self.assertIn('"dmz"', html)


class RedactionTests(unittest.TestCase):
    def outputs(self, tmp):
        return "\n".join(p.read_text(errors="ignore") for p in (Path(tmp) / "mv").glob("*")
                         if p.suffix in (".txt", ".json"))

    def test_text_and_json_reports_are_redacted_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "mv.conf"
            cfg.write_text(MULTI_VDOM)
            r = run_cli(tmp, "-c", str(cfg), "-s", "--summary")
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.outputs(tmp)
            self.assertIn("[REDACTED]", text)
            self.assertNotIn("Sup3rS3cretComm", text)

    def test_no_redact_keeps_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "mv.conf"
            cfg.write_text(MULTI_VDOM)
            r = run_cli(tmp, "-c", str(cfg), "-s", "--summary", "--no-redact")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("Sup3rS3cretComm", self.outputs(tmp))

    def test_summary_counts_survive_redaction(self):
        class FakeRedactor:
            def text(self, value):
                return str(value).replace("HIGH", "[REDACTED]")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x_SUMMARY.txt"
            s = utm.generate_summary({"A": [utm.f(utm.H, "HIGH value")]}, "x", p, None, FakeRedactor())
            self.assertEqual(s["counts"][utm.H], 1)
            data = json.loads(p.with_suffix(".json").read_text())
            self.assertTrue(data["findings"]["A"][0].startswith("HIGH: "))


class FailOnTests(unittest.TestCase):
    def test_fail_on_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "open.conf"
            cfg.write_text(OPEN_POLICY)
            self.assertEqual(run_cli(tmp, "-c", str(cfg), "-f").returncode, 0)
            r = run_cli(tmp, "-c", str(cfg), "-f", "--fail-on", "high")
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("--fail-on high", r.stderr)

    def test_fail_on_not_met(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "tight.conf"
            cfg.write_text(TIGHT_POLICY)
            r = run_cli(tmp, "-c", str(cfg), "-f", "--fail-on", "critical")
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_missing_file_is_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(run_cli(tmp, "-c", "nope.conf", "-f", "--fail-on", "high").returncode, 2)


class DamagedInputTests(unittest.TestCase):
    def test_invalid_utf8_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "bad.conf"
            cfg.write_bytes(b"config system global\n    set hostname \"fw\xff\xfe1\"\nend\n" + OPEN_POLICY.encode())
            text, dropped, first = utm.read_config_checked(str(cfg))
            self.assertEqual(dropped, 2)
            self.assertGreater(first, 0)
            r = run_cli(tmp, "-c", str(cfg), "-f", "--summary")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("not valid UTF-8", r.stderr)
            self.assertIn("not valid UTF-8", (Path(tmp) / "bad" / "bad.conf_SUMMARY.txt").read_text())

    def test_valid_file_reports_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "ok.conf"
            cfg.write_text(OPEN_POLICY)
            self.assertEqual(utm.read_config_checked(str(cfg))[1:], (0, -1))


if __name__ == "__main__":
    unittest.main()
