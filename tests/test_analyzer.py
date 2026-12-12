"""Tests for the analyzer package: parser, legacy block views, model, typed findings, CLI."""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))
import utm  # noqa: E402
from analyzer import findings as F  # noqa: E402
from analyzer import model as M  # noqa: E402
from analyzer.vendors.fortigate import adapter, legacy, parser  # noqa: E402
from pa_helpers import random_config  # noqa: E402

SAMPLE = (ROOT / "sample_config.conf").read_text()
MULTI = (ROOT / "tests/fixtures/golden/multi_vdom.conf").read_text()
RELATIONSHIPS = (ROOT / "tests/fixtures/relationships.conf").read_text()


class ParserTests(unittest.TestCase):
    def test_strict_mode_promotes_skipped_lines(self):
        text = "config system global\n    set hostname a\n    bogus line\nend\nset stray 1\n"
        lenient = parser.parse(text)
        self.assertEqual(lenient.errors, [])
        self.assertEqual(len(lenient.warnings), 2)
        self.assertEqual(lenient.strict_errors, lenient.warnings)
        strict = parser.parse(text, strict=True)
        self.assertEqual(len(strict.errors), 2)
        self.assertEqual(strict.warnings, [])

    def test_multi_name_edit_is_strict_error_only(self):
        tree = parser.parse('config user ldap\n    edit "a" "b"\n    next\nend\n')
        self.assertEqual(tree.errors, [])
        self.assertEqual(len(tree.strict_errors), 1)
        self.assertFalse(tree.clean)

    def test_unclosed_block_message(self):
        tree = parser.parse("config firewall policy\n edit 1\n")
        self.assertIn("unclosed", tree.errors[0])

    def test_walk_is_document_order(self):
        tree = parser.parse("config a\n edit 1\n  config b\n  end\n next\nend\nconfig c\nend\n")
        self.assertEqual([n.name for n in tree.root.walk()], ["a", "1", "b", "c"])

    def test_parse_cached_by_identity(self):
        text = SAMPLE + "\n"
        parser.clear_cache()
        self.assertIs(parser.parse_cached(text), parser.parse_cached(text))
        self.assertIsNot(parser.parse_cached(text), parser.parse_cached("".join(text)))
        parser.clear_cache()

    def test_legacy_dict_access(self):
        node = parser.parse("config a\n edit x\n  set k v\n next\nend\n").root.children[0]
        self.assertEqual(node["name"], "a")
        self.assertEqual(node["children"][0]["settings"], {"k": "v"})
        with self.assertRaises(KeyError):
            node["line"]

    def test_utm_parse_config_tree_is_strict(self):
        _, errors = utm.parse_config_tree("config user ldap\nmalformed\nend")
        self.assertTrue(errors)


def _block_names(text):
    return sorted({" ".join(m.group(1).split()) for m in re.finditer(r"^\s*config (.+?)\s*$", text, re.M)})


class LegacyViewParityTests(unittest.TestCase):
    """The tree-backed views must return exactly what the old text scanner returned."""

    def assert_parity(self, text, label):
        legacy.clear_cache()
        index = legacy.index_for(text)
        self.assertIsNotNone(index, label + ": expected a clean parse")
        for name in _block_names(text):
            with self.subTest(text=label, block=name):
                self.assertEqual(index.block(name), utm.scan_block(text, name))
                self.assertEqual(index.flat(name), utm.scan_flat_block(text, name))
        legacy.clear_cache()

    def test_fixtures(self):
        for label, text in (("sample", SAMPLE), ("multi_vdom", MULTI), ("relationships", RELATIONSHIPS)):
            self.assert_parity(text, label)

    def test_per_vdom_texts(self):
        glob, vdoms = utm.split_vdoms(MULTI)
        self.assert_parity(glob, "global")
        for name, text in vdoms.items():
            self.assert_parity(text + "\n" + glob, "vdom " + name)

    def test_generated_config(self):
        self.assert_parity(random_config(400, seed=3, broad_every=50), "generated")

    def test_fallback_when_parse_is_not_clean(self):
        for text in ("config firewall policy\n edit 1\n  set action accept\n",      # truncated
                     "config firewall policy\n edit 1\n  unset action\n next\nend\n",  # unset
                     "junk\nconfig system global\n set hostname a\nend\n"):           # unknown line
            legacy.clear_cache()
            self.assertIsNone(legacy.index_for(text))
            self.assertEqual(utm.extract_block(text, "firewall policy"),
                             utm.scan_block(text, "firewall policy"))
        legacy.clear_cache()


SECTIONS = """config system ntp
    set ntpsync enable
    set type custom
    config ntpserver
        edit 1
            set server "ntp1.example.net"
            set authentication enable
        next
        edit 2
            set server "10.0.0.5"
        next
    end
end
config firewall ssl-ssh-profile
    edit "deep"
        set comment "x"
        config https
            set ports 443 8443
            set status deep-inspection
        end
        config ssh
            set ports 22
        end
        config ssl-exempt
            edit 1
                set fortiguard-category 31
            next
        end
        set server-cert-mode re-sign
    next
end
config antivirus profile
    edit "av1"
        set feature-set proxy
        config http
            set av-scan block
            set outbreak-prevention block
        end
        config content-disarm
            set office-macro enable
        end
        config external-blocklist
            set status disable
        end
    next
    edit "av2"
        config smtp
            set av-scan monitor
        end
    next
end
config firewall DoS-policy
    edit 1
        set name "wan-dos"
        set interface "wan1"
        config anomaly
            edit "tcp_syn_flood"
                set status enable
                set action block
                set threshold 2000
            next
            edit "udp_flood"
            next
        end
        set srcaddr "all"
    next
end
"""


class SectionReaderParityTests(unittest.TestCase):
    """Tree readers for SSL/AV profiles, DoS policies and NTP servers match the old scanners."""

    def check(self, text, label):
        legacy.clear_cache()
        index = legacy.index_for(text)
        self.assertIsNotNone(index, label)
        with self.subTest(text=label):
            self.assertEqual(index.ssl_profiles(), utm.scan_ssl_profiles(text))
            self.assertEqual(index.av_profiles(), utm.scan_av_profiles(text))
            self.assertEqual(index.dos_policies(), utm.scan_dos_policies(text))
            self.assertEqual(index.nested("system ntp", "ntpserver"),
                             utm.scan_nested_block(text, "system ntp", "ntpserver"))
        legacy.clear_cache()

    def test_hand_written_sections(self):
        self.check(SECTIONS, "sections")
        legacy.clear_cache()
        prof = utm.parse_av_profiles_v2(SECTIONS)
        self.assertEqual(prof[0]["http.av-scan"], "block")
        self.assertEqual(prof[0]["content-disarm.office-macro"], "enable")
        self.assertNotIn("external-blocklist.status", prof[0])
        self.assertEqual(utm.parse_dos_policy_full(SECTIONS)[0]["_anomalies"]["tcp_syn_flood"]["threshold"], "2000")
        self.assertEqual([s["server"] for s in utm.parse_ntp(SECTIONS)["servers"]],
                         ['"ntp1.example.net"', '"10.0.0.5"'])

    def test_fixtures_and_vdoms(self):
        for label, text in (("sample", SAMPLE), ("multi_vdom", MULTI), ("relationships", RELATIONSHIPS),
                            ("generated", random_config(300, seed=5, broad_every=40))):
            self.check(text, label)
        glob, vdoms = utm.split_vdoms(MULTI)
        for name, text in vdoms.items():
            self.check(text + "\n" + glob, "vdom " + name)

    def test_sdwan_simple_config_unchanged(self):
        for label, text in (("sample", SAMPLE), ("multi_vdom", MULTI)):
            legacy.clear_cache()
            self.assertEqual(legacy.index_for(text).sdwan(), utm.scan_sdwan(text), label)
        legacy.clear_cache()

    def test_sdwan_zone_and_sla_are_read(self):
        text = """config system sdwan
    set status enable
    config zone
        edit "virtual-wan-link"
        next
    end
    config members
        edit 1
            set interface "wan1"
            set zone "virtual-wan-link"
        next
        edit 2
            set interface "wan2"
        next
    end
    config health-check
        edit "ping-google"
            set server "8.8.8.8"
            set members 1 2
            config sla
                edit 1
                    set latency-threshold 100
                next
            end
        next
    end
end
"""
        legacy.clear_cache()
        cfg = utm.parse_sdwan(text)
        self.assertEqual([m["interface"] for m in cfg["_members"]], ['"wan1"', '"wan2"'])
        self.assertEqual([h["_id"] for h in cfg["_health_checks"]], ["ping-google"])
        self.assertNotIn("latency-threshold", cfg["_health_checks"][0])
        self.assertEqual(cfg["_health_checks"][0]["_sla"], [{"latency-threshold": "100", "_id": "1"}])
        # The old text scanner stopped at the zone block's "end" and saw no members.
        self.assertEqual(utm.scan_sdwan(text)["_members"], [])
        titles = [str(x) for x in utm.sdwan_weaknesses(cfg)]
        self.assertFalse([t for t in titles if "no WAN members" in t or "no latency-threshold" in t])
        self.assertTrue([t for t in titles if "no jitter-threshold" in t])  # not set anywhere

    def test_sdwan_failtime_message_is_formatted(self):
        cfg = {"status": "enable", "_members": [{"_id": "1", "interface": "wan1", "gateway": "1.1.1.1"}],
               "_health_checks": [{"_id": "hc", "server": "8.8.8.8", "members": "1", "failtime": "9"}],
               "_rules": []}
        msg = [str(x) for x in utm.sdwan_weaknesses(cfg) if "failtime" in str(x)][0]
        self.assertIn("requires 9 failures", msg)
        legacy.clear_cache()


class ModelTests(unittest.TestCase):
    def test_multi_vdom_model(self):
        device = adapter.from_text(MULTI)
        self.assertEqual((device.vendor, device.model, device.version, device.hostname),
                         ("fortigate", "FGVM64", "7.4.5", "FortiGate"))
        self.assertTrue(device.complete)
        self.assertEqual([v.name for v in device.vdoms], ["root", "dmz"])
        dmz = device.vdom("dmz")
        self.assertEqual(len(dmz.policies), 6)
        first = dmz.policies[0]
        self.assertEqual((first.id, first.action, first.logging), ("10", M.ACTION_ALLOW, M.LOG_ALL))
        self.assertEqual([p.position for p in dmz.policies], list(range(6)))
        self.assertTrue(any(z.members for z in dmz.zones))

    def test_global_interfaces_are_assigned_to_their_vdom(self):
        text = ("config vdom\nedit root\nnext\nedit dmz\nnext\nend\nconfig global\n"
                "config system interface\n edit port1\n  set vdom root\n  set ip 10.0.0.1 255.255.255.0\n"
                "  set allowaccess ping https\n next\n edit port2\n  set vdom dmz\n next\nend\nend\n"
                "config vdom\nedit root\nconfig firewall policy\n edit 1\n next\nend\nnext\n"
                "edit dmz\nconfig firewall policy\n edit 2\n  set action accept\n next\nend\nnext\nend\n")
        device = adapter.from_text(text)
        root, dmz = device.vdom("root"), device.vdom("dmz")
        self.assertEqual([i.name for i in root.interfaces], ["port1"])
        self.assertEqual(root.interfaces[0].addresses, ["10.0.0.1/24"])
        self.assertEqual(root.interfaces[0].management_access, ["ping", "https"])
        self.assertEqual([i.name for i in dmz.interfaces], ["port2"])
        self.assertEqual(root.policies[0].action, M.ACTION_DENY)  # FortiOS default
        self.assertEqual(root.policies[0].logging, M.LOG_SECURITY)  # default logtraffic utm

    def test_services(self):
        text = ('config firewall service custom\n edit "web"\n  set tcp-portrange 80 443 8000-8100:1024-65535\n'
                ' next\n edit "old"\n  set protocol TCP\n  set tcp-portrange 9999\n  set udp-portrange 53\n next\n'
                ' edit "ping"\n  set protocol ICMP\n next\n edit "ALL"\n  set protocol IP\n next\n'
                ' edit "gre"\n  set protocol IP\n  set protocol-number 47\n next\nend\n')
        svcs = {s.name: s for s in adapter.from_text(text).vdoms[0].services}
        self.assertEqual([(p.start, p.end, p.source_start, p.source_end) for p in svcs["web"].ports],
                         [(80, 80, 0, 0), (443, 443, 0, 0), (8000, 8100, 1024, 65535)])
        self.assertEqual([(p.protocol, p.start) for p in svcs["old"].ports], [("tcp", 9999)])
        self.assertEqual(svcs["ping"].protocols, ["icmp"])
        self.assertTrue(svcs["ALL"].any)
        self.assertEqual(svcs["gre"].protocols, ["ip:47"])

    def test_addresses(self):
        text = ('config firewall address\n edit "net"\n  set subnet 10.1.0.0 255.255.0.0\n next\n'
                ' edit "r"\n  set type iprange\n  set start-ip 10.0.0.1\n  set end-ip 10.0.0.9\n next\n'
                ' edit "f"\n  set type fqdn\n  set fqdn "example.com"\n next\nend\n'
                'config firewall addrgrp\n edit "g"\n  set member "net" "r"\n next\nend\n')
        vdom = adapter.from_text(text).vdoms[0]
        self.assertEqual([(a.kind, a.value) for a in vdom.addresses],
                         [(M.ADDR_SUBNET, "10.1.0.0/16"), (M.ADDR_RANGE, "10.0.0.1-10.0.0.9"),
                          (M.ADDR_FQDN, "example.com")])
        self.assertEqual(vdom.address_groups[0].members, ["net", "r"])

    def test_model_is_json_serialisable(self):
        json.dumps(adapter.from_text(SAMPLE).to_dict())


class FindingTests(unittest.TestCase):
    def test_from_legacy(self):
        item = utm.Finding("HIGH", "[VDOM dmz] Admin 'x' has no MFA", vdom="dmz", object="x",
                           evidence={"two-factor": "disable"})
        f = F.from_legacy("Admin Accounts", item)
        self.assertEqual((f.rule_id, f.severity, f.vdom, f.object, f.title),
                         ("LEGACY.ADMIN-ACCOUNTS", "HIGH", "dmz", "x", "Admin 'x' has no MFA"))
        plain = F.from_legacy("Firewall Policies", "MEDIUM: something")
        self.assertEqual(plain.evidence, {})

    def test_bad_severity_rejected(self):
        with self.assertRaises(ValueError):
            F.from_legacy("X", "SEVERE: nope")
        with self.assertRaises(ValueError):
            F.Finding("R", "SEVERE", "t")

    def test_fingerprint_ignores_wording_but_not_identity(self):
        a = F.Finding("R1", "HIGH", "Title one", vdom="root", object="pol 1")
        b = F.Finding("R1", "HIGH", "Different words", vdom="root", object="pol 1")
        c = F.Finding("R1", "HIGH", "Title one", vdom="dmz", object="pol 1")
        self.assertEqual(a.fingerprint, b.fingerprint)
        self.assertNotEqual(a.fingerprint, c.fingerprint)

    def test_disambiguate_repeats(self):
        items = [F.Finding("R", "HIGH", "same", vdom="root") for _ in range(3)]
        F.disambiguate(items)
        self.assertEqual(len({f.fingerprint for f in items}), 3)
        self.assertNotIn("object_unknown", items[0].evidence)
        self.assertTrue(items[2].evidence["object_unknown"])

    def test_document_redacts_values_not_keys(self):
        f = F.Finding("SECRET-RULE", "HIGH", "uses secret pass123", object="pass123",
                      evidence={"pass123": "pass123"})
        doc = F.document([f], {"hostname": "pass123"}, redact=lambda s: s.replace("pass123", "[R]"))
        d = doc["findings"][0]
        self.assertEqual(d["title"], "uses secret [R]")
        self.assertEqual(d["evidence"], {"pass123": "[R]"})
        self.assertEqual(d["rule_id"], "SECRET-RULE")
        self.assertIn("recommendation", d)
        self.assertEqual(doc["metadata"]["hostname"], "[R]")
        self.assertEqual(doc["counts"]["HIGH"], 1)


class FindingObjectTests(unittest.TestCase):
    """Legacy findings name the object they are about (build plan step 1)."""

    def test_per_object_keeps_text_and_names_object(self):
        objs = [{"_id": "7"}, {"_id": "9"}]
        out = utm.per_object(objs, lambda o: [utm.f("HIGH", "weak thing")], "firewall policy")
        self.assertEqual([str(x) for x in out], ["HIGH: weak thing", "HIGH: weak thing"])
        self.assertEqual(out.objects, [("7", "firewall policy"), ("9", "firewall policy")])
        self.assertEqual(utm.finding_details(out[1], out.objects[1]),
                         {"object": "9", "object_type": "firewall policy"})

    def test_finding_list_stays_aligned(self):
        a = utm.per_object([{"_id": "1"}], lambda o: ["HIGH: a", "INFO: b"], "firewall policy")
        b = utm.on_settings(["MEDIUM: c"], "system global")
        joined = ["INFO: plain"] + a + b
        self.assertEqual(len(joined), len(joined.objects))
        self.assertEqual(joined.objects[0], None)
        self.assertEqual(joined.objects[-1], ("system global", "settings"))
        merged = utm.FindingList()
        merged.extend(joined)
        self.assertEqual(merged.objects, joined.objects)

    def test_explicit_object_is_kept(self):
        fd = utm.Finding("HIGH", "x", object="named", object_type="user ldap")
        self.assertEqual(utm.finding_details(fd, ("other", "settings"))["object"], "named")

    def test_legacy_fingerprint_separates_findings_on_one_object(self):
        a = F.Finding("LEGACY.AV", "HIGH", "SMTP not inspected", object="p1", object_type="antivirus profile")
        b = F.Finding("LEGACY.AV", "HIGH", "HTTP not inspected", object="p1", object_type="antivirus profile")
        c = F.Finding("LEGACY.AV", "HIGH", "SMTP not inspected", object="p2", object_type="antivirus profile")
        self.assertEqual(len({a.fingerprint, b.fingerprint, c.fingerprint}), 3)

    def test_vip_same_ext_and_mapped_port_reported_once(self):
        vip = {"_id": "rdp", "extip": "203.0.113.1", "mappedip": "10.0.0.5", "extintf": "wan1",
               "portforward": "enable", "extport": "3389", "mappedport": "3389"}
        titles = [str(x) for x in utm.vip_weaknesses(vip, [])]
        self.assertEqual(sum("exposes RDP" in t for t in titles), 1)

    def test_findings_json_names_objects(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(ROOT / "utm.py"), "-c", str(ROOT / "sample_config.conf"),
                            "--all", "-pa", "--findings-json", "--out-dir", tmp],
                           capture_output=True, text=True, timeout=300, check=True)
            fs = json.loads((Path(tmp) / "sample_config.conf_findings.json").read_text())["findings"]
        policy = [x for x in fs if x["domain"] == "Firewall Policies"]
        self.assertTrue(policy and all(x["object_type"] == "firewall policy" and x["object"] for x in policy))
        settings = [x for x in fs if x["domain"] == "Global Hardening"]
        self.assertTrue(all(x["object"] == "system global" for x in settings))
        self.assertFalse([x for x in fs if x["evidence"].get("object_unknown")])
        # What is left without an object is about the VDOM or device as a whole.
        self.assertLess(sum(1 for x in fs if not x["object"]), len(fs) // 10)


class DeviceWideFindingTests(unittest.TestCase):
    """On multi-VDOM configs, device-wide settings are reported once, under global."""

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable, str(ROOT / "utm.py"), "-c",
                            str(ROOT / "tests/fixtures/golden/multi_vdom.conf"), "--all",
                            "--findings-json", "--out-dir", tmp],
                           capture_output=True, text=True, timeout=300, check=True)
            cls.findings = json.loads((Path(tmp) / "multi_vdom.conf_findings.json").read_text())["findings"]
            cls.files = {p.name for p in Path(tmp).iterdir()}

    def vdoms(self, domain, needle):
        return sorted(x["vdom"] for x in self.findings if x["domain"] == domain and needle in x["title"])

    def test_global_settings_reported_once(self):
        self.assertEqual(self.vdoms("Logging", "FortiAnalyzer (FA1) not enabled"), ["global"])
        self.assertEqual(self.vdoms("Anti-DoS Hardening", "Telnet on WAN interface 'wan1'"), ["global"])
        self.assertEqual(self.vdoms("Anti-DoS Hardening", "anti-replay"), ["global"])
        self.assertEqual(self.vdoms("Fabric Connectors", "SASE"), ["global"])

    def test_objects_audited_where_defined(self):
        # gui-cert and the AWS connector are defined under 'config global'.
        self.assertEqual(self.vdoms("Certificates", "'gui-cert': self-signed"), ["global"])
        self.assertEqual(self.vdoms("Fabric Connectors", "'AWS-Prod' (aws): verify-certificate"), ["global"])
        self.assertIn("multi_vdom.conf_global_certificate_report.txt", self.files)

    def test_per_vdom_settings_stay_per_vdom(self):
        self.assertEqual(self.vdoms("Logging", "log-invalid-packet"), ["dmz", "root"])
        self.assertEqual(self.vdoms("Fabric Connectors", "ZTNA: no policies"), ["dmz", "root"])
        self.assertEqual(self.vdoms("Anti-DoS Hardening", "no local-in-policies configured on WAN"), ["dmz", "root"])

    def test_single_vdom_logging_unchanged(self):
        args = ({}, {}, {}, {}, {}, {}, {}, {}, {"admin": "disable"}, {}, {})
        both = utm.logging_weaknesses(*args)
        self.assertEqual(sorted(both), sorted(utm.logging_weaknesses(*args, part="global")
                                              + utm.logging_weaknesses(*args, part="vdom")))


class CliTests(unittest.TestCase):
    def test_findings_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = [sys.executable, str(ROOT / "utm.py"), "-c", str(ROOT / "tests/fixtures/golden/multi_vdom.conf"),
                    "--all", "-pa", "--summary", "--findings-json", "--out-dir", tmp]
            r = subprocess.run(args, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
            doc = json.loads((Path(tmp) / "multi_vdom.conf_findings.json").read_text())
            summary = json.loads((Path(tmp) / "multi_vdom.conf_SUMMARY.json").read_text())
            self.assertEqual(doc["schema_version"], F.SCHEMA_VERSION)
            self.assertEqual(len(doc["findings"]), summary["summary"]["total"])
            fps = [f["fingerprint"] for f in doc["findings"]]
            self.assertEqual(len(fps), len(set(fps)))
            self.assertEqual({f["vdom"] for f in doc["findings"]} >= {"root", "dmz", "global"}, True)
            self.assertTrue(all(set(f) == set(doc["findings"][0]) for f in doc["findings"]))
            self.assertNotIn("generated_at", doc["metadata"])

    def test_analyzer_model_command(self):
        r = subprocess.run([sys.executable, "-m", "analyzer", "model", str(ROOT / "sample_config.conf")],
                           capture_output=True, text=True, cwd=str(ROOT), timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["vendor"], "fortigate")
        self.assertNotIn("vendor_settings", data["vdoms"][0]["policies"][0])

    def test_analyzer_fortigate_passthrough(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([sys.executable, "-m", "analyzer", "fortigate", "-c", str(ROOT / "sample_config.conf"),
                                "-f", "--out-dir", tmp], capture_output=True, text=True, cwd=str(ROOT), timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue((Path(tmp) / "sample_config.conf_firewall_policy_report.txt").exists())


if __name__ == "__main__":
    unittest.main()
