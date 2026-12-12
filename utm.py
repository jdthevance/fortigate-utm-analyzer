#!/usr/bin/env python3
"""
FortiGate UTM Security Analyzer v4.1.0
Author  : Jafar Tavana  (@jafartavana01)
License : MIT

Full FortiOS 6.x / 7.x / 8.0 config security analyzer.
Parses 'show full-configuration' output and produces severity-tagged
reports across every security plane:

  Management Plane  : admin accounts, interfaces, global hardening,
                      SNMP, SSH config, FIPS/CC, password-policy,
                      local-in (IPv4/IPv6), IKE global, CSF, DNS security
  Data Plane        : firewall policies (IPv4+IPv6), SSL/SSH inspection
                      (multi-version parser), AV (per-protocol 8.0 sub-blocks),
                      IPS, Web Filter, App Control, DNS Filter,
                      Virtual Patch, File Filter, WAF, Email Filter,
                      Video Filter, SCTP Filter, DoS Policy
  VPN               : IPsec Phase1/Phase2, SSL-VPN settings + portals
  Infrastructure    : HA, NTP, Logging (FA1/2/3, syslogd1-4, disk,
                      event filter), Security Fabric (CSF)
  New in FortiOS 8.0: LLM profile, ZTNA audit, anti-replay, policy expiry,
                      reputation, WAF-in-policy

All findings tagged CRITICAL / HIGH / MEDIUM / INFO.
--summary generates a scored executive report + JSON export.
"""

import sys
from pathlib import Path

# The code lives in the analyzer package next to this file (build plan step 1);
# utm.py is the compatibility entry point and re-exports every name it used to
# define, so `import utm` and `python3 utm.py ...` work as before.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from analyzer.vendors.fortigate import legacy as _legacy  # noqa: E402,F401
from analyzer.vendors.fortigate import parser as _fgt_parser  # noqa: E402,F401
from analyzer.vendors.fortigate.app import _policyaudit_cli  # noqa: E402,F401
import importlib  # noqa: E402

# Every name the modules define or import, private helpers included (tests and
# older scripts import some of them from utm).
_MODULES = (
    "core",
    "parsers",
    "audits.policies",
    "audits.profiles",
    "audits.system",
    "audits.vpn",
    "audits.logging",
    "audits.dos",
    "audits.policy_intelligence",
    "audits.unused_objects",
    "audits.vip",
    "audits.sdwan",
    "audits.interface_exposure",
    "audits.certificates",
    "audits.fabric",
    "audits.local_in",
    "audits.ai",
    "audits.extended",
    "vdoms",
    "reports.text",
    "reports.redact",
    "reports.html",
    "app",
)
for _name in _MODULES:
    _module = importlib.import_module("analyzer.vendors.fortigate." + _name)
    globals().update({k: v for k, v in vars(_module).items() if not k.startswith("__")})
del _name, _module

from analyzer.vendors.fortigate.app import main  # noqa: E402
from analyzer.vendors.fortigate.core import __version__  # noqa: E402,F401


if __name__ == "__main__":
    main()
