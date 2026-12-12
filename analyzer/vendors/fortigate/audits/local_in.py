"""Enhanced local-in hardening checks.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from typing import Any, Dict, List, Tuple

# ═════════════════════════════════════════════════════════════════════════════
# MODULE: LOCAL-IN HARDENING (ENHANCED)
# Combined WAN exposure + missing local-in = CRITICAL
# ═════════════════════════════════════════════════════════════════════════════

def enhanced_local_in_weaknesses(
    local_in:   List[Dict],
    local_in6:  List[Dict],
    interfaces: List[Dict],
) -> List[str]:
    """
    Enhanced local-in audit. Detects:
    - WAN interface with management access AND no local-in restriction → CRITICAL
    - No local-in policies at all → HIGH
    - IPv6 local-in not configured when IPv4 is → MEDIUM
    - Accept from 'all' → CRITICAL
    """
    findings = []
    all_lip = local_in + local_in6

    # Build WAN interface list with their allowaccess
    wan_with_mgmt: List[Dict] = []
    for intf in interfaces:
        name   = nv(intf.get("name", intf.get("_id","")))
        role   = nv(intf.get("role",""))
        aa     = nv(intf.get("allowaccess",""))
        name_l = name.lower()
        is_wan = (role == "wan") or any(
            w in name_l for w in ("wan","internet","outside","untrust","ppp","vdsl","adsl")
        )
        if is_wan and aa.strip():
            mgmt_protos = set(aa.split()) & {"https","ssh","http","telnet","ping","snmp","fmg-access"}
            if mgmt_protos:
                wan_with_mgmt.append({"name": name, "protos": mgmt_protos})

    # Find WAN interfaces covered by local-in
    lip_covered_intfs: set = set()
    for lip in all_lip:
        intf   = nv(lip.get("intf",""))
        action = nv(lip.get("action",""))
        srcaddr = nv(lip.get("srcaddr",""))
        if intf and action in ("accept","deny"):
            lip_covered_intfs.add(intf)

    # Core check: WAN with mgmt AND no local-in
    for wan in wan_with_mgmt:
        if wan["name"] not in lip_covered_intfs:
            protos_str = ", ".join(sorted(wan["protos"]))
            findings.append(f(C,
                f"Local-in CRITICAL: WAN interface '{wan['name']}' has management access "
                f"({protos_str}) enabled AND has NO local-in-policy restricting source IPs. "
                f"Any IP on the internet can attempt to reach FortiGate management. "
                f"This is a CRITICAL management plane exposure. "
                f"Fix:\n"
                f"  config firewall local-in-policy\n"
                f"      edit 1\n"
                f"          set intf {wan['name']}\n"
                f"          set srcaddr <your-admin-subnet>\n"
                f"          set service HTTPS SSH\n"
                f"          set action accept\n"
                f"      next\n"
                f"      edit 2\n"
                f"          set intf {wan['name']}\n"
                f"          set srcaddr all\n"
                f"          set service ALL\n"
                f"          set action deny\n"
                f"      next\n"
                f"  end"
            ))

    # No local-in at all
    if not all_lip:
        findings.append(f(H,
            "Local-in: NO local-in-policies configured anywhere — "
            "FortiGate management services (HTTPS, SSH, VPN, BGP, etc.) rely only on "
            "interface allowaccess for protection. No per-source-IP restrictions. "
            "Configure local-in-policies on all management-accessible interfaces."))

    # IPv4 local-in exists but no IPv6
    if local_in and not local_in6:
        findings.append(f(M,
            "Local-in: IPv4 local-in-policies exist but no IPv6 local-in-policy6 configured — "
            "if IPv6 is present on any interface, the management plane has no IPv6 source restriction. "
            "CLI: config firewall local-in-policy6"))

    # Existing local-in policy issues
    for lip in all_lip:
        pid    = nv(lip.get("policyid", lip.get("_id","")))
        intf   = nv(lip.get("intf",""))
        src    = nv(lip.get("srcaddr",""))
        svc    = nv(lip.get("service",""))
        action = nv(lip.get("action",""))
        sched  = nv(lip.get("schedule",""))

        if not intf:
            findings.append(f(M, f"Local-in #{pid}: no interface bound — "
                                "applies to ALL interfaces including WAN. "
                                "Bind to specific interface for better control."))
        if src in ("all","") and action == "accept":
            findings.append(f(C, f"Local-in #{pid} (intf:{intf}): ACCEPT from source 'all' — "
                                "any host can reach FortiGate services on this interface."))
        if src in ("all","") and action == "deny" and svc in ("ALL","all",""):
            pass  # This is actually the correct final deny-all rule
        if svc in ("ALL","all") and action == "accept":
            findings.append(f(M, f"Local-in #{pid} (intf:{intf}): ACCEPT for service ALL — "
                                "restrict to only required management protocols (HTTPS, SSH)."))
        if not sched or sched == "always":
            pass  # Fine for management policies
        if action == "accept" and src not in ("all",""):
            # This is a good restrictive rule — check for logging
            log = nv(lip.get("logtraffic",""))
            if log in ("","disable"):
                findings.append(f(I, f"Local-in #{pid}: logging not enabled — "
                                    "management plane access attempts not recorded."))

    return findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import C, H, I, M, f, nv  # noqa: E402,F401
