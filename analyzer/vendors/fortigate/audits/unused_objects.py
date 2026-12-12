"""Unused object audit and its text report.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple

# ═════════════════════════════════════════════════════════════════════════════
# MODULE: UNUSED OBJECTS AUDIT
# Addresses, address groups, services, service groups, VIPs
# ═════════════════════════════════════════════════════════════════════════════

def parse_address_objects(t):    return extract_block(t, "firewall address")
def parse_address_groups(t):     return extract_block(t, "firewall addrgrp")
def parse_service_custom(t):     return extract_block(t, "firewall service custom")
def parse_service_groups(t):     return extract_block(t, "firewall service group")
def parse_vip_objects(t):        return extract_block(t, "firewall vip")
def parse_vip_groups(t):         return extract_block(t, "firewall vipgrp")
def parse_ip_pools(t):           return extract_block(t, "firewall ippool")
def parse_schedules(t):          return extract_block(t, "firewall schedule recurring")
def parse_schedules_onetime(t):  return extract_block(t, "firewall schedule onetime")


def build_object_reference_map(
    policies: List[Dict],
    policies6: List[Dict],
    ssl_profiles: List[Dict],
    vip_groups: List[Dict],
    addr_groups: List[Dict],
    svc_groups: List[Dict],
) -> Dict[str, set]:
    """
    Build a map of {object_name: set_of_policy_ids_referencing_it}.
    Scans all policy fields that reference named objects.
    """
    refs: Dict[str, set] = {}

    def add_ref(name: str, pid: str):
        n = nv(name)
        if n and n.lower() not in ("all", "any", ""):
            refs.setdefault(n, set()).add(pid)

    def scan_policy(p: Dict, prefix="pol"):
        pid = nv(p.get("policyid", p.get("_id", "")))
        for fld in ("srcaddr","dstaddr","srcaddr6","dstaddr6",
                    "poolname","internet-service-name","internet-service-id"):
            for token in nv_list(p.get(fld,"")):
                add_ref(token, f"{prefix}#{pid}")
        for fld in ("service",):
            for token in nv_list(p.get(fld,"")):
                add_ref(token, f"{prefix}#{pid}")
        for fld in ("schedule",):
            add_ref(nv(p.get(fld,"")), f"{prefix}#{pid}")
        # UTM profile references
        for fld in ("ips-sensor","av-profile","webfilter-profile","dnsfilter-profile",
                    "application-list","ssl-ssh-profile","dlp-profile","waf-profile",
                    "emailfilter-profile","file-filter-profile","virtual-patch-profile",
                    "casb-profile","llm-profile","voip-profile"):
            add_ref(nv(p.get(fld,"")), f"{prefix}#{pid}")

    for p in policies + policies6:
        scan_policy(p, "pol")

    # VIP groups reference VIPs
    for g in vip_groups:
        gname = nv(g.get("name", g.get("_id","")))
        for token in nv_list(g.get("member","")):
            add_ref(token, f"vipgrp:{gname}")

    # Address groups reference addresses
    for g in addr_groups:
        gname = nv(g.get("name", g.get("_id","")))
        for token in nv_list(g.get("member","")):
            add_ref(token, f"addrgrp:{gname}")

    # Service groups reference services
    for g in svc_groups:
        gname = nv(g.get("name", g.get("_id","")))
        for token in nv_list(g.get("member","")):
            add_ref(token, f"svcgrp:{gname}")

    return refs


def check_unused_objects(
    addr_objs:    List[Dict],
    addr_groups:  List[Dict],
    svc_custom:   List[Dict],
    svc_groups:   List[Dict],
    vip_objs:     List[Dict],
    vip_groups:   List[Dict],
    ip_pools:     List[Dict],
    schedules:    List[Dict],
    schedules_ot: List[Dict],
    ref_map:      Dict[str, set],
) -> List[str]:
    findings = []

    # Built-in names that are always used and should be excluded
    BUILTINS = {
        "all", "none", "any", "always", "never",
        "PING", "HTTP", "HTTPS", "SSH", "FTP", "DNS", "SMTP",
        "POP3", "IMAP", "RDP", "NTP", "SNMP", "ALL", "ALL_TCP",
        "ALL_UDP", "ALL_ICMP",
    }

    def is_unused(name: str) -> bool:
        n = nv(name)
        return n not in BUILTINS and n not in ref_map

    # Address objects
    for obj in addr_objs:
        name = nv(obj.get("name", obj.get("_id","")))
        if is_unused(name):
            typ   = nv(obj.get("type",""))
            subnet = nv(obj.get("subnet","")) or nv(obj.get("fqdn","")) or nv(obj.get("iprange",""))
            findings.append(f(I, f"Unused Address: '{name}' ({typ} {subnet}) is not referenced "
                                "by any policy, group, or VIP. Consider removing to keep the "
                                "object table clean."))

    # Address groups
    for obj in addr_groups:
        name = nv(obj.get("name", obj.get("_id","")))
        if is_unused(name):
            findings.append(f(I, f"Unused AddressGroup: '{name}' is not referenced by any "
                                "policy. Remove or consolidate."))

    # Service custom
    for obj in svc_custom:
        name = nv(obj.get("name", obj.get("_id","")))
        if is_unused(name):
            proto = nv(obj.get("protocol",""))
            findings.append(f(I, f"Unused Service: '{name}' ({proto}) not referenced by any "
                                "policy or group."))

    # Service groups
    for obj in svc_groups:
        name = nv(obj.get("name", obj.get("_id","")))
        if is_unused(name):
            findings.append(f(I, f"Unused ServiceGroup: '{name}' not referenced anywhere."))

    # VIPs
    for obj in vip_objs:
        name    = nv(obj.get("name", obj.get("_id","")))
        ext_ip  = nv(obj.get("extip",""))
        map_ip  = nv(obj.get("mappedip",""))
        ext_intf = nv(obj.get("extintf",""))
        if is_unused(name):
            findings.append(f(M, f"Unused VIP: '{name}' (extip:{ext_ip} → mappedip:{map_ip} "
                                f"on {ext_intf}) is not used in any policy. "
                                "Unused VIPs may represent forgotten port-forwards — "
                                "verify they are intentionally disabled or remove them."))

    # IP Pools
    for obj in ip_pools:
        name = nv(obj.get("name", obj.get("_id","")))
        if is_unused(name):
            pool_type = nv(obj.get("type",""))
            startip   = nv(obj.get("startip",""))
            endip     = nv(obj.get("endip",""))
            findings.append(f(I, f"Unused IP Pool: '{name}' ({pool_type} {startip}-{endip}) "
                                "not referenced by any policy."))

    # Schedules
    for obj in schedules + schedules_ot:
        name = nv(obj.get("name", obj.get("_id","")))
        if is_unused(name):
            findings.append(f(I, f"Unused Schedule: '{name}' not referenced by any policy."))

    return findings


def generate_unused_objects_report(
    addr_objs, addr_groups, svc_custom, svc_groups,
    vip_objs, vip_groups, ip_pools, schedules, schedules_ot,
    policies, policies6, ssl_profiles,
    out_path: Path
):
    ref_map = build_object_reference_map(
        policies, policies6, ssl_profiles,
        vip_groups, addr_groups, svc_groups
    )
    findings = check_unused_objects(
        addr_objs, addr_groups, svc_custom, svc_groups,
        vip_objs, vip_groups, ip_pools, schedules, schedules_ot,
        ref_map
    )

    # Categorize
    unused_addr  = [f for f in findings if "Unused Address:" in f and "Group" not in f]
    unused_agrp  = [f for f in findings if "Unused AddressGroup:" in f]
    unused_svc   = [f for f in findings if "Unused Service:" in f and "Group" not in f]
    unused_sgrp  = [f for f in findings if "Unused ServiceGroup:" in f]
    unused_vip   = [f for f in findings if "Unused VIP:" in f]
    unused_pool  = [f for f in findings if "Unused IP Pool:" in f]
    unused_sched = [f for f in findings if "Unused Schedule:" in f]

    W = 80
    lines = []
    lines.append("=" * W)
    lines.append(" UNUSED OBJECTS AUDIT ".center(W, "="))
    lines.append("=" * W)
    lines.append("")

    summary_rows = [
        ("Address objects total",    str(len(addr_objs))),
        ("  Unused",                 str(len(unused_addr))),
        ("Address groups total",     str(len(addr_groups))),
        ("  Unused",                 str(len(unused_agrp))),
        ("Custom services total",    str(len(svc_custom))),
        ("  Unused",                 str(len(unused_svc))),
        ("Service groups total",     str(len(svc_groups))),
        ("  Unused",                 str(len(unused_sgrp))),
        ("VIP objects total",        str(len(vip_objs))),
        ("  Unused",                 str(len(unused_vip))),
        ("IP Pools total",           str(len(ip_pools))),
        ("  Unused",                 str(len(unused_pool))),
        ("Schedules total",          str(len(schedules)+len(schedules_ot))),
        ("  Unused",                 str(len(unused_sched))),
    ]
    lines.append(ascii_table(summary_rows, "Object Usage Summary"))
    lines.append("")

    for label, group in [
        ("UNUSED VIPs (verify these are not forgotten port-forwards)", unused_vip),
        ("UNUSED ADDRESS OBJECTS", unused_addr),
        ("UNUSED ADDRESS GROUPS", unused_agrp),
        ("UNUSED CUSTOM SERVICES", unused_svc),
        ("UNUSED SERVICE GROUPS", unused_sgrp),
        ("UNUSED IP POOLS", unused_pool),
        ("UNUSED SCHEDULES", unused_sched),
    ]:
        lines.append("─" * W)
        lines.append(f"  {label}")
        lines.append("─" * W)
        if group:
            for fn in group:
                body = ":".join(fn.split(":")[1:]).strip()
                lines.append(f"  • {body}")
        else:
            lines.append("  ✅ None found.")
        lines.append("")

    lines.append("─" * W)
    lines.append("  CLEANUP NOTES")
    lines.append("─" * W)
    lines.append("  • Unused VIPs are Medium severity — verify before deletion.")
    lines.append("    An 'unused' VIP may be referenced by an external load balancer.")
    lines.append("  • Unused address/service objects are Info — safe to clean up")
    lines.append("    but do a final text search in the full config before deleting.")
    lines.append("  • FortiGate CLI cleanup:")
    lines.append("    config firewall address → delete <name>")
    lines.append("    config firewall service custom → delete <name>")
    lines.append("    config firewall vip → delete <name>")
    lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    return findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import I, M, extract_block, f, nv, nv_list  # noqa: E402,F401
from ..reports.text import ascii_table  # noqa: E402,F401
