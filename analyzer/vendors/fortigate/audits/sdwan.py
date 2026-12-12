"""SD-WAN audit and its text report.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple
from .. import legacy as _legacy

# ═════════════════════════════════════════════════════════════════════════════
# MODULE: SD-WAN AUDIT
# ═════════════════════════════════════════════════════════════════════════════

def parse_sdwan(text: str) -> Dict[str, Any]:
    """SD-WAN settings plus _members, _health_checks and _rules.

    The tree reader also handles 'config zone' and nested health-check SLA
    tables, which made the text scanner stop early or misread entries."""
    index = _legacy.index_for(text)
    if index is not None:
        return index.sdwan()
    return scan_sdwan(text)


def scan_sdwan(text: str) -> Dict[str, Any]:
    """
    Parse 'config system sdwan' with nested members and health-check blocks.
    Returns flat cfg dict plus _members and _health_checks lists.
    """
    lines = text.splitlines()
    in_block = False
    cfg: Dict[str, Any] = {"_members": [], "_health_checks": [], "_rules": []}
    depth = 0
    sub_type = ""   # "member" | "health-check" | "service"
    cur_obj: Dict[str, Any] = {}

    for raw in lines:
        line = raw.strip()

        if line == "config system sdwan":
            in_block = True
            continue
        if not in_block:
            continue

        if line == "config members" and depth == 0:
            sub_type = "member"
            depth = 1
            continue
        if line == "config health-check" and depth == 0:
            sub_type = "health-check"
            depth = 1
            continue
        if line == "config service" and depth == 0:
            sub_type = "service"
            depth = 1
            continue

        if depth == 1:
            if line.startswith("edit "):
                if cur_obj:
                    if sub_type == "member":
                        cfg["_members"].append(cur_obj)
                    elif sub_type == "health-check":
                        cfg["_health_checks"].append(cur_obj)
                    elif sub_type == "service":
                        cfg["_rules"].append(cur_obj)
                oid = line.split(None,1)[1].strip().strip('"')
                cur_obj = {"_id": oid}
                continue
            if line == "next":
                if cur_obj:
                    if sub_type == "member":
                        cfg["_members"].append(cur_obj)
                    elif sub_type == "health-check":
                        cfg["_health_checks"].append(cur_obj)
                    elif sub_type == "service":
                        cfg["_rules"].append(cur_obj)
                cur_obj = {}
                continue
            if line == "end":
                if cur_obj:
                    if sub_type == "member":
                        cfg["_members"].append(cur_obj)
                    elif sub_type == "health-check":
                        cfg["_health_checks"].append(cur_obj)
                    elif sub_type == "service":
                        cfg["_rules"].append(cur_obj)
                cur_obj = {}
                sub_type = ""
                depth = 0
                continue
            if line.startswith("set "):
                k, v = parse_set_line(line)
                if k:
                    cur_obj[k] = v
            continue

        if depth == 0:
            if line == "end":
                break
            if line.startswith("set "):
                k, v = parse_set_line(line)
                if k:
                    cfg[k] = v

    return cfg


def sdwan_weaknesses(cfg: Dict) -> List[str]:
    findings = []

    status   = nv(cfg.get("status","disable"))
    members  = cfg.get("_members", [])
    hc_list  = cfg.get("_health_checks", [])
    rules    = cfg.get("_rules", [])
    load_bal = nv(cfg.get("load-balance-mode",""))

    if status != "enable":
        findings.append(f(I, "SD-WAN: SD-WAN is not enabled on this device."))
        return findings

    if not members:
        findings.append(f(H, "SD-WAN: enabled but no WAN members configured."))
        return findings

    # Member-level checks
    monitored_intfs = set()
    for hc in hc_list:
        for m in nv_list(hc.get("members","")):
            monitored_intfs.add(m)

    for m in members:
        mid      = nv(m.get("_id",""))
        intf     = nv(m.get("interface",""))
        gateway  = nv(m.get("gateway",""))
        priority = nv(m.get("priority",""))
        weight   = nv(m.get("weight",""))
        cost     = nv(m.get("cost",""))
        status_m = nv(m.get("status","enable"))

        if status_m == "disable":
            findings.append(f(I, f"SD-WAN member {mid} ('{intf}'): disabled — not participating in SD-WAN."))
            continue

        if not gateway:
            findings.append(f(M, f"SD-WAN member {mid} ('{intf}'): no gateway configured — "
                                "failover routing will be unreliable."))

        if mid not in monitored_intfs and intf not in monitored_intfs:
            findings.append(f(H, f"SD-WAN member {mid} ('{intf}'): NOT monitored by any health-check — "
                                "link failures will not trigger failover. "
                                "Add a health-check and reference this member."))

    # Health-check checks
    if not hc_list:
        findings.append(f(C, "SD-WAN: NO health-checks configured — link failures are UNDETECTED. "
                            "SD-WAN cannot failover without health monitoring. "
                            "CLI: config system sdwan → config health-check → edit MyHC "
                            "→ set server 8.8.8.8 → set interval 500 → set failtime 3"))
    else:
        for hc in hc_list:
            hcid       = nv(hc.get("_id",""))
            server     = nv(hc.get("server",""))
            interval   = nv(hc.get("interval",""))
            failtime   = nv(hc.get("failtime",""))
            recovertime = nv(hc.get("recovertime",""))
            probe_pkt  = nv(hc.get("probe-packets",""))
            # FortiOS 6.4+ sets thresholds per SLA entry ('config sla'); older
            # releases set them on the health-check itself. Either counts.
            slas       = hc.get("_sla", [])
            def threshold(key):
                return nv(hc.get(key, "")) or next((nv(s.get(key, "")) for s in slas if nv(s.get(key, ""))), "")
            thresh_lat = threshold("latency-threshold")
            thresh_jit = threshold("jitter-threshold")
            thresh_pkt = threshold("packetloss-threshold")
            protocol   = nv(hc.get("protocol",""))

            if not server:
                findings.append(f(H, f"SD-WAN health-check '{hcid}': no probe server set — "
                                    "health-check will not function."))

            try:
                if int(interval) > 2000:
                    findings.append(f(M, f"SD-WAN health-check '{hcid}': interval {interval}ms is high — "
                                       "slow failure detection; consider ≤ 500ms for fast failover."))
            except (ValueError, TypeError):
                if not interval:
                    findings.append(f(I, f"SD-WAN health-check '{hcid}': interval not set — using default."))

            try:
                if int(failtime) > 5:
                    findings.append(f(M, f"SD-WAN health-check '{hcid}': failtime {failtime} — "
                                       f"requires {failtime} failures before declaring link down; "
                                       "consider 3 for faster failover."))
            except (ValueError, TypeError):
                pass

            if not thresh_lat:
                findings.append(f(M, f"SD-WAN health-check '{hcid}': no latency-threshold — "
                                    "poor-quality links with high latency will still be used. "
                                    "Set in an SLA entry: config sla → edit 1 → set latency-threshold 150"))
            if not thresh_jit:
                findings.append(f(M, f"SD-WAN health-check '{hcid}': no jitter-threshold — "
                                    "jittery links will not be penalized. "
                                    "Set in an SLA entry: config sla → edit 1 → set jitter-threshold 30"))
            if not thresh_pkt:
                findings.append(f(M, f"SD-WAN health-check '{hcid}': no packetloss-threshold — "
                                    "links with packet loss will still carry traffic. "
                                    "Set in an SLA entry: config sla → edit 1 → set packetloss-threshold 5"))

    # SD-WAN rules / SLA
    if not rules:
        findings.append(f(M, "SD-WAN: no traffic steering rules (service rules) configured — "
                            "all traffic uses default load-balance mode without application-aware routing."))
    else:
        for rule in rules:
            rid     = nv(rule.get("_id",""))
            mode    = nv(rule.get("mode",""))
            sla_ifs = nv(rule.get("sla-stickiness",""))
            priority_m = nv(rule.get("priority-members",""))

            if mode == "manual" and not priority_m:
                findings.append(f(I, f"SD-WAN rule {rid}: manual mode with no priority-members — "
                                    "consider SLA mode for quality-aware routing."))

    return findings


def generate_sdwan_report(sdwan_cfg: Dict, out_path: Path) -> List[str]:
    findings = sdwan_weaknesses(sdwan_cfg)
    W = 80
    lines = []
    lines.append("=" * W)
    lines.append(" SD-WAN CONFIGURATION AUDIT ".center(W, "="))
    lines.append("=" * W)
    lines.append("")

    members = sdwan_cfg.get("_members", [])
    hc_list = sdwan_cfg.get("_health_checks", [])
    rules   = sdwan_cfg.get("_rules", [])

    rows = [
        ("SD-WAN Status",       nv(sdwan_cfg.get("status","disable"))),
        ("Load Balance Mode",   nv(sdwan_cfg.get("load-balance-mode",""))),
        ("Members",             str(len(members))),
        ("Health Checks",       str(len(hc_list))),
        ("Traffic Rules",       str(len(rules))),
    ]
    lines.append(ascii_table(rows, "SD-WAN Overview"))
    lines.append("")

    if members:
        lines.append("─" * W)
        lines.append("  WAN MEMBERS")
        lines.append("─" * W)
        for m in members:
            mid  = nv(m.get("_id",""))
            intf = nv(m.get("interface",""))
            gw   = nv(m.get("gateway",""))
            pri  = nv(m.get("priority","1"))
            cost = nv(m.get("cost","0"))
            stat = nv(m.get("status","enable"))
            lines.append(f"  Member {mid}: intf={intf}  gw={gw}  priority={pri}  cost={cost}  status={stat}")
        lines.append("")

    if hc_list:
        lines.append("─" * W)
        lines.append("  HEALTH CHECKS")
        lines.append("─" * W)
        for hc in hc_list:
            hcid      = nv(hc.get("_id",""))
            server    = nv(hc.get("server",""))
            interval  = nv(hc.get("interval",""))
            proto     = nv(hc.get("protocol","ping"))
            lat_thr   = nv(hc.get("latency-threshold",""))
            jit_thr   = nv(hc.get("jitter-threshold",""))
            pkt_thr   = nv(hc.get("packetloss-threshold",""))
            lines.append(f"  HC '{hcid}': server={server}  protocol={proto}  "
                         f"interval={interval}ms  latency≤{lat_thr or '?'}ms  "
                         f"jitter≤{jit_thr or '?'}ms  loss≤{pkt_thr or '?'}%")
        lines.append("")

    lines.append("─" * W)
    lines.append("  FINDINGS")
    lines.append("─" * W)
    if findings:
        for fn in findings:
            sev  = fn.split(":")[0]
            body = ":".join(fn.split(":")[1:]).strip()
            icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
            lines.append(f"  {icon} [{sev}] {body}")
    else:
        lines.append("  ✅ SD-WAN configuration looks healthy.")
    lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    return findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import C, H, I, M, f, nv, nv_list, parse_set_line  # noqa: E402,F401
from ..reports.text import ascii_table  # noqa: E402,F401
