"""Policy intelligence: cross-policy analysis and its text report.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple

# ═════════════════════════════════════════════════════════════════════════════
# MODULE: FIREWALL POLICY INTELLIGENCE
# Shadowed rules, duplicate policies, policy usage statistics
# ═════════════════════════════════════════════════════════════════════════════

def _addr_is_any(addr: str) -> bool:
    return addr.lower() in ("all", "any", "")

def _svc_is_any(svc: str) -> bool:
    return svc.upper() in ("ALL", "ANY", "")

def _addr_set(addr_str: str) -> set:
    """Split a raw multi-value field (``"a" "b"``) into a frozenset for comparison."""
    return frozenset(a.strip() for a in nv_list(addr_str) if a.strip())

def _policy_tuple(p: Dict) -> tuple:
    """Canonical key for duplicate detection."""
    return (
        nv(p.get("srcintf", "")),
        nv(p.get("dstintf", "")),
        nv(p.get("action", "")),
        _addr_set(p.get("srcaddr", "")),
        _addr_set(p.get("dstaddr", "")),
        _addr_set(p.get("service", "")),
    )


def check_shadowed_policies(policies: List[Dict]) -> List[str]:
    """
    Detect policies that are shadowed by an earlier, broader rule.
    A policy B is shadowed by policy A if:
      - A appears before B in the list
      - A's srcintf matches B's srcintf (or A accepts any)
      - A's dstintf matches B's dstintf (or A accepts any)
      - A's srcaddr is 'all' (covers B's more specific srcaddr)
      - A's dstaddr is 'all' (covers B's more specific dstaddr)
      - A's service is 'ALL' (covers B's more specific service)
      - A's action == B's action (same permit/deny)

    Only any-any-any rules can shadow under these rules, so each policy is
    compared with the (short) list of earlier any-any-any rules instead of
    with every earlier policy. Output is identical to the original quadratic
    version; 5,000 policies now take milliseconds instead of ~15 seconds.
    For object-aware shadowing and partial overlap, use -pa.
    """
    findings = []
    shadowers = []   # earlier enabled any-any-any rules, in order
    for p in policies:
        if nv(p.get("status", "enable")) == "disable":
            continue
        pid      = nv(p.get("policyid", p.get("_id", "")))
        name     = nv(p.get("name", ""))
        srcintf  = nv(p.get("srcintf", ""))
        dstintf  = nv(p.get("dstintf", ""))
        action   = nv(p.get("action", ""))
        any_any = (_addr_is_any(nv(p.get("srcaddr", ""))) and _addr_is_any(nv(p.get("dstaddr", "")))
                   and _svc_is_any(nv(p.get("service", ""))))
        if any_any:
            shadowers.append((pid, name, srcintf, dstintf, action))
            continue
        for pid_a, name_a, srcintf_a, dstintf_a, action_a in shadowers:
            if action_a != action:
                continue
            if srcintf_a and srcintf and srcintf_a != srcintf:
                continue
            if dstintf_a and dstintf and dstintf_a != dstintf:
                continue
            findings.append(
                f(H, f"Shadowed Policy: Policy #{pid} ('{name}') is COMPLETELY SHADOWED "
                     f"by Policy #{pid_a} ('{name_a}'). "
                     f"Policy #{pid_a} has action={action_a} with any-any-any src/dst/service "
                     f"on the same interface pair — Policy #{pid} will NEVER be evaluated. "
                     f"Review policy ordering or merge rules.")
            )
            break
    return findings


def check_duplicate_policies(policies: List[Dict]) -> List[str]:
    """Detect functionally identical policies (same 5-tuple + action)."""
    findings = []
    seen: Dict[tuple, str] = {}

    for p in policies:
        if nv(p.get("status", "enable")) == "disable":
            continue
        pid  = nv(p.get("policyid", p.get("_id", "")))
        name = nv(p.get("name", ""))
        key  = _policy_tuple(p)

        if key in seen:
            first_pid = seen[key]
            findings.append(
                f(H, f"Duplicate Policy: Policy #{pid} ('{name}') is functionally identical to "
                     f"Policy #{first_pid} — same srcintf, dstintf, srcaddr, dstaddr, service, action. "
                     f"Remove the duplicate to avoid rule table confusion.")
            )
        else:
            seen[key] = pid

    return findings


def policy_usage_statistics(
    policies: List[Dict],
    policies6: List[Dict]
) -> Dict[str, Any]:
    """Compute UTM coverage statistics across all firewall policies."""
    all_pol = policies + policies6
    accept  = [p for p in all_pol if nv(p.get("action", "")) == "accept"]
    total   = len(all_pol)
    total_a = len(accept)

    def count_with(field):
        return sum(1 for p in accept if nv(p.get(field, "")))

    stats = {
        "total_policies":     total,
        "total_accept":       total_a,
        "total_deny":         sum(1 for p in all_pol if nv(p.get("action","")) == "deny"),
        "disabled":           sum(1 for p in all_pol if nv(p.get("status","enable")) == "disable"),
        "no_comment":         sum(1 for p in all_pol if not nv(p.get("comments",""))),
        "with_ips":           count_with("ips-sensor"),
        "with_av":            count_with("av-profile"),
        "with_ssl":           count_with("ssl-ssh-profile"),
        "with_webfilter":     count_with("webfilter-profile"),
        "with_dns":           count_with("dnsfilter-profile"),
        "with_appcontrol":    count_with("application-list"),
        "with_dlp":           count_with("dlp-profile"),
        "with_waf":           count_with("waf-profile"),
        "with_casb":          count_with("casb-profile"),
        "with_vpatch":        count_with("virtual-patch-profile"),
        "with_llm":           count_with("llm-profile"),
        "with_logging":       sum(1 for p in accept if nv(p.get("logtraffic","")) not in ("","disable")),
        "any_any_any":        sum(1 for p in accept
                                  if _addr_is_any(nv(p.get("srcaddr","")))
                                  and _addr_is_any(nv(p.get("dstaddr","")))
                                  and _svc_is_any(nv(p.get("service","")))),
        "nat_disabled":       sum(1 for p in accept if nv(p.get("nat","")) != "enable"),
        "capture_packet":     sum(1 for p in all_pol if nv(p.get("capture-packet","")) == "enable"),
    }
    return stats


def generate_policy_intelligence_report(
    policies: List[Dict],
    policies6: List[Dict],
    out_path: Path
):
    shadow_f = check_shadowed_policies(policies)
    dupl_f   = check_duplicate_policies(policies)
    stats    = policy_usage_statistics(policies, policies6)
    W = 80

    lines = []
    lines.append("=" * W)
    lines.append(" FIREWALL POLICY INTELLIGENCE AUDIT ".center(W, "="))
    lines.append("=" * W)
    lines.append("")

    # ── Coverage Statistics ──
    ta = stats["total_accept"] or 1  # avoid div/0
    lines.append("─" * W)
    lines.append("  POLICY COVERAGE STATISTICS")
    lines.append("─" * W)
    lines.append("")

    stat_rows = [
        ("Total policies",           str(stats["total_policies"])),
        ("  Accept",                 str(stats["total_accept"])),
        ("  Deny/Drop",              str(stats["total_deny"])),
        ("  Disabled",               str(stats["disabled"])),
        ("  No comment/description", str(stats["no_comment"])),
        ("ANY-ANY-ANY accept rules", str(stats["any_any_any"])),
        ("NAT disabled (accept)",    str(stats["nat_disabled"])),
        ("Packet capture enabled",   str(stats["capture_packet"])),
        ("─" * 28,                   "─" * 30),
        ("WITH IPS sensor",
         f"{stats['with_ips']}/{stats['total_accept']} "
         f"({100*stats['with_ips']//ta}%)"),
        ("WITHOUT IPS sensor",
         f"{stats['total_accept']-stats['with_ips']}/{stats['total_accept']} "
         f"({100*(stats['total_accept']-stats['with_ips'])//ta}%)"),
        ("WITH SSL inspection",
         f"{stats['with_ssl']}/{stats['total_accept']} "
         f"({100*stats['with_ssl']//ta}%)"),
        ("WITHOUT SSL inspection",
         f"{stats['total_accept']-stats['with_ssl']}/{stats['total_accept']} "
         f"({100*(stats['total_accept']-stats['with_ssl'])//ta}%)"),
        ("WITH Antivirus",
         f"{stats['with_av']}/{stats['total_accept']} "
         f"({100*stats['with_av']//ta}%)"),
        ("WITH Web Filter",
         f"{stats['with_webfilter']}/{stats['total_accept']} "
         f"({100*stats['with_webfilter']//ta}%)"),
        ("WITH DNS Filter",
         f"{stats['with_dns']}/{stats['total_accept']} "
         f"({100*stats['with_dns']//ta}%)"),
        ("WITH App Control",
         f"{stats['with_appcontrol']}/{stats['total_accept']} "
         f"({100*stats['with_appcontrol']//ta}%)"),
        ("WITH DLP Profile",
         f"{stats['with_dlp']}/{stats['total_accept']} "
         f"({100*stats['with_dlp']//ta}%)"),
        ("WITH WAF Profile",
         f"{stats['with_waf']}/{stats['total_accept']} "
         f"({100*stats['with_waf']//ta}%)"),
        ("WITH CASB Profile",
         f"{stats['with_casb']}/{stats['total_accept']} "
         f"({100*stats['with_casb']//ta}%)"),
        ("WITH Virtual Patch",
         f"{stats['with_vpatch']}/{stats['total_accept']} "
         f"({100*stats['with_vpatch']//ta}%)"),
        ("WITH LLM Profile",
         f"{stats['with_llm']}/{stats['total_accept']} "
         f"({100*stats['with_llm']//ta}%)"),
        ("WITH Logging",
         f"{stats['with_logging']}/{stats['total_accept']} "
         f"({100*stats['with_logging']//ta}%)"),
    ]
    lines.append(ascii_table(stat_rows, "Security Profile Coverage"))
    lines.append("")

    # Visual coverage bars
    lines.append("  Coverage Bars (accept policies):")
    for label, key in [
        ("IPS",         "with_ips"),
        ("SSL Inspect", "with_ssl"),
        ("Antivirus",   "with_av"),
        ("Web Filter",  "with_webfilter"),
        ("App Control", "with_appcontrol"),
        ("Logging",     "with_logging"),
        ("DLP",         "with_dlp"),
        ("WAF",         "with_waf"),
    ]:
        val = stats[key]
        pct = (val * 20) // ta if ta else 0
        bar = "█" * pct + "░" * (20 - pct)
        pct_num = 100 * val // ta if ta else 0
        lines.append(f"  {label:<14} [{bar}] {pct_num:>3}%  ({val}/{stats['total_accept']})")
    lines.append("")

    # Flag low coverage
    low_cov_findings = []
    for label, key in [("IPS","with_ips"),("SSL inspection","with_ssl"),("Antivirus","with_av"),("Logging","with_logging")]:
        pct = 100 * stats[key] // ta if ta else 0
        if pct < 50:
            low_cov_findings.append(f(H, f"Coverage: only {pct}% of accept policies have {label} — "
                                        "large portion of traffic flows uninspected."))
        elif pct < 80:
            low_cov_findings.append(f(M, f"Coverage: {pct}% of accept policies have {label} — "
                                       "consider raising coverage."))
    if stats["any_any_any"] > 0:
        low_cov_findings.append(f(C, f"Coverage: {stats['any_any_any']} ANY-ANY-ANY accept "
                                     "policies found — these permit all traffic unrestricted."))
    if stats["capture_packet"] > 0:
        low_cov_findings.append(f(M, f"Coverage: {stats['capture_packet']} policies have "
                                    "packet capture enabled — debug artifact, disable in production."))

    if low_cov_findings:
        lines.append("  Coverage Findings:")
        for fn in low_cov_findings:
            sev = fn.split(":")[0]
            body = ":".join(fn.split(":")[1:]).strip()
            icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
            lines.append(f"  {icon} [{sev}] {body}")
    lines.append("")

    # ── Shadowed Policies ──
    lines.append("─" * W)
    lines.append("  SHADOWED POLICY DETECTION")
    lines.append("─" * W)
    lines.append("")
    lines.append("  A policy is shadowed when an earlier rule with broader match criteria")
    lines.append("  will always be evaluated first, making the later policy unreachable.")
    lines.append("")
    if shadow_f:
        lines.append(f"  Found {len(shadow_f)} shadowed policy/policies:")
        for fn in shadow_f:
            body = ":".join(fn.split(":")[1:]).strip()
            lines.append(f"  🟠 [HIGH] {body}")
    else:
        lines.append("  ✅ No shadowed policies detected.")
    lines.append("")

    # ── Duplicate Policies ──
    lines.append("─" * W)
    lines.append("  DUPLICATE POLICY DETECTION")
    lines.append("─" * W)
    lines.append("")
    lines.append("  Duplicate policies share the same srcintf, dstintf, srcaddr,")
    lines.append("  dstaddr, service, and action. The second entry is redundant.")
    lines.append("")
    if dupl_f:
        lines.append(f"  Found {len(dupl_f)} duplicate policy pair(s):")
        for fn in dupl_f:
            body = ":".join(fn.split(":")[1:]).strip()
            lines.append(f"  🟠 [HIGH] {body}")
    else:
        lines.append("  ✅ No duplicate policies detected.")
    lines.append("")

    # ── Recommendations ──
    lines.append("─" * W)
    lines.append("  RECOMMENDATIONS")
    lines.append("─" * W)
    lines.append("")
    if shadow_f:
        lines.append("  ▸ Review and reorder shadowed policies:")
        lines.append("    Either move the specific rule ABOVE the broad rule, or")
        lines.append("    merge rules if the intent is truly the same.")
        lines.append("")
    if dupl_f:
        lines.append("  ▸ Remove duplicate policies:")
        lines.append("    Keep the first occurrence and delete the duplicate.")
        lines.append("    config firewall policy → delete <duplicate_policy_id>")
        lines.append("")
    if stats["no_comment"] > 0:
        lines.append(f"  ▸ Document {stats['no_comment']} undocumented policies:")
        lines.append("    config firewall policy → edit <id> → set comments '<purpose>'")
        lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    return low_cov_findings + shadow_f + dupl_f


# Used inside functions only; imported last so modules can refer to each other.
from ..core import C, H, M, f, nv, nv_list  # noqa: E402,F401
from ..reports.text import ascii_table  # noqa: E402,F401
