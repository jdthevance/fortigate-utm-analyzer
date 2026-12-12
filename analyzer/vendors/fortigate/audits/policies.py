"""Firewall policy checks.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from typing import Any, Dict, List, Tuple

# ─────────────────────────────────────────────────────────────────────────────
# Weakness functions
# ─────────────────────────────────────────────────────────────────────────────

# ── Firewall Policy ──────────────────────────────────────────────────────────

def fw_policy_weaknesses(p: Dict) -> List[str]:
    findings = []
    action     = nv(p.get("action", ""))
    utm        = nv(p.get("utm-status", ""))
    ips        = nv(p.get("ips-sensor", ""))
    av         = nv(p.get("av-profile", ""))
    wf         = nv(p.get("webfilter-profile", ""))
    dnsf       = nv(p.get("dnsfilter-profile", ""))
    app        = nv(p.get("application-list", ""))
    ssl        = nv(p.get("ssl-ssh-profile", ""))
    dlp        = nv(p.get("dlp-profile", "")) or nv(p.get("dlp-sensor", ""))
    casb       = nv(p.get("casb-profile", ""))
    waf        = nv(p.get("waf-profile", ""))
    email_f    = nv(p.get("emailfilter-profile", ""))
    file_f     = nv(p.get("file-filter-profile", ""))
    vpatch     = nv(p.get("virtual-patch-profile", ""))
    ssh_f      = nv(p.get("ssh-filter-profile", ""))
    llm        = nv(p.get("llm-profile", ""))
    logtraffic = nv(p.get("logtraffic", ""))
    logstart   = nv(p.get("logtraffic-start", ""))
    nat        = nv(p.get("nat", ""))
    srcaddr    = nv(p.get("srcaddr", "")) or nv(p.get("srcaddr6", ""))
    dstaddr    = nv(p.get("dstaddr", "")) or nv(p.get("dstaddr6", ""))
    service    = nv(p.get("service", ""))
    srcintf    = nv(p.get("srcintf", ""))
    dstintf    = nv(p.get("dstintf", ""))
    comments   = nv(p.get("comments", ""))
    status     = nv(p.get("status", "enable"))
    capture    = nv(p.get("capture-packet", ""))
    anti_rep   = nv(p.get("anti-replay", "enable"))
    inspect_m  = nv(p.get("inspection-mode", "flow"))
    policy_exp = nv(p.get("policy-expiry", ""))
    rep_min    = nv(p.get("reputation-minimum", ""))
    tcp_no_syn = nv(p.get("tcp-session-without-syn", "disable"))
    ztna       = nv(p.get("ztna-status", ""))
    log_http   = nv(p.get("log-http-transaction", ""))

    if action == "accept":
        if utm != "enable":
            findings.append(f(H, "UTM disabled on accept policy — all security profiles bypassed."))
        if not ips and not vpatch:
            findings.append(f(H, "No IPS sensor or virtual-patch profile — exploit traffic uninspected."))
        elif not ips and vpatch:
            findings.append(f(I, "IPS sensor missing; virtual-patch profile present but IPS is deeper coverage."))
        if not av:
            findings.append(f(H, "No antivirus profile — malware passes through undetected."))
        if not ssl:
            findings.append(f(H, "No SSL/SSH inspection profile — encrypted threats bypass all UTM."))
        if not wf:
            findings.append(f(M, "No web filter profile — malicious/uncategorized URLs allowed."))
        if not dnsf:
            findings.append(f(M, "No DNS filter — DNS-based C2, tunnelling, malware domains unblocked."))
        if not app:
            findings.append(f(M, "No application control — risky/shadow-IT apps may run freely."))
        if not dlp:
            findings.append(f(M, "No DLP profile — data exfiltration risk unaddressed."))
        if not casb:
            findings.append(f(I, "No CASB profile — unsanctioned cloud service usage not monitored."))
        if not waf:
            findings.append(f(I, "No WAF profile — web application layer attacks not inspected."))
        if not email_f:
            findings.append(f(I, "No email filter profile — if email flows through this policy, spam/phishing uninspected."))
        if not file_f:
            findings.append(f(I, "No file-filter profile — dangerous file types (executables, scripts) not blocked by policy."))
        if not vpatch:
            findings.append(f(I, "No virtual-patch profile — newly disclosed CVEs not virtually patched."))
        if not llm:
            findings.append(f(I, "No LLM profile (FortiOS 8.0) — AI/LLM traffic not inspected for data leakage."))

        if srcaddr in ("all", "") and dstaddr in ("all", "") and service in ("ALL", "all", ""):
            findings.append(f(C, "ANY-ANY-ANY accept policy — maximally permissive; full security review required."))
        elif srcaddr in ("all", "") and dstaddr in ("all", ""):
            findings.append(f(H, "Both source and destination are 'all' — extremely broad scope."))
        elif srcaddr in ("all", ""):
            findings.append(f(M, "Source address is 'all' — restrict to known subnets."))

        wan_hints = ("wan", "ppp", "vdsl", "adsl", "ftth", "internet", "outside", "untrust", "ext")
        lan_hints = ("lan", "port", "internal", "inside", "dmz", "trust", "mgmt")
        src_l, dst_l = srcintf.lower(), dstintf.lower()
        if any(w in src_l for w in wan_hints) and any(l in dst_l for l in lan_hints):
            findings.append(f(H, "Inbound WAN-to-internal accept policy — verify this is intentional."))

        if service in ("ALL", "all"):
            findings.append(f(M, "Service is ALL — restrict to required protocols only."))

        if inspect_m == "proxy":
            findings.append(f(I, "Inspection mode: proxy — thorough but higher latency; verify sizing."))

        if ztna != "enable":
            findings.append(f(I, "ZTNA not enabled on this policy — consider Zero Trust enforcement."))

        if not rep_min or rep_min == "0":
            findings.append(f(I, "reputation-minimum not set — FortiGuard IP reputation not enforced."))

        if anti_rep == "disable":
            findings.append(f(M, "Anti-replay protection disabled — replay attacks possible on this policy."))

        if tcp_no_syn != "disable":
            findings.append(f(M, f"tcp-session-without-syn is '{tcp_no_syn}' — stateless tracking risk."))

    if logtraffic in ("", "disable"):
        findings.append(f(H, "Traffic logging disabled — no visibility into flows matched by this policy."))
    elif logtraffic == "utm":
        findings.append(f(I, "Logging 'utm' only — consider 'all' for full flow visibility."))
    if logstart != "enable":
        findings.append(f(I, "logtraffic-start disabled — session start events not recorded."))
    if log_http != "enable" and action == "accept":
        findings.append(f(I, "log-http-transaction disabled — HTTP request details not captured."))

    if not comments:
        findings.append(f(I, "No policy comment — undocumented rules are an audit and compliance risk."))

    if policy_exp != "enable":
        name_lwr = nv(p.get("name", "")).lower()
        temp_keywords = ("temp", "test", "tmp", "trial", "poc", "demo", "lab")
        if any(kw in name_lwr for kw in temp_keywords):
            findings.append(f(M, "Policy name suggests temporary rule but policy-expiry is not set."))

    if status == "disable":
        findings.append(f(I, "Policy disabled — remove if no longer needed to reduce ruleset complexity."))

    if capture == "enable":
        findings.append(f(M, "Packet capture enabled — likely a debug artifact; disable in production."))

    if nat != "enable" and action == "accept":
        findings.append(f(I, "NAT disabled — verify internal IPs are not exposed."))

    return findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import C, H, I, M, f, nv  # noqa: E402,F401
