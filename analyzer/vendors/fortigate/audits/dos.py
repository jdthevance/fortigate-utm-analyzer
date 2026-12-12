"""DoS policy and anti-DoS checks, with their text report.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple
from .. import legacy as _legacy

# ── DoS Policy ───────────────────────────────────────────────────────────────

def dos_policy_weaknesses(p: Dict) -> List[str]:
    findings = []
    pid     = nv(p.get("policyid", p.get("_id", "")))
    intf    = nv(p.get("interface", ""))
    srcaddr = nv(p.get("srcaddr", ""))
    dstaddr = nv(p.get("dstaddr", ""))
    status  = nv(p.get("status", "enable"))
    comment = nv(p.get("comments", ""))

    if status == "disable":
        findings.append(f(M, f"DoS Policy {pid}: policy disabled — DoS protection not active."))
    if not intf:
        findings.append(f(M, f"DoS Policy {pid}: no interface bound — DoS protection scope unclear."))
    if srcaddr in ("all", "") and dstaddr in ("all", ""):
        findings.append(f(I, f"DoS Policy {pid}: source and destination both 'all' — applies to all traffic (may be intentional)."))
    if not comment:
        findings.append(f(I, f"DoS Policy {pid}: no comment — undocumented DoS rule."))

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

# ═════════════════════════════════════════════════════════════════════════════
# ANTI-DoS / DoS PROTECTION AUDIT MODULE
# ═════════════════════════════════════════════════════════════════════════════

# ─────────────────────────────────────────────────────────────────────────────
# Parsers — DoS-specific config sections
# ─────────────────────────────────────────────────────────────────────────────

def parse_dos_policy_full(text: str) -> List[Dict[str, Any]]:
    """DoS policies with their anomaly entries in '_anomalies'."""
    index = _legacy.index_for(text)
    if index is not None:
        return index.dos_policies()
    return scan_dos_policies(text)


def scan_dos_policies(text: str) -> List[Dict[str, Any]]:
    """
    Parse 'config firewall DoS-policy' with full anomaly sub-block extraction.
    Each anomaly entry (edit tcp_syn_flood etc.) is captured with its
    status/action/threshold/log fields.
    """
    lines = text.splitlines()
    policies: List[Dict[str, Any]] = []
    in_block = False
    current: Dict[str, Any] = {}
    in_anomaly = False
    cur_anomaly: Dict[str, Any] = {}
    anomaly_name: str = ""
    depth = 0

    for raw in lines:
        line = raw.strip()

        if line == "config firewall DoS-policy":
            in_block = True
            current = {}
            in_anomaly = False
            depth = 0
            continue
        if not in_block:
            continue

        if line.startswith("edit ") and not in_anomaly and depth == 0:
            if current:
                policies.append(current)
            pid = line.split(None, 1)[1].strip().strip('"')
            current = {"_id": pid, "_anomalies": {}}
            continue

        if line == "next" and not in_anomaly and depth == 0:
            if current:
                policies.append(current)
            current = {"_anomalies": {}}
            continue

        if line == "end" and depth == 0:
            if current and current.get("_id"):
                policies.append(current)
            break

        # anomaly sub-block: "config anomaly"
        if line == "config anomaly" and depth == 0:
            in_anomaly = True
            depth = 1
            continue

        if in_anomaly:
            if line.startswith("edit "):
                if cur_anomaly and anomaly_name:
                    current["_anomalies"][anomaly_name] = cur_anomaly
                anomaly_name = line.split(None, 1)[1].strip().strip('"')
                cur_anomaly = {"_name": anomaly_name}
                continue
            if line == "next":
                if cur_anomaly and anomaly_name:
                    current["_anomalies"][anomaly_name] = cur_anomaly
                cur_anomaly = {}
                anomaly_name = ""
                continue
            if line == "end":
                if cur_anomaly and anomaly_name:
                    current["_anomalies"][anomaly_name] = cur_anomaly
                in_anomaly = False
                cur_anomaly = {}
                anomaly_name = ""
                depth = 0
                continue
            if line.startswith("set "):
                k, v = parse_set_line(line)
                if k:
                    cur_anomaly[k] = v
            continue

        if line.startswith("set "):
            k, v = parse_set_line(line)
            if k:
                current[k] = v

    return [p for p in policies if p.get("_id")]


def parse_np_global(text: str) -> Dict[str, Any]:
    """Parse 'config system np6' or 'config system np7' for DoS offload settings."""
    cfg: Dict[str, Any] = {}
    for block_name in ("system np7", "system np6", "system npu"):
        result = extract_flat_block(text, block_name)
        if result:
            cfg.update(result)
            cfg["_np_type"] = block_name
            break
    return cfg


def parse_system_resource_limit(text: str) -> Dict[str, Any]:
    return extract_flat_block(text, "system resource-limit")


def parse_system_session(text: str) -> Dict[str, Any]:
    return extract_flat_block(text, "system session-ttl")


def parse_system_global_dos(text: str) -> Dict[str, Any]:
    """Pull DoS-relevant fields from system global."""
    cfg = extract_flat_block(text, "system global")
    return {
        "tcp-halfopen-timer":   nv(cfg.get("tcp-halfopen-timer", "")),
        "tcp-timewait-timer":   nv(cfg.get("tcp-timewait-timer", "")),
        "tcp-option":           nv(cfg.get("tcp-option", "")),
        "snat-hairpin-traffic": nv(cfg.get("snat-hairpin-traffic", "")),
        "anti-replay":          nv(cfg.get("anti-replay", "")),
        "block-session-timer":  nv(cfg.get("block-session-timer", "")),
        "ip-src-check-on-tx":   nv(cfg.get("ip-src-check-on-tx", "")),
        "per-user-bwl":         nv(cfg.get("per-user-bwl", "")),
        "scanunit-count":       nv(cfg.get("scanunit-count", "")),
    }


# ─────────────────────────────────────────────────────────────────────────────
# DoS anomaly reference — expected thresholds per type
# ─────────────────────────────────────────────────────────────────────────────

# (anomaly_name, recommended_max_threshold, description)
ANOMALY_SPECS = {
    "tcp_syn_flood":     (2000,  "TCP SYN Flood"),
    "tcp-syn-flood":     (2000,  "TCP SYN Flood"),
    "tcp_ack_flood":     (2000,  "TCP ACK Flood"),
    "tcp-ack-flood":     (2000,  "TCP ACK Flood"),
    "tcp_synack_flood":  (1000,  "TCP SYN-ACK Flood"),
    "tcp-synack-flood":  (1000,  "TCP SYN-ACK Flood"),
    "udp_flood":         (2000,  "UDP Flood"),
    "udp-flood":         (2000,  "UDP Flood"),
    "icmp_flood":        (250,   "ICMP Flood"),
    "icmp-flood":        (250,   "ICMP Flood"),
    "tcp_port_scan":     (1000,  "TCP Port Scan"),
    "tcp-port-scan":     (1000,  "TCP Port Scan"),
    "udp_scan":          (2000,  "UDP Scan"),
    "udp-scan":          (2000,  "UDP Scan"),
    "ip_src_session":    (5000,  "Source IP Session Limit"),
    "ip-src-session":    (5000,  "Source IP Session Limit"),
    "tcp_src_session":   (5000,  "TCP Source Session Limit"),
    "tcp-src-session":   (5000,  "TCP Source Session Limit"),
    "udp_src_session":   (5000,  "UDP Source Session Limit"),
    "udp-src-session":   (5000,  "UDP Source Session Limit"),
    "icmp_src_session":  (1000,  "ICMP Source Session Limit"),
    "icmp-src-session":  (1000,  "ICMP Source Session Limit"),
    "ip_dst_session":    (10000, "Dest IP Session Limit"),
    "ip-dst-session":    (10000, "Dest IP Session Limit"),
    "ip_land_attack":    (1,     "IP Land Attack"),
    "ip-land":           (1,     "IP Land Attack"),
    "ip_bad_option":     (1,     "IP Bad Option"),
    "ip-bad-option":     (1,     "IP Bad Option"),
    "sctp_flood":        (2000,  "SCTP Flood"),
    "sctp-flood":        (2000,  "SCTP Flood"),
}

# Critical anomalies that MUST be enabled on any WAN-facing DoS policy
CRITICAL_ANOMALIES = {
    "tcp_syn_flood", "tcp-syn-flood",
    "tcp_ack_flood", "tcp-ack-flood",
    "udp_flood",     "udp-flood",
    "icmp_flood",    "icmp-flood",
    "tcp_port_scan", "tcp-port-scan",
    "ip_src_session","ip-src-session",
    "ip_land_attack","ip-land",
    "ip_bad_option", "ip-bad-option",
}


# ─────────────────────────────────────────────────────────────────────────────
# Weakness checks — Anti-DoS
# ─────────────────────────────────────────────────────────────────────────────

def antidos_policy_weaknesses(policies: List[Dict], interfaces: List[Dict]) -> List[str]:
    """Evaluate DoS policies for coverage, anomaly configuration, and action mode."""
    findings = []

    # Build WAN interface list
    wan_intfs = set()
    for intf in interfaces:
        role = nv(intf.get("role", ""))
        name = nv(intf.get("name", intf.get("_id", "")))
        aa   = nv(intf.get("allowaccess", ""))
        typ  = nv(intf.get("type", ""))
        if role == "wan":
            wan_intfs.add(name)
        # Also detect by name heuristics
        name_l = name.lower()
        if any(w in name_l for w in ("wan", "ppp", "vdsl", "adsl", "ftth", "internet", "outside", "untrust")):
            wan_intfs.add(name)

    if not policies:
        findings.append(f(C, "DoS Policies: NO DoS policies configured — FortiGate has zero flood/anomaly protection. "
                            "Any flood attack hits the kernel directly. Configure 'config firewall DoS-policy' "
                            "on all WAN interfaces immediately."))
        return findings

    # Track which WAN interfaces have a DoS policy
    covered_wans: set = set()
    enabled_policies = []

    for p in policies:
        pid    = nv(p.get("_id", ""))
        intf   = nv(p.get("interface", ""))
        status = nv(p.get("status", "enable"))
        srcaddr = nv(p.get("srcaddr", ""))
        dstaddr = nv(p.get("dstaddr", ""))
        anomalies: Dict[str, Any] = p.get("_anomalies", {})

        if status == "disable":
            findings.append(f(H, f"DoS Policy {pid}: policy is DISABLED — no protection active on interface '{intf}'."))
            continue

        if not intf:
            findings.append(f(M, f"DoS Policy {pid}: no interface bound — protection scope is undefined."))
        else:
            if intf in wan_intfs:
                covered_wans.add(intf)
            # Interface not recognized as WAN
            intf_l = intf.lower()
            if any(w in intf_l for w in ("wan", "ppp", "vdsl", "adsl", "ftth", "internet", "outside", "untrust")):
                covered_wans.add(intf)

        enabled_policies.append(p)

        if srcaddr not in ("all", "") and dstaddr not in ("all", ""):
            findings.append(f(I, f"DoS Policy {pid}: both srcaddr and dstaddr scoped — verify coverage is not too narrow."))

        # ── Per-anomaly checks ──
        if not anomalies:
            findings.append(f(H, f"DoS Policy {pid} (intf: {intf}): no anomaly sensors configured — "
                                "policy exists but provides zero protection. Add tcp_syn_flood, udp_flood, etc."))
            continue

        found_critical = set()
        for anom_name, anom in anomalies.items():
            a_status    = nv(anom.get("status", ""))
            a_action    = nv(anom.get("action", ""))
            a_threshold = nv(anom.get("threshold", ""))
            a_log       = nv(anom.get("log", ""))
            spec        = ANOMALY_SPECS.get(anom_name)
            label       = spec[1] if spec else anom_name
            rec_thresh  = spec[0] if spec else None

            if anom_name in CRITICAL_ANOMALIES:
                found_critical.add(anom_name)

            # Status
            if a_status != "enable":
                sev = C if anom_name in CRITICAL_ANOMALIES else M
                findings.append(f(sev, f"DoS Policy {pid} [{label}]: sensor DISABLED — "
                                       f"set 'status enable' in anomaly config."))
                continue  # remaining checks only apply if enabled

            # Action
            if a_action in ("pass", "monitor", ""):
                sev = H if anom_name in CRITICAL_ANOMALIES else M
                findings.append(f(sev, f"DoS Policy {pid} [{label}]: action is '{a_action or 'not set'}' — "
                                       f"change to 'block'. Monitor mode logs but never drops."))

            # Threshold sanity
            if a_threshold and rec_thresh:
                try:
                    tval = int(a_threshold)
                    if tval == 0:
                        findings.append(f(H, f"DoS Policy {pid} [{label}]: threshold is 0 — "
                                             "sensor will never trigger. Set a realistic value."))
                    elif tval > rec_thresh * 10:
                        findings.append(f(M, f"DoS Policy {pid} [{label}]: threshold {tval} is extremely high "
                                             f"(recommended ≤ {rec_thresh}) — floods may exhaust resources before triggering."))
                    elif tval > rec_thresh * 3:
                        findings.append(f(I, f"DoS Policy {pid} [{label}]: threshold {tval} is above "
                                            f"recommended {rec_thresh} — consider tightening."))
                except (ValueError, TypeError):
                    pass

            # Logging
            if a_log != "enable":
                findings.append(f(M, f"DoS Policy {pid} [{label}]: logging disabled — "
                                     "DoS events will not appear in logs or FortiAnalyzer."))

        # Check which critical anomalies are missing entirely
        missing = set()
        for crit in CRITICAL_ANOMALIES:
            canonical = crit.replace("-", "_")
            present = any(
                a.replace("-", "_") == canonical
                for a in anomalies
            )
            if not present:
                missing.add(crit.replace("-", "_"))

        # Deduplicate missing (tcp_syn_flood and tcp-syn-flood are the same)
        deduped_missing = set()
        seen_canonical = set()
        for m in missing:
            can = m.replace("-", "_")
            if can not in seen_canonical:
                seen_canonical.add(can)
                deduped_missing.add(can)

        if deduped_missing:
            missing_list = ", ".join(sorted(deduped_missing))
            findings.append(f(H, f"DoS Policy {pid} (intf: {intf}): critical anomaly sensors missing: "
                                f"{missing_list}. Add these to the anomaly config."))

    # Check WAN interfaces with no DoS policy
    uncovered = wan_intfs - covered_wans
    if uncovered:
        for wan in sorted(uncovered):
            findings.append(f(C, f"DoS Policy: WAN interface '{wan}' has NO DoS policy — "
                                "this interface is completely unprotected from flood attacks. "
                                f"Create a DoS policy with 'set interface {wan}'."))

    if wan_intfs and not covered_wans and enabled_policies:
        findings.append(f(H, "DoS Policy: DoS policies exist but none are bound to detected WAN interfaces. "
                            "Verify interface assignments match your WAN-facing ports."))

    return findings


def antidos_ips_weaknesses(ips_sensors: List[Dict], policies: List[Dict]) -> List[str]:
    """Check IPS profiles for DoS anomaly coverage in security policies."""
    findings = []

    dos_relevant = {
        "tcp_syn_flood", "tcp-syn-flood", "udp_flood", "udp-flood",
        "icmp_flood", "icmp-flood", "tcp_port_scan", "tcp-port-scan",
        "ip_src_session", "ip-src-session", "tcp_ack_flood", "tcp-ack-flood"
    }

    if not ips_sensors:
        findings.append(f(H, "IPS DoS: no IPS sensors configured — no signature-based DoS/anomaly protection."))
        return findings

    # Check which policies have IPS sensors
    policies_with_ips = [p for p in policies if nv(p.get("ips-sensor", ""))]
    policies_no_ips   = [p for p in policies if not nv(p.get("ips-sensor", ""))
                         and nv(p.get("action", "")) == "accept"]

    if policies_no_ips:
        findings.append(f(M, f"IPS DoS: {len(policies_no_ips)} accept policy/policies have no IPS sensor attached — "
                            "DoS signature protection absent on these flows."))

    # Per-sensor: check for DoS-related entries with block action
    for sensor in ips_sensors:
        name = nv(sensor.get("name", sensor.get("_id", "")))
        botnet = nv(sensor.get("scan-botnet-connections", ""))
        block_url = nv(sensor.get("block-malicious-url", ""))

        if botnet in ("", "disable"):
            findings.append(f(H, f"IPS Sensor '{name}': botnet C2 scanning disabled — "
                               "compromised hosts inside the network can communicate outbound freely."))
        elif botnet == "monitor":
            findings.append(f(M, f"IPS Sensor '{name}': botnet scanning in monitor mode — "
                               "C2 connections are logged but not blocked. Change to 'block'."))

        if block_url != "enable":
            findings.append(f(M, f"IPS Sensor '{name}': block-malicious-url disabled — "
                               "known C2/malware URLs not blocked at IPS layer."))

    return findings


def antidos_hardening_weaknesses(
    interfaces: List[Dict],
    local_in:   List[Dict],
    local_in6:  List[Dict],
    global_dos: Dict,
    res_limit:  Dict,
    np_cfg:     Dict,
    policies:   List[Dict],
    part=None,
) -> List[str]:
    """Check related hardening: session limits, NP offload, TCP timers, mgmt plane.

    part None: everything (single-VDOM config). On multi-VDOM configs,
    "global" checks the device-wide settings (TCP timers, resource limits,
    NP offload, management access on WAN interfaces) and "vdom" the
    per-VDOM local-in and accept policies.
    """
    findings = []
    if part == "vdom":
        return _antidos_vdom_weaknesses(local_in, local_in6, policies)

    # ── TCP Session / Timer Settings ──
    tcp_halfopen = nv(global_dos.get("tcp-halfopen-timer", ""))
    tcp_timewait = nv(global_dos.get("tcp-timewait-timer", ""))
    anti_replay  = nv(global_dos.get("anti-replay", ""))
    block_timer  = nv(global_dos.get("block-session-timer", ""))
    ip_src_check = nv(global_dos.get("ip-src-check-on-tx", ""))

    try:
        if int(tcp_halfopen) > 10:
            findings.append(f(M, f"TCP Hardening: tcp-halfopen-timer is {tcp_halfopen}s — "
                                "high values extend SYN flood attack windows. Recommend ≤ 10s. "
                                "CLI: config system global → set tcp-halfopen-timer 10"))
    except (ValueError, TypeError):
        if not tcp_halfopen:
            findings.append(f(I, "TCP Hardening: tcp-halfopen-timer not explicitly set — default may be too permissive."))

    try:
        if int(tcp_timewait) > 1:
            findings.append(f(I, f"TCP Hardening: tcp-timewait-timer is {tcp_timewait}s — "
                                "consider reducing to 1s to free sessions faster under flood. "
                                "CLI: config system global → set tcp-timewait-timer 1"))
    except (ValueError, TypeError):
        pass

    if anti_replay not in ("strict", "enable"):
        findings.append(f(M, "TCP Hardening: anti-replay is not set to 'strict' — "
                            "packet replay attacks possible at the global level. "
                            "CLI: config system global → set anti-replay strict"))

    if ip_src_check != "enable":
        findings.append(f(I, "TCP Hardening: ip-src-check-on-tx not enabled — "
                            "spoofed source IP packets may not be dropped on transmit. "
                            "CLI: config system global → set ip-src-check-on-tx enable"))

    try:
        bt = int(block_timer)
        if bt < 30:
            findings.append(f(I, f"TCP Hardening: block-session-timer is {bt}s — "
                                "blocked sessions re-allowed too quickly. Recommend ≥ 30s."))
    except (ValueError, TypeError):
        pass

    # ── Resource Limits ──
    if not res_limit:
        findings.append(f(M, "Resource Limits: 'config system resource-limit' not configured — "
                            "no per-user or global session count ceilings. Under a flood attack, "
                            "the session table can be exhausted. "
                            "CLI: config system resource-limit → set type ipsec → set max-user-limit 1000"))
    else:
        sess_limit = nv(res_limit.get("max-session-limit", ""))
        if not sess_limit or sess_limit == "0":
            findings.append(f(M, "Resource Limits: max-session-limit not set — "
                                "unlimited sessions allowed per user; DoS amplification risk."))

    # ── NP Hardware DoS Offload ──
    if not np_cfg:
        findings.append(f(I, "NP Offload: no NP7/NP6 DoS offload config detected — "
                            "either this platform has no NP ASIC or offload is unconfigured. "
                            "On NP-capable hardware, DoS offload dramatically reduces CPU impact."))
    else:
        np_type = nv(np_cfg.get("_np_type", "NP"))
        # HPE (Host Protection Engine)
        hpe_policy = nv(np_cfg.get("hpe", "")) or nv(np_cfg.get("host-shortcut-mode", ""))
        fp_anomaly = nv(np_cfg.get("fp-anomaly", ""))
        np_dos_off = nv(np_cfg.get("dos-options", "")) or nv(np_cfg.get("np-queues", ""))

        if not hpe_policy:
            findings.append(f(M, f"NP Offload ({np_type}): HPE (Host Protection Engine) not explicitly configured — "
                                "management-plane traffic destined to FortiGate may not be rate-limited at ASIC level. "
                                f"CLI: config system {np_type.replace('system ','')} → config hpe → set ..."))
        if fp_anomaly in ("", "disable"):
            findings.append(f(M, f"NP Offload ({np_type}): fp-anomaly (fast-path anomaly detection) not enabled — "
                                "NP-offloaded sessions bypass CPU-level DoS anomaly checks without this."))

    # ── WAN Interface Management Access ──
    for intf in interfaces:
        name = nv(intf.get("name", intf.get("_id", "")))
        role = nv(intf.get("role", ""))
        aa   = nv(intf.get("allowaccess", ""))
        aa_parts = aa.split()
        name_l = name.lower()
        is_wan = (role == "wan") or any(
            w in name_l for w in ("wan", "internet", "outside", "untrust", "ppp")
        )
        if is_wan:
            if "https" in aa_parts:
                findings.append(f(H, f"Mgmt Exposure: HTTPS management on WAN interface '{name}' — "
                                    "management plane directly reachable from internet; "
                                    "restrict with local-in-policy or remove from allowaccess. "
                                    f"CLI: config system interface → edit {name} → set allowaccess (remove https)"))
            if "ssh" in aa_parts:
                findings.append(f(H, f"Mgmt Exposure: SSH on WAN interface '{name}' — "
                                    "brute-force target; restrict via local-in-policy to admin IPs only."))
            if "http" in aa_parts:
                findings.append(f(C, f"Mgmt Exposure: HTTP management on WAN interface '{name}' — "
                                    "cleartext management on internet-facing interface is critical risk."))
            if "ping" in aa_parts:
                findings.append(f(M, f"Mgmt Exposure: ICMP/ping enabled on WAN interface '{name}' — "
                                    "aids attacker reconnaissance and is an ICMP flood target. "
                                    f"CLI: config system interface → edit {name} → unset allowaccess ping"))
            if "snmp" in aa_parts:
                findings.append(f(C, f"Mgmt Exposure: SNMP on WAN interface '{name}' — "
                                    "community string exposed to internet; immediate risk."))
            if "telnet" in aa_parts:
                findings.append(f(C, f"Mgmt Exposure: Telnet on WAN interface '{name}' — "
                                    "cleartext, remove immediately."))

    if part is None:
        findings.extend(_antidos_vdom_weaknesses(local_in, local_in6, policies))
    return findings


def _antidos_vdom_weaknesses(local_in, local_in6, policies) -> List[str]:
    findings = []
    # ── Local-in Policies for Management Plane ──
    all_lip = local_in + local_in6
    has_wan_lip = False
    for lip in all_lip:
        intf = nv(lip.get("intf", ""))
        src  = nv(lip.get("srcaddr", ""))
        act  = nv(lip.get("action", ""))
        if intf:
            intf_l = intf.lower()
            if any(w in intf_l for w in ("wan", "outside", "internet", "untrust")):
                has_wan_lip = True
                if src in ("all", "") and act == "accept":
                    findings.append(f(C, f"Local-in: ACCEPT from 'all' on WAN interface '{intf}' — "
                                       "FortiGate management plane is fully exposed. "
                                       "Restrict srcaddr to management IP ranges."))

    if not has_wan_lip:
        findings.append(f(H, "Local-in: no local-in-policies configured on WAN interfaces — "
                            "FortiGate control plane (management, VPN, BGP, etc.) has no explicit "
                            "source restriction. An attacker can target these services directly. "
                            "CLI: config firewall local-in-policy → edit 1 → set intf wan1 "
                            "→ set srcaddr <admin-ip-range> → set action accept"))

    # ── Accept policies with broad source and no rate limiting ──
    broad_accept = 0
    for p in policies:
        if (nv(p.get("action", "")) == "accept" and
                nv(p.get("srcaddr", "")) in ("all", "") and
                not nv(p.get("ips-sensor", ""))):
            broad_accept += 1
    if broad_accept:
        findings.append(f(M, f"Policy Exposure: {broad_accept} accept policy/policies with source 'all' "
                            "and no IPS sensor — these policies have no rate-limiting layer; "
                            "pair with a DoS policy on the same inbound interface."))

    return findings


def antidos_score(all_findings: List[str]) -> Dict[str, Any]:
    """
    Compute a 0–10 DoS protection score.
    Deduct points for severity: CRITICAL=-3, HIGH=-1.5, MEDIUM=-0.5, INFO=-0.1
    Cap deductions per category to avoid double-counting.
    """
    counts = {C: 0, H: 0, M: 0, I: 0}
    for fn in all_findings:
        for sev in (C, H, M, I):
            if fn.startswith(sev + ":"):
                counts[sev] += 1

    deduction = (
        min(counts[C] * 3.0, 6.0) +
        min(counts[H] * 1.5, 4.5) +
        min(counts[M] * 0.5, 2.0) +
        min(counts[I] * 0.1, 0.5)
    )
    score = max(0.0, round(10.0 - deduction, 1))

    if score >= 8:
        grade = "STRONG"
    elif score >= 6:
        grade = "ACCEPTABLE"
    elif score >= 4:
        grade = "WEAK"
    elif score >= 2:
        grade = "POOR"
    else:
        grade = "CRITICAL — NO EFFECTIVE DoS PROTECTION"

    return {"score": score, "grade": grade, "counts": counts}


# ─────────────────────────────────────────────────────────────────────────────
# Report generator — Anti-DoS
# ─────────────────────────────────────────────────────────────────────────────

def generate_antidos_report(
    dos_policies:  List[Dict],
    ips_sensors:   List[Dict],
    interfaces:    List[Dict],
    local_in:      List[Dict],
    local_in6:     List[Dict],
    fw_policies:   List[Dict],
    global_dos:    Dict,
    res_limit:     Dict,
    np_cfg:        Dict,
    out_path:      Path,
):
    W = 80

    # Run all checks
    f1 = antidos_policy_weaknesses(dos_policies, interfaces)
    f2 = antidos_ips_weaknesses(ips_sensors, fw_policies)
    f3 = antidos_hardening_weaknesses(
        interfaces, local_in, local_in6,
        global_dos, res_limit, np_cfg, fw_policies
    )
    all_findings = f1 + f2 + f3
    assessment   = antidos_score(all_findings)

    lines = []

    # ── Header ──
    lines.append("=" * W)
    lines.append(" ANTI-DoS / DoS PROTECTION AUDIT ".center(W, "="))
    lines.append("=" * W)
    lines.append(f"  Overall DoS Protection Score : {assessment['score']} / 10  "
                 f"— {assessment['grade']}")
    lines.append(f"  CRITICAL: {assessment['counts'][C]}   "
                 f"HIGH: {assessment['counts'][H]}   "
                 f"MEDIUM: {assessment['counts'][M]}   "
                 f"INFO: {assessment['counts'][I]}")
    lines.append("=" * W)
    lines.append("")

    # ── Score interpretation bar ──
    filled = int(assessment['score'])
    bar = "█" * filled + "░" * (10 - filled)
    lines.append(f"  [{bar}] {assessment['score']}/10")
    lines.append("")

    # ── Section 1: DoS Policy Configuration ──
    lines.append("─" * W)
    lines.append("  1. DoS POLICY CONFIGURATION")
    lines.append("─" * W)
    lines.append(f"  DoS policies found: {len(dos_policies)}")
    lines.append("")

    if dos_policies:
        for p in dos_policies:
            pid       = nv(p.get("_id", ""))
            intf      = nv(p.get("interface", ""))
            status    = nv(p.get("status", "enable"))
            srcaddr   = nv(p.get("srcaddr", "all"))
            dstaddr   = nv(p.get("dstaddr", "all"))
            anomalies = p.get("_anomalies", {})

            lines.append(f"  Policy #{pid}  Interface: {intf or '(none)'}  "
                         f"Status: {status}  Src: {srcaddr}  Dst: {dstaddr}")
            lines.append(f"  Anomaly sensors configured: {len(anomalies)}")

            if anomalies:
                lines.append("")
                lines.append(f"  {'Sensor':<26} {'Status':<10} {'Action':<10} {'Threshold':<12} {'Log':<8} {'Assessment'}")
                lines.append(f"  {'─'*26} {'─'*10} {'─'*10} {'─'*12} {'─'*8} {'─'*20}")
                for anom_name, anom in sorted(anomalies.items()):
                    a_status    = nv(anom.get("status", "?"))
                    a_action    = nv(anom.get("action", "?"))
                    a_threshold = nv(anom.get("threshold", "?"))
                    a_log       = nv(anom.get("log", "?"))
                    spec        = ANOMALY_SPECS.get(anom_name)
                    rec         = spec[0] if spec else "?"

                    # Per-sensor assessment
                    if a_status != "enable":
                        assess = "⚠ DISABLED"
                    elif a_action in ("pass", "monitor", ""):
                        assess = "⚠ NOT BLOCKING"
                    elif a_action == "block":
                        try:
                            if int(a_threshold) == 0:
                                assess = "⚠ THRESHOLD=0"
                            elif int(a_threshold) > (rec if isinstance(rec, int) else 9999) * 10:
                                assess = "⚠ THRESH TOO HIGH"
                            else:
                                assess = "✓ OK"
                        except (ValueError, TypeError):
                            assess = "✓ OK"
                    else:
                        assess = f"action:{a_action}"

                    lines.append(f"  {anom_name:<26} {a_status:<10} {a_action:<10} "
                                 f"{a_threshold:<12} {a_log:<8} {assess}")
            lines.append("")

    # Findings for section 1
    if f1:
        lines.append("  Findings:")
        for fn in f1:
            sev  = fn.split(":")[0]
            body = ":".join(fn.split(":")[1:]).strip()
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "INFO": "🔵"}.get(sev, "  ")
            lines.append(f"  {icon} [{sev}] {body}")
    else:
        lines.append("  ✅ No findings in DoS policy configuration.")
    lines.append("")

    # ── Section 2: IPS DoS Anomaly Protection ──
    lines.append("─" * W)
    lines.append("  2. IPS DoS ANOMALY PROTECTION")
    lines.append("─" * W)
    lines.append(f"  IPS sensors found: {len(ips_sensors)}")
    fw_with_ips = sum(1 for p in fw_policies
                      if nv(p.get("ips-sensor", "")) and nv(p.get("action", "")) == "accept")
    fw_total_accept = sum(1 for p in fw_policies if nv(p.get("action", "")) == "accept")
    lines.append(f"  Accept policies with IPS: {fw_with_ips} / {fw_total_accept}")
    lines.append("")

    if f2:
        lines.append("  Findings:")
        for fn in f2:
            sev  = fn.split(":")[0]
            body = ":".join(fn.split(":")[1:]).strip()
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "INFO": "🔵"}.get(sev, "  ")
            lines.append(f"  {icon} [{sev}] {body}")
    else:
        lines.append("  ✅ No findings in IPS DoS anomaly protection.")
    lines.append("")

    # ── Section 3: Related Hardening ──
    lines.append("─" * W)
    lines.append("  3. RELATED HARDENING")
    lines.append("─" * W)

    # Current config summary
    rows_hard = [
        ("tcp-halfopen-timer",   nv(global_dos.get("tcp-halfopen-timer", "(default)"))),
        ("tcp-timewait-timer",   nv(global_dos.get("tcp-timewait-timer", "(default)"))),
        ("anti-replay",          nv(global_dos.get("anti-replay", "(default)"))),
        ("block-session-timer",  nv(global_dos.get("block-session-timer", "(default)"))),
        ("ip-src-check-on-tx",   nv(global_dos.get("ip-src-check-on-tx", "(default)"))),
        ("resource-limit config",str(bool(res_limit))),
        ("NP DoS offload",       nv(np_cfg.get("_np_type", "not detected"))),
        ("Local-in policies",    str(len(local_in + local_in6))),
    ]
    lines.append(ascii_table(rows_hard, "Current DoS-Related Settings"))
    lines.append("")

    if f3:
        lines.append("  Findings:")
        for fn in f3:
            sev  = fn.split(":")[0]
            body = ":".join(fn.split(":")[1:]).strip()
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "INFO": "🔵"}.get(sev, "  ")
            lines.append(f"  {icon} [{sev}] {body}")
    else:
        lines.append("  ✅ No findings in related hardening.")
    lines.append("")

    # ── Section 4: Overall Assessment ──
    lines.append("─" * W)
    lines.append("  4. OVERALL ASSESSMENT & RECOMMENDATIONS")
    lines.append("─" * W)
    lines.append("")

    criticals = [fn for fn in all_findings if fn.startswith("CRITICAL:")]
    highs     = [fn for fn in all_findings if fn.startswith("HIGH:")]

    if criticals:
        lines.append("  🔴 CRITICAL ISSUES (fix immediately):")
        for fn in criticals:
            lines.append(f"    • {':'.join(fn.split(':')[1:]).strip()}")
        lines.append("")

    if highs:
        lines.append("  🟠 HIGH RISK ISSUES:")
        for fn in highs:
            lines.append(f"    • {':'.join(fn.split(':')[1:]).strip()}")
        lines.append("")

    # Recommendation summary with CLI examples
    lines.append("  📋 RECOMMENDATIONS:")
    lines.append("")

    recs = [
        ("1. Create DoS policies on ALL WAN interfaces",
         "config firewall DoS-policy\n"
         "    edit 1\n"
         "        set interface wan1\n"
         "        set srcaddr all\n"
         "        set dstaddr all\n"
         "        set status enable\n"
         "        config anomaly\n"
         "            edit tcp_syn_flood\n"
         "                set status enable\n"
         "                set log enable\n"
         "                set action block\n"
         "                set threshold 2000\n"
         "            next\n"
         "            edit udp_flood\n"
         "                set status enable\n"
         "                set log enable\n"
         "                set action block\n"
         "                set threshold 2000\n"
         "            next\n"
         "            edit icmp_flood\n"
         "                set status enable\n"
         "                set log enable\n"
         "                set action block\n"
         "                set threshold 250\n"
         "            next\n"
         "            edit ip_src_session\n"
         "                set status enable\n"
         "                set log enable\n"
         "                set action block\n"
         "                set threshold 5000\n"
         "            next\n"
         "            edit tcp_port_scan\n"
         "                set status enable\n"
         "                set log enable\n"
         "                set action block\n"
         "                set threshold 1000\n"
         "            next\n"
         "            edit ip_land_attack\n"
         "                set status enable\n"
         "                set log enable\n"
         "                set action block\n"
         "                set threshold 1\n"
         "            next\n"
         "            edit ip_bad_option\n"
         "                set status enable\n"
         "                set log enable\n"
         "                set action block\n"
         "                set threshold 1\n"
         "            next\n"
         "        end\n"
         "    next\n"
         "end"),
        ("2. Harden TCP timers",
         "config system global\n"
         "    set tcp-halfopen-timer 10\n"
         "    set tcp-timewait-timer 1\n"
         "    set anti-replay strict\n"
         "    set block-session-timer 30\n"
         "    set ip-src-check-on-tx enable\n"
         "end"),
        ("3. Restrict management access with local-in-policy",
         "config firewall local-in-policy\n"
         "    edit 1\n"
         "        set intf wan1\n"
         "        set srcaddr <admin-mgmt-subnet>\n"
         "        set dstaddr all\n"
         "        set service HTTPS SSH\n"
         "        set action accept\n"
         "        set schedule always\n"
         "    next\n"
         "    edit 2\n"
         "        set intf wan1\n"
         "        set srcaddr all\n"
         "        set dstaddr all\n"
         "        set service ALL\n"
         "        set action deny\n"
         "        set schedule always\n"
         "    next\n"
         "end"),
        ("4. Configure NP hardware DoS offload (NP6/NP7 platforms)",
         "config system np7\n"
         "    config hpe\n"
         "        set enable-shaper enable\n"
         "        set tcpsyn-max 10000\n"
         "        set udp-max 10000\n"
         "        set icmp-max 1000\n"
         "        set sctp-max 10000\n"
         "    end\n"
         "    set fp-anomaly enable\n"
         "end"),
    ]

    for title, cli in recs:
        lines.append(f"  ▸ {title}")
        for cli_line in cli.splitlines():
            lines.append(f"      {cli_line}")
        lines.append("")

    # ── Footer score ──
    lines.append("=" * W)
    lines.append(f"  DoS Protection Score: {assessment['score']}/10  — {assessment['grade']}")
    lines.append("=" * W)

    out_path.write_text("\n".join(lines), encoding="utf-8")


# Used inside functions only; imported last so modules can refer to each other.
from ..core import C, H, I, M, extract_flat_block, f, nv, parse_set_line  # noqa: E402,F401
from ..reports.text import ascii_table  # noqa: E402,F401
