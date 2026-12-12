"""Text reports and the run summary.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

# ─────────────────────────────────────────────────────────────────────────────
# Scoring
# ─────────────────────────────────────────────────────────────────────────────

def compute_summary(all_findings: Dict[str, List[str]]) -> Dict[str, Any]:
    counts = {C: 0, H: 0, M: 0, I: 0}
    by_section = {}
    for section, finds in all_findings.items():
        sc = {C: 0, H: 0, M: 0, I: 0}
        for fn in finds:
            for sev in (C, H, M, I):
                if fn.startswith(sev + ":"):
                    counts[sev] += 1
                    sc[sev] += 1
        by_section[section] = sc

    total = sum(counts.values())
    score = counts[C]*10 + counts[H]*5 + counts[M]*2 + counts[I]*0.5

    if counts[C] > 0 or score >= 50:
        risk = "CRITICAL"
    elif score >= 25:
        risk = "HIGH"
    elif score >= 10:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return {"counts": counts, "total": total, "score": round(score, 1),
            "risk": risk, "by_section": by_section}


# ─────────────────────────────────────────────────────────────────────────────
# ASCII table helper
# ─────────────────────────────────────────────────────────────────────────────

def ascii_table(rows: List[tuple], title: str = None) -> str:
    col1 = max((len(str(k)) for k, _ in rows), default=18)
    col2 = max((len(str(v)) for _, v in rows), default=30)
    col1, col2 = max(col1, 22), max(col2, 32)
    width = col1 + col2 + 7
    top = "+" + "-" * (width - 2) + "+"
    lines = [top]
    if title:
        lines += ["| " + title[:width-4].center(width-4) + " |", top]
    for k, v in rows:
        lines.append(f"| {str(k).ljust(col1)} | {str(v).ljust(col2)} |")
    lines.append(top)
    return "\n".join(lines)


def findings_block(finds: List[str]) -> str:
    if not finds:
        return "Findings:\n  - None detected.\n"
    lines = ["Findings:"]
    for fn in finds:
        lines.append(f"  [{fn.split(':')[0]}] {':'.join(fn.split(':')[1:]).strip()}")
    return "\n".join(lines)


def write_report(path: Path, title: str, sections: List[tuple]):
    """sections = list of (heading, content_str)"""
    lines = [title, "=" * 80, ""]
    for heading, content in sections:
        lines += [f"{'─'*3} {heading} {'─'*(74-len(heading))}", content, ""]
    path.write_text("\n".join(lines), encoding="utf-8")


# ─────────────────────────────────────────────────────────────────────────────
# Report generators
# ─────────────────────────────────────────────────────────────────────────────

def generate_policy_report(policies, policies6, out_path):
    sections = []
    all_policies = [(p, "IPv4") for p in policies] + [(p, "IPv6") for p in policies6]
    header = f"Total policies: IPv4={len(policies)}, IPv6={len(policies6)}"
    sections.append(("Overview", header))

    for p, ver in all_policies:
        pid  = nv(p.get("policyid", p.get("_id", "")))
        name = nv(p.get("name", ""))
        rows = [
            ("Policy ID",       nv(p.get("policyid", p.get("_id","")))),
            ("Name",            nv(p.get("name",""))),
            ("Version",         ver),
            ("Status",          nv(p.get("status","enable"))),
            ("Action",          nv(p.get("action",""))),
            ("Src Interface",   nv(p.get("srcintf",""))),
            ("Dst Interface",   nv(p.get("dstintf",""))),
            ("Src Address",     nv(p.get("srcaddr", nv(p.get("srcaddr6",""))))),
            ("Dst Address",     nv(p.get("dstaddr", nv(p.get("dstaddr6",""))))),
            ("Service",         nv(p.get("service",""))),
            ("Schedule",        nv(p.get("schedule",""))),
            ("NAT",             nv(p.get("nat",""))),
            ("Anti-Replay",     nv(p.get("anti-replay","enable"))),
            ("Inspection Mode", nv(p.get("inspection-mode","flow"))),
            ("UTM Status",      nv(p.get("utm-status",""))),
            ("IPS Sensor",      nv(p.get("ips-sensor",""))),
            ("AV Profile",      nv(p.get("av-profile",""))),
            ("Web Filter",      nv(p.get("webfilter-profile",""))),
            ("DNS Filter",      nv(p.get("dnsfilter-profile",""))),
            ("App Control",     nv(p.get("application-list",""))),
            ("SSL/SSH Profile", nv(p.get("ssl-ssh-profile",""))),
            ("DLP Profile",     nv(p.get("dlp-profile", nv(p.get("dlp-sensor",""))))),
            ("CASB Profile",    nv(p.get("casb-profile",""))),
            ("WAF Profile",     nv(p.get("waf-profile",""))),
            ("Email Filter",    nv(p.get("emailfilter-profile",""))),
            ("File Filter",     nv(p.get("file-filter-profile",""))),
            ("Virtual Patch",   nv(p.get("virtual-patch-profile",""))),
            ("LLM Profile",     nv(p.get("llm-profile",""))),
            ("SSH Filter",      nv(p.get("ssh-filter-profile",""))),
            ("Log Traffic",     nv(p.get("logtraffic",""))),
            ("Log Start",       nv(p.get("logtraffic-start",""))),
            ("Log HTTP Txn",    nv(p.get("log-http-transaction",""))),
            ("Policy Expiry",   nv(p.get("policy-expiry",""))),
            ("ZTNA Status",     nv(p.get("ztna-status",""))),
            ("Reputation Min",  nv(p.get("reputation-minimum",""))),
            ("Comments",        nv(p.get("comments",""))),
        ]
        w = fw_policy_weaknesses(p)
        content = ascii_table(rows) + "\n" + findings_block(w)
        sections.append((f"Policy {pid}: {name} ({ver})", content))

    write_report(out_path, "FortiGate Firewall Policy Security Audit", sections)


def generate_ssl_report(profiles, out_path):
    sections = [("Overview", f"Profiles found: {len(profiles)}")]
    for p in profiles:
        name = nv(p.get("name", p.get("_id","")))
        has_sub = any(k.startswith("https.") or k.startswith("ftps.") for k in p)
        fmt = "FortiOS 7/8 per-protocol" if has_sub else "FortiOS 6.x flat"
        rows = [("Profile Name", name), ("Config Format", fmt),
                ("CA Name", nv(p.get("caname",""))),
                ("Anomaly Log", nv(p.get("ssl-anomalies-log", nv(p.get("log-ssl-anomalies",""))))),
                ("Block Blacklisted", nv(p.get("block-blacklisted-certificates",""))),
                ("ECH Handling", nv(p.get("encrypted-client-hello",""))),
                ("Comments", nv(p.get("comments","")))]
        if not has_sub:
            rows += [("Inspection Method", nv(p.get("inspection-method",""))),
                     ("SNI Check", nv(p.get("sni-check",""))),
                     ("Untrusted Cert", nv(p.get("untrusted-cert",""))),
                     ("Expired Cert", nv(p.get("expired-cert",""))),
                     ("Invalid Cert", nv(p.get("invalid-cert",""))),
                     ("Min TLS Version", nv(p.get("min-allowed-ssl-version","")))]
        else:
            for proto in ("https", "ftps", "imaps", "pop3s", "smtps", "ssh"):
                rows += [(f"{proto.upper()} status", nv(p.get(f"{proto}.status",""))),
                         (f"{proto.upper()} min-TLS", nv(p.get(f"{proto}.min-allowed-ssl-version",""))),
                         (f"{proto.upper()} untrusted", nv(p.get(f"{proto}.untrusted-server-cert","")))]
        w = ssl_profile_weaknesses(p)
        content = ascii_table(rows) + "\n" + findings_block(w)
        sections.append((f"SSL/SSH Profile: {name}", content))
    write_report(out_path, "FortiGate SSL/SSH Inspection Profile Audit", sections)


def generate_av_report(profiles, out_path):
    sections = [("Overview", f"Profiles found: {len(profiles)}")]
    for p in profiles:
        name = nv(p.get("name", p.get("_id","")))
        has_sub = any("." in k and not k.startswith("_") for k in p)
        rows = [("Profile Name", name),
                ("Feature Set", nv(p.get("feature-set","flow"))),
                ("Config Format", "FortiOS 8.0 sub-block" if has_sub else "FortiOS 6.x flat"),
                ("AV Virus Log", nv(p.get("av-virus-log","enable"))),
                ("Extended Log", nv(p.get("extended-log","disable"))),
                ("FortiSandbox Mode", nv(p.get("fortisandbox-mode",""))),
                ("FortiSandbox Error Action", nv(p.get("fortisandbox-error-action",""))),
                ("Outbreak Prevention Archive Scan", nv(p.get("outbreak-prevention-archive-scan","enable"))),
                ("EMS Threat Feed", nv(p.get("ems-threat-feed","disable"))),
                ("Mobile Malware DB", nv(p.get("mobile-malware-db","enable"))),
                ("Analytics DB", nv(p.get("analytics-db","disable"))),
                ("CDR Office Macro", nv(p.get("content-disarm.office-macro",""))),
                ("CDR PDF JavaScript", nv(p.get("content-disarm.pdf-javacode",""))),
                ("CDR Error Action", nv(p.get("content-disarm.error-action",""))),
                ("HTTP av-scan", nv(p.get("http.av-scan", nv(p.get("http",""))))),
                ("HTTP Outbreak Prevention", nv(p.get("http.outbreak-prevention",""))),
                ("HTTP FortiSandbox", nv(p.get("http.fortisandbox",""))),
                ("HTTP Quarantine", nv(p.get("http.quarantine",""))),
                ("HTTP Malware Stream", nv(p.get("http.malware-stream",""))),
                ("SMTP av-scan", nv(p.get("smtp.av-scan", nv(p.get("smtp",""))))),
                ("CIFS av-scan", nv(p.get("cifs.av-scan", nv(p.get("cifs",""))))),
                ("SSH av-scan", nv(p.get("ssh.av-scan",""))),
                ("WebSocket av-scan", nv(p.get("websocket.av-scan","")))]
        w = av_profile_weaknesses(p)
        content = ascii_table(rows) + "\n" + findings_block(w)
        sections.append((f"AV Profile: {name}", content))
    write_report(out_path, "FortiGate AntiVirus Profile Audit (FortiOS 8.0)", sections)


def generate_utm_profiles_report(ips_s, wf_p, app_p, dns_p, waf_p, email_p,
                                  video_p, file_p, vpatch_p, sctp_p, ssh_f_p, llm_p, out_path):
    sections = []

    def add_profiles(label, profiles, weakness_fn):
        sections.append((f"{label} Overview", f"Profiles: {len(profiles)}"))
        for p in profiles:
            name = nv(p.get("name", p.get("_id","")))
            w = weakness_fn(p)
            content = findings_block(w)
            sections.append((f"{label}: {name}", content))

    add_profiles("IPS Sensor",     ips_s,    ips_sensor_weaknesses)
    add_profiles("Web Filter",     wf_p,     wf_profile_weaknesses)
    add_profiles("App Control",    app_p,    app_profile_weaknesses)
    add_profiles("DNS Filter",     dns_p,    dns_profile_weaknesses)
    add_profiles("WAF Profile",    waf_p,    waf_profile_weaknesses)
    add_profiles("Email Filter",   email_p,  email_profile_weaknesses)
    add_profiles("Video Filter",   video_p,  video_profile_weaknesses)
    add_profiles("File Filter",    file_p,   file_filter_weaknesses)
    add_profiles("Virtual Patch",  vpatch_p, virtual_patch_weaknesses)
    add_profiles("LLM Profile",    llm_p,    llm_profile_weaknesses)

    write_report(out_path, "FortiGate UTM Profile Security Audit", sections)


def generate_vpn_report(phase1, phase2, out_path):
    sections = [("Overview", f"Phase1 tunnels: {len(phase1)}  Phase2 SAs: {len(phase2)}")]
    for p in phase1:
        name = nv(p.get("name", p.get("_id","")))
        rows = [("Tunnel Name",    name),
                ("IKE Version",    nv(p.get("ike-version",""))),
                ("Mode",           nv(p.get("mode",""))),
                ("Auth Method",    nv(p.get("authmethod",""))),
                ("Proposal",       nv(p.get("proposal",""))),
                ("DH Groups",      nv(p.get("dhgrp",""))),
                ("DPD",            nv(p.get("dpd",""))),
                ("Rekey",          nv(p.get("rekey",""))),
                ("Key Lifetime",   nv(p.get("keylifetime",""))),
                ("NAT Traversal",  nv(p.get("nattraversal","")))]
        w = vpn_phase1_weaknesses(p)
        sections.append((f"Phase1: {name}", ascii_table(rows) + "\n" + findings_block(w)))

    for p in phase2:
        name = nv(p.get("name", p.get("_id","")))
        rows = [("SA Name",      name),
                ("Phase1",       nv(p.get("phase1name",""))),
                ("Proposal",     nv(p.get("proposal",""))),
                ("PFS",          nv(p.get("pfs",""))),
                ("DH Group",     nv(p.get("dhgrp",""))),
                ("Key Lifetime", nv(p.get("keylifetime-seconds",""))),
                ("Anti-Replay",  nv(p.get("replay","")))]
        w = vpn_phase2_weaknesses(p)
        sections.append((f"Phase2: {name}", ascii_table(rows) + "\n" + findings_block(w)))

    write_report(out_path, "FortiGate IPsec VPN Security Audit", sections)


def generate_sslvpn_report(cfg, portals, out_path):
    rows = [("Status",              nv(cfg.get("status",""))),
            ("Port",                nv(cfg.get("port",""))),
            ("Server Certificate",  nv(cfg.get("servercert",""))),
            ("TLS 1.0",             nv(cfg.get("tlsv1-0",""))),
            ("TLS 1.1",             nv(cfg.get("tlsv1-1",""))),
            ("TLS 1.2",             nv(cfg.get("tlsv1-2",""))),
            ("Login Attempt Limit", nv(cfg.get("login-attempt-limit",""))),
            ("Login Block Time",    nv(cfg.get("login-block-time",""))),
            ("Idle Timeout",        nv(cfg.get("idle-timeout",""))),
            ("Auth Timeout",        nv(cfg.get("auth-timeout",""))),
            ("Client Certificate",  nv(cfg.get("client-cert",""))),
            ("Source Address",      nv(cfg.get("source-address",""))),
            ("DTLS Tunnel",         nv(cfg.get("dtls-tunnel","")))]
    sections = [("SSL-VPN Global Settings",
                 ascii_table(rows) + "\n" + findings_block(ssl_vpn_weaknesses(cfg)))]

    for p in portals:
        name = nv(p.get("name", p.get("_id","")))
        rows_p = [("Portal Name",      name),
                  ("Split Tunneling",  nv(p.get("split-tunneling",""))),
                  ("FTP Proxy",        nv(p.get("ftp-proxy",""))),
                  ("SMB Proxy",        nv(p.get("smb-proxy",""))),
                  ("OS Check",         nv(p.get("os-check",""))),
                  ("Limit User Logins",nv(p.get("limit-user-logins","")))]
        w = ssl_vpn_portal_weaknesses(p)
        sections.append((f"Portal: {name}", ascii_table(rows_p) + "\n" + findings_block(w)))

    write_report(out_path, "FortiGate SSL-VPN Security Audit", sections)


def generate_ha_report(ha_cfg, out_path):
    rows = [("Mode",              nv(ha_cfg.get("mode",""))),
            ("Password",          "***" if ha_cfg.get("password") else "(not set)"),
            ("HB Device",         nv(ha_cfg.get("hbdev",""))),
            ("HB Encryption",     nv(ha_cfg.get("hb-encryption",""))),
            ("HB Interval",       nv(ha_cfg.get("hb-interval",""))),
            ("Monitor Interfaces",nv(ha_cfg.get("monitor",""))),
            ("Config Sync",       nv(ha_cfg.get("sync-config",""))),
            ("Session Pickup",    nv(ha_cfg.get("session-pickup",""))),
            ("Mgmt Interface",    nv(ha_cfg.get("ha-mgmt-status","")))]
    sections = [("HA Configuration",
                 ascii_table(rows) + "\n" + findings_block(ha_weaknesses(ha_cfg)))]
    write_report(out_path, "FortiGate High Availability Audit", sections)


def generate_system_report(admins, interfaces, global_cfg, pw_policy_cfg, ssh_cfg,
                            ntp_cfg, local_in, local_in6, snmp_info, snmp_comm,
                            snmp_users, dns_cfg, csf_cfg, fips_cfg, ike_cfg,
                            fg_cfg, out_path):
    sections = []

    admin_content = f"Accounts found: {len(admins)}\n"
    for a in admins:
        name = nv(a.get("name", a.get("_id","")))
        rows = [("Admin Name",   name),
                ("Accprofile",   nv(a.get("accprofile",""))),
                ("Two-Factor",   nv(a.get("two-factor",""))),
                ("Wildcard",     nv(a.get("wildcard",""))),
                ("Force PW Chg",nv(a.get("force-password-change","")))]
        for n in range(1, 6):
            rows.append((f"Trusthost{n}", nv(a.get(f"trusthost{n}",""))))
        admin_content += ascii_table(rows) + "\n" + findings_block(admin_weaknesses(a)) + "\n"
    sections.append(("Administrator Accounts", admin_content))

    intf_content = f"Interfaces found: {len(interfaces)}\n"
    for intf in interfaces:
        name = nv(intf.get("name", intf.get("_id","")))
        rows = [("Name",        name),
                ("IP/Mask",     nv(intf.get("ip",""))),
                ("Role",        nv(intf.get("role",""))),
                ("Type",        nv(intf.get("type",""))),
                ("Allowaccess", nv(intf.get("allowaccess",""))),
                ("Description", nv(intf.get("description",""))),
                ("Proxy ARP",   nv(intf.get("proxy-arp","")))]
        intf_content += ascii_table(rows) + "\n" + findings_block(interface_weaknesses(intf)) + "\n"
    sections.append(("Network Interfaces", intf_content))

    rows = [("Hostname",          nv(global_cfg.get("hostname",""))),
            ("Strong Crypto",     nv(global_cfg.get("strong-crypto",""))),
            ("Static Key Ciphers",nv(global_cfg.get("ssl-static-key-ciphers",""))),
            ("DH Params",         nv(global_cfg.get("dh-params",""))),
            ("Admin Timeout",     nv(global_cfg.get("admintimeout",""))),
            ("Lockout Threshold", nv(global_cfg.get("admin-lockout-threshold",""))),
            ("Lockout Duration",  nv(global_cfg.get("admin-lockout-duration",""))),
            ("Pre-Login Banner",  nv(global_cfg.get("pre-login-banner",""))),
            ("Post-Login Banner", nv(global_cfg.get("post-login-banner",""))),
            ("HTTPS Redirect",    nv(global_cfg.get("admin-https-redirect",""))),
            ("GUI Certificate",   nv(global_cfg.get("admin-server-cert",""))),
            ("Password Policy",   nv(global_cfg.get("admin-password-policy",""))),
            ("Revision Backup",   nv(global_cfg.get("revision-image-auto-backup",""))),
            ("REST API Admin",    nv(global_cfg.get("admin-rest-api",""))),
            ("Unnamed Policy GUI",nv(global_cfg.get("gui-allow-unnamed-policy","")))]
    sections.append(("Global Hardening",
                     ascii_table(rows) + "\n" + findings_block(global_hardening_weaknesses(global_cfg))))

    rows = [("Status",        nv(pw_policy_cfg.get("status",""))),
            ("Min Length",    nv(pw_policy_cfg.get("min-length",""))),
            ("Must Contain",  nv(pw_policy_cfg.get("must-contain",""))),
            ("Expire Status", nv(pw_policy_cfg.get("expire-status",""))),
            ("Expire Days",   nv(pw_policy_cfg.get("expire-day",""))),
            ("Reuse Password",nv(pw_policy_cfg.get("reuse-password","")))]
    sections.append(("Password Policy",
                     ascii_table(rows) + "\n" + findings_block(password_policy_weaknesses(pw_policy_cfg))))

    rows = [("Encryption Algos", nv(ssh_cfg.get("encryption",""))),
            ("MAC Algos",        nv(ssh_cfg.get("integrity",""))),
            ("Key Exchange",     nv(ssh_cfg.get("kex",""))),
            ("Host Key Algo",    nv(ssh_cfg.get("host-key-algorithm","")))]
    sections.append(("SSH Configuration Hardening",
                     ascii_table(rows) + "\n" + findings_block(ssh_config_weaknesses(ssh_cfg))))

    snmp_content = ascii_table([
        ("SNMP Status",     nv(snmp_info.get("status",""))),
        ("Description",     nv(snmp_info.get("description",""))),
        ("Contact",         nv(snmp_info.get("contact-info",""))),
        ("Location",        nv(snmp_info.get("location",""))),
        ("Communities",     str(len(snmp_comm))),
        ("SNMPv3 Users",    str(len(snmp_users))),
    ]) + "\n" + findings_block(snmp_sysinfo_weaknesses(snmp_info))
    for c in snmp_comm:
        snmp_content += f"\n  Community: {nv(c.get('name',c.get('_id','')))}\n"
        snmp_content += findings_block(snmp_community_weaknesses(c))
    for u in snmp_users:
        snmp_content += f"\n  SNMPv3 User: {nv(u.get('name',u.get('_id','')))}\n"
        snmp_content += findings_block(snmp_user_weaknesses(u))
    sections.append(("SNMP Hardening", snmp_content))

    rows = [("NTP Sync",    nv(ntp_cfg.get("ntpsync",""))),
            ("Type",        nv(ntp_cfg.get("type",""))),
            ("Sync Interval",nv(ntp_cfg.get("syncinterval",""))),
            ("Source IP",   nv(ntp_cfg.get("source-ip",""))),
            ("Server Mode", nv(ntp_cfg.get("server-mode",""))),
            ("Auth",        nv(ntp_cfg.get("authentication",""))),
            ("NTPv3",       nv(ntp_cfg.get("ntpv3",""))),
            ("Servers",     str(len(ntp_cfg.get("servers",[]))))]
    sections.append(("NTP Configuration",
                     ascii_table(rows) + "\n" + findings_block(ntp_weaknesses(ntp_cfg))))

    lip_content = f"IPv4 local-in: {len(local_in)}   IPv6 local-in: {len(local_in6)}\n"
    for lip in local_in + local_in6:
        rows = [("Interface", nv(lip.get("intf",""))),
                ("Src Addr",  nv(lip.get("srcaddr",""))),
                ("Dst Addr",  nv(lip.get("dstaddr",""))),
                ("Service",   nv(lip.get("service",""))),
                ("Action",    nv(lip.get("action","")))]
        lip_content += ascii_table(rows) + "\n" + findings_block(local_in_weaknesses(lip)) + "\n"
    sections.append(("Local-in Policies (Management Plane Control)", lip_content))

    rows = [("Primary DNS",   nv(dns_cfg.get("primary",""))),
            ("Secondary DNS", nv(dns_cfg.get("secondary",""))),
            ("DNSSEC",        nv(dns_cfg.get("dnssec-validation",""))),
            ("DNS-over-TLS",  nv(dns_cfg.get("dns-over-tls",nv(dns_cfg.get("protocol","")))))]
    sections.append(("System DNS Security",
                     ascii_table(rows) + "\n" + findings_block(dns_system_weaknesses(dns_cfg))))

    rows = [("IKEv1 Disable",   nv(ike_cfg.get("ikev1-disable",""))),
            ("Aggressive Mode",  nv(ike_cfg.get("ike1-aggressive-mode-disable",""))),
            ("DH Groups",        nv(ike_cfg.get("dh-group",""))),
            ("Hash Algorithm",   nv(ike_cfg.get("hash-algorithm","")))]
    sections.append(("IKE Global Settings (VPN Hardening)",
                     ascii_table(rows) + "\n" + findings_block(ike_global_weaknesses(ike_cfg))))

    rows = [("Status",            nv(csf_cfg.get("status",""))),
            ("Group Password",    "***" if csf_cfg.get("group-password") else "(not set)"),
            ("Device Detection",  nv(csf_cfg.get("fabric-device-detection",""))),
            ("Auth by Cert",      nv(csf_cfg.get("accept-auth-by-cert",""))),
            ("SAML Sync",         nv(csf_cfg.get("saml-configuration-sync","")))]
    sections.append(("Security Fabric (CSF)",
                     ascii_table(rows) + "\n" + findings_block(csf_weaknesses(csf_cfg))))

    rows = [("FIPS-CC Status", nv(fips_cfg.get("status","")))]
    sections.append(("FIPS-CC Compliance Mode",
                     ascii_table(rows) + "\n" + findings_block(fips_weaknesses(fips_cfg))))

    rows = [("AV Fail-Open",        nv(fg_cfg.get("av-failopen",""))),
            ("IPS Fail-Open",       nv(fg_cfg.get("ips-failopen",""))),
            ("WebFilter Fail-Open", nv(fg_cfg.get("webfilter-failopen",""))),
            ("Scheduled Update",    nv(fg_cfg.get("scheduled-update",""))),
            ("Auto Firmware Upgrade",nv(fg_cfg.get("auto-firmware-upgrade","")))]
    sections.append(("FortiGuard Service Configuration",
                     ascii_table(rows) + "\n" + findings_block(fortiguard_weaknesses(fg_cfg))))

    write_report(out_path, "FortiGate System & Management Plane Security Audit", sections)


def generate_logging_report(fa1, fa2, fa3, syslog1, syslog2, syslog3, syslog4,
                             log_cfg, evtfilter, disk_cfg, disk_filter, out_path):
    rows = [("FortiAnalyzer 1 Status",  nv(fa1.get("status",""))),
            ("FortiAnalyzer 1 Server",  nv(fa1.get("server",""))),
            ("FortiAnalyzer 1 Encrypt", nv(fa1.get("enc-algorithm",""))),
            ("FortiAnalyzer 1 Reliable",nv(fa1.get("reliable",""))),
            ("FortiAnalyzer 2 Status",  nv(fa2.get("status",""))),
            ("FortiAnalyzer 3 Status",  nv(fa3.get("status",""))),
            ("Syslogd 1 Status",        nv(syslog1.get("status",""))),
            ("Syslogd 1 Server",        nv(syslog1.get("server",""))),
            ("Syslogd 1 Mode",          nv(syslog1.get("mode",""))),
            ("Syslogd 1 Encrypt",       nv(syslog1.get("enc-algorithm",""))),
            ("Syslogd 2 Status",        nv(syslog2.get("status",""))),
            ("Syslogd 3 Status",        nv(syslog3.get("status",""))),
            ("Syslogd 4 Status",        nv(syslog4.get("status",""))),
            ("Log Invalid Packet",      nv(log_cfg.get("log-invalid-packet",""))),
            ("Event Filter: Admin",     nv(evtfilter.get("admin",""))),
            ("Event Filter: System",    nv(evtfilter.get("system",""))),
            ("Event Filter: VPN",       nv(evtfilter.get("vpn",""))),
            ("Event Filter: Endpoint",  nv(evtfilter.get("endpoint",""))),
            ("Disk Logging Status",     nv(disk_cfg.get("status",""))),
            ("Disk Full Action",        nv(disk_cfg.get("diskfull",""))),
            ("Disk Roll Day",           nv(disk_cfg.get("roll-day","")))]

    w = logging_weaknesses(fa1, fa2, fa3, syslog1, syslog2, syslog3, syslog4,
                           log_cfg, evtfilter, disk_cfg, disk_filter)
    sections = [("Logging Configuration", ascii_table(rows) + "\n" + findings_block(w))]
    write_report(out_path, "FortiGate Logging & SIEM Audit", sections)


def generate_dos_report(policies, out_path):
    sections = [("Overview", f"DoS policies found: {len(policies)}")]
    for p in policies:
        pid  = nv(p.get("policyid", p.get("_id","")))
        rows = [("Policy ID",  pid),
                ("Interface",  nv(p.get("interface",""))),
                ("Src Addr",   nv(p.get("srcaddr",""))),
                ("Dst Addr",   nv(p.get("dstaddr",""))),
                ("Service",    nv(p.get("service",""))),
                ("Status",     nv(p.get("status","enable"))),
                ("Comments",   nv(p.get("comments","")))]
        w = dos_policy_weaknesses(p)
        sections.append((f"DoS Policy {pid}", ascii_table(rows) + "\n" + findings_block(w)))
    if not policies:
        sections.append(("Warning",
            "MEDIUM: No DoS policies configured — FortiGate has no DoS/anomaly-based protection rules.\n"
            "  Consider configuring 'config firewall DoS-policy' to protect against flood attacks."))
    write_report(out_path, "FortiGate DoS Policy Audit", sections)


def generate_summary(all_findings: Dict[str, List[str]], config_path: str, out_path: Path,
                     notes: List[str] = None, redactor=None):
    summary = compute_summary(all_findings)
    if notes:
        summary["coverage_notes"] = list(notes)
    counts  = summary["counts"]
    W = 80
    lines = []
    lines.append("=" * W)
    lines.append(" FORTIGATE SECURITY AUDIT — EXECUTIVE SUMMARY ".center(W, "="))
    lines.append("=" * W)
    for note in notes or []:
        lines.append(f"  !! {note}")
    if notes:
        lines.append("=" * W)
    lines.append(f"  Config file  : {config_path}")
    lines.append(f"  Risk Rating  : {summary['risk']}")
    lines.append(f"  Risk Score   : {summary['score']}  "
                 f"(CRITICAL×10 + HIGH×5 + MEDIUM×2 + INFO×0.5)")
    lines.append(f"  Total Findings: {summary['total']}")
    lines.append("")
    lines.append(f"  {'CRITICAL':<12}{counts[C]:>5}")
    lines.append(f"  {'HIGH':<12}{counts[H]:>5}")
    lines.append(f"  {'MEDIUM':<12}{counts[M]:>5}")
    lines.append(f"  {'INFO':<12}{counts[I]:>5}")
    lines.append("=" * W)
    lines.append("")
    lines.append("  FINDINGS BY SECTION:")
    lines.append("  " + "-" * (W - 2))
    lines.append(f"  {'Section':<35}  {'CRIT':>4}  {'HIGH':>4}  {'MED':>4}  {'INFO':>4}  {'TOT':>5}")
    lines.append("  " + "-" * (W - 2))
    for section, sc in sorted(summary["by_section"].items()):
        total_s = sum(sc.values())
        if total_s:
            lines.append(f"  {section:<35}  {sc[C]:>4}  {sc[H]:>4}  {sc[M]:>4}  {sc[I]:>4}  {total_s:>5}")
    lines.append("  " + "-" * (W - 2))
    lines.append("")
    lines.append("  CRITICAL & HIGH FINDINGS:")
    lines.append("  " + "-" * (W - 2))
    for section, finds in sorted(all_findings.items()):
        for fn in finds:
            if fn.startswith(C+":") or fn.startswith(H+":"):
                lines.append(f"  [{section[:30]:<30}]  {fn}")
    lines.append("")
    lines.append("=" * W)

    text = "\n".join(lines)
    findings_out = all_findings
    if redactor is not None:
        # Counts were computed above; redact only the text after "SEVERITY: ".
        text = redactor.text(text)
        findings_out = {}
        for section, finds in all_findings.items():
            cleaned = []
            for fn in finds:
                sev, sep, rest = str(fn).partition(": ")
                cleaned.append(sev + sep + redactor.text(rest) if sep else redactor.text(fn))
            findings_out[section] = cleaned
        summary = dict(summary)
        if summary.get("coverage_notes"):
            summary["coverage_notes"] = [redactor.text(n) for n in summary["coverage_notes"]]
    out_path.write_text(text, encoding="utf-8")
    json_path = out_path.with_suffix(".json")
    json_path.write_text(
        json.dumps({"summary": summary, "findings": findings_out}, indent=2),
        encoding="utf-8")
    return summary


# Used inside functions only; imported last so modules can refer to each other.
from ..audits.dos import dos_policy_weaknesses  # noqa: E402,F401
from ..audits.logging import logging_weaknesses  # noqa: E402,F401
from ..audits.policies import fw_policy_weaknesses  # noqa: E402,F401
from ..audits.profiles import (  # noqa: E402,F401
    app_profile_weaknesses, av_profile_weaknesses, dns_profile_weaknesses,
    email_profile_weaknesses, file_filter_weaknesses, ips_sensor_weaknesses,
    llm_profile_weaknesses, ssl_profile_weaknesses, video_profile_weaknesses,
    virtual_patch_weaknesses, waf_profile_weaknesses, wf_profile_weaknesses,
)
from ..audits.system import (  # noqa: E402,F401
    admin_weaknesses, csf_weaknesses, dns_system_weaknesses, fips_weaknesses,
    fortiguard_weaknesses, global_hardening_weaknesses, ha_weaknesses,
    ike_global_weaknesses, interface_weaknesses, local_in_weaknesses, ntp_weaknesses,
    password_policy_weaknesses, snmp_community_weaknesses, snmp_sysinfo_weaknesses,
    snmp_user_weaknesses, ssh_config_weaknesses,
)
from ..audits.vpn import (  # noqa: E402,F401
    ssl_vpn_portal_weaknesses, ssl_vpn_weaknesses, vpn_phase1_weaknesses,
    vpn_phase2_weaknesses,
)
from ..core import C, H, I, M, nv  # noqa: E402,F401
