"""Security profile checks: SSL/SSH inspection, antivirus, IPS, web, application, DNS, WAF, email, video, file, virtual patch, LLM.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from typing import Any, Dict, List, Tuple

# ── SSL/SSH Inspection Profile (v6.x flat + v7/8 per-proto) ──────────────────

def ssl_profile_weaknesses(p: Dict) -> List[str]:
    findings = []
    name = nv(p.get("name", p.get("_id", "")))

    has_proto_keys = any(k.startswith("https.") or k.startswith("ftps.") for k in p)

    if has_proto_keys:
        caname   = nv(p.get("caname", ""))
        ssl_anom = nv(p.get("ssl-anomalies-log", "")) or nv(p.get("log-ssl-anomalies", ""))
        ech      = nv(p.get("encrypted-client-hello", ""))
        block_bl = nv(p.get("block-blacklisted-certificates", ""))

        if not caname:
            findings.append(f(H, f"SSL profile '{name}': no CA certificate — deep inspection fails silently."))
        if ssl_anom != "enable":
            findings.append(f(M, f"SSL profile '{name}': ssl-anomalies-log disabled — TLS errors unreported."))
        if block_bl != "enable":
            findings.append(f(M, f"SSL profile '{name}': blacklisted certificate blocking disabled."))
        if ech in ("", "disable"):
            findings.append(f(M, f"SSL profile '{name}': Encrypted Client Hello not handled — SNI hidden from inspection."))

        for proto in ("https", "ftps", "imaps", "pop3s", "smtps"):
            p_mode   = nv(p.get(f"{proto}.status", ""))
            p_trust  = nv(p.get(f"{proto}.untrusted-server-cert", ""))
            p_min    = nv(p.get(f"{proto}.min-allowed-ssl-version", ""))
            p_sni    = nv(p.get(f"{proto}.sni-strict", "")) or nv(p.get(f"{proto}.sni-check", ""))

            if p_mode in ("", "disable"):
                findings.append(f(M, f"SSL profile '{name}': {proto.upper()} inspection disabled — encrypted traffic on {proto} bypasses UTM."))
            if p_trust not in ("block", ""):
                findings.append(f(H, f"SSL profile '{name}': {proto.upper()} untrusted certs not blocked — MITM risk."))

            tls_map = {"ssl-3.0": 0, "tls-1.0": 1, "tls-1.1": 2, "tls-1.2": 3, "tls-1.3": 4}
            if p_min and p_min in tls_map:
                if tls_map[p_min] < 3:
                    findings.append(f(H, f"SSL profile '{name}': {proto.upper()} minimum TLS is {p_min} — deprecated protocol allowed."))
                elif p_min == "tls-1.2":
                    findings.append(f(I, f"SSL profile '{name}': {proto.upper()} minimum TLS 1.2 — consider enforcing TLS 1.3."))

            if p_sni in ("", "disable"):
                findings.append(f(M, f"SSL profile '{name}': {proto.upper()} SNI checking disabled — weaker domain validation."))

        ssh_mode = nv(p.get("ssh.inspect-all", "")) or nv(p.get("ssh.status", ""))
        if ssh_mode in ("", "disable"):
            findings.append(f(M, f"SSL profile '{name}': SSH inspection disabled — SSH tunnelling not inspected."))

        dot = nv(p.get("dot.status", "")) or nv(p.get("dns-over-tls", ""))
        if dot not in ("block", "inspect"):
            findings.append(f(M, f"SSL profile '{name}': DNS-over-TLS not blocked/inspected — DNS filter bypass possible."))

    else:
        mode       = nv(p.get("inspection-method", ""))
        caname     = nv(p.get("caname", ""))
        sni        = nv(p.get("sni-check", ""))
        untrusted  = nv(p.get("untrusted-cert", ""))
        expired    = nv(p.get("expired-cert", ""))
        invalid    = nv(p.get("invalid-cert", ""))
        revoked    = nv(p.get("revoked-server-cert", ""))
        log_anom   = nv(p.get("log-ssl-anomalies", ""))
        block_bl   = nv(p.get("block-blacklisted-certificates", ""))
        ech        = nv(p.get("encrypted-client-hello", ""))
        dot        = nv(p.get("dot", "")) or nv(p.get("dns-over-tls", ""))
        min_ver    = nv(p.get("min-allowed-ssl-version", ""))

        if not mode:
            findings.append(f(M, f"SSL profile '{name}': inspection mode not set."))
        elif mode == "certificate-inspection":
            findings.append(f(M, f"SSL profile '{name}': certificate-only inspection — TLS payload not decrypted."))
        elif mode in ("full-inspection", "deep-inspection"):
            if not caname:
                findings.append(f(H, f"SSL profile '{name}': deep inspection without CA cert — inspection fails."))

        if untrusted not in ("block", ""):
            findings.append(f(H, f"SSL profile '{name}': untrusted server certs not blocked — MITM risk."))
        if invalid not in ("block", ""):
            findings.append(f(H, f"SSL profile '{name}': invalid certs not blocked."))
        if expired not in ("block", ""):
            findings.append(f(M, f"SSL profile '{name}': expired certs not blocked."))
        if revoked == "allow":
            findings.append(f(H, f"SSL profile '{name}': revoked certificate action is 'allow'."))
        if block_bl != "enable":
            findings.append(f(M, f"SSL profile '{name}': blacklisted certificate blocking disabled."))
        if sni in ("", "disable"):
            findings.append(f(M, f"SSL profile '{name}': SNI checking disabled."))
        if log_anom != "enable":
            findings.append(f(M, f"SSL profile '{name}': SSL anomaly logging disabled."))
        if ech in ("", "disable"):
            findings.append(f(M, f"SSL profile '{name}': ECH not handled — SNI hidden from inspection."))
        if dot not in ("block", "inspect"):
            findings.append(f(M, f"SSL profile '{name}': DNS-over-TLS not blocked/inspected."))

        tls_map = {"ssl-3.0": 0, "tls-1.0": 1, "tls-1.1": 2, "tls-1.2": 3, "tls-1.3": 4}
        if min_ver and min_ver in tls_map:
            if tls_map[min_ver] < 3:
                findings.append(f(H, f"SSL profile '{name}': minimum TLS {min_ver} — deprecated."))
            elif min_ver == "tls-1.2":
                findings.append(f(I, f"SSL profile '{name}': TLS 1.2 minimum — consider TLS 1.3."))
        elif not min_ver:
            findings.append(f(M, f"SSL profile '{name}': minimum TLS version not set — downgrade possible."))

    return findings


# ── AV Profile (v8.0 sub-block aware) ───────────────────────────────────────

def av_profile_weaknesses(p: Dict) -> List[str]:
    findings = []
    name         = nv(p.get("name", p.get("_id", "")))
    feature_set  = nv(p.get("feature-set", "flow"))
    av_log       = nv(p.get("av-virus-log", "enable"))
    ext_log      = nv(p.get("extended-log", "disable"))
    sandbox_mode = nv(p.get("fortisandbox-mode", ""))
    sandbox_err  = nv(p.get("fortisandbox-error-action", ""))
    sandbox_to   = nv(p.get("fortisandbox-timeout-action", ""))
    outbr_arch   = nv(p.get("outbreak-prevention-archive-scan", "enable"))
    mob_mal      = nv(p.get("mobile-malware-db", "enable"))
    ems_feed     = nv(p.get("ems-threat-feed", "disable"))
    ext_bl       = nv(p.get("external-blocklist-enable-all", "disable"))
    analytics_db = nv(p.get("analytics-db", "disable"))

    cdr_macro    = nv(p.get("content-disarm.office-macro", "enable"))
    cdr_embed    = nv(p.get("content-disarm.office-embed", "enable"))
    cdr_pdf_js   = nv(p.get("content-disarm.pdf-javacode", "enable"))
    cdr_err      = nv(p.get("content-disarm.error-action", "log-only"))
    cdr_detect   = nv(p.get("content-disarm.detect-only", "disable"))

    http_av   = nv(p.get("http.av-scan", "")) or nv(p.get("http", ""))
    https_av  = nv(p.get("https.av-scan", "")) or nv(p.get("https", ""))
    smtp_av   = nv(p.get("smtp.av-scan", "")) or nv(p.get("smtp", ""))
    pop3_av   = nv(p.get("pop3.av-scan", "")) or nv(p.get("pop3", ""))
    imap_av   = nv(p.get("imap.av-scan", "")) or nv(p.get("imap", ""))
    ftp_av    = nv(p.get("ftp.av-scan", "")) or nv(p.get("ftp", ""))
    cifs_av   = nv(p.get("cifs.av-scan", "")) or nv(p.get("cifs", ""))
    ssh_av    = nv(p.get("ssh.av-scan", ""))
    ws_av     = nv(p.get("websocket.av-scan", ""))

    http_outbr  = nv(p.get("http.outbreak-prevention", ""))
    https_outbr = nv(p.get("https.outbreak-prevention", ""))
    smtp_outbr  = nv(p.get("smtp.outbreak-prevention", ""))
    http_quar   = nv(p.get("http.quarantine", ""))
    http_sb     = nv(p.get("http.fortisandbox", ""))
    http_ndr    = nv(p.get("http.fortindr", ""))
    http_mstr   = nv(p.get("http.malware-stream", ""))

    if feature_set == "flow":
        findings.append(f(I, f"AV '{name}': flow-based mode — proxy mode provides deeper inspection when HW allows."))

    if av_log != "enable":
        findings.append(f(H, f"AV '{name}': av-virus-log disabled — malware detections not logged."))
    if ext_log != "enable":
        findings.append(f(I, f"AV '{name}': extended-log disabled — limited forensic detail in AV logs."))

    for proto, val, label, sev in [
        ("http",    http_av,  "HTTP",     M),
        ("https",   https_av, "HTTPS",    M),
        ("smtp",    smtp_av,  "SMTP",     M),
        ("pop3",    pop3_av,  "POP3",     I),
        ("imap",    imap_av,  "IMAP",     I),
        ("ftp",     ftp_av,   "FTP",      I),
        ("cifs",    cifs_av,  "CIFS/SMB", M),
        ("ssh",     ssh_av,   "SSH/SFTP", I),
        ("websocket", ws_av,  "WebSocket",I),
    ]:
        if val in ("", "disable"):
            findings.append(f(sev, f"AV '{name}': {label} not inspected."))
        elif val == "monitor":
            findings.append(f(M, f"AV '{name}': {label} av-scan in monitor mode — malware logged but not blocked."))

    if http_outbr in ("", "disable"):
        findings.append(f(M, f"AV '{name}': HTTP outbreak prevention disabled."))
    if https_outbr in ("", "disable"):
        findings.append(f(M, f"AV '{name}': HTTPS outbreak prevention disabled."))
    if smtp_outbr in ("", "disable"):
        findings.append(f(M, f"AV '{name}': SMTP outbreak prevention disabled."))
    if outbr_arch != "enable":
        findings.append(f(M, f"AV '{name}': outbreak-prevention-archive-scan disabled — archives not scanned for outbreaks."))

    if not sandbox_mode:
        findings.append(f(M, f"AV '{name}': FortiSandbox mode not configured — zero-day protection missing."))
    elif sandbox_mode == "analytics-everything":
        findings.append(f(I, f"AV '{name}': FortiSandbox in analytics-everything mode (post-transfer) — inline mode provides faster blocking."))
    if http_sb in ("", "disable"):
        findings.append(f(M, f"AV '{name}': FortiSandbox submission disabled for HTTP — zero-day files not submitted."))
    if sandbox_err == "log-only":
        findings.append(f(I, f"AV '{name}': FortiSandbox error action is log-only — scan errors allow files through."))
    if sandbox_to == "log-only":
        findings.append(f(I, f"AV '{name}': FortiSandbox timeout action is log-only — timeouts allow files through."))

    if http_ndr in ("", "disable"):
        findings.append(f(I, f"AV '{name}': FortiNDR scanning not enabled for HTTP."))

    if http_mstr in ("", "disable"):
        findings.append(f(M, f"AV '{name}': malware-stream (0-day stream) scanning disabled for HTTP."))

    if http_quar != "enable":
        findings.append(f(M, f"AV '{name}': quarantine not enabled — infected files not isolated."))

    if cdr_macro != "enable":
        findings.append(f(H, f"AV '{name}': CDR office-macro stripping disabled — weaponized macros pass through."))
    if cdr_embed != "enable":
        findings.append(f(M, f"AV '{name}': CDR office-embed stripping disabled — embedded OLE objects pass through."))
    if cdr_pdf_js != "enable":
        findings.append(f(M, f"AV '{name}': CDR pdf-javacode stripping disabled — PDF JS exploits pass through."))
    if cdr_err == "log-only":
        findings.append(f(M, f"AV '{name}': CDR error action is log-only — CDR engine errors allow files through."))
    if cdr_detect == "enable":
        findings.append(f(M, f"AV '{name}': CDR detect-only mode — content not actually disarmed, only detected."))

    if analytics_db != "enable":
        findings.append(f(I, f"AV '{name}': analytics-db (FortiSandbox signature database) not enabled."))
    if mob_mal != "enable":
        findings.append(f(I, f"AV '{name}': mobile-malware-db disabled."))
    if ems_feed != "enable":
        findings.append(f(I, f"AV '{name}': EMS threat feed not enabled — endpoint threat intel not used."))
    if ext_bl != "enable":
        findings.append(f(I, f"AV '{name}': external blocklist not fully enabled."))

    return findings


# ── IPS Sensor ──────────────────────────────────────────────────────────────

def ips_sensor_weaknesses(s: Dict) -> List[str]:
    findings = []
    name    = nv(s.get("name", s.get("_id", "")))
    block   = nv(s.get("block-malicious-url", ""))
    botnet  = nv(s.get("scan-botnet-connections", ""))
    ext_db  = nv(s.get("extended-db", ""))

    if block != "enable":
        findings.append(f(M, f"IPS '{name}': block-malicious-url disabled — known malicious URLs not blocked."))
    if botnet in ("", "disable"):
        findings.append(f(H, f"IPS '{name}': botnet C2 scanning disabled — infected host communication undetected."))
    elif botnet == "monitor":
        findings.append(f(M, f"IPS '{name}': botnet scanning monitor-only — C2 connections logged but not blocked."))
    if ext_db != "enable":
        findings.append(f(I, f"IPS '{name}': extended signature database not enabled — reduced CVE coverage."))

    return findings


# ── WAF Profile ──────────────────────────────────────────────────────────────

def waf_profile_weaknesses(p: Dict) -> List[str]:
    findings = []
    name       = nv(p.get("name", p.get("_id", "")))
    method     = nv(p.get("method", ""))
    url_acc    = nv(p.get("url-access", ""))
    constraint = nv(p.get("constraint", ""))
    sig        = nv(p.get("signature", ""))
    addr_check = nv(p.get("address-list", ""))
    comment    = nv(p.get("comment", ""))

    if not sig:
        findings.append(f(H, f"WAF '{name}': no signature rules configured — no OWASP Top 10 protection."))
    if not method:
        findings.append(f(M, f"WAF '{name}': HTTP method restriction not configured — uncommon methods (TRACE, DELETE) allowed."))
    if not url_acc:
        findings.append(f(M, f"WAF '{name}': URL access rules not configured — directory traversal, path manipulation unguarded."))
    if not constraint:
        findings.append(f(M, f"WAF '{name}': constraint rules not set — oversized requests, header injection unguarded."))
    if not addr_check:
        findings.append(f(I, f"WAF '{name}': address allowlist/blocklist not configured."))
    if not comment:
        findings.append(f(I, f"WAF '{name}': no comment/description on profile."))

    return findings


# ── Web Filter ───────────────────────────────────────────────────────────────

def wf_profile_weaknesses(p: Dict) -> List[str]:
    findings = []
    name       = nv(p.get("name", p.get("_id", "")))
    log_all    = nv(p.get("log-all-url", ""))
    safe_s     = nv(p.get("safe-search", ""))
    override   = nv(p.get("override", ""))
    web_log    = nv(p.get("web-content-log", ""))
    ftgd       = nv(p.get("ftgd-wf", ""))
    antiphish  = nv(p.get("antiphish", ""))

    if log_all != "enable":
        findings.append(f(M, f"WebFilter '{name}': log-all-url disabled — browsing not fully logged."))
    if safe_s not in ("enable", "url"):
        findings.append(f(I, f"WebFilter '{name}': safe search not enforced."))
    if override == "enable":
        findings.append(f(M, f"WebFilter '{name}': user override enabled — blocked categories bypassable by end users."))
    if web_log != "enable":
        findings.append(f(I, f"WebFilter '{name}': web-content-log disabled — limited forensic trail."))
    if antiphish != "enable":
        findings.append(f(M, f"WebFilter '{name}': anti-phishing not enabled — credential phishing undetected."))
    if not ftgd:
        findings.append(f(M, f"WebFilter '{name}': FortiGuard category filter (ftgd-wf) not configured."))

    return findings


# ── App Control ──────────────────────────────────────────────────────────────

def app_profile_weaknesses(p: Dict) -> List[str]:
    findings = []
    name    = nv(p.get("name", p.get("_id", "")))
    log     = nv(p.get("log", ""))
    unknown = nv(p.get("unknown-application-action", ""))
    p2p     = nv(p.get("p2p-block-list", ""))
    control = nv(p.get("control-default-network-services", ""))

    if log != "enable":
        findings.append(f(M, f"AppControl '{name}': logging disabled — application usage not tracked."))
    if unknown == "pass":
        findings.append(f(M, f"AppControl '{name}': unknown applications permitted — unclassified traffic flows freely."))
    if not p2p:
        findings.append(f(I, f"AppControl '{name}': P2P block list not explicitly configured."))
    if control != "enable":
        findings.append(f(I, f"AppControl '{name}': default network service control not enabled."))

    return findings


# ── DNS Filter ───────────────────────────────────────────────────────────────

def dns_profile_weaknesses(p: Dict) -> List[str]:
    findings = []
    name     = nv(p.get("name", p.get("_id", "")))
    botnet   = nv(p.get("block-botnet", ""))
    log_all  = nv(p.get("log-all-domain", ""))
    safe_s   = nv(p.get("safe-search", ""))
    ftgd     = nv(p.get("ftgd-dns", ""))
    extern   = nv(p.get("external-ip-blocklist", ""))

    if botnet != "enable":
        findings.append(f(H, f"DNS Filter '{name}': botnet domain blocking disabled — DNS C2 unblocked."))
    if log_all != "enable":
        findings.append(f(M, f"DNS Filter '{name}': log-all-domain disabled — DNS query log incomplete."))
    if safe_s != "enable":
        findings.append(f(I, f"DNS Filter '{name}': safe search DNS enforcement not enabled."))
    if ftgd != "enable":
        findings.append(f(M, f"DNS Filter '{name}': FortiGuard DNS rating not enabled — DNS category filtering inactive."))
    if not extern:
        findings.append(f(I, f"DNS Filter '{name}': external IP blocklist not linked — threat intel feeds not applied to DNS."))

    return findings


# ── Email Filter ─────────────────────────────────────────────────────────────

def email_profile_weaknesses(p: Dict) -> List[str]:
    findings = []
    name     = nv(p.get("name", p.get("_id", "")))
    spam_log = nv(p.get("spam-log", ""))
    spam_fil = nv(p.get("spam-filtering", ""))
    ftgd_sp  = nv(p.get("fortishield", ""))
    dnsbl    = nv(p.get("spam-rbl-table", ""))
    phish    = nv(p.get("phishing-filter", ""))

    if spam_log != "enable":
        findings.append(f(M, f"EmailFilter '{name}': spam-log disabled — spam not logged."))
    if spam_fil != "enable":
        findings.append(f(M, f"EmailFilter '{name}': spam filtering not enabled."))
    if not ftgd_sp:
        findings.append(f(M, f"EmailFilter '{name}': FortiGuard spam service not configured."))
    if not dnsbl:
        findings.append(f(I, f"EmailFilter '{name}': DNS blacklist not configured."))
    if phish != "enable":
        findings.append(f(M, f"EmailFilter '{name}': phishing filter not enabled."))

    return findings


# ── Video Filter ─────────────────────────────────────────────────────────────

def video_profile_weaknesses(p: Dict) -> List[str]:
    findings = []
    name   = nv(p.get("name", p.get("_id", "")))
    yt_res = nv(p.get("youtube-restrict", ""))
    log    = nv(p.get("log", ""))

    if not yt_res or yt_res == "none":
        findings.append(f(I, f"VideoFilter '{name}': YouTube restriction not configured."))
    if log != "enable":
        findings.append(f(I, f"VideoFilter '{name}': logging disabled."))

    return findings


# ── File Filter ──────────────────────────────────────────────────────────────

def file_filter_weaknesses(p: Dict) -> List[str]:
    findings = []
    name  = nv(p.get("name", p.get("_id", "")))
    log   = nv(p.get("log", ""))
    scan  = nv(p.get("scan-archive-contents", ""))

    if log != "enable":
        findings.append(f(M, f"FileFilter '{name}': logging disabled."))
    if scan != "enable":
        findings.append(f(M, f"FileFilter '{name}': archive content scanning disabled — malicious files inside archives bypass filter."))

    return findings


# ── Virtual Patch ────────────────────────────────────────────────────────────

def virtual_patch_weaknesses(p: Dict) -> List[str]:
    findings = []
    name  = nv(p.get("name", p.get("_id", "")))
    log   = nv(p.get("log", ""))
    action = nv(p.get("action", ""))

    if log != "enable":
        findings.append(f(M, f"VirtualPatch '{name}': logging disabled — virtual patch hits not recorded."))
    if action == "monitor":
        findings.append(f(M, f"VirtualPatch '{name}': action is monitor — CVE exploitation not blocked."))

    return findings


# ── LLM Profile (FortiOS 8.0) ────────────────────────────────────────────────

def llm_profile_weaknesses(p: Dict) -> List[str]:
    findings = []
    name    = nv(p.get("name", p.get("_id", "")))
    log     = nv(p.get("log", ""))
    dlp_chk = nv(p.get("dlp-check", ""))
    pii_chk = nv(p.get("pii-check", ""))
    prompt  = nv(p.get("prompt-injection-check", ""))
    jailbrk = nv(p.get("jailbreak-check", ""))

    if log != "enable":
        findings.append(f(M, f"LLM '{name}': logging disabled — AI traffic not logged."))
    if dlp_chk != "enable":
        findings.append(f(H, f"LLM '{name}': DLP check disabled — sensitive data may leak through AI API calls."))
    if pii_chk != "enable":
        findings.append(f(H, f"LLM '{name}': PII check disabled — personal data in AI prompts/responses undetected."))
    if prompt != "enable":
        findings.append(f(M, f"LLM '{name}': prompt injection check disabled — adversarial prompt attacks possible."))
    if jailbrk != "enable":
        findings.append(f(M, f"LLM '{name}': jailbreak check disabled — model safety bypass attempts undetected."))

    return findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import H, I, M, f, nv  # noqa: E402,F401
