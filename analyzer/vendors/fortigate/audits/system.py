"""System checks: admins, interfaces, global settings, password policy, SSH, SNMP, DNS, IKE, HA, NTP, local-in, Security Fabric, FIPS-CC, FortiGuard.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from typing import Any, Dict, List, Tuple

# ── Admin Accounts ───────────────────────────────────────────────────────────

def admin_weaknesses(a: Dict) -> List[str]:
    findings = []
    name      = nv(a.get("name", a.get("_id", "")))
    accprofile = nv(a.get("accprofile", ""))
    two_factor = nv(a.get("two-factor", "")) or nv(a.get("twofactor", ""))
    trusthosts = [nv(a.get(f"trusthost{i}", "")) for i in range(1, 11)]
    timeout    = nv(a.get("admintimeout", ""))
    password   = nv(a.get("password", ""))
    force_pw   = nv(a.get("force-password-change", ""))
    wildcard   = nv(a.get("wildcard", ""))

    valid_hosts = [th for th in trusthosts if th and th not in ("0.0.0.0 0.0.0.0", "")]
    if not valid_hosts:
        findings.append(f(H, f"Admin '{name}': no trusted-host restrictions — login from any IP permitted."))
    else:
        for th in valid_hosts:
            if "0.0.0.0" in th:
                findings.append(f(H, f"Admin '{name}': trusthost set to 0.0.0.0/0 — effectively unrestricted."))

    if accprofile == "super_admin":
        findings.append(f(H, f"Admin '{name}': super_admin profile — no least-privilege separation."))
    elif not accprofile:
        findings.append(f(M, f"Admin '{name}': no access profile assigned."))

    findings.extend(admin_mfa_findings(a))

    try:
        t = int(timeout)
        if t == 0:
            findings.append(f(H, f"Admin '{name}': session timeout 0 — sessions never expire."))
        elif t > 60:
            findings.append(f(M, f"Admin '{name}': session timeout {t} min — reduce to 15-30 min."))
        elif t > 30:
            findings.append(f(I, f"Admin '{name}': session timeout {t} min — consider tightening."))
    except (ValueError, TypeError):
        pass

    if password and password.lower() in ("admin", "password", "fortinet", "fortigate", "1234", "123456", "admin123"):
        findings.append(f(C, f"Admin '{name}': weak or default password detected."))

    if force_pw != "enable":
        findings.append(f(I, f"Admin '{name}': force-password-change not set — no mandatory rotation enforced."))

    if wildcard == "enable":
        findings.append(f(I, f"Admin '{name}': wildcard (LDAP group) account — verify group scope is restricted."))

    return findings


# ── Interfaces ───────────────────────────────────────────────────────────────

def interface_weaknesses(intf: Dict) -> List[str]:
    findings = []
    name        = nv(intf.get("name", intf.get("_id", "")))
    allowaccess = nv(intf.get("allowaccess", ""))
    role        = nv(intf.get("role", ""))
    intf_type   = nv(intf.get("type", ""))
    proxy_arp   = nv(intf.get("proxy-arp", ""))
    description = nv(intf.get("description", ""))

    aa = allowaccess.split()

    if "http" in aa:
        findings.append(f(H, f"Interface '{name}': HTTP management enabled — credentials in cleartext."))
    if "telnet" in aa:
        findings.append(f(H, f"Interface '{name}': Telnet enabled — fully unencrypted management."))

    if role == "wan":
        if "https" in aa:
            findings.append(f(H, f"Interface '{name}' (WAN): HTTPS management exposed to internet."))
        if "ssh" in aa:
            findings.append(f(H, f"Interface '{name}' (WAN): SSH management exposed to internet — brute-force risk."))
        if "ping" in aa:
            findings.append(f(M, f"Interface '{name}' (WAN): ping/ICMP enabled — device fingerprinting risk."))
        if "snmp" in aa:
            findings.append(f(H, f"Interface '{name}' (WAN): SNMP accessible from internet."))
        if "fabric" in aa:
            findings.append(f(H, f"Interface '{name}' (WAN): Security Fabric port on WAN — should not face internet."))
        if "fmg-access" in aa:
            findings.append(f(H, f"Interface '{name}' (WAN): FortiManager access on WAN interface."))

    if not description and intf_type not in ("loopback", "tunnel"):
        findings.append(f(I, f"Interface '{name}': no description — undocumented interfaces are an audit risk."))

    if proxy_arp == "enable":
        findings.append(f(I, f"Interface '{name}': proxy ARP enabled — may cause unexpected traffic interception."))

    return findings


# ── Global Hardening ─────────────────────────────────────────────────────────

def global_hardening_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    strong_crypto    = nv(cfg.get("strong-crypto", ""))
    static_ciphers   = nv(cfg.get("ssl-static-key-ciphers", ""))
    dh_params        = nv(cfg.get("dh-params", ""))
    lock_thr         = nv(cfg.get("admin-lockout-threshold", ""))
    lock_dur         = nv(cfg.get("admin-lockout-duration", ""))
    admintimeout     = nv(cfg.get("admintimeout", ""))
    hostname         = nv(cfg.get("hostname", ""))
    pre_banner       = nv(cfg.get("pre-login-banner", ""))
    post_banner      = nv(cfg.get("post-login-banner", ""))
    https_redir      = nv(cfg.get("admin-https-redirect", ""))
    gui_cert         = nv(cfg.get("admin-server-cert", ""))
    pw_policy        = nv(cfg.get("admin-password-policy", ""))
    revision_backup  = nv(cfg.get("revision-image-auto-backup", ""))
    rest_api         = nv(cfg.get("admin-rest-api", ""))
    gui_allow_un     = nv(cfg.get("gui-allow-unnamed-policy", ""))

    if strong_crypto != "enable":
        findings.append(f(H, "Global: strong-crypto disabled — weak ciphers (RC4/DES/MD5) may be negotiated for management TLS."))
    if static_ciphers != "disable":
        findings.append(f(M, "Global: ssl-static-key-ciphers not disabled — forward secrecy not enforced."))

    try:
        dh_val = int(dh_params)
        if dh_val < 2048:
            findings.append(f(C, f"Global: DH params {dh_val}-bit — critically weak; upgrade to 4096+ immediately."))
        elif dh_val < 4096:
            findings.append(f(H, f"Global: DH params {dh_val}-bit — below 4096-bit recommendation."))
        elif dh_val < 8192:
            findings.append(f(M, f"Global: DH params {dh_val}-bit — 8192 bits preferred for strongest forward secrecy."))
    except (ValueError, TypeError):
        if not dh_params:
            findings.append(f(M, "Global: DH params not configured — system default DH group in use."))

    try:
        thr = int(lock_thr)
        if thr == 0:
            findings.append(f(H, "Global: admin lockout threshold 0 — brute-force lockout disabled."))
        elif thr > 5:
            findings.append(f(M, f"Global: admin lockout threshold {thr} — consider 3 attempts max."))
    except (ValueError, TypeError):
        findings.append(f(M, "Global: admin lockout threshold not configured."))

    try:
        dur = int(lock_dur)
        if dur == 0:
            findings.append(f(H, "Global: admin lockout duration 0 — account unlocks immediately."))
        elif dur < 60:
            findings.append(f(M, f"Global: admin lockout duration {dur}s — consider 300s (5 min) minimum."))
    except (ValueError, TypeError):
        findings.append(f(M, "Global: admin lockout duration not configured."))

    try:
        t = int(admintimeout)
        if t == 0:
            findings.append(f(H, "Global: admin session timeout 0 — sessions never expire."))
        elif t > 60:
            findings.append(f(M, f"Global: admin timeout {t} min — reduce to 15-30 min."))
    except (ValueError, TypeError):
        pass

    if pre_banner != "enable":
        findings.append(f(I, "Global: pre-login-banner disabled — no legal warning before authentication."))
    if post_banner != "enable":
        findings.append(f(I, "Global: post-login-banner disabled — no acceptable-use notice after login."))
    if https_redir != "enable":
        findings.append(f(M, "Global: admin-https-redirect not enabled — HTTP management not auto-redirected to HTTPS."))
    if not gui_cert or gui_cert in ("self-sign", ""):
        findings.append(f(I, "Global: management GUI using self-signed certificate."))
    if hostname.lower() in ("fortigate", "fortiwifi", ""):
        findings.append(f(I, f"Global: default hostname '{hostname}' — change to naming convention to reduce fingerprinting."))
    if revision_backup != "enable":
        findings.append(f(I, "Global: revision-image-auto-backup disabled — config versioning not automated."))
    if pw_policy != "enable":
        findings.append(f(M, "Global: admin-password-policy not enabled — no complexity requirements enforced."))
    if gui_allow_un == "enable":
        findings.append(f(M, "Global: gui-allow-unnamed-policy enabled — unnamed/undocumented policies can be saved."))
    if rest_api == "enable":
        findings.append(f(I, "Global: REST API admin enabled — ensure API keys are rotated and scoped appropriately."))

    findings.extend(crypto_transport_weaknesses(cfg))
    return findings


# ── Password Policy ───────────────────────────────────────────────────────────

def password_policy_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    status     = nv(cfg.get("status", ""))
    min_len    = nv(cfg.get("min-length", ""))
    must_cont  = nv(cfg.get("must-contain", ""))
    expire_s   = nv(cfg.get("expire-status", ""))
    expire_d   = nv(cfg.get("expire-day", ""))
    reuse      = nv(cfg.get("reuse-password", ""))

    if status != "enable":
        findings.append(f(H, "PasswordPolicy: password policy disabled — no enforced complexity requirements."))
    else:
        try:
            ml = int(min_len)
            if ml < 12:
                findings.append(f(M, f"PasswordPolicy: minimum length {ml} — recommend 12+ characters."))
        except (ValueError, TypeError):
            findings.append(f(M, "PasswordPolicy: min-length not set."))

        if not must_cont:
            findings.append(f(M, "PasswordPolicy: must-contain not configured — no complexity rules (upper/lower/digit/special)."))

        if expire_s != "enable":
            findings.append(f(I, "PasswordPolicy: password expiry not enabled — passwords never forced to rotate."))
        else:
            try:
                ed = int(expire_d)
                if ed > 90:
                    findings.append(f(I, f"PasswordPolicy: password expire-day is {ed} days — consider 90 days maximum."))
            except (ValueError, TypeError):
                pass

        if reuse == "enable":
            findings.append(f(M, "PasswordPolicy: password reuse permitted — users can reuse previous passwords."))

    return findings


# ── SSH Configuration ─────────────────────────────────────────────────────────

def ssh_config_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    enc_algos  = nv(cfg.get("encryption", ""))
    mac_algos  = nv(cfg.get("integrity", ""))
    kex        = nv(cfg.get("kex", ""))
    weak_enc   = ("arcfour", "3des", "blowfish", "cast128", "des")
    weak_mac   = ("md5", "sha1", "ripemd")
    weak_kex   = ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")

    if enc_algos:
        for w in weak_enc:
            if w in enc_algos.lower():
                findings.append(f(H, f"SSH: weak cipher '{w}' in encryption algorithms — remove from allowed list."))
    if mac_algos:
        for w in weak_mac:
            if w in mac_algos.lower():
                findings.append(f(M, f"SSH: weak MAC '{w}' in integrity algorithms."))
    if kex:
        for w in weak_kex:
            if w in kex.lower().split():
                findings.append(f(H, f"SSH: weak key-exchange '{w}' — insecure DH group."))
    if not enc_algos and not mac_algos:
        findings.append(f(I, "SSH: cipher/MAC restrictions not configured — system defaults may include weak algorithms."))

    findings.extend(crypto_transport_weaknesses(cfg))
    return findings


# ── SNMP ──────────────────────────────────────────────────────────────────────

def snmp_sysinfo_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    status      = nv(cfg.get("status", ""))
    description = nv(cfg.get("description", ""))

    if status == "enable":
        if not description:
            findings.append(f(I, "SNMP: sysDescription not set — device fingerprinting possible."))
    return findings

def snmp_community_weaknesses(c: Dict) -> List[str]:
    findings = []
    name    = nv(c.get("name", c.get("_id", "")))
    events  = nv(c.get("events", ""))
    status  = nv(c.get("status", "enable"))

    weak_names = ("public", "private", "admin", "monitor", "snmp", "community", "guest", "default")
    if name.lower() in weak_names:
        findings.append(f(C, f"SNMP community '{name}': default/common community string — easily guessable."))
    if status == "enable":
        hosts = nv(c.get("_sub_ip", ""))
        if not hosts or hosts in ("0.0.0.0 0.0.0.0", ""):
            findings.append(f(H, f"SNMP community '{name}': no host restriction — community accessible from any IP."))
        if "trap" in events.lower() and not hosts:
            findings.append(f(M, f"SNMP community '{name}': trap events enabled with no host restriction."))

    return findings

def snmp_user_weaknesses(u: Dict) -> List[str]:
    findings = []
    name      = nv(u.get("name", u.get("_id", "")))
    auth      = nv(u.get("auth-proto", ""))
    priv      = nv(u.get("priv-proto", ""))
    security  = nv(u.get("security-level", ""))

    if security == "no-auth-no-priv":
        findings.append(f(H, f"SNMPv3 user '{name}': no authentication, no privacy — plaintext SNMP v3 (equivalent to v1/v2c)."))
    elif security == "auth-no-priv":
        findings.append(f(M, f"SNMPv3 user '{name}': authenticated but no privacy (no encryption) — SNMP data in cleartext."))

    if auth in ("md5", ""):
        findings.append(f(M, f"SNMPv3 user '{name}': auth-proto MD5 — upgrade to SHA-256 or SHA-512."))
    if priv in ("des", ""):
        findings.append(f(H, f"SNMPv3 user '{name}': priv-proto DES — upgrade to AES-256."))

    return findings


# ── System DNS ────────────────────────────────────────────────────────────────

def dns_system_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    primary   = nv(cfg.get("primary", ""))
    secondary = nv(cfg.get("secondary", ""))
    dnssec    = nv(cfg.get("dnssec-validation", ""))
    dot       = nv(cfg.get("dns-over-tls", "")) or nv(cfg.get("protocol", ""))

    if not primary:
        findings.append(f(M, "SystemDNS: no primary DNS server configured."))
    if not secondary:
        findings.append(f(I, "SystemDNS: no secondary DNS server — single point of failure for DNS resolution."))
    if dnssec != "enable":
        findings.append(f(M, "SystemDNS: DNSSEC validation disabled — DNS response spoofing/poisoning possible."))
    if "dot" not in (dot or ""):
        findings.append(f(I, "SystemDNS: DNS-over-TLS not configured for system DNS — FortiGate's own DNS queries unencrypted."))

    return findings


# ── IKE Global (FortiOS 8.0) ─────────────────────────────────────────────────

def ike_global_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    ikev1_disable = nv(cfg.get("ikev1-disable", ""))
    aggressive    = nv(cfg.get("ike1-aggressive-mode-disable", ""))
    dhgrp         = nv(cfg.get("dh-group", ""))
    hash_alg      = nv(cfg.get("hash-algorithm", ""))

    if ikev1_disable != "enable":
        findings.append(f(M, "IKE Global: IKEv1 not globally disabled — consider disabling if all peers support IKEv2."))
    if aggressive != "enable":
        findings.append(f(H, "IKE Global: IKEv1 aggressive mode not globally disabled — PSK hash exposure risk."))

    weak_dh = {"1", "2", "5"}
    if dhgrp:
        for grp in dhgrp.split():
            if grp in weak_dh:
                findings.append(f(H, f"IKE Global: DH group {grp} in allowed list — weak, below 2048-bit."))

    if hash_alg and "md5" in hash_alg.lower():
        findings.append(f(H, "IKE Global: MD5 in hash algorithm list — deprecated, collision vulnerable."))
    if hash_alg and "sha1" in hash_alg.lower():
        findings.append(f(M, "IKE Global: SHA-1 in hash algorithm list — deprecated; use SHA-256+."))

    return findings


# ── HA ────────────────────────────────────────────────────────────────────────

def ha_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    mode      = nv(cfg.get("mode", ""))
    password  = nv(cfg.get("password", ""))
    hbdev     = nv(cfg.get("hbdev", ""))
    monitor   = nv(cfg.get("monitor", ""))
    syncconf  = nv(cfg.get("sync-config", ""))
    encrypt   = nv(cfg.get("hb-encryption", "")) or nv(cfg.get("encrypt-ha-heartbeat", ""))
    session_pickup = nv(cfg.get("session-pickup", ""))
    mgmt_intf = nv(cfg.get("ha-mgmt-status", ""))

    if mode in ("a-p", "a-a"):
        if not password:
            findings.append(f(H, "HA: cluster has no password — any FortiGate can join."))
        elif len(password) < 16:
            findings.append(f(M, "HA: cluster password short — use 16+ random characters."))

        if encrypt != "enable":
            findings.append(f(M, "HA: heartbeat traffic not encrypted — sync data in cleartext on heartbeat interfaces."))
        if not hbdev:
            findings.append(f(M, "HA: heartbeat device not configured."))
        if not monitor:
            findings.append(f(M, "HA: interface monitoring not configured — link failures may not trigger failover."))
        if syncconf != "enable":
            findings.append(f(I, "HA: config sync disabled — secondary may diverge from primary."))
        if session_pickup != "enable":
            findings.append(f(I, "HA: session pickup disabled — active sessions dropped on failover."))
        if mgmt_intf != "enable":
            findings.append(f(I, "HA: dedicated HA management interface not configured."))

    elif mode == "standalone":
        findings.append(f(I, "HA: standalone mode — no redundancy, single point of failure."))
    elif not mode:
        findings.append(f(I, "HA: HA mode not configured — standalone operation assumed."))

    return findings


# ── NTP ───────────────────────────────────────────────────────────────────────

def ntp_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    ntpsync  = nv(cfg.get("ntpsync", ""))
    ntptype  = nv(cfg.get("type", ""))
    interval = nv(cfg.get("syncinterval", ""))
    src_ip   = nv(cfg.get("source-ip", ""))
    srv_mode = nv(cfg.get("server-mode", ""))
    auth     = nv(cfg.get("authentication", ""))
    ntpv3    = nv(cfg.get("ntpv3", ""))
    servers  = cfg.get("servers", []) or []

    if ntpsync != "enable":
        findings.append(f(H, "NTP: sync disabled — log timestamps unreliable, forensic correlation compromised."))
    if ntptype == "custom":
        if not servers:
            findings.append(f(M, "NTP: custom type with no servers — sync will fail."))
        elif len(servers) == 1:
            findings.append(f(I, "NTP: single server — no redundancy."))
    if srv_mode == "enable":
        findings.append(f(I, "NTP: FortiGate acting as NTP server — verify this is intentional."))
    if auth != "enable":
        findings.append(f(M, "NTP: authentication disabled — NTP spoofing possible (RFC 8633 recommends auth)."))
    else:
        if ntpv3 != "enable":
            findings.append(f(M, "NTP: authentication enabled but NTPv3 not explicitly set."))
    if not src_ip:
        findings.append(f(I, "NTP: source-ip not configured — NTP sourced from outgoing interface IP."))

    try:
        iv = int(interval)
        if iv < 10:
            findings.append(f(I, f"NTP: sync interval {iv} min — very frequent."))
        elif iv > 1440:
            findings.append(f(M, f"NTP: sync interval {iv} min — too infrequent; clock drift risk."))
    except (ValueError, TypeError):
        pass

    return findings


# ── Local-in Policy ───────────────────────────────────────────────────────────

def local_in_weaknesses(lip: Dict) -> List[str]:
    findings = []
    intf    = nv(lip.get("intf", ""))
    srcaddr = nv(lip.get("srcaddr", ""))
    service = nv(lip.get("service", ""))
    action  = nv(lip.get("action", ""))

    if not intf:
        findings.append(f(M, "Local-in: policy without specific interface binding — applies to all interfaces."))
    if srcaddr in ("all", ""):
        findings.append(f(H, "Local-in: source is 'all' — FortiGate management services accessible from any host."))
    if service in ("ALL", "all"):
        findings.append(f(M, "Local-in: service ALL — restrict to required management protocols only."))
    if action == "accept" and srcaddr in ("all", ""):
        findings.append(f(C, "Local-in: ACCEPT from 'all' sources — FortiGate control plane broadly exposed."))

    return findings


# ── Security Fabric (CSF) ─────────────────────────────────────────────────────

def csf_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    status    = nv(cfg.get("status", ""))
    fabric_dt = nv(cfg.get("fabric-device-detection", ""))
    group_pwd = nv(cfg.get("group-password", ""))
    saml      = nv(cfg.get("saml-configuration-sync", ""))
    acc_veri  = nv(cfg.get("accept-auth-by-cert", ""))

    if status == "enable":
        if fabric_dt != "enable":
            findings.append(f(I, "CSF: Fabric device detection disabled — rogue devices not automatically detected."))
        if not group_pwd:
            findings.append(f(H, "CSF: Security Fabric group password not set — any device can join the fabric."))
        elif len(group_pwd) < 16:
            findings.append(f(M, "CSF: Security Fabric group password is short — use 16+ characters."))
        if acc_veri != "enable":
            findings.append(f(M, "CSF: certificate-based fabric authorization not enabled — password-only fabric auth."))
        if saml != "enable":
            findings.append(f(I, "CSF: SAML configuration sync disabled — single sign-on across fabric not available."))
    else:
        findings.append(f(I, "CSF: Security Fabric disabled — centralized policy management and visibility unavailable."))

    return findings


# ── FIPS/CC Mode ──────────────────────────────────────────────────────────────

def fips_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    status = nv(cfg.get("status", ""))
    if status != "enable":
        findings.append(f(I, "FIPS-CC: FIPS 140-2 / Common Criteria mode not enabled — relevant for regulated environments."))
    return findings


# ── FortiGuard ────────────────────────────────────────────────────────────────

def fortiguard_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    av_fw     = nv(cfg.get("av-failopen", ""))
    ips_fw    = nv(cfg.get("ips-failopen", ""))
    web_fw    = nv(cfg.get("webfilter-failopen", ""))
    sched_upd = nv(cfg.get("scheduled-update", ""))
    auto_upd  = nv(cfg.get("auto-firmware-upgrade", ""))

    if av_fw == "pass":
        findings.append(f(M, "FortiGuard: AV fail-open mode is 'pass' — if FortiGuard unreachable, files pass without AV scan."))
    if ips_fw == "pass":
        findings.append(f(M, "FortiGuard: IPS fail-open — if FortiGuard unreachable, traffic passes without IPS inspection."))
    if web_fw == "allow":
        findings.append(f(M, "FortiGuard: web filter fail-open 'allow' — if service unreachable, all URLs allowed."))

    if sched_upd != "enable":
        findings.append(f(M, "FortiGuard: scheduled signature updates not enabled — signatures may fall behind."))
    if auto_upd == "disable":
        findings.append(f(I, "FortiGuard: auto firmware upgrade disabled — manual upgrade management required."))

    return findings


# Used inside functions only; imported last so modules can refer to each other.
from ..audits.extended import admin_mfa_findings, crypto_transport_weaknesses  # noqa: E402,F401
from ..core import C, H, I, M, f, nv  # noqa: E402,F401
