"""IPsec and SSL-VPN checks.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from typing import Any, Dict, List, Tuple

# ── VPN IPsec Phase1 ─────────────────────────────────────────────────────────

def vpn_phase1_weaknesses(p: Dict) -> List[str]:
    findings = []
    name      = nv(p.get("name", p.get("_id", "")))
    ike_ver   = nv(p.get("ike-version", ""))
    mode      = nv(p.get("mode", ""))
    authmethod= nv(p.get("authmethod", ""))
    proposal  = nv(p.get("proposal", ""))
    dhgrp     = nv(p.get("dhgrp", ""))
    psk       = nv(p.get("psksecret", ""))
    dpd       = nv(p.get("dpd", ""))
    rekey     = nv(p.get("rekey", ""))
    lifetime  = nv(p.get("keylifetime", ""))

    if ike_ver == "1":
        findings.append(f(M, f"VPN '{name}': IKEv1 — upgrade to IKEv2 (RFC 7296) for improved security."))
    elif not ike_ver:
        findings.append(f(I, f"VPN '{name}': IKE version not set — may default to IKEv1."))

    if ike_ver == "1" and mode == "aggressive":
        findings.append(f(H, f"VPN '{name}': IKEv1 aggressive mode — PSK hash sent in cleartext, offline cracking possible."))

    weak_algos = ["des", "3des", "md5", "sha1", "null"]
    if proposal:
        for w in weak_algos:
            if w in proposal.lower():
                findings.append(f(H, f"VPN '{name}': weak algorithm '{w.upper()}' in IKE proposal — use AES256/SHA256+."))

    weak_dh = {"1", "2", "5"}
    if dhgrp:
        for grp in dhgrp.split():
            if grp in weak_dh:
                findings.append(f(H, f"VPN '{name}': DH group {grp} is below 2048-bit."))

    if authmethod == "psk":
        findings.append(f(M, f"VPN '{name}': PSK authentication — certificate-based auth is stronger."))
        if psk and len(psk) < 20:
            findings.append(f(H, f"VPN '{name}': PSK appears short (<20 chars) — use 32+ random characters."))

    if dpd in ("", "disable"):
        findings.append(f(I, f"VPN '{name}': Dead Peer Detection disabled — stale tunnels persist."))
    if rekey == "disable":
        findings.append(f(M, f"VPN '{name}': rekey disabled — long-lived session keys reduce forward secrecy."))

    try:
        lt = int(lifetime)
        if lt > 86400:
            findings.append(f(M, f"VPN '{name}': IKE key lifetime {lt}s exceeds 24h — reduce to 8h or less."))
    except (ValueError, TypeError):
        pass

    return findings


# ── VPN IPsec Phase2 ─────────────────────────────────────────────────────────

def vpn_phase2_weaknesses(p: Dict) -> List[str]:
    findings = []
    name     = nv(p.get("name", p.get("_id", "")))
    proposal = nv(p.get("proposal", ""))
    pfs      = nv(p.get("pfs", ""))
    dhgrp    = nv(p.get("dhgrp", ""))
    lifetime = nv(p.get("keylifetime-seconds", "")) or nv(p.get("keylifeseconds", ""))
    replay   = nv(p.get("replay", ""))

    weak_algos = ["des", "3des", "md5", "sha1", "null"]
    if proposal:
        for w in weak_algos:
            if w in proposal.lower():
                findings.append(f(H, f"Phase2 '{name}': weak algorithm '{w.upper()}' in ESP proposal."))

    if pfs in ("", "disable"):
        findings.append(f(H, f"Phase2 '{name}': PFS disabled — session key compromise exposes all past sessions."))
    else:
        weak_dh = {"1", "2", "5"}
        if dhgrp:
            for grp in dhgrp.split():
                if grp in weak_dh:
                    findings.append(f(H, f"Phase2 '{name}': PFS DH group {grp} is weak."))

    if replay == "disable":
        findings.append(f(M, f"Phase2 '{name}': anti-replay disabled — packet replay attacks possible on this tunnel."))

    try:
        lt = int(lifetime)
        if lt > 28800:
            findings.append(f(M, f"Phase2 '{name}': key lifetime {lt}s exceeds 8h — shorter rekey recommended."))
        elif lt < 300:
            findings.append(f(I, f"Phase2 '{name}': key lifetime {lt}s very short — excessive rekey overhead."))
    except (ValueError, TypeError):
        pass

    return findings


# ── SSL-VPN ───────────────────────────────────────────────────────────────────

def ssl_vpn_weaknesses(cfg: Dict) -> List[str]:
    findings = []
    status      = nv(cfg.get("status", ""))
    port        = nv(cfg.get("port", ""))
    cert        = nv(cfg.get("servercert", ""))
    tls10       = nv(cfg.get("tlsv1-0", ""))
    tls11       = nv(cfg.get("tlsv1-1", ""))
    tls12       = nv(cfg.get("tlsv1-2", ""))
    login_limit = nv(cfg.get("login-attempt-limit", ""))
    login_block = nv(cfg.get("login-block-time", ""))
    idle_to     = nv(cfg.get("idle-timeout", ""))
    auth_to     = nv(cfg.get("auth-timeout", ""))
    src_addr    = nv(cfg.get("source-address", ""))
    dtls        = nv(cfg.get("dtls-tunnel", ""))
    client_cert = nv(cfg.get("client-cert", ""))

    if status == "enable":
        if port in ("443", ""):
            findings.append(f(I, "SSL-VPN: running on default port 443 — easily discoverable; consider non-standard port."))
        if not cert or cert == "self-sign":
            findings.append(f(M, "SSL-VPN: self-signed certificate — clients cannot properly validate server identity."))
        if tls10 == "enable":
            findings.append(f(H, "SSL-VPN: TLS 1.0 permitted — deprecated protocol with known attacks (BEAST/POODLE)."))
        if tls11 == "enable":
            findings.append(f(M, "SSL-VPN: TLS 1.1 permitted — deprecated; enforce TLS 1.2 minimum."))
        if tls12 != "enable":
            findings.append(f(M, "SSL-VPN: TLS 1.2 not explicitly enabled — verify TLS version support."))

        try:
            if int(login_limit) == 0:
                findings.append(f(H, "SSL-VPN: login attempt limit 0 — brute-force protection disabled."))
            elif int(login_limit) > 5:
                findings.append(f(M, f"SSL-VPN: {login_limit} login attempts before lockout — reduce to 3-5."))
        except (ValueError, TypeError):
            findings.append(f(M, "SSL-VPN: login-attempt-limit not configured."))

        try:
            if int(login_block) < 60:
                findings.append(f(M, f"SSL-VPN: login block time {login_block}s — recommend 300s to deter brute-force."))
        except (ValueError, TypeError):
            pass

        try:
            if int(idle_to) == 0:
                findings.append(f(H, "SSL-VPN: idle timeout 0 — sessions never timeout."))
            elif int(idle_to) > 1800:
                findings.append(f(M, f"SSL-VPN: idle timeout {idle_to}s exceeds 30 min."))
        except (ValueError, TypeError):
            pass

        try:
            if int(auth_to) > 28800:
                findings.append(f(M, f"SSL-VPN: auth timeout {auth_to}s exceeds 8h — force re-authentication more frequently."))
        except (ValueError, TypeError):
            pass

        if not src_addr or src_addr in ("all", ""):
            findings.append(f(M, "SSL-VPN: source-address not restricted — any internet IP can attempt authentication."))

        if client_cert != "enable":
            findings.append(f(M, "SSL-VPN: client certificate not required — password-only auth is weaker."))

        if dtls == "enable":
            findings.append(f(I, "SSL-VPN: DTLS tunnel enabled — verify UDP/443 firewall rules are appropriate."))

    return findings

def ssl_vpn_portal_weaknesses(p: Dict) -> List[str]:
    findings = []
    name      = nv(p.get("name", p.get("_id", "")))
    split_tun = nv(p.get("split-tunneling", ""))
    ftp_proxy = nv(p.get("ftp-proxy", ""))
    smb_proxy = nv(p.get("smb-proxy", ""))
    os_check  = nv(p.get("os-check", ""))
    limit_user = nv(p.get("limit-user-logins", ""))

    if split_tun == "enable":
        findings.append(f(H, f"SSL-VPN portal '{name}': split tunneling enabled — non-VPN traffic bypasses FortiGate entirely."))
    if ftp_proxy == "enable":
        findings.append(f(I, f"SSL-VPN portal '{name}': FTP proxy enabled — verify if required."))
    if smb_proxy == "enable":
        findings.append(f(I, f"SSL-VPN portal '{name}': SMB proxy enabled — file share access via web portal."))
    if os_check != "enable":
        findings.append(f(M, f"SSL-VPN portal '{name}': OS check not enabled — non-compliant endpoints can connect."))
    if limit_user != "enable":
        findings.append(f(I, f"SSL-VPN portal '{name}': concurrent login limit not enabled — account sharing undetected."))

    return findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import H, I, M, f, nv  # noqa: E402,F401
