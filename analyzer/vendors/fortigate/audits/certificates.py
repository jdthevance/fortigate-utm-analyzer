"""Certificate audit and its text report.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple

# ═════════════════════════════════════════════════════════════════════════════
# MODULE: CERTIFICATE AUDIT
# ═════════════════════════════════════════════════════════════════════════════

def parse_cert_local(t):   return extract_block(t, "vpn certificate local")
def parse_cert_ca(t):      return extract_block(t, "vpn certificate ca")
def parse_cert_remote(t):  return extract_block(t, "vpn certificate remote")


def cert_weaknesses(cert: Dict, cert_type: str = "local") -> List[str]:
    """Audit a certificate object."""
    findings = []
    name       = nv(cert.get("name", cert.get("_id","")))
    status     = nv(cert.get("status",""))
    comments   = nv(cert.get("comments",""))
    source     = nv(cert.get("source",""))
    issuer     = nv(cert.get("issuer",""))
    subject    = nv(cert.get("subject",""))
    # FortiGate stores cert validity as readable fields in some versions
    not_after  = nv(cert.get("not-after",""))
    key_size   = nv(cert.get("key-size","")) or nv(cert.get("bits",""))
    key_type   = nv(cert.get("key-type","")) or nv(cert.get("type",""))
    fingerprint = nv(cert.get("fingerprint",""))
    auto_renew = nv(cert.get("auto-regenerate",""))
    enroll_prot = nv(cert.get("enroll-protocol",""))

    # Self-signed detection
    is_self_signed = (
        source in ("self-signed","factory","built-in") or
        "factory" in name.lower() or
        "self" in name.lower() or
        (issuer and subject and issuer == subject)
    )

    if is_self_signed and cert_type == "local":
        findings.append(f(M, f"Certificate '{name}': self-signed — clients cannot properly "
                            "validate this certificate without manually trusting the CA. "
                            "Use a publicly trusted CA for external-facing services."))

    # Key size
    if key_type.lower() in ("rsa",""):
        try:
            ks = int(key_size)
            if ks < 2048:
                findings.append(f(C, f"Certificate '{name}': RSA key size {ks} bits — "
                                    "below minimum 2048 bits. This certificate is cryptographically weak. "
                                    "Replace immediately."))
            elif ks < 4096:
                findings.append(f(I, f"Certificate '{name}': RSA {ks}-bit — "
                                    "functional but consider 4096-bit for new certificates."))
        except (ValueError, TypeError):
            if not key_size:
                findings.append(f(I, f"Certificate '{name}': key size not readable from config — "
                                    "verify manually with 'get vpn certificate local'."))

    # Expiry — FortiGate exposes not-after in some parseable formats
    # Format varies: "YYYY/MM/DD HH:MM:SS" or unix timestamp
    if not_after:
        import re as _re
        m = _re.match(r"(\d{4})[/\-](\d{2})[/\-](\d{2})", not_after)
        if m:
            import datetime as _dt
            try:
                exp_date = _dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
                today    = _dt.date.today()
                days_left = (exp_date - today).days
                if days_left < 0:
                    findings.append(f(C, f"Certificate '{name}': EXPIRED {abs(days_left)} days ago "
                                       f"(expired {not_after}). Replace immediately — "
                                       "expired certificates cause service outages and TLS errors."))
                elif days_left <= 30:
                    findings.append(f(H, f"Certificate '{name}': expires in {days_left} days "
                                       f"({not_after}). Renew now before service disruption."))
                elif days_left <= 90:
                    findings.append(f(M, f"Certificate '{name}': expires in {days_left} days "
                                       f"({not_after}). Plan renewal."))
            except (ValueError, Exception):
                pass

    # Auto-renew
    if cert_type == "local" and not is_self_signed:
        if auto_renew != "enable":
            findings.append(f(I, f"Certificate '{name}': auto-regenerate not enabled — "
                                "certificate renewal requires manual intervention."))

    return findings


def generate_cert_report(
    local_certs: List[Dict],
    ca_certs:    List[Dict],
    remote_certs: List[Dict],
    out_path: Path
) -> List[str]:
    all_findings = []
    W = 80
    lines = []
    lines.append("=" * W)
    lines.append(" CERTIFICATE AUDIT ".center(W, "="))
    lines.append("=" * W)
    lines.append("")
    lines.append(f"  Local certs: {len(local_certs)}   "
                 f"CA certs: {len(ca_certs)}   "
                 f"Remote certs: {len(remote_certs)}")
    lines.append("")

    for label, certs, ctype in [
        ("LOCAL CERTIFICATES (used for VPN, GUI, etc.)", local_certs, "local"),
        ("CA CERTIFICATES (trusted CAs)",               ca_certs,    "ca"),
        ("REMOTE CERTIFICATES",                         remote_certs, "remote"),
    ]:
        lines.append("─" * W)
        lines.append(f"  {label}")
        lines.append("─" * W)
        if not certs:
            lines.append("  (none configured)")
        for cert in certs:
            name   = nv(cert.get("name", cert.get("_id","")))
            issuer = nv(cert.get("issuer",""))
            subj   = nv(cert.get("subject",""))
            na     = nv(cert.get("not-after",""))
            ks     = nv(cert.get("key-size",""))
            src    = nv(cert.get("source",""))
            rows = [
                ("Name",        name),
                ("Source",      src or "(unknown)"),
                ("Issuer",      issuer[:60] if issuer else "(unknown)"),
                ("Subject",     subj[:60] if subj else "(unknown)"),
                ("Expires",     na or "(unknown — check device)"),
                ("Key Size",    ks + " bits" if ks else "(unknown)"),
            ]
            lines.append(ascii_table(rows))
            w = cert_weaknesses(cert, ctype)
            all_findings.extend(w)
            if w:
                for fn in w:
                    sev  = fn.split(":")[0]
                    body = ":".join(fn.split(":")[1:]).strip()
                    icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
                    lines.append(f"  {icon} [{sev}] {body}")
            else:
                lines.append("  ✅ No certificate issues detected (from config).")
            lines.append("")

    lines.append("─" * W)
    lines.append("  NOTE: FortiGate config backups contain certificate metadata but not full")
    lines.append("  certificate content. For complete expiry audit, run on the device:")
    lines.append("    diagnose vpn certificate local list")
    lines.append("    diagnose vpn certificate ca list")
    lines.append("    execute ssl-cert show all")
    lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    return all_findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import C, H, I, M, extract_block, f, nv  # noqa: E402,F401
from ..reports.text import ascii_table  # noqa: E402,F401
