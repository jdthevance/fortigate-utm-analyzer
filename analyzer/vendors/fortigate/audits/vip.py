"""VIP security audit and its text report.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple
from ..core import C, H, I, M  # noqa: F401

# ═════════════════════════════════════════════════════════════════════════════
# MODULE: VIP SECURITY AUDIT
# Published services, exposure analysis
# ═════════════════════════════════════════════════════════════════════════════

# Well-known risky port mappings
RISKY_PORTS = {
    "21":   ("FTP",     H,  "FTP is unencrypted and uses passive mode which complicates firewall rules."),
    "23":   ("Telnet",  C,  "Telnet is cleartext. Any exposure is critical."),
    "25":   ("SMTP",    M,  "Direct SMTP from internet. Use a mail relay/gateway instead."),
    "53":   ("DNS",     M,  "DNS exposed externally — risk of DNS amplification or zone transfer."),
    "80":   ("HTTP",    M,  "HTTP (unencrypted web) published externally."),
    "110":  ("POP3",    M,  "POP3 unencrypted."),
    "135":  ("RPC",     H,  "MS-RPC exposed externally — lateral movement risk."),
    "137":  ("NetBIOS", H,  "NetBIOS exposed externally — information disclosure."),
    "138":  ("NetBIOS", H,  "NetBIOS datagram exposed externally."),
    "139":  ("NetBIOS", H,  "NetBIOS session exposed externally."),
    "143":  ("IMAP",    M,  "IMAP unencrypted."),
    "389":  ("LDAP",    H,  "LDAP exposed externally — credential enumeration risk."),
    "445":  ("SMB",     C,  "SMB/CIFS exposed to internet — EternalBlue/ransomware risk. Remove immediately."),
    "1433": ("MSSQL",   C,  "MS SQL Server exposed to internet — direct DB access risk."),
    "1521": ("Oracle",  C,  "Oracle DB exposed to internet."),
    "3306": ("MySQL",   C,  "MySQL exposed to internet."),
    "3389": ("RDP",     C,  "RDP exposed to internet — BlueKeep/credential brute-force. Use VPN instead."),
    "4899": ("Radmin",  C,  "Radmin exposed — remote admin tool with known vulnerabilities."),
    "5432": ("Postgres",C,  "PostgreSQL exposed to internet."),
    "5900": ("VNC",     C,  "VNC exposed to internet — weak auth, cleartext capable."),
    "5985": ("WinRM",   H,  "WinRM (PowerShell remoting) exposed to internet."),
    "5986": ("WinRM",   H,  "WinRM HTTPS exposed to internet."),
    "6379": ("Redis",   C,  "Redis exposed to internet — no auth by default, RCE risk."),
    "8080": ("HTTP-alt",M,  "Alternative HTTP port exposed externally."),
    "8443": ("HTTPS-alt",I, "Alternative HTTPS port exposed externally."),
    "27017":("MongoDB", C,  "MongoDB exposed to internet — no auth by default historically."),
}


def vip_weaknesses(vip: Dict, policies: List[Dict]) -> List[str]:
    """Analyze a VIP for security issues."""
    findings = []
    name     = nv(vip.get("name", vip.get("_id","")))
    extip    = nv(vip.get("extip",""))
    mappedip = nv(vip.get("mappedip",""))
    extintf  = nv(vip.get("extintf",""))
    ext_port = nv(vip.get("extservice","")) or nv(vip.get("portforward",""))
    proto    = nv(vip.get("protocol",""))
    ext_p    = nv(vip.get("extport",""))
    map_p    = nv(vip.get("mappedport",""))
    src_filt = nv(vip.get("src-filter",""))
    nat_src  = nv(vip.get("nat-source-vip",""))
    vip_type = nv(vip.get("type","static-nat"))
    comment  = nv(vip.get("comment",""))
    arp_reply = nv(vip.get("arp-reply",""))

    # Is this VIP used in any policy?
    name_in_policy = any(name in nv_list(p.get("dstaddr","")) for p in policies)

    if not name_in_policy:
        findings.append(f(M, f"VIP '{name}': not referenced in any firewall policy — "
                            "port-forward is defined but no policy permits traffic to it. "
                            "Verify if this VIP is intentionally inactive or is an orphan."))

    # Source filter check
    if not src_filt or src_filt in ("0.0.0.0", ""):
        findings.append(f(M, f"VIP '{name}': no src-filter configured — "
                            f"ALL internet IPs can attempt to reach the mapped destination ({mappedip}). "
                            "Add src-filter to restrict to known source IPs where possible. "
                            "CLI: edit vip → set src-filter <ip-range>"))

    # No comment
    if not comment:
        findings.append(f(I, f"VIP '{name}': no comment — document the purpose of this port-forward."))

    # Check exposed port risks (each port once: extport and mappedport are often equal)
    checked_ports = set()
    for port_str in [ext_p, map_p]:
        for port_token in port_str.split():
            port_clean = port_token.split("-")[0].strip()
            if port_clean in checked_ports:
                continue
            checked_ports.add(port_clean)
            if port_clean in RISKY_PORTS:
                svc_name, severity, detail = RISKY_PORTS[port_clean]
                findings.append(f(severity,
                    f"VIP '{name}': exposes {svc_name} (port {port_clean}) from internet → {mappedip}. "
                    f"{detail}"))

    # ARP reply on WAN (can cause issues)
    if arp_reply == "enable" and extintf:
        extintf_l = extintf.lower()
        if any(w in extintf_l for w in ("wan","internet","outside","untrust")):
            findings.append(f(I, f"VIP '{name}': arp-reply enabled on WAN interface '{extintf}' — "
                                "verify this is correct for your external IP assignment."))

    return findings


def generate_vip_report(vip_objs: List[Dict], vip_groups: List[Dict],
                         policies: List[Dict], out_path: Path) -> List[str]:
    all_findings = []
    W = 80
    lines = []
    lines.append("=" * W)
    lines.append(" VIP / PORT-FORWARD SECURITY AUDIT ".center(W, "="))
    lines.append("=" * W)
    lines.append("")
    lines.append(f"  VIP objects: {len(vip_objs)}   VIP groups: {len(vip_groups)}")
    lines.append("")

    if not vip_objs:
        lines.append("  No VIP objects configured.")
        out_path.write_text("\n".join(lines), encoding="utf-8")
        return []

    for vip in vip_objs:
        name     = nv(vip.get("name", vip.get("_id","")))
        extip    = nv(vip.get("extip",""))
        mappedip = nv(vip.get("mappedip",""))
        extintf  = nv(vip.get("extintf",""))
        ext_p    = nv(vip.get("extport",""))
        map_p    = nv(vip.get("mappedport",""))
        src_filt = nv(vip.get("src-filter",""))
        proto    = nv(vip.get("protocol","tcp"))
        vip_type = nv(vip.get("type","static-nat"))
        comment  = nv(vip.get("comment",""))

        rows = [
            ("VIP Name",        name),
            ("Type",            vip_type),
            ("External IP",     extip),
            ("External Port",   ext_p or "(all)"),
            ("Mapped IP",       mappedip),
            ("Mapped Port",     map_p or "(same)"),
            ("Interface",       extintf),
            ("Protocol",        proto),
            ("Source Filter",   src_filt or "(none — any source)"),
            ("Comment",         comment or "(none)"),
        ]
        lines.append("─" * W)
        lines.append(ascii_table(rows, f"VIP: {name}"))

        w = vip_weaknesses(vip, policies)
        all_findings.extend(w)
        if w:
            lines.append("  Findings:")
            for fn in w:
                sev  = fn.split(":")[0]
                body = ":".join(fn.split(":")[1:]).strip()
                icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
                lines.append(f"  {icon} [{sev}] {body}")
        else:
            lines.append("  ✅ No issues found.")
        lines.append("")

    # Critical summary
    crits = [f for f in all_findings if f.startswith("CRITICAL:")]
    if crits:
        lines.append("─" * W)
        lines.append("  🔴 CRITICAL VIP EXPOSURES (remediate immediately):")
        for fn in crits:
            body = ":".join(fn.split(":")[1:]).strip()
            lines.append(f"  • {body}")
        lines.append("")
        lines.append("  For each critical VIP, consider:")
        lines.append("  1. Remove the VIP entirely and use VPN instead (RDP, SMB, DB)")
        lines.append("  2. Add src-filter to restrict to known IPs")
        lines.append("  3. Move service behind SSL-VPN or Zero Trust proxy")
        lines.append("  CLI: config firewall vip → edit <name> → set src-filter <allowed-ip>")
        lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    return all_findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import f, nv, nv_list  # noqa: E402,F401
from ..reports.text import ascii_table  # noqa: E402,F401
