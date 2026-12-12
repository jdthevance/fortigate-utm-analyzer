"""Interface exposure score and its text report.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple

# ═════════════════════════════════════════════════════════════════════════════
# MODULE: INTERFACE EXPOSURE SCORE
# ═════════════════════════════════════════════════════════════════════════════

# Exposure scoring weights per protocol (higher = worse exposure)
EXPOSURE_WEIGHTS = {
    "telnet":   10,   # cleartext — worst possible
    "http":     9,    # cleartext management
    "snmp":     8,    # community strings / info disclosure
    "ssh":      5,    # encrypted but brute-force target
    "https":    4,    # encrypted but still exposed GUI
    "ping":     2,    # ICMP recon
    "fmg-access": 7,  # FortiManager — management fabric
    "fabric":   6,    # Security Fabric on WAN
    "fnbam":    3,    # FortiAuthenticator
}

def interface_exposure_score(intf: Dict) -> Dict[str, Any]:
    """Compute an exposure score 0-10 for one interface."""
    name   = nv(intf.get("name", intf.get("_id","")))
    role   = nv(intf.get("role",""))
    aa     = nv(intf.get("allowaccess",""))
    typ    = nv(intf.get("type",""))
    ip     = nv(intf.get("ip",""))

    aa_parts = set(aa.lower().split())
    score = 0
    exposed = []
    for proto, weight in EXPOSURE_WEIGHTS.items():
        if proto in aa_parts:
            score += weight
            exposed.append(proto)

    # Normalize to 0-10
    max_possible = sum(EXPOSURE_WEIGHTS.values())
    normalized = round(min(10.0, (score / max_possible) * 10), 1)

    if normalized >= 8:
        grade = "CRITICAL EXPOSURE"
    elif normalized >= 6:
        grade = "HIGH EXPOSURE"
    elif normalized >= 4:
        grade = "MEDIUM EXPOSURE"
    elif normalized >= 2:
        grade = "LOW EXPOSURE"
    else:
        grade = "MINIMAL"

    return {
        "name": name, "role": role, "ip": ip, "type": typ,
        "exposed_protos": exposed, "raw_score": score,
        "normalized": normalized, "grade": grade,
    }


def generate_interface_exposure_report(interfaces: List[Dict], out_path: Path) -> List[str]:
    findings = []
    W = 80
    lines = []
    lines.append("=" * W)
    lines.append(" INTERFACE EXPOSURE SCORE REPORT ".center(W, "="))
    lines.append("=" * W)
    lines.append("")
    lines.append("  Exposure score measures how much management/risky access is enabled")
    lines.append("  on each interface. Score 0=minimal exposure, 10=maximum exposure.")
    lines.append("")

    scored = [interface_exposure_score(i) for i in interfaces]
    scored.sort(key=lambda x: x["normalized"], reverse=True)

    lines.append("─" * W)
    lines.append(f"  {'Interface':<20} {'Role':<8} {'IP':<20} {'Exposed Protocols':<30} {'Score'}")
    lines.append("─" * W)

    for s in scored:
        protos_str = " ".join(s["exposed_protos"]) if s["exposed_protos"] else "(none)"
        score_bar  = "█" * int(s["normalized"]) + "░" * (10 - int(s["normalized"]))
        lines.append(f"  {s['name']:<20} {s['role']:<8} {s['ip']:<20} {protos_str:<30} "
                     f"{s['normalized']}/10")
        lines.append(f"  {'':20} {'':8} {'':20} [{score_bar}] {s['grade']}")
        lines.append("")

    lines.append("─" * W)
    lines.append("  DETAILED FINDINGS")
    lines.append("─" * W)
    lines.append("")

    for s in scored:
        if s["normalized"] == 0:
            continue
        name = s["name"]
        role = s["role"]
        score = s["normalized"]

        # Generate findings per exposed protocol
        for proto in s["exposed_protos"]:
            weight = EXPOSURE_WEIGHTS.get(proto, 1)
            if proto == "telnet":
                findings.append(f(C, f"Interface '{name}' ({role}): Telnet enabled — "
                                    "cleartext management. Remove immediately. "
                                    f"CLI: config system interface → edit {name} → "
                                    "set allowaccess (list without telnet)"))
            elif proto == "http":
                sev = C if role == "wan" else H
                findings.append(f(sev, f"Interface '{name}' ({role}): HTTP enabled — "
                                      "cleartext management. Replace with HTTPS only."))
            elif proto == "snmp":
                sev = C if role == "wan" else H
                findings.append(f(sev, f"Interface '{name}' ({role}): SNMP enabled — "
                                      f"{'WAN-facing SNMP is critical risk' if role=='wan' else 'restrict to management VLAN'}."))
            elif proto == "ssh" and role == "wan":
                findings.append(f(H, f"Interface '{name}' (WAN): SSH exposed to internet — "
                                    "restrict via local-in-policy to admin IPs only."))
            elif proto == "https" and role == "wan":
                findings.append(f(H, f"Interface '{name}' (WAN): HTTPS management on WAN — "
                                    "restrict via local-in-policy or remove from allowaccess."))
            elif proto == "ping" and role == "wan":
                findings.append(f(M, f"Interface '{name}' (WAN): ICMP ping enabled — "
                                    "aids attacker recon. Disable on WAN."))
            elif proto == "fmg-access":
                sev = H if role == "wan" else I
                findings.append(f(sev, f"Interface '{name}' ({role}): FortiManager access enabled — "
                                      f"{'should never be on WAN' if role=='wan' else 'verify FMG IP restriction'}."))
            elif proto == "fabric" and role == "wan":
                findings.append(f(H, f"Interface '{name}' (WAN): Security Fabric on WAN — "
                                    "Fabric protocol should not face internet."))

        # Overall score finding
        if score >= 8:
            findings.append(f(C, f"Interface '{name}' exposure score {score}/10 ({s['grade']}) — "
                                "multiple risky protocols enabled. Immediate hardening required."))
        elif score >= 6:
            findings.append(f(H, f"Interface '{name}' exposure score {score}/10 ({s['grade']}) — "
                                "significant management attack surface. Review and restrict."))
        elif score >= 4 and role == "wan":
            findings.append(f(M, f"Interface '{name}' (WAN) exposure score {score}/10 — "
                                "above acceptable threshold for internet-facing interfaces."))

    if findings:
        for fn in findings:
            sev  = fn.split(":")[0]
            body = ":".join(fn.split(":")[1:]).strip()
            icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
            lines.append(f"  {icon} [{sev}] {body}")
    else:
        lines.append("  ✅ No interface exposure issues found.")
    lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    return findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import C, H, I, M, f, nv  # noqa: E402,F401
