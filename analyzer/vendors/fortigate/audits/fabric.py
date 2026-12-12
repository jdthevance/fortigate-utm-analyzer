"""Fabric connector and external resource audit and its text report.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from pathlib import Path
from typing import Any, Dict, List, Tuple

# ═════════════════════════════════════════════════════════════════════════════
# MODULE: FABRIC CONNECTOR / EXTERNAL RESOURCE AUDIT
# AWS, Azure, GCP, Entra ID, EMS, ZTNA, SASE, FortiNAC
# ═════════════════════════════════════════════════════════════════════════════

def parse_fabric_connectors(t):     return extract_block(t, "system external-resource")
def parse_system_connector(t):      return extract_block(t, "system connector")
def parse_ems_settings(t):          return extract_flat_block(t, "endpoint-control fctems")
def parse_ztna_settings(t):         return extract_flat_block(t, "firewall access-proxy")
def parse_sase_connector(t):        return extract_flat_block(t, "system fortisase")
def parse_fnac_settings(t):         return extract_flat_block(t, "user fsso")
def parse_fortindr_settings(t):     return extract_flat_block(t, "system fortindr")
def parse_cloud_connectors(t):
    """Parse all cloud/fabric connector block types."""
    results = {}
    for block in ("system sdn-connector",):
        objs = extract_block(t, block)
        if objs:
            results[block] = objs
    return results


def fabric_connector_weaknesses(connector: Dict) -> List[str]:
    """Audit a single fabric/SDN connector."""
    findings = []
    name     = nv(connector.get("name", connector.get("_id","")))
    typ      = nv(connector.get("type",""))
    status   = nv(connector.get("status","enable"))
    server   = nv(connector.get("server","")) or nv(connector.get("server-ip",""))
    verify   = nv(connector.get("verify-certificate",""))
    use_meta = nv(connector.get("use-metadata-iam",""))
    access_k = nv(connector.get("access-key",""))
    secret_k = nv(connector.get("secret-key",""))
    tenant   = nv(connector.get("tenant-id",""))
    client_i = nv(connector.get("client-id",""))
    client_s = nv(connector.get("client-secret",""))
    region   = nv(connector.get("region",""))
    update_i = nv(connector.get("update-interval",""))

    if status == "disable":
        findings.append(f(I, f"Connector '{name}' ({typ}): disabled — "
                            "if no longer needed, remove to reduce attack surface."))
        return findings

    # Certificate validation
    if verify in ("", "disable"):
        findings.append(f(H, f"Connector '{name}' ({typ}): verify-certificate disabled — "
                            "connector will accept ANY TLS certificate from the cloud provider API. "
                            "MITM possible if DNS is poisoned. "
                            "CLI: set verify-certificate enable"))

    # AWS-specific
    if typ in ("aws","amazon"):
        if access_k and secret_k:
            findings.append(f(H, f"Connector '{name}' (AWS): using static access-key/secret-key — "
                                "long-lived credentials are high risk if config backup is exposed. "
                                "Switch to IAM role with use-metadata-iam enable."))
        if use_meta != "enable" and not (access_k and secret_k):
            findings.append(f(M, f"Connector '{name}' (AWS): use-metadata-iam not enabled and "
                                "no credentials visible — verify authentication method."))
        if not region:
            findings.append(f(I, f"Connector '{name}' (AWS): no region set — connector may query wrong endpoint."))

    # Azure-specific
    if typ in ("azure","microsoft"):
        if client_s:
            findings.append(f(H, f"Connector '{name}' (Azure): client-secret stored in config — "
                                "treat config backup as a secret. Prefer managed identity where possible."))
        if not tenant:
            findings.append(f(M, f"Connector '{name}' (Azure): tenant-id not set."))
        if not client_i:
            findings.append(f(M, f"Connector '{name}' (Azure): client-id not set."))

    # GCP-specific
    if typ in ("gcp","google"):
        if not server:
            findings.append(f(M, f"Connector '{name}' (GCP): no service account / server configured."))

    # Update interval
    try:
        ui = int(update_i)
        if ui > 3600:
            findings.append(f(M, f"Connector '{name}' ({typ}): update-interval {ui}s ({ui//60}min) — "
                                "stale dynamic address objects; consider ≤ 60s for cloud environments."))
        elif ui < 30:
            findings.append(f(I, f"Connector '{name}' ({typ}): update-interval {ui}s — "
                                "very frequent API polling; verify rate limits with cloud provider."))
    except (ValueError, TypeError):
        pass

    return findings


def ems_weaknesses(cfg: Dict) -> List[str]:
    """Audit EMS (Endpoint Management Server) integration."""
    findings = []
    server   = nv(cfg.get("server",""))
    status   = nv(cfg.get("status",""))
    verify   = nv(cfg.get("https-connection-verify",""))
    call_to  = nv(cfg.get("call-timeout",""))
    cert_fpr = nv(cfg.get("certificate-fingerprint",""))
    pull_cfg = nv(cfg.get("pull-sysinfo",""))
    pull_av  = nv(cfg.get("pull-av-status",""))
    pull_vul = nv(cfg.get("pull-vulnerabilities",""))

    if not server:
        findings.append(f(I, "EMS: no EMS server configured — endpoint posture check and "
                            "ZTNA tag-based policies require EMS integration."))
        return findings

    if status != "enable":
        findings.append(f(M, "EMS: EMS integration disabled — endpoint compliance "
                            "enforcement and ZTNA tags not active."))

    if verify in ("", "disable"):
        findings.append(f(H, "EMS: https-connection-verify disabled — FortiGate will not "
                            "validate EMS server certificate. MITM possible."))

    if not cert_fpr:
        findings.append(f(M, "EMS: certificate-fingerprint not set — without fingerprint "
                            "pinning, any cert from the EMS server is accepted."))

    if pull_vul != "enable":
        findings.append(f(M, "EMS: pull-vulnerabilities not enabled — vulnerability status "
                            "of endpoints not used for policy enforcement."))

    if pull_av != "enable":
        findings.append(f(I, "EMS: pull-av-status not enabled — AV compliance of endpoints "
                            "not checked."))

    return findings


def ztna_weaknesses(cfg: Dict, policies: List[Dict]) -> List[str]:
    """Audit ZTNA configuration."""
    findings = []

    # Check ZTNA usage in policies
    ztna_enabled_policies = [
        p for p in policies if nv(p.get("ztna-status","")) == "enable"
    ]
    total_accept = [p for p in policies if nv(p.get("action","")) == "accept"]

    if not ztna_enabled_policies:
        findings.append(f(I, "ZTNA: no policies have ztna-status enabled — "
                            "Zero Trust Network Access not enforced on any traffic flow. "
                            "Consider enabling ZTNA on internet-facing access policies."))
    else:
        pct = 100 * len(ztna_enabled_policies) // len(total_accept) if total_accept else 0
        if pct < 30:
            findings.append(f(I, f"ZTNA: only {len(ztna_enabled_policies)}/{len(total_accept)} "
                                f"accept policies ({pct}%) have ZTNA enabled — "
                                "consider broader Zero Trust enforcement."))

    # Check ZTNA EMS tag usage
    ztna_tag_policies = [
        p for p in policies
        if nv(p.get("ztna-ems-tag","")) or nv(p.get("ztna-device-ownership",""))
    ]
    if ztna_enabled_policies and not ztna_tag_policies:
        findings.append(f(M, "ZTNA: ZTNA enabled on policies but no EMS tags or device ownership "
                            "checks configured — ZTNA enforcement is incomplete without posture checks."))

    return findings


def sase_weaknesses(cfg: Dict) -> List[str]:
    """Audit FortiSASE connector."""
    findings = []
    status   = nv(cfg.get("status",""))
    server   = nv(cfg.get("server",""))
    interface = nv(cfg.get("interface",""))

    if not cfg or not status:
        findings.append(f(I, "SASE: FortiSASE connector not configured — "
                            "cloud-delivered security service not integrated."))
        return findings

    if status != "enable":
        findings.append(f(I, "SASE: FortiSASE configured but disabled."))

    if not server:
        findings.append(f(M, "SASE: no SASE server endpoint configured."))

    return findings


def generate_fabric_connector_report(
    fabric_connectors: List[Dict],
    cloud_connectors:  Dict,
    ems_cfg:           Dict,
    ztna_cfg:          Dict,
    sase_cfg:          Dict,
    policies:          List[Dict],
    out_path:          Path,
    part=None,
) -> List[str]:
    all_findings = []
    W = 80
    lines = []
    lines.append("=" * W)
    lines.append(" FABRIC CONNECTOR / CLOUD INTEGRATION AUDIT ".center(W, "="))
    lines.append("=" * W)
    lines.append("")

    # SDN Connectors (AWS, Azure, GCP, etc.)
    sdn_list = cloud_connectors.get("system sdn-connector", [])
    lines.append("─" * W)
    lines.append(f"  SDN / CLOUD CONNECTORS  ({len(sdn_list)} found)")
    lines.append("─" * W)
    lines.append("")
    if sdn_list:
        for conn in sdn_list:
            name = nv(conn.get("name", conn.get("_id","")))
            typ  = nv(conn.get("type",""))
            stat = nv(conn.get("status","enable"))
            rows = [
                ("Connector Name",   name),
                ("Type",             typ),
                ("Status",           stat),
                ("Server/Endpoint",  nv(conn.get("server","")) or nv(conn.get("server-ip","")) or "(cloud metadata)"),
                ("Update Interval",  nv(conn.get("update-interval","")) + "s" if conn.get("update-interval") else "(default)"),
                ("Verify Cert",      nv(conn.get("verify-certificate",""))),
                ("Use Metadata IAM", nv(conn.get("use-metadata-iam",""))),
            ]
            lines.append(ascii_table(rows, f"SDN Connector: {name} ({typ})"))
            w = fabric_connector_weaknesses(conn)
            all_findings.extend(w)
            for fn in w:
                sev  = fn.split(":")[0]
                body = ":".join(fn.split(":")[1:]).strip()
                icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
                lines.append(f"  {icon} [{sev}] {body}")
            lines.append("")
    else:
        lines.append("  No SDN/Cloud connectors configured.")
        lines.append("")

    # External Resources
    lines.append("─" * W)
    lines.append(f"  EXTERNAL RESOURCES  ({len(fabric_connectors)} found)")
    lines.append("─" * W)
    for res in fabric_connectors:
        name    = nv(res.get("name", res.get("_id","")))
        typ     = nv(res.get("type",""))
        uri     = nv(res.get("resource",""))
        status  = nv(res.get("status","enable"))
        refresh = nv(res.get("refresh-rate",""))
        verify  = nv(res.get("server-identity-check",""))

        rows = [
            ("Name",           name),
            ("Type",           typ),
            ("Status",         status),
            ("URI",            uri[:60] if uri else "(none)"),
            ("Refresh Rate",   refresh + "s" if refresh else "(default)"),
            ("Cert Verify",    verify),
        ]
        lines.append(ascii_table(rows))

        # External resource findings
        if verify in ("", "disable"):
            fn = f(M, f"External Resource '{name}': server-identity-check disabled — "
                       "FortiGate will not verify the TLS certificate of the threat feed source.")
            all_findings.append(fn)
            lines.append(f"  🟡 [MEDIUM] {':'.join(fn.split(':')[1:]).strip()}")
        if not uri:
            fn = f(M, f"External Resource '{name}': no resource URI configured.")
            all_findings.append(fn)
            lines.append(f"  🟡 [MEDIUM] {':'.join(fn.split(':')[1:]).strip()}")
        if status == "disable":
            fn = f(I, f"External Resource '{name}': disabled — threat feed not active.")
            all_findings.append(fn)
            lines.append(f"  🔵 [INFO] {':'.join(fn.split(':')[1:]).strip()}")
        lines.append("")

    if part != "vdom":
        # EMS
        lines.append("─" * W)
        lines.append("  EMS (ENDPOINT MANAGEMENT SERVER) INTEGRATION")
        lines.append("─" * W)
        w = ems_weaknesses(ems_cfg)
        all_findings.extend(w)
        if ems_cfg.get("server"):
            rows = [
                ("EMS Server",    nv(ems_cfg.get("server",""))),
                ("Status",        nv(ems_cfg.get("status",""))),
                ("Cert Verify",   nv(ems_cfg.get("https-connection-verify",""))),
                ("Cert Fingerprint", nv(ems_cfg.get("certificate-fingerprint","")) or "(not set)"),
                ("Pull Vuln",     nv(ems_cfg.get("pull-vulnerabilities",""))),
                ("Pull AV Status",nv(ems_cfg.get("pull-av-status",""))),
            ]
            lines.append(ascii_table(rows))
        for fn in w:
            sev  = fn.split(":")[0]
            body = ":".join(fn.split(":")[1:]).strip()
            icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
            lines.append(f"  {icon} [{sev}] {body}")
        if not w:
            lines.append("  ✅ EMS configuration looks good." if ems_cfg.get("server") else "  EMS not configured.")
        lines.append("")

    else:
        lines.append("  EMS: device-wide setting, reported in the global report.")
        lines.append("")

    if part != "global":
        # ZTNA
        lines.append("─" * W)
        lines.append("  ZTNA (ZERO TRUST NETWORK ACCESS)")
        lines.append("─" * W)
        w = ztna_weaknesses(ztna_cfg, policies)
        all_findings.extend(w)
        ztna_pol_count = sum(1 for p in policies if nv(p.get("ztna-status","")) == "enable")
        lines.append(f"  Policies with ZTNA enabled: {ztna_pol_count}")
        for fn in w:
            sev  = fn.split(":")[0]
            body = ":".join(fn.split(":")[1:]).strip()
            icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
            lines.append(f"  {icon} [{sev}] {body}")
        if not w:
            lines.append("  ✅ ZTNA configured and in use.")
        lines.append("")

    else:
        lines.append("  ZTNA: per-VDOM policies, reported in each VDOM report.")
        lines.append("")

    if part != "vdom":
        # SASE
        lines.append("─" * W)
        lines.append("  FORTISASE CONNECTOR")
        lines.append("─" * W)
        w = sase_weaknesses(sase_cfg)
        all_findings.extend(w)
        for fn in w:
            sev  = fn.split(":")[0]
            body = ":".join(fn.split(":")[1:]).strip()
            icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","INFO":"🔵"}.get(sev,"  ")
            lines.append(f"  {icon} [{sev}] {body}")
        if not w:
            lines.append("  ✅ FortiSASE configured." if sase_cfg.get("status") else "  FortiSASE not configured.")
        lines.append("")

    else:
        lines.append("  FortiSASE: device-wide setting, reported in the global report.")
        lines.append("")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    return all_findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import H, I, M, extract_block, extract_flat_block, f, nv  # noqa: E402,F401
from ..reports.text import ascii_table  # noqa: E402,F401
