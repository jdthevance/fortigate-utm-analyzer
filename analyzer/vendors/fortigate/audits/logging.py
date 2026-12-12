"""Logging checks.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from typing import Any, Dict, List, Tuple

# ── Logging ───────────────────────────────────────────────────────────────────

def logging_weaknesses(fa1, fa2, fa3, syslog1, syslog2, syslog3, syslog4,
                       log_cfg, evtfilter, disk_cfg, disk_filter, part=None) -> List[str]:
    """Logging checks.

    part None: everything (single-VDOM config). On multi-VDOM configs,
    "global" checks the device-wide destinations (FortiAnalyzer, syslog,
    disk) and "vdom" the per-VDOM event and log settings.
    """
    findings = []
    if part == "vdom":
        return findings + _logging_vdom_weaknesses(log_cfg, evtfilter)

    def check_fa(cfg, idx):
        status = nv(cfg.get("status", ""))
        server = nv(cfg.get("server", ""))
        enc    = nv(cfg.get("enc-algorithm", ""))
        rel    = nv(cfg.get("reliable", ""))
        if idx == 1 and status != "enable":
            findings.append(f(M, "Logging: FortiAnalyzer (FA1) not enabled — no centralized log management."))
        elif status == "enable":
            if not server:
                findings.append(f(M, f"Logging: FortiAnalyzer {idx} enabled but no server IP configured."))
            if enc in ("", "disable", "low"):
                findings.append(f(M, f"Logging: FortiAnalyzer {idx} log encryption disabled or low."))
            if rel != "enable":
                findings.append(f(I, f"Logging: FortiAnalyzer {idx} reliable delivery (TCP) not enabled — UDP may drop logs."))

    check_fa(fa1, 1); check_fa(fa2, 2); check_fa(fa3, 3)

    def check_syslog(cfg, idx):
        status = nv(cfg.get("status", ""))
        server = nv(cfg.get("server", ""))
        mode   = nv(cfg.get("mode", ""))
        enc    = nv(cfg.get("enc-algorithm", ""))
        if status == "enable":
            if not server:
                findings.append(f(M, f"Logging: syslogd{idx} enabled but no server configured."))
            if mode == "udp":
                findings.append(f(M, f"Logging: syslogd{idx} using UDP — logs may be lost under load; use TCP or TLS."))
            if enc not in ("high", ""):
                findings.append(f(I, f"Logging: syslogd{idx} not using TLS — log data in cleartext."))

    check_syslog(syslog1, 1); check_syslog(syslog2, 2)
    check_syslog(syslog3, 3); check_syslog(syslog4, 4)

    fa_active = any(nv(x.get("status", "")) == "enable" for x in [fa1, fa2, fa3])
    syslog_active = any(nv(x.get("status", "")) == "enable" for x in [syslog1, syslog2, syslog3, syslog4])
    if not fa_active and not syslog_active:
        findings.append(f(H, "Logging: no remote log destination (FortiAnalyzer or syslog) configured — logs local only."))

    if part is None:
        findings.extend(_logging_vdom_weaknesses(log_cfg, evtfilter))
    findings.extend(_logging_disk_weaknesses(disk_cfg))
    return findings


def _logging_vdom_weaknesses(log_cfg, evtfilter) -> List[str]:
    findings = []
    ev_cfg_chng = nv(evtfilter.get("admin", ""))
    ev_system   = nv(evtfilter.get("system", ""))
    ev_vpn      = nv(evtfilter.get("vpn", ""))

    if ev_cfg_chng == "disable":
        findings.append(f(H, "Logging: admin event logging disabled — configuration changes not logged."))
    if ev_system == "disable":
        findings.append(f(M, "Logging: system event logging disabled — system events (HA, link, etc.) not logged."))
    if ev_vpn == "disable":
        findings.append(f(M, "Logging: VPN event logging disabled — tunnel up/down events not captured."))

    log_invalid = nv(log_cfg.get("log-invalid-packet", ""))
    if log_invalid != "enable":
        findings.append(f(I, "Logging: log-invalid-packet not enabled — malformed/invalid packets not logged."))
    return findings


def _logging_disk_weaknesses(disk_cfg) -> List[str]:
    findings = []
    disk_status = nv(disk_cfg.get("status", ""))
    disk_full   = nv(disk_cfg.get("diskfull", ""))
    disk_roll   = nv(disk_cfg.get("roll-day", ""))

    if disk_status == "enable":
        if disk_full == "overwrite":
            findings.append(f(I, "Logging: disk-full action is overwrite — oldest logs will be lost on disk full."))
        if not disk_roll:
            findings.append(f(I, "Logging: disk log roll schedule not configured — logs may grow unbounded."))

    return findings


# Used inside functions only; imported last so modules can refer to each other.
from ..core import H, I, M, f, nv  # noqa: E402,F401
