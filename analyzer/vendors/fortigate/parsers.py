"""Readers that turn configuration sections into the dicts the audits check.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

from typing import Any, Dict, List, Tuple
from . import legacy as _legacy

# ─────────────────────────────────────────────────────────────────────────────
# Parsers  (one per config section)
# ─────────────────────────────────────────────────────────────────────────────

def parse_firewall_policies(t):   return extract_block(t, "firewall policy")
def parse_firewall_policies6(t):  return extract_block(t, "firewall policy6")
def parse_ssl_profiles(t):        return extract_block(t, "firewall ssl-ssh-profile")
def parse_av_profiles(t):         return extract_block(t, "antivirus profile")
def parse_ips_sensors(t):         return extract_block(t, "ips sensor")
def parse_wf_profiles(t):         return extract_block(t, "webfilter profile")
def parse_app_profiles(t):        return extract_block(t, "application list")
def parse_dns_profiles(t):        return extract_block(t, "dnsfilter profile")
def parse_waf_profiles(t):        return extract_block(t, "waf profile")
def parse_email_profiles(t):      return extract_block(t, "emailfilter profile")
def parse_video_profiles(t):      return extract_block(t, "videofilter profile")
def parse_file_filter(t):         return extract_block(t, "file-filter profile")
def parse_virtual_patch(t):       return extract_block(t, "virtual-patch profile")
def parse_sctp_filter(t):         return extract_block(t, "sctp-filter profile")
def parse_ssh_filter(t):          return extract_block(t, "ssh-filter profile")
def parse_llm_profiles(t):        return extract_block(t, "llm profile")
def parse_admins(t):              return extract_block(t, "system admin")
def parse_interfaces(t):          return extract_block(t, "system interface")
def parse_local_in(t):            return extract_block(t, "firewall local-in-policy")
def parse_local_in6(t):           return extract_block(t, "firewall local-in-policy6")
def parse_vpn_phase1(t):          return extract_block(t, "vpn ipsec phase1-interface")
def parse_vpn_phase2(t):          return extract_block(t, "vpn ipsec phase2-interface")
def parse_snmp_community(t):      return extract_block(t, "system snmp community")
def parse_snmp_user(t):           return extract_block(t, "system snmp user")
def parse_dos_policy(t):          return extract_block(t, "firewall DoS-policy")
def parse_ssl_vpn_portals(t):     return extract_block(t, "vpn ssl web portal")
def parse_system_global(t):       return extract_flat_block(t, "system global")
def parse_ha(t):                  return extract_flat_block(t, "system ha")
def parse_ssl_vpn_settings(t):    return extract_flat_block(t, "vpn ssl settings")
def parse_log_fortianalyzer(t):   return extract_flat_block(t, "log fortianalyzer setting")
def parse_log_fortianalyzer2(t):  return extract_flat_block(t, "log fortianalyzer2 setting")
def parse_log_fortianalyzer3(t):  return extract_flat_block(t, "log fortianalyzer3 setting")
def parse_log_syslogd(t):         return extract_flat_block(t, "log syslogd setting")
def parse_log_syslogd2(t):        return extract_flat_block(t, "log syslogd2 setting")
def parse_log_syslogd3(t):        return extract_flat_block(t, "log syslogd3 setting")
def parse_log_syslogd4(t):        return extract_flat_block(t, "log syslogd4 setting")
def parse_log_setting(t):         return extract_flat_block(t, "log setting")
def parse_log_eventfilter(t):     return extract_flat_block(t, "log eventfilter")
def parse_log_disk_setting(t):    return extract_flat_block(t, "log disk setting")
def parse_log_disk_filter(t):     return extract_flat_block(t, "log disk filter")
def parse_snmp_sysinfo(t):        return extract_flat_block(t, "system snmp sysinfo")
def parse_system_dns(t):          return extract_flat_block(t, "system dns")
def parse_system_csf(t):          return extract_flat_block(t, "system csf")
def parse_system_fips(t):         return extract_flat_block(t, "system fips-cc")
def parse_password_policy(t):     return extract_flat_block(t, "system password-policy")
def parse_system_ike(t):          return extract_flat_block(t, "system ike")
def parse_system_ssh(t):          return extract_flat_block(t, "system ssh-config")
def parse_system_fortiguard(t):   return extract_flat_block(t, "system fortiguard")

def parse_ntp(text: str) -> Dict[str, Any]:
    cfg = extract_flat_block(text, "system ntp")
    cfg["servers"] = list(extract_nested_block(text, "system ntp", "ntpserver").values())
    return cfg

# ─────────────────────────────────────────────────────────────────────────────
# SSL/SSH Profile — v6.x flat + v7/8 per-protocol sub-block parser
# ─────────────────────────────────────────────────────────────────────────────

def parse_ssl_profiles_v2(text: str) -> List[Dict[str, Any]]:
    """Every SSL/SSH profile (all VDOM sections), with <protocol>.<key> sub-block settings."""
    index = _legacy.index_for(text)
    if index is not None:
        return index.ssl_profiles()
    return scan_ssl_profiles(text)


def scan_ssl_profiles(text: str) -> List[Dict[str, Any]]:
    """Parse every SSL/SSH profile block, including repeated VDOM sections.

    Only top-level edit/next delimit profiles. Nested config sections may have
    their own edit/next commands (for example, ssl-exempt); those must never
    terminate or replace an enclosing inspection profile.
    """
    profiles: List[Dict[str, Any]] = []
    current = None
    in_block = False
    nested_blocks: List[str] = []
    protocols = {"https", "ftps", "imaps", "pop3s", "smtps", "ssh",
                 "dot", "quic", "ftp", "imap", "pop3", "smtp"}

    for raw in text.splitlines():
        line = raw.strip()
        if not in_block:
            if line == "config firewall ssl-ssh-profile":
                in_block = True
                current = None
                nested_blocks = []
            continue

        if line.startswith("config "):
            nested_blocks.append(line[7:].strip())
            continue

        if line == "end":
            if nested_blocks:
                nested_blocks.pop()
            else:
                if current is not None:
                    profiles.append(current)
                current = None
                in_block = False  # Continue: another VDOM may declare profiles.
            continue

        if nested_blocks:
            # Known per-protocol settings belong to the enclosing profile.
            # Ignore nested table rows, including their edit/next delimiters.
            if (current is not None and len(nested_blocks) == 1
                    and nested_blocks[0] in protocols and line.startswith("set ")):
                key, value = parse_set_line(line)
                if key:
                    current[f"{nested_blocks[0]}.{key}"] = value
            continue

        if line.startswith("edit "):
            if current is not None:
                profiles.append(current)
            current = {"_id": line.split(None, 1)[1].strip().strip('"')}
        elif line == "next":
            if current is not None:
                profiles.append(current)
            current = None
        elif line.startswith("set ") and current is not None:
            key, value = parse_set_line(line)
            if key:
                current[key] = value

    return profiles

# ─────────────────────────────────────────────────────────────────────────────
# AV Profile — v8.0 per-protocol sub-block parser
# ─────────────────────────────────────────────────────────────────────────────

def parse_av_profiles_v2(text: str) -> List[Dict[str, Any]]:
    """Antivirus profiles with FortiOS 7/8 per-protocol sub-blocks as <protocol>.<key>."""
    index = _legacy.index_for(text)
    if index is not None:
        return index.av_profiles()
    return scan_av_profiles(text)


def scan_av_profiles(text: str) -> List[Dict[str, Any]]:
    """
    Handles FortiOS 8.0 AV profile per-protocol sub-block structure.
    Flat keys: feature-set, av-virus-log, fortisandbox-mode, etc.
    Nested keys prefixed: http.av-scan, smtp.outbreak-prevention, etc.
    """
    lines = text.splitlines()
    profiles: List[Dict[str, Any]] = []
    in_block = False
    current: Dict[str, Any] = {}
    sub_name: str = ""
    sub_depth = 0

    PROTOS = {"http", "https", "ftp", "smtp", "pop3", "imap", "mapi",
              "nntp", "cifs", "ssh", "websocket", "content-disarm", "nac-quar"}

    for raw in lines:
        line = raw.strip()

        if line == "config antivirus profile":
            in_block = True
            current = {}
            sub_name = ""
            sub_depth = 0
            continue
        if not in_block:
            continue

        if line == "end" and sub_depth == 0:
            if current:
                profiles.append(current)
            break

        if line.startswith("edit "):
            if current:
                profiles.append(current)
            obj_id = line.split(None, 1)[1].strip().strip('"')
            current = {"_id": obj_id}
            sub_name = ""
            sub_depth = 0
            continue

        if line == "next":
            if current:
                profiles.append(current)
            current = {}
            sub_name = ""
            sub_depth = 0
            continue

        if line.startswith("config ") and sub_depth == 0:
            candidate = line[7:].strip()
            if candidate in PROTOS:
                sub_name = candidate
                sub_depth = 1
                continue
            else:
                sub_depth += 1
                continue

        if sub_depth > 0:
            if line.startswith("config "):
                sub_depth += 1
            elif line == "end":
                sub_depth -= 1
                if sub_depth == 0:
                    sub_name = ""
            elif line.startswith("set ") and sub_name:
                k, v = parse_set_line(line)
                if k:
                    current[f"{sub_name}.{k}"] = v
            continue

        if line.startswith("set "):
            k, v = parse_set_line(line)
            if k:
                current[k] = v

    return profiles


# Used inside functions only; imported last so modules can refer to each other.
from .core import (  # noqa: E402,F401
    extract_block, extract_flat_block, extract_nested_block, parse_set_line,
)
