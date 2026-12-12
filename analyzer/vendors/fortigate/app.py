"""The FortiGate audit command (utm.py): options, per-VDOM orchestration, output.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

try:  # policy analysis engine (python3 -m policyaudit)
    from policyaudit import cli as _policyaudit_cli
except ImportError:  # running without the policyaudit folder: -pa is unavailable
    _policyaudit_cli = None

# ─────────────────────────────────────────────────────────────────────────────
# Offline HTML reporting. Legacy strings remain the summary's source of truth.
# ─────────────────────────────────────────────────────────────────────────────

AUDIT_DOMAINS = (
    'Firewall Policies', 'SSL Inspection', 'Antivirus Profiles', 'IPS Sensors',
    'Web Filter', 'App Control', 'DNS Filter', 'WAF Profiles', 'Email Filter',
    'Video Filter', 'File Filter', 'Virtual Patch', 'LLM Profiles', 'VPN Phase1',
    'VPN Phase2', 'SSL-VPN', 'SSL-VPN Portals', 'HA Config', 'Logging',
    'DoS Policies', 'Anti-DoS Policies', 'Anti-DoS IPS', 'Anti-DoS Hardening',
    'Admin Accounts', 'Interfaces', 'Global Hardening', 'Password Policy',
    'SSH Config', 'NTP', 'Local-in', 'SNMP', 'System DNS', 'IKE Global',
    'Security Fabric', 'FIPS-CC', 'FortiGuard', 'Policy Intelligence',
    'Unused Objects', 'VIP Security', 'SD-WAN', 'Interface Exposure',
    'Certificates', 'Fabric Connectors', 'AI/LLM Security', 'Enhanced Local-in',
    'BGP Security', 'RADIUS', 'LDAP', 'SAML', 'Admin MFA', 'Policy Analysis',
)


class ReportOutput:
    """A per-run output sink retaining report guidance before writing to disk.

    No generated TXT file is read or scraped. The complete legacy report is a
    shared technical reference, not falsely attributed to an individual finding.
    """
    def __init__(self, path, references, redactor=None):
        self.path = Path(path)
        self.references = references
        self.redactor = redactor

    def __str__(self):
        return str(self.path)

    def write_text(self, content, encoding='utf-8'):
        if self.redactor is not None:
            content = self.redactor.text(content)
        if self.references is not None:
            self.references[self.path.name] = content
        return self.path.write_text(content, encoding=encoding)

    def with_suffix(self, suffix):
        return self.path.with_suffix(suffix)


def typed_findings_document(all_findings, pa_result, config_text, config_path, redact=None):
    """All findings of a run in the typed schema (analyzer.findings)."""
    from analyzer import findings as typed
    items = []
    for domain, found in all_findings.items():
        if domain == "Policy Analysis" and pa_result is not None:
            items.extend(typed.from_engine(fd, domain) for fd in pa_result.findings)
        else:
            items.extend(typed.from_legacy(domain, fd, details=finding_details(fd, ref))
                         for fd, ref in zip(found, objects_of(found)))
    meta = detect_metadata(config_text, config_path)
    meta.pop("generated_at", None)  # same input, same document
    return typed.document(items, meta, redact)


def main():
    parser = argparse.ArgumentParser(
        description="FortiGate UTM Security Analyzer v4.1.0 — FortiOS 6.x/7.x/8.0 deep config audit.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 utm.py -c fw.conf --all               # full audit
  python3 utm.py -c fw.conf -f -av -s --summary # core + system + summary
  python3 utm.py -c fw.conf -vpn -sslvpn        # VPN focus
  python3 utm.py -c fw.conf -utm                # all UTM profiles
        """
    )
    parser.add_argument("-c", "--config", required=True, help="FortiGate config file (show full-configuration)")
    parser.add_argument("-f",      action="store_true", help="Firewall policy audit (IPv4+IPv6)")
    parser.add_argument("-i",      action="store_true", help="SSL/SSH inspection profile audit")
    parser.add_argument("-av",     action="store_true", help="Antivirus profile audit (8.0 sub-block aware)")
    parser.add_argument("-ips",    action="store_true", help="IPS sensor audit")
    parser.add_argument("-wf",     action="store_true", help="Web filter profile audit")
    parser.add_argument("-app",    action="store_true", help="Application control profile audit")
    parser.add_argument("-dns",    action="store_true", help="DNS filter profile audit")
    parser.add_argument("-waf",    action="store_true", help="WAF profile audit")
    parser.add_argument("-email",  action="store_true", help="Email filter profile audit")
    parser.add_argument("-video",  action="store_true", help="Video filter profile audit")
    parser.add_argument("-file",   action="store_true", help="File filter profile audit")
    parser.add_argument("-vpatch", action="store_true", help="Virtual patch profile audit")
    parser.add_argument("-llm",    action="store_true", help="LLM profile audit (FortiOS 8.0)")
    parser.add_argument("-utm",    action="store_true", help="All UTM profile audits in one report")
    parser.add_argument("-vpn",    action="store_true", help="IPsec VPN Phase1+Phase2 audit")
    parser.add_argument("-sslvpn", action="store_true", help="SSL-VPN settings + portals audit")
    parser.add_argument("-ha",     action="store_true", help="HA configuration audit")
    parser.add_argument("-log",    action="store_true", help="Logging audit (FA1-3, syslogd1-4, disk, events)")
    parser.add_argument("-dos",       action="store_true", help="Basic DoS policy audit")
    parser.add_argument("-antidos",   action="store_true", help="Full Anti-DoS protection audit (policies, IPS anomalies, NP offload, session limits, hardening)")
    parser.add_argument("-intel",     action="store_true", help="Policy intelligence: shadowed rules, duplicates, coverage statistics")
    parser.add_argument("-unused",    action="store_true", help="Unused objects: addresses, groups, services, VIPs, IP pools, schedules")
    parser.add_argument("-vip",       action="store_true", help="VIP/port-forward security audit (exposed ports, risky services, source filtering)")
    parser.add_argument("-sdwan",     action="store_true", help="SD-WAN audit (health checks, SLA thresholds, member monitoring)")
    parser.add_argument("-iface",     action="store_true", help="Interface exposure score report")
    parser.add_argument("-cert",      action="store_true", help="Certificate audit (expiry, key size, self-signed)")
    parser.add_argument("-fabric",    action="store_true", help="Fabric connector audit (AWS/Azure/GCP, EMS, ZTNA, SASE, external resources)")
    parser.add_argument("-ai",        action="store_true", help="AI/LLM application audit (ChatGPT, Gemini, DeepSeek, data sovereignty, LLM profiles)")
    parser.add_argument("-s",      action="store_true", help="System hardening (admin, interface, global, SNMP, SSH, NTP, DNS, CSF, FIPS, IKE, local-in)")
    parser.add_argument("--summary", action="store_true", help="Executive summary + JSON export")
    parser.add_argument('-bgp', '--bgp', action='store_true', help='VDOM-aware BGP configuration security audit')
    parser.add_argument('-auth', '--auth', action='store_true', help='RADIUS, LDAP, SAML and administrator MFA audits')
    parser.add_argument('--radius', action='store_true', help='RADIUS hardening audit')
    parser.add_argument('--ldap', action='store_true', help='LDAP hardening audit')
    parser.add_argument('--saml', action='store_true', help='SAML hardening audit')
    parser.add_argument('--mfa', action='store_true', help='Administrator MFA audit (included in -s)')
    parser.add_argument("--html", action="store_true", help="Additional self-contained offline HTML report (explicit opt-in)")
    parser.add_argument("--out-dir", "--output-dir", default=None, metavar="DIRECTORY",
                        help="Write reports to DIRECTORY (default: input filename without extension)")
    parser.add_argument("-pa", "--policy-analysis", dest="pa", action="store_true",
                        help="Policy analysis engine: object-aware shadowing and partial overlap, "
                             "duplicates, redundancy, trust relationships, permissive objects, service "
                             "exposure, internet access, inspection, logging, usage, ordering, exposure risk")
    parser.add_argument("--allow-incomplete", action="store_true",
                        help="Audit a truncated or malformed config anyway (reports are marked INCOMPLETE)")
    if _policyaudit_cli is not None:
        _policyaudit_cli.add_arguments(parser, standalone=False)
    parser.add_argument("--fail-on", choices=["critical", "high", "medium"], default=None,
                        help="Exit with code 1 when a finding at or above this severity exists (for CI)")
    parser.add_argument("--findings-json", action="store_true",
                        help="Also write <config>_findings.json: every finding in the typed schema "
                             "(rule ID, severity, VDOM, object, evidence, fingerprint). Redacted "
                             "unless --no-redact.")
    parser.add_argument("--no-redact", action="store_true",
                        help="Keep configured secret values in TXT/JSON reports (HTML is always redacted)")
    parser.add_argument("--all",   action="store_true", help="Run all audit modules")

    args = parser.parse_args()

    if args.all:
        for attr in ["f","i","av","ips","wf","app","dns","waf","email","video","file",
                     "vpatch","llm","utm","vpn","sslvpn","ha","log","dos","antidos",
                     "intel","unused","vip","sdwan","iface","cert","fabric","ai",
                     "s","summary","bgp","auth","pa"]:
            setattr(args, attr, True)

    try:
        cfg_text, dropped_bytes, first_bad = read_config_checked(args.config)
    except OSError as exc:
        print(f"error: cannot read config '{args.config}': {exc.strerror or exc}", file=sys.stderr)
        sys.exit(2)
    base = Path(args.config).name

    # A truncated backup must not get a full scored report: missing blocks would
    # look like "feature disabled" findings. Structural errors only; stray lines
    # such as a pasted CLI prompt are tolerated.
    _, tree_errors = parse_config_tree(cfg_text)
    structural = [e for e in tree_errors if "unsupported configuration statement" not in e
                  and "assignment outside block" not in e]
    run_notes = []
    if dropped_bytes:
        run_notes.append(f"{dropped_bytes} byte(s) in the config are not valid UTF-8 and were ignored "
                         f"(first at byte offset {first_bad}). Check that the backup is not damaged.")
        print("WARNING: " + run_notes[-1], file=sys.stderr)
    if structural:
        if not args.allow_incomplete:
            print("error: the configuration is incomplete or malformed, so it was not audited:", file=sys.stderr)
            for e in structural[:10]:
                print("  " + e, file=sys.stderr)
            print("Use --allow-incomplete to audit it anyway (reports will be marked INCOMPLETE).", file=sys.stderr)
            sys.exit(2)
        run_notes.append("INCOMPLETE CONFIGURATION: " + "; ".join(structural[:5]) +
                         ". Findings may be wrong or missing.")
        print("WARNING: " + run_notes[-1], file=sys.stderr)
    vdom_split = split_vdoms(cfg_text)
    if vdom_split is not None:
        names = ", ".join(vdom_split[1])
        run_notes.append(f"Multi-VDOM config: legacy audit domains were run once for global settings "
                         f"and separately for each VDOM ({names}). Findings are labelled with their VDOM; "
                         f"device-wide settings are reported once, under global.")
        print("NOTE: " + run_notes[-1], file=sys.stderr)
    else:
        legacy_vdom = vdom_coverage_note(cfg_text)
        if legacy_vdom:
            run_notes.append(legacy_vdom)
            print("WARNING: " + legacy_vdom, file=sys.stderr)

    out_dir = (Path(args.out_dir).expanduser() if args.out_dir is not None
               else Path(base).with_suffix(""))
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        parser.error(f"Cannot create output directory '{out_dir}': {exc}")

    references = {} if args.html else None

    # One redactor per run: building it parses the whole config.
    _redactor_cache = []
    def get_redactor():
        if not _redactor_cache:
            _redactor_cache.append(ReportRedactor(cfg_text))
        return _redactor_cache[0]
    text_redactor = None if args.no_redact else get_redactor()

    def scoped_out(tag):
        def out(suffix):
            path = out_dir / f"{base}{tag}{suffix}"
            return path if suffix == "_SUMMARY.txt" else ReportOutput(path, references, text_redactor)
        return out
    out = scoped_out("")

    print(f"[*] Parsing config: {args.config}")

    def run_legacy(cfg_text, out, scope=None, scope_label="", local_text=None):
        """Run the original (block-based) audit domains on one config text.

        scope None    : single-VDOM config, every domain (original behaviour).
        scope "global": global settings of a multi-VDOM config, run once.
        scope "vdom"  : one VDOM's settings, with global settings prepended
                        (``local_text`` is the VDOM's own text).

        Areas that mix device-wide and per-VDOM settings (logging, anti-DoS
        hardening, certificates, Fabric connectors) report the device-wide
        part once, in the global scope; certificates and connectors are
        audited in the scope where the config defines them.
        """
        part = scope  # None, "global" or "vdom"
        own_text = local_text if scope == "vdom" and local_text is not None else cfg_text
        vd = scope in (None, "vdom")
        gl = scope in (None, "global")
        label = "" if scope is None else f" ({scope_label})"
        policies       = parse_firewall_policies(cfg_text)
        policies6      = parse_firewall_policies6(cfg_text)
        ssl_profiles   = parse_ssl_profiles_v2(cfg_text)
        av_profiles    = parse_av_profiles_v2(cfg_text)
        ips_sensors    = parse_ips_sensors(cfg_text)
        wf_profiles    = parse_wf_profiles(cfg_text)
        app_profiles   = parse_app_profiles(cfg_text)
        dns_profiles   = parse_dns_profiles(cfg_text)
        waf_profiles   = parse_waf_profiles(cfg_text)
        email_profiles = parse_email_profiles(cfg_text)
        video_profiles = parse_video_profiles(cfg_text)
        file_filter    = parse_file_filter(cfg_text)
        vpatch_profs   = parse_virtual_patch(cfg_text)
        ssh_filter_p   = parse_ssh_filter(cfg_text)
        llm_profiles   = parse_llm_profiles(cfg_text)
        admins         = parse_admins(cfg_text)
        interfaces     = parse_interfaces(cfg_text)
        local_in       = parse_local_in(cfg_text)
        local_in6      = parse_local_in6(cfg_text)
        global_cfg     = parse_system_global(cfg_text)
        pw_policy_cfg  = parse_password_policy(cfg_text)
        ssh_cfg        = parse_system_ssh(cfg_text)
        ntp_cfg        = parse_ntp(cfg_text)
        snmp_info      = parse_snmp_sysinfo(cfg_text)
        snmp_comm      = parse_snmp_community(cfg_text)
        snmp_users     = parse_snmp_user(cfg_text)
        dns_cfg        = parse_system_dns(cfg_text)
        csf_cfg        = parse_system_csf(cfg_text)
        fips_cfg       = parse_system_fips(cfg_text)
        ike_cfg        = parse_system_ike(cfg_text)
        fg_cfg         = parse_system_fortiguard(cfg_text)
        phase1         = parse_vpn_phase1(cfg_text)
        phase2         = parse_vpn_phase2(cfg_text)
        ha_cfg         = parse_ha(cfg_text)
        ssl_vpn_cfg    = parse_ssl_vpn_settings(cfg_text)
        ssl_vpn_portals= parse_ssl_vpn_portals(cfg_text)
        fa1            = parse_log_fortianalyzer(cfg_text)
        fa2            = parse_log_fortianalyzer2(cfg_text)
        fa3            = parse_log_fortianalyzer3(cfg_text)
        syslog1        = parse_log_syslogd(cfg_text)
        syslog2        = parse_log_syslogd2(cfg_text)
        syslog3        = parse_log_syslogd3(cfg_text)
        syslog4        = parse_log_syslogd4(cfg_text)
        log_cfg        = parse_log_setting(cfg_text)
        evtfilter      = parse_log_eventfilter(cfg_text)
        disk_cfg       = parse_log_disk_setting(cfg_text)
        disk_filter    = parse_log_disk_filter(cfg_text)
        dos_policies      = parse_dos_policy(cfg_text)
        dos_policies_full = parse_dos_policy_full(cfg_text)
        np_cfg            = parse_np_global(cfg_text)
        res_limit         = parse_system_resource_limit(cfg_text)
        global_dos        = parse_system_global_dos(cfg_text)
        addr_objs         = parse_address_objects(cfg_text)
        addr_groups       = parse_address_groups(cfg_text)
        svc_custom        = parse_service_custom(cfg_text)
        svc_groups        = parse_service_groups(cfg_text)
        vip_objs          = parse_vip_objects(cfg_text)
        vip_groups        = parse_vip_groups(cfg_text)
        ip_pools          = parse_ip_pools(cfg_text)
        schedules         = parse_schedules(cfg_text)
        schedules_ot      = parse_schedules_onetime(cfg_text)
        sdwan_cfg         = parse_sdwan(cfg_text)
        local_certs       = parse_cert_local(own_text)
        ca_certs          = parse_cert_ca(own_text)
        remote_certs      = parse_cert_remote(own_text)
        fabric_connectors = parse_fabric_connectors(own_text)
        cloud_connectors  = parse_cloud_connectors(own_text)
        ems_cfg           = parse_ems_settings(cfg_text)
        ztna_cfg          = parse_ztna_settings(cfg_text)
        sase_cfg          = parse_sase_connector(cfg_text)

        print(f"[*] Parsed{label}: {len(policies)} IPv4 policies, {len(policies6)} IPv6 policies, "
              f"{len(ssl_profiles)} SSL profiles, {len(av_profiles)} AV profiles, "
              f"{len(phase1)} VPN tunnels, {len(admins)} admins, {len(interfaces)} interfaces, "
              f"{len(dos_policies_full)} DoS policies")

        all_findings: Dict[str, List[str]] = {}

        if args.s and scope == "vdom":
            lf = (per_object(local_in, local_in_weaknesses, "local-in policy")
                  + per_object(local_in6, local_in_weaknesses, "local-in policy6"))
            all_findings["Local-in"] = lf
            p = out("_local_in_report.txt")
            write_report(p, "FortiGate Local-in Policy Audit",
                         [("Local-in policies", f"IPv4={len(local_in)}, IPv6={len(local_in6)}"),
                          ("Findings", findings_block(lf))])
            print(f"[+] Local-in report            -> {p}")

        if args.f and vd:
            p = out("_firewall_policy_report.txt")
            generate_policy_report(policies, policies6, p)
            print(f"[+] Firewall policy report     -> {p}")
            all_findings["Firewall Policies"] = (
                per_object(policies, fw_policy_weaknesses, "firewall policy")
                + per_object(policies6, fw_policy_weaknesses, "firewall policy6"))

        if args.i and vd:
            p = out("_ssl_inspection_report.txt")
            generate_ssl_report(ssl_profiles, p)
            print(f"[+] SSL/SSH inspection report  -> {p}")
            all_findings["SSL Inspection"] = per_object(ssl_profiles, ssl_profile_weaknesses,
                                                        "ssl-ssh profile")

        if args.av and vd:
            p = out("_antivirus_report.txt")
            generate_av_report(av_profiles, p)
            print(f"[+] Antivirus report           -> {p}")
            all_findings["Antivirus Profiles"] = per_object(av_profiles, av_profile_weaknesses,
                                                            "antivirus profile")

        if vd and (args.utm or any([args.ips, args.wf, args.app, args.dns, args.waf,
                            args.email, args.video, args.file, args.vpatch, args.llm])):
            p = out("_utm_profiles_report.txt")
            generate_utm_profiles_report(ips_sensors, wf_profiles, app_profiles,
                                          dns_profiles, waf_profiles, email_profiles,
                                          video_profiles, file_filter, vpatch_profs,
                                          parse_sctp_filter(cfg_text), ssh_filter_p,
                                          llm_profiles, p)
            print(f"[+] UTM profiles report        -> {p}")
            all_findings["IPS Sensors"]    = per_object(ips_sensors, ips_sensor_weaknesses, "ips sensor")
            all_findings["Web Filter"]     = per_object(wf_profiles, wf_profile_weaknesses, "webfilter profile")
            all_findings["App Control"]    = per_object(app_profiles, app_profile_weaknesses, "application list")
            all_findings["DNS Filter"]     = per_object(dns_profiles, dns_profile_weaknesses, "dnsfilter profile")
            all_findings["WAF Profiles"]   = per_object(waf_profiles, waf_profile_weaknesses, "waf profile")
            all_findings["Email Filter"]   = per_object(email_profiles, email_profile_weaknesses, "emailfilter profile")
            all_findings["Video Filter"]   = per_object(video_profiles, video_profile_weaknesses, "videofilter profile")
            all_findings["File Filter"]    = per_object(file_filter, file_filter_weaknesses, "file-filter profile")
            all_findings["Virtual Patch"]  = per_object(vpatch_profs, virtual_patch_weaknesses, "virtual-patch profile")
            all_findings["LLM Profiles"]   = per_object(llm_profiles, llm_profile_weaknesses, "llm profile")

        if args.vpn and vd:
            p = out("_vpn_report.txt")
            generate_vpn_report(phase1, phase2, p)
            print(f"[+] VPN (IPsec) report         -> {p}")
            all_findings["VPN Phase1"] = per_object(phase1, vpn_phase1_weaknesses, "ipsec phase1-interface")
            all_findings["VPN Phase2"] = per_object(phase2, vpn_phase2_weaknesses, "ipsec phase2-interface")

        if args.sslvpn and vd:
            p = out("_sslvpn_report.txt")
            generate_sslvpn_report(ssl_vpn_cfg, ssl_vpn_portals, p)
            print(f"[+] SSL-VPN report             -> {p}")
            all_findings["SSL-VPN"] = on_settings(ssl_vpn_weaknesses(ssl_vpn_cfg), "vpn ssl settings")
            all_findings["SSL-VPN Portals"] = per_object(ssl_vpn_portals, ssl_vpn_portal_weaknesses,
                                                         "ssl-vpn portal")

        if args.ha and gl:
            p = out("_ha_report.txt")
            generate_ha_report(ha_cfg, p)
            print(f"[+] HA report                  -> {p}")
            all_findings["HA Config"] = on_settings(ha_weaknesses(ha_cfg), "system ha")

        if args.log and vd:
            p = out("_logging_report.txt")
            generate_logging_report(fa1, fa2, fa3, syslog1, syslog2, syslog3, syslog4,
                                     log_cfg, evtfilter, disk_cfg, disk_filter, p)
            print(f"[+] Logging report             -> {p}")
            all_findings["Logging"] = on_settings(logging_weaknesses(
                fa1, fa2, fa3, syslog1, syslog2, syslog3, syslog4,
                log_cfg, evtfilter, disk_cfg, disk_filter, part=part), "log settings")
        elif args.log and scope == "global":
            all_findings["Logging"] = on_settings(logging_weaknesses(
                fa1, fa2, fa3, syslog1, syslog2, syslog3, syslog4,
                log_cfg, evtfilter, disk_cfg, disk_filter, part=part), "log settings")

        if args.dos and vd:
            p = out("_dos_policy_report.txt")
            generate_dos_report(dos_policies, p)
            print(f"[+] DoS policy report          -> {p}")
            findings_dos = per_object(dos_policies, dos_policy_weaknesses, "dos policy")
            if not dos_policies:
                findings_dos.append(f(M, "No DoS policies configured — no flood/anomaly protection rules active."))
            all_findings["DoS Policies"] = findings_dos

        if args.antidos and vd:
            p = out("_antidos_report.txt")
            generate_antidos_report(
                dos_policies_full, ips_sensors, interfaces,
                local_in, local_in6, policies,
                global_dos, res_limit, np_cfg, p
            )
            print(f"[+] Anti-DoS full audit report -> {p}")
            # Collect all findings for summary
            ad_f1 = antidos_policy_weaknesses(dos_policies_full, interfaces)
            ad_f2 = antidos_ips_weaknesses(ips_sensors, policies)
            ad_f3 = antidos_hardening_weaknesses(
                interfaces, local_in, local_in6,
                global_dos, res_limit, np_cfg, policies, part=part
            )
            all_findings["Anti-DoS Policies"]   = ad_f1
            all_findings["Anti-DoS IPS"]        = ad_f2
            all_findings["Anti-DoS Hardening"]  = ad_f3
            assessment = antidos_score(ad_f1 + ad_f2 + ad_f3)
            print(f"    DoS Protection Score: {assessment['score']}/10 — {assessment['grade']}")
        elif args.antidos and scope == "global":
            all_findings["Anti-DoS Hardening"] = antidos_hardening_weaknesses(
                interfaces, local_in, local_in6, global_dos, res_limit, np_cfg, policies, part=part)

        if args.s and gl:
            p = out("_system_report.txt")
            generate_system_report(admins, interfaces, global_cfg, pw_policy_cfg, ssh_cfg,
                                    ntp_cfg, local_in, local_in6, snmp_info, snmp_comm,
                                    snmp_users, dns_cfg, csf_cfg, fips_cfg, ike_cfg,
                                    fg_cfg, p)
            print(f"[+] System hardening report    -> {p}")
            all_findings["Admin Accounts"]    = per_object(admins, admin_weaknesses, "system admin")
            all_findings["Interfaces"]        = per_object(interfaces, interface_weaknesses, "system interface")
            all_findings["Global Hardening"]  = on_settings(global_hardening_weaknesses(global_cfg), "system global")
            all_findings["Password Policy"]   = on_settings(password_policy_weaknesses(pw_policy_cfg),
                                                            "system password-policy")
            all_findings["SSH Config"]        = on_settings(ssh_config_weaknesses(ssh_cfg), "system ssh-config")
            all_findings["NTP"]               = on_settings(ntp_weaknesses(ntp_cfg), "system ntp")
            all_findings["Local-in"]          = (per_object(local_in, local_in_weaknesses, "local-in policy")
                                                 + per_object(local_in6, local_in_weaknesses, "local-in policy6"))
            all_findings["SNMP"]              = (on_settings(snmp_sysinfo_weaknesses(snmp_info),
                                                             "system snmp sysinfo")
                                                 + per_object(snmp_comm, snmp_community_weaknesses,
                                                              "snmp community")
                                                 + per_object(snmp_users, snmp_user_weaknesses, "snmp user"))
            all_findings["System DNS"]        = on_settings(dns_system_weaknesses(dns_cfg), "system dns")
            all_findings["IKE Global"]        = on_settings(ike_global_weaknesses(ike_cfg), "system ike")
            all_findings["Security Fabric"]   = on_settings(csf_weaknesses(csf_cfg), "system csf")
            all_findings["FIPS-CC"]           = on_settings(fips_weaknesses(fips_cfg), "system fips-cc")
            all_findings["FortiGuard"]        = on_settings(fortiguard_weaknesses(fg_cfg), "system fortiguard")

        if args.intel and vd:
            p = out("_policy_intelligence_report.txt")
            intel_finds = generate_policy_intelligence_report(policies, policies6, p)
            print(f"[+] Policy intelligence report -> {p}")
            all_findings["Policy Intelligence"] = intel_finds

        if args.unused and vd:
            p = out("_unused_objects_report.txt")
            unused_finds = generate_unused_objects_report(
                addr_objs, addr_groups, svc_custom, svc_groups,
                vip_objs, vip_groups, ip_pools, schedules, schedules_ot,
                policies, policies6, ssl_profiles, p
            )
            print(f"[+] Unused objects report      -> {p}")
            all_findings["Unused Objects"] = unused_finds

        if args.vip and vd:
            p = out("_vip_security_report.txt")
            vip_finds = generate_vip_report(vip_objs, vip_groups, policies, p)
            print(f"[+] VIP security report        -> {p}")
            all_findings["VIP Security"] = vip_finds

        if args.sdwan and vd:
            p = out("_sdwan_report.txt")
            sdwan_finds = generate_sdwan_report(sdwan_cfg, p)
            print(f"[+] SD-WAN report              -> {p}")
            all_findings["SD-WAN"] = sdwan_finds

        if args.iface and gl:
            p = out("_interface_exposure_report.txt")
            iface_finds = generate_interface_exposure_report(interfaces, p)
            print(f"[+] Interface exposure report  -> {p}")
            all_findings["Interface Exposure"] = iface_finds

        if args.cert:
            p = out("_certificate_report.txt")
            cert_finds = generate_cert_report(local_certs, ca_certs, remote_certs, p)
            print(f"[+] Certificate audit report   -> {p}")
            all_findings["Certificates"] = cert_finds

        if args.fabric:
            p = out("_fabric_connector_report.txt")
            fabric_finds = generate_fabric_connector_report(
                fabric_connectors, cloud_connectors, ems_cfg,
                ztna_cfg, sase_cfg, policies, p, part=part
            )
            print(f"[+] Fabric connector report    -> {p}")
            all_findings["Fabric Connectors"] = fabric_finds

        if args.ai and vd:
            p = out("_ai_llm_audit_report.txt")
            ai_finds = generate_ai_audit_report(
                llm_profiles, app_profiles, policies,
                wf_profiles, cfg_text, p
            )
            print(f"[+] AI/LLM audit report        -> {p}")
            all_findings["AI/LLM Security"] = ai_finds

        if args.s and vd:
            # Enhanced local-in within system report
            elip_finds = enhanced_local_in_weaknesses(local_in, local_in6, interfaces)
            all_findings["Enhanced Local-in"] = elip_finds
        return all_findings

    if vdom_split is None:
        all_findings = run_legacy(cfg_text, out)
    else:
        global_text, vdom_texts = vdom_split
        all_findings = {}
        def merge(found, vdom):
            for domain, items in found.items():
                all_findings.setdefault(domain, []).extend(
                    label_vdom(fn, vdom, ref) for fn, ref in zip(items, objects_of(items)))
        merge(run_legacy(global_text, scoped_out("_global"), "global", "global"), "global")
        for name, text in vdom_texts.items():
            slug = re.sub(r'[^A-Za-z0-9._-]+', '_', name) or "vdom"
            # VDOM blocks first: legacy parsers read the first matching block, so a
            # VDOM's own settings win over a same-named global block.
            merge(run_legacy(text + "\n" + global_text, scoped_out("_vdom-" + slug), "vdom", "VDOM " + name,
                             local_text=text), name)

    selected = []
    if args.bgp:
        selected.append('BGP Security')
    for name in ('RADIUS', 'LDAP', 'SAML'):
        if args.auth or getattr(args, name.lower()):
            selected.append(name)
    if (args.auth or args.mfa) and not args.s:
        selected.append('Admin MFA')  # -s already evaluates MFA: avoid duplicates.
    extended, statuses, coverage_notes = run_extended_audits(cfg_text, selected) if selected else ({}, {}, [])
    if args.s:
        statuses['Admin MFA'] = 'Included in Admin Accounts (-s); not counted twice'
    for domain, findings in extended.items():
        all_findings[domain] = findings
        slug = domain.lower().replace(' ', '_')
        p = out('_' + slug + '_report.txt')
        safe = get_redactor()
        sections = [('Scope', statuses[domain]), ('Limitations', '\n'.join(coverage_notes))]
        for finding in findings:
            detail = getattr(finding, 'details', {})
            sections.append((str(finding), 'Evidence: ' + json.dumps(detail.get('evidence', {}), ensure_ascii=False) +
                             '\nImpact: ' + detail.get('impact', 'Review the finding in deployment context.') +
                             '\nRecommendation: ' + detail.get('recommendation', 'Review the affected configuration.') +
                             ('\nCLI:\n' + detail['cli'] if detail.get('cli') else '\nNo exact CLI supplied; coordinate version-specific changes.')))
        write_report(p, 'FortiGate ' + domain + ' Audit', [(safe.text(h), safe.text(c)) for h, c in sections])
        print(f"[+] {domain:27} -> {p}")
    if vdom_split is None and re.search(r'^\s*config vdom\s*$', cfg_text, re.M) and not coverage_notes:
        coverage_notes.append('Legacy audit domains use the first matching block. Complete multi-VDOM coverage is unavailable; new BGP/authentication and policy-analysis (-pa) checks support explicit VDOM scopes.')

    pa_result = None
    if args.pa:
        if _policyaudit_cli is None:
            print("[!] -pa needs the 'policyaudit' folder next to utm.py; skipped.", file=sys.stderr)
        else:
            from policyaudit import engine as _pa_engine, report as _pa_report
            try:
                pa_hits = _policyaudit_cli.load_hits(args)
                pa_opts = _policyaudit_cli.options_from(args)
            except (OSError, ValueError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                sys.exit(2)
            pa_result = _pa_engine.run(cfg_text, pa_opts, pa_hits)
            p = out("_policy_analysis_report.txt")
            p.write_text(_pa_report.render_text(pa_result, args.config))
            pj = out_dir / f"{base}_policy_analysis.json"
            _pa_report.write_json(pa_result, args.config, pj)
            if text_redactor is not None:
                pj.write_text(json.dumps(text_redactor.clean(json.loads(pj.read_text(encoding="utf-8"))),
                                         indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"[+] Policy analysis report     -> {p}")
            print(f"[+] Policy analysis JSON       -> {pj}")
            all_findings["Policy Analysis"] = [
                Finding(fd.severity, fd.legacy_text().split(": ", 1)[1], rule_id=fd.rule_id,
                        object=", ".join(fd.policies[:3]), vdom=fd.vdom,
                        evidence={"policies": fd.policies[:10], "validation": fd.validation},
                        description=fd.title, impact=fd.detail, recommendation=fd.recommendation,
                        cli=fd.cli)
                for fd in pa_result.findings]
    coverage_notes = run_notes + coverage_notes

    if args.html:
        p = out_dir / f"{base}_REPORT.html"
        generate_html_report(all_findings, cfg_text, args.config, p, references, coverage_notes, statuses,
                             get_redactor())
        print(f"[+] Offline HTML dashboard     -> {p}")

    if args.findings_json:
        p = out_dir / f"{base}_findings.json"
        doc = typed_findings_document(all_findings, pa_result, cfg_text, args.config,
                                      None if text_redactor is None else text_redactor.text)
        p.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"[+] Typed findings JSON        -> {p}")

    if args.summary and all_findings:
        p = out("_SUMMARY.txt")
        summary = generate_summary(all_findings, args.config, p, run_notes, text_redactor)
        print(f"[+] Executive summary          -> {p}")
        print(f"[+] Summary JSON               -> {p.with_suffix('.json')}")
        print(f"\n    Risk Rating : {summary['risk']}   Score : {summary['score']}")
        print(f"    CRITICAL: {summary['counts'][C]}  HIGH: {summary['counts'][H]}"
              f"  MEDIUM: {summary['counts'][M]}  INFO: {summary['counts'][I]}")
    elif args.summary and not all_findings:
        print("[!] --summary requested but no audit flags produced findings. Run with -f -av -s etc.")

    if not any([args.f, args.i, args.av, args.utm, args.ips, args.wf, args.app, args.dns,
                args.waf, args.email, args.video, args.file, args.vpatch, args.llm,
                args.vpn, args.sslvpn, args.ha, args.log, args.dos, args.antidos,
                args.intel, args.unused, args.vip, args.sdwan, args.iface, args.cert,
                args.fabric, args.ai, args.s, args.bgp, args.auth, args.radius, args.ldap, args.saml, args.mfa,
                args.pa]):
        print("[!] No audit flags specified. Use --all for everything, or --help for options.")

    if args.fail_on:
        order = {"critical": (C,), "high": (C, H), "medium": (C, H, M)}[args.fail_on]
        counts = compute_summary(all_findings)["counts"]
        hits = sum(counts[s] for s in order)
        if hits:
            print(f"[!] --fail-on {args.fail_on}: {hits} finding(s) at or above that severity", file=sys.stderr)
            sys.exit(1)




# Used inside functions only; imported last so modules can refer to each other.
from .audits.ai import generate_ai_audit_report  # noqa: E402,F401
from .audits.certificates import (  # noqa: E402,F401
    generate_cert_report, parse_cert_ca, parse_cert_local, parse_cert_remote,
)
from .audits.dos import (  # noqa: E402,F401
    antidos_hardening_weaknesses, antidos_ips_weaknesses, antidos_policy_weaknesses,
    antidos_score, dos_policy_weaknesses, generate_antidos_report, parse_dos_policy_full,
    parse_np_global, parse_system_global_dos, parse_system_resource_limit,
)
from .audits.extended import parse_config_tree, run_extended_audits  # noqa: E402,F401
from .audits.fabric import (  # noqa: E402,F401
    generate_fabric_connector_report, parse_cloud_connectors, parse_ems_settings,
    parse_fabric_connectors, parse_sase_connector, parse_ztna_settings,
)
from .audits.interface_exposure import generate_interface_exposure_report  # noqa: E402,F401
from .audits.local_in import enhanced_local_in_weaknesses  # noqa: E402,F401
from .audits.logging import logging_weaknesses  # noqa: E402,F401
from .audits.policies import fw_policy_weaknesses  # noqa: E402,F401
from .audits.policy_intelligence import generate_policy_intelligence_report  # noqa: E402,F401
from .audits.profiles import (  # noqa: E402,F401
    app_profile_weaknesses, av_profile_weaknesses, dns_profile_weaknesses,
    email_profile_weaknesses, file_filter_weaknesses, ips_sensor_weaknesses,
    llm_profile_weaknesses, ssl_profile_weaknesses, video_profile_weaknesses,
    virtual_patch_weaknesses, waf_profile_weaknesses, wf_profile_weaknesses,
)
from .audits.sdwan import generate_sdwan_report, parse_sdwan  # noqa: E402,F401
from .audits.system import (  # noqa: E402,F401
    admin_weaknesses, csf_weaknesses, dns_system_weaknesses, fips_weaknesses,
    fortiguard_weaknesses, global_hardening_weaknesses, ha_weaknesses,
    ike_global_weaknesses, interface_weaknesses, local_in_weaknesses, ntp_weaknesses,
    password_policy_weaknesses, snmp_community_weaknesses, snmp_sysinfo_weaknesses,
    snmp_user_weaknesses, ssh_config_weaknesses,
)
from .audits.unused_objects import (  # noqa: E402,F401
    generate_unused_objects_report, parse_address_groups, parse_address_objects,
    parse_ip_pools, parse_schedules, parse_schedules_onetime, parse_service_custom,
    parse_service_groups, parse_vip_groups, parse_vip_objects,
)
from .audits.vip import generate_vip_report  # noqa: E402,F401
from .audits.vpn import (  # noqa: E402,F401
    ssl_vpn_portal_weaknesses, ssl_vpn_weaknesses, vpn_phase1_weaknesses,
    vpn_phase2_weaknesses,
)
from .core import (  # noqa: E402,F401
    C, Finding, H, I, M, f, finding_details, label_vdom, objects_of, on_settings,
    per_object, read_config_checked,
)
from .parsers import (  # noqa: E402,F401
    parse_admins, parse_app_profiles, parse_av_profiles_v2, parse_dns_profiles,
    parse_dos_policy, parse_email_profiles, parse_file_filter, parse_firewall_policies,
    parse_firewall_policies6, parse_ha, parse_interfaces, parse_ips_sensors,
    parse_llm_profiles, parse_local_in, parse_local_in6, parse_log_disk_filter,
    parse_log_disk_setting, parse_log_eventfilter, parse_log_fortianalyzer,
    parse_log_fortianalyzer2, parse_log_fortianalyzer3, parse_log_setting,
    parse_log_syslogd, parse_log_syslogd2, parse_log_syslogd3, parse_log_syslogd4,
    parse_ntp, parse_password_policy, parse_sctp_filter, parse_snmp_community,
    parse_snmp_sysinfo, parse_snmp_user, parse_ssh_filter, parse_ssl_profiles_v2,
    parse_ssl_vpn_portals, parse_ssl_vpn_settings, parse_system_csf, parse_system_dns,
    parse_system_fips, parse_system_fortiguard, parse_system_global, parse_system_ike,
    parse_system_ssh, parse_video_profiles, parse_virtual_patch, parse_vpn_phase1,
    parse_vpn_phase2, parse_waf_profiles, parse_wf_profiles,
)
from .reports.html import detect_metadata, generate_html_report  # noqa: E402,F401
from .reports.redact import ReportRedactor  # noqa: E402,F401
from .reports.text import (  # noqa: E402,F401
    compute_summary, findings_block, generate_av_report, generate_dos_report,
    generate_ha_report, generate_logging_report, generate_policy_report,
    generate_ssl_report, generate_sslvpn_report, generate_summary, generate_system_report,
    generate_utm_profiles_report, generate_vpn_report, write_report,
)
from .vdoms import split_vdoms, vdom_coverage_note  # noqa: E402,F401
