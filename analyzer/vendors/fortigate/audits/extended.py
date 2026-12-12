"""Tree-based audits that keep VDOM boundaries: BGP and authentication.

Moved from utm.py in build plan step 1; function bodies are unchanged.
"""

import json
from .. import parser as _fgt_parser

# ─────────────────────────────────────────────────────────────────────────────
# Context-preserving parser for new audits. Legacy parsers remain compatible.
# ─────────────────────────────────────────────────────────────────────────────

def parse_config_tree(text):
    """Parse config/edit nesting, preserving VDOM boundaries and quoted values.

    Uses the shared parser in strict mode: malformed nesting, unknown
    statements and multi-name edits are errors, never silently treated as an
    empty config. Returns (root node, errors); nodes also allow dict-style
    access (``node['settings']``) for the audits below.
    """
    tree = _fgt_parser.parse_cached(text)
    return tree.root, tree.errors + tree.strict_errors


def tree_blocks(node, name):
    return [n for n in node['children'] if n['kind'] == 'config' and n['name'] == name]


def tree_objects(node, name):
    return [obj for block in tree_blocks(node, name) for obj in block['children'] if obj['kind'] == 'edit']


def configuration_scopes(root):
    """Return explicit global/unwrapped/VDOM containers; never merge names."""
    Node = _fgt_parser.Node
    result = []
    globals_ = tree_blocks(root, 'global')
    result.extend(('Global', n) for n in globals_)
    vdoms = tree_objects(root, 'vdom')
    result.extend((n.name, n) for n in vdoms)
    # Some backups list VDOM declarations first, then a second full vdom block.
    # Repeated containers for one VDOM are combined without crossing boundaries.
    other = [n for n in root.children if n.name not in ('global', 'vdom')]
    if other:
        result.insert(0, ('Unwrapped' if globals_ or vdoms else 'root', Node('root', '', children=other)))
    merged = {}
    for name, node in result:
        key = (node.kind, node.name, name)
        if key not in merged:
            merged[key] = (name, Node(node.kind, node.name, node.line, dict(node.settings), list(node.children)))
        else:
            merged[key][1].children.extend(node.children)
    return list(merged.values())


def scoped_finding(severity, rule_id, title, obj, vdom, evidence, impact, recommendation, cli=''):
    # Only explicit fields with verified syntax receive a review example. Route
    # policies and trust anchors require deployment-specific values, so no CLI
    # is guessed for them. Never interpolate control characters into commands.
    examples = {
        'LDAP-IDENTITY': ('user ldap', 'server-identity-check', 'enable'),
        'LDAP-TLS': ('user ldap', 'ssl-min-proto-version', 'TLSv1-2'),
        'SAML-DIGEST': ('user saml', 'digest-method', 'sha256'),
        'RADIUS-IDENTITY': ('user radius', 'server-identity-check', 'enable'),
        'RADIUS-MESSAGE-AUTH': ('user radius', 'require-message-authenticator', 'enable'),
    }
    if not cli and rule_id in examples and all(ord(c) >= 32 and ord(c) != 127 for c in obj):
        block, key, value = examples[rule_id]
        quoted = '"' + obj.replace('\\', '\\\\').replace('"', '\\"') + '"'
        cli = '# Review example; first select scope: {}\nconfig {}\n    edit {}\n        set {} {}\n    next\nend'.format(
            json.dumps(vdom, ensure_ascii=True), block, quoted, key, value)
    return Finding(severity, '{} [{} / {}]: {}'.format(obj, vdom, rule_id, title),
                   rule_id=rule_id, object=obj, vdom=vdom, evidence=evidence,
                   description=title, impact=impact, recommendation=recommendation, cli=cli)


def asn_number(value):
    value = nv(value)
    try:
        if '.' in value:
            high, low = map(int, value.split('.'))
            return high * 65536 + low if 0 <= high <= 65535 and 0 <= low <= 65535 else None
        return int(value) if 0 < int(value) <= 4294967295 else None
    except (ValueError, TypeError):
        return None


def audit_bgp(scope, vdom):
    findings = []
    count = 0
    for bgp in tree_blocks(scope, 'router bgp'):
        local_as = asn_number(bgp['settings'].get('as', ''))
        groups = {n['name']: n for n in tree_objects(bgp, 'neighbor-group')}
        ranges = tree_objects(bgp, 'neighbor-range') + tree_objects(bgp, 'neighbor-range6')
        used = {nv(n['settings'].get('neighbor-group', '')) for n in ranges}
        peers = [(n, 'neighbor') for n in tree_objects(bgp, 'neighbor')]
        peers += [(groups[name], 'neighbor-group') for name in sorted(used) if name in groups]
        for n in ranges:
            group = nv(n['settings'].get('neighbor-group', ''))
            if group not in groups:
                findings.append(scoped_finding(M, 'BGP-GROUP', 'Neighbor range references a group absent from this backup.',
                    n['name'], vdom, {'neighbor-group': group},
                    'The supplied backup is insufficient to establish effective peer controls.',
                    'Check the complete backup and repair the group binding if it is missing on the device.'))
        for node, kind in peers:
            count += 1
            cfg = dict(node['settings'])
            name = '{} {}'.format(kind, node['name'])
            # Accommodate an explicit group binding if exported; never assume a
            # similarly named peer inherits a template. Dynamic ranges use groups.
            binding = nv(cfg.get('neighbor-group', ''))
            if binding:
                if binding not in groups:
                    findings.append(scoped_finding(M, 'BGP-GROUP', 'Effective neighbor group unavailable.',
                        name, vdom, {'neighbor-group': binding}, 'Inherited controls cannot be determined.',
                        'Obtain the complete configuration and verify the referenced group.'))
                    continue
                cfg = dict(groups[binding]['settings'], **cfg)
            if nv(cfg.get('shutdown')) == 'enable':
                continue
            remote_as = asn_number(cfg.get('remote-as', ''))
            def add(sev, rule, title, evidence, impact, recommendation):
                findings.append(scoped_finding(sev, rule, title, name, vdom, evidence, impact, recommendation))
            if not nv(cfg.get('password', '')):
                add(M, 'BGP-AUTH', 'No session authentication shown.', {'password': 'not configured'},
                    'Session authentication can reduce peer impersonation risk; protection by tunnels is unknown.',
                    'Review transport protection and coordinate supported BGP authentication with the peer. Encrypted secret strength cannot be inferred.')
            if not local_as or not remote_as or local_as == remote_as:
                continue  # Do not apply external-boundary requirements to iBGP or unknown ASNs.
            families = [('', 'IPv4', 'activate')]
            if nv(cfg.get('activate6', '')) == 'enable':
                families.append(('6', 'IPv6', 'activate6'))
            for suffix, label, activate in families:
                if nv(cfg.get(activate, '')) == 'disable':
                    continue
                for direction in ('in', 'out'):
                    keys = ['{}-{}{}'.format(prefix, direction, suffix) for prefix in ('prefix-list', 'route-map', 'filter-list', 'distribute-list')]
                    if not any(nv(cfg.get(k, '')) for k in keys):
                        add(M, 'BGP-FILTER-' + direction.upper(), '{} eBGP {}bound filtering not shown.'.format(label, direction),
                            {k: 'not configured' for k in keys},
                            'No neighbor-level policy is visible. Intended routes, upstream controls and route leaks cannot be established offline.',
                            'Review intended route exchange and apply a restrictive policy where appropriate. A filter reference alone does not establish its effectiveness.')
                limit_key = 'maximum-prefix' + suffix
                limit = nv(cfg.get(limit_key, ''))
                if not limit or limit == '0':
                    add(M, 'BGP-LIMIT', '{} prefix ceiling not shown.'.format(label),
                        {limit_key: limit or 'not configured'}, 'Unexpected route growth may exhaust resources.',
                        'Set a ceiling based on the agreed route count and growth margin. Incorrect limits can tear down production sessions.')
                if nv(cfg.get('maximum-prefix-warning-only' + suffix, '')) == 'enable':
                    add(M, 'BGP-LIMIT-WARN', '{} prefix limit is warning-only.'.format(label),
                        {'maximum-prefix-warning-only' + suffix: 'enable'},
                        'Exceeding the prefix threshold may not enforce a protective session limit.',
                        'Confirm monitoring and decide whether enforced limits suit this peer; review outage impact first.')
            if nv(cfg.get('ebgp-enforce-multihop', '')) == 'enable':
                ttl = nv(cfg.get('ebgp-multihop-ttl', ''))
                if ttl.isdigit() and int(ttl) > 10:
                    add(M, 'BGP-MULTIHOP', 'eBGP multihop TTL exceeds 10.', {'ebgp-multihop-ttl': ttl},
                        'A large TTL permits a wider peer path than a short-hop design needs; this may be intentional.',
                        'Verify the actual hop distance, tunnel design and ACLs before reducing the TTL.')
        for name in ('redistribute', 'redistribute6'):
            for n in tree_objects(bgp, name):
                cfg = n['settings']
                if n['name'] in ('connected', 'static') and nv(cfg.get('status')) == 'enable' and not nv(cfg.get('route-map')):
                    findings.append(scoped_finding(M, 'BGP-REDIST', 'Enabled redistribution has no route-map shown.',
                        name + ' ' + n['name'], vdom, {'status': 'enable', 'route-map': 'not configured'},
                        'Routes may enter BGP beyond intended scope; outbound neighbor policies may still restrict advertisements.',
                        'Review redistribution and outbound policies together. Add explicit selection where needed; validate reachability before applying.'))
    return findings, count


def audit_authentication(scope, vdom, selected):
    results, counts = {}, {}
    if 'RADIUS' in selected:
        items = tree_objects(scope, 'user radius'); findings = []
        for node in items:
            c, name = node['settings'], node['name']
            def add(sev, rule, title, evidence, impact, recommendation):
                findings.append(scoped_finding(sev, rule, title, name, vdom, evidence, impact, recommendation))
            transport = nv(c.get('transport-protocol', ''))
            if transport in ('udp', 'tcp'):
                add(M, 'RADIUS-TRANSPORT', 'RADIUS transport is not TLS.', {'transport-protocol': transport},
                    'RADIUS transport is not encrypted end to end; an IPsec tunnel or trusted path may provide separate protection.',
                    'Review path trust, patched RADIUS servers and Message-Authenticator enforcement. Consider RADSEC where the FortiOS release and server support it.')
            if nv(c.get('auth-type')) in ('chap', 'ms_chap'):
                add(M, 'RADIUS-METHOD', 'Legacy authentication method selected.', {'auth-type': nv(c['auth-type'])},
                    'Legacy challenge-response methods can expose credentials to offline attacks depending on the environment.',
                    'Coordinate a supported authentication method with the server and protect the transport. PAP is not automatically unsafe inside a protected channel.')
            if transport == 'tls' and nv(c.get('server-identity-check')) == 'disable':
                add(H, 'RADIUS-IDENTITY', 'TLS server identity checking explicitly disabled.', {'server-identity-check': 'disable'},
                    'The connection may not authenticate the intended server identity.',
                    'Install the appropriate trust chain and enable supported server identity validation. Test authentication before deployment.')
            if nv(c.get('require-message-authenticator')) == 'disable':
                add(H, 'RADIUS-MESSAGE-AUTH', 'RADIUS Message-Authenticator requirement explicitly disabled.', {'require-message-authenticator': 'disable'},
                    'The client is configured to accept responses without requiring this integrity control.',
                    'Patch and verify the RADIUS server, then enable this requirement on supported releases. Do not bypass it to hide server compatibility errors.')
            if len(items) == 1 and not any(nv(c.get(k)) for k in ('secondary-server', 'tertiary-server')):
                add(I, 'RADIUS-REDUNDANCY', 'No alternate RADIUS endpoint shown.', {'alternate-server': 'not shown'},
                    'A single endpoint may be an availability dependency; a VIP or server-side HA cannot be determined offline.',
                    'Verify service HA and failover. Multiple configured objects do not prove effective redundancy.')
        results['RADIUS'], counts['RADIUS'] = findings, len(items)
    if 'LDAP' in selected:
        items = tree_objects(scope, 'user ldap'); findings = []
        for node in items:
            c, name = node['settings'], node['name']
            def add(sev, rule, title, evidence, impact, recommendation):
                findings.append(scoped_finding(sev, rule, title, name, vdom, evidence, impact, recommendation))
            secure = nv(c.get('secure', ''))
            if secure == 'disable':
                add(H, 'LDAP-TRANSPORT', 'LDAP encryption explicitly disabled.', {'secure': 'disable'},
                    'Directory credentials and queries may be exposed on an unprotected path.',
                    'Configure LDAPS or STARTTLS with appropriate CA trust and server identity validation. Validate bind and login behavior first.')
            if secure in ('ldaps', 'starttls'):
                if nv(c.get('server-identity-check')) == 'disable':
                    add(H, 'LDAP-IDENTITY', 'LDAP TLS server identity checking explicitly disabled.', {'secure': secure, 'server-identity-check': 'disable'},
                        'Certificate name checks are bypassed; trust-chain validation alone may not identify the intended server.',
                        'Match the configured hostname to the certificate SAN and enable identity checks on supported releases.')
                if not nv(c.get('ca-cert')):
                    add(I, 'LDAP-CA', 'No explicit LDAP CA reference shown.', {'secure': secure, 'ca-cert': 'not shown'},
                        'The explicit trust anchor is not visible. This does not prove validation is disabled.',
                        'Verify effective trust-store behavior on the deployed release and select the intended CA where required.')
                tls = nv(c.get('ssl-min-proto-version', '')).lower()
                if tls in ('sslv3', 'tlsv1', 'tlsv1-0', 'tlsv1-1'):
                    add(H, 'LDAP-TLS', 'Legacy LDAP minimum TLS version configured.', {'ssl-min-proto-version': tls},
                        'Connections can negotiate obsolete protocol versions.',
                        'Coordinate TLS 1.2 or later with directory servers and validate compatibility before changing the minimum.')
        results['LDAP'], counts['LDAP'] = findings, len(items)
    if 'SAML' in selected:
        items = tree_objects(scope, 'user saml'); findings = []
        for node in items:
            c, name = node['settings'], node['name']
            def add(sev, rule, title, evidence, impact, recommendation):
                findings.append(scoped_finding(sev, rule, title, name, vdom, evidence, impact, recommendation))
            for key in ('single-sign-on-url', 'idp-single-sign-on-url', 'single-logout-url', 'idp-single-logout-url'):
                if nv(c.get(key)).lower().startswith('http://'):
                    add(H, 'SAML-HTTP', 'SAML browser endpoint uses HTTP.', {key: nv(c[key])},
                        'Browser authentication exchanges may traverse an unencrypted endpoint.',
                        'Use HTTPS endpoints and update both SP and IdP metadata together. Entity-ID identifiers are not transport URLs and are not flagged.')
            if nv(c.get('digest-method')) == 'sha1':
                add(M, 'SAML-DIGEST', 'SAML SHA-1 digest explicitly selected.', {'digest-method': 'sha1'},
                    'SHA-1 is a legacy digest; this does not establish the algorithm used by every incoming IdP assertion.',
                    'Coordinate SHA-256 with the IdP and verify SSO on the installed FortiOS version.')
            if not nv(c.get('idp-cert')):
                add(M, 'SAML-IDP-CERT', 'IdP certificate reference absent from supplied object.', {'idp-cert': 'not shown'},
                    'The intended signing certificate cannot be identified from this object. Actual assertion validation is not testable offline.',
                    'Obtain the full configuration and verify the intended IdP signing certificate and rotation process.')
        results['SAML'], counts['SAML'] = findings, len(items)
    return results, counts


def admin_mfa_findings(a, vdom='Unscoped (legacy)'):
    name = nv(a.get('name', a.get('_id', '')))
    two_factor = nv(a.get('two-factor', a.get('twofactor', '')))
    if two_factor in ('fortitoken', 'fortitoken-cloud', 'email', 'sms'):
        return []
    external = nv(a.get('remote-auth')) == 'enable' or nv(a.get('peer-auth')) == 'enable'
    if external:
        return [Finding(I, "Admin '{}': MFA potentially delegated externally — verify effective identity-provider policy.".format(name),
                        object=name, vdom=vdom, rule_id='MFA-EXTERNAL',
                        evidence={'remote-auth': nv(a.get('remote-auth')), 'peer-auth': nv(a.get('peer-auth'))},
                        recommendation='Verify IdP MFA and fallback paths, including break-glass access. Backup data cannot establish external MFA enforcement.')]
    if not two_factor or two_factor in ('disable', 'none'):
        return [Finding(H, "Admin '{}': two-factor authentication not enabled.".format(name),
                        object=name, vdom=vdom, rule_id='MFA-LOCAL',
                        evidence={'two-factor': two_factor or 'not shown', 'remote-auth': nv(a.get('remote-auth')) or 'not shown'},
                        recommendation='Review local account MFA and any documented break-glass exception. Stage token enrollment and retain tested recovery access.')]
    return [Finding(I, "Admin '{}': unrecognized MFA mode — unable to determine.".format(name),
                    object=name, vdom=vdom, rule_id='MFA-UNKNOWN', evidence={'two-factor': two_factor})]


def crypto_transport_weaknesses(cfg):
    """Explicit modern SSH fields and management TLS; no inferred defaults.

    Supports the documented fields under system global or system ssh-config.
    Does not duplicate existing VPN, certificate, or legacy SSH field checks.
    """
    findings = []
    checks = [
        ('ssh-enc-algo', lambda s: s.endswith('-cbc') or s.startswith(('arcfour', '3des', 'blowfish', 'cast128')), H, 'legacy SSH cipher'),
        ('ssh-kex-algo', lambda s: s.endswith('-sha1'), H, 'legacy SHA-1 SSH key exchange'),
        ('ssh-mac-algo', lambda s: 'md5' in s or s.startswith('hmac-sha1'), M, 'legacy SSH MAC'),
        ('admin-https-ssl-versions', lambda s: s.lower() in ('sslv3', 'tlsv1', 'tlsv1-0', 'tlsv1-1'), H, 'obsolete management TLS version'),
    ]
    for key, weak, severity, label in checks:
        bad = [value for value in nv(cfg.get(key, '')).split() if weak(value)]
        if bad:
            findings.append(Finding(severity, '{}: {} allowed — review interoperability before removing.'.format(key, label),
                rule_id='CRYPTO-' + key.upper(), object=key, vdom='Global', evidence={key: ' '.join(bad)},
                recommendation='Restrict this explicit allow-list to supported contemporary algorithms. Verify the installed release and maintain tested management recovery access.'))
    return findings


def run_extended_audits(config_text, selected):
    """Return shared findings, explicit applicability statuses and coverage notes."""
    root, errors = parse_config_tree(config_text)
    results = {name: [] for name in selected}
    counts = {name: 0 for name in selected}
    notes = ['New checks evaluate explicit settings; absent version-dependent values remain unknown. No live session or identity-provider state is tested.']
    if errors:
        notes.extend(errors)
        return results, {name: 'Unavailable: malformed or incomplete configuration' for name in selected}, notes
    for vdom, scope in configuration_scopes(root):
        if 'BGP Security' in selected:
            finds, count = audit_bgp(scope, vdom)
            results['BGP Security'].extend(finds); counts['BGP Security'] += count
        authentication = [name for name in selected if name in ('RADIUS', 'LDAP', 'SAML')]
        found, observed = audit_authentication(scope, vdom, authentication)
        for name in found:
            results[name].extend(found[name]); counts[name] += observed[name]
        if 'Admin MFA' in selected:
            items = tree_objects(scope, 'system admin')
            counts['Admin MFA'] += len(items)
            for node in items:
                results['Admin MFA'].extend(admin_mfa_findings(dict(node['settings'], _id=node['name']), vdom))
    statuses = {name: ('Not applicable: no configured objects in supplied scope' if counts[name] == 0 and not results[name]
                       else 'Audited explicit configuration; runtime and omitted settings unknown') for name in selected}
    if tree_objects(root, 'vdom'):
        notes.append('New BGP/authentication checks keep VDOMs separate. Legacy audit domains still use the first matching block and must not be treated as complete multi-VDOM coverage.')
    return results, statuses, notes


# Used inside functions only; imported last so modules can refer to each other.
from ..core import Finding, H, I, M, nv  # noqa: E402,F401
