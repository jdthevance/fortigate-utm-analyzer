"""FortiGate -> vendor-neutral model.

Builds an :class:`analyzer.model.Device` from a FortiOS configuration, one
:class:`~analyzer.model.Vdom` per VDOM (a single ``root`` without VDOMs).
Interfaces on multi-VDOM units live in ``config global`` and are assigned to
their VDOM by ``set vdom``.

FortiOS defaults applied when a setting is absent (``show`` rather than
``show full-configuration``): policy action deny, status enable, logtraffic
utm, address type ipmask, service protocol TCP/UDP/SCTP.
"""

from __future__ import annotations

import ipaddress
import re
from typing import List, Optional

from ... import model as m
from .parser import Node, Scope, Tree, parse, parse_cached, scopes

VENDOR = "fortigate"

_INSPECTION_KEYS = {
    "av-profile": "antivirus", "webfilter-profile": "web-filter", "ips-sensor": "ips",
    "application-list": "application-control", "ssl-ssh-profile": "tls-inspection",
    "dnsfilter-profile": "dns-filter", "file-filter-profile": "file-filter",
    "waf-profile": "waf", "emailfilter-profile": "email-filter",
    "videofilter-profile": "video-filter", "dlp-profile": "dlp",
    "virtual-patch-profile": "virtual-patch", "profile-group": "profile-group",
}
_LOGGING = {"all": m.LOG_ALL, "utm": m.LOG_SECURITY, "disable": m.LOG_NONE}
_ACTIONS = {"accept": m.ACTION_ALLOW, "deny": m.ACTION_DENY, "ipsec": m.ACTION_TUNNEL}
_ADDR_KINDS = {"ipmask": m.ADDR_SUBNET, "ipprefix": m.ADDR_SUBNET, "iprange": m.ADDR_RANGE,
               "fqdn": m.ADDR_FQDN, "geography": m.ADDR_GEO, "wildcard": m.ADDR_WILDCARD,
               "dynamic": m.ADDR_DYNAMIC, "interface-subnet": m.ADDR_INTERFACE, "mac": m.ADDR_MAC}
_VERSION = re.compile(r"^#config-version=([A-Za-z0-9]+)-(\d+\.\d+\.\d+)-", re.M)


def from_text(text: str, cached: bool = False) -> m.Device:
    """Parse ``text`` and build the model (``cached`` reuses utm.py's shared parse)."""
    return from_tree(parse_cached(text) if cached else parse(text), text)


def from_tree(tree: Tree, text: str = "") -> m.Device:
    device = m.Device(vendor=VENDOR, complete=tree.complete,
                      warnings=list(tree.errors) + list(tree.warnings))
    found = _VERSION.search(text) if text else None
    if found:
        device.model, device.version = found.group(1), found.group(2)
    all_scopes = scopes(tree)
    for scope in all_scopes:
        hostname = _flat(scope, "system global").get("hostname")
        if hostname:
            device.hostname = hostname
            break
    device.vdoms = [vdom_from_scope(s) for s in all_scopes]
    return device


def vdom_from_scope(scope: Scope) -> m.Vdom:
    return m.Vdom(
        name=scope.name,
        interfaces=[_interface(n, scope.name) for n in scope.interfaces()],
        zones=[_zone(n) for n in scope.objects("system zone")],
        addresses=[_address(n, 4) for n in scope.objects("firewall address")]
                  + [_address(n, 6) for n in scope.objects("firewall address6")],
        address_groups=[_group(n, 4, "firewall addrgrp") for n in scope.objects("firewall addrgrp")]
                       + [_group(n, 6, "firewall addrgrp6") for n in scope.objects("firewall addrgrp6")],
        services=[_service(n) for n in scope.objects("firewall service custom")],
        service_groups=[m.ServiceGroup(n.name, n.get_list("member"), _src("firewall service group", n))
                        for n in scope.objects("firewall service group")],
        policies=_policies(scope, "firewall policy") + _policies(scope, "firewall policy6"),
        virtual_ips=[_vip(n) for n in scope.objects("firewall vip")],
    )


# ─────────────────────────────────────────────────────────────────────────────

def _src(table: str, node: Node) -> m.Source:
    return m.Source(table, node.line)


def _flat(scope: Scope, block: str) -> dict:
    merged = {}
    for container in (scope.shared, scope.local):
        if container is None:
            continue
        for b in container.blocks(block):
            for key in b.settings:
                merged[key] = b.get(key)
    return merged


def _cidr(value: str) -> str:
    """'10.0.0.1 255.255.255.0' or '10.0.0.0/24' -> '10.0.0.1/24'; '' if unset/invalid."""
    parts = value.split()
    try:
        if len(parts) == 2:
            iface = ipaddress.ip_interface("{}/{}".format(parts[0], parts[1]))
        elif len(parts) == 1:
            iface = ipaddress.ip_interface(parts[0])
        else:
            return ""
    except ValueError:
        return ""
    return "{}/{}".format(iface.ip, iface.network.prefixlen)


def _interface(n: Node, vdom: str) -> m.Interface:
    addresses = []
    for key in ("ip", "secondaryip"):
        cidr = _cidr(n.get(key)) if n.has(key) else ""
        if cidr and not cidr.startswith("0.0.0.0/"):
            addresses.append(cidr)
    for sub in n.blocks("ipv6"):
        cidr = _cidr(sub.get("ip6-address")) if sub.has("ip6-address") else ""
        if cidr and not cidr.startswith("::/"):
            addresses.append(cidr)
    return m.Interface(name=n.name, vdom=n.get("vdom") or vdom, kind=n.get("type"),
                       alias=n.get("alias"), role=n.get("role"), addresses=addresses,
                       management_access=n.get_list("allowaccess"),
                       enabled=n.get("status", "up") != "down",
                       source=_src("system interface", n))


def _zone(n: Node) -> m.Zone:
    intrazone = n.get("intrazone")
    return m.Zone(n.name, n.get_list("interface"),
                  None if not intrazone else intrazone == "allow", _src("system zone", n))


def _address(n: Node, family: int) -> m.Address:
    table = "firewall address" if family == 4 else "firewall address6"
    ftype = n.get("type", "ipmask" if family == 4 else "ipprefix")
    kind = _ADDR_KINDS.get(ftype, m.ADDR_OTHER)
    if kind == m.ADDR_SUBNET:
        value = _cidr(n.get("subnet", "0.0.0.0 0.0.0.0")) if family == 4 else _cidr(n.get("ip6", "::/0"))
    elif kind == m.ADDR_RANGE:
        value = "{}-{}".format(n.get("start-ip"), n.get("end-ip"))
    elif kind == m.ADDR_FQDN:
        value = n.get("fqdn")
    elif kind == m.ADDR_GEO:
        value = n.get("country")
    elif kind == m.ADDR_WILDCARD:
        value = n.get("wildcard")
    elif kind == m.ADDR_MAC:
        value = " ".join(n.get_list("macaddr"))
    else:
        value = n.get("sdn") or n.get("subnet")
    return m.Address(n.name, kind, family, value, n.get("associated-interface"), _src(table, n))


def _group(n: Node, family: int, table: str) -> m.AddressGroup:
    exclude = n.get_list("exclude-member") if n.get("exclude") == "enable" else []
    return m.AddressGroup(n.name, n.get_list("member"), family, exclude, _src(table, n))


def _port_ranges(protocol: str, spec: List[str]) -> List[m.PortRange]:
    ranges = []
    for item in spec:
        dst, _, src = item.partition(":")
        try:
            lo, _, hi = dst.partition("-")
            slo, _, shi = src.partition("-") if src else ("0", "", "0")
            ranges.append(m.PortRange(protocol, int(lo), int(hi or lo), int(slo), int(shi or slo)))
        except ValueError:
            continue
    return ranges


def _service(n: Node) -> m.Service:
    svc = m.Service(n.name, source=_src("firewall service custom", n))
    proto = n.get("protocol", "TCP/UDP/SCTP").upper()
    port_protocols = {"tcp", "udp", "udp-lite", "sctp"} if proto.startswith("TCP/UDP") else (
        {proto.lower()} if proto in ("TCP", "UDP", "SCTP") else set())  # older FortiOS: one protocol
    if port_protocols:
        for key, name in (("tcp-portrange", "tcp"), ("udp-portrange", "udp"),
                          ("udplite-portrange", "udp-lite"), ("sctp-portrange", "sctp")):
            if name in port_protocols:
                svc.ports.extend(_port_ranges(name, n.get_list(key)))
    elif proto in ("ICMP", "ICMP6"):
        svc.protocols.append(proto.lower())
    elif proto == "IP":
        number = n.get("protocol-number", "0")
        if number in ("", "0"):
            svc.any = True
        else:
            svc.protocols.append("ip:" + number)
    else:
        svc.protocols.append(proto.lower())
    return svc


def _policies(scope: Scope, table: str) -> List[m.Policy]:
    out = []
    for position, n in enumerate(scope.objects(table)):
        users = n.get_list("groups") + n.get_list("users")
        out.append(m.Policy(
            id=n.name, name=n.get("name"), position=position, table=table,
            enabled=n.get("status", "enable") != "disable",
            action=_ACTIONS.get(n.get("action", "deny"), n.get("action")),
            from_zones=n.get_list("srcintf"), to_zones=n.get_list("dstintf"),
            sources=n.get_list("srcaddr") + n.get_list("srcaddr6"),
            destinations=n.get_list("dstaddr") + n.get_list("dstaddr6"),
            negate_source=n.get("srcaddr-negate") == "enable",
            negate_destination=n.get("dstaddr-negate") == "enable",
            services=n.get_list("service"), applications=n.get_list("application"),
            users=users, schedule=n.get("schedule"),
            logging=_LOGGING.get(n.get("logtraffic", "utm"), m.LOG_SECURITY),
            inspection={role: n.get(key) for key, role in _INSPECTION_KEYS.items() if n.get(key)},
            nat=n.get("nat") == "enable", comment=n.get("comments"),
            vendor_settings=n.settings, source=_src(table, n)))
    return out


def _vip(n: Node) -> m.VirtualIp:
    ports = ""
    if n.get("portforward") == "enable":
        ports = "{} {}->{}".format(n.get("protocol", "tcp"), n.get("extport"),
                                   n.get("mappedport") or n.get("extport"))
    return m.VirtualIp(n.name, n.get("extip"), n.get_list("mappedip"), n.get("extintf"),
                       ports, _src("firewall vip", n))
