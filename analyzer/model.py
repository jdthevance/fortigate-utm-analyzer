"""Vendor-neutral firewall model.

Each vendor adapter (``analyzer.vendors.<vendor>``) turns a configuration
into these types, and vendor-neutral checks read only these types. FortiGate
is the first adapter; the planned order is Palo Alto, Check Point, Sophos
Firewall, Cisco FTD (docs/HANDOFF.md).

Design rules
------------
* Names, not resolved sets. Objects keep their member names as configured;
  resolution to address and port sets is an analysis step (policyaudit's
  resolver today), so the model stays cheap to build and easy to compare.
* Vendor vocabulary is mapped to a small fixed vocabulary (``ACTION_*``,
  ``LOG_*``, address kinds). What does not map goes in ``vendor_settings``
  so nothing is lost and a vendor-specific check can still read it.
* Every object has ``source``: where it came from (vendor table and line),
  so findings can point at the configuration.
* Plain dataclasses, standard library only; ``to_dict`` gives JSON.

Go mapping: ``internal/model``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

# Policy actions
ACTION_ALLOW, ACTION_DENY, ACTION_TUNNEL = "allow", "deny", "tunnel"
# Traffic logging on a policy
LOG_NONE, LOG_SECURITY, LOG_ALL = "none", "security-events", "all-sessions"
# Address kinds
ADDR_SUBNET, ADDR_RANGE, ADDR_FQDN, ADDR_GEO = "subnet", "range", "fqdn", "geography"
ADDR_WILDCARD, ADDR_DYNAMIC, ADDR_INTERFACE, ADDR_MAC, ADDR_OTHER = (
    "wildcard", "dynamic", "interface-subnet", "mac", "other")


@dataclass
class Source:
    """Where a model object came from in the vendor configuration."""
    table: str                     # e.g. "firewall policy"
    line: int = 0


@dataclass
class Interface:
    name: str
    vdom: str
    kind: str = ""                 # physical, vlan, aggregate, tunnel, loopback ...
    alias: str = ""
    role: str = ""                 # lan, wan, dmz, undefined (vendor hint)
    addresses: List[str] = field(default_factory=list)      # "10.0.0.1/24"
    management_access: List[str] = field(default_factory=list)  # https, ssh, ping ...
    enabled: bool = True
    source: Optional[Source] = None


@dataclass
class Zone:
    name: str
    members: List[str] = field(default_factory=list)
    intrazone_allowed: Optional[bool] = None
    source: Optional[Source] = None


@dataclass
class Address:
    name: str
    kind: str                      # ADDR_*
    family: int = 4                # 4 or 6
    value: str = ""                # "10.0.0.0/24", "10.0.0.1-10.0.0.9", "example.com", "GH"
    interface: str = ""            # associated interface, if any
    source: Optional[Source] = None


@dataclass
class AddressGroup:
    name: str
    members: List[str] = field(default_factory=list)
    family: int = 4
    exclude: List[str] = field(default_factory=list)
    source: Optional[Source] = None


@dataclass
class PortRange:
    protocol: str                  # tcp, udp, sctp
    start: int
    end: int
    source_start: int = 0          # 0 = any source port
    source_end: int = 0


@dataclass
class Service:
    name: str
    ports: List[PortRange] = field(default_factory=list)
    protocols: List[str] = field(default_factory=list)  # non-port protocols: icmp, icmp6, ip:47 ...
    any: bool = False              # matches every protocol and port
    source: Optional[Source] = None


@dataclass
class ServiceGroup:
    name: str
    members: List[str] = field(default_factory=list)
    source: Optional[Source] = None


@dataclass
class Policy:
    """One access rule in evaluation order."""
    id: str
    name: str
    position: int                  # 0-based order within its table
    table: str                     # vendor rule table, e.g. "firewall policy"
    enabled: bool
    action: str                    # ACTION_*
    from_zones: List[str] = field(default_factory=list)   # interfaces or zones
    to_zones: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)      # address / group names
    destinations: List[str] = field(default_factory=list)
    negate_source: bool = False
    negate_destination: bool = False
    services: List[str] = field(default_factory=list)
    applications: List[str] = field(default_factory=list)
    users: List[str] = field(default_factory=list)        # users and groups
    schedule: str = ""
    logging: str = LOG_NONE                               # LOG_*
    inspection: Dict[str, str] = field(default_factory=dict)  # role -> profile name
    nat: bool = False
    comment: str = ""
    vendor_settings: Dict[str, str] = field(default_factory=dict)
    source: Optional[Source] = None


@dataclass
class VirtualIp:
    """Destination NAT / port forward."""
    name: str
    external: str
    mapped: List[str] = field(default_factory=list)
    interface: str = ""
    ports: str = ""                # "tcp 8443->443"; empty = all ports
    source: Optional[Source] = None


@dataclass
class Vdom:
    """A routing and policy domain: FortiGate VDOM, PAN-OS vsys, Check Point layer ..."""
    name: str
    interfaces: List[Interface] = field(default_factory=list)
    zones: List[Zone] = field(default_factory=list)
    addresses: List[Address] = field(default_factory=list)
    address_groups: List[AddressGroup] = field(default_factory=list)
    services: List[Service] = field(default_factory=list)
    service_groups: List[ServiceGroup] = field(default_factory=list)
    policies: List[Policy] = field(default_factory=list)
    virtual_ips: List[VirtualIp] = field(default_factory=list)


@dataclass
class Device:
    vendor: str
    hostname: str = ""
    model: str = ""
    version: str = ""
    vdoms: List[Vdom] = field(default_factory=list)
    complete: bool = True          # False if the configuration was truncated or malformed
    warnings: List[str] = field(default_factory=list)

    def vdom(self, name: str) -> Optional[Vdom]:
        return next((v for v in self.vdoms if v.name == name), None)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
