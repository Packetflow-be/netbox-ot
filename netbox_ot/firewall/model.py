"""
The vendor-neutral firewall model. A parser resolves its vendor's objects (address groups, service groups, NAT
objects, zones) and hands over only what decides whether a packet passes:

  FirewallConfig   one firewall (or one virtual firewall: a FortiGate VDOM, a Palo Alto vsys) with its interfaces,
                   zones, policies in the order the firewall evaluates them, and NAT entries
  Interface        a routed interface with the networks behind it: connected ones and static routes
  FirewallZone     the firewall's own grouping of interfaces (not an IEC 62443 zone)
  Policy           one rule: where from, where to, which addresses and services, accept or deny
  Addresses        a set of IPv4 addresses, with the names it was built from and the names that could not be
                   resolved (FQDN, geography, dynamic objects): those are listed, never guessed
  Services         transport ports and IP protocols, likewise
  Nat              a destination NAT (FortiOS VIP, port forward): what address outside reaches which address inside

Matching answers with four values, because a zone is a set of addresses and a policy rarely names exactly that set:

  NONE   the policy cannot match this traffic
  MAYBE  it depends on an object that could not be resolved
  PART   it matches some of the zone's addresses
  FULL   it matches all of them

IPv4 only: flows and zones in NetBox are matched by IPv4 address everywhere else in the plugin too.
"""
import ipaddress
from dataclasses import dataclass, field

NONE, MAYBE, PART, FULL = 0, 1, 2, 3
MATCH_LABELS = {NONE: 'none', MAYBE: 'maybe', PART: 'part', FULL: 'full'}
MAX_IP = 2 ** 32 - 1
TRANSPORTS = ('tcp', 'udp', 'sctp')


class ParseError(ValueError):
    """The input is not a configuration the parser can read."""


class AddressSet:
    """An immutable set of IPv4 addresses, held as sorted, merged (first, last) integer ranges."""
    __slots__ = ('ranges',)

    def __init__(self, ranges=()):
        merged = []
        for low, high in sorted((int(a), int(b)) for a, b in ranges):
            if low > high:
                low, high = high, low
            if merged and low <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], high))
            else:
                merged.append((low, high))
        self.ranges = tuple(merged)

    @classmethod
    def everything(cls):
        return cls([(0, MAX_IP)])

    @classmethod
    def from_networks(cls, networks):
        ranges = []
        for network in networks:
            network = ipaddress.ip_network(str(network), strict=False)
            if network.version == 4:
                ranges.append((int(network.network_address), int(network.broadcast_address)))
        return cls(ranges)

    @classmethod
    def from_range(cls, first, last):
        return cls([(int(ipaddress.IPv4Address(first)), int(ipaddress.IPv4Address(last)))])

    def __bool__(self):
        return bool(self.ranges)

    def __eq__(self, other):
        return isinstance(other, AddressSet) and self.ranges == other.ranges

    def __hash__(self):
        return hash(self.ranges)

    def __repr__(self):
        return f'AddressSet({self})'

    def __str__(self):
        return ' '.join(self.cidrs()) or '(none)'

    @property
    def is_everything(self):
        return self.ranges == ((0, MAX_IP),)

    def union(self, other):
        return AddressSet(self.ranges + other.ranges)

    def complement(self):
        ranges, start = [], 0
        for low, high in self.ranges:
            if low > start:
                ranges.append((start, low - 1))
            start = high + 1
        if start <= MAX_IP:
            ranges.append((start, MAX_IP))
        return AddressSet(ranges)

    def intersection(self, other):
        ranges, i, j = [], 0, 0
        while i < len(self.ranges) and j < len(other.ranges):
            low = max(self.ranges[i][0], other.ranges[j][0])
            high = min(self.ranges[i][1], other.ranges[j][1])
            if low <= high:
                ranges.append((low, high))
            if self.ranges[i][1] < other.ranges[j][1]:
                i += 1
            else:
                j += 1
        return AddressSet(ranges)

    def subtract(self, other):
        return self.intersection(other.complement())

    def intersects(self, other):
        return bool(self.intersection(other))

    def contains(self, other):
        """True when every address of `other` is in this set (an empty `other` is contained in nothing)."""
        return bool(other) and not other.subtract(self)

    def cidrs(self, limit=None):
        """The set as CIDR networks; with a limit, the first ones and '... (+n more)'."""
        out = []
        for low, high in self.ranges:
            out += [str(n) for n in ipaddress.summarize_address_range(
                ipaddress.IPv4Address(low), ipaddress.IPv4Address(high))]
        if limit and len(out) > limit:
            return out[:limit] + [f'... (+{len(out) - limit} more)']
        return out


@dataclass
class Addresses:
    """The source or the destination of a policy."""
    names: list = field(default_factory=list)       # as the configuration names them
    set: AddressSet = field(default_factory=AddressSet)
    any: bool = False                                # the vendor's "all"
    negate: bool = False                             # everything except this set
    unresolved: list = field(default_factory=list)   # 'name (why)': FQDN, geography, dynamic, not in the input

    def match(self, target):
        """How much of the AddressSet `target` this matches: NONE, MAYBE, PART or FULL."""
        if not target:
            return NONE
        if self.any:
            return NONE if self.negate else FULL
        inside, whole = self.set.intersects(target), self.set.contains(target)
        if self.negate:
            if whole:
                return NONE
            if self.unresolved:
                return MAYBE
            return PART if inside else FULL
        if whole:
            return FULL
        if inside:
            return PART
        return MAYBE if self.unresolved else NONE

    def describe(self, limit=4):
        if self.any and not self.negate:
            return 'all'
        text = ' '.join(self.names) or str(self.set)
        if self.set and not self.any and self.names:
            text += f" ({' '.join(self.set.cidrs(limit))})"
        return f'not {text}' if self.negate else text


@dataclass
class Services:
    """The services of a policy: port ranges per transport, IP protocols without ports, or everything."""
    names: list = field(default_factory=list)
    ports: dict = field(default_factory=dict)        # 'tcp' | 'udp' | 'sctp' -> [(low, high)]
    protocols: set = field(default_factory=set)      # other IP protocols: 'icmp', '47', ...
    any: bool = False
    negate: bool = False
    unresolved: list = field(default_factory=list)

    def add_ports(self, transport, low, high):
        self.ports.setdefault(transport, []).append((min(low, high), max(low, high)))

    def merge(self, other):
        for transport, ranges in other.ports.items():
            self.ports.setdefault(transport, []).extend(ranges)
        self.protocols |= other.protocols
        self.any = self.any or other.any
        self.unresolved += [u for u in other.unresolved if u not in self.unresolved]

    def match(self, transport, port):
        """Does this cover `transport`/`port` (port None: the transport as a whole)? NONE, MAYBE, PART or FULL."""
        if self.any:
            return NONE if self.negate else FULL
        if transport is None:                        # the flow's ports are not known
            return MAYBE if self.ports or self.protocols or self.unresolved or self.negate else NONE
        ranges = self.ports.get(transport, [])
        if port is None:
            whole = any(low <= 1 and high >= 65535 for low, high in ranges)
            inside = PART if ranges else NONE
            hit = FULL if whole else inside
        else:
            hit = FULL if any(low <= port <= high for low, high in ranges) else NONE
        if self.negate:
            if hit == FULL:
                return NONE
            if self.unresolved:
                return MAYBE
            return PART if hit == PART else FULL
        if hit == NONE and self.unresolved:
            return MAYBE
        return hit

    def describe(self):
        if self.any and not self.negate:
            return 'all'
        text = ' '.join(self.names)
        return f'not {text}' if self.negate else text


@dataclass
class Interface:
    name: str
    networks: list = field(default_factory=list)     # connected networks (ipaddress.IPv4Network)
    routed: list = field(default_factory=list)       # networks reached through it by a static route
    default_route: bool = False                      # a default route leaves through it
    description: str = ''
    parent: str = ''                                 # the physical interface of a VLAN interface
    vlan: int | None = None
    enabled: bool = True
    dynamic: str = ''                                # 'dhcp' or 'pppoe': the address is not in the configuration

    def address_set(self):
        return AddressSet.from_networks(self.networks + self.routed)


@dataclass
class FirewallZone:
    name: str
    interfaces: list = field(default_factory=list)
    intrazone_allow: bool = False                    # traffic between its interfaces passes without a policy
    sdwan: bool = False                              # an SD-WAN zone (its members are the WAN links)


@dataclass
class Nat:
    """A destination NAT: `external` (address and port outside) reaches `mapped` inside."""
    name: str
    external: str = ''
    mapped: AddressSet = field(default_factory=AddressSet)
    interface: str = ''
    ports: str = ''                                  # 'tcp/8443 -> 443' for a port forward, '' for all ports
    unresolved: str = ''                             # why the mapped address is not known


@dataclass
class Policy:
    sequence: int                                    # 1 = evaluated first
    id: str
    name: str = ''
    enabled: bool = True
    ipv4: bool = True                                # False: the rule names IPv6 addresses only
    action: str = 'deny'                             # 'accept' or 'deny'
    source_interfaces: list = field(default_factory=list)       # interface or firewall-zone names; ['any']
    destination_interfaces: list = field(default_factory=list)
    source: Addresses = field(default_factory=Addresses)
    destination: Addresses = field(default_factory=Addresses)
    services: Services = field(default_factory=Services)
    schedule: str = ''                               # '' = always
    comment: str = ''
    nat: list = field(default_factory=list)          # names of the destination NATs in its destination
    notes: list = field(default_factory=list)        # what limits or blurs the match (users, schedule, IPv6, ...)

    @property
    def accepts(self):
        return self.action == 'accept'

    @property
    def label(self):
        """How a reviewer finds the rule on the firewall: its id, name and place in the order."""
        name = f' "{self.name}"' if self.name else ''
        return f'{self.id}{name} (rule {self.sequence})'


@dataclass
class FirewallConfig:
    vendor: str
    hostname: str = ''
    model: str = ''
    version: str = ''
    virtual: str = ''                                # the virtual firewall read (VDOM), '' when there is one
    interfaces: dict = field(default_factory=dict)   # name -> Interface
    zones: dict = field(default_factory=dict)        # name -> FirewallZone
    policies: list = field(default_factory=list)     # in evaluation order
    nat: dict = field(default_factory=dict)          # name -> Nat
    central_nat: bool = False                        # NAT applies without a policy naming it
    notes: list = field(default_factory=list)        # what the parser did not read or could not resolve

    def expand(self, names):
        """The interface names behind a policy's interface list; None for 'any' (no interface condition)."""
        found = set()
        for name in names:
            if name.lower() == 'any':
                return None
            if name in self.zones:
                found.update(self.zones[name].interfaces)
            else:
                found.add(name)
        return found

    def zone_of(self, interface):
        for zone in self.zones.values():
            if interface in zone.interfaces:
                return zone
        return None

    def unresolved(self):
        """Every unresolved object the enabled policies use, sorted."""
        names = set()
        for policy in self.policies:
            if policy.enabled:
                names.update(policy.source.unresolved, policy.destination.unresolved, policy.services.unresolved)
        return sorted(names)
