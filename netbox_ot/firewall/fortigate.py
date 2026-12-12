"""
FortiOS configuration text into the vendor-neutral model (model.py).

The input is what `show` prints on the CLI, a configuration backup (System > Configuration > Backup), or the
output of several `show <section>` commands one after the other. Prompts ("fw01 # ") and paging blank lines are
ignored. `show` leaves out settings at their default value, so the defaults FortiOS documents are applied here:
a policy without `set action` denies, an address without `set subnet` is 0.0.0.0/0, a static route without
`set dst` is a default route, a zone without `set intrazone` denies traffic between its interfaces.

Read: system global (hostname), system settings (central NAT, NGFW mode), system interface, system zone, system
sdwan / virtual-wan-link (zones and members), router static, firewall address / addrgrp, firewall service custom /
group, firewall vip / vipgrp, firewall policy. Everything else is skipped.

Not resolved (listed, never guessed): FQDN, geography, wildcard, MAC and dynamic (SDN, FSSO, EMS tag) addresses,
Internet Service Database objects, addresses of interfaces that take theirs by DHCP or PPPoE, and objects the
input does not hold. IPv6 is out of scope: a policy with only IPv6 addresses is skipped with a note.
"""
import ipaddress
import re

from .model import (
    TRANSPORTS,
    Addresses,
    AddressSet,
    FirewallConfig,
    FirewallZone,
    Interface,
    Nat,
    ParseError,
    Policy,
    Services,
)

VENDOR = 'fortigate'
KEYWORDS = ('config', 'edit', 'set', 'unset', 'append', 'select', 'unselect', 'next', 'end')
PROMPT = re.compile(r'^(?:[\w.-]+(?: \([\w.-]+\))? [#$] ?)+(?=\S|$)')
HEADER = re.compile(r'^#config-version=([A-Z0-9]+)-(\d+\.\d+\.\d+)-')
VERSION_LINE = re.compile(r'^Version:\s+\S+\s+v(\d+\.\d+\.\d+)')

# Predefined objects a `show firewall policy` names without the input holding them: only those whose meaning
# does not depend on the firewall. Anything else missing from the input is "not in the input".
DEFAULT_ADDRESSES = {'all': AddressSet.everything(), 'none': AddressSet()}
ANY_SERVICES = ('ALL',)
DEFAULT_SERVICES = {'ALL_TCP': ('tcp', 1, 65535), 'ALL_UDP': ('udp', 1, 65535)}
ICMP_SERVICES = ('ALL_ICMP', 'PING')
UNRESOLVED_ADDRESS_TYPES = {
    'fqdn': 'FQDN', 'geography': 'geography', 'wildcard': 'wildcard mask', 'dynamic': 'dynamic',
    'mac': 'MAC address', 'route-tag': 'route tag',
}


class Block:
    """One `config` level: its `set` values, its nested `config` blocks and its `edit` entries in order."""

    def __init__(self):
        self.settings = {}      # key -> [values]
        self.blocks = {}        # 'system interface' -> Block
        self.entries = {}       # edit name -> Block (dicts keep the order of the input)

    def get(self, key, default=''):
        values = self.settings.get(key)
        return values[0] if values else default

    def values(self, key):
        return list(self.settings.get(key, []))

    def enabled(self, key, default=False):
        value = self.get(key)
        return default if not value else value == 'enable'

    def block(self, path):
        return self.blocks.get(path) or Block()

    def merge(self, other):
        self.settings.update(other.settings)
        for path, block in other.blocks.items():
            self.blocks.setdefault(path, Block()).merge(block)
        for name, entry in other.entries.items():
            self.entries.setdefault(name, Block()).merge(entry)


def tokens(text):
    """The statements of the configuration as token lists; quoted values may span lines."""
    statements, current, buf, quoted, started = [], [], [], False, False
    lines = text.replace('\r\n', '\n').replace('\r', '\n').split('\n')
    for line in lines:
        if not quoted:
            stripped = PROMPT.sub('', line.strip()) if line.strip() else ''
            if not stripped or stripped.startswith('#') or stripped.split(' ', 1)[0] not in KEYWORDS:
                continue
            line = stripped
        else:
            buf.append('\n')
        i = 0
        while i < len(line):
            char = line[i]
            if quoted:
                if char == '\\' and i + 1 < len(line):
                    buf.append(line[i + 1])
                    i += 2
                    continue
                if char == '"':
                    quoted = False
                else:
                    buf.append(char)
            elif char == '"':
                quoted, started = True, True
            elif char in ' \t':
                if buf or started:
                    current.append(''.join(buf))
                    buf, started = [], False
            else:
                buf.append(char)
            i += 1
        if not quoted:
            if buf or started:
                current.append(''.join(buf))
                buf, started = [], False
            if current:
                statements.append(current)
            current = []
    if quoted:
        raise ParseError('unterminated quoted value at the end of the input')
    return statements


def parse_tree(text):
    """The configuration as a Block tree. Repeated `config` sections (several `show` outputs) are merged."""
    root = Block()
    stack = [root]            # Block of each open `config` or `edit`
    kinds = ['root']
    for statement in tokens(text):
        keyword, args = statement[0], statement[1:]
        top = stack[-1]
        if keyword == 'config':
            path = ' '.join(args)
            block = Block()
            stack.append(block)
            kinds.append(('config', top, path))
        elif keyword == 'edit':
            if not args:
                raise ParseError('"edit" without a name')
            entry = top.entries.setdefault(args[0], Block())
            stack.append(entry)
            kinds.append('edit')
        elif keyword == 'next':
            if kinds[-1] == 'edit':
                stack.pop()
                kinds.pop()
        elif keyword == 'end':
            if kinds[-1] == 'edit':            # tolerate a missing "next" before "end"
                stack.pop()
                kinds.pop()
            if len(stack) == 1:
                continue                       # an "end" of a section the input cut off
            block = stack.pop()
            _config, parent, path = kinds.pop()
            parent.blocks.setdefault(path, Block()).merge(block)
        elif keyword == 'set':
            if args:
                top.settings[args[0]] = args[1:]
        elif keyword == 'append':
            if args:
                top.settings.setdefault(args[0], []).extend(args[1:])
        elif keyword == 'unset':
            if args:
                top.settings.pop(args[0], None)
    while len(stack) > 1:                      # close what the input left open
        if kinds[-1] == 'edit':
            stack.pop()
            kinds.pop()
            continue
        block = stack.pop()
        _config, parent, path = kinds.pop()
        parent.blocks.setdefault(path, Block()).merge(block)
    return root


def vdoms(root):
    """The VDOM names of a multi-VDOM configuration ([] for a single VDOM)."""
    vdom = root.blocks.get('vdom')
    if not vdom:
        return []
    return [name for name, block in vdom.entries.items() if block.blocks or block.settings]


def _ipv4_network(values):
    """'10.0.0.1 255.255.255.0' or '10.0.0.1/24' -> IPv4Interface, or None for 0.0.0.0 / bad input."""
    if not values:
        return None
    text = values[0] if len(values) == 1 else f'{values[0]}/{values[1]}'
    try:
        iface = ipaddress.IPv4Interface(text)
    except ValueError:
        return None
    return None if int(iface.ip) == 0 else iface


def _network(values, default='0.0.0.0/0'):
    if not values:
        return ipaddress.IPv4Network(default)
    text = values[0] if len(values) == 1 else f'{values[0]}/{values[1]}'
    return ipaddress.IPv4Network(text, strict=False)


def _port_ranges(values):
    """'80', '8080-8090', '443:1024-65535' (destination:source) -> [(low, high)] of destination ports."""
    ranges = []
    for value in values:
        destination = value.split(':', 1)[0]
        low, _sep, high = destination.partition('-')
        try:
            low = int(low)
            high = int(high) if high else low
        except ValueError:
            continue
        ranges.append((min(low, high), max(low, high)))
    return ranges


class _Resolver:
    """Resolves the address, service and VIP names of one VDOM."""

    def __init__(self, vdom, interfaces):
        self.addresses = vdom.block('firewall address').entries
        self.groups = vdom.block('firewall addrgrp').entries
        self.vips = vdom.block('firewall vip').entries
        self.vip_groups = vdom.block('firewall vipgrp').entries
        self.services = vdom.block('firewall service custom').entries
        self.service_groups = vdom.block('firewall service group').entries
        self.interfaces = interfaces
        self.nat = {}

    def address(self, name, seen=()):
        """(AddressSet, [unresolved], [vip names]) for one address, group or VIP name."""
        if name in seen:
            return AddressSet(), [f'{name} (group contains itself)'], []
        if name in self.addresses:
            return self._address_object(name, self.addresses[name])
        if name in self.groups:
            group = self.groups[name]
            found, unresolved, vips = AddressSet(), [], []
            for member in group.values('member'):
                s, u, v = self.address(member, seen + (name,))
                found, unresolved, vips = found.union(s), unresolved + u, vips + v
            if group.enabled('exclude'):
                for member in group.values('exclude-member'):
                    s, u, _v = self.address(member, seen + (name,))
                    found = found.subtract(s)
                    unresolved += [f'{x}, excluded from {name}' for x in u]
            return found, unresolved, vips
        if name in self.vips or name in self.vip_groups:
            members = self.vip_groups[name].values('member') if name in self.vip_groups else [name]
            found, unresolved = AddressSet(), []
            for member in members:
                nat = self.vip(member)
                if nat is None:
                    unresolved.append(f'{member} (VIP disabled or not in the input)')
                    continue
                found = found.union(nat.mapped)
                if nat.unresolved:
                    unresolved.append(f'{member} ({nat.unresolved})')
            return found, unresolved, members
        if name in DEFAULT_ADDRESSES:
            return DEFAULT_ADDRESSES[name], [], []
        return AddressSet(), [f'{name} (not in the input)'], []

    def _address_object(self, name, obj):
        kind = obj.get('type', 'ipmask')
        if kind == 'ipmask':
            return AddressSet.from_networks([_network(obj.values('subnet'))]), [], []
        if kind == 'iprange':
            try:
                return AddressSet.from_range(obj.get('start-ip', '0.0.0.0'), obj.get('end-ip', '0.0.0.0')), [], []
            except ValueError:
                return AddressSet(), [f'{name} (bad range)'], []
        if kind == 'interface-subnet':
            iface = self.interfaces.get(obj.get('interface'))
            if iface and iface.networks:
                return AddressSet.from_networks(iface.networks), [], []
            return AddressSet(), [f"{name} (subnet of interface {obj.get('interface') or '?'}, not known)"], []
        why = UNRESOLVED_ADDRESS_TYPES.get(kind, kind)
        if kind == 'dynamic' and obj.get('sub-type'):
            why = f"dynamic, {obj.get('sub-type')}"
        return AddressSet(), [f'{name} ({why})'], []

    def vip(self, name):
        if name in self.nat:
            return self.nat[name]
        obj = self.vips.get(name)
        if obj is None:
            return None
        if obj.get('status', 'enable') == 'disable':
            return None
        nat = Nat(name=name, external=obj.get('extip'), interface=obj.get('extintf', 'any'))
        kind = obj.get('type', 'static-nat')
        mapped = obj.values('mappedip')
        if kind in ('static-nat', 'load-balance') and mapped:
            found = AddressSet()
            for value in mapped:
                first, _sep, last = value.partition('-')
                try:
                    found = found.union(AddressSet.from_range(first, last or first) if '/' not in first else
                                        AddressSet.from_networks([first]))
                except ValueError:
                    nat.unresolved = f'mapped address {value!r} not understood'
            nat.mapped = found
        elif kind == 'server-load-balance':
            servers = obj.block('realservers').entries.values()
            nat.mapped = AddressSet.from_networks([f"{s.get('ip')}/32" for s in servers if s.get('ip')])
        else:
            nat.unresolved = f'VIP type {kind}'
        if obj.enabled('portforward'):
            protocol = obj.get('protocol', 'tcp')
            nat.ports = f"{protocol}/{obj.get('extport', '?')} -> {obj.get('mappedport') or obj.get('extport', '?')}"
        self.nat[name] = nat
        return nat

    def service(self, name, seen=()):
        """Services for one service or service group name."""
        found = Services(names=[name])
        if name in seen:
            found.unresolved.append(f'{name} (group contains itself)')
            return found
        if name in self.service_groups:
            for member in self.service_groups[name].values('member'):
                found.merge(self.service(member, seen + (name,)))
            return found
        obj = self.services.get(name)
        if obj is None:
            if name in ANY_SERVICES:
                found.any = True
            elif name in DEFAULT_SERVICES:
                transport, low, high = DEFAULT_SERVICES[name]
                found.add_ports(transport, low, high)
            elif name in ICMP_SERVICES:
                found.protocols.add('icmp')
            else:
                found.unresolved.append(f'{name} (not in the input)')
            return found
        protocol = obj.get('protocol', 'TCP/UDP/SCTP').upper()
        if protocol in ('TCP/UDP/SCTP', 'TCP/UDP/UDP-LITE/SCTP'):
            for transport in TRANSPORTS:
                for low, high in _port_ranges(obj.values(f'{transport}-portrange')):
                    found.add_ports(transport, low, high)
            if obj.get('iprange') or obj.get('fqdn'):
                found.unresolved.append(f"{name} (only towards {obj.get('iprange') or obj.get('fqdn')})")
        elif protocol == 'IP':
            number = obj.get('protocol-number', '0')
            transport = {'6': 'tcp', '17': 'udp', '132': 'sctp'}.get(number)
            if number == '0':
                found.any = True
            elif transport:
                found.add_ports(transport, 1, 65535)
            else:
                found.protocols.add('icmp' if number == '1' else number)
        elif protocol == 'ICMP':
            found.protocols.add('icmp')
        elif protocol == 'ALL':
            found.any = True
        elif protocol != 'ICMP6':
            found.unresolved.append(f'{name} (protocol {protocol})')
        return found


def _interfaces(global_block, vdom_name, multi):
    interfaces, notes = {}, []
    for name, obj in global_block.block('system interface').entries.items():
        if multi and obj.get('vdom', 'root') != vdom_name:
            continue
        iface = Interface(name=name, description=obj.get('description') or obj.get('alias'),
                          parent=obj.get('interface'), enabled=obj.get('status', 'up') != 'down')
        if obj.get('vlanid'):
            try:
                iface.vlan = int(obj.get('vlanid'))
            except ValueError:
                pass
        primary = _ipv4_network(obj.values('ip'))
        if primary:
            iface.networks.append(primary.network)
        for secondary in obj.block('secondaryip').entries.values():
            extra = _ipv4_network(secondary.values('ip'))
            if extra:
                iface.networks.append(extra.network)
        mode = obj.get('mode', 'static')
        if mode in ('dhcp', 'pppoe'):
            iface.dynamic = mode
            if obj.get('defaultgw', 'enable') == 'enable':
                iface.default_route = True
        interfaces[name] = iface
    return interfaces, notes


def _zones(vdom):
    zones = {}
    for name, obj in vdom.block('system zone').entries.items():
        zones[name] = FirewallZone(name=name, interfaces=obj.values('interface'),
                                   intrazone_allow=obj.get('intrazone', 'deny') == 'allow')
    # SD-WAN zones (7.0+ `system sdwan`, 6.x `system virtual-wan-link`) are named in policies like zones
    for path in ('system sdwan', 'system virtual-wan-link'):
        sdwan = vdom.blocks.get(path)
        if not sdwan:
            continue
        members = {}
        for member in sdwan.block('members').entries.values():
            members.setdefault(member.get('zone', 'virtual-wan-link'), []).append(member.get('interface'))
        names = list(sdwan.block('zone').entries) or (['virtual-wan-link'] if members else [])
        for name in names:
            zones.setdefault(name, FirewallZone(name=name, interfaces=[i for i in members.get(name, []) if i],
                                                sdwan=True))
    return zones


def _routes(vdom, interfaces, zones, resolver, notes):
    for name, obj in vdom.block('router static').entries.items():
        if obj.get('status', 'enable') == 'disable' or obj.enabled('blackhole'):
            continue
        if obj.get('dstaddr'):
            destination, unresolved, _vips = resolver.address(obj.get('dstaddr'))
            networks = destination.cidrs()
            if unresolved:
                notes.append(f"static route {name}: destination {', '.join(unresolved)}")
        elif obj.get('internet-service'):
            notes.append(f'static route {name}: towards an Internet Service, not read')
            continue
        else:
            networks = [str(_network(obj.values('dst')))]
        if obj.get('sdwan-zone') or obj.enabled('sdwan') or obj.enabled('virtual-wan-link'):
            targets = []
            for zone_name in obj.values('sdwan-zone') or ['virtual-wan-link']:
                zone = zones.get(zone_name)
                targets += zone.interfaces if zone else []
        else:
            targets = [obj.get('device')]
        for target in targets:
            iface = interfaces.get(target)
            if iface is None:
                continue
            for network in networks:
                network = ipaddress.IPv4Network(network)
                if network.prefixlen == 0:
                    iface.default_route = True
                else:
                    iface.routed.append(network)


def _addresses(resolver, names, negate, nat):
    found = Addresses(names=list(names), negate=negate)
    for name in names:
        s, unresolved, vips = resolver.address(name)
        found.set = found.set.union(s)
        found.unresolved += unresolved
        for vip in vips:
            if vip not in nat:
                nat.append(vip)
    found.any = found.set.is_everything
    return found


def _policy(sequence, policy_id, obj, resolver, default_action='deny'):
    policy = Policy(
        sequence=sequence, id=policy_id, name=obj.get('name'), enabled=obj.get('status', 'enable') != 'disable',
        action=obj.get('action', default_action), source_interfaces=obj.values('srcintf'),
        destination_interfaces=obj.values('dstintf'), schedule='' if obj.get('schedule', 'always') == 'always'
        else obj.get('schedule'), comment=obj.get('comments'),
    )
    if policy.action == 'ipsec':
        policy.action = 'accept'
        policy.notes.append('policy-based IPsec: accepts into or out of the tunnel '
                            f"{obj.get('vpntunnel') or '?'}")
    src_names, dst_names = obj.values('srcaddr'), obj.values('dstaddr')
    if not src_names and not dst_names and (obj.values('srcaddr6') or obj.values('dstaddr6')):
        policy.ipv4 = False
        policy.notes.append('IPv6 only')
    if obj.enabled('internet-service-src'):
        names = obj.values('internet-service-src-name') or obj.values('internet-service-src-id') or ['?']
        names += obj.values('internet-service-src-group') + obj.values('internet-service-src-custom')
        policy.source = Addresses(names=names, negate=obj.enabled('internet-service-src-negate'),
                                  unresolved=[f'{n} (Internet Service)' for n in names])
    else:
        policy.source = _addresses(resolver, src_names, obj.enabled('srcaddr-negate'), policy.nat)
    if obj.enabled('internet-service'):
        names = obj.values('internet-service-name') or obj.values('internet-service-id') or ['?']
        names += obj.values('internet-service-group') + obj.values('internet-service-custom')
        negate = obj.enabled('internet-service-negate')
        policy.destination = Addresses(names=names, negate=negate,
                                       unresolved=[f'{n} (Internet Service)' for n in names])
        # The Internet Service names destination and ports together
        policy.services = Services(names=names, unresolved=[f'{n} (Internet Service ports)' for n in names],
                                   negate=negate)
    else:
        policy.destination = _addresses(resolver, dst_names, obj.enabled('dstaddr-negate'), policy.nat)
        services = Services(negate=obj.enabled('service-negate'))
        for name in obj.values('service'):
            services.merge(resolver.service(name))
            services.names.append(name)
        policy.services = services
    for key in ('network-service-dynamic', 'network-service-src-dynamic'):
        policy.services.unresolved += [f'{n} (dynamic network service)' for n in obj.values(key)]
    for key, what in (('groups', 'user groups'), ('users', 'users'), ('fsso-groups', 'FSSO groups'),
                      ('ztna-ems-tag', 'ZTNA tags'), ('ztna-geo-tag', 'ZTNA geography tags'),
                      ('src-vendor-mac', 'device vendors')):
        if obj.values(key):
            policy.notes.append(f"only for {what} {' '.join(obj.values(key))}")
    if policy.schedule:
        policy.notes.append(f'only on schedule {policy.schedule}')
    if obj.enabled('match-vip-only'):
        policy.notes.append('only traffic to a VIP')
    return policy


def parse(text, vdom=None):
    """FirewallConfig of `text`; in a multi-VDOM configuration `vdom` names the one to read (required then)."""
    root = parse_tree(text)
    config = FirewallConfig(vendor=VENDOR)
    for line in text.splitlines()[:20]:
        header = HEADER.match(line.strip())
        if header:
            config.model, config.version = header.group(1), header.group(2)
    names = vdoms(root)
    if names:
        if vdom is None:
            raise ParseError(f"multi-VDOM configuration: choose a VDOM ({', '.join(names)})")
        if vdom not in names:
            raise ParseError(f"VDOM {vdom!r} is not in this configuration ({', '.join(names)})")
        global_block = root.block('global')
        vdom_block = root.blocks['vdom'].entries[vdom]
        config.virtual = vdom
    else:
        if vdom not in (None, 'root'):
            raise ParseError(f'VDOM {vdom!r} asked for, but the configuration has a single VDOM')
        global_block = vdom_block = root
    if not global_block.blocks and not vdom_block.blocks:
        raise ParseError('no FortiOS configuration found (expected "config ..." sections)')
    config.hostname = global_block.block('system global').get('hostname')
    settings = vdom_block.block('system settings')
    config.central_nat = settings.enabled('central-nat')
    default_action = 'deny'
    if settings.get('ngfw-mode') == 'policy-based':
        # The firewall policies only pick traffic for the security policies; they carry no action of their own
        default_action = 'accept'
        config.notes.append('NGFW mode is policy-based: security policies decide what passes and are not read, '
                            'so what this report calls permitted may still be blocked')
    if settings.get('opmode') == 'transparent':
        config.notes.append('transparent mode: interfaces carry no addresses, so zones are not placed on them')

    config.interfaces, notes = _interfaces(global_block, vdom, bool(names))
    config.notes += notes
    config.zones = _zones(vdom_block)
    resolver = _Resolver(vdom_block, config.interfaces)
    _routes(vdom_block, config.interfaces, config.zones, resolver, config.notes)
    for iface in config.interfaces.values():
        if getattr(iface, 'dynamic', '') and not iface.networks:
            config.notes.append(f'{iface.name}: address by {iface.dynamic.upper()}, its network is not known')

    policies = vdom_block.block('firewall policy').entries
    if 'firewall policy' not in vdom_block.blocks:
        config.notes.append('the input holds no "config firewall policy" section')
    for sequence, (policy_id, obj) in enumerate(policies.items(), start=1):
        config.policies.append(_policy(sequence, policy_id, obj, resolver, default_action))
    for name in resolver.vips:
        resolver.vip(name)
    config.nat = resolver.nat
    for section in ('firewall address', 'firewall service custom'):
        if section not in vdom_block.blocks and policies:
            config.notes.append(f'the input holds no "config {section}" section: objects it defines are unresolved')
    return config
