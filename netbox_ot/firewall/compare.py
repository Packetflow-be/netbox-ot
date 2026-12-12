"""
What a firewall permits (a FirewallConfig from a parser) against what NetBox holds for a site: its zones and the
flows that observed traffic or a person put there. Policies are compared with flows, never turned into flows: a
flow stays what actually runs, a verdict stays what a person decided.

For every connection a flow opens (Flow.transport_legs) the zones' addresses are routed over the firewall's
interfaces (connected networks and static routes, most specific first, the rest to the default route). A
connection between two interfaces is matched against the policies in their order, as the firewall does: the first
policy that matches decides, the implicit deny ends the list. Because a zone is a set of addresses and a policy
rarely names exactly that set, a match is full, partial or depends on an object the parser could not resolve
(model.py); the outcome of a flow is then:

  permitted   every connection of the flow, on every port, meets an accept policy before anything else
  partly      some of its addresses or ports are permitted, others are denied
  maybe       it depends on objects that could not be resolved (FQDN, geography, dynamic, not in the input)
  denied      a deny policy or the implicit deny meets it first

A flow is a path between two zones, a policy usually names hosts: an allowed flow that a policy permits for one
server of the zone is "partly" permitted, and that is the normal case, not a finding. "Without policy" means that
no accept policy permits any of its addresses on any of its ports.

Findings (ids as ot_check would name them; this compare does not store the policy, so ot_check cannot run them):

  allowed-flow-without-policy  warning  a flow with verdict allowed that the firewall denies entirely
  flow-without-policy          warning  an observed flow without a verdict that the firewall denies entirely
  policy-permits-denied-flow   error    the firewall permits a flow, or part of it, whose verdict is not allowed
                                        (or allowed but expired)
  policy-any-into-control      error    an accept policy with source, destination or service "all" reaches a
                                        control zone (Purdue level 0-1 or safety)
  vip-into-ot                  warning  a destination NAT (VIP, port forward) leads into a zone at level 0-2
  policy-without-flow          info     an accept policy that permits no flow NetBox holds: a path nobody
                                        documented, or one that is no longer used
"""
from collections import defaultdict
from dataclasses import dataclass, field

from .model import FULL, MAYBE, NONE, PART, AddressSet

PERMITTED, PARTLY, MAYBE_OUTCOME, DENIED = 'permitted', 'partly', 'maybe', 'denied'
OUTCOMES = (PERMITTED, PARTLY, MAYBE_OUTCOME, DENIED)
ERROR, WARNING, INFO = 'error', 'warning', 'info'
SEVERITIES = (ERROR, WARNING, INFO)
CHECKS = {
    'allowed-flow-without-policy': WARNING,
    'flow-without-policy': WARNING,
    'policy-permits-denied-flow': ERROR,
    'policy-any-into-control': ERROR,
    'vip-into-ot': WARNING,
    'policy-without-flow': INFO,
}
ALLOWED, NOT_ALLOWED, EXPIRED, UNKNOWN = 'allowed', 'not allowed', 'expired', 'unknown'
CONTROL_LEVEL, VIP_LEVEL = 1.0, 2.0


@dataclass
class ZoneInfo:
    name: str
    addresses: AddressSet = field(default_factory=AddressSet)
    level: str = ''                                  # Purdue level, '' when not set
    zone_type: str = 'ot'
    obj: object = None

    def at_or_below(self, limit):
        return self.level != '' and float(self.level) <= limit

    @property
    def is_control(self):
        return self.zone_type == 'safety' or self.at_or_below(CONTROL_LEVEL)

    @property
    def is_ot(self):
        return self.zone_type in ('ot', 'safety')


@dataclass
class FlowInfo:
    label: str
    legs: list                                       # [(initiating zone name, accepting zone name)]
    services: list = field(default_factory=list)     # [(transport, port)]; [(None, None)] when no port is known
    verdict: str = UNKNOWN
    observed: bool = False
    layer2: bool = False
    conduit: str = ''
    enforced_by: list = field(default_factory=list)  # names of the devices and VMs that enforce its conduit
    obj: object = None


@dataclass
class Hit:
    policy: object
    level: int


@dataclass
class Connection:
    """One connection of a flow on one port, between two interfaces, and what the policies make of it."""
    initiating: str
    accepting: str
    ingress: str
    egress: str
    transport: str
    port: int
    hits: list = field(default_factory=list)         # policies that match some or all of it, in order
    intrazone: str = ''                              # the firewall zone that lets it pass without a policy
    outcome: str = DENIED

    @property
    def deciding(self):
        """The policy that decides for the whole connection, None for the implicit deny."""
        return self.hits[-1].policy if self.hits and self.hits[-1].level == FULL else None

    @property
    def service(self):
        return f'{self.transport}/{self.port}' if self.port is not None else (self.transport or 'any port')


@dataclass
class FlowResult:
    flow: FlowInfo
    outcome: str = ''
    connections: list = field(default_factory=list)
    skipped: str = ''                                # why the flow was not compared

    def policies(self, accepting=True):
        """The policies that matched one of its connections, in order, accept or deny."""
        found = []
        for conn in self.connections:
            for hit in conn.hits:
                if hit.policy.accepts == accepting and hit.level >= PART and hit.policy not in found:
                    found.append(hit.policy)
        return sorted(found, key=lambda p: p.sequence)

    def explain(self):
        """One line: the outcome and the policies behind it."""
        if self.skipped:
            return f'not compared: {self.skipped}'
        if any(c.intrazone for c in self.connections) and self.outcome == PERMITTED:
            zones = sorted({c.intrazone for c in self.connections if c.intrazone})
            return f"permitted: inside firewall zone {', '.join(zones)} (intrazone allow)"
        accepts = [p.label for p in self.policies(True)]
        denies = [p.label for p in self.policies(False)]
        implicit = any(c.deciding is None and not c.intrazone for c in self.connections)
        parts = []
        if accepts:
            parts.append(f"accepted by {', '.join(accepts)}")
        if denies:
            parts.append(f"denied by {', '.join(denies)}")
        if implicit and self.outcome != PERMITTED:
            parts.append('denied by the implicit deny' if not accepts else 'the rest by the implicit deny')
        maybes = sorted({h.policy.label for c in self.connections for h in c.hits if h.level == MAYBE})
        if maybes:
            parts.append(f"depends on unresolved objects in {', '.join(maybes)}")
        return f"{self.outcome}: {'; '.join(parts) or 'no policy matches'}"


@dataclass
class Finding:
    check: str
    subject: str
    message: str
    obj: object = None

    @property
    def severity(self):
        return CHECKS[self.check]


@dataclass
class Report:
    config: object
    zones: dict
    interface_zones: dict = field(default_factory=dict)  # interface -> [zone names]
    unzoned: dict = field(default_factory=dict)           # interface -> [networks no zone holds]
    flows: list = field(default_factory=list)            # FlowResult
    findings: list = field(default_factory=list)
    policy_flows: dict = field(default_factory=dict)     # policy id -> number of flows it permits (part of)

    def counts(self):
        counts = defaultdict(int)
        for result in self.flows:
            counts[result.outcome or 'not compared'] += 1
        return dict(counts)


def route(config, target):
    """
    {interface: AddressSet}: where the firewall sends the addresses of `target`. Connected networks and static
    routes of enabled interfaces, most specific first; what none of them holds goes to the default route(s).
    Addresses no route reaches are left out.
    """
    table = []
    for iface in config.interfaces.values():
        if not iface.enabled:
            continue
        for network in list(iface.networks) + list(iface.routed):
            table.append((network.prefixlen, network, iface.name))
    table.sort(key=lambda row: -row[0])
    remaining, found = target, {}
    for _length, network, name in table:
        if not remaining:
            break
        part = remaining.intersection(AddressSet.from_networks([network]))
        if part:
            found[name] = found.get(name, AddressSet()).union(part)
            remaining = remaining.subtract(part)
    if remaining:
        for iface in config.interfaces.values():
            if iface.enabled and iface.default_route:
                found[iface.name] = found.get(iface.name, AddressSet()).union(remaining)
    return found


def _interface_match(config, names, iface):
    expanded = config.expand(names)
    return FULL if expanded is None or iface in expanded else NONE


def evaluate(config, ingress, egress, source, destination, transport, port):
    """The policies that match this connection, in order, up to the first full match."""
    hits = []
    for policy in config.policies:
        if not policy.enabled or not policy.ipv4:
            continue
        level = min(
            _interface_match(config, policy.source_interfaces, ingress),
            _interface_match(config, policy.destination_interfaces, egress),
            policy.source.match(source),
            policy.destination.match(destination),
            policy.services.match(transport, port),
        )
        if level == NONE:
            continue
        hits.append(Hit(policy, level))
        if level == FULL:
            break
    return hits


def outcome_of(hits):
    final = hits[-1].policy.accepts if hits and hits[-1].level == FULL else False
    others = [h for h in hits if h.level != FULL]
    if all(h.policy.accepts == final for h in others):
        return PERMITTED if final else DENIED
    if any(h.level == PART and h.policy.accepts != final for h in others):
        return PARTLY
    return MAYBE_OUTCOME


def combine(outcomes):
    outcomes = set(outcomes)
    if len(outcomes) == 1:
        return outcomes.pop()
    if PERMITTED in outcomes or PARTLY in outcomes:
        return PARTLY
    return MAYBE_OUTCOME if MAYBE_OUTCOME in outcomes else DENIED


def _intrazone(config, ingress, egress):
    zone = config.zone_of(ingress)
    if zone and zone.intrazone_allow and egress in zone.interfaces:
        return zone.name
    return ''


def compare_flow(config, zones, flow):
    result = FlowResult(flow)
    if flow.layer2:
        result.skipped = 'layer 2, a routed firewall does not see it'
        return result
    reasons = []
    for initiating, accepting in flow.legs:
        source, destination = zones.get(initiating), zones.get(accepting)
        empty = [z.name if z else name for z, name in ((source, initiating), (destination, accepting))
                 if z is None or not z.addresses]
        if empty:
            reasons.append(f"{', '.join(empty)} has no prefixes or member addresses")
            continue
        sources, destinations = route(config, source.addresses), route(config, destination.addresses)
        if not sources or not destinations:
            reasons.append(f'the firewall has no route to {initiating if not sources else accepting}')
            continue
        for ingress, src in sorted(sources.items()):
            for egress, dst in sorted(destinations.items()):
                if ingress == egress:
                    continue                       # both on one interface: the firewall is not in the path
                zone = _intrazone(config, ingress, egress)
                for transport, port in flow.services:
                    conn = Connection(initiating, accepting, ingress, egress, transport, port, intrazone=zone)
                    if zone:
                        conn.outcome = PERMITTED
                    else:
                        conn.hits = evaluate(config, ingress, egress, src, dst, transport, port)
                        conn.outcome = outcome_of(conn.hits)
                    result.connections.append(conn)
    if result.connections:
        result.outcome = combine(c.outcome for c in result.connections)
    else:
        result.skipped = '; '.join(reasons) or 'both ends behind the same interface: not through this firewall'
    return result


def _zone_interfaces(config, zone):
    return set(route(config, zone.addresses)) if zone.addresses else set()


def compare(config, zones, flows):
    """Report of `config` against `zones` ({name: ZoneInfo}) and `flows` ([FlowInfo])."""
    report = Report(config=config, zones=zones)
    for iface in config.interfaces.values():
        if not iface.networks:
            continue
        held = AddressSet.from_networks(iface.networks)
        report.interface_zones[iface.name] = sorted(z.name for z in zones.values() if z.addresses.intersects(held))
        rest = held
        for zone in zones.values():
            rest = rest.subtract(zone.addresses)
        if rest:
            report.unzoned[iface.name] = [str(n) for n in iface.networks
                                          if rest.intersects(AddressSet.from_networks([n]))]
    used = defaultdict(int)
    for flow in flows:
        result = compare_flow(config, zones, flow)
        report.flows.append(result)
        if result.outcome in (PERMITTED, PARTLY):
            for policy in result.policies(True):
                used[policy.id] += 1
        _flow_findings(report, result)
    report.policy_flows = dict(used)
    _policy_findings(report, used)
    order = {severity: i for i, severity in enumerate(SEVERITIES)}
    report.findings.sort(key=lambda f: (order[f.severity], f.check, f.subject))
    return report


def _flow_findings(report, result):
    flow = result.flow
    if result.skipped:
        return
    why = result.explain()
    if flow.verdict == ALLOWED and result.outcome == DENIED:
        report.findings.append(Finding('allowed-flow-without-policy', flow.label,
                                       f'{flow.label} is allowed, the firewall: {why}', flow.obj))
    elif flow.verdict == UNKNOWN and flow.observed and result.outcome == DENIED:
        report.findings.append(Finding('flow-without-policy', flow.label,
                                       f'{flow.label} was observed, the firewall: {why}', flow.obj))
    elif flow.verdict in (NOT_ALLOWED, EXPIRED) and result.outcome in (PERMITTED, PARTLY):
        report.findings.append(Finding('policy-permits-denied-flow', flow.label,
                                       f'{flow.label} is {flow.verdict}, the firewall: {why}', flow.obj))


def _policy_findings(report, used):
    config, zones = report.config, report.zones
    zone_interfaces = {name: _zone_interfaces(config, zone) for name, zone in zones.items()}
    for policy in config.policies:
        if not policy.enabled or not policy.ipv4 or not policy.accepts:
            continue
        reached = []
        egress = config.expand(policy.destination_interfaces)
        for zone in zones.values():
            if not zone.addresses or (egress is not None and not egress & zone_interfaces[zone.name]):
                continue
            if policy.destination.match(zone.addresses) >= PART:
                reached.append(zone)
        wide = [what for what, part in (('source', policy.source), ('destination', policy.destination),
                                        ('service', policy.services)) if part.any and not part.negate]
        control = [z for z in reached if z.is_control]
        if wide and control:
            report.findings.append(Finding(
                'policy-any-into-control', policy.label,
                f"policy {policy.label} accepts {' and '.join(wide)} \"all\" into control zone(s) "
                f"{', '.join(z.name for z in control)}", policy))
        if used.get(policy.id):
            continue
        into = f" (destination zones: {', '.join(z.name for z in reached)})" if reached else ''
        report.findings.append(Finding(
            'policy-without-flow', policy.label,
            f'policy {policy.label} permits no flow NetBox holds{into}', policy))
    for nat in config.nat.values():
        policies = [p for p in config.policies if p.enabled and p.ipv4 and p.accepts and nat.name in p.nat]
        if not policies and not config.central_nat:
            continue
        targets = [z for z in zones.values() if z.is_ot and z.at_or_below(VIP_LEVEL) and
                   nat.mapped.intersects(z.addresses)]
        if not targets:
            continue
        through = (f"accepted by {', '.join(p.label for p in policies)}" if policies else
                   'central NAT applies it without a policy naming it')
        ports = f' ({nat.ports})' if nat.ports else ''
        report.findings.append(Finding(
            'vip-into-ot', nat.name,
            f"VIP {nat.name}: {nat.external or '?'} on {nat.interface or 'any'}{ports} leads to "
            f"{', '.join(f'{z.name} (level {z.level})' for z in targets)}; {through}", nat))
