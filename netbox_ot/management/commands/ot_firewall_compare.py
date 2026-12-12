import json
import sys

from django.core.management.base import CommandError
from django.db.models import Q

from dcim.models import Device, Site
from ipam.models import VRF
from virtualization.models import VirtualMachine

from netbox_ot.branching import BranchCommand
from netbox_ot.firewall import PARSERS
from netbox_ot.firewall.compare import CHECKS, OUTCOMES, SEVERITIES, compare
from netbox_ot.firewall.inventory import load
from netbox_ot.firewall.model import MATCH_LABELS, ParseError

ZONE_MAP_HEADER = """\
# Draft zone map written by ot_firewall_compare --suggest-zone-map: the networks on the firewall's interfaces that
# no zone of the site holds yet. The zone column is the firewall zone or interface name: rename it to the IEC 62443
# zone, give its Purdue level (0-5, 3.5 for a DMZ) and type (ot, safety, dmz, enterprise, external), delete the
# lines you do not want. Then: manage.py ot_import <logs> --site <site> --zone-map <this file> --dry-run, or create
# the zones and prefixes in NetBox.
network,zone,purdue_level,type
"""


class Command(BranchCommand):
    help = ('Compare a firewall configuration file (FortiGate) with the zones and flows of a site: which flows the '
            'policy permits, which it does not, and what it permits that nobody documented. Reads only; writes '
            'nothing to NetBox or the firewall')

    def add_arguments(self, parser):
        parser.add_argument('--source', required=True, metavar='FILE',
                            help='The firewall configuration: a backup file or `show` output ("-" reads standard '
                                 'input)')
        parser.add_argument('--site', required=True, help='Slug of the site whose zones and flows to compare')
        parser.add_argument('--vendor', choices=sorted(PARSERS), default='fortigate')
        parser.add_argument('--vdom', help='The VDOM to read from a multi-VDOM configuration')
        parser.add_argument('--device', help='The firewall in NetBox (device or VM name): lists the compared flows '
                                             'whose conduit does not name it as an enforcing device')
        parser.add_argument('--vrf', metavar='NAME_OR_RD',
                            help="VRF of the site's prefixes and addresses (default: the global table)")
        parser.add_argument('--suggest-zone-map', metavar='CSV',
                            help="Write the networks of the firewall's interfaces that no zone holds as a draft "
                                 'zone map to this file')
        parser.add_argument('--json', action='store_true', help='Print the result as JSON')
        parser.add_argument('--fail-on', choices=('error', 'warning', 'info', 'never'), default='never',
                            help='Exit with status 1 on a finding of this severity or worse (default: never)')

    def handle(self, *args, **options):
        try:
            site = Site.objects.get(slug=options['site'])
        except Site.DoesNotExist:
            raise CommandError(f"Site {options['site']!r} not found")
        vrf = None
        if options['vrf']:
            vrfs = list(VRF.objects.filter(Q(name=options['vrf']) | Q(rd=options['vrf']))[:2])
            if len(vrfs) != 1:
                raise CommandError(f"VRF {options['vrf']!r} " + ('not found' if not vrfs else
                                                                 'is ambiguous; give its route distinguisher'))
            vrf = vrfs[0]
        device = None
        if options['device']:
            device = Device.objects.filter(name=options['device']).first() or \
                VirtualMachine.objects.filter(name=options['device']).first()
            if device is None:
                raise CommandError(f"No device or VM named {options['device']!r} (this command creates none)")
        try:
            if options['source'] == '-':
                text = sys.stdin.read()
            else:
                with open(options['source'], encoding='utf-8', errors='replace') as f:
                    text = f.read()
        except OSError as e:
            raise CommandError(f'Cannot read {options["source"]}: {e}')
        try:
            config = PARSERS[options['vendor']](text, vdom=options['vdom'])
        except ParseError as e:
            raise CommandError(f'Cannot read the configuration: {e}')
        zones, flows = load(site, vrf)
        report = compare(config, zones, flows)
        if options['suggest_zone_map']:
            self._write_zone_map(config, report, options['suggest_zone_map'])
        if options['json']:
            self.stdout.write(json.dumps(self._as_json(report, device), indent=2))
        else:
            self._print(report, device, options['verbosity'])
        if options['fail_on'] != 'never':
            worst = SEVERITIES[:SEVERITIES.index(options['fail_on']) + 1]
            if any(f.severity in worst for f in report.findings):
                raise SystemExit(1)

    @staticmethod
    def _not_enforcing(report, device):
        if device is None:
            return []
        return [r for r in report.flows if r.connections and device.name not in r.flow.enforced_by]

    def _write_zone_map(self, config, report, path):
        lines = 0
        with open(path, 'w', encoding='utf-8') as f:
            f.write(ZONE_MAP_HEADER)
            for name, networks in sorted(report.unzoned.items()):
                zone = config.zone_of(name)
                label = zone.name if zone and not zone.sdwan else name
                iface = config.interfaces[name]
                f.write(f"# {name}{f' ({iface.description})' if iface.description else ''}"
                        f"{f', firewall zone {zone.name}' if zone else ''}\n")
                for network in networks:
                    f.write(f'{network},{label},,\n')
                    lines += 1
        self.stderr.write(f'Draft zone map with {lines} network(s) written to {path}')

    def _print(self, report, device, verbosity):
        config, out = report.config, self.stdout.write
        what = ' '.join(x for x in (config.hostname, config.model, config.version and f'FortiOS {config.version}',
                                    config.virtual and f'VDOM {config.virtual}') if x)
        enabled = [p for p in config.policies if p.enabled]
        out(f"Firewall: {what or config.vendor}: {len(config.interfaces)} interfaces, {len(config.zones)} zones, "
            f"{len(config.policies)} policies ({len(enabled)} enabled, "
            f"{sum(1 for p in enabled if p.accepts)} accept), {len(config.nat)} VIPs"
            f"{', central NAT' if config.central_nat else ''}")
        for note in config.notes:
            out(self.style.WARNING(f'  {note}'))
        unresolved = config.unresolved()
        if unresolved:
            out(f'Not resolved ({len(unresolved)}): ' + ', '.join(unresolved[:15]) +
                (f', ... (+{len(unresolved) - 15})' if len(unresolved) > 15 else ''))
        out('Interfaces and the zones of the site:')
        for name, zones in sorted(report.interface_zones.items()):
            zone = config.zone_of(name)
            networks = ' '.join(str(n) for n in config.interfaces[name].networks)
            unzoned = report.unzoned.get(name)
            text = f"  {name}{f' [{zone.name}]' if zone else ''} {networks}: {', '.join(zones) or 'no zone'}"
            if unzoned and zones:
                text += f" (no zone holds {' '.join(unzoned)})"
            out(text)
        if report.unzoned:
            out('  Networks no zone holds: write a draft zone map with --suggest-zone-map FILE')
        if verbosity >= 2:
            out('Policies in order:')
            for policy in config.policies:
                state = '' if policy.enabled else ' (disabled)'
                out(f"  {policy.label}{state}: {policy.action} {' '.join(policy.source_interfaces)} -> "
                    f"{' '.join(policy.destination_interfaces)}, {policy.source.describe()} -> "
                    f"{policy.destination.describe()}, {policy.services.describe()}; "
                    f"permits {report.policy_flows.get(policy.id, 0)} flow(s)"
                    + (f"; {'; '.join(policy.notes)}" if policy.notes else ''))
        counts = report.counts()
        out('Flows: ' + ', '.join(f'{counts[o]} {o}' for o in (*OUTCOMES, 'not compared') if counts.get(o)))
        for result in report.flows:
            if result.skipped and verbosity < 2:
                continue
            if result.outcome == 'permitted' and verbosity < 2:
                continue
            out(f'  {result.flow.label} ({result.flow.verdict}): {result.explain()}')
        if verbosity < 2 and any(r.outcome == 'permitted' or r.skipped for r in report.flows):
            out('  (permitted and not compared flows: -v 2)')
        missing = self._not_enforcing(report, device)
        if missing:
            out(f'Flows through the firewall whose conduit does not name {device} as enforcing device: {len(missing)}')
            for result in missing[:20]:
                conduit = result.flow.conduit or 'no conduit'
                out(f'  {result.flow.label}: {conduit}')
        out(f'Findings: {len(report.findings)}')
        styles = {'error': self.style.ERROR, 'warning': self.style.WARNING, 'info': lambda x: x}
        for finding in report.findings:
            out(styles[finding.severity](f'{finding.severity.upper():8} {finding.check:28} {finding.message}'))
        self.stderr.write('Read only: nothing was written to NetBox')

    def _as_json(self, report, device):
        config = report.config

        def policy(p):
            return {'sequence': p.sequence, 'id': p.id, 'name': p.name, 'enabled': p.enabled, 'action': p.action,
                    'source_interfaces': p.source_interfaces, 'destination_interfaces': p.destination_interfaces,
                    'source': p.source.describe(), 'destination': p.destination.describe(),
                    'services': p.services.describe(), 'notes': p.notes,
                    'flows_permitted': report.policy_flows.get(p.id, 0)}

        def flow(r):
            return {'flow': r.flow.obj.pk if r.flow.obj is not None else None, 'label': r.flow.label,
                    'verdict': r.flow.verdict, 'observed': r.flow.observed, 'outcome': r.outcome or None,
                    'skipped': r.skipped or None, 'explanation': r.explain(),
                    'connections': [{'from': c.initiating, 'to': c.accepting, 'ingress': c.ingress,
                                     'egress': c.egress, 'service': c.service, 'outcome': c.outcome,
                                     'policies': [{'id': h.policy.id, 'sequence': h.policy.sequence,
                                                   'action': h.policy.action, 'match': MATCH_LABELS[h.level]}
                                                  for h in c.hits],
                                     'intrazone': c.intrazone or None} for c in r.connections]}

        return {
            'firewall': {'vendor': config.vendor, 'hostname': config.hostname, 'model': config.model,
                         'version': config.version, 'vdom': config.virtual, 'central_nat': config.central_nat,
                         'notes': config.notes, 'unresolved': config.unresolved()},
            'interfaces': [{'name': name, 'networks': [str(n) for n in config.interfaces[name].networks],
                            'firewall_zone': (config.zone_of(name).name if config.zone_of(name) else None),
                            'zones': zones, 'networks_without_zone': report.unzoned.get(name, [])}
                           for name, zones in sorted(report.interface_zones.items())],
            'policies': [policy(p) for p in config.policies],
            'flows': [flow(r) for r in report.flows],
            'not_enforcing': [r.flow.label for r in self._not_enforcing(report, device)],
            'findings': [{'check': f.check, 'severity': f.severity, 'subject': f.subject, 'message': f.message}
                         for f in report.findings],
            'checks': CHECKS,
        }
