import datetime
import ipaddress
import json
import tempfile
from io import StringIO
from pathlib import Path

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase
from django.utils import timezone

from core.models import ObjectChange
from dcim.models import Site
from ipam.models import Prefix
from utilities.testing import TestCase, create_test_device

from netbox_ot.firewall import PARSERS, compare, fortigate
from netbox_ot.firewall.model import FULL, MAYBE, NONE, PART, Addresses, AddressSet, ParseError, Services
from netbox_ot.models import Conduit, Flow, Zone

FIXTURE = Path(__file__).parent / 'data' / 'firewall' / 'fortigate-plant.conf'


def plant_config():
    return fortigate.parse(FIXTURE.read_text())


class AddressSetTest(SimpleTestCase):

    def test_set_operations(self):
        a = AddressSet.from_networks(['10.0.0.0/24', '10.0.1.0/24'])
        self.assertEqual(a.cidrs(), ['10.0.0.0/23'])
        b = AddressSet.from_range('10.0.0.10', '10.0.0.20')
        self.assertTrue(a.contains(b))
        self.assertFalse(b.contains(a))
        self.assertEqual(str(b.subtract(AddressSet.from_networks(['10.0.0.16/30']))),
                         '10.0.0.10/31 10.0.0.12/30 10.0.0.20/32')
        self.assertTrue(AddressSet.everything().is_everything)
        self.assertEqual(a.complement().complement(), a)
        self.assertFalse(AddressSet().contains(AddressSet()))
        self.assertEqual(len(AddressSet.from_networks([f'10.0.{i}.0/25' for i in range(0, 20, 2)]).cidrs(3)), 4)

    def test_ipv6_is_ignored(self):
        self.assertFalse(AddressSet.from_networks(['2001:db8::/32']))


class MatchTest(SimpleTestCase):
    zone = AddressSet.from_networks(['10.1.0.0/24'])

    def test_addresses(self):
        host = Addresses(names=['h'], set=AddressSet.from_networks(['10.1.0.5/32']))
        self.assertEqual(host.match(self.zone), PART)
        self.assertEqual(host.match(AddressSet.from_networks(['10.2.0.0/24'])), NONE)
        self.assertEqual(Addresses(names=['all'], set=AddressSet.everything(), any=True).match(self.zone), FULL)
        negated = Addresses(names=['h'], set=AddressSet.from_networks(['10.1.0.5/32']), negate=True)
        self.assertEqual(negated.match(self.zone), PART)
        self.assertEqual(negated.match(AddressSet.from_networks(['10.1.0.5/32'])), NONE)
        self.assertEqual(negated.match(AddressSet.from_networks(['10.9.0.0/24'])), FULL)
        fqdn = Addresses(names=['f'], unresolved=['f (FQDN)'])
        self.assertEqual(fqdn.match(self.zone), MAYBE)
        self.assertEqual(host.match(AddressSet()), NONE)

    def test_services(self):
        services = Services(names=['s'])
        services.add_ports('tcp', 500, 510)
        self.assertEqual(services.match('tcp', 502), FULL)
        self.assertEqual(services.match('udp', 502), NONE)
        self.assertEqual(services.match(None, None), MAYBE)
        self.assertEqual(Services(any=True).match(None, None), FULL)
        services.negate = True
        self.assertEqual(services.match('tcp', 502), NONE)
        self.assertEqual(services.match('tcp', 80), FULL)


class FortiGateParserTest(SimpleTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.config = plant_config()
        cls.policies = {p.id: p for p in cls.config.policies}

    def test_header_and_order(self):
        config = self.config
        self.assertEqual((config.hostname, config.model, config.version), ('plant-fw01', 'FGR60F', '7.4.4'))
        # The order of the configuration is the order of evaluation, not the policy id
        self.assertEqual([p.id for p in config.policies], ['10', '5', '7', '20', '30', '40', '50', '60', '70', '80'])
        self.assertEqual([p.sequence for p in config.policies], list(range(1, 11)))
        self.assertIs(PARSERS['fortigate'], fortigate.parse)

    def test_defaults_left_out_by_show(self):
        self.assertEqual(self.policies['7'].action, 'deny')          # no "set action": deny
        self.assertTrue(self.policies['5'].source.any)                # "all" without "set subnet": 0.0.0.0/0
        self.assertFalse(self.policies['40'].enabled)
        self.assertFalse(self.config.zones['CONTROL'].intrazone_allow)
        self.assertTrue(self.config.zones['OFFICE'].intrazone_allow)
        self.assertTrue(self.config.interfaces['wan1'].default_route)  # route 1 has no "set dst"

    def test_quoted_values(self):
        self.assertEqual(self.policies['10'].comment, 'Polling and\ndownloads from the SCADA server')
        tree = fortigate.parse_tree(FIXTURE.read_text())
        address = tree.blocks['firewall address'].entries['SCADA-SRV']
        self.assertEqual(address.get('comment'), 'SCADA server, "primary"')

    def test_interfaces_and_routes(self):
        interfaces = self.config.interfaces
        self.assertEqual([str(n) for n in interfaces['ot-scada'].networks], ['10.20.20.0/24', '10.20.21.0/24'])
        self.assertEqual(interfaces['ot-cell1'].vlan, 110)
        self.assertEqual(interfaces['ot-cell1'].parent, 'internal1')
        self.assertFalse(interfaces['spare'].enabled)
        self.assertEqual([str(n) for n in interfaces['dmz'].routed], ['10.99.0.0/16'])
        self.assertEqual(interfaces['lte1'].dynamic, 'dhcp')
        self.assertFalse(interfaces['lte1'].default_route)            # defaultgw disable
        self.assertIn('lte1: address by DHCP, its network is not known', self.config.notes)

    def test_addresses_and_groups(self):
        self.assertEqual(str(self.policies['10'].destination.set), '10.20.10.10/31')
        self.assertEqual(str(self.policies['20'].destination.set), '10.20.35.10/31 10.20.35.12/32')
        excluded = self.policies['80'].destination
        self.assertTrue(excluded.negate)
        self.assertFalse(excluded.set.contains(AddressSet.from_networks(['10.20.10.11/32'])))
        self.assertTrue(excluded.set.contains(AddressSet.from_networks(['10.20.10.10/32'])))  # interface subnet
        self.assertEqual(self.policies['70'].destination.unresolved, ['vendor-portal (FQDN)'])
        self.assertEqual(self.config.unresolved(), ['Microsoft-Office365 (Internet Service ports)',
                                                    'Microsoft-Office365 (Internet Service)',
                                                    'vendor-portal (FQDN)'])

    def test_services(self):
        hist = self.policies['20'].services
        self.assertEqual(hist.ports, {'tcp': [(5450, 5450), (5460, 5470)], 'udp': [(5450, 5450)]})
        self.assertEqual(self.policies['10'].services.ports, {'tcp': [(502, 502), (102, 102)]})
        self.assertTrue(self.policies['5'].services.any)
        self.assertEqual(self.policies['80'].services.protocols, {'icmp'})

    def test_vip_internet_service_and_ipv6(self):
        nat = self.config.nat['vip-scada-hmi']
        self.assertEqual((nat.external, nat.interface, nat.ports, str(nat.mapped)),
                         ('203.0.113.3', 'wan1', 'tcp/8443 -> 443', '10.20.20.15/32'))
        self.assertEqual(self.policies['30'].nat, ['vip-scada-hmi'])
        self.assertEqual(str(self.policies['30'].destination.set), '10.20.20.15/32')
        saas = self.policies['50']
        self.assertEqual(saas.destination.unresolved, ['Microsoft-Office365 (Internet Service)'])
        self.assertEqual(saas.services.match('tcp', 443), MAYBE)
        self.assertFalse(self.policies['60'].ipv4)

    def test_show_output_with_prompts(self):
        text = (
            'plant-fw01 # config firewall policy\r\n'
            '    edit 3\r\n'
            '        set srcintf "port1"\r\n'
            '        set dstintf "port2"\r\n'
            '        set action accept\r\n'
            '        set srcaddr "all"\r\n'
            '        set dstaddr "SRV"\r\n'
            '        set schedule "nights"\r\n'
            '        set service "ALL_TCP"\r\n'
            '        set groups "engineers"\r\n'
            '    next\r\n'
            'end\r\n'
            '\r\n'
            'plant-fw01 (root) $ plant-fw01 (root) $ config firewall address\r\n'
            '    edit "SRV"\r\n'
            '        set subnet 192.168.5.5 255.255.255.255\r\n'
            '    next\r\n'
            'end\r\n'
        )
        config = fortigate.parse(text)
        policy = config.policies[0]
        self.assertEqual(str(policy.destination.set), '192.168.5.5/32')
        self.assertEqual(policy.services.ports, {'tcp': [(1, 65535)]})
        self.assertEqual(policy.notes, ['only for user groups engineers', 'only on schedule nights'])
        self.assertIn('the input holds no "config firewall service custom" section: objects it defines are '
                      'unresolved', config.notes)

    def test_objects_not_in_the_input(self):
        config = fortigate.parse('config firewall policy\nedit 1\nset srcintf any\nset dstintf any\n'
                                 'set srcaddr "LAB"\nset dstaddr "all"\nset service "MODBUS"\nset action accept\n'
                                 'next\nend\n')
        policy = config.policies[0]
        self.assertTrue(policy.destination.any)                     # predefined "all"
        self.assertEqual(policy.source.unresolved, ['LAB (not in the input)'])
        self.assertEqual(policy.services.unresolved, ['MODBUS (not in the input)'])
        self.assertIsNone(config.expand(policy.source_interfaces))

    def test_multi_vdom(self):
        text = '''#config-version=FG100F-7.6.1-FW-build3510-241122:opmode=0:vdom=1:user=admin
config vdom
edit root
next
edit OT
next
end
config global
config system global
    set hostname "edge-fw"
end
config system interface
    edit "port1"
        set vdom "root"
        set ip 10.1.0.1 255.255.255.0
    next
    edit "port2"
        set vdom "OT"
        set ip 10.2.0.1 255.255.255.0
    next
    edit "port3"
        set vdom "OT"
        set ip 10.3.0.1 255.255.255.0
    next
end
end
config vdom
edit root
config firewall policy
    edit 1
        set srcintf "port1"
        set dstintf "port1"
    next
end
next
edit OT
config system zone
    edit "CELLS"
        set interface "port2" "port3"
    next
end
config firewall policy
    edit 9
        set srcintf "CELLS"
        set dstintf "CELLS"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
end
next
end
'''
        with self.assertRaisesMessage(ParseError, 'multi-VDOM configuration: choose a VDOM (root, OT)'):
            fortigate.parse(text)
        with self.assertRaisesMessage(ParseError, "VDOM 'lab' is not in this configuration"):
            fortigate.parse(text, vdom='lab')
        config = fortigate.parse(text, vdom='OT')
        self.assertEqual((config.hostname, config.version, config.virtual), ('edge-fw', '7.6.1', 'OT'))
        self.assertEqual(sorted(config.interfaces), ['port2', 'port3'])
        self.assertEqual([p.id for p in config.policies], ['9'])
        self.assertEqual(config.expand(['CELLS']), {'port2', 'port3'})
        self.assertEqual(len(fortigate.parse(text, vdom='root').policies), 1)

    def test_sdwan(self):
        text = '''config system interface
    edit "wan1"
        set mode dhcp
    next
    edit "wan2"
        set ip 198.51.100.2 255.255.255.252
    next
    edit "lan"
        set ip 10.5.0.1 255.255.255.0
    next
end
config system sdwan
    set status enable
    config zone
        edit "virtual-wan-link"
        next
    end
    config members
        edit 1
            set interface "wan1"
        next
        edit 2
            set interface "wan2"
            set gateway 198.51.100.1
        next
    end
end
config router static
    edit 1
        set distance 1
        set sdwan-zone "virtual-wan-link"
    next
end
config firewall policy
    edit 2
        set srcintf "lan"
        set dstintf "virtual-wan-link"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "ALL"
    next
end
'''
        config = fortigate.parse(text)
        self.assertTrue(config.zones['virtual-wan-link'].sdwan)
        self.assertEqual(config.expand(['virtual-wan-link']), {'wan1', 'wan2'})
        self.assertTrue(config.interfaces['wan1'].default_route and config.interfaces['wan2'].default_route)
        self.assertEqual(sorted(compare.route(config, AddressSet.from_networks(['8.8.8.8/32']))), ['wan1', 'wan2'])

    def test_policy_based_ngfw(self):
        # The firewall policies only pick traffic for the security policies, which are not read
        config = fortigate.parse('config system settings\nset ngfw-mode policy-based\nend\nconfig firewall policy\n'
                                 'edit 1\nset srcintf any\nset dstintf any\nset srcaddr all\nset dstaddr all\n'
                                 'set service ALL\nnext\nend\n')
        self.assertTrue(config.policies[0].accepts)
        self.assertIn('NGFW mode is policy-based', config.notes[0])

    def test_not_a_configuration(self):
        with self.assertRaisesMessage(ParseError, 'no FortiOS configuration found'):
            fortigate.parse('hello\nworld\n')
        with self.assertRaisesMessage(ParseError, 'unterminated quoted value'):
            fortigate.parse('config firewall address\nedit "x\n')
        with self.assertRaisesMessage(ParseError, 'single VDOM'):
            fortigate.parse(FIXTURE.read_text(), vdom='OT')


def plant_zones():
    def zone(name, networks, level, zone_type='ot'):
        return compare.ZoneInfo(name, AddressSet.from_networks(networks), level, zone_type)

    return {z.name: z for z in (
        zone('Cell 1', ['10.20.10.0/24'], '1'), zone('SCADA', ['10.20.20.0/24'], '2'),
        zone('Office', ['10.20.30.0/24'], '4', 'enterprise'), zone('Wifi', ['10.20.31.0/24'], '4', 'enterprise'),
        zone('DMZ', ['10.20.35.0/24'], '3.5', 'dmz'), zone('Vendor', [], '', 'external'),
    )}


def plant_flows():
    def flow(label, src, dst, services, verdict='unknown', observed=True, **kwargs):
        return compare.FlowInfo(label, [(src, dst)], services, verdict, observed, **kwargs)

    return [
        flow('modbus', 'SCADA', 'Cell 1', [('tcp', 502)], 'allowed'),
        flow('s7', 'SCADA', 'Cell 1', [('tcp', 102)]),
        flow('opcua', 'SCADA', 'Cell 1', [('tcp', 4840)], 'allowed', observed=False),
        flow('rdp', 'Office', 'Cell 1', [('tcp', 3389)], 'not allowed'),
        flow('https', 'Office', 'SCADA', [('tcp', 443)]),
        flow('historian', 'SCADA', 'DMZ', [('tcp', 5450), ('udp', 5450)], 'allowed'),
        flow('vendor', 'Vendor', 'SCADA', [('tcp', 443)], 'allowed'),
        flow('smb', 'Wifi', 'Office', [('tcp', 445)], 'expired'),
        flow('goose', 'Cell 1', 'SCADA', [(None, None)], layer2=True),
        flow('no ports', 'SCADA', 'Cell 1', [(None, None)]),
    ]


class CompareTest(SimpleTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.report = compare.compare(plant_config(), plant_zones(), plant_flows())
        cls.flows = {r.flow.label: r for r in cls.report.flows}

    def test_outcomes(self):
        self.assertEqual({label: r.outcome or r.skipped for label, r in self.flows.items()}, {
            'modbus': 'partly',           # policy 10 names two PLCs and the SCADA server, not the whole zones
            's7': 'partly',
            'opcua': 'denied',
            'rdp': 'permitted',
            'https': 'denied',
            'historian': 'partly',
            'vendor': 'Vendor has no prefixes or member addresses',
            'smb': 'permitted',
            'goose': 'layer 2, a routed firewall does not see it',
            'no ports': 'maybe',
        })
        self.assertEqual(self.flows['modbus'].explain(),
                         'partly: accepted by 10 "scada-to-plcs" (rule 1); the rest by the implicit deny')
        self.assertEqual(self.flows['https'].explain(), 'denied: denied by 7 "office-scada-block" (rule 3)')
        self.assertEqual(self.flows['opcua'].explain(), 'denied: denied by the implicit deny')
        self.assertEqual(self.flows['smb'].explain(), 'permitted: inside firewall zone OFFICE (intrazone allow)')
        conn = self.flows['rdp'].connections[0]
        self.assertEqual((conn.ingress, conn.egress, conn.service, conn.deciding.id), ('it-office', 'ot-cell1',
                                                                                     'tcp/3389', '5'))

    def test_findings(self):
        found = [(f.severity, f.check, f.subject) for f in self.report.findings]
        self.assertEqual(found, [
            ('error', 'policy-any-into-control', '5 "office-to-cell" (rule 2)'),
            ('error', 'policy-permits-denied-flow', 'rdp'),
            ('error', 'policy-permits-denied-flow', 'smb'),
            ('warning', 'allowed-flow-without-policy', 'opcua'),
            ('warning', 'flow-without-policy', 'https'),
            ('warning', 'vip-into-ot', 'vip-scada-hmi'),
            ('info', 'policy-without-flow', '30 "vendor-hmi" (rule 5)'),
            ('info', 'policy-without-flow', '50 "office-saas" (rule 7)'),
            ('info', 'policy-without-flow', '70 "scada-vendor-portal" (rule 9)'),
            ('info', 'policy-without-flow', '80 "not-to-plc2" (rule 10)'),
        ])
        messages = {f.subject: f.message for f in self.report.findings}
        self.assertEqual(messages['vip-scada-hmi'], 'VIP vip-scada-hmi: 203.0.113.3 on wan1 (tcp/8443 -> 443) '
                                                    'leads to SCADA (level 2); accepted by 30 "vendor-hmi" (rule 5)')
        self.assertIn('accepts source and destination and service "all" into control zone(s) Cell 1',
                      messages['5 "office-to-cell" (rule 2)'])
        self.assertEqual(self.report.policy_flows, {'10': 2, '5': 1, '20': 1})

    def test_interfaces_and_zones(self):
        self.assertEqual(self.report.interface_zones['ot-scada'], ['SCADA'])
        self.assertEqual(self.report.unzoned, {'wan1': ['203.0.113.0/29'], 'ot-scada': ['10.20.21.0/24'],
                                               'spare': ['10.20.99.0/24']})

    def test_routing(self):
        config = plant_config()
        found = compare.route(config, AddressSet.from_networks(['10.99.1.0/24', '10.20.35.0/24', '8.8.8.8/32']))
        self.assertEqual({k: str(v) for k, v in found.items()},
                         {'dmz': '10.20.35.0/24 10.99.1.0/24', 'wan1': '8.8.8.8/32'})
        # A disabled interface carries nothing: its network goes to the default route
        self.assertEqual(list(compare.route(config, AddressSet.from_networks(['10.20.99.5/32']))), ['wan1'])

    def test_first_match_wins(self):
        config = plant_config()
        office = AddressSet.from_networks(['10.20.30.0/24'])
        scada = AddressSet.from_networks(['10.20.20.0/24'])
        hits = compare.evaluate(config, 'it-office', 'ot-scada', office, scada, 'tcp', 443)
        self.assertEqual([(h.policy.id, h.level) for h in hits], [('7', FULL)])
        self.assertEqual(compare.outcome_of(hits), compare.DENIED)
        # An earlier partial accept before a full deny: partly
        hits = compare.evaluate(config, 'ot-scada', 'ot-cell1', scada, AddressSet.from_networks(['10.20.10.0/24']),
                                'tcp', 502)
        self.assertEqual([(h.policy.id, h.level) for h in hits], [('10', PART)])
        self.assertEqual(compare.combine(['permitted', 'denied']), 'partly')
        self.assertEqual(compare.combine(['maybe', 'denied']), 'maybe')


class FirewallCompareCommandTest(TestCase):

    @classmethod
    def setUpTestData(cls):
        site = Site.objects.create(name='Plant', slug='plant')
        zones = {}
        for name, prefix, level, zone_type in (
                ('Cell 1', '10.20.10.0/24', '1', 'ot'), ('SCADA', '10.20.20.0/24', '2', 'ot'),
                ('Office', '10.20.30.0/24', '4', 'enterprise'), ('DMZ', '10.20.35.0/24', '3.5', 'dmz')):
            zones[name] = Zone.objects.create(name=name, slug=name.lower().replace(' ', '-'), site=site,
                                              purdue_level=level, zone_type=zone_type)
            zones[name].prefixes.add(Prefix.objects.create(prefix=prefix, scope=site))
        cls.fw = create_test_device('plant-fw01', site=site)
        conduit = Conduit.objects.create(name='SCADA - Cell 1', site=site)
        conduit.zones.set([zones['SCADA'], zones['Cell 1']])
        conduit.enforcing_devices.add(cls.fw)
        now = timezone.now()
        Flow.objects.create(name='modbus', source_zone=zones['SCADA'], destination_zone=zones['Cell 1'],
                            protocol='modbus-tcp', port_mappings=['tcp/502'], allowed='yes', conduit=conduit,
                            last_seen=now)
        Flow.objects.create(name='opc ua', source_zone=zones['SCADA'], destination_zone=zones['Cell 1'],
                            protocol='opc-ua', allowed='yes', conduit=conduit)   # protocol default tcp/4840
        Flow.objects.create(name='rdp', source_zone=zones['Office'], destination_zone=zones['Cell 1'],
                            protocol='rdp', port_mappings=['tcp/3389'], allowed='no', last_seen=now)
        Flow.objects.create(name='https', source_zone=zones['Office'], destination_zone=zones['SCADA'],
                            protocol='https', port_mappings=['tcp/443'], last_seen=now, evidence='capture 1')
        Flow.objects.create(name='historian', source_zone=zones['SCADA'], destination_zone=zones['DMZ'],
                            protocol='', port_mappings=['tcp/5450'], allowed='yes',
                            expires=timezone.localdate() - datetime.timedelta(days=1))

    def run_command(self, *args, **kwargs):
        out, err = StringIO(), StringIO()
        call_command('ot_firewall_compare', *args, source=str(FIXTURE), site='plant', stdout=out, stderr=err,
                     **kwargs)
        return out.getvalue(), err.getvalue()

    def test_report(self):
        changes = ObjectChange.objects.count()
        out, err = self.run_command(device='plant-fw01')
        self.assertIn('Firewall: plant-fw01 FGR60F FortiOS 7.4.4: 9 interfaces, 2 zones, 10 policies (9 enabled, '
                      '8 accept), 1 VIPs', out)
        self.assertIn('  ot-scada 10.20.20.0/24 10.20.21.0/24: SCADA (no zone holds 10.20.21.0/24)', out)
        self.assertIn('Flows: 1 permitted, 2 partly, 2 denied', out)
        self.assertIn('"https" was observed, the firewall: denied: denied by 7 "office-scada-block" (rule 3)', out)
        self.assertIn('policy-permits-denied-flow', out)
        self.assertIn('is expired, the firewall: partly: accepted by 20 "historian"', out)
        self.assertIn('allowed-flow-without-policy', out)
        self.assertIn('Flows through the firewall whose conduit does not name plant-fw01 as enforcing device: 3',
                      out)
        self.assertIn('Read only: nothing was written to NetBox', err)
        # Read only
        self.assertEqual(ObjectChange.objects.count(), changes)
        self.assertEqual(Flow.objects.get(name='https').evidence, 'capture 1')

    def test_json_and_zone_map(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'zones.csv'
            out, err = self.run_command(json=True, suggest_zone_map=str(path))
            lines = [line for line in path.read_text().splitlines() if line and not line.startswith('#')]
        self.assertEqual(lines, ['network,zone,purdue_level,type', '10.20.31.0/24,OFFICE,,', '10.20.21.0/24,ot-scada,,',
                                 '10.20.99.0/24,spare,,', '203.0.113.0/29,wan1,,'])
        self.assertIn('Draft zone map with 4 network(s)', err)
        data = json.loads(out)
        flows = {f['label'].split('"')[1]: f for f in data['flows']}
        self.assertEqual(flows['modbus']['outcome'], 'partly')
        self.assertEqual(flows['opc ua']['connections'][0]['service'], 'tcp/4840')
        self.assertEqual(flows['modbus']['connections'][0]['policies'],
                         [{'id': '10', 'sequence': 1, 'action': 'accept', 'match': 'part'}])
        self.assertEqual(data['firewall']['unresolved'], ['Microsoft-Office365 (Internet Service ports)',
                                                          'Microsoft-Office365 (Internet Service)',
                                                          'vendor-portal (FQDN)'])
        checks = {f['check'] for f in data['findings']}
        self.assertTrue({'policy-any-into-control', 'vip-into-ot', 'policy-without-flow'} <= checks)
        ipaddress.ip_network(data['interfaces'][0]['networks'][0])

    def test_fail_on_and_errors(self):
        with self.assertRaises(SystemExit):
            self.run_command(fail_on='error')
        self.run_command(fail_on='never')
        with self.assertRaisesMessage(CommandError, "No device or VM named 'fw-x' (this command creates none)"):
            self.run_command(device='fw-x')
        with self.assertRaisesMessage(CommandError, 'Cannot read the configuration'):
            self.run_command(vdom='OT')
        with self.assertRaisesMessage(CommandError, "Site 'nowhere' not found"):
            call_command('ot_firewall_compare', source=str(FIXTURE), site='nowhere', stdout=StringIO())
