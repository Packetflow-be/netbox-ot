"""Security advisories (CSAF) matched to devices and modules (#17)."""
import datetime
import json
from decimal import Decimal
from io import StringIO
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase
from django.urls import reverse
from django.utils import timezone

from dcim.models import Device, DeviceRole, DeviceType, Manufacturer, Module, ModuleBay, ModuleType, Site
from tenancy.models import Contact
from users.models import User
from utilities.testing import APIViewTestCases, ViewTestCases, create_tags
from utilities.testing import TestCase as NetBoxTestCase

from netbox_ot import csaf
from netbox_ot.advisories import match, normalise_vendor, rematch, store
from netbox_ot.checks import run_checks
from netbox_ot.customfields import FIRMWARE_CF_NAME
from netbox_ot.importers import csaf_sources
from netbox_ot.models import Advisory, AdvisoryMatch, Zone
from netbox_ot.register import build_register
from netbox_ot.tests.test_views import PluginURLMixin

DATA = Path(__file__).parent / 'data' / 'csaf'


def load(name):
    return json.loads((DATA / name).read_text(encoding='utf-8'))


def product(**kwargs):
    return csaf.Product(product_id='1', name='x', **kwargs)


class VersionTest(SimpleTestCase):

    def test_version_key(self):
        self.assertEqual(csaf.version_key('V2.9.4'), ((2, 9, 4), ()))
        self.assertEqual(csaf.version_key('V3.0 SP1'), ((3, 0), (1,)))
        self.assertIsNone(csaf.version_key('2.0 beta'))
        self.assertIsNone(csaf.version_key('SV1.7_IR27'))
        self.assertIsNone(csaf.version_key('model_FD9187'))
        self.assertIsNone(csaf.version_key(''))

    def test_compare(self):
        self.assertEqual(csaf.compare('V4.1.9', '4.2'), -1)
        self.assertEqual(csaf.compare('v4.2', '4.2.0'), 0)
        self.assertEqual(csaf.compare('3.1.0', '3.1'), 0)
        self.assertEqual(csaf.compare('V3.0 SP1', 'V3.0'), 1)
        self.assertEqual(csaf.compare('V3.0 SP1', '3.0.0'), 1)
        self.assertEqual(csaf.compare('V3.0 SP1', 'V3.0 SP2'), -1)
        self.assertEqual(csaf.compare('V3.0 SP1', 'V3.1'), -1)
        # Is the service pack of 3.0 before or after 3.0.1? Not known
        self.assertIsNone(csaf.compare('V3.0 SP1', '3.0.1'))
        self.assertIsNone(csaf.compare('2.0 beta', '2.0'))

    def test_vers_ranges(self):
        self.assertTrue(csaf.in_range('V4.1.9', 'vers:intdot/<4.2.0'))
        self.assertFalse(csaf.in_range('V4.2', 'vers:intdot/<4.2.0'))
        self.assertTrue(csaf.in_range('', 'vers:all/*'))
        self.assertTrue(csaf.in_range('2.0', 'vers:generic/>=1.0|<2.3'))
        self.assertFalse(csaf.in_range('2.3', 'vers:generic/>=1.0|<2.3'))
        self.assertFalse(csaf.in_range('0.9', 'vers:generic/>=1.0|<2.3'))
        two = 'vers:semver/>=1.0.0|<1.5.0|>=2.0.0|<2.1.0'
        self.assertFalse(csaf.in_range('1.7.0', two))
        self.assertTrue(csaf.in_range('2.0.5', two))
        self.assertTrue(csaf.in_range('1.2.0', two))
        self.assertFalse(csaf.in_range('4.1', 'vers:intdot/<5.0|!=4.1'))
        self.assertTrue(csaf.in_range('26.1', 'vers:intdot/25.1|26.1'))
        self.assertFalse(csaf.in_range('25.2', 'vers:intdot/25.1|26.1'))
        self.assertTrue(csaf.in_range('7.0', 'vers:intdot/>=6.0'))
        self.assertIsNone(csaf.in_range('', 'vers:intdot/<4.2.0'))

    def test_ranges_in_words(self):
        # CSAF 2.0 allows a "vers-like specifier"; CISA writes some, vendors write the rest in words
        self.assertTrue(csaf.in_range('16.7.2', '<=16.7.2.12073'))
        self.assertTrue(csaf.in_range('4.0.20', '>=4.0.17|<=4.0.36'))
        self.assertTrue(csaf.in_range('V3.0', 'All versions < V3.0 SP1'))
        self.assertTrue(csaf.in_range('2.9', 'before 3.0'))
        self.assertTrue(csaf.in_range('2.2', 'All versions >= 2.1 and < 2.5'))
        self.assertFalse(csaf.in_range('2.5', 'All versions >= 2.1 and < 2.5'))
        self.assertTrue(csaf.in_range('1.0', 'All versions'))
        # Never guessed
        self.assertIsNone(csaf.in_range('1.0', '<LOGGER-SV300.001.00.P065B002'))
        self.assertIsNone(csaf.in_range('1.6', 'vers:generic/<SV1.7_IR27'))
        self.assertIsNone(csaf.in_range('1.0', 'only the versions sold in Japan'))

    def test_version_matches(self):
        self.assertTrue(csaf.version_matches('6.4.3', product(version='6.4.x')))
        self.assertFalse(csaf.version_matches('6.5.0', product(version='6.4.x')))
        self.assertTrue(csaf.version_matches('V3.60', product(version='3.60')))
        self.assertIsNone(csaf.version_matches('', product(version='3.60')))
        self.assertTrue(csaf.version_matches('', product()))
        self.assertIsNone(csaf.version_matches('1.0', product(version_range='vers:all/*', uncertain='component')))

    def test_order_numbers(self):
        self.assertTrue(csaf.order_number_matches('6ES7511-1AL03-0AB0', '6ES7 511-1AL03-0AB0'))
        self.assertTrue(csaf.order_number_matches('6es7511-1al03-0ab0', '6ES7511-1AL03-0AB0'))
        self.assertFalse(csaf.order_number_matches('6ES7511-1AL03-0AB0', '6ES7511-1AL04-0AB0'))
        # CSAF 2.0: a number may be its first part
        self.assertTrue(csaf.order_number_matches('6RA8096-4MV62', '6RA8096-4MV62-0AA0', open_ended=True))
        self.assertFalse(csaf.order_number_matches('6RA8096-4MV62', '6RA8096-4MV62-0AA0'))
        self.assertTrue(csaf.order_number_matches('0750-821?-????-????', '0750-8212-0000-0100'))
        self.assertFalse(csaf.order_number_matches('0750-821?-????-????', '0750-8312-0000-0100'))
        # Too little fixed text to identify a product
        self.assertFalse(csaf.order_number_matches('6ES7*', '6ES7511-1AL03-0AB0'))
        self.assertFalse(csaf.order_number_matches('6ES', '6ES7511-1AL03-0AB0', open_ended=True))
        # CSAF 2.1 escapes a literal star
        self.assertTrue(csaf.order_number_matches('AB\\*CDEFG', 'AB*CDEFG'))
        self.assertFalse(csaf.order_number_matches('AB\\*CDEFG', 'ABXCDEFG'))


class ParseTest(SimpleTestCase):

    def test_siemens(self):
        advisory = csaf.parse(load('ssa-100665.json'))
        self.assertEqual((advisory.identifier, advisory.publisher, advisory.publisher_category),
                         ('SSA-100665', 'Siemens ProductCERT', 'vendor'))
        self.assertEqual(advisory.url, 'https://cert-portal.siemens.com/productcert/html/ssa-100665.html')
        self.assertTrue(advisory.cves)
        self.assertIsNotNone(advisory.cvss_score)
        cpu = advisory.products['41']
        self.assertEqual((cpu.vendor, cpu.model_numbers, cpu.version_range),
                         ('Siemens', ['6ES7511-1AL03-0AB0'], 'vers:intdot/<4.2.0'))
        self.assertEqual(cpu.statuses, {csaf.AFFECTED})
        self.assertTrue(cpu.open_ended)
        self.assertEqual(advisory.products['37'].model_numbers, [])
        self.assertTrue(advisory.remediations['41'])

    def test_relationships(self):
        advisory = csaf.parse(load('vde-2026-179.json'))
        affected, fixed = advisory.products['CSAFPID-31003'], advisory.products['CSAFPID-32003']
        self.assertEqual((affected.vendor, affected.version_range), ('WAGO', 'vers:semver/>=1.0.0|<4.10.4'))
        self.assertIn('0750-821?-????-????', affected.model_numbers)
        self.assertEqual((fixed.version, fixed.statuses), ('4.10.4', {csaf.FIXED}))
        self.assertEqual(advisory.scores['CSAFPID-31003'], advisory.cvss_score)

    def test_component_version_is_not_the_assets(self):
        document = load('vde-2026-179.json')
        for relation in document['product_tree']['relationships']:
            relation['category'] = 'external_component_of'
        advisory = csaf.parse(document)
        self.assertEqual(advisory.products['CSAFPID-31003'].version_range, '')
        self.assertIn('component', advisory.products['CSAFPID-31003'].uncertain)
        self.assertIsNone(csaf.version_matches('4.0', advisory.products['CSAFPID-31003']))

    def test_csaf_2_1(self):
        document = load('ssa-100665.json')
        document['document']['csaf_version'] = '2.1'
        for vulnerability in document['vulnerabilities']:
            vulnerability['metrics'] = [{'content': {'cvss_v4': {'baseScore': 9.3}}, 'products': ['41']}]
            del vulnerability['scores']
        advisory = csaf.parse(document)
        self.assertEqual(advisory.cvss_score, 9.3)
        self.assertFalse(advisory.products['41'].open_ended)

    def test_not_csaf(self):
        for document in ({}, {'document': {}}, {'feed': {}}):
            with self.assertRaises(csaf.NotCSAF):
                csaf.parse(document)
        document = load('ssa-100665.json')
        document['document']['csaf_version'] = '1.2'
        with self.assertRaises(csaf.NotCSAF):
            csaf.parse(document)

    def test_vendor_names(self):
        self.assertEqual(normalise_vendor('Siemens AG'), 'siemens')
        self.assertEqual(normalise_vendor('Phoenix Contact GmbH & Co. KG'), 'phoenixcontact')
        self.assertEqual(normalise_vendor('Schneider Electric'), normalise_vendor('schneider-electric'))
        self.assertEqual(normalise_vendor('Cirrus Link Solutions, LLC'), 'cirruslinksolutions')


class Plant:
    """Siemens CPUs, a WAGO controller, an ABB system known by name only and a Schneider M340 rack with modules."""

    @classmethod
    def build(cls, test):
        test.site = Site.objects.create(name='Plant', slug='plant')
        role = DeviceRole.objects.create(name='PLC', slug='plc')
        siemens = Manufacturer.objects.create(name='Siemens', slug='siemens')
        wago = Manufacturer.objects.create(name='WAGO', slug='wago')
        abb = Manufacturer.objects.create(name='ABB', slug='abb')
        schneider = Manufacturer.objects.create(name='Schneider Electric', slug='schneider-electric')
        cpu = DeviceType.objects.create(manufacturer=siemens, model='CPU 1511-1 PN', slug='cpu-1511-1-pn',
                                        part_number='6ES7511-1AL03-0AB0')
        cpu_old = DeviceType.objects.create(manufacturer=siemens, model='CPU 1511-1 PN (AK02)', slug='cpu-ak02',
                                            part_number='6ES7511-1AK02-0AB0')
        other = DeviceType.objects.create(manufacturer=siemens, model='SCALANCE XC208', slug='xc208',
                                          part_number='6GK5208-0BA00-2AC2')
        pfc = DeviceType.objects.create(manufacturer=wago, model='PFC200 G2', slug='pfc200',
                                        part_number='0750-8212-0000-0100')
        optimax = DeviceType.objects.create(manufacturer=abb, model='ABB Ability™ OPTIMAX®', slug='optimax')
        rack = DeviceType.objects.create(manufacturer=schneider, model='M340 rack', slug='m340-rack')
        test.noe_type = ModuleType.objects.create(manufacturer=schneider, model='BMX NOE 0100',
                                                  part_number='BMXNOE0100')

        def device(name, device_type, firmware=''):
            return Device.objects.create(
                name=name, site=test.site, device_type=device_type, role=role,
                custom_field_data={FIRMWARE_CF_NAME: firmware} if firmware else {})

        test.plc_old_fw = device('plc-old-fw', cpu, 'V4.1.0')
        test.plc_new_fw = device('plc-new-fw', cpu, 'V4.2.0')
        test.plc_no_fw = device('plc-no-fw', cpu)
        test.plc_all = device('plc-all-versions', cpu_old)
        test.switch = device('switch', other, 'V3.0')
        test.pfc_old = device('pfc-old', pfc, '4.10.3')
        test.pfc_fixed = device('pfc-fixed', pfc, '4.10.4')
        test.pfc_newer = device('pfc-newer', pfc, '4.11.0')
        test.optimax = device('optimax', optimax, '6.4.3')
        test.m340 = device('m340', rack)
        bay = ModuleBay.objects.create(device=test.m340, name='Slot 2')
        test.noe = Module.objects.create(device=test.m340, module_bay=bay, module_type=test.noe_type,
                                         custom_field_data={FIRMWARE_CF_NAME: '3.50'})
        test.cell = Zone.objects.create(name='Cell', slug='cell', site=test.site, purdue_level='1',
                                        sl_target=[2] * 7)
        test.cell.devices.set([test.plc_old_fw, test.plc_no_fw, test.m340])


def statuses(results):
    return {(r.module or r.device).name if not r.module else f'{r.device.name}/{r.module.module_type.model}':
            r.status for r in results}


class MatchTest(TestCase):

    @classmethod
    def setUpTestData(cls):
        Plant.build(cls)

    def test_part_number_and_version_range(self):
        results = match(csaf.parse(load('ssa-100665.json')))
        self.assertEqual(statuses(results), {
            'plc-old-fw': 'affected',
            'plc-new-fw': 'not-affected',     # V4.2.0 is outside "< 4.2.0"
            'plc-no-fw': 'needs-review',      # no firmware version to compare
            'plc-all-versions': 'affected',   # all versions of this order number
        })
        old = next(r for r in results if r.device == self.plc_old_fw)
        self.assertEqual(old.matched_on, 'part-number')
        self.assertIn('6ES7511-1AL03-0AB0', old.products[0])
        self.assertIn('firmware V4.1.0 is in it', old.evidence[0])
        self.assertTrue(old.remediation)

    def test_relationship_and_fixed_version(self):
        results = match(csaf.parse(load('vde-2026-179.json')))
        self.assertEqual(statuses(results), {'pfc-old': 'affected', 'pfc-fixed': 'fixed', 'pfc-newer': 'not-affected'})

    def test_name_only_needs_review(self):
        results = match(csaf.parse(load('abb-4jxd000128.json')))
        self.assertEqual(statuses(results), {'optimax': 'needs-review'})
        self.assertEqual(results[0].matched_on, 'model')
        self.assertIn('no part number', results[0].evidence[-1])

    def test_module(self):
        results = match(csaf.parse(load('icsa-26-260-04.json')))
        self.assertEqual(statuses(results), {'m340/BMX NOE 0100': 'affected'})
        self.assertEqual(results[0].device, self.m340)
        self.noe.custom_field_data[FIRMWARE_CF_NAME] = '3.60'
        self.noe.save()
        self.assertEqual(statuses(match(csaf.parse(load('icsa-26-260-04.json')))), {'m340/BMX NOE 0100': 'fixed'})

    def test_no_match_on_other_manufacturer(self):
        document = load('ssa-100665.json')
        for branch in document['product_tree']['branches']:
            branch['name'] = 'Siemens Healthineers'
        self.assertEqual(match(csaf.parse(document)), [])

    def test_name_contradicted_by_part_number(self):
        # A product named like the type, but with order numbers the type's part number is not among: no match
        document = load('abb-4jxd000128.json')
        for branch in document['product_tree']['branches'][0]['branches'][0]['branches']:
            branch['product']['product_identification_helper'] = {'model_numbers': ['3BSE000000R1']}
        DeviceType.objects.filter(slug='optimax').update(part_number='3BSE999999R1')
        self.assertEqual(match(csaf.parse(document)), [])


class StoreTest(TestCase):

    @classmethod
    def setUpTestData(cls):
        Plant.build(cls)
        cls.contact = Contact.objects.create(name='OT security lead')

    def test_unmatched_advisory_is_not_stored(self):
        Device.objects.filter(name='optimax').delete()
        document = load('abb-4jxd000128.json')
        self.assertEqual(store(csaf.parse(document), document, 'abb.json')[1], 'skipped')
        self.assertFalse(Advisory.objects.exists())
        advisory, action, _counts = store(csaf.parse(document), document, 'abb.json', keep_unmatched=True)
        self.assertEqual((action, advisory.matches.count()), ('created', 0))

    def test_store_and_import_again(self):
        document = load('ssa-100665.json')
        advisory, action, counts = store(csaf.parse(document), document, 'ssa-100665.json')
        self.assertEqual((action, counts['created']), ('created', 4))
        self.assertEqual(advisory.link, 'https://cert-portal.siemens.com/productcert/html/ssa-100665.html')
        self.assertEqual(advisory.document, document)
        self.assertEqual(advisory.published.date(), datetime.date.fromisoformat(
            document['document']['tracking']['initial_release_date'][:10]))
        _advisory, action, counts = store(csaf.parse(document), document, 'ssa-100665.json')
        self.assertEqual((action, counts['unchanged'], counts['created']), ('unchanged', 4, 0))
        # Nothing decided yet: the import's status, no decision date
        self.assertFalse(AdvisoryMatch.objects.filter(decided_on__isnull=False).exists())

    def test_a_decision_is_kept(self):
        document = load('ssa-100665.json')
        advisory, _action, _counts = store(csaf.parse(document), document, 'ssa-100665.json')
        decided = advisory.matches.get(device=self.plc_no_fw)
        decided.status = 'not-affected'
        decided.decided_by = self.contact
        decided.save()
        self.assertEqual(decided.decided_on, timezone.localdate())
        # The PLC gets a firmware version in range, and another loses its part number
        self.plc_no_fw.custom_field_data[FIRMWARE_CF_NAME] = 'V4.0.0'
        self.plc_no_fw.save()
        DeviceType.objects.filter(slug='cpu-ak02').update(part_number='6ES7511-1AK02-0AB1')
        counts = rematch(advisory)
        decided.refresh_from_db()
        self.assertEqual((decided.status, decided.firmware_version), ('not-affected', 'V4.0.0'))
        self.assertEqual((counts['kept'], counts['removed']), (1, 1))
        self.assertFalse(advisory.matches.filter(device=self.plc_all).exists())

    def test_needs_review_is_no_decision(self):
        document = load('ssa-100665.json')
        advisory, _action, _counts = store(csaf.parse(document), document, 'ssa-100665.json')
        m = advisory.matches.get(device=self.plc_old_fw)
        m.status, m.decided_by, m.decided_on = 'needs-review', self.contact, timezone.localdate()
        m.save()
        m.refresh_from_db()
        self.assertEqual((m.decided_on, m.decided_by), (None, None))


class CommandTest(TestCase):

    @classmethod
    def setUpTestData(cls):
        Plant.build(cls)
        User.objects.create(username='admin', is_superuser=True)

    def run_command(self, *args):
        out, err = StringIO(), StringIO()
        call_command('ot_advisories', *args, stdout=out, stderr=err)
        return out.getvalue(), err.getvalue()

    def test_dry_run_then_import(self):
        out, _err = self.run_command('--source', str(DATA), '--dry-run')
        self.assertIn('Dry run: nothing saved', out)
        self.assertIn('SSA-100665 (created)', out)
        self.assertFalse(Advisory.objects.exists())
        out, _err = self.run_command('--source', str(DATA))
        self.assertIn('Documents: 4 read', out)
        self.assertEqual(Advisory.objects.count(), 4)
        self.assertEqual(AdvisoryMatch.objects.filter(status='affected').count(), 4)
        out, _err = self.run_command('--source', str(DATA))
        self.assertIn('Advisories: 0 created, 0 updated, 4 unchanged', out)

    def test_since(self):
        out, _err = self.run_command('--source', str(DATA), '--since', '2099-01-01')
        self.assertIn('4 older than --since', out)
        self.assertFalse(Advisory.objects.exists())

    def test_rematch(self):
        self.run_command('--source', str(DATA / 'ssa-100665.json'))
        self.plc_no_fw.custom_field_data[FIRMWARE_CF_NAME] = 'V4.1.0'
        self.plc_no_fw.save()
        out, _err = self.run_command('--rematch')
        self.assertIn('Matched again: 1 stored advisories', out)
        self.assertEqual(AdvisoryMatch.objects.get(device=self.plc_no_fw).status, 'affected')

    def test_needs_a_source(self):
        with self.assertRaises(CommandError):
            self.run_command()

    def test_rolie_feed(self):
        documents = {f'https://example.com/csaf/2026/{p.name}': p.read_bytes() for p in DATA.glob('*.json')}
        feed = {'feed': {'id': 'x', 'entry': [
            {'id': url, 'updated': '2026-12-01T00:00:00Z', 'content': {'type': 'application/json', 'src': url}}
            for url in documents
        ]}}
        pages = {'https://example.com/csaf/feed-tlp-white.json': json.dumps(feed).encode(), **documents}
        metadata = {'metadata_version': '2.0', 'canonical_url': 'https://example.com/.well-known/csaf/provider-'
                    'metadata.json', 'distributions': [{'rolie': {'feeds': [
                        {'tlp_label': 'WHITE', 'url': 'https://example.com/csaf/feed-tlp-white.json'},
                        {'tlp_label': 'AMBER', 'url': 'https://example.com/csaf/feed-tlp-amber.json'}]}}]}
        pages[metadata['canonical_url']] = json.dumps(metadata).encode()
        with mock.patch.object(csaf_sources, 'http_fetch', side_effect=lambda url: pages[url]):
            out, err = self.run_command('--source', metadata['canonical_url'])
        self.assertIn('Documents: 4 read', out)
        self.assertIn('TLP:AMBER', err)
        self.assertEqual(Advisory.objects.count(), 4)

    def test_directory_distribution(self):
        documents = {f'https://example.com/csaf/2026/{p.name}': p.read_bytes() for p in DATA.glob('*.json')}
        changes = '\n'.join(f'"2026/{url.rsplit("/", 1)[1]}","2026-12-0{i}T00:00:00Z"'
                            for i, url in enumerate(documents, start=1))
        metadata = {'metadata_version': '2.0', 'distributions': [{'directory_url': 'https://example.com/csaf/'}]}
        pages = {'https://example.com/pm.json': json.dumps(metadata).encode(),
                 'https://example.com/csaf/changes.csv': changes.encode(), **documents}
        with mock.patch.object(csaf_sources, 'http_fetch', side_effect=lambda url: pages[url]):
            out, _err = self.run_command('--source', 'https://example.com/pm.json', '--since', '2026-12-03')
        self.assertIn('Documents: 2 read', out)

    def test_bad_documents_are_skipped(self):
        pages = {'https://example.com/feed.json': json.dumps({'feed': {'entry': [
            {'content': {'src': 'https://example.com/broken.json'}},
            {'content': {'src': 'https://example.com/ssa.json'}},
        ]}}).encode(), 'https://example.com/broken.json': b'{not json',
            'https://example.com/ssa.json': (DATA / 'ssa-100665.json').read_bytes()}
        with mock.patch.object(csaf_sources, 'http_fetch', side_effect=lambda url: pages[url]):
            out, err = self.run_command('--source', 'https://example.com/feed.json')
        self.assertIn('broken.json: not JSON', err)
        self.assertEqual(Advisory.objects.count(), 1)


class ChecksAndRegisterTest(NetBoxTestCase):

    @classmethod
    def setUpTestData(cls):
        Plant.build(cls)
        for name in ('ssa-100665.json', 'icsa-26-260-04.json'):
            document = load(name)
            store(csaf.parse(document), document, name)

    def test_checks(self):
        findings = run_checks(site=self.site, checks=['advisory-affected', 'advisory-needs-review'])
        found = {(f.check, f.obj.name) for f in findings}
        self.assertEqual(found, {('advisory-affected', 'plc-old-fw'), ('advisory-needs-review', 'plc-no-fw'),
                                 ('advisory-affected', 'm340')})
        message = next(f.message for f in findings if f.obj == self.m340)
        self.assertIn('ICSA-26-260-04 (', message)  # names the module

    def test_register(self):
        zones = {z['zone']: z for z in build_register(self.site)['zones']}
        self.assertIn('plc-old-fw: SSA-100665 (Affected)', zones['Cell']['advisories'])
        self.assertIn('plc-no-fw: SSA-100665 (Needs review)', zones['Cell']['advisories'])

    def test_device_and_zone_pages(self):
        self.user.is_superuser = True
        self.user.save()
        response = self.client.get(reverse('dcim:device', kwargs={'pk': self.m340.pk}))
        self.assertContains(response, 'Security advisories')
        self.assertContains(response, 'ICSA-26-260-04')
        response = self.client.get(reverse('dcim:module', kwargs={'pk': self.noe.pk}))
        self.assertContains(response, 'ICSA-26-260-04')
        response = self.client.get(reverse('plugins:netbox_ot:zone', kwargs={'pk': self.cell.pk}))
        self.assertContains(response, 'Open security advisories')
        advisory = Advisory.objects.get(identifier='SSA-100665')
        response = self.client.get(advisory.get_absolute_url())
        self.assertContains(response, '6ES7511-1AL03-0AB0')
        response = self.client.get(reverse('plugins:netbox_ot:advisory_csaf', kwargs={'pk': advisory.pk}))
        self.assertEqual(json.loads(response.content), advisory.document)

    def test_panel_needs_permission(self):
        response = self.client.get(reverse('dcim:device', kwargs={'pk': self.m340.pk}))
        self.assertNotContains(response, 'ICSA-26-260-04', status_code=response.status_code)


def advisory(identifier, **kwargs):
    return Advisory.objects.create(identifier=identifier, title=f'Advisory {identifier}', publisher='Siemens '
                                   'ProductCERT', **kwargs)


class AdvisoryViewTest(PluginURLMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = Advisory
    validation_excluded_fields = ('cves',)

    @classmethod
    def setUpTestData(cls):
        for n in (1, 2, 3):
            advisory(f'SSA-00000{n}', cvss_score=n)
        tags = create_tags('Alpha', 'Bravo', 'Charlie')
        cls.form_data = {
            'identifier': 'SSA-123456',
            'title': 'Vulnerability in a PLC',
            'publisher': 'Siemens ProductCERT',
            'cvss_score': Decimal('7.5'),
            'cves': 'CVE-2026-0001,CVE-2026-0002',
            'link': 'https://example.com/ssa-123456.html',
            'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'identifier,title,publisher,cvss_score',
            'ICSA-26-001-01,One,CISA,5.0',
            'ICSA-26-001-02,Two,CISA,',
            'ICSA-26-001-03,Three,CISA,9.8',
        )
        ids = list(Advisory.objects.order_by('pk').values_list('pk', flat=True))
        cls.csv_update_data = (
            'id,description',
            f'{ids[0]},changed',
            f'{ids[1]},changed',
            f'{ids[2]},changed',
        )
        cls.bulk_edit_data = {'description': 'changed'}


class AdvisoryMatchViewTest(PluginURLMixin, ViewTestCases.PrimaryObjectViewTestCase):
    model = AdvisoryMatch

    @classmethod
    def setUpTestData(cls):
        Plant.build(cls)
        first, second = advisory('SSA-000001'), advisory('SSA-000002')
        contact = Contact.objects.create(name='OT security lead')
        AdvisoryMatch.objects.create(advisory=first, device=cls.plc_old_fw, status='affected')
        AdvisoryMatch.objects.create(advisory=first, device=cls.plc_new_fw, status='needs-review')
        AdvisoryMatch.objects.create(advisory=first, device=cls.m340, module=cls.noe, status='fixed')
        tags = create_tags('Alpha', 'Bravo', 'Charlie')
        cls.form_data = {
            'advisory': second.pk,
            'device': cls.plc_no_fw.pk,
            'status': 'not-affected',
            'evidence': 'The function is switched off',
            'decided_by': contact.pk,
            'decided_on': datetime.date(2026, 12, 1),
            'tags': [t.pk for t in tags],
        }
        cls.csv_data = (
            'advisory,device,status,decided_on',
            'SSA-000002,plc-old-fw,affected,2026-12-01',
            'SSA-000002,plc-new-fw,not-affected,2026-12-01',
            'SSA-000002,switch,fixed,2026-12-01',
        )
        ids = list(AdvisoryMatch.objects.order_by('pk').values_list('pk', flat=True))
        cls.csv_update_data = (
            'id,description',
            f'{ids[0]},changed',
            f'{ids[1]},changed',
            f'{ids[2]},changed',
        )
        cls.bulk_edit_data = {'description': 'changed'}


class AdvisoryAPITest(APIViewTestCases.APIViewTestCase):
    model = Advisory
    view_namespace = 'plugins-api:netbox_ot'
    graphql_base_name = 'ot_advisory'
    brief_fields = ['cvss_score', 'description', 'display', 'id', 'identifier', 'title', 'url']
    bulk_update_data = {'description': 'changed'}

    @classmethod
    def setUpTestData(cls):
        for n in (1, 2, 3):
            advisory(f'SSA-00000{n}')
        cls.create_data = [
            {'identifier': 'SSA-100001', 'title': 'One', 'publisher': 'Siemens ProductCERT',
             'cvss_score': Decimal('9.8')},
            {'identifier': 'ICSA-26-001-01', 'title': 'Two', 'publisher': 'CISA', 'cves': ['CVE-2026-0001']},
            {'identifier': 'VDE-2026-001', 'title': 'Three', 'publisher': 'WAGO GmbH & Co. KG'},
        ]


class AdvisoryMatchAPITest(APIViewTestCases.APIViewTestCase):
    model = AdvisoryMatch
    view_namespace = 'plugins-api:netbox_ot'
    graphql_base_name = 'ot_advisory_match'
    user_permissions = ('netbox_ot.view_advisory', 'dcim.view_device', 'dcim.view_module', 'tenancy.view_contact')
    brief_fields = ['description', 'display', 'id', 'status', 'url']
    bulk_update_data = {'status': 'not-affected'}

    @classmethod
    def setUpTestData(cls):
        Plant.build(cls)
        first, second = advisory('SSA-000001'), advisory('SSA-000002')
        for device in (cls.plc_old_fw, cls.plc_new_fw, cls.plc_no_fw):
            AdvisoryMatch.objects.create(advisory=first, device=device, status='needs-review')
        cls.create_data = [
            {'advisory': second.pk, 'device': cls.plc_old_fw.pk, 'status': 'affected'},
            {'advisory': second.pk, 'device': cls.m340.pk, 'module': cls.noe.pk, 'status': 'fixed'},
            {'advisory': second.pk, 'device': cls.switch.pk, 'status': 'not-affected', 'evidence': 'Not used'},
        ]

