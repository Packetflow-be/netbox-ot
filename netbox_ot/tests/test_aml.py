import csv
import tempfile
from io import StringIO
from pathlib import Path

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase

from dcim.models import Device, DeviceRole, DeviceType, Interface, Manufacturer, Module, ModuleBay, ModuleType, Site
from ipam.models import IPAddress
from users.models import User
from utilities.testing import create_test_device

from netbox_ot.customfields import FIRMWARE_CF_NAME, get_firmware_version
from netbox_ot.importers.aml import AmlError, AmlItem, parse

DATA = Path(__file__).parent / 'aml'
TIA = DATA / 'tia-cax-export.aml'
CAEX3 = DATA / 'caex3-switch.aml'


class ParseTest(SimpleTestCase):

    def test_tia_export(self):
        project = parse(TIA.read_bytes())
        self.assertEqual(project.summary, 'Totally Integrated Automation Portal 2000.0.0.0 (Siemens), CAEX 2.15, '
                                          'AR APC 1.4.0')
        devices = {d.name: d for d in project.devices}
        # Named after the CPU or head module, not after the station TIA Portal names itself
        self.assertEqual(list(devices), ['Filler_PLC', 'Capper_IO', 'Label_Scanner', 'Operator_PC'])

        plc = devices['Filler_PLC']
        self.assertEqual((plc.station, plc.head.part_number, plc.head.type_name, plc.firmware, plc.head.comment),
                         ('S7-1500/ET200MP station_1', '6ES7516-3AN02-0AB0', 'CPU 1516-3 PN/DP', 'V3.0',
                          'Filler cabinet'))
        self.assertEqual([(n.interface_name, str(n.ip), n.prefixlen, n.profinet_name) for n in plc.ip_nodes],
                         [('X1', '192.168.0.1', 24, 'filler-plc'), ('X2', '10.20.30.1', 24, '')])
        profibus = [n for n in plc.nodes if n.ip is None]
        self.assertEqual([(n.network, n.address, n.interface_name) for n in profibus], [('Profibus', '2', 'X3')])
        # The rail (wildcard article number) is no module; the power supply in slot 0 and the input module are
        self.assertEqual([(plc.bay(m), m.part_number, m.firmware) for m in plc.modules],
                         [(('Slot 0', '0'), '6EP1332-4BA00', ''), (('Slot 2', '2'), '6ES7521-1BL00-0AB0', 'V2.2')])

        io = devices['Capper_IO']
        self.assertEqual((io.head.item_type, io.firmware), ('HeadModule', 'V4.2'))
        # The bus adapter sits under the head module; V0.0 means no firmware of its own
        self.assertEqual([(io.bay(m)[0], m.part_number, m.firmware) for m in io.modules],
                         [('Slot 0.127', '6ES7193-6AR00-0AA0', ''), ('Slot 1', '6ES7131-6BF01-0BA0', ''),
                          ('Slot 2', '6ES7135-6HD00-0BA1', 'V1.1')])
        self.assertEqual([n.interface_name for n in io.ip_nodes], ['X1'])

        scanner = devices['Label_Scanner']
        self.assertEqual((scanner.head.part_number, scanner.head.gsd),
                         ('', 'GSDML-V2.43-ACME-SCANNER-20260101.XML/DAP/DAP'))
        self.assertEqual((scanner.modules, len(scanner.gsd_submodules)), ([], 1))
        self.assertEqual(scanner.ip_nodes[0].profinet_name, 'label-scanner')

        pc = devices['Operator_PC']
        # No CPU or head module, and "IE_CP" is no article number: a device without a head or modules
        self.assertIsNone(pc.head)
        self.assertEqual(pc.modules, [])
        self.assertEqual(pc.ip_nodes[0].interface_name, 'PROFINET interface')  # its label is only "0"

    def test_caex_3(self):
        project = parse(CAEX3.read_bytes())
        self.assertEqual(project.summary, 'Example engineering tool 1.0.4, CAEX 3.0')
        [switch] = project.devices
        self.assertEqual((switch.name, switch.manufacturer, switch.head.part_number, switch.firmware),
                         ('line-switch-1', 'Siemens', '6GK5205-3BB00-2AB2', 'V4.5'))
        self.assertEqual([(str(n.ip), n.prefixlen) for n in switch.ip_nodes], [('192.168.0.2', 16)])

    def test_article_numbers(self):
        def item(type_identifier):
            return AmlItem(name='x', type_identifier=type_identifier)
        self.assertEqual(item('OrderNumber:6ES7 510-1DJ01-0AB0/V2.0').part_number, '6ES7510-1DJ01-0AB0')
        self.assertEqual(item('OrderNumber:6ES7 590-1***0-0AA0').part_number, '')
        self.assertEqual(item('OrderNumber:IE_CP').part_number, '')
        self.assertEqual(item('System:Device.S71500').part_number, '')
        self.assertEqual(item('GSD:GSDML-V2.4-X-Y-20200101.xml/DAP/1').gsd, 'GSDML-V2.4-X-Y-20200101.xml/DAP/1')

    def test_names_used_twice_get_their_station(self):
        text = TIA.read_text().replace('Capper_IO', 'Filler_PLC')
        names = [d.name for d in parse(text.encode()).devices]
        self.assertEqual(names[:2], ['Filler_PLC (S7-1500/ET200MP station_1)', 'Filler_PLC (ET 200SP station_1)'])

    def test_dtds_and_entities_are_refused(self):
        for data in (
            b'<?xml version="1.0"?><!DOCTYPE CAEXFile [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>'
            b'<CAEXFile>&b;</CAEXFile>',
            b'<?xml version="1.0"?><!DOCTYPE CAEXFile SYSTEM "file:///etc/passwd"><CAEXFile/>',
            b'<?xml version="1.0"?><!DOCTYPE CAEXFile [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            b'<CAEXFile>&x;</CAEXFile>',
        ):
            with self.assertRaisesMessage(AmlError, 'DTD'):
                parse(data)

    def test_not_an_aml_file(self):
        with self.assertRaisesMessage(AmlError, 'not an AutomationML file'):
            parse(b'<svg/>')
        with self.assertRaisesMessage(AmlError, 'not well-formed'):
            parse(b'<CAEXFile>')


class CommandTest(TestCase):

    @classmethod
    def setUpTestData(cls):
        User.objects.create_superuser('admin')
        cls.site = Site.objects.create(name='Bottling', slug='bottling')
        siemens = Manufacturer.objects.create(name='Siemens', slug='siemens')
        cpu = DeviceType.objects.create(manufacturer=siemens, model='CPU 1516-3 PN/DP', slug='cpu-1516',
                                        part_number='6ES7 516-3AN02-0AB0')
        di = ModuleType.objects.create(manufacturer=siemens, model='DI 32x24VDC HF', part_number='6ES7521-1BL00-0AB0')
        cls.role = DeviceRole.objects.create(name='PLC', slug='plc')
        cls.plc = Device.objects.create(name='Filler_PLC', site=cls.site, device_type=cpu, role=cls.role)
        x1 = Interface.objects.create(device=cls.plc, name='X1', type='other')
        IPAddress.objects.create(address='192.168.0.1/24', assigned_object=x1)
        bay = ModuleBay.objects.create(device=cls.plc, name='Slot 2', position='2')
        cls.module = Module.objects.create(device=cls.plc, module_bay=bay, module_type=di)

    def _run(self, *extra, path=TIA):
        out = StringIO()
        call_command('ot_import_aml', str(path), '--site', 'bottling', *extra, stdout=out)
        return out.getvalue()

    def _files(self, *extra, path=TIA):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run('--unknown-import', tmp, *extra, path=path)
            files = {p.name: list(csv.DictReader(p.open())) for p in sorted(Path(tmp).iterdir())}
        return out, files

    def test_matches_and_writes_the_rest(self):
        out, files = self._files('--unknown-role', 'PLC')
        self.assertIn('Filler_PLC -> Filler_PLC (by name)', out)
        self.assertIn('Not in NetBox: 3', out)
        self.assertNotIn('0-manufacturers.csv', files)  # Siemens exists
        self.assertEqual([(t['model'], t['part_number'], t['slug']) for t in files['1-device-types.csv']],
                         [('IM 155-6 PN HF 6ES7155-6AU01-0CN0', '6ES7155-6AU01-0CN0', 'siemens-6es7155-6au01-0cn0')])
        # The input module NetBox has (by part number, written with a space or not) gets no new type
        self.assertEqual([t['part_number'] for t in files['2-module-types.csv']],
                         ['6EP1332-4BA00', '6ES7193-6AR00-0AA0', '6ES7131-6BF01-0BA0', '6ES7135-6HD00-0BA1'])
        devices = {d['name']: d for d in files['3-devices.csv']}
        self.assertEqual(list(devices), ['Capper_IO', 'Label_Scanner', 'Operator_PC'])
        self.assertEqual((devices['Capper_IO']['device_type'], devices['Capper_IO']['manufacturer'],
                          devices['Capper_IO']['role'], devices['Capper_IO']['cf_ot_firmware_version']),
                         ('IM 155-6 PN HF 6ES7155-6AU01-0CN0', 'Siemens', 'PLC', 'V4.2'))
        self.assertEqual(devices['Label_Scanner']['device_type'], '')
        self.assertIn('GSD GSDML-V2.43-ACME-SCANNER-20260101.XML', devices['Label_Scanner']['description'])
        self.assertIn('PROFINET name label-scanner', devices['Label_Scanner']['description'])
        # The matched PLC lacks the power supply in slot 0 and its bay; the IO device needs every bay
        self.assertEqual([(b['device'], b['name']) for b in files['4-module-bays.csv']],
                         [('Filler_PLC', 'Slot 0'), ('Capper_IO', 'Slot 0.127'), ('Capper_IO', 'Slot 1'),
                          ('Capper_IO', 'Slot 2')])
        self.assertEqual([(m['device'], m['module_bay'], m['module_type'], m['cf_ot_firmware_version'])
                          for m in files['5-modules.csv']][-1],
                         ('Capper_IO', 'Slot 2', 'AQ 4xU/I ST 6ES7135-6HD00-0BA1', 'V1.1'))
        self.assertEqual([(i['device'], i['name']) for i in files['6-interfaces.csv']],
                         [('Capper_IO', 'X1'), ('Label_Scanner', 'X1'), ('Operator_PC', 'PROFINET interface')])
        self.assertEqual([(a['address'], a['device'], a['interface'], a['is_primary'])
                          for a in files['7-ip-addresses.csv']],
                         [('192.168.0.20/24', 'Capper_IO', 'X1', 'true'),
                          ('192.168.0.30/24', 'Label_Scanner', 'X1', 'true'),
                          ('192.168.0.50/24', 'Operator_PC', 'PROFINET interface', 'true')])
        self.assertIn('Filler_PLC: 10.20.30.1 (X2)', out)  # reported, not written
        self.assertIn('device_type and manufacturer of 2 device(s)', out)
        self.assertIn('1 GSD submodule(s) left out', out)
        # Nothing was created
        self.assertEqual(Device.objects.count(), 1)
        self.assertEqual(Module.objects.count(), 1)

    def test_the_files_import_into_netbox_and_then_match(self):
        """The files go through NetBox's own import pages as they are, once a person has filled in the blanks."""
        from django.urls import reverse

        siemens = Manufacturer.objects.get(name='Siemens')
        DeviceType.objects.create(manufacturer=siemens, model='Placeholder', slug='placeholder')
        admin = User.objects.get(username='admin')
        self.client.force_login(admin)
        pages = {'0-manufacturers.csv': 'dcim:manufacturer_bulk_import',
                 '1-device-types.csv': 'dcim:devicetype_bulk_import',
                 '2-module-types.csv': 'dcim:moduletype_bulk_import', '3-devices.csv': 'dcim:device_bulk_import',
                 '4-module-bays.csv': 'dcim:modulebay_bulk_import', '5-modules.csv': 'dcim:module_bulk_import',
                 '6-interfaces.csv': 'dcim:interface_bulk_import', '7-ip-addresses.csv': 'ipam:ipaddress_bulk_import'}
        with tempfile.TemporaryDirectory() as tmp:
            self._run('--unknown-import', tmp, '--unknown-role', 'plc')
            for path in sorted(Path(tmp).iterdir()):
                text = path.read_text()
                if path.name == '3-devices.csv':  # what a person fills in: a type for the GSD device and the PC
                    text = text.replace(',PLC,,,Bottling,', ',PLC,Siemens,Placeholder,Bottling,')
                response = self.client.post(reverse(pages[path.name]), {
                    'data': text, 'format': 'csv', 'csv_delimiter': ','})
                self.assertEqual(response.status_code, 302, f'{path.name}: {response.content.decode()[-3000:]}')
            self.assertEqual(Device.objects.filter(site=self.site).count(), 4)
            self.assertEqual(Module.objects.count(), 5)
            capper = Device.objects.get(name='Capper_IO')
            self.assertEqual((str(capper.primary_ip4), get_firmware_version(capper)), ('192.168.0.20/24', 'V4.2'))
            out = self._run('--unknown-import', tmp)  # the same directory: the files of the first run go
            self.assertEqual(list(Path(tmp).iterdir()), [])
            self.assertIn('In NetBox at Bottling: 4', out)
            self.assertIn('Nothing to import', out)

    def test_firmware(self):
        out = self._run()
        self.assertIn('2 matched device(s)/module(s) have no firmware version in NetBox yet', out)
        self._run('--set-firmware', '--dry-run')
        self.plc.refresh_from_db()
        self.assertEqual(get_firmware_version(self.plc), '')
        out = self._run('--set-firmware')
        self.plc.refresh_from_db()
        self.module.refresh_from_db()
        self.assertEqual((get_firmware_version(self.plc), get_firmware_version(self.module)), ('V3.0', 'V2.2'))
        self.assertIn('Firmware versions recorded: 2', out)

    def test_a_firmware_version_in_netbox_is_never_overwritten(self):
        self.plc.custom_field_data[FIRMWARE_CF_NAME] = 'V2.9'
        self.plc.save()
        out = self._run('--set-firmware')
        self.plc.refresh_from_db()
        self.assertEqual(get_firmware_version(self.plc), 'V2.9')
        self.assertIn('Filler_PLC: V2.9 in NetBox, V3.0 in the project', out)

    def test_match_by_address_and_ambiguous_matches(self):
        self.plc.name = 'filler'
        self.plc.save()
        self.assertIn('Filler_PLC -> filler (by address 192.168.0.1)', self._run())
        other = create_test_device('Filler_PLC', site=self.site)
        out = self._run()
        self.assertIn('Matching more than one device at Bottling (skipped): 1', out)
        self.assertIn('Filler_PLC: Filler_PLC, filler', out)
        other.delete()

    def test_existing_addresses_and_names_at_other_sites(self):
        IPAddress.objects.create(address='192.168.0.20/24')
        create_test_device('Capper_IO', site=Site.objects.create(name='Other plant', slug='other'))
        out, files = self._files()
        self.assertNotIn('192.168.0.20/24', [a['address'] for a in files['7-ip-addresses.csv']])
        self.assertIn('192.168.0.20: 192.168.0.20/24', out)
        self.assertIn('Capper_IO (at Other plant)', out)
        self.assertIn('role in 3-devices.csv', out)

    def test_caex_3_with_a_manufacturer_netbox_lacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, 'switch.aml')
            path.write_text(CAEX3.read_text().replace('<Value>Siemens</Value>', '<Value>Example Networks</Value>'))
            out, files = self._files(path=path)
        self.assertEqual(files['0-manufacturers.csv'], [{'name': 'Example Networks', 'slug': 'example-networks'}])
        self.assertEqual([(t['manufacturer'], t['model']) for t in files['1-device-types.csv']],
                         [('Example Networks', 'SCALANCE XB205-3 6GK5205-3BB00-2AB2')])
        self.assertIn('Bulk-import files written', out)

    def test_errors(self):
        with self.assertRaisesMessage(CommandError, '--unknown-role goes with --unknown-import'):
            self._run('--unknown-role', 'PLC')
        with tempfile.NamedTemporaryFile(suffix='.aml') as f:
            f.write(b'<CAEXFile SchemaVersion="2.15"><InstanceHierarchy Name="APC"><InternalElement Name="Project"/>'
                    b'</InstanceHierarchy></CAEXFile>')
            f.flush()
            with self.assertRaisesMessage(CommandError, 'No devices in this file'):
                self._run(path=f.name)
        with self.assertRaisesMessage(CommandError, 'Cannot read'):
            self._run(path=DATA / 'missing.aml')
