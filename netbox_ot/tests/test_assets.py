"""
The asset table of the zone register and the custom fields behind it: importance (own, else the role's), owner
(own, else the zone's accountable person), supplier and support contract.
"""
import csv
import io

from django.test import TestCase
from django.urls import reverse

from dcim.models import Device, DeviceRole, DeviceType, Manufacturer, Site
from extras.models import CustomField
from tenancy.models import Contact
from utilities.testing import TestCase as NetBoxTestCase
from virtualization.models import Cluster, ClusterType, VirtualMachine

from netbox_ot.customfields import (
    CONTRACT_CF_NAME,
    FIRMWARE_CF_NAME,
    IMPORTANCE_CF_NAME,
    OWNER_CF_NAME,
    SUPPLIER_CF_NAME,
    get_importance,
)
from netbox_ot.models import Zone
from netbox_ot.register import ASSET_COLUMNS, build_register, register_csv, register_json


class Plant:
    """A cell zone with an accountable person (a PLC, an HMI, a historian VM) and an office zone without (a PC)."""

    @classmethod
    def build(cls, test):
        test.site = Site.objects.create(name='Plant', slug='plant')
        maker = Manufacturer.objects.create(name='Maker', slug='maker')
        device_type = DeviceType.objects.create(manufacturer=maker, model='Box', slug='box')
        test.plc_role = DeviceRole.objects.create(
            name='PLC', slug='plc', custom_field_data={IMPORTANCE_CF_NAME: 'high'})
        other = DeviceRole.objects.create(name='Other', slug='other')
        test.manager = Contact.objects.create(name='Plant manager')
        test.engineer = Contact.objects.create(name='Process engineer')
        test.integrator = Contact.objects.create(name='Integrator NV')
        test.plc = Device.objects.create(
            name='plc1', site=test.site, device_type=device_type, role=test.plc_role,
            custom_field_data={
                IMPORTANCE_CF_NAME: 'critical', OWNER_CF_NAME: test.engineer.pk, SUPPLIER_CF_NAME: test.integrator.pk,
                CONTRACT_CF_NAME: 'SC-014 until 2028-12-31', FIRMWARE_CF_NAME: 'V2.9.4',
            })
        test.plc2 = Device.objects.create(name='plc2', site=test.site, device_type=device_type, role=test.plc_role)
        test.hmi = Device.objects.create(name='hmi1', site=test.site, device_type=device_type, role=other)
        test.pc = Device.objects.create(name='pc1', site=test.site, device_type=device_type, role=other)
        cluster = Cluster.objects.create(name='c1', type=ClusterType.objects.create(name='t', slug='t'))
        test.vm = VirtualMachine.objects.create(name='historian', cluster=cluster, site=test.site, role=test.plc_role)
        test.cell = Zone.objects.create(name='Cell', slug='cell', site=test.site, accountable=test.manager)
        test.cell.devices.set([test.plc, test.plc2, test.hmi])
        test.cell.virtual_machines.set([test.vm])
        test.office = Zone.objects.create(name='Office', slug='office', site=test.site)
        test.office.devices.set([test.pc])


class AssetRegisterTest(TestCase):

    @classmethod
    def setUpTestData(cls):
        Plant.build(cls)

    def test_custom_fields(self):
        models = {
            name: {ot.model for ot in CustomField.objects.get(name=name).object_types.all()}
            for name in (IMPORTANCE_CF_NAME, OWNER_CF_NAME, SUPPLIER_CF_NAME, CONTRACT_CF_NAME)
        }
        self.assertEqual(models[IMPORTANCE_CF_NAME], {'device', 'virtualmachine', 'devicerole'})
        for name in (OWNER_CF_NAME, SUPPLIER_CF_NAME, CONTRACT_CF_NAME):
            self.assertEqual(models[name], {'device', 'virtualmachine'})
        self.assertEqual(CustomField.objects.get(name=OWNER_CF_NAME).related_object_type.model, 'contact')

    def test_importance_own_then_role(self):
        self.assertEqual(get_importance(self.plc), ('critical', None))
        self.assertEqual(get_importance(self.plc2), ('high', self.plc_role))
        self.assertEqual(get_importance(self.vm), ('high', self.plc_role))
        self.assertEqual(get_importance(self.hmi), ('', None))

    def test_rows(self):
        rows = {row['asset']: row for row in build_register(self.site)['assets']}
        self.assertEqual(list(rows), ['historian', 'hmi1', 'pc1', 'plc1', 'plc2'])
        plc = rows['plc1']
        self.assertEqual(
            (plc['kind'], plc['zones'], plc['role'], plc['importance'], plc['importance_from']),
            ('device', 'Cell', 'PLC', 'Critical', 'asset'))
        self.assertEqual(
            (plc['owner'], plc['owner_from'], plc['supplier'], plc['support_contract'], plc['firmware']),
            ('Process engineer', 'asset', 'Integrator NV', 'SC-014 until 2028-12-31', 'V2.9.4'))
        # No value of its own: the role's importance and the zone's accountable person
        plc2 = rows['plc2']
        self.assertEqual((plc2['importance'], plc2['importance_from']), ('High', 'role'))
        self.assertEqual((plc2['owner'], plc2['owner_from']), ('Plant manager', 'zone'))
        self.assertEqual((rows['historian']['kind'], rows['historian']['importance']), ('virtual machine', 'High'))
        self.assertEqual((rows['hmi1']['importance'], rows['hmi1']['importance_from']), ('', ''))
        # A zone without an accountable person: nobody owns the asset
        self.assertEqual((rows['pc1']['owner'], rows['pc1']['owner_from']), ('', ''))

    def test_asset_in_two_zones(self):
        self.office.accountable = self.engineer
        self.office.save()
        self.office.devices.add(self.hmi)
        row = {r['asset']: r for r in build_register(self.site)['assets']}['hmi1']
        self.assertEqual(row['zones'], 'Cell, Office')
        self.assertEqual((row['owner'], row['owner_from']), ('Plant manager, Process engineer', 'zone'))

    def test_csv_and_json(self):
        register = build_register(self.site)
        table = list(csv.reader(io.StringIO(register_csv(register, 'assets'))))
        self.assertEqual(table[0], list(ASSET_COLUMNS))
        self.assertEqual(len(table), 6)
        plc = next(row for row in register_json(register)['assets'] if row['asset'] == 'plc1')
        self.assertEqual(plc['owner'], 'Process engineer')
        self.assertNotIn('_object', plc)


class AssetViewsTest(NetBoxTestCase):
    user_permissions = (
        'dcim.view_site', 'dcim.view_device', 'tenancy.view_contact', 'netbox_ot.view_zone',
    )

    @classmethod
    def setUpTestData(cls):
        Plant.build(cls)

    def test_register_page_and_export(self):
        url = reverse('dcim:site_ot_register', kwargs={'pk': self.site.pk})
        response = self.client.get(url)
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Assets (CSV)')
        self.assertContains(response, 'Integrator NV')
        response = self.client.get(url + '?export=assets')
        self.assertHttpStatus(response, 200)
        self.assertIn('plant-ot-assets.csv', response['Content-Disposition'])
        self.assertIn('plc1,device,Cell,PLC', response.content.decode())

    def test_device_panel(self):
        response = self.client.get(self.plc.get_absolute_url())
        self.assertHttpStatus(response, 200)
        self.assertContains(response, 'Process engineer')
        self.assertContains(response, 'SC-014 until 2028-12-31')
        response = self.client.get(self.plc2.get_absolute_url())
        self.assertContains(response, 'from role')
        self.assertContains(response, 'accountable for')

    def test_owner_hidden_without_contact_permission(self):
        """Without view_contact the asset's own owner is not shown; the register falls back to the zone."""
        self.remove_permissions('tenancy.view_contact')
        rows = {row['asset']: row for row in build_register(self.site, user=self.user)['assets']}
        self.assertEqual((rows['plc1']['owner_from'], rows['plc1']['supplier']), ('zone', ''))
