"""
AutomationML (IEC 62714): the hardware of an engineering project, as TIA Portal and other engineering tools export it.

An AML file is CAEX XML (IEC 62424). TIA Portal writes CAEX 2.15 without a namespace; CAEX 3.0 puts the elements in a
namespace and the writer in SourceDocumentInformation. Both read the same here. What an element is comes from the role
classes it supports. The AutomationML application recommendation *Automation Project Configuration* (AR APC, versions
1.0 to 1.4) gives the roles an engineering tool uses for its hardware configuration:

- Device: a station (a PLC with its rack, an ET 200SP, a drive, a switch, a PC), named by the CAEX Name;
- DeviceItem: a rack, module or submodule in it, with TypeName, DeviceItemType (CPU, HeadModule, ...), PositionNumber
  (its slot in the parent), BuiltIn, TypeIdentifier ("OrderNumber:6ES7 516-3AN00-0AB0", "GSD:<file>/<item>",
  "System:Rack.S71500") and FirmwareVersion;
- CommunicationInterface: a DeviceItem with a Label (X1) holding a Node: Type (Ethernet, Profibus) and NetworkAddress,
  and for Ethernet (role NodeEthernet) SubnetMask, RouterAddress and ProfinetDeviceName.

parse() turns a file into an AmlProject without NetBox; plan() matches it against NetBox and builds rows for NetBox's
own bulk import. Nothing here creates a device.
"""
import ipaddress
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
from xml.parsers import expat


class AmlError(ValueError):
    pass


APC_LIBRARY = 'AutomationProjectConfiguration'
HARDWARE_ROLES = {'DeviceItem', 'CommunicationInterface', 'CommunicationPort'}


def _local(name):
    return name.rpartition('}')[2]


def load_xml(data):
    """
    Parse XML bytes with expat and refuse any DTD: an AML file has none, and refusing it rules out entity expansion
    and external references from an untrusted file.
    """
    builder = ET.TreeBuilder()
    parser = expat.ParserCreate(namespace_separator='}')
    parser.buffer_text = True

    def refuse(*args):
        raise AmlError('the file declares a DTD or entities; AutomationML files have none, so it is not read')

    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.UnparsedEntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = refuse
    parser.StartElementHandler = lambda name, attrs: builder.start(
        _local(name), {_local(k): v for k, v in attrs.items()})
    parser.EndElementHandler = lambda name: builder.end(_local(name))
    parser.CharacterDataHandler = builder.data
    try:
        parser.Parse(data, True)
    except expat.ExpatError as e:
        raise AmlError(f'not well-formed XML ({e})')
    return builder.close()


def _roles(element):
    """The AR APC role classes an element supports, by class name (Device, DeviceItem, Node, ...)."""
    roles = set()
    for child in element:
        if child.tag == 'SupportedRoleClass':
            path = child.get('RefRoleClassPath', '')
        elif child.tag == 'RoleRequirements':
            path = child.get('RefBaseRoleClassPath', '')
        else:
            continue
        library, _, rest = path.rpartition('@')[2].partition('/')
        if library.startswith(APC_LIBRARY) and rest:
            roles.add(rest.rpartition('/')[2])
    return roles


def _value(attribute):
    for child in attribute:
        if child.tag == 'Value':
            return (child.text or '').strip()
    # A multilingual text (a Comment) keeps its values in one sub-attribute per language
    for child in attribute:
        if child.tag == 'Attribute':
            value = _value(child)
            if value:
                return value
    return None


def _attributes(element):
    values = {}
    for child in element:
        if child.tag == 'Attribute' and child.get('Name'):
            value = _value(child)
            if value is not None:
                values[child.get('Name')] = value
    return values


def _firmware(value):
    """TIA Portal writes V0.0 for modules without a firmware version of their own."""
    value = (value or '').strip()
    return '' if re.fullmatch(r'V?0(\.0)*', value) else value


def normalize_part_number(value):
    """6ES7 516-3AN00-0AB0 and 6ES7516-3AN00-0AB0 are the same article: compare without spaces, in capitals."""
    return ''.join((value or '').split()).upper()


@dataclass
class AmlNode:
    name: str
    network: str
    address: str
    subnet_mask: str = ''
    router: str = ''
    profinet_name: str = ''
    interface: str = ''
    label: str = ''

    @property
    def ip(self):
        try:
            return ipaddress.ip_address(self.address)
        except ValueError:
            return None

    @property
    def prefixlen(self):
        if not self.subnet_mask or self.ip is None or self.ip.version != 4:
            return None
        try:
            return ipaddress.IPv4Network(f'0.0.0.0/{self.subnet_mask}').prefixlen
        except ValueError:
            return None

    @property
    def interface_name(self):
        """The NetBox interface name: the label printed on the hardware (X1), else the interface's name."""
        if self.label and not self.label.isdigit():
            return self.label[:64]
        return (self.interface or self.name)[:64]


@dataclass
class AmlItem:
    name: str
    type_name: str = ''
    item_type: str = ''
    position: str = ''
    built_in: bool = False
    type_identifier: str = ''
    firmware: str = ''
    manufacturer: str = ''
    comment: str = ''
    slot: tuple = ()
    rack: str = ''

    @property
    def order_number(self):
        """The article number of "OrderNumber:..." (without a "/V2.6" version), '' for anything else or a wildcard."""
        prefix, _, value = self.type_identifier.partition(':')
        if prefix != 'OrderNumber':
            return ''
        value = value.split('/')[0].strip()
        return value if any(c.isdigit() for c in value) and '*' not in value else ''

    @property
    def part_number(self):
        return normalize_part_number(self.order_number)

    @property
    def gsd(self):
        """The GSD file and item of "GSD:<file>/<item>" ('' for anything else)."""
        prefix, _, value = self.type_identifier.partition(':')
        return value if prefix == 'GSD' else ''

    @property
    def is_rack(self):
        type_name = self.type_name.strip().lower()
        return (self.type_identifier.startswith('System:Rack') or type_name in ('rack', 'rail')
                or type_name.endswith(' rack') or self.item_type.lower() == 'rack')


@dataclass
class AmlDevice:
    station: str
    type_identifier: str = ''
    manufacturer: str = ''
    comment: str = ''
    items: list = field(default_factory=list)
    nodes: list = field(default_factory=list)
    head: AmlItem = None
    name: str = ''

    @property
    def racks(self):
        return [i for i in self.items if i.is_rack]

    @property
    def modules(self):
        """The plugged modules with an article number: not the head, a rack, a built-in part or a GSD submodule."""
        return [i for i in self.items if i is not self.head and not i.built_in and not i.is_rack and i.order_number]

    @property
    def gsd_submodules(self):
        return [i for i in self.items if i is not self.head and not i.built_in and not i.is_rack and i.gsd]

    @property
    def ip_nodes(self):
        return [n for n in self.nodes if n.ip is not None]

    @property
    def firmware(self):
        return self.head.firmware if self.head else ''

    def bay(self, item):
        """(module bay name, position) of a module: Slot 3, Slot 0.127 for a submodule, Rack 1 slot 4."""
        position = '.'.join(item.slot)
        if len(self.racks) > 1 and item.rack:
            return f'Rack {item.rack} slot {position}'[:64], position
        return f'Slot {position}'[:64], position


@dataclass
class AmlProject:
    caex_version: str = ''
    writer: str = ''
    writer_vendor: str = ''
    writer_release: str = ''
    apc_version: str = ''
    devices: list = field(default_factory=list)

    @property
    def summary(self):
        writer = ' '.join(p for p in (self.writer, self.writer_release) if p) or 'an unnamed tool'
        if self.writer_vendor and self.writer_vendor not in writer:
            writer += f' ({self.writer_vendor})'
        parts = [writer, f'CAEX {self.caex_version or "?"}']
        if self.apc_version:
            parts.append(f'AR APC {self.apc_version}')
        return ', '.join(parts)

    @property
    def by_siemens(self):
        return self.writer_vendor.lower().startswith('siemens')


def parse(data):
    """An AmlProject from the bytes of an AML file. Raises AmlError on anything that is not a CAEX file."""
    root = load_xml(data)
    if root.tag != 'CAEXFile':
        raise AmlError(f'not an AutomationML file: the root element is <{root.tag}>, not <CAEXFile>')
    project = AmlProject(caex_version=root.get('SchemaVersion', ''))
    for header in root.iter('WriterHeader'):  # CAEX 2.15
        text = {child.tag: (child.text or '').strip() for child in header}
        project.writer = text.get('WriterName', '')
        project.writer_vendor = text.get('WriterVendor', '')
        project.writer_release = text.get('WriterRelease', '') or text.get('WriterVersion', '')
        break
    for info in root.iter('SourceDocumentInformation'):  # CAEX 3.0
        project.writer = info.get('OriginName', '')
        project.writer_vendor = info.get('OriginVendor', '')
        project.writer_release = info.get('OriginRelease', '') or info.get('OriginVersion', '')
        break
    for document in root.iter('Document'):
        if document.get('DocumentIdentifier') == 'AR APC':
            project.apc_version = document.get('Version', '')
    for hierarchy in root.findall('InstanceHierarchy'):
        _find_devices(hierarchy, project.devices)
    _name_devices(project.devices)
    return project


def _find_devices(element, devices):
    for child in element.findall('InternalElement'):
        roles = _roles(child)
        if 'Device' in roles:
            devices.append(_device(child))
        elif not roles & (HARDWARE_ROLES | {'Node'}):
            _find_devices(child, devices)  # the project, folders, plain structure


def _device(element):
    attributes = _attributes(element)
    device = AmlDevice(station=element.get('Name', ''), type_identifier=attributes.get('TypeIdentifier', ''),
                       manufacturer=attributes.get('Manufacturer', ''), comment=attributes.get('Comment', ''))
    _hardware(element, device, slot=(), rack='', interface=None)
    device.head = _head(device)
    return device


def _hardware(element, device, slot, rack, interface):
    for child in element.findall('InternalElement'):
        roles = _roles(child)
        attributes = _attributes(child)
        if 'Node' in roles:
            device.nodes.append(AmlNode(
                name=child.get('Name', ''), network=attributes.get('Type', ''),
                address=attributes.get('NetworkAddress', ''), subnet_mask=attributes.get('SubnetMask', ''),
                router=attributes.get('RouterAddress', ''), profinet_name=attributes.get('ProfinetDeviceName', ''),
                interface=interface[0] if interface else '', label=interface[1] if interface else ''))
            continue
        if not roles & HARDWARE_ROLES:
            continue  # tag tables, IO systems, channels
        item = AmlItem(
            name=child.get('Name', ''), type_name=attributes.get('TypeName', ''),
            item_type=attributes.get('DeviceItemType', ''), position=attributes.get('PositionNumber', ''),
            built_in=attributes.get('BuiltIn', '').lower() == 'true',
            type_identifier=attributes.get('TypeIdentifier', ''), firmware=_firmware(attributes.get('FirmwareVersion')),
            manufacturer=attributes.get('Manufacturer', ''), comment=attributes.get('Comment', ''), rack=rack)
        if item.is_rack:
            children_slot, children_rack = (), item.position
        else:
            item.slot = slot + (item.position,)
            children_slot, children_rack = item.slot, rack
        device.items.append(item)
        here = (item.name, attributes.get('Label', '')) if 'CommunicationInterface' in roles else interface
        _hardware(child, device, children_slot, children_rack, here)


def _head(device):
    """
    The item that is the device to the people who run it: its CPU or head module (an interface module, a drive's
    control unit). Without one, the only plugged item with an article number or GSD identity on the rack, else None
    (a PC station is a device without a head).
    """
    for item in device.items:
        if not item.built_in and item.item_type in ('CPU', 'HeadModule'):
            return item
    top = [i for i in device.items
           if not i.built_in and not i.is_rack and len(i.slot) == 1 and (i.order_number or i.gsd)]
    return top[0] if len(top) == 1 else None


def _name_devices(devices):
    """
    A device is named after its head (PLC_1, IO_Device_Tank), which is what TIA Portal shows in the network view and
    what its PROFINET name is made of, not after its station ("ET 200SP station_1"). A name the file uses twice gets
    the station's name added.
    """
    seen = defaultdict(int)
    for device in devices:
        device.name = (device.head.name if device.head and device.head.name else device.station)[:64]
        seen[device.name] += 1
    for device in devices:
        if seen[device.name] > 1:
            device.name = f'{device.name} ({device.station})'[:64]


# The files of an AML import, in the order NetBox imports them, with their columns. The firmware column is left out
# when the custom field does not exist.
AML_IMPORT_FILES = (
    ('0-manufacturers.csv', ('name', 'slug')),
    ('1-device-types.csv', ('manufacturer', 'model', 'slug', 'part_number', 'u_height', 'is_full_depth', 'comments')),
    ('2-module-types.csv', ('manufacturer', 'model', 'part_number', 'comments')),
    ('3-devices.csv', ('name', 'role', 'manufacturer', 'device_type', 'site', 'status', 'description',
                       'cf_ot_firmware_version')),
    ('4-module-bays.csv', ('device', 'name', 'position')),
    ('5-modules.csv', ('device', 'module_bay', 'module_type', 'status', 'description', 'cf_ot_firmware_version')),
    ('6-interfaces.csv', ('device', 'name', 'label', 'type', 'description')),
    ('7-ip-addresses.csv', ('address', 'vrf', 'status', 'device', 'interface', 'is_primary', 'description')),
)


@dataclass
class AmlPlan:
    matched: list = field(default_factory=list)      # (AmlDevice, Device, how)
    ambiguous: list = field(default_factory=list)    # (AmlDevice, [Device])
    new: list = field(default_factory=list)          # AmlDevice
    files: dict = field(default_factory=lambda: {name: [] for name, _ in AML_IMPORT_FILES})
    conflicts: list = field(default_factory=list)    # (address, where it already is)
    firmware_updates: list = field(default_factory=list)      # (object, label, version)
    firmware_differences: list = field(default_factory=list)  # (label, NetBox version, project version)
    missing_addresses: list = field(default_factory=list)     # (device name, address, interface)
    module_differences: list = field(default_factory=list)    # (device, bay, NetBox type, project part number)
    names_elsewhere: list = field(default_factory=list)       # (name, other site)
    untyped: list = field(default_factory=list)               # device names without a device type
    gsd_submodules: int = 0
    firmware_field: bool = True


def plan(project, site, vrf=None, role=None, source=''):
    """
    Match the project's devices with the devices at `site` (by name, station name or PROFINET name, or by an address
    in `vrf` on one of their interfaces) and their modules by module bay, and build the bulk-import rows for the rest:
    device types and module types NetBox lacks (by part number), devices, module bays, modules, interfaces and IP
    addresses. Firmware versions of matched devices and modules go to firmware_updates when NetBox has none yet, and
    to firmware_differences when it has another one (never overwritten).
    """
    from django.utils.text import slugify

    from dcim.models import Device, DeviceType, Interface, Manufacturer, ModuleType
    from extras.models import CustomField
    from ipam.models import IPAddress, Prefix

    from ..customfields import FIRMWARE_CF_NAME, get_firmware_version

    result = AmlPlan(firmware_field=CustomField.objects.filter(name=FIRMWARE_CF_NAME).exists())
    devices = project.devices

    # Devices at the site by name, and by an address on one of their interfaces
    names = set()
    for d in devices:
        names.update({d.name, d.station} | {n.profinet_name for n in d.nodes if n.profinet_name})
    by_name = defaultdict(list)
    for device in Device.objects.filter(site=site, name__in=names):
        by_name[device.name].append(device)
    by_ip = defaultdict(list)
    existing_ip = {}
    for d in devices:
        for node in d.ip_nodes:
            ip = str(node.ip)
            if ip in existing_ip:
                continue
            address = IPAddress.objects.filter(vrf=vrf, address__net_host=ip).first()
            existing_ip[ip] = address
            if address is not None and isinstance(address.assigned_object, Interface):
                if address.assigned_object.device.site_id == site.pk:
                    by_ip[ip].append(address.assigned_object.device)

    for d in devices:
        found, how = {}, {}
        for label, name in [('name', d.name), ('station name', d.station)] + [
                ('PROFINET name', n.profinet_name) for n in d.nodes if n.profinet_name]:
            for device in by_name.get(name, []):
                found[device.pk] = device
                how.setdefault(device.pk, f'by {label}')
        for node in d.ip_nodes:
            for device in by_ip.get(str(node.ip), []):
                found[device.pk] = device
                how.setdefault(device.pk, f'by address {node.ip}')
        if len(found) == 1:
            device = next(iter(found.values()))
            result.matched.append((d, device, how[device.pk]))
        elif found:
            result.ambiguous.append((d, sorted(found.values(), key=lambda x: x.name)))
        else:
            result.new.append(d)

    # Types NetBox already has, by part number
    device_types = defaultdict(list)
    for dt in DeviceType.objects.exclude(part_number='').select_related('manufacturer').order_by('pk'):
        device_types[normalize_part_number(dt.part_number)].append(dt)
    module_types = defaultdict(list)
    for mt in ModuleType.objects.exclude(part_number='').select_related('manufacturer').order_by('pk'):
        module_types[normalize_part_number(mt.part_number)].append(mt)
    manufacturers = {}
    files = result.files
    new_types = {}

    def manufacturer_of(item, device):
        name = item.manufacturer or device.manufacturer or ('Siemens' if project.by_siemens else '')
        if not name:
            return ''
        if name not in manufacturers:
            known = Manufacturer.objects.filter(name__iexact=name).first() or \
                Manufacturer.objects.filter(slug=slugify(name)).first()
            if known is None:
                files['0-manufacturers.csv'].append({'name': name, 'slug': slugify(name)})
            manufacturers[name] = known.name if known else name
        return manufacturers[name]

    def type_for(item, device, file_name, existing):
        """(manufacturer, model, NetBox type or None) for an item with an article number."""
        if existing.get(item.part_number):
            found = existing[item.part_number][0]
            return found.manufacturer.name, found.model, found
        key = (file_name, item.part_number)
        if key not in new_types:
            manufacturer = manufacturer_of(item, device)
            model = f'{item.type_name or item.name} {item.part_number}'[:100]
            new_types[key] = (manufacturer, model)
            # Without a manufacturer the row is still written, for a person to fill in
            row = {'manufacturer': manufacturer, 'model': model, 'part_number': item.part_number,
                   'comments': f'From {source or "an AutomationML export"}: {item.type_identifier}'}
            if file_name == '1-device-types.csv':
                row.update({'slug': slugify(f'{manufacturer} {item.part_number}')[:100], 'u_height': '0',
                            'is_full_depth': 'false'})
            files[file_name].append(row)
        manufacturer, model = new_types[key]
        return manufacturer, model, None

    def firmware_cell(version):
        return {'cf_ot_firmware_version': version} if result.firmware_field else {}

    def compare_firmware(obj, label, version):
        if not version or not result.firmware_field:
            return
        current = get_firmware_version(obj)
        if not current:
            result.firmware_updates.append((obj, label, version))
        elif current != version:
            result.firmware_differences.append((label, current, version))

    def module_rows(d, device_name, bays, bay_positions, existing_modules):
        """Module bay and module rows for the modules of `d` not in NetBox yet."""
        for item in d.modules:
            bay_name, position = d.bay(item)
            module = existing_modules.get(bay_name) or existing_modules.get(position)
            if module is not None:
                label = f'{device_name} {module.module_bay.name}'
                if normalize_part_number(module.module_type.part_number) not in ('', item.part_number):
                    result.module_differences.append(
                        (device_name, module.module_bay.name, str(module.module_type), item.part_number))
                compare_firmware(module, label, item.firmware)
                continue
            bay = bays.get(bay_name) or bay_positions.get(position)
            if bay is None:
                files['4-module-bays.csv'].append({'device': device_name, 'name': bay_name, 'position': position})
                bay = bay_name
            _, model, _ = type_for(item, d, '2-module-types.csv', module_types)
            files['5-modules.csv'].append({
                'device': device_name, 'module_bay': bay, 'module_type': model, 'status': 'active',
                'description': item.name[:200], **firmware_cell(item.firmware)})

    # Matched devices: firmware, modules NetBox lacks, addresses it lacks
    for d, device, _how in result.matched:
        compare_firmware(device, device.name, d.firmware)
        existing_modules = {}
        for module in device.modules.select_related('module_bay', 'module_type'):
            existing_modules[module.module_bay.name] = module
            if module.module_bay.position:
                existing_modules.setdefault(module.module_bay.position, module)
        bays = {b.name: b.name for b in device.modulebays.all()}
        positions = {b.position: b.name for b in device.modulebays.all() if b.position}
        module_rows(d, device.name, bays, positions, existing_modules)
        on_device = {str(a.address.ip) for a in IPAddress.objects.filter(interface__device=device)}
        for node in d.ip_nodes:
            if str(node.ip) not in on_device:
                result.missing_addresses.append((device.name, str(node.ip), node.interface_name))

    # New devices
    used_ips = {}
    for d in result.new:
        others = Device.objects.filter(name=d.name).exclude(site=site).select_related('site').first()
        if others is not None:
            result.names_elsewhere.append((d.name, str(others.site)))
        description = [f'From {source or "an AutomationML export"}: station {d.station}']
        manufacturer = model = ''
        device_type = None
        if d.head and d.head.part_number:
            manufacturer, model, device_type = type_for(d.head, d, '1-device-types.csv', device_types)
        elif d.head and d.head.gsd:
            description.append(f'GSD {d.head.gsd.split("/")[0]}')
        if not model:
            result.untyped.append(d.name)
        if d.head and d.head.type_name:
            description.append(d.head.type_name)
        comment = (d.head.comment if d.head else '') or d.comment
        if comment:
            description.append(f'comment "{comment}"')
        description += [f'PROFINET name {n.profinet_name}' for n in d.nodes if n.profinet_name]
        description += [f'{n.network} address {n.address}' for n in d.nodes
                        if n.address and n.ip is None and n.network]
        files['3-devices.csv'].append({
            'name': d.name, 'role': role.name if role else '', 'manufacturer': manufacturer,
            'device_type': model, 'site': site.name, 'status': 'active',
            'description': ', '.join(description)[:200], **firmware_cell(d.firmware)})
        bay_templates, position_templates, interface_templates = {}, {}, set()
        if device_type is not None:
            for template in device_type.modulebaytemplates.all():
                bay_templates[template.name] = template.name
                if template.position:
                    position_templates[template.position] = template.name
            interface_templates = set(device_type.interfacetemplates.values_list('name', flat=True))
        module_rows(d, d.name, bay_templates, position_templates, {})

        interfaces, primary = set(), False
        for node in d.ip_nodes:
            name = node.interface_name
            if name not in interfaces and name not in interface_templates:
                files['6-interfaces.csv'].append({
                    'device': d.name, 'name': name, 'label': node.label if node.label and node.label != name else '',
                    'type': 'other', 'description': node.interface if node.interface != name else ''})
            interfaces.add(name)
            ip = str(node.ip)
            holder = existing_ip.get(ip)
            if holder is not None:
                where = holder.assigned_object.parent_object if holder.assigned_object else None
                result.conflicts.append((ip, f'{holder.address} on {where}' if where else str(holder.address)))
                continue
            if ip in used_ips:
                result.conflicts.append((ip, f'also on {used_ips[ip]} in this file'))
                continue
            used_ips[ip] = d.name
            length = node.prefixlen
            if length is None:
                prefix = Prefix.objects.filter(vrf=vrf, prefix__net_contains_or_equals=ip).order_by(
                    '-prefix__net_mask_length').first()
                length = prefix.prefix.prefixlen if prefix else node.ip.max_prefixlen
            is_primary = not primary and node.ip.version == 4
            primary = primary or is_primary
            files['7-ip-addresses.csv'].append({
                'address': f'{ip}/{length}', 'vrf': vrf.name if vrf else '', 'status': 'active', 'device': d.name,
                'interface': name, 'is_primary': 'true' if is_primary else 'false',
                'description': f'PROFINET name {node.profinet_name}' if node.profinet_name else ''})
    result.gsd_submodules = sum(len(d.gsd_submodules) for d in result.new + [m[0] for m in result.matched])
    return result


def apply_firmware(updates):
    """Record the project's firmware version on matched devices and modules that have none. Returns how many."""
    from ..customfields import FIRMWARE_CF_NAME

    for obj, _label, version in updates:
        obj.snapshot()
        obj.custom_field_data[FIRMWARE_CF_NAME] = version
        obj.save()
    return len(updates)
