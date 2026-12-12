import csv
from contextlib import nullcontext
from pathlib import Path

from django.core.management.base import CommandError
from django.db import transaction
from django.db.models import Q

from dcim.models import DeviceRole, Site
from ipam.models import VRF

from netbox_ot.branching import BranchCommand, change_logging, changelog_user
from netbox_ot.importers.aml import AML_IMPORT_FILES, AmlError, apply_firmware, parse, plan

LIST = 20


class Command(BranchCommand):
    help = ('Read the devices of an engineering project from an AutomationML file (TIA Portal "Export CAx data", AR '
            'APC): match them with the devices of a site, write NetBox bulk-import files for the rest, and fill in '
            'firmware versions. Creates no devices (docs/automationml.md)')
    follows_settings = True

    def writes(self, options):
        return bool(options.get('set_firmware')) and not options.get('dry_run')

    def add_arguments(self, parser):
        parser.add_argument('file', help='The .aml file')
        parser.add_argument('--site', required=True, help='Slug of the site the project belongs to')
        parser.add_argument('--vrf', metavar='NAME_OR_RD',
                            help='VRF of the project\'s addresses (default: the global table)')
        parser.add_argument('--unknown-import', metavar='DIR',
                            help='Write the devices, modules and types NetBox does not have as NetBox bulk-import '
                                 'files to this directory; check them, then import them in NetBox in order')
        parser.add_argument('--unknown-role', metavar='NAME',
                            help='With --unknown-import: device role (name or slug) for the new devices')
        parser.add_argument('--set-firmware', action='store_true',
                            help='Record the project\'s firmware version on matched devices and modules that have '
                                 'none yet (a version NetBox already holds is never changed)')
        parser.add_argument('--user', help='Username recorded in the change log (default: first superuser)')
        parser.add_argument('--dry-run', action='store_true', help='With --set-firmware: show, then roll back')

    def handle(self, *args, **options):
        path = Path(options['file'])
        try:
            data = path.read_bytes()
        except OSError as e:
            raise CommandError(f'Cannot read {path}: {e}')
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
        role = None
        if options['unknown_role']:
            if not options['unknown_import']:
                raise CommandError('--unknown-role goes with --unknown-import')
            roles = list(DeviceRole.objects.filter(Q(name=options['unknown_role']) |
                                                   Q(slug=options['unknown_role']))[:2])
            if len(roles) != 1:
                raise CommandError(f"--unknown-role {options['unknown_role']!r}: " + (
                    'not found in NetBox' if not roles else 'ambiguous; give the slug'))
            role = roles[0]
        try:
            project = parse(data)
        except AmlError as e:
            raise CommandError(f'Cannot read {path}: {e}')

        self.stdout.write(f'{path.name}: {project.summary}')
        if not project.devices:
            raise CommandError(
                'No devices in this file: the importer reads elements with the AR APC role "Device" '
                '(AutomationProjectConfigurationRoleClassLib/Device), as TIA Portal\'s "Export CAx data" writes '
                'them. Is this a hardware configuration export?')
        if project.apc_version and not project.apc_version.startswith('1.'):
            self.stdout.write(self.style.WARNING(f'AR APC {project.apc_version} is newer than the 1.x this importer '
                                                 f'knows; check the result'))
        result = plan(project, site, vrf=vrf, role=role, source=path.name)
        self._report(project, result, site)

        if options['set_firmware']:
            if not result.firmware_field:
                raise CommandError('--set-firmware: the custom field ot_firmware_version does not exist')
            user = changelog_user(options['user'])
            tracking = nullcontext() if options['dry_run'] else change_logging(user)
            with transaction.atomic(using=self.db_alias), tracking:
                count = apply_firmware(result.firmware_updates)
                if options['dry_run']:
                    transaction.set_rollback(True, using=self.db_alias)
            self.stdout.write(f'Firmware versions recorded: {count}')
        elif result.firmware_updates:
            self.stdout.write(f'{len(result.firmware_updates)} matched device(s)/module(s) have no firmware version '
                              f'in NetBox yet; --set-firmware records the project\'s (dry run first)')

        if options['unknown_import']:
            self._write_files(Path(options['unknown_import']), result)
        elif result.new or any(result.files['5-modules.csv']):
            self.stdout.write('--unknown-import DIR writes NetBox bulk-import files for what NetBox does not have')

        if options['set_firmware']:
            self.stdout.write(self.style.WARNING('Dry run: nothing saved') if options['dry_run']
                              else self.style.SUCCESS('Done'))
        else:
            self.stdout.write(self.style.SUCCESS('Nothing in NetBox was changed'))

    def _list(self, lines, warning=False):
        for line in lines[:LIST]:
            self.stdout.write(self.style.WARNING(f'  {line}') if warning else f'  {line}')
        if len(lines) > LIST:
            self.stdout.write(f'  ... and {len(lines) - LIST} more')

    def _report(self, project, result, site):
        devices = project.devices
        with_ip = sum(1 for d in devices if d.ip_nodes)
        modules = sum(len(d.modules) for d in devices)
        self.stdout.write(f'Devices in the project: {len(devices)} ({with_ip} with an IP address), '
                          f'{modules} module(s) with an article number')
        if result.matched:
            self.stdout.write(f'In NetBox at {site}: {len(result.matched)}')
            self._list([f'{d.name} -> {device.name} ({how})' for d, device, how in result.matched])
        if result.ambiguous:
            self.stdout.write(self.style.WARNING(
                f'Matching more than one device at {site} (skipped): {len(result.ambiguous)}'))
            self._list([f"{d.name}: {', '.join(x.name for x in found)}" for d, found in result.ambiguous], True)
        if result.new:
            self.stdout.write(f'Not in NetBox: {len(result.new)}')
            self._list([self._describe(d) for d in result.new])
        if result.module_differences:
            self.stdout.write(self.style.WARNING('Modules NetBox holds with another part number than the project:'))
            self._list([f'{device} {bay}: {have} in NetBox, {part} in the project'
                        for device, bay, have, part in result.module_differences], True)
        if result.firmware_differences:
            self.stdout.write(self.style.WARNING('Firmware versions that differ (NetBox is not changed; the project '
                                                 'is what was configured, not what runs):'))
            self._list([f'{label}: {have} in NetBox, {version} in the project'
                        for label, have, version in result.firmware_differences], True)
        if result.missing_addresses:
            self.stdout.write('Addresses of matched devices that NetBox does not have on them:')
            self._list([f'{name}: {ip} ({interface})' for name, ip, interface in result.missing_addresses])
        if result.gsd_submodules:
            self.stdout.write(f'{result.gsd_submodules} GSD submodule(s) left out: a GSD identifier names an entry '
                              f'of the device description file, not an article number')

    @staticmethod
    def _describe(d):
        parts = [d.name]
        if d.head and (d.head.type_name or d.head.order_number):
            parts.append(' '.join(p for p in (d.head.type_name, d.head.order_number) if p))
        if d.firmware:
            parts.append(d.firmware)
        parts += [str(n.ip) for n in d.ip_nodes]
        if d.modules:
            parts.append(f'{len(d.modules)} module(s)')
        return ', '.join(parts)

    def _write_files(self, target, result):
        target.mkdir(parents=True, exist_ok=True)
        written = []
        for name, columns in AML_IMPORT_FILES:
            rows = result.files[name]
            if not rows:
                # A file an earlier run left in the directory would be imported with the new ones
                (target / name).unlink(missing_ok=True)
                continue
            if not result.firmware_field:
                columns = tuple(c for c in columns if c != 'cf_ot_firmware_version')
            with open(target / name, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=columns)
                writer.writeheader()
                writer.writerows(rows)
            written.append(f'{name} ({len(rows)})')
        if not written:
            self.stdout.write(f'Nothing to import: NetBox has every device and module of the project; no files '
                              f'written to {target}')
            return
        if result.conflicts:
            self.stdout.write(self.style.WARNING(
                f'{len(result.conflicts)} address(es) already exist and are left out of 7-ip-addresses.csv:'))
            self._list([f'{ip}: {where}' for ip, where in result.conflicts], True)
        if result.names_elsewhere:
            self.stdout.write(self.style.WARNING(
                'Device names already used at another site: NetBox\'s import of module bays, modules, interfaces and '
                'IP addresses finds a device by name across all sites and refuses these rows. Rename them in every '
                'file first:'))
            self._list([f'{name} (at {other})' for name, other in result.names_elsewhere], True)
        todo = []
        devices = result.files['3-devices.csv']
        if any(not d['role'] for d in devices):
            todo.append('role in 3-devices.csv (or give --unknown-role)')
        if result.untyped:
            todo.append(f'device_type and manufacturer of {len(result.untyped)} device(s) without an article number '
                        f'(GSD devices, PC stations)')
        types = result.files['1-device-types.csv'] + result.files['2-module-types.csv']
        if any(not t['manufacturer'] for t in types):
            todo.append('manufacturer of the types the file does not name one for')
        self.stdout.write(f"Bulk-import files written to {target}: {', '.join(written)}")
        if todo:
            self.stdout.write(f"Fill in: {'; '.join(todo)} (names as NetBox shows them, not slugs).")
        self.stdout.write('Import them in NetBox in the order of their numbers (each under its own Import page), '
                          'then run this command again: the devices then match.')
