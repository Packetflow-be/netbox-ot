# Importing assets from an engineering project (AutomationML)

```
manage.py ot_import_aml FILE.aml --site <slug> [--vrf <name or RD>]
    [--unknown-import DIR [--unknown-role NAME]] [--set-firmware [--dry-run]] [--user <name>]
```

The engineering project already lists the controllers, IO stations, drives and switches of a plant, with their
article numbers, firmware and addresses. `ot_import_aml` reads that list from an AutomationML file and compares it
with what NetBox holds for the site. Like `ot_import --unknown-import`, it **creates no devices**: it matches what
NetBox already has and writes NetBox bulk-import files for the rest, for a person to check and import.

Written for and checked against **TIA Portal**'s *Export CAx data* (V17 to V21). Other tools that write the same
AutomationML recommendation should work but have not been tried (see [Other tools](#other-tools)).

## Exporting from TIA Portal

From the TIA Portal V20 help, *Importing and exporting CAx data*:

1. Open the project. CAx export needs TIA Openness, which the TIA Portal setup installs when the *TIA Openness*
   check box is selected.
2. Whole project: menu **Tools > Export CAx data...**. Some devices only: select them in the project tree and
   choose **Export CAx data...** from the shortcut menu. (German user interface: *Werkzeuge > CAx-Daten
   exportieren...*.)
3. In the *CAx Export* dialog, choose a folder and a file name, and **Save**. The file gets the extension `.aml`.

The status shows under *Info > General* in the Inspector window; the log is written to the folder set under
*Settings > General > Data exchange*. The export holds the hardware configuration (devices, modules, subnets,
addresses, I/O address ranges, PROFINET IO and PROFIBUS DP systems) without its parameter assignment. It is a map
of the plant: keep it where you keep the project.

## What it reads

An AutomationML file (IEC 62714) is CAEX XML (IEC 62424). TIA Portal writes CAEX 2.15 and follows the AutomationML
application recommendation *Automation Project Configuration* (AR APC; the public exports we read declare 1.2.0 for
V17, 1.3.0 for V18 and 1.4.0 for V19 to V21). CAEX 3.0 files (with the CAEX namespace) are read the same way. The importer walks the elements by their AR APC
role:

| AR APC role | Attributes read | Becomes |
|---|---|---|
| `Device` | name, `TypeIdentifier`, `Manufacturer` | one NetBox device |
| `DeviceItem` with `DeviceItemType` *CPU* or *HeadModule* | name, `TypeName`, `TypeIdentifier` (`OrderNumber:...`), `FirmwareVersion` | the device's name, device type and firmware |
| other `DeviceItem` with an article number | `TypeName`, `PositionNumber`, `TypeIdentifier`, `FirmwareVersion` | a module in a module bay |
| `Node` under a `CommunicationInterface` | `Type`, `NetworkAddress`, and for Ethernet `SubnetMask`, `ProfinetDeviceName` | an interface (named after the interface's `Label`, e.g. X1) and an IP address |

Choices it makes:

- **Device name**: the name of the CPU or head module (`PLC_1`, `IO_Device_Tank`), which is what TIA Portal shows
  in the network view and what the PROFINET name is made from; not the station TIA Portal names itself
  ("S7-1500/ET200MP station_1"). A device without a CPU or head module, such as a PC station, keeps its station
  name. A name the file holds twice gets its station added.
- **Article numbers** are compared without spaces (TIA Portal writes `6ES7 516-3AN00-0AB0`, data sheets and the
  device type library `6ES7516-3AN00-0AB0`). Racks and rails are not modules; neither are built-in parts (the CPU
  display, ports). A `TypeIdentifier` of `GSD:<file>/...` names an entry in a GSD file, not an article number: a GSD
  device becomes a device without a device type (the GSD file is in its description), and its GSD submodules are
  left out.
- **Manufacturer**: from the `Manufacturer` attribute; TIA Portal writes none, so for a file written by TIA Portal an
  article number counts as a Siemens one. Without either, the type rows are written with the manufacturer empty.
- **Firmware** `V0.0` (what TIA Portal writes for a module without firmware of its own) counts as none.

## Matching

A device in the file matches a NetBox device at `--site` when its name, its station name or its PROFINET name is the
device's name, or when one of its addresses (in `--vrf`, default the global table) is on one of the device's
interfaces. A device that matches more than one NetBox device is listed and skipped. A module matches the module in
the module bay with the same name or position (`Slot 2`, position `2`). The report then lists:

- the matched devices, and how each matched;
- modules whose part number in NetBox differs from the project;
- firmware versions that differ: never changed, since the project says what was configured, not what runs;
- addresses of matched devices that NetBox does not have on them (reported only, no files).

`--set-firmware` records the project's firmware version in the custom field `ot_firmware_version` of the matched
devices and modules that have none yet. Run it with `--dry-run` first.

## The files

`--unknown-import DIR` writes, for what NetBox does not have, the files NetBox's own import pages take, in the order
to import them (a file with nothing to import is not written):

| File | Import page | Holds |
|---|---|---|
| `0-manufacturers.csv` | Manufacturers | manufacturers NetBox lacks |
| `1-device-types.csv` | Device types | types of the CPUs and head modules NetBox has no type for (by part number), named "`TypeName` `part number`" with height 0 U |
| `2-module-types.csv` | Module types | the same for modules |
| `3-devices.csv` | Devices | the devices, with role (`--unknown-role`), type, site, status *active*, firmware and a description (station, PROFINET name, PROFIBUS address, comment) |
| `4-module-bays.csv` | Module bays | the bays the modules need, unless the device type brings them (same name or position) |
| `5-modules.csv` | Modules | the modules, also those missing on matched devices |
| `6-interfaces.csv` | Interfaces | one per communication interface with an IP address, unless the device type brings it |
| `7-ip-addresses.csv` | IP addresses | the addresses with their mask, the first one of each device as its primary |

Fill in what the command says is missing (a role, the device type of GSD devices and PC stations, a manufacturer),
import the files in order, and run `ot_import_aml` again: the devices then match. Then `ot_import` puts them in
their zones from the next capture.

- Addresses NetBox already holds in the VRF, or that the file gives twice, are left out and listed.
- NetBox's import of module bays, modules, interfaces and IP addresses finds a device **by name across all sites**.
  The command warns when a name is already in use at another site; rename those devices in every file first.
- One VRF per plant, as for `ot_import`: two plants on the same addresses need `--vrf`.

## Other tools

The importer reads AR APC, not one vendor's format, but it has only been checked against TIA Portal exports. As
their documentation describes it (December 2026):

- **EPLAN Electric P8** exchanges PLC data in AutomationML AR APC (versions up to 1.4.0) with several PLC tools, and
  with Rockwell Studio 5000 Architect from Studio 5000 V32
  ([EPLAN help](https://eplan.help/en-us/infoportal/content/Plattform/2025/Content/htm/plcgui_k_amlbusdatenaustausch.htm),
  [EPLAN TechTip](https://www.eplan.help/techtipps/en-us/SPS/TechTip-PLC-data-exchange-with-Rockwell-Automation-Studio-5000.pdf)).
- **PLCnext Engineer** (Phoenix Contact) exports *AutomationML APC* under *File > Export*
  ([PLCnext Engineer help](https://engineer.plcnext.help/latest/ImportExport_AutomationML.htm)).
- **Beckhoff TwinCAT 3** exchanges I/O configurations with ECAD tools in AutomationML through the TE1120 XCAD
  Interface ([Beckhoff](https://www.beckhoff.com/te1120)). The TwinCAT project files `_AML/Project.aml` seen in
  public repositories hold the project element only, so there is nothing to import from them.

What decides whether a file works is whether its elements carry the AR APC roles above and the attribute names in
the table. If yours does not import as expected, please open an issue with an anonymised file.
