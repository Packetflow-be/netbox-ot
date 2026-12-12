# Changelog

Each release opens with what kind of release it is. Breaking changes are listed under **Breaking Changes**.
Numbers link to the issue or pull request on GitHub; entries without a number predate the public repository.

## Unreleased

### Enhancements

- **Zeek: HART-IP commands** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): requests from ICSNPP's
  `hart_ip_general` (the HART command of a Token Passing PDU, else the message) and `hart_ip_direct_pdu_command`
  (the commands of a Direct PDU), responses and publish messages left out, with a table of the HART universal and
  common-practice commands: *Write Polling Address*, range, damping, unit and tag writes and trims are write,
  fixed current mode, device reset and *Lock Device* control. Until now every HART-IP request had no function and
  no class. Commands ICSNPP has no name for (device-specific ones, common-practice commands above 89) stay
  unclassified, so after a re-import a HART-IP flow into a control zone
  that carries them is an `undecided-into-control` finding. conn.log's `spicy_hart_ip_tcp`/`_udp` are HART-IP.
- **Zeek: DCE-RPC and OPC DA** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): Zeek's `dce_rpc.log`
  is read, and DCE-RPC is a flow protocol of its own (*DCE-RPC (MS-RPC)*, tcp/135) instead of an unidentified
  flow. A call on an OPC DA or OPC common interface, which Zeek logs by IID and opnum, is an OPC DA request with
  its method (`IOPCSyncIO::Write`: write) from the OPC Foundation's IDL. Calls on the dynamic ports the endpoint
  mapper hands out are counted without their port, so a WMI flow lists tcp/135 rather than every ephemeral port.
  A re-import creates the DCE-RPC and OPC DA flows next to the unidentified ones an earlier import made from the
  same traffic; those stay until someone deletes them.
- **Zeek: `--suggest-zone-map` on spoofed traffic** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)):
  reserved addresses (240.0.0.0/4, 0.0.0.0/8) count as public, and networks whose hosts only sent connections
  nobody answered are summed up in one line instead of one draft line each. Identified industrial protocols lead
  each network's services.
- **Split by the zone's level** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): for `--split`, an
  asset without a Purdue level of its own takes its zone's level (a network line of the zone map, summary.json
  `zones`), so the documented example (PLC network at level 1, HMI on an address line at level 2) splits on a first
  import. The level is still not written to the device.
- **Evidence wording** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): more than two port scans
  between two zones become one evidence line; an encrypted OPC UA session says that its service is not visible;
  a scanned host is *target of a port scan from ...* in the import output, the unknown-host report (new column
  `scanned_by`) and the bulk-import descriptions, no longer *serves port scan*.
- **Capture clock warning** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): the import warns when
  flows were first seen before 2000 (a capture device whose clock was never set).

### Fixes

- **Zeek: no industrial services from a scanner's probes** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)):
  a detected scanner's protocol-log request on a port the protocol does not use by default (ICSNPP's HART-IP
  misreading a probe to tcp/135) joins its port scan instead of creating a server service.
- **Split message** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): a zone that keeps hosts without a
  Purdue level after a split is reported with those hosts, no longer as *has no members left*.

## 0.8.0 (2026-11-20)

Minor release with one breaking change, enhancements, fixes and new features: the importer fails closed on
requests it cannot classify, reads IEC 104 and Logix tag services, and counts Modbus, BACnet, DNP3, EtherNet/IP
and PROFINET requests once and from their sender, netbox-ot is tested inside Malcolm's
NetBox and on Malcolm's Zeek, and `ot_demo --capture` adds a site from a real capture. No migrations.

### Breaking Changes

- **Unclassified requests count as possibly changing the controllers** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)):
  after a re-import, flows into a control zone that carry requests the importer could not classify are
  `undecided-into-control` findings until someone decides them, so `ot_check --fail-on error` can fail where it
  passed before. Until now such requests were dropped from the flow's access, and a flow of nothing but them (a
  Schneider engineering station's 123,529 UMAS requests to its PLC in a public capture) raised no finding at all.
  Flows already in NetBox keep their access until the next import.

### Features

- **`ot_demo --capture`**: a demo site imported from a real capture, the network trace of the DFRWS 2023
  Forensic Challenge "The Troubled Elevator" (DFRWS; SAFE Lab, Virginia Commonwealth University; Apache-2.0),
  as Malcolm's Zeek and the importer read it: three stations sending Schneider programming requests to the
  elevator's PLC. The observation files ship in `netbox_ot/data/demo/dfrws-2023-elevator/` with a NOTICE; the
  bench regenerates them. `--capture --delete` removes the site
  ([#69](https://github.com/Packetflow-be/netbox-ot/pull/69)).

### Enhancements

- **Access class *unclassified*** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): a request of an
  industrial protocol whose function is not in the importer's tables (or that `flows.json` itself marks
  `"access": "unclassified"`) gives its flow this class, and the evidence lists who sent such requests. The exposure
  rules fail closed on it: it counts for `undecided-into-control`, ranks with the flows that write, control or
  program on the access map, draws a heavy arrow on the access map and the machine drawing, and shows as a badge in
  the diagram's detail panel. The site overview counts the flows into control zones that carry it. A request
  without a function (a connection setup) or of an IT protocol does not count. The import's report of traffic
  inside a zone counts unclassified requests and their senders too.
- **Zeek: encrypted OPC UA** is no longer invisible: a service message the ICSNPP parser could not read (a
  SignAndEncrypt session) counts as the function *Undecoded message*, which is unclassified.
- **Zeek: IEC 60870-5-104** ([#70](https://github.com/Packetflow-be/netbox-ot/issues/70)): the command logs of
  [spicy-iec104](https://github.com/cert-lv/spicy-iec104), the parser in Malcolm's Zeek image, count as requests
  with their ASDU type (`C_SC_NA_1` single command: control, `C_IC_NA_1` interrogation: read, ...), and conn.log's
  `spicy_iec104` service is IEC 104. Industroyer2's breaker commands now show as control.
- **Zeek: names ICSNPP writes** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): EtherNet/IP
  *Get/Set Attributes Single* (ICSNPP's plural), CIP File object up- and downloads and the Modbus object's
  services; S7comm PLC Control services (*PLC Start / Stop* control, *Activates a PLC module* and *PLC Copy Ram
  to Rom* program); Omron FINS program area protection, file and memory transfers, file copy and rename, data
  link tables, error clearing and the forced access right; PROFINET IO-CM operations (*Read*, *Write*, *Connect*,
  *Release*, *Control*), which had no table.
- **Zeek: Logix tag services** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): ICSNPP logs CIP
  services above 0x31 as `unknown` when it has no table for the class, which includes every ControlLogix tag
  read and write by name. The importer names them from `cip_service_code` (0x4c *Read Tag*, 0x4d *Write Tag*,
  ...); any other is *Service 0x4b, class 0x67* and stays unclassified.

### Fixes

- **Zeek 8 Modbus responses counted as requests**: Zeek 8 writes requests and responses on their own lines
  (`pdu_type` REQ/RESP), and every response, exception responses included, counted as one more request. Only REQ
  lines count now; logs of older Zeek releases (one line per transaction) count as before.
- **BACnet acks and errors counted as requests**: a response on the originator's side (`SIMPLE_ACK` to a
  WriteProperty, `ERROR_PDU` to a ReinitializeDevice, `read-property-multiple-ack` in `bacnet_property.log`) counted
  as a request, sometimes as a write or control. ACK, error, reject and abort PDUs are skipped.
- **Zeek: requests counted twice or in the wrong direction**
  ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67), [#73](https://github.com/Packetflow-be/netbox-ot/pull/73)):
  - an EtherNet/IP request counted once as ENIP *Send RR Data* and once as its CIP service: the encapsulation
    no longer counts on a connection with CIP requests;
  - a DNP3 SELECT or OPERATE counted in `dnp3.log` and again in ICSNPP's `dnp3_control.log`, and an unsolicited
    response counted as a request without a function: each now counts once, and unsolicited responses not at all;
  - BACnet/IP requests sent by the side Zeek calls the responder (47808 <-> 47808, whoever spoke first is the
    originator) were dropped: they count, from their sender;
  - PROFINET IO-CM counted every DCE/RPC packet (responses and fragment acknowledgements included) and read a
    function field that does not exist: only requests count, with `operation_num`, and a device's own Control
    request runs from the device.
- **Zeek: mid-stream sessions** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): a TCP session the
  capture saw only mid-stream (`OTH`) was taken as unanswered, so the PLC's open port and the connection-only
  traffic of a running plant were lost. It counts as answered when the responder sent data.
- **Zeek: conn-only fold across transports** ([#67](https://github.com/Packetflow-be/netbox-ot/issues/67)): a
  `udp/502` connection between two hosts that also talk Modbus TCP was folded into Modbus TCP. The fold now
  needs the same transport.
- **CSV import with a column named by another attribute** ([#72](https://github.com/Packetflow-be/netbox-ot/pull/72)):
  a row with `site.slug` looked its zones and conduits up by the site's name, and one with `device.serial` or
  `device.id` looked the application service up by the device's name, so the row failed. These lookups now follow the
  column's attribute, and on NetBox 4.7.7 resolve it with the user's view permissions, as NetBox's own import forms
  do. Tested on NetBox 4.7.7.

### Documentation

- **The demo plant** ([docs/demo.md](https://github.com/Packetflow-be/netbox-ot/blob/main/docs/demo.md)): what is in
  the public demo and `ot_demo`, drawn level by level (zones and conduits, network and cabling, the machine, the
  controllers and fieldbus, the flows into the line, remote access, monitoring, the capture site), with the
  lifecycle and inventory data, the risk assessments and what is wrong in the plant on purpose
  ([#69](https://github.com/Packetflow-be/netbox-ot/pull/69)).
- **Using netbox-ot with Malcolm**: [docs/malcolm.md](https://github.com/Packetflow-be/netbox-ot/blob/main/docs/malcolm.md)
  covers where Malcolm keeps its Zeek logs and how to import them, installing netbox-ot as one of Malcolm's custom
  plugins, and the current status: Malcolm v26.10.0 and v26.12.0 ship NetBox 4.6.10, so netbox-ot does not load there until
  Malcolm moves to 4.7 ([#69](https://github.com/Packetflow-be/netbox-ot/pull/69)).

### CI

- **Malcolm workflow** ([#69](https://github.com/Packetflow-be/netbox-ot/pull/69)): netbox-ot installed by Malcolm's
  own plugin installer in Malcolm's NetBox image (as released, and built on NetBox 4.7), and a **bench**: five public
  ICS captures, credited in `.github/bench/`, run through Malcolm's Zeek image and imported, with the per-protocol
  counts, unclassified functions, flows and findings compared to recorded results.

## 0.7.2 (2026-11-19)

Patch release: documentation only, so the PyPI page shows it. No code changes, no migrations.

### Documentation

- Screenshots of 0.7.1 from the screenshot run, and a new one of the **machine drawing** in the README and in
  [docs/machine-drawing.md](https://github.com/Packetflow-be/netbox-ot/blob/main/docs/machine-drawing.md)
  ([#65](https://github.com/Packetflow-be/netbox-ot/pull/65)).
- README: risk assessments in the features; netbox-access-paths under *Works with*.
- **netbox-access-paths 0.2.0 joins the tested bundle**: the CI job *NetBox latest-4.7 + companion plugins* now runs
  the full suite beside it; [docs/companions.md](https://github.com/Packetflow-be/netbox-ot/blob/main/docs/companions.md)
  lists what netbox-ot reads from it (the access paths into a machine) and the tested versions.

## 0.7.1 (2026-11-19)

Patch release: the demo plant gets a monitoring proxy and an external NOC. No code changes outside `ot_demo`,
no migrations.

### Enhancements

- **Demo plant: monitoring**: `ot_demo` adds a monitoring proxy (`demo-mon-1`) in its own zone *OT monitoring* on
  its own firewall port, and an external zone *IEC 62443 demo NOC*. The proxy polls the line over SNMP, the line
  sends traps and the gateway's agent its values to the proxy, and the proxy forwards to the NOC over one outbound
  HTTPS flow (conduit *Remote monitoring*); SNMP polling of the control room is left undecided as a finding. Line 1's
  machine drawing shows the monitoring zone with its arrows in and out.

## 0.7.0 (2026-11-19)

Minor release: the machine drawing for the Machinery Regulation technical file
([#58](https://github.com/Packetflow-be/netbox-ot/issues/58)), a demo plant with its own cabled network, and a fix
for the access map's level select. No breaking changes and no migrations.

### Enhancements

- **Machine drawing** ([#58](https://github.com/Packetflow-be/netbox-ot/issues/58)): one drawing per machine for
  the technical file of the Machinery Regulation (EU) 2023/1230 (Annex IV A (c)(d), Annex III 1.7.4.2 (e)(i) and
  1.1.9). *OT > Reports > Machine drawing* for a site, location, tags or a mix, and a *Machine drawing* tab on
  locations. Devices in zone frames by Purdue level, cables routed at right angles with port names, primary
  address with its 1:1 NAT (`IPAddress.nat_inside`), firmware, the cables and flows that leave the machine
  (protocol, ports, verdict, remote access). Tables for devices (with modules and their firmware), cables,
  connections to and from the outside (the firewall rule columns) and, with netbox-access-paths, the access
  paths into the machine. SVG and CSV downloads, print CSS (A3 landscape) with scope, machine version and date,
  REST endpoint `machine-drawing/`. No migration.
- **Demo plant** (`manage.py ot_demo`, [#59](https://github.com/Packetflow-be/netbox-ot/pull/59)): the plant comes
  with its network: a switch per zone inside that zone, the devices cabled to it, location *Line 1* (for the
  machine drawing tab), a VLAN per zone linked to its prefix with the switch ports as access ports in it, and a
  1:1 NAT on the protocol gateway.

### Bug Fixes

- **Access map level select**: with other parameters in the address (a site, a sort) but no level, the
  *Into zones at Purdue level up to* select showed *0 - Process* while the map used the default level (2). It
  now shows the level in use.

### Documentation

- README: link to the public demo at [netbox-ot.packetflow.be](https://netbox-ot.packetflow.be).

## 0.6.0 (2026-11-14)

Minor release: the risk assessment rework ([#46](https://github.com/Packetflow-be/netbox-ot/issues/46)): threat
scenarios for the IEC 62443-3-2 detailed assessment, recorded acceptance of a residual risk above tolerable, the SL-T
an assessment arrives at, and a risk register per site and tenant. Also the last polish from the field review
([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)) and a fix for permissions constrained to a site in the
zone register ([#54](https://github.com/Packetflow-be/netbox-ot/pull/54)). No breaking changes; upgrading from 0.5.x
runs two migrations (`0006_risk_acceptance_sl_target`, optional fields; `0007_risk_scenarios`, a new model).

### Enhancements

- **Threat scenarios** ([#46](https://github.com/Packetflow-be/netbox-ot/issues/46)): a new model (migration
  0007) under a risk assessment, for the IEC 62443-3-2 detailed assessment: threat source, entry flow or conduit,
  target devices, vulnerability, consequence, likelihood and impact before and after countermeasures, and the
  requirement statuses that treat it. The scenario page shows the way in (remote access, write/program access,
  from outside, verdict, expiry); the assessment lists its scenarios, shows the worst one, and counts them in its
  steps. New check `risk-below-scenarios` (warning). List, filters, import, REST API (`risk-scenarios`), GraphQL
  (`ot_risk_scenario`), search.

- **Accepting a residual risk above tolerable** ([#46](https://github.com/Packetflow-be/netbox-ot/issues/46)):
  record who accepted it, when, why and until when (migration 0006, all optional). An acceptance that has not
  ended completes the step, puts the zone or conduit under *Accepted above tolerable* in the risk register and
  turns the `residual-above-tolerable` error into the `risk-accepted` info finding; after its end date the error
  is back. Filter *Above tolerable, accepted*; API `risk_accepted`.
- **SL-T from the assessment**: a risk assessment records the SL-T it arrives at; the *Outcome* panel compares it
  with the zone's or conduit's SL-T and can set it there, and the check `sl-target-differs` (warning) reports a
  zone or conduit whose SL-T differs from its approved assessment. A detailed assessment lists the SL-T as still
  missing until it is recorded.

- **A risk assessment shows what is at risk**
  ([#46](https://github.com/Packetflow-be/netbox-ot/issues/46)). A new panel on the assessment, *What's in
  scope (now)*, lists the ways into its zone (or the flows of its conduit) with the most exposed first (remote
  access, write/control/program access, from outside, the verdict and expiry), the zone's assets with their
  Purdue level, SL-C and end of support, the SL-T/SL-A gap, and the open check findings for the zone or
  conduit and what is in it, grouped per check. Anything created after the assessment date is marked *new*, so
  a reviewer sees what changed since. It is read live and never sets a risk level.
- **Each step of an assessment has a button.** The step an assessment is at now offers the way forward: fill in
  what is missing (the form opens at that field), start the detailed assessment from an initial one (zone,
  tolerable risk, method and the initial likelihood and impact filled in), add countermeasures or update the
  residual risk when it is above tolerable, and approve (status and today's date filled in). "Recorded as" links
  to the other assessment.
- **Risk register** ([#46](https://github.com/Packetflow-be/netbox-ot/issues/46)): a new page under *Risk and
  requirements*, and an *OT risk register* tab on a tenant, listing every zone and conduit with where its risk
  stands, worst first (above tolerable, no approved assessment, review due, within tolerable), with the assessment
  and its step, the three risk levels, next review, ways in (remote access counted) and check findings. Filter by
  tenant and site; printable, CSV export.
- **Checks per tenant**: the checks page and `ot_check --tenant <slug>` check the zones of one tenant, the
  conduits that join them and their flows, across sites.
- **The list's *Step* column counts the other assessments** of the zone or conduit, as the assessment's page
  does: an initial assessment with a detailed one is past the detailed step (also `current_step` in the API).
- **Risk matrix marks centred** ([#48](https://github.com/Packetflow-be/netbox-ot/issues/48)): U, R and T sit
  in the middle of a round mark, and the corner label no longer breaks "Likelihood" mid-word
  ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).
- **Lists open the assessment from the first column.** The risk assessment list and the panels on zones and
  conduits start with an *Assessment* column ("Detailed 2026-10-01") that opens it; the zone or conduit keeps its
  own column. The status badge in the requirement status list opens that status.
- **Stale flows are measured from the site's latest observation**, not from today: a flow is stale when it was
  last seen `stale_after_days` before the newest observation at its site. A plant imported from an old capture
  no longer has every flow stale (17 of 17 in the 4SICS test); a path that did not show up in the latest capture
  still is. Applies to the `stale-flow` check, *Needs attention*, the `stale` filter and the API's `stale`
  ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).
- **A site without zones says where to start.** A site with networked devices but no zones gets the *OT
  overview* tab with a *Where to start* card (import a capture with `--suggest-zone-map`, or add zones by hand,
  then the checks), and its checks list those devices under `asset-without-zone`
  ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).
- **The OT panel on a device page moved to the left column**, where it no longer sits below the rack
  elevations and other plugins' panels, and lists the flows the device itself was seen in (its address in the
  evidence) before its zones' flows ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).
- **Access map**: the tab badge counts the flows the table lists (into the default level or below), zone names
  wrap between words, the evidence stays one line until opened, and the evidence on the flow and industrial
  service pages wraps instead of running off the card ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).

### Bug Fixes

- **Constrained permissions in the zone register**: with a permission constrained to one site, the register (page,
  CSV and `register/` API) listed the devices, VMs and prefixes of a visible zone, the zones and enforcing devices of
  a visible conduit and the flow hops even where the user could not view them, and counted a conduit's flows the
  user could not view. These lists now use `RestrictedPrefetch`. A new test checks every netbox-ot page, report,
  report API and GraphQL query with a site-constrained user; the docs (*Permissions*) say what constraints cover.
- Zeek import: COTP-only connections to an S7 PLC count under S7comm instead of making a second, unidentified
  flow; a service Zeek guessed on a tenth or less of a port's connections (2 "smb" among Telnet on tcp/23) joins
  the unidentified rest; S7 User-Data requests are named by their subfunction (`Read SZL`)
  ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).
- Modbus function 43 (Read Device Identification) and the S7 CPU and block functions (`Read SZL`, list blocks)
  are reads, not "other"; `Set clock` is a write ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).
- A flow from an external zone that carried only unidentified UDP, ICMP or a port scan is no longer marked as
  remote access; its evidence says why ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).
- An unchanged re-import no longer reports a flow as updated (evidence lines of equal count had no fixed order),
  and addresses without a device or prefix are listed once per run instead of one line per host
  ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).
- A device that enforces a conduit (the firewall) is no longer reported by `asset-without-zone`
  ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).
- The zone type *OT (control)* is now labelled *OT*: a level-3 zone without a declared type is OT, not a control
  zone (control zones are level 0-1 or safety, as before) ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).
- The OT overview docs say that adding conduits raises the finding count first, and that one bulk edit sets the
  owner and SL-T of the new conduits ([#35](https://github.com/Packetflow-be/netbox-ot/issues/35)).

### Documentation

- API docs list the `risk-scenarios/` endpoint and the `ot_risk_scenario(_list)` GraphQL queries, and the
  GraphQL example paginates (`pagination: {limit: 50}`, `start` for large sites), as NetBox's
  [API best practices](https://github.com/netboxlabs/netbox-best-practices) ask.
- The installation check uses a v2 API token (`Authorization: Bearer nbt_...`); v1 tokens are deprecated since
  NetBox 4.7.

## 0.5.1 (2026-11-14)

Patch release with the fixes and usability changes from the second field review
([#35](https://github.com/Packetflow-be/netbox-ot/issues/35); pull requests
[#38](https://github.com/Packetflow-be/netbox-ot/pull/38) to [#43](https://github.com/Packetflow-be/netbox-ot/pull/43)):
the Zeek import no longer runs out of memory on a day of plant traffic and helps on a first visit, the OT
overview says what to do next right after an import, risk levels saved through the API are stored, and flows can
no longer join zones of two plants by accident. No migration and no breaking change. Two behaviour changes to
know about: a flow between OT zones of two different sites is refused (DMZ, enterprise and external zones may
still join sites), and the unknown-host import files name devices `unknown-<address>-<site slug>`.

### Enhancements

- **First Zeek import without zones** is no longer a dead end. An import into a site without zones lists the
  networks the conn log holds (per /24: hosts, connections, the services they answer) before it stops, and
  `--suggest-zone-map zones.csv` writes a draft zone map with one line per network no zone holds yet, to edit and
  pass as `--zone-map`. [docs/zeek.md](docs/zeek.md).
- The **OT overview is useful right after an import**. It opens with *Exposure of the controllers*: flows into
  control zones, how many nobody decided on although they write, are remote access or come from outside, and
  external zones. Next to it, *Next steps* lists what to add next in the order that clears the most findings:
  devices, verdicts on the flows into control zones, owner and levels per zone, conduits, then risk assessments
  and requirement statuses. Each step shows how many objects are left and links to them for a bulk edit. Headline
  cards show "—" instead of 0 when nothing is assessed yet, and external zones no longer appear under "No target
  level" or "Without an approved assessment" (the checks have skipped them since 0.5.0). The REST overview has
  `exposure` and `next_steps`. New zone and conduit filters `has_sl_achieved` and `has_accountable`.

- **Unknown-host import files** (`--unknown-import`) keep what the source knew and load for a second plant:
  devices are named `unknown-<address>-<site slug>` (NetBox's interface and IP address import finds a device by
  name across all sites, so a second plant on the same addresses matched the first plant's devices); the
  source's role goes into the description, and into `role` when NetBox has a device role of that name; the
  Purdue level into a new `cf_ot_purdue_level` column; new `--unknown-role` and `--unknown-device-type`
  defaults; addresses the VRF already holds are left out of the IP address file and listed with the advice to
  give each plant its own VRF. The output says the columns take names, not slugs. The unknown-host report has
  `role` and `purdue_level` columns. README: a first import of your own capture, one VRF per plant.

- **Port scans no longer become a wall of ports.** A TCP connection that was answered but carried no data is a
  probe, not traffic. A source that tried 100 or more TCP ports, with data on at most a fifth, is reported as a
  port scan in the import output and in the evidence of the flows between the two zones; what it reached with
  only conn.log to show for it becomes one *port scan* request per destination without ports, while its
  protocol-log requests (S7, Modbus) stay. 4SICS day 2: the visitors' network went from eight flows (one with 55
  ports) to three. The observation format has an optional `scans` summary field. Lists and the access map show
  at most six ports of a flow and the total ("TCP/80, ... (58 ports)"); the flow page shows them all.

- The import **says when the zone map's type differs** from an existing zone's type in NetBox (it keeps
  NetBox's; before, the difference passed silently).

- **Re-imports report moved assets**: when the input puts a device or VM in another zone, the import lists the
  zones it is still in, and the new `--move` drops the old membership (a parent or sub-zone does not count).
- A **split says what will not hold**: hosts of a split part that are not devices in NetBox yet (their levels
  live only in this input), and a split zone left without members, with the prefix it still holds.

### Bug fixes

- An **unscoped prefix was linked into the zones of several sites**: the 4SICS imports into three sites linked
  the same global 10.10.10.0/24 and 192.168.x prefixes to a zone of each. A prefix that already sits in a zone of
  another site is no longer linked; the import says so and suggests scoping it or a VRF per plant.
- The **access map diagram cut off its lowest level** (the controllers) when the drawing was taller than the
  view, and *Fit* did nothing: it only fitted the width. The diagram now fits width and height on first load
  (no smaller than readable), and *Fit* always shows the whole drawing.
- The **Zeek import's memory grew with the logs**: every record of every log was held in memory before it was
  aggregated (1.15 GB for a 55 MB conn.log; day 2 of the 4SICS capture was killed at a 900 MB cap). The logs are
  now read record by record and only the aggregates are kept: the same day 2 adds about 1 MB to NetBox's own
  memory and takes 7 s.

- A **risk assessment saved through the REST API** or a script got no risk level from its likelihood and impact:
  the matrix only filled the level in on the form. The level is now taken from the matrix on every save.
- The **flow form joined zones of two sites** without a word: the zone lists showed every site's zones without
  the site ("Control room" twice). Zone and conduit choices on the flow and risk assessment forms now name their
  site, a *Site* picker narrows the lists (preselected when editing), and a flow between zones of two different
  sites is refused unless one of them is a DMZ, enterprise or external zone. The new check
  `flow-between-sites` (error) finds such flows saved before. The REST API's brief zone and conduit
  representations now include `site`.

## 0.5.0 (2026-11-14)

Minor release: the OT overview per site, an access map that stays readable on a large plant, a risk matrix and
the IEC 62443-3-2 steps on risk assessments, exposure checks that put undecided writes into control zones first,
and importer fixes found on a real ICS capture. No breaking changes; upgrading from 0.4.x runs one migration
(`0005_risk_matrix`, four optional fields). The plugin now ships static files: run `manage.py collectstatic`
after upgrading (NetBox's `upgrade.sh` does).

### New features

- Visual aids on a risk assessment ([#33](https://github.com/Packetflow-be/netbox-ot/pull/33)): a **risk
  matrix** (likelihood by impact) that shows where the unmitigated and the residual risk sit and where the
  tolerable risk ends, and the **steps** of an IEC 62443-3-2 assessment with the one the assessment is at and
  what is still missing. Likelihood and impact are four new optional fields (migration `0005_risk_matrix`, which
  only adds them); with both given the matrix gives the risk level. The matrix is the organisation's own: the
  `risk_matrix` setting replaces the default 5 x 5. The list of risk assessments has a *Step* column and the
  API a read-only `current_step`. Assessments without likelihood and impact stay valid and show their levels
  on a plain scale. [docs/risk-assessments.md](docs/risk-assessments.md).

### Enhancements

- **OT overview**: a tab on every site with zones that shows where the site stands. A radar chart of achieved
  against target security level per foundational requirement (for the site, the weakest zone per foundational
  requirement; or one zone), a table of every
  zone and conduit sorted by how far below target it is, requirement statuses per foundational requirement,
  risk before and after countermeasures with what is still above the tolerable risk, and the number of check
  findings. Printable, drawn on the server without scripts, and also as `GET overview/?site_id=<id>` in the
  API. No migrations ([#31](https://github.com/Packetflow-be/netbox-ot/pull/31)).
- The access map stays readable on a large plant ([#32](https://github.com/Packetflow-be/netbox-ot/pull/32)).
  The diagram is a layered layout: a Purdue level with many zones wraps into several rows, arrows that skip a
  level run between the zones instead of behind them, zones are ordered to keep crossings down, and an arrow
  shows how many flows it carries per verdict. New filters on the page (verdict, zone with its neighbours,
  protocol, connection model, remote access, sub-zones drawn inside their parent zone) apply to the diagram
  and the table and are URL parameters. With the plugin's own script (no library, nothing loaded from
  elsewhere): zoom, drag, highlighting of a zone or an arrow, a panel with its flows, and an SVG download. The
  diagram is still server-rendered SVG, so it prints and works without JavaScript. Zones without flows are
  left out unless asked for, and the page for all sites no longer draws the zones of every site in one
  picture. The plugin now ships static files: run `manage.py collectstatic` after upgrading (NetBox's
  `upgrade.sh` does).
- **Exposure first** ([#34](https://github.com/Packetflow-be/netbox-ot/pull/34)). Two new checks:
  `undecided-into-control` (error) for an undecided flow into a control zone (level 0-1 or safety) that writes,
  controls or programs it, is remote access or comes from a DMZ, enterprise or external zone, and
  `outside-into-control` (warning) for a flow allowed straight from such a zone into a control zone. Both lead
  *Needs attention* on the access map and are flow filters of the same names. Within a verdict the access map
  lists flows that change the controllers from outside first, and the diagram draws an arrow heavy when a flow
  on it writes, controls or programs. The checks for a missing SL-T, accountable person or risk assessment leave
  external zones out: a supplier or the internet is outside the system under consideration.
- `ot_demo --large` creates a second demo plant of 35 zones and about 200 flows on its own site, to try the
  plugin at the size of a real plant ([#32](https://github.com/Packetflow-be/netbox-ot/pull/32)).

### Bug fixes

Found by importing a real ICS lab capture (the public 4SICS captures) with Zeek and the CISA ICSNPP parsers
([#34](https://github.com/Packetflow-be/netbox-ot/pull/34)):

- **Traffic inside a zone is no longer lost without a word.** The import reports the industrial requests
  between assets of the same zone, with the writes and who sent them, and how to put them on the access map.
  `--split` says why a zone was not split.
- **`--split` works on Zeek logs.** The level on an address line of the zone map is that asset's level, and an
  asset without one takes the level its NetBox device or VM already has; before, every asset of a zone got the
  zone's level, so a zone never counted as mixed.
- **A zone's level is no longer written onto its devices.** The level on a network line of the zone map is the
  zone's own (summary.json `zones` takes an optional `purdue_level` for the same); the import sets a device's
  or VM's level only from that asset's own level. Before, an HMI in a level 1 cell became a level 1 device.
- A flow's evidence starts with that flow's own request count. The connection count of the zone pair (every
  protocol between the two zones) is a labelled second line; before, it opened every flow of the pair, so all
  of them showed the same number.
- The OT overview's radar no longer averages security levels over zones (it showed levels like 1.5, which do
  not exist, and hid a weak zone behind strong ones). For the site, each foundational requirement shows the
  weakest zone: the one furthest below its target. The chart names those zones, and the API gives each axis
  its `zone`.
- ICMP in Zeek's conn log no longer turns into TCP ports: Zeek writes an ICMP message's type and code in the
  port fields, which became flows and services on `tcp/3` or `tcp/14`.

### Documentation

- netbox-branching is marked as not recommended alongside netbox-ot: it works, but every release with a
  migration leaves the branches with pending migrations, so they have to be rebuilt after each upgrade.
  `ot_import --dry-run`, a separate site or a test NetBox are the lighter ways to try an import
  ([#34](https://github.com/Packetflow-be/netbox-ot/pull/34)).

- The menu and the panel on device and VM pages are called *OT* in the README and the docs, as in the plugin
  since 0.3.0; the API and installation pages list the system requirement objects of 0.4.0 and the firmware
  version custom field ([#30](https://github.com/Packetflow-be/netbox-ot/pull/30)).

## 0.4.1 (2026-11-12)

Patch release: one enhancement to the demo plant. No migrations.

### Enhancements

- `ot_demo` gives the demo controllers, operator panel, gateway and firewall a firmware version (custom field
  `ot_firmware_version`), so the demo shows the field filled in and one PLC a release behind the other. Setting
  them afterwards through the API fails on a NetBox whose custom validators reject the demo's device names.
- README: the logo sits in the title line ([#27](https://github.com/Packetflow-be/netbox-ot/pull/27)).

## 0.4.0 (2026-11-12)

Minor release: system requirements (IEC 62443-3-3) with their status per zone or conduit, connection models on
flows (OPC UA Reverse Connect, MQTT and other brokers, PubSub) and working in a netbox-branching branch. No
breaking changes; upgrading from 0.3.0 runs three migrations (`0002` to `0004`) that only add tables and fields.

### New features

- Working in a branch of the [netbox-branching](https://github.com/netboxlabs/netbox-branching) plugin (optional,
  separately licensed) ([#9](https://github.com/Packetflow-be/netbox-ot/issues/9)): `--branch NAME` on `ot_demo`,
  `ot_import`, `ot_check` and `ot_rules`; *OT > Settings* (with netbox-branching only) with a default branch for
  `ot_import` and `ot_demo` (`--main` forces main) and a guard that refuses imports into main;
  [docs/branching.md](docs/branching.md). CI runs the suite once more with netbox-branching installed.
- `ot_demo` writes to the change log (under `--user`, default the first superuser), like the importer, so demo
  data made in a branch shows in its diff and is carried over by a merge.
- Migration `0002_plugin_settings` (one table for the settings).
- Connection models on flows ([#11](https://github.com/Packetflow-be/netbox-ot/issues/11)): client/server
  (default), reverse connect (OPC UA Reverse Connect), through a broker (MQTT, Sparkplug B, OPC UA PubSub over a
  broker) with a broker zone and topics, and published without a session (OPC UA PubSub over UDP). The access map
  draws flows without an inbound connection dotted and lists them under *Needs attention*; firewall rules follow
  the connection (reverse connect from the destination zone, a broker as two rules into its zone, new column
  `connection`); register, REST API, GraphQL, filters and CSV import carry the new fields; new check
  `brokered-write-without-topics`; the demo plant has one flow of each new kind. Migration `0003_flow_connection`.
- System requirements (IEC 62443-3-3) and their status per zone or conduit
  ([#6](https://github.com/Packetflow-be/netbox-ot/issues/6)): met, met by a compensating countermeasure, not
  met, not applicable, with countermeasure, evidence, risk assessment, assessed by and on. The plugin ships
  identifiers and foundational requirements only; `ot_requirements` loads them and, with `--csv`, the
  enhancements, levels and wording from the user's own licensed copy. Checks `requirements-without-status` and
  `requirement-not-met-for-sl-a`; a requirements table and CSV in the zone register; REST API, GraphQL;
  [docs/requirements.md](docs/requirements.md). Migration `0004_system_requirements`.
- Importer: observation files take `connection`, `broker` and `topic` per request. From Zeek logs an OPC UA Reverse
  Connect (ReverseHello) is imported the right way round (it pointed out of the PLC's zone), and MQTT
  publish/subscribe through a broker (`mqtt_publish`, `mqtt_subscribe`) becomes flows through the broker from
  publisher to subscriber, with their topics; Sparkplug B commands count as write.

## 0.3.0 (2026-11-12)

Minor release: **the plugin is renamed netbox-ot** (it was netbox-iec62443), because it grows beyond IEC 62443
into an OT asset and lifecycle register. An installation of netbox-iec62443 0.2.0 is taken over in place by the
first migration; see [Upgrading from netbox-iec62443](docs/installation.md#from-netbox-iec62443).

### Breaking Changes

- Package `netbox-ot`, Django app and `PLUGINS` entry `netbox_ot`, URLs `/plugins/ot/` and `/api/plugins/ot/`,
  menu *OT*.
- Commands `ot_import`, `ot_demo`, `ot_check`, `ot_rules` (were `iec62443_*`).
- Custom fields `ot_purdue_level` and `ot_sl_capability` (were `iec62443_*`; renamed with their values).
- Related names on NetBox models (`device.ot_zones`, ...) and the site tab URL `ot-register/`.
- The migrations are squashed into one `0001_initial`; the upgrade path from 0.1.0.dev0 development builds is
  gone (upgrade those to netbox-iec62443 0.2.0 first).

### New features

- Companion plugins: CI runs the suite beside netbox-lifecycle 1.1.11 and netbox-inventory 2.7.1, the tested
  bundle documented in [docs/companions.md](docs/companions.md) ([#15](https://github.com/Packetflow-be/netbox-ot/issues/15)).
- End of support per device when netbox-lifecycle is installed: the earliest end-of-security (else
  end-of-support) date of the device type and its installed modules' types, in the device panel and the zone
  register; checks `end-of-support` (warning) and `end-of-support-ahead` (info) for zones with SL-T 2 or more
  ([#16](https://github.com/Packetflow-be/netbox-ot/issues/16)).
- Custom field *Firmware version* (`ot_firmware_version`) on devices and modules.

### Enhancements

- NetBox refuses to start with both `netbox_iec62443` and `netbox_ot` in `PLUGINS`, with a message that says
  what to do.
- CI upgrades a real netbox-iec62443 0.2.0 installation with the demo plant to this version on every run.
- The takeover also works inside [netbox-branching](https://github.com/netboxlabs/netbox-branching) branches:
  migrating a branch renames its copy of the tables and its own custom field values
  ([#21](https://github.com/Packetflow-be/netbox-ot/pull/21)).

### Documentation

Changes from before the rename, documentation only:

- The README is a summary now, with the full documentation in [docs/](docs/README.md): installation and
  configuration (with a complete netbox-docker recipe and a settings table), data model, access map, checks and
  register, firewall rules, industrial systems, importer, API and commands, development.
- README: compatibility matrix per plugin version, dependencies, where to report bugs and ask questions, a
  demo GIF and the plugin icon (`docs/icon.svg`, CC BY 4.0).
- `SECURITY.md`, `CONTRIBUTING.md` and issue templates.

## 0.2.0 (2026-11-11)

Minor release with one new importer feature. No breaking changes; no new migrations.

### New features

- `iec62443_import --unknown-import DIR` writes the unknown hosts inside a zone as NetBox bulk-import files
  (devices, interfaces, IP addresses), for a first visit where NetBox does not know the plant's devices yet.
  The importer still creates no devices itself: a person names the role and device type first.
  ([#8](https://github.com/Packetflow-be/netbox-iec62443/pull/8))

## 0.1.0 (2026-11-11)

First release, for NetBox 4.7 (4.7.0 and later; 4.8 allowed): all features are new. Anyone who ran a
0.1.0.dev0 development build should read the breaking changes below; a new install is not affected.

### Breaking Changes

Only for installs of a 0.1.0.dev0 development build:

- The old *conduit* model (a directed zone pair with a verdict) becomes the *flow* model, and *conduit* is now
  the IEC 62443-3-2 object that joins zones. Migrations 0004-0007 move the data and delete nothing; see
  [Upgrading from a 0.1.0.dev0 development build](docs/installation.md#from-a-010dev0-development-build) for
  what happens to two-way conduits, free-text protocols and via, and industrial service ports. The data
  migration writes no change-log entries.
  ([#2](https://github.com/Packetflow-be/netbox-iec62443/pull/2))
- The REST endpoint `access-map/` returns `flows` where it returned `conduits`, without the SVG diagram.
  ([#2](https://github.com/Packetflow-be/netbox-iec62443/pull/2))
- A single SL-T number on a zone or conduit becomes the vector with that level for every FR (migrations
  0008-0010). ([#3](https://github.com/Packetflow-be/netbox-iec62443/pull/3))
- Right after `migrate` the plugin extends every permission on flows to conduits and flow hops (not when it has
  constraints) and rebuilds the search index of its models.
  ([#7](https://github.com/Packetflow-be/netbox-iec62443/pull/7))

### Features

- Zone, Conduit, Flow and Flow hop models with UI views, bulk import/edit/delete, filters, search, REST API
  and GraphQL. ([#2](https://github.com/Packetflow-be/netbox-iec62443/pull/2))
  - Zones have a type: OT, safety (SIS), DMZ, enterprise, external/supplier.
  - A conduit is the IEC 62443-3-2 object: it joins two or more zones, has its own SL-T and names the
    devices and VMs that enforce it.
  - A flow is one directed path from a source zone into a destination zone: protocol, ports (`tcp/102`),
    access (read, write, control, program), remote access, the ordered hops it runs through (devices, VMs,
    tunnels), the conduit that carries it, first/last seen and evidence.
  - A flow's verdict (allowed yes/no/unknown) records who decided it (a contact) and when, and can have a
    review date and an expiry date.
- Audit layer: SL-T and SL-A as vectors over the seven foundational requirements on zones and conduits, an
  accountable person (contact) on zones and conduits, sub-zones, and the IEC 62443-3-2 zone attributes wireless
  and temporarily connected devices (safety is a zone type). Risk assessments (initial/detailed, unmitigated,
  residual and tolerable risk, assessed/approved by and on, next review) with UI, API and GraphQL.
  ([#3](https://github.com/Packetflow-be/netbox-iec62443/pull/3))
- Consistency checks (UI page, REST `checks/`, `manage.py iec62443_check` with an exit code for CI) and a
  per-site zone register (site tab, printable, CSV per table, REST `register/`).
  ([#3](https://github.com/Packetflow-be/netbox-iec62443/pull/3))
- Purdue level custom field on devices and virtual machines, and an SL-C custom field on devices and device
  types, created after migrate. A zone's Purdue level is its most critical (lowest) level.
- Access map per site (table and diagram) on flows, as a site tab and as a standalone page: not allowed first,
  then allowed but expired, unknown, allowed. It lists what needs attention: expired access, verdicts due
  for review, flows not seen for `stale_after_days` (default 90), flows outside any conduit.
- IEC 62443 panel on device and VM pages: zones, their flows, conduits the asset enforces, flows through it.
- REST endpoint `access-map/` (the site's access-map flows) for reports and other tools.
- `iec62443_import` management command for observation files in a documented format
  (docs/import-format.md), with `--vrf`, `--outside-zone` and `--split`/`--split-all` (one zone per Purdue
  band).
  - Devices, VMs and prefixes are matched only at the import's site and in its VRF; ambiguous matches are
    skipped and reported. The importer links existing prefixes and never creates them.
    ([#1](https://github.com/Packetflow-be/netbox-iec62443/pull/1))
  - It creates one flow per zone pair and protocol, with the ports, times and access classes from the
    input, and puts a flow in a conduit only when exactly one conduit joins both zones.
  - OT requests are classified as read, write, control or program by an explicit table per protocol
    (Modbus, S7comm, S7comm-plus, EtherNet/IP, DNP3, IEC 104, IEC 61850 MMS, OPC UA, BACnet, Omron FINS),
    or by the flow's own `access` field. Remote access comes from the asset's `remote_access` field.
  - An open port alone creates no industrial service; protocols come from decoded traffic or the asset's
    `services` field. Unexplained open OT ports are listed in the import output.
- The importer reads Zeek logs directly (`--format zeek`, auto-detected): Zeek's own and the CISA ICSNPP
  protocol logs (Modbus, S7comm, S7comm-plus, EtherNet/IP and CIP, DNP3, BACnet, OPC UA, Omron FINS, HART-IP,
  PROFINET CM) and `conn.log`, TSV or JSON, gzipped and rotated files included. Zones come from NetBox (zone
  prefixes and members in the site and VRF) plus an optional `--zone-map` CSV. Flows from an external zone are
  remote access. ([#4](https://github.com/Packetflow-be/netbox-iec62443/pull/4))
- Every import reports the observed hosts that match nothing in NetBox; `--unknown-report` writes them to CSV.
  ([#4](https://github.com/Packetflow-be/netbox-iec62443/pull/4))
- Vendor-neutral firewall rules from the allowed flows (per site or per enforcing device; CSV or JSON): REST
  `firewall-rules/`, `manage.py iec62443_rules`, and a CSV on the site's zone register.
  ([#4](https://github.com/Packetflow-be/netbox-iec62443/pull/4))
- Deleting a zone that still has flows is refused, so verdicts and evidence are never lost.
  ([#1](https://github.com/Packetflow-be/netbox-iec62443/pull/1))
- Industrial services (protocol, role, NetBox application service with the ports, or fieldbus/address) and
  fieldbuses (medium, protocol, zone, gateway), with UI, API, GraphQL and the device panel.
- `manage.py iec62443_demo` creates a populated fictional plant (and `--delete` removes it), so a new user sees
  the access map, register and checks within minutes.
  ([#5](https://github.com/Packetflow-be/netbox-iec62443/pull/5))
- English only; all strings translatable, so the UI follows NetBox's language once translations exist.

### Packaging

- Packaging for PyPI, CI on NetBox 4.7.0, the newest 4.7 release and NetBox's development branch, and
  publishing to PyPI from a version tag. ([#5](https://github.com/Packetflow-be/netbox-iec62443/pull/5))
