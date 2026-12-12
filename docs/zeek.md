# Importing Zeek logs

`manage.py ot_import <dir> --site <slug>` reads a directory of Zeek logs directly, with or without the
[CISA ICSNPP](https://github.com/cisagov/ICSNPP) parsers, as Zeek or Malcolm write them. No converter needed.
The format is detected from the `conn` log; force it with `--format zeek`.

```bash
manage.py ot_import /captures/plant-a --site plant-a --suggest-zone-map zones.csv   # first visit: draft zone map
manage.py ot_import /captures/plant-a --site plant-a --zone-map zones.csv --dry-run
manage.py ot_import /captures/plant-a --site plant-a --zone-map zones.csv --unknown-report unknown.csv
```

Zeek TSV and JSON logs both work, plain or gzipped, rotated files included (`conn.00:00:00-01:00:00.log.gz`).
The logs are read record by record and never held in memory: what the import keeps is what it aggregates
(address pairs, protocols, functions, ports), so a week of plant traffic needs no more memory than an hour of it.

## Where addresses go: the zone map

Zeek knows addresses, not zones. The importer places each address in a zone from what NetBox already has
for the site, in the import's VRF (`--vrf`, default the global table):

1. the primary IPv4 address of a zone's member device or VM;
2. else the most specific prefix linked to a zone (a sub-zone wins over its parent).

Addresses in no zone go to the outside zone (`--outside-zone`, default `Outside`), which is created as an
external zone. For a first import, or for zones NetBox does not have yet (a supplier, an MSP), add a zone map:
a CSV file with `network or address, zone[, purdue_level][, type]` per line. Its lines win over NetBox.

On a first visit you may only know which networks exist. `--suggest-zone-map zones.csv` lists the networks the
conn log holds (per /24: hosts, connections and the services they answer) and writes a draft zone map with one
line per network that no zone holds yet, then stops without importing. Name the zones, give their level and
type, delete what you do not want, and import with `--zone-map zones.csv`. An import into a site without any
zone prints the same list before it stops.

The services list identified industrial protocols first, then the most used others, so the plant's network
stands out from its neighbours. Two kinds of addresses stay out of the draft: the reserved ranges that only
spoofed or broken packets carry (240.0.0.0/4, 0.0.0.0/8, loopback; counted with the public addresses), and
networks whose hosts only sent connections that nobody answered and that no connection reached (the sources of a
spoofed flood). Those are summed up in one line and one comment in the draft; add a line by hand for any that is
a real network. (A public capture with spoofed sources gave a draft of 26,816 networks, 22,556 of them in
240.0.0.0/4, for a plant on a single /24.)

```
Networks in the conn log (per /24):        (the public 4SICS ICS lab capture, day 2)
  10.10.10.0/24        3 host(s)    30350 connection(s), in no zone; serves tcp/102 (30336), s7comm (14)
  192.168.88.0/24     21 host(s)     7599 connection(s), in no zone; serves http (5808), ssl (367), tcp/80 (325), ...
  192.168.89.0/24      2 host(s)        2 connection(s), in no zone
  plus 4 public or reserved address(es): they go to the outside zone unless the zone map names them
```

```
network,zone,purdue_level,type
192.0.2.0/24,MSP,,external
10.10.30.0/24,Servers,3,
10.10.10.10,Cell A PLCs,1,
```

A zone named only in the zone map is created by the import, with the type given (`ot`, `safety`, `dmz`,
`enterprise`, `external`). A zone that already exists keeps the type NetBox has; when the zone map says
otherwise, the import prints both and leaves the decision to you.

A prefix that already sits in a zone of another site is not linked to this site's zone: unscoped prefixes
(10.10.10.0/24 in the global table) would otherwise end up in the zones of every plant that uses the range.
Scope prefixes to their site, or give each plant its own VRF.

The Purdue level means two different things depending on the line:

- on a **network** line it is the **zone's** level (the zone's most critical one). It is not copied onto the
  assets in that network: a cell at level 1 also holds its HMI and engineering station. For `--split` it does
  count for the zone's assets that have no level of their own.
- on an **address** line it is that **asset's** level. It is set on the NetBox device or VM (when its level is
  still empty), and it is what `--split` uses to separate a cell's controllers from its supervisory assets.

An asset without a level in the zone map takes the level NetBox already has for it, so a level you correct
by hand in NetBox counts on the next import.

```
network,zone,purdue_level,type
10.10.10.0/24,Cell A,1,ot
10.10.10.20,Cell A,2,
10.10.10.30,Cell A,2,
```

Here the PLCs and the HMI share zone *Cell A* (level 1); `--split "Cell A"` puts the HMI and the engineering
station at .30 in *Cell A (supervisory)* and the PLCs, which have no level of their own, in *Cell A (control)* by
the zone's level, so their reads and writes to the PLCs become flows. In a zone whose network line has no level,
assets without a level stay in the zone they were split from, and the import lists them.

## What is read

| Log | Protocol | Function from | Counted |
|---|---|---|---|
| `modbus` (Zeek) | Modbus TCP | `func` | `pdu_type` = REQ (Zeek 8 writes responses and exceptions on their own lines); every record without `pdu_type` |
| `modbus_detailed`, `modbus_read_write_multiple_registers`, `modbus_mask_write_register` (ICSNPP) | Modbus TCP | `func` | `request_response` = REQUEST |
| `s7comm` (ICSNPP) | S7comm | `subfunction_name` (a User-Data request: `Read SZL` in the group `CPU Functions`; a PLC Control job: `PLC Start / Stop`), else `function_name` | `is_orig` |
| `s7comm_plus` (ICSNPP) | S7comm-plus | `function_name`, else `opcode_name` | `is_orig` |
| `cip` (ICSNPP) | EtherNet/IP | `cip_service`; for `unknown`, `cip_service_code` and `class_id` (see below) | `direction` = request |
| `enip` (ICSNPP) | EtherNet/IP | `enip_command` | `is_orig`; not a *Send RR Data* or *Send Unit Data* on a connection `cip` has requests for (the CIP request it carries already counts) |
| `dnp3` (Zeek) | DNP3 | `fc_request` | `fc_request` set (an unsolicited response has none) |
| `dnp3_control` (ICSNPP) | DNP3 | `function_code` | `is_orig`, on a connection `dnp3` has no requests for (it details the same SELECT or OPERATE) |
| `bacnet`, `bacnet_property`, `bacnet_device_control` (ICSNPP) | BACnet/IP | `pdu_service` | not an ACK, error, reject or abort PDU, nor a service named `...-ack` or `ERROR: ...`, nor a device-control line with a `result` (the response); from either side (see below) |
| `opcua_binary` (ICSNPP) | OPC UA | `req_identifier_str`, else the message type; *Undecoded message* for a service message the parser could not read (an encrypted session) | every record |
| `omron_fins_general` (ICSNPP) | Omron FINS | `command_code` | `icf_data_type` = Command |
| `hart_ip_general` (ICSNPP) | HART-IP | the HART command of a Token Passing PDU (`token_passing_pdu_command_number`), else the message (`header_message_id`: *Session Initiate*, *Keep Alive*, *Read Audit Log*) | `header_message_type_message_type` = Request; not a *Direct PDU* on a connection `hart_ip_direct_pdu_command` has requests for |
| `hart_ip_direct_pdu_command` (ICSNPP) | HART-IP | `direct_pdu_command_command_number` (one line per command of a Direct PDU) | no response code (the response's line has one) |
| `profinet_io_cm` (ICSNPP) | PROFINET (CM) | `operation_num` (`Connect`, `Write`, ...) | `packet_type` = Request, from `source_h` |
| `iec104_write`, `iec104_read`, `iec104_query`, `iec104_ctrl`, `iec104_param` ([spicy-iec104](https://github.com/cert-lv/spicy-iec104), in Malcolm's Zeek) | IEC 60870-5-104 | `asdu_type` (`C_SC_NA_1`, ...) | every record: one per command, from the side that sent the command |
| `mqtt_publish`, `mqtt_subscribe` (Zeek) | MQTT through a broker | `PUBLISH` and the topic | see below |
| `dce_rpc` (Zeek) | OPC DA for the OPC interfaces, else DCE-RPC | `<interface>::<operation>` (`IOPCSyncIO::Write`, `IWbemServices::ExecQuery`) | every record (one per call); see below |
| `conn` | from Zeek's payload detection (`service`), else none | none | see below |

Every request runs from the connection's originator to its responder (`id.orig_h` -> `id.resp_h`, destination
port `id.resp_p`), except where the sender's side says otherwise: BACnet/IP runs 47808 <-> 47808, so Zeek's
originator is whoever spoke first and both sides send requests (`is_orig` says which); a PROFINET IO device sends
its own *Control* request (ApplicationReady) to the controller (`source_h`); an IEC 104 line whose command the
capture missed shows only the confirmation (`cot` Actcon or ActTerm), which came from the other side. Such
requests run to the originator's port. Functions are classified as read, write, control or program by the table
in `netbox_ot/importers/functions.py`; the names above were checked against the ICSNPP parsers' own test
output. A function the table does not have (Schneider UMAS as Modbus `PROGRAM_UNITY`, an *Undecoded message*)
makes the flow *unclassified*: it counts as possibly changing its destination until someone decides it (see
[Unclassified requests](access-map.md#unclassified-requests)).

**CIP services ICSNPP logs as `unknown`.** Services above 0x31 mean something per object class, and ICSNPP names
only those of the classes in its table. ControlLogix and CompactLogix tag services address the tag by name, so the
request has no class: the importer names them from the code (0x4c *Read Tag*, 0x4d *Write Tag*, 0x4e *Read
Modify Write Tag*, 0x52/0x53 fragmented, 0x55 *Get Instance Attribute List*; also on the Symbol object 0x6b, and
0x4c on the Template object 0x6c is *Read Template*). Any other is *Service 0x4b, class 0x67* (here *Execute PCCC*,
which carries a PLC-5/SLC command of its own) and stays unclassified.

**IEC 60870-5-104.** Plain Zeek and the zkg packages have no IEC 104 parser; Malcolm's Zeek image carries
spicy-iec104, and so does a Zeek with that package installed. Without it, IEC 104 is a `tcp/2404` flow with no
functions.

**HART-IP.** HART commands are classified by the HART universal and common-practice command tables (commands 0
to 89): *Write Polling Address*, the range, damping, unit and tag writes and the trims are write, *Enter/Exit Fixed
Current Mode*, *Perform Device Reset* and *Lock Device* control. ICSNPP logs command 58 (*Write Unit Tag,
Descriptor, Date*) under the name of command 57 and command 83 (*Reset Device Variable Trim*) under that of 82,
so those names count as write. The commands ICSNPP has no name for (`unknown-0x...`: device-specific commands
and the common-practice commands above 89, such as the burst mode settings 103 to 109) and *Send Command to
Sub-Device*, which carries another command, stay unclassified.

**DCE-RPC and OPC DA.** Zeek's `dce_rpc.log` names the interface and operation of every call it knows
(`IWbemServices::ExecQuery`: WMI), and the protocol is DCE-RPC. Zeek has no names for the OPC Foundation's
interfaces and logs them as `unknown-<IID>` and `unknown-<opnum>`; the importer knows the IIDs and method order of
OPC DA 1 to 3 and the OPC common interfaces (`opcda.idl`, `opccomn.idl`), so a call on one of them is an OPC DA
request with its method: `IOPCSyncIO::Write` and the other writes are write, group, item and browse calls read
(they are the client's own subscription, as in OPC UA), callbacks from the server other. A call on a port other
than the endpoint mapper (135, 593) or SMB (139, 445) runs on a dynamic port the endpoint mapper handed out for
it, so it is counted without its port: the flow keeps tcp/135 instead of a list of ephemeral ports, and its
evidence says how many calls ran on dynamic ports. A connection whose `service` names only an authentication
(`ntlm`, `gssapi`, `krb`) next to its protocol counts as that protocol.

**OPC UA Reverse Connect.** When the originator of an OPC UA connection sent a ReverseHello (`RHE`), the server
opened the connection and the client sends the requests over it. Those records then count the other way round:
from the responder (the client) to the originator (the server), with the client's listening port and connection
*reverse connect*. Without this the flow would point out of the PLC's zone and miss the access map.

**MQTT through a broker.** The responder of an MQTT connection is the broker. A topic a client published
(`mqtt_publish`, `from_client` T) that the broker delivered to another client (`from_client` F) or that another
client subscribed to (`mqtt_subscribe`, MQTT wildcards `+` and `#` honoured) becomes a request from the
publisher to the subscriber *through the broker*: connection *brokered*, the broker's address, its port and the
topic. Sparkplug B commands (`spBv1.0/<group>/NCMD|DCMD/...`) count as write; other topics are
unclassified, so the flow counts as one that may change its subscriber. The clients' own connections to the broker remain ordinary flows from `conn.log`. MQTT over TLS
(8883) shows only those connections: there is no topic to see.

From `conn.log`, a connection that no protocol log covers becomes a request with the protocol Zeek identified
from the payload (`rdp`, `ssh`, `ssl`, `modbus`, ...) or, when Zeek identified nothing, `tcp/<port>`: the
port is kept, no protocol is guessed from it. A TCP connection that was never answered (`S0`, `REJ`, ...) is
skipped, and so is one that was answered but carried no data either way (a SYN scan's handshake); one-way UDP
(syslog, SNMP traps) counts. A session the capture saw only mid-stream (`OTH`: a long-lived Modbus or
EtherNet/IP connection on a running plant) counts as answered when the responder sent data. The ports of answered
TCP connections become the responder's open ports.
Multicast and broadcast destinations and IPv6 addresses are skipped.

Two cases are folded so they do not make a misleading flow, per source, destination and port:

- the same two hosts have protocol-log requests on that port, over the same transport: the other connections are
  that protocol's too (COTP connects and S7 acknowledgements to a PLC on tcp/102 that carry no S7 request), and
  count under it instead of becoming a second, unidentified flow next to the S7comm one (a `udp/502` connection
  next to Modbus TCP stays its own flow);
- most connections stayed unidentified and Zeek's payload detection named a service on a tenth of them or
  fewer: the guess is not trusted ("smb" on 2 of 217 Telnet connections on tcp/23), they count as `tcp/<port>`.

**Port scans.** A source that tried 100 or more TCP ports, with data on at most a fifth of them, is a scanner.
The import says so ("Port scan: 192.168.2.88 (Visitors) tried 1015 TCP ports on 17 host(s) in Lab devices"),
the flows between the two zones carry it in their evidence, and what the scanner reached with only `conn.log`
to show for it becomes one *port scan* request per destination without ports, instead of a flow with dozens of
ports. Its requests in a protocol log (an S7 or Modbus read from a scan script) stay as they are: they did
reach the controller. A protocol log's request on a port the protocol does not use by default joins the scan
too: parsers that match on the payload misread some probes (ICSNPP's HART-IP once found *HART-IP servers* on
tcp/135 and on ephemeral UDP ports), and no industrial service is created from them. On the 4SICS day-2 capture
this turns eight flows from the visitors' network, one with 55 ports, into three. A flow lists up to two
scanners by name in its evidence; more become one line with the largest three. A scanned host is reported as
*target of a port scan from ...*, not as a server.

**Encrypted OPC UA.** An OPC UA session with SignAndEncrypt, as recommended, shows its service messages but not
what they ask. They count as *Undecoded message*, which no table classifies, and the flow's evidence says how
many messages were encrypted and that the service is not visible.

**Clocks that were never set.** Packet times before 2000 (a capture device that started at 1970-01-01) are
imported as they are, and the import warns with the number of flows and the earliest time. Shift the capture's
timestamps (`editcap -t <seconds>`) and import again for real first and last seen dates.

A flow from an external zone is marked as remote access, unless all it carried is unidentified UDP, ICMP or a
port scan: a stray packet from the internet is not someone working in the plant. Its evidence then says it was
not marked; set it by hand if someone does work through that path.

## Hosts NetBox does not know

Every import ends with the observed hosts that match no device or VM at the site and in the VRF, hosts inside
a zone first: these are the assets a passive capture found and nobody documented. `--unknown-report FILE.csv`
writes all of them with their zone, first/last seen, number of peers, what they answered (protocol and
port), what they used, their open ports, and the scanners that port-scanned them (`scanned_by`).

`--unknown-import DIR` writes those inside a zone of the plant as NetBox bulk-import files (devices,
interfaces, IP addresses), with `--unknown-role` and `--unknown-device-type` as defaults; see
[importer.md](importer.md#hosts-netbox-does-not-know). Give each plant its own VRF and import with `--vrf`. On a first visit, when NetBox is still empty, this is how the
capture becomes a device list: name what each host is, import the files, and run the import again.
