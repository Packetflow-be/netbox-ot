"""
Zeek adapter: turns a directory of Zeek logs (with or without the CISA ICSNPP parsers, as Zeek or Malcolm write
them) into the plugin's observation format (assets, flows, summary), which build_plan() and apply_plan() then
import like any other source. No database access here: zones come in as a ZoneMap.

  logs      *.log and *.log.gz, Zeek TSV or JSON lines, rotated files included (conn.00:00:00-01:00:00.log.gz).
            The stream name is the file name up to the first dot.
  requests  from the protocol logs listed in STREAMS: one per request (responses are skipped: Zeek's Modbus
            responses and exceptions by pdu_type, BACnet acks and errors by PDU type or service name, PROFINET
            responses by packet type, DNP3 unsolicited responses), from the connection's originator to its
            responder (id.orig_h -> id.resp_h, port id.resp_p), with the function the parser names (Modbus
            function, S7 function, CIP service, DNP3 function code, IEC 104 ASDU type, ...). Where either side
            sends requests on one "connection" (BACnet/IP 47808 <-> 47808, a PROFINET device's own Control request,
            an IEC 104 command from the responder), the sender's side decides the direction. A request that two
            logs record is counted once (SUPPLEMENTS: an ENIP Send RR Data and its CIP service, dnp3.log and
            ICSNPP's dnp3_control.log). A CIP service ICSNPP logs as "unknown" is named from its code: a Logix
            tag service ("Write Tag"), or "Service 0x4b, class 0x67". An OPC UA service message the parser could
            not read (an encrypted session) is the function "Undecoded message". A DCE-RPC call (dce_rpc.log) on
            an OPC DA interface is OPC DA ("IOPCSyncIO::Write"); DCE-RPC and OPC DA calls on a dynamic port the
            endpoint mapper handed out count without that port. A scanner's request on a port the protocol does
            not use by default (a parser misreading a probe) counts as part of its port scan.
  conn.log  connections whose uid has no protocol-log request: the protocol Zeek identified from the payload
            (the "service" field: rdp, ssh, ssl, modbus, ...), or else "tcp/<port>" (not identified; no protocol
            is guessed from the port). TCP attempts that were never answered (S0, REJ, ...) are skipped, and so
            are answered TCP connections that carried no data (probes); one-way UDP counts, and so does a TCP
            session seen only mid-stream (OTH) in which the responder sent data. Answered TCP ports become the
            responder's open ports. Connections on a port where the same two hosts have protocol-log requests
            over the same transport count under that protocol (COTP-only connections next to S7comm); a service
            Zeek guessed on a small minority of a port's connections joins the unidentified rest (see
            _fold_conn_only).
  scans     a source that tried SCAN_PORTS or more TCP ports, at most SCAN_DATA_SHARE of them with data, is
            reported in the summary ("scans", per source and destination zone); what it reached with only
            conn.log to show for it becomes one request "port scan" per destination, without ports.
  assets    every IPv4 address seen that the zone map places in a zone. Others go to the outside zone.
  OPC UA    a connection whose originator sent a ReverseHello (RHE) is a Reverse Connect: the server opened it
            and the client sends the requests, so its records count from the responder (the client) to the
            originator (the server), with connection "reverse-connect" and the client's listening port.
  MQTT      from Zeek's mqtt_publish and mqtt_subscribe logs, per broker (the responder of the MQTT
            connection): every client that published a topic, to every other client the broker delivered it
            to or that subscribed to a matching filter, becomes a request through the broker (connection
            "brokered"), function PUBLISH and the topic. Sparkplug B commands (NCMD, DCMD) count as write.
            The clients' own connections to the broker stay ordinary flows from conn.log.

Multicast and broadcast destinations are skipped, as are IPv6 addresses (the import format is IPv4).
"""
import gzip
import ipaddress
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from ..choices import IndustrialProtocolChoices
from .observations import OPCUA_UNDECODED, protocol_value

# Responses carry no action of their own; counted as requests they would show up with a function no table has
# ("READ_COILS_EXCEPTION", "read-property-multiple-ack") and, now that such requests count as possibly changing
# the destination, make every poll look suspect
BACNET_RESPONSES = {'COMPLEX_ACK', 'SIMPLE_ACK', 'SEGMENT_ACK', 'ERROR_PDU', 'REJECT_PDU', 'ABORT_PDU'}


def _modbus_request(record):
    # Zeek 8 writes one line per PDU, pdu_type REQ or RESP (an exception response is "<FUNC>_EXCEPTION"); older
    # releases one line per transaction, without pdu_type
    return record.get('pdu_type') in (None, 'REQ')


# A request predicate returns this when the request went from the connection's responder to its originator
REVERSED = 'reversed'


def _from_orig(record):
    return True if record.get('is_orig') in ('T', True) else REVERSED


def _bacnet_request(record):
    # bacnet.log names a response by its PDU type; bacnet_property.log only by the service ("read-property-ack",
    # "ERROR: read_property"); bacnet_device_control.log logs it under the request's service, with a result
    if record.get('pdu_type') in BACNET_RESPONSES or record.get('result') is not None:
        return False
    service = str(record.get('pdu_service') or '').strip().lower()
    if service.endswith('-ack') or service.startswith(('error', 'reject', 'abort')):
        return False
    # BACnet/IP runs 47808 <-> 47808: Zeek's originator is whoever spoke first, and both sides send requests
    return _from_orig(record)


def _dnp3_request(record):
    # dnp3.log has one line per request and its reply; an unsolicited response has no request
    return record.get('fc_request') is not None


def _profinet_request(record):
    # A DCE/RPC request (not a response, ping or fragment acknowledgement). An IO device also sends its own
    # requests to the controller (Control: ApplicationReady), over the same "connection" Zeek opened for the first
    if record.get('packet_type') != 'Request':
        return False
    sender = record.get('source_h')
    return REVERSED if sender and sender == record.get('id.resp_h') else True


# IEC 104 causes of transmission that confirm or end a command: the command itself went the other way
IEC104_CONFIRMATIONS = {'actcon', 'deactcon', 'actterm'}


def _iec104_command(record):
    # spicy-iec104 writes one line per command transaction, from the side that sent the line's first ASDU: the
    # command (cot Act, Deact, Req), or only its confirmation when the capture missed the command
    confirmation = str(record.get('cot') or '').rsplit('::', 1)[-1].lower() in IEC104_CONFIRMATIONS
    from_orig = record.get('is_orig') in ('T', True)
    return True if from_orig != confirmation else REVERSED


def _hart_ip_direct_request(record):
    # A command of a Direct PDU request; the response's line carries the response code
    return record.get('direct_pdu_contents_response_response_code') is None


# OPC DA interfaces (OPC Foundation opcda.idl, opccomn.idl): IID -> (name, methods from opnum 3; 0-2 are IUnknown's).
# Zeek's dce_rpc.log names an interface it does not know "unknown-<IID>" and its operations "unknown-<opnum>".
_OPC_SYNC_IO = ('Read', 'Write')
_OPC_ASYNC_IO2 = ('Read', 'Write', 'Refresh2', 'Cancel2', 'SetEnable', 'GetEnable')
_OPC_GROUP_STATE = ('GetState', 'SetState', 'SetName', 'CloneGroup')
_OPC_SERVER_LIST = ('EnumClassesOfCategories', 'GetClassDetails', 'CLSIDFromProgID')
_OPC_ENUM = ('Next', 'Skip', 'Reset', 'Clone')
OPC_DA_INTERFACES = {
    '39c13a4d-011e-11d0-9675-0020afd8adb3': ('IOPCServer', ('AddGroup', 'GetErrorString', 'GetGroupByName',
                                                            'GetStatus', 'RemoveGroup', 'CreateGroupEnumerator')),
    '39c13a4e-011e-11d0-9675-0020afd8adb3': ('IOPCServerPublicGroups', ('GetPublicGroupByName',
                                                                        'RemovePublicGroup')),
    '39c13a4f-011e-11d0-9675-0020afd8adb3': ('IOPCBrowseServerAddressSpace', (
        'QueryOrganization', 'ChangeBrowsePosition', 'BrowseOPCItemIDs', 'GetItemID', 'BrowseAccessPaths')),
    '39c13a50-011e-11d0-9675-0020afd8adb3': ('IOPCGroupStateMgt', _OPC_GROUP_STATE),
    '8e368666-d72e-4f78-87ed-647611c61c9f': ('IOPCGroupStateMgt2', _OPC_GROUP_STATE + ('SetKeepAlive',
                                                                                       'GetKeepAlive')),
    '39c13a51-011e-11d0-9675-0020afd8adb3': ('IOPCPublicGroupStateMgt', ('GetState', 'MoveToPublic')),
    '39c13a52-011e-11d0-9675-0020afd8adb3': ('IOPCSyncIO', _OPC_SYNC_IO),
    '730f5f0f-55b1-4c81-9e18-ff8a0904e1fa': ('IOPCSyncIO2', _OPC_SYNC_IO + ('ReadMaxAge', 'WriteVQT')),
    '39c13a53-011e-11d0-9675-0020afd8adb3': ('IOPCAsyncIO', ('Read', 'Write', 'Refresh', 'Cancel')),
    '39c13a71-011e-11d0-9675-0020afd8adb3': ('IOPCAsyncIO2', _OPC_ASYNC_IO2),
    '0967b97b-36ef-423e-b6f8-6bff1e40d39d': ('IOPCAsyncIO3', _OPC_ASYNC_IO2 + ('ReadMaxAge', 'WriteVQT',
                                                                               'RefreshMaxAge')),
    '39c13a54-011e-11d0-9675-0020afd8adb3': ('IOPCItemMgt', ('AddItems', 'ValidateItems', 'RemoveItems',
                                                             'SetActiveState', 'SetClientHandles', 'SetDatatypes',
                                                             'CreateEnumerator')),
    '39c13a55-011e-11d0-9675-0020afd8adb3': ('IEnumOPCItemAttributes', _OPC_ENUM),
    '39c13a70-011e-11d0-9675-0020afd8adb3': ('IOPCDataCallback', ('OnDataChange', 'OnReadComplete',
                                                                  'OnWriteComplete', 'OnCancelComplete')),
    '39c13a72-011e-11d0-9675-0020afd8adb3': ('IOPCItemProperties', ('QueryAvailableProperties', 'GetItemProperties',
                                                                    'LookupItemIDs')),
    '5946da93-8b39-4ec8-ab3d-aa73df5bc86f': ('IOPCItemDeadbandMgt', ('SetItemDeadband', 'GetItemDeadband',
                                                                     'ClearItemDeadband')),
    '3e22d313-f08b-41a5-86c8-95e95cb49ffc': ('IOPCItemSamplingMgt', (
        'SetItemSamplingRate', 'GetItemSamplingRate', 'ClearItemSamplingRate', 'SetItemBufferEnable',
        'GetItemBufferEnable')),
    '39227004-a18f-4b57-8b0a-5235670f4468': ('IOPCBrowse', ('GetProperties', 'Browse')),
    '85c0b427-2893-4cbc-bd78-e5fc5146f08f': ('IOPCItemIO', ('Read', 'WriteVQT')),
    'f31dfde1-07b6-11d2-b2d8-0060083ba1fb': ('IOPCShutdown', ('ShutdownRequest',)),
    'f31dfde2-07b6-11d2-b2d8-0060083ba1fb': ('IOPCCommon', ('SetLocaleID', 'GetLocaleID', 'QueryAvailableLocaleIDs',
                                                            'GetErrorString', 'SetClientName')),
    '13486d50-4821-11d2-a494-3cb306c10000': ('IOPCServerList', _OPC_SERVER_LIST),
    '9dd0b56c-ad9e-43ee-8305-487f3188bf7a': ('IOPCServerList2', _OPC_SERVER_LIST),
    '55c382c8-21c7-4e88-96c1-becfb1e3f483': ('IOPCEnumGUID', _OPC_ENUM),
}
_OPC_DA_BY_NAME = {name: methods for name, methods in OPC_DA_INTERFACES.values()}
# Ports DCE-RPC listens on by itself: the endpoint mapper (135, 593 over HTTP) and SMB named pipes (139, 445).
# Any other port of a DCE-RPC call (DCOM included) is one the endpoint mapper handed out for the call.
DCE_RPC_PORTS = {135, 139, 445, 593}
DCE_RPC_PROTOCOLS = ('dce_rpc', 'opcda')


def _opc_da_call(record):
    """(interface, method) of an OPC DA call in dce_rpc.log, or None for another interface."""
    endpoint = str(record.get('endpoint') or '')
    uuid = endpoint[len('unknown-'):].lower() if endpoint.startswith('unknown-') else None
    if uuid in OPC_DA_INTERFACES:
        name, methods = OPC_DA_INTERFACES[uuid]
    elif endpoint in _OPC_DA_BY_NAME:  # a Zeek whose uuid_endpoint_map was extended with the OPC interfaces
        name, methods = endpoint, _OPC_DA_BY_NAME[endpoint]
    else:
        return None
    operation = str(record.get('operation') or '')
    opnum = operation[len('unknown-'):] if operation.startswith('unknown-') else None
    if opnum is not None and opnum.isdigit():
        index = int(opnum) - 3
        operation = methods[index] if 0 <= index < len(methods) else f'opnum {opnum}'
    return name, operation


def _dce_rpc_protocol(record):
    return 'opcda' if _opc_da_call(record) else 'dce_rpc'


def _dce_rpc_function(record):
    """'IOPCSyncIO::Write' for an OPC DA call, 'IWbemServices::ExecQuery' for any other."""
    call = _opc_da_call(record)
    endpoint, operation = call or (record.get('endpoint'), record.get('operation'))
    return '::'.join(str(part) for part in (endpoint, operation) if part not in UNSET)


# Protocol logs: stream -> (protocol name for the importer, or a function of the record that returns it,
# function fields in order of preference,
# how to tell a request: (field, values), a function of the record (True, False or REVERSED), or None when every
# record is a request)
STREAMS = {
    'modbus': ('modbus', ('func',), _modbus_request),
    'modbus_detailed': ('modbus', ('func',), ('request_response', ('REQUEST',))),
    'modbus_read_write_multiple_registers': ('modbus', ('func',), ('request_response', ('REQUEST',))),
    'modbus_mask_write_register': ('modbus', ('func',), ('request_response', ('REQUEST',))),
    # A User-Data request names its group in function_name ("CPU Functions") and what it does in subfunction_name
    # ("Read SZL"); a Job request has only function_name ("Read Variable"), a PLC Control job its service in
    # subfunction_name ("PLC Start / Stop")
    's7comm': ('s7comm', ('subfunction_name', 'function_name', 'rosctr_name'), ('is_orig', ('T', True))),
    's7comm_plus': ('s7comm-plus', ('function_name', 'opcode_name'), ('is_orig', ('T', True))),
    'cip': ('cip', ('cip_service',), ('direction', ('request',))),
    'enip': ('enip', ('enip_command',), ('is_orig', ('T', True))),
    'dnp3': ('dnp3', ('fc_request',), _dnp3_request),
    'dnp3_control': ('dnp3', ('function_code',), ('is_orig', ('T', True))),
    'bacnet': ('bacnet', ('pdu_service',), _bacnet_request),
    'bacnet_property': ('bacnet', ('pdu_service',), _bacnet_request),
    'bacnet_device_control': ('bacnet', ('pdu_service',), _bacnet_request),
    'opcua_binary': ('opcua', ('req_identifier_str',), None),
    'omron_fins_general': ('fins', ('command_code',), ('icf_data_type', ('Command (0)',))),
    # ICSNPP hart-ip: hart_ip_general has one line per message, its Token Passing PDU command (a HART command
    # passed through to the device) or else the message itself (Session Initiate, Keep Alive, Read Audit Log); the
    # commands of a Direct PDU are lines of hart_ip_direct_pdu_command, without a response code in a request
    'hart_ip_direct_pdu_command': ('hart-ip', ('direct_pdu_command_command_number',), _hart_ip_direct_request),
    'hart_ip_general': ('hart-ip', ('token_passing_pdu_command_number', 'header_message_id'),
                        ('header_message_type_message_type', ('Request',))),
    'profinet_io_cm': ('profinet', ('operation_num', 'operation_type'), _profinet_request),
    # cert-lv/spicy-iec104 (in Malcolm's Zeek): commands by ASDU type (C_SC_NA_1); iec104_telemetry holds the
    # outstation's reports, not requests
    'iec104_write': ('iec104', ('asdu_type',), _iec104_command),
    'iec104_read': ('iec104', ('asdu_type',), _iec104_command),
    'iec104_query': ('iec104', ('asdu_type',), _iec104_command),
    'iec104_ctrl': ('iec104', ('asdu_type',), _iec104_command),
    'iec104_param': ('iec104', ('asdu_type',), _iec104_command),
    # Zeek's dce_rpc.log: one line per call, the interface (endpoint) and its operation; an OPC DA interface is OPC DA
    'dce_rpc': (_dce_rpc_protocol, ('endpoint', 'operation'), None),
}
# Streams that log a request another stream already logged, on the same connection: stream -> (that stream,
# functions that repeat it, or None for all). An ENIP Send RR Data or Send Unit Data carries the CIP request that
# cip.log names; ICSNPP's dnp3_control.log details a SELECT or OPERATE that dnp3.log already has; a HART-IP Direct
# PDU carries the commands hart_ip_direct_pdu_command.log lists.
SUPPLEMENTS = {
    'enip': ('cip', {'Send RR Data', 'Send Unit Data'}),
    'dnp3_control': ('dnp3', None),
    'hart_ip_general': ('hart_ip_direct_pdu_command', {'Direct PDU'}),
}
# ControlLogix and CompactLogix tag services: class-specific CIP service codes that ICSNPP logs as "unknown" when
# the request path names a tag symbolically (no class) or the Symbol object (0x6b); 0x4c on the Template object
# (0x6c) reads a structure's definition
LOGIX_SERVICES = {
    (None, '0x4c'): 'Read Tag', (None, '0x4d'): 'Write Tag', (None, '0x4e'): 'Read Modify Write Tag',
    (None, '0x52'): 'Read Tag Fragmented', (None, '0x53'): 'Write Tag Fragmented',
    (None, '0x55'): 'Get Instance Attribute List',
    ('0x6c', '0x4c'): 'Read Template',
}
# conn.log states of a TCP connection that was answered
ANSWERED = {'SF', 'S1', 'S2', 'S3', 'RSTO', 'RSTR'}
UNSET = ('-', '(empty)', '', None)
# A source that tried this many TCP ports, of which at most SCAN_DATA_SHARE carried data, is scanning
SCAN_PORTS = 100
SCAN_DATA_SHARE = 0.2
# Zeek's payload guess on at most this share of a port's connections between two hosts, where the rest stays
# unidentified, is not trusted (2 "http" among 100 Telnet connections on tcp/23)
GUESS_SHARE = 0.1


def _probe(record):
    """
    A TCP connection that was answered but carried no data either way: a SYN scan's "SYN, SYN-ACK, RST" or a
    connect scan's handshake. It shows an open port, not traffic. From Zeek's history (D and d are data) or, without
    it, from the byte counts; when neither is there it counts as traffic.
    """
    history = record.get('history')
    if history:
        return 'D' not in history and 'd' not in history
    sent, received = record.get('orig_bytes'), record.get('resp_bytes')
    if sent is None and received is None:
        return False
    try:
        return int(sent or 0) == 0 and int(received or 0) == 0
    except (TypeError, ValueError):
        return False


def _open(path):
    return gzip.open(path, 'rt', encoding='utf-8', errors='replace') if path.suffix == '.gz' else \
        path.open(encoding='utf-8', errors='replace')


def _flatten(record, prefix=''):
    flat = {}
    for key, value in record.items():
        if isinstance(value, dict):
            flat.update(_flatten(value, f'{prefix}{key}.'))
        else:
            flat[f'{prefix}{key}'] = value
    return flat


def read_log(path):
    """Records of one Zeek log file (TSV or JSON lines) as flat dicts; unset values are None."""
    with _open(Path(path)) as f:
        fields, separator = None, '\t'
        for line in f:
            line = line.rstrip('\n')
            if not line:
                continue
            if line.startswith('{'):
                try:
                    yield {k: (None if v in UNSET else v) for k, v in _flatten(json.loads(line)).items()}
                except ValueError:
                    continue
            elif line.startswith('#separator'):
                separator = line.split(' ', 1)[1].encode().decode('unicode_escape')
            elif line.startswith('#fields'):
                fields = line.split(separator)[1:]
            elif line.startswith('#'):
                continue
            elif fields:
                values = line.split(separator)
                yield {k: (None if v in UNSET else v) for k, v in zip(fields, values)}


class LogStream:
    """
    The records of one stream (conn, modbus, ...) across its files, read from disk each time it is iterated: a week
    of plant traffic never sits in memory, only what the import aggregates from it. `count` is the number of
    records the last complete pass read (None before one).
    """

    def __init__(self, paths):
        self.paths = list(paths)
        self.count = None

    def __iter__(self):
        count = 0
        for path in self.paths:
            for record in read_log(path):
                count += 1
                yield record
        self.count = count


def read_logs(directory):
    """{stream: LogStream} for the Zeek logs in `directory`; nothing is read until a stream is iterated."""
    paths = defaultdict(list)
    for path in sorted(Path(directory).iterdir()):
        if path.is_file() and (path.name.endswith('.log') or path.name.endswith('.log.gz')):
            paths[path.name.split('.')[0]].append(path)
    return {stream: LogStream(files) for stream, files in paths.items()}


def is_zeek_directory(directory):
    return any(Path(directory).glob('conn.*log*')) or any(Path(directory).glob('conn.log'))


def _ts(value):
    """Zeek time (epoch seconds or ISO 8601) as an aware datetime, or None."""
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    except (TypeError, ValueError):
        try:
            parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return None


def _ipv4(value):
    try:
        ip = ipaddress.ip_address(value)
    except (TypeError, ValueError):
        return None
    return ip if ip.version == 4 else None


OPCUA_MESSAGES = {'HEL': 'Hello', 'ACK': 'Acknowledge', 'OPN': 'OpenSecureChannel', 'CLO': 'CloseSecureChannel',
                  'RHE': 'ReverseHello'}


def _is_request(record, request):
    if callable(request):
        return request(record)
    field, values = request
    return record.get(field) in values


def _cip_service(record):
    """
    A CIP service ICSNPP could not name ("unknown": a class-specific code on a class it has no table for): a Logix
    tag service by its code, or else "Service 0x4b, class 0x67", which no table classifies.
    """
    code = str(record.get('cip_service_code') or '').lower()
    class_id = str(record['class_id']).lower() if record.get('class_id') is not None else None
    name = LOGIX_SERVICES.get((None if class_id == '0x6b' else class_id, code))
    if name:
        return name
    return f'Service {code}' + (f', class {class_id}' if class_id else '') if code else ''


def _answered(record):
    """
    A TCP connection that was answered. A capture that starts on a running plant sees long-lived sessions only
    mid-stream (OTH: no handshake seen); one where the responder sent data was answered too.
    """
    state = record.get('conn_state')
    if state in ANSWERED:
        return True
    if state != 'OTH':
        return False
    history = record.get('history')
    if history:
        return 'd' in history
    try:
        return int(record.get('resp_bytes') or 0) > 0
    except (TypeError, ValueError):
        return False


def _function(record, fields):
    """The first function field that is set; 'Run (0x0401)' becomes 'Run', 'IEC104::C_SC_NA_1' 'C_SC_NA_1'."""
    if 'cip_service' in fields and str(record.get('cip_service') or '').lower() == 'unknown':
        return _cip_service(record)
    if 'endpoint' in fields:
        return _dce_rpc_function(record)
    if record.get('msg_type') in OPCUA_MESSAGES and not record.get('req_identifier_str'):
        return OPCUA_MESSAGES[record['msg_type']]
    if record.get('msg_type') == 'MSG' and not (record.get('req_identifier_str') or record.get('res_identifier_str')):
        # A service message whose body the parser could not read: a session with SignAndEncrypt. What the client
        # asks stays unknown, so it is a request with a function no table classifies
        return OPCUA_UNDECODED
    for name in fields:
        value = record.get(name)
        if value not in UNSET:
            value = str(value)
            for prefix in ('Request: ', 'Response: '):
                value = value[len(prefix):] if value.startswith(prefix) else value
            value = value.rsplit('::', 1)[-1]  # a Zeek enum logged with its module
            return value.split(' (0x')[0].strip() if ' (0x' in value else value
    return ''


class ZoneMap:
    """
    Which zone an address belongs to: an exact address (a zone member's primary IP) first, then the most
    specific network. `networks` and `addresses` are {network or address: zone name}; `levels` and `types` are
    optional {zone name: Purdue level / zone type} for zones the import may create; `address_levels` is
    {address: Purdue level} of single assets. A zone's level is never copied onto its assets: a cell at level 1
    also holds HMIs and engineering stations, and only a per-address level says which is which.
    """

    def __init__(self, networks=None, addresses=None, levels=None, types=None, address_levels=None):
        self.networks = sorted(((ipaddress.ip_network(n), z) for n, z in (networks or {}).items()),
                               key=lambda item: -item[0].prefixlen)
        self.addresses = {ipaddress.ip_address(a): z for a, z in (addresses or {}).items()}
        self.levels = levels or {}
        self.types = types or {}
        self.address_levels = {str(ipaddress.ip_address(a)): v for a, v in (address_levels or {}).items()}

    def zone_of(self, ip):
        ip = ipaddress.ip_address(ip)
        if ip in self.addresses:
            return self.addresses[ip]
        for network, zone in self.networks:
            if ip in network:
                return zone
        return None

    def is_broadcast(self, ip):
        ip = ipaddress.ip_address(ip)
        return any(ip == network.broadcast_address and network.prefixlen < 31 for network, _zone in self.networks)

    @classmethod
    def from_csv(cls, path, base=None):
        """
        A zone map file: network or address, zone name, optional Purdue level, optional zone type. The level of an
        address line is that asset's level; the level of a network line is the zone's level.
        """
        import csv
        networks = dict(base.networks_dict()) if base else {}
        addresses = dict(base.addresses_dict()) if base else {}
        levels = dict(base.levels) if base else {}
        types = dict(base.types) if base else {}
        address_levels = dict(base.address_levels) if base else {}
        with open(path, newline='', encoding='utf-8') as f:
            for i, row in enumerate(csv.reader(f), start=1):
                if not row or row[0].strip().startswith('#') or row[0].strip().lower() in ('network', 'cidr'):
                    continue
                if len(row) < 2 or not row[1].strip():
                    raise ValueError(f'{path} line {i}: expected "network,zone[,purdue_level][,type]"')
                target, zone = row[0].strip(), row[1].strip()
                level = row[2].strip() if len(row) > 2 else ''
                if level:
                    try:
                        float(level)
                    except ValueError:
                        raise ValueError(f'{path} line {i}: Purdue level {level!r} is not a number')
                try:
                    if '/' in target:
                        networks[str(ipaddress.ip_network(target, strict=False))] = zone
                        if level:
                            levels[zone] = level
                    else:
                        address = str(ipaddress.ip_address(target))
                        addresses[address] = zone
                        if level:
                            address_levels[address] = level
                except ValueError:
                    raise ValueError(f'{path} line {i}: {target!r} is not an address or network')
                if len(row) > 3 and row[3].strip():
                    types[zone] = row[3].strip()
        return cls(networks, addresses, levels, types, address_levels)

    def networks_dict(self):
        return {str(n): z for n, z in self.networks}

    def addresses_dict(self):
        return {str(a): z for a, z in self.addresses.items()}


def to_observations(logs, zone_map, captures=None):
    """
    Zeek logs ({stream: records}, read_logs() or lists) to the observation format: (assets, flows, summary).
    `zone_map` places addresses in zones; `captures` names the capture(s) in the evidence.

    Memory grows with what is aggregated (address pairs, protocols, functions, ports), not with the number of
    records: every stream is read once, record by record (opcua_binary twice), and conn.log last, keeping only the
    uids of the connections a protocol log already covers.
    """
    requests = defaultdict(lambda: {'count': 0, 'first': None, 'last': None})
    covered = set()  # connection uids that have protocol-log requests
    open_ports = defaultdict(set)
    seen = set()
    span = [None, None]  # first and last time seen in any log

    def saw_time(t):
        span[0] = min(span[0], t) if span[0] else t
        span[1] = max(span[1], t) if span[1] else t

    def keep(src, dst):
        return src and dst and not dst.is_multicast and dst != ipaddress.IPv4Address('255.255.255.255') \
            and not zone_map.is_broadcast(dst)

    def add(src, dst, proto, port, transport, func, ts, connection='', broker='', topic='', access='', count=1,
            last=None):
        key = (str(src), str(dst), proto, port, transport, func, connection, str(broker or ''), topic, access)
        entry = requests[key]
        entry['count'] += count
        for t in (ts, last):
            if t:
                entry['first'] = min(entry['first'], t) if entry['first'] else t
                entry['last'] = max(entry['last'], t) if entry['last'] else t
                saw_time(t)
        seen.update(str(ip) for ip in (src, dst, broker) if ip)
        return key

    # OPC UA connections opened by the server (Reverse Connect): it sends a ReverseHello first
    reverse_uids = {r['uid'] for r in logs.get('opcua_binary', []) if r.get('msg_type') == 'RHE' and r.get('uid')}

    stream_uids = {primary: set() for primary, _funcs in SUPPLEMENTS.values()}
    for stream, (protocol, func_fields, request) in STREAMS.items():
        primary, repeated = SUPPLEMENTS.get(stream, (None, None))
        for record in logs.get(stream, []):
            verdict = True if request is None else _is_request(record, request)
            if not verdict:
                continue
            proto = protocol(record) if callable(protocol) else protocol
            func = _function(record, func_fields)
            uid = record.get('uid')
            if primary and uid in stream_uids[primary] and (repeated is None or func in repeated):
                continue
            src, dst = _ipv4(record.get('id.orig_h')), _ipv4(record.get('id.resp_h'))
            if not keep(src, dst):
                continue
            port = record.get('id.resp_p')
            connection = ''
            if verdict == REVERSED:
                # The responder sent it, to the originator's port
                src, dst, port = dst, src, record.get('id.orig_p')
                if not keep(src, dst):
                    continue
            if uid in reverse_uids:
                # The responder is the client: it listens on id.resp_p and sends the requests to the server
                src, dst, connection = dst, src, 'reverse-connect'
            port = int(port) if port and str(port).isdigit() else None
            if proto in DCE_RPC_PROTOCOLS and port not in DCE_RPC_PORTS:
                port = None  # a dynamic port the endpoint mapper handed out: not one to keep open
            add(src, dst, proto, port, record.get('proto'), func, _ts(record.get('ts')), connection=connection)
            if uid:
                covered.add(uid)
                if stream in stream_uids:
                    stream_uids[stream].add(uid)
    del stream_uids

    for publisher, subscriber, broker, port, topic, (count, first, last) in _mqtt_through_brokers(logs):
        if keep(publisher, subscriber) and keep(subscriber, broker):
            add(publisher, subscriber, 'mqtt', port, 'tcp', 'PUBLISH', first, connection='brokered', broker=broker,
                topic=topic, access='write' if _sparkplug_command(topic) else '', count=count, last=last)

    zone_pairs = defaultdict(int)
    from_conn = set()  # request keys made from conn.log alone (no protocol-log request)
    logged_transports = defaultdict(set)  # (src, dst, port) -> transports of connections with protocol-log requests
    tried = defaultdict(set)  # source -> {(destination, port)} of every TCP attempt, answered or not
    carried = defaultdict(set)  # source -> {(destination, port)} of TCP connections that carried data
    for record in logs.get('conn', []):
        src, dst = _ipv4(record.get('id.orig_h')), _ipv4(record.get('id.resp_h'))
        if not keep(src, dst):
            continue
        transport = record.get('proto')
        port = record.get('id.resp_p')
        # Only TCP and UDP have ports: Zeek writes an ICMP message's type and code in the port fields
        port = int(port) if transport in ('tcp', 'udp') and port and str(port).isdigit() else None
        if transport == 'tcp' and port:
            tried[src].add((dst, port))
        if transport == 'tcp' and not _answered(record):
            continue
        ts = _ts(record.get('ts'))
        if ts:
            saw_time(ts)
        if transport == 'tcp' and port:
            open_ports[str(dst)].add(port)
            if _probe(record):
                continue
            carried[src].add((dst, port))
        zone_pairs[(zone_map.zone_of(src), zone_map.zone_of(dst))] += 1
        if record.get('uid') in covered:
            if port:
                logged_transports[(str(src), str(dst), port)].add(transport)
            continue
        proto = _conn_service(record) or (f'{transport}/{port}' if port else transport or 'ip')
        if proto in DCE_RPC_PROTOCOLS and port not in DCE_RPC_PORTS:
            port = None
        from_conn.add(add(src, dst, proto, port, transport if transport in ('tcp', 'udp') else None, '', ts))

    from_conn = _fold_conn_only(requests, from_conn, logged_transports)

    # A scanner's connections are reconnaissance, not plant traffic: what it reached with only conn.log to show for
    # it (nmap's version probes carry data too) becomes one request per destination without a port, so the flow
    # says the path exists without a wall of ports. Its protocol-log requests (S7 or Modbus reads) stay as they are.
    # A protocol parser that matches on the payload also misreads some of a scanner's probes (ICSNPP's HART-IP on
    # tcp/135): a scanner's protocol-log requests on a port the protocol does not use by default join its scan too.
    scans = _scans(tried, carried, zone_map)
    scanners = {scan['ip'] for scan in scans}
    probes = {key for key in requests if key not in from_conn and key[0] in scanners and _off_default_port(key)}
    for key in sorted(from_conn | probes, key=str):  # sets: sorted, so every run builds the same flows
        if key[0] in scanners:
            entry = requests.pop(key)
            add(ipaddress.IPv4Address(key[0]), ipaddress.IPv4Address(key[1]), 'port scan', None, None, '',
                entry['first'], count=entry['count'], last=entry['last'])

    assets = []
    for ip in sorted(seen, key=ipaddress.ip_address):
        zone = zone_map.zone_of(ip)
        if zone:
            asset = {'ip': ip, 'zone': zone}
            # Only an address's own level: the zone's level goes to the zone (summary "zones"), not its assets
            if zone_map.address_levels.get(ip) not in (None, ''):
                asset['purdue_level'] = zone_map.address_levels[ip]
            if open_ports.get(ip):
                asset['open_ports'] = sorted(open_ports[ip])
            assets.append(asset)
    flows = []
    for (src, dst, proto, port, transport, func, connection, broker, topic, access), entry in requests.items():
        flow = {'src': src, 'dst': dst, 'proto': proto, 'count': entry['count']}
        if func:
            flow['func'] = func
        if connection:
            flow['connection'] = connection
        if broker:
            flow['broker'] = broker
        if topic:
            flow['topic'] = topic
        if access:
            flow['access'] = access
        if port:
            flow['port'] = port
            if transport in ('tcp', 'udp'):
                flow['transport'] = transport
        if entry['first']:
            flow['first_seen'] = entry['first'].isoformat()
            flow['last_seen'] = entry['last'].isoformat()
        flows.append(flow)
    summary = {
        'captures': list(captures or []),
        'scans': scans,
        'zone_pairs': [{'from': a or '', 'to': b or '', 'count': n} for (a, b), n in zone_pairs.items() if a != b],
        'zones': [
            {'name': z, **({'type': zone_map.types[z]} if z in zone_map.types else {}),
             **({'purdue_level': zone_map.levels[z]} if zone_map.levels.get(z) not in (None, '') else {})}
            for z in sorted(set(zone_map.types) | {z for z, v in zone_map.levels.items() if v not in (None, '')})
        ],
    }
    if span[0]:
        start, end = span
        summary.update(start=start.isoformat(), end=end.isoformat(),
                       hours=round((end - start).total_seconds() / 3600, 1))
    return assets, flows, summary


def _off_default_port(key):
    """A request of an industrial protocol on a port that is not one of the protocol's usual ports."""
    protocol, port = protocol_value(key[2]), key[3]
    ports = IndustrialProtocolChoices.DEFAULT_PORTS.get(protocol)
    return bool(port and ports and port not in ports and key[6] == '')


# Names in conn.log's service field that are an authentication inside another protocol, not the protocol itself
AUTHENTICATION_SERVICES = {'ntlm', 'gssapi', 'krb', 'krb_tcp'}


def _conn_service(record):
    """
    The protocol of a conn.log record from its service field: the first one the importer knows, else the first that
    is not only an authentication (NTLM inside DCE-RPC, SMB or HTTP), else the first.
    """
    services = [s.strip() for s in (record.get('service') or '').split(',') if s.strip()]
    carrier = next((s for s in services if s.lower() not in AUTHENTICATION_SERVICES), services[0] if services else '')
    return next((s for s in services if protocol_value(s)), carrier)


def _fold_conn_only(requests, from_conn, logged_transports=None):
    """
    Requests made from conn.log alone, folded where they would otherwise make a misleading flow; returns the new
    set of conn-only keys. Two cases, per source, destination and port:

    - the same pair has protocol-log requests on that port for one protocol, over the same transport
      (`logged_transports`, from the connections those requests came on; a udp/502 connection next to Modbus TCP
      stays its own flow): the other connections are that protocol's too, without a request the parser logged
      (COTP connects and S7 acknowledgements to a PLC on tcp/102), so they count under that protocol instead of
      becoming a second, unidentified flow;
    - most connections stayed unidentified and Zeek's payload guess named a service on GUESS_SHARE or less of
      them: the guess is not trusted (2 "smb" among 215 Telnet connections on tcp/23), they count as unidentified.
    """
    key_fields = ('src', 'dst', 'proto', 'port', 'transport', 'func', 'connection', 'broker', 'topic', 'access')
    logged = defaultdict(set)  # (src, dst, port) -> protocols with protocol-log requests
    for key in requests:
        if key not in from_conn and key[3] and not key[6]:
            logged[(key[0], key[1], key[3])].add(key[2])
    groups = defaultdict(list)
    for key in from_conn:
        if key[3]:
            groups[(key[0], key[1], key[3], key[4])].append(key)

    def move(key, proto):
        new = dict(zip(key_fields, key), proto=proto)
        target = tuple(new[f] for f in key_fields)
        if target == key:
            return key
        entry = requests.pop(key)
        merged = requests[target]
        merged['count'] += entry['count']
        for t in (entry['first'], entry['last']):
            if t:
                merged['first'] = min(merged['first'], t) if merged['first'] else t
                merged['last'] = max(merged['last'], t) if merged['last'] else t
        return target

    folded = set()
    for (src, dst, port, transport), keys in groups.items():
        protocols = logged.get((src, dst, port), set())
        transports = (logged_transports or {}).get((src, dst, port))
        if len(protocols) == 1 and (not transports or transport in transports):
            proto = next(iter(protocols))
            for key in keys:
                move(key, proto)  # now a protocol-log protocol's request without a function
            continue
        unidentified = f'{transport}/{port}' if transport else None
        plain = sum(requests[k]['count'] for k in keys if k[2] == unidentified)
        guessed = [k for k in keys if k[2] != unidentified]
        if plain and guessed and sum(requests[k]['count'] for k in guessed) <= GUESS_SHARE * plain:
            keys = [k for k in keys if k[2] == unidentified] + [move(k, unidentified) for k in guessed]
        folded.update(keys)
    return folded | {key for key in from_conn if not key[3]}


_THIS_NETWORK = ipaddress.ip_network('0.0.0.0/8')


def _plant_address(ip):
    """
    A private address a plant can use: not public, and not one of the reserved ranges Python also calls private
    (240.0.0.0/4, 0.0.0.0/8, loopback) that only spoofed or broken packets carry.
    """
    return ip.is_private and not (ip.is_reserved or ip.is_loopback or ip in _THIS_NETWORK)


def _two_way(record):
    """A connection in which the responder answered: TCP as _answered(), UDP and others when it sent anything."""
    if record.get('proto') == 'tcp':
        return _answered(record)
    if 'd' in (record.get('history') or ''):
        return True
    try:
        return int(record.get('resp_pkts') or 0) > 0 or int(record.get('resp_bytes') or 0) > 0
    except (TypeError, ValueError):
        return False


def _ranked_services(services, top):
    """The services of a network, identified industrial protocols first (they say which network is the plant's)."""
    industrial = set(IndustrialProtocolChoices.values())
    ranked = sorted(services.most_common(), key=lambda item: protocol_value(item[0]) not in industrial)
    shown = max(top, sum(1 for name, _n in ranked if protocol_value(name) in industrial))
    return ranked[:shown]


def survey(logs, zone_map=None, top=4):
    """
    The networks a capture holds, for a first import without zones: (networks, public) where networks is a list of
    {network (/24), hosts, connections, services [(name, connections)], unplaced (hosts no zone of `zone_map`
    holds), quiet} sorted by network, and public is the number of public or reserved addresses seen. Hosts are
    originators and the responders that answered; an unanswered TCP attempt (a scan) does not make a host. A quiet
    network had no connection to it answered and none of its hosts opened one that was answered: what a flood of
    spoofed sources leaves behind. Industrial protocols lead the services, then the most used.
    """
    networks = defaultdict(lambda: {'hosts': set(), 'connections': 0, 'active': 0, 'services': Counter()})
    public = set()
    for record in logs.get('conn', []):
        src, dst = _ipv4(record.get('id.orig_h')), _ipv4(record.get('id.resp_h'))
        if not src or not dst or dst.is_multicast or dst == ipaddress.IPv4Address('255.255.255.255') or \
                dst == ipaddress.ip_network(f'{dst}/24', strict=False).broadcast_address:
            continue
        transport = record.get('proto')
        answered = transport != 'tcp' or _answered(record)
        for ip in (src, dst) if answered else (src,):
            if _plant_address(ip):
                networks[ipaddress.ip_network(f'{ip}/24', strict=False)]['hosts'].add(ip)
            else:
                public.add(ip)
        if _plant_address(src) and _two_way(record):
            networks[ipaddress.ip_network(f'{src}/24', strict=False)]['active'] += 1
        if answered and _plant_address(dst):
            entry = networks[ipaddress.ip_network(f'{dst}/24', strict=False)]
            entry['connections'] += 1
            port = record.get('id.resp_p')
            service = _conn_service(record)
            if service:
                entry['services'][service] += 1
            elif transport in ('tcp', 'udp') and port and str(port).isdigit():
                entry['services'][f'{transport}/{port}'] += 1
    rows = []
    for network, entry in sorted(networks.items()):
        hosts = {h for h in entry['hosts'] if h not in (network.network_address, network.broadcast_address)}
        if not hosts:
            continue
        rows.append({
            'network': str(network), 'hosts': len(hosts), 'connections': entry['connections'],
            'services': _ranked_services(entry['services'], top),
            'unplaced': sum(1 for h in hosts if not (zone_map and zone_map.zone_of(h))),
            'quiet': not entry['connections'] and not entry['active'],
        })
    return rows, len(public)


def _services_text(row):
    services = ', '.join(f'{name} ({n})' for name, n in row['services'])
    return f'; serves {services}' if services else ''


QUIET_SHOWN = 5


def _quiet_text(quiet):
    """One line for the quiet networks: how many, with how many hosts, and the first few."""
    shown = ', '.join(row['network'] for row in quiet[:QUIET_SHOWN])
    more = f' and {len(quiet) - QUIET_SHOWN} more' if len(quiet) > QUIET_SHOWN else ''
    return (f"{len(quiet)} network(s) with {sum(row['hosts'] for row in quiet)} host(s) that only sent connections "
            f"nobody answered (spoofed sources or a flood): {shown}{more}")


def survey_lines(rows, public):
    """The survey as text lines, one per network; the quiet networks in one line at the end."""
    lines = []
    for row in rows:
        if row.get('quiet'):
            continue
        placed = '' if not row['unplaced'] else (
            ', in no zone' if row['unplaced'] == row['hosts'] else f", {row['unplaced']} in no zone")
        lines.append(f"{row['network']:<18} {row['hosts']:>3} host(s) {row['connections']:>8} connection(s){placed}"
                     f"{_services_text(row)}")
    quiet = [row for row in rows if row.get('quiet')]
    if quiet:
        lines.append(f'plus {_quiet_text(quiet)}; left out of a draft zone map')
    if public:
        lines.append(f'plus {public} public or reserved address(es): they go to the outside zone unless the zone map '
                     f'names them')
    return lines


ZONE_MAP_DRAFT_HEADER = """\
# Draft zone map written by ot_import --suggest-zone-map: one line per network seen that no zone holds yet.
# Name the zone of each network (several networks may share a zone), give the zone's Purdue level (0-5, 3.5 for
# a DMZ) and its type (ot, safety, dmz, enterprise, external), and delete the lines you do not want.
# Address lines (e.g. 10.10.10.20,Cell A,2,) give one asset its own level: an HMI inside a level-1 cell.
# Then: manage.py ot_import <logs> --site <site> --zone-map <this file> --dry-run
network,zone,purdue_level,type
"""


def write_zone_map_draft(rows, path):
    """
    A zone map to edit, for the networks of survey() with hosts in no zone, except the quiet ones (one comment line
    at the end); returns the number of lines.
    """
    lines = 0
    with open(path, 'w', encoding='utf-8') as f:
        f.write(ZONE_MAP_DRAFT_HEADER)
        for row in rows:
            if not row['unplaced'] or row.get('quiet'):
                continue
            f.write(f"# {row['network']}: {row['hosts']} host(s), {row['connections']} connection(s)"
                    f"{_services_text(row)}\n")
            f.write(f"{row['network']},{row['network']},,\n")
            lines += 1
        quiet = [row for row in rows if row['unplaced'] and row.get('quiet')]
        if quiet:
            f.write(f'# Left out: {_quiet_text(quiet)}. Add a line by hand for any that is a real network.\n')
    return lines


def _scans(tried, carried, zone_map):
    """
    Sources that scanned: [{ip, from, to, ports, hosts}] per source and destination zone ('' outside every zone),
    for a source that tried SCAN_PORTS or more TCP ports with data on at most SCAN_DATA_SHARE of what it tried.
    """
    scans = []
    for src, pairs in tried.items():
        if len({port for _dst, port in pairs}) < SCAN_PORTS or \
                len(carried.get(src, set()) & pairs) > SCAN_DATA_SHARE * len(pairs):
            continue
        per_zone = defaultdict(lambda: (set(), set()))
        for dst, port in pairs:
            ports, hosts = per_zone[zone_map.zone_of(dst) or '']
            ports.add(port)
            hosts.add(dst)
        for zone, (ports, hosts) in sorted(per_zone.items()):
            scans.append({'ip': str(src), 'from': zone_map.zone_of(src) or '', 'to': zone,
                          'ports': len(ports), 'hosts': len(hosts)})
    return sorted(scans, key=lambda s: (-s['ports'], s['ip'], s['to']))


def topic_matches(topic_filter, topic):
    """MQTT topic filter matching: '+' is one level, a final '#' any number of levels (also none)."""
    parts, levels = topic_filter.split('/'), topic.split('/')
    for i, part in enumerate(parts):
        if part == '#':
            return i == len(parts) - 1
        if i >= len(levels) or (part != '+' and part != levels[i]):
            return False
    return len(parts) == len(levels)


def _sparkplug_command(topic):
    """Sparkplug B node and device commands (spBv1.0/<group>/NCMD|DCMD/...) change the receiver."""
    levels = topic.split('/')
    return len(levels) >= 4 and levels[0].startswith('spB') and levels[2] in ('NCMD', 'DCMD')


def _is_true(value):
    return value in (True, 'T', 'true', 'True', 1, '1')


def _topics(value):
    if isinstance(value, list):
        return [str(t) for t in value if t not in UNSET]
    return [t for t in str(value or '').split(',') if t and t not in UNSET]


def _mqtt_through_brokers(logs):
    """
    (publisher, subscriber, broker, broker port, topic, (publishes, first, last)) for every topic a client published
    on a broker that reached, or was subscribed to by, another client of the same broker. The broker is the
    responder of each MQTT connection; a PUBLISH from the client is published, a PUBLISH from the broker
    (from_client F) is a delivery.
    """
    published = defaultdict(dict)  # (broker, port) -> {(publisher, topic): [count, first, last]}
    delivered = defaultdict(set)  # (broker, port) -> {(subscriber, topic)}
    filters = defaultdict(set)  # (broker, port) -> {(subscriber, filter)}
    for record in logs.get('mqtt_publish', []):
        client, broker = _ipv4(record.get('id.orig_h')), _ipv4(record.get('id.resp_h'))
        port, topic = record.get('id.resp_p'), record.get('topic')
        if not (client and broker and topic and port and str(port).isdigit()):
            continue
        key = (broker, int(port))
        if _is_true(record.get('from_client')):
            ts = _ts(record.get('ts'))
            entry = published[key].setdefault((client, topic), [0, None, None])
            entry[0] += 1
            if ts:
                entry[1] = min(entry[1], ts) if entry[1] else ts
                entry[2] = max(entry[2], ts) if entry[2] else ts
        else:
            delivered[key].add((client, topic))
    for record in logs.get('mqtt_subscribe', []):
        action = str(record.get('action') or '').upper()
        if 'UNSUBSCRIBE' in action or 'SUBSCRIBE' not in action:
            continue
        client, broker = _ipv4(record.get('id.orig_h')), _ipv4(record.get('id.resp_h'))
        port = record.get('id.resp_p')
        if client and broker and port and str(port).isdigit():
            for topic_filter in _topics(record.get('topics')):
                filters[(broker, int(port))].add((client, topic_filter))
    for (broker, port), sent in published.items():
        for (publisher, topic), stats in sent.items():
            subscribers = {s for s, t in delivered[(broker, port)] if t == topic}
            subscribers |= {s for s, f in filters[(broker, port)] if topic_matches(f, topic)}
            for subscriber in sorted(subscribers - {publisher}):
                yield publisher, subscriber, broker, port, topic, tuple(stats)
