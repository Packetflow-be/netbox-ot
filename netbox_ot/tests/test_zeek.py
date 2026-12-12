import csv
import gzip
import json
import tempfile
from io import StringIO
from pathlib import Path

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase, TestCase

from dcim.models import Interface, Site
from ipam.models import IPAddress, Prefix
from utilities.testing import create_test_device

from netbox_ot.importers import functions, zeek
from netbox_ot.importers.netbox_zones import zone_map_from_netbox
from netbox_ot.importers.observations import build_plan, protocol_value
from netbox_ot.models import Flow, IndustrialService, Zone

T0 = 1793520000  # 2026-11-01T08:00:00Z

CONN_FIELDS = ('ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'proto', 'service', 'duration',
               'orig_bytes', 'resp_bytes', 'conn_state', 'local_orig', 'local_resp', 'missed_bytes', 'history',
               'orig_pkts', 'orig_ip_bytes', 'resp_pkts', 'resp_ip_bytes', 'tunnel_parents')
CONN = [
    # uid, orig, resp, port, proto, service, state
    ('C1', '10.10.20.5', '10.10.10.10', 502, 'tcp', 'modbus', 'SF'),
    ('C2', '10.10.20.5', '10.10.10.10', 102, 'tcp', 'cotp,s7comm', 'SF'),
    ('C3', '192.168.50.7', '10.10.20.5', 3389, 'tcp', 'rdp', 'SF'),  # MSP into the HMI zone
    ('C4', '10.10.20.5', '10.10.10.11', 102, 'tcp', '-', 'S0'),  # never answered: skipped
    ('C5', '10.10.10.10', '10.10.30.2', 514, 'udp', 'syslog', 'S0'),  # one-way UDP: counts
    ('C6', '10.10.20.5', '10.10.10.99', 445, 'tcp', '-', 'SF'),  # unknown host, unidentified port
    ('C7', '10.10.20.5', '10.10.10.255', 47808, 'udp', 'bacnet', 'S0'),  # broadcast: skipped
    ('C8', '10.10.20.5', '224.0.0.251', 5353, 'udp', 'dns', 'S0'),  # multicast: skipped
    ('C9', 'fe80::1', 'fe80::2', 22, 'tcp', 'ssh', 'SF'),  # IPv6: skipped
    ('C10', '10.10.20.5', '10.10.10.99', 3, 'icmp', '-', 'OTH'),  # ICMP: type/code in the port fields
]
MODBUS = [  # Zeek's own modbus.log: every record is a request
    ('C1', 'READ_HOLDING_REGISTERS'), ('C1', 'READ_HOLDING_REGISTERS'), ('C1', 'WRITE_SINGLE_REGISTER'),
]
S7COMM = [  # ICSNPP s7comm.log as JSON: only is_orig records are requests
    {'uid': 'C2', 'is_orig': True, 'rosctr_name': 'Job', 'function_name': 'Read Variable'},
    {'uid': 'C2', 'is_orig': False, 'rosctr_name': 'Ack_Data', 'function_name': 'Read Variable'},
    {'uid': 'C2', 'is_orig': True, 'rosctr_name': 'Job', 'function_name': 'PLC Stop'},
]


def tsv(path, stream, fields, rows):
    lines = ['#separator \\x09', '#set_separator\t,', '#empty_field\t(empty)', '#unset_field\t-', f'#path\t{stream}',
             '#fields\t' + '\t'.join(fields), '#types\t' + '\t'.join('string' for _ in fields)]
    lines += ['\t'.join(str(v) for v in row) for row in rows]
    Path(path).write_text('\n'.join(lines) + '\n#close\t2026-11-01-09-00-00\n')


def write_logs(directory):
    conn_rows = []
    for i, (uid, orig, resp, port, proto, service, state) in enumerate(CONN):
        conn_rows.append((T0 + i, uid, orig, 50000 + i, resp, port, proto, service, '1.0', 10, 10, state, '-', '-', 0,
                          'ShADadFf', 1, 1, 1, 1, '-'))
    tsv(Path(directory, 'conn.log'), 'conn', CONN_FIELDS, conn_rows)
    tsv(Path(directory, 'modbus.log'), 'modbus',
        ('ts', 'uid', 'id.orig_h', 'id.orig_p', 'id.resp_h', 'id.resp_p', 'func', 'exception'),
        [(T0 + 10 + i, uid, '10.10.20.5', 50000, '10.10.10.10', 502, func, '-')
         for i, (uid, func) in enumerate(MODBUS)])
    with gzip.open(Path(directory, 's7comm.00:00:00-01:00:00.log.gz'), 'wt') as f:
        for i, record in enumerate(S7COMM):
            f.write(json.dumps({'ts': T0 + 20 + i, 'id': {'orig_h': '10.10.20.5', 'orig_p': 50001,
                                                          'resp_h': '10.10.10.10', 'resp_p': 102}, **record}) + '\n')


ZONES = zeek.ZoneMap(networks={'10.10.10.0/24': 'Cell', '10.10.20.0/24': 'Control room',
                               '10.10.30.0/24': 'Servers'},
                     addresses={'10.10.10.10': 'Cell PLCs'})


class ReadLogsTest(SimpleTestCase):

    def test_tsv_json_and_gzip(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_logs(tmp)
            streams = zeek.read_logs(tmp)
            self.assertTrue(zeek.is_zeek_directory(tmp))
            # Nothing is read until a stream is iterated; a stream can be read again (opcua_binary is, twice)
            self.assertIsNone(streams['conn'].count)
            logs = {name: list(records) for name, records in streams.items()}
            self.assertEqual(list(streams['conn']), logs['conn'])
            self.assertEqual(streams['conn'].count, len(CONN))
        self.assertEqual(set(logs), {'conn', 'modbus', 's7comm'})
        self.assertEqual(len(logs['conn']), len(CONN))
        self.assertEqual(logs['conn'][3]['service'], None)  # "-" is unset
        self.assertEqual(logs['s7comm'][0]['id.orig_h'], '10.10.20.5')  # nested JSON flattened

    def test_zone_map(self):
        self.assertEqual(ZONES.zone_of('10.10.10.10'), 'Cell PLCs')  # an exact address wins
        self.assertEqual(ZONES.zone_of('10.10.10.11'), 'Cell')
        self.assertIsNone(ZONES.zone_of('8.8.8.8'))
        self.assertTrue(ZONES.is_broadcast('10.10.10.255'))
        with tempfile.NamedTemporaryFile('w', suffix='.csv', delete=False) as f:
            f.write('network,zone,purdue_level,type\n192.168.50.0/24,MSP,,external\n10.10.30.2,Historian,3\n')
        zones = zeek.ZoneMap.from_csv(f.name, base=ZONES)
        self.assertEqual(zones.zone_of('192.168.50.7'), 'MSP')
        self.assertEqual(zones.zone_of('10.10.30.2'), 'Historian')
        # An address line's level is that asset's level, not its zone's
        self.assertEqual((zones.levels, zones.address_levels, zones.types),
                         ({}, {'10.10.30.2': '3'}, {'MSP': 'external'}))
        Path(f.name).write_text('10.10.10.0/24,Cell,1\n10.10.10.20,Cell,2\n')
        zones = zeek.ZoneMap.from_csv(f.name)
        self.assertEqual((zones.levels, zones.address_levels), ({'Cell': '1'}, {'10.10.10.20': '2'}))
        Path(f.name).write_text('10.10.10.0/24,Cell,high\n')
        with self.assertRaisesRegex(ValueError, 'not a number'):
            zeek.ZoneMap.from_csv(f.name)
        Path(f.name).write_text('not-a-network,X\n')
        with self.assertRaisesRegex(ValueError, 'not an address or network'):
            zeek.ZoneMap.from_csv(f.name)


class ToObservationsTest(SimpleTestCase):

    def setUp(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_logs(tmp)
            self.assets, self.flows, self.summary = zeek.to_observations(zeek.read_logs(tmp), ZONES, ['site-a'])

    def _flows(self):
        return {(f['src'], f['dst'], f['proto'], f.get('func', '')): f for f in self.flows}

    def test_requests_from_protocol_logs(self):
        flows = self._flows()
        self.assertEqual(flows[('10.10.20.5', '10.10.10.10', 'modbus', 'READ_HOLDING_REGISTERS')]['count'], 2)
        self.assertIn(('10.10.20.5', '10.10.10.10', 'modbus', 'WRITE_SINGLE_REGISTER'), flows)
        s7 = flows[('10.10.20.5', '10.10.10.10', 's7comm', 'Read Variable')]
        self.assertEqual((s7['count'], s7['port']), (1, 102))  # the response is not a request
        self.assertIn(('10.10.20.5', '10.10.10.10', 's7comm', 'PLC Stop'), flows)

    def test_connections_without_protocol_log(self):
        flows = self._flows()
        self.assertIn(('192.168.50.7', '10.10.20.5', 'rdp', ''), flows)  # from Zeek's payload detection
        self.assertIn(('10.10.10.10', '10.10.30.2', 'syslog', ''), flows)  # one-way UDP counts
        self.assertIn(('10.10.20.5', '10.10.10.99', 'tcp/445', ''), flows)  # no protocol guessed from the port
        icmp = flows[('10.10.20.5', '10.10.10.99', 'icmp', '')]  # ICMP type/code are not ports
        self.assertNotIn('port', icmp)
        self.assertNotIn('transport', icmp)
        # connections covered by a protocol log are not counted twice; unanswered, broadcast, multicast and IPv6 skip
        self.assertNotIn(('10.10.20.5', '10.10.10.10', 'modbus', ''), flows)
        self.assertFalse({'10.10.10.11', '10.10.10.255', '224.0.0.251', 'fe80::2'} & {f['dst'] for f in self.flows})

    def test_assets_and_summary(self):
        assets = {a['ip']: a for a in self.assets}
        self.assertEqual(set(assets), {'10.10.10.10', '10.10.10.99', '10.10.20.5', '10.10.30.2'})  # MSP: outside
        self.assertEqual(assets['10.10.10.10']['zone'], 'Cell PLCs')
        self.assertEqual(assets['10.10.10.10']['open_ports'], [102, 502])
        self.assertEqual(self.summary['start'], '2026-11-01T08:00:00+00:00')
        self.assertEqual(self.summary['captures'], ['site-a'])

    def test_the_plan_classifies_and_flags_remote_access(self):
        plan = build_plan(self.assets, self.flows, self.summary)
        flows = {(f.source, f.destination, f.protocol): f for f in plan.flows}
        s7 = flows[('Control room', 'Cell PLCs', 's7comm')]
        self.assertEqual(s7.access, ['read', 'control'])
        self.assertEqual(s7.port_mappings, ['tcp/102'])
        self.assertEqual(flows[('Control room', 'Cell PLCs', 'modbus-tcp')].access, ['read', 'write'])
        self.assertIn(('Outside', 'Control room', 'rdp'), flows)
        self.assertEqual(flows[('Control room', 'Cell', '')].port_mappings, ['tcp/445'])
        self.assertEqual(plan.hosts['10.10.10.99'].zone, 'Cell')


class ResponsesAndUndecodedTest(SimpleTestCase):
    """What Zeek 8 and the ICSNPP parsers write today: responses on their own lines, encrypted OPC UA sessions."""

    def _observe(self, logs):
        with tempfile.TemporaryDirectory() as tmp:
            for stream, records in logs.items():
                with open(Path(tmp, f'{stream}.log'), 'w') as f:
                    for i, record in enumerate(records):
                        f.write(json.dumps({'ts': T0 + i, 'uid': 'C1', 'id.orig_h': '10.10.20.5', 'id.orig_p': 50000,
                                            'id.resp_h': '10.10.10.10', **record}) + '\n')
            _assets, flows, _summary = zeek.to_observations(zeek.read_logs(tmp), ZONES)
        return {(f['proto'], f.get('func', '')): f['count'] for f in flows}

    def test_modbus_responses_and_exceptions_are_not_requests(self):
        requests = self._observe({'modbus': [
            {'id.resp_p': 502, 'func': 'READ_COILS', 'pdu_type': 'REQ'},
            {'id.resp_p': 502, 'func': 'READ_COILS', 'pdu_type': 'RESP'},
            {'id.resp_p': 502, 'func': 'WRITE_SINGLE_COIL', 'pdu_type': 'REQ'},
            {'id.resp_p': 502, 'func': 'WRITE_SINGLE_COIL_EXCEPTION', 'pdu_type': 'RESP'},
        ]})
        self.assertEqual(requests, {('modbus', 'READ_COILS'): 1, ('modbus', 'WRITE_SINGLE_COIL'): 1})

    def test_bacnet_acks_and_errors_are_not_requests(self):
        requests = self._observe({
            'bacnet': [
                {'id.resp_p': 47808, 'is_orig': True, 'pdu_type': 'CONFIRMED_REQUEST', 'pdu_service': 'write_property'},
                {'id.resp_p': 47808, 'is_orig': True, 'pdu_type': 'SIMPLE_ACK', 'pdu_service': 'write_property'},
                {'id.resp_p': 47808, 'is_orig': True, 'pdu_type': 'ERROR_PDU', 'pdu_service': 'reinitialize_device'},
            ],
            'bacnet_property': [
                {'id.resp_p': 47808, 'is_orig': True, 'pdu_service': 'read-property-request'},
                {'id.resp_p': 47808, 'is_orig': True, 'pdu_service': 'read-property-multiple-ack'},
                {'id.resp_p': 47808, 'is_orig': True, 'pdu_service': 'ERROR: read_property'},
            ],
        })
        self.assertEqual(requests, {('bacnet', 'write_property'): 1, ('bacnet', 'read-property-request'): 1})

    def test_an_undecoded_opc_ua_message_is_an_unclassified_request(self):
        requests = self._observe({'opcua_binary': [
            {'id.resp_p': 4840, 'msg_type': 'HEL'},
            {'id.resp_p': 4840, 'msg_type': 'MSG', 'req_identifier_str': 'WriteRequest'},
            {'id.resp_p': 4840, 'msg_type': 'MSG', 'res_identifier_str': 'PublishResponse'},
            {'id.resp_p': 4840, 'msg_type': 'MSG'},  # SignAndEncrypt: the body is not readable
        ]})
        self.assertEqual(requests, {('opcua', 'Hello'): 1, ('opcua', 'WriteRequest'): 1, ('opcua', ''): 1,
                                    ('opcua', 'Undecoded message'): 1})
        assets = [{'ip': '10.10.20.5', 'zone': 'Control room'}, {'ip': '10.10.10.10', 'zone': 'Cell PLCs'}]
        flows = [{'src': '10.10.20.5', 'dst': '10.10.10.10', 'proto': 'opcua', 'func': 'Undecoded message'}]
        self.assertEqual(build_plan(assets, flows, {}).flows[0].access, ['unclassified'])


class CaptureBenchFindingsTest(SimpleTestCase):
    """The importer findings of the capture test run (#67) and IEC 104 through spicy-iec104 (#70)."""
    ORIG, RESP = '10.10.20.5', '10.10.10.10'

    def _flows(self, logs, conn=()):
        """Flows from JSON log lines; records default to uid C1 from ORIG:50000 to RESP."""
        with tempfile.TemporaryDirectory() as tmp:
            for stream, records in logs.items():
                with open(Path(tmp, f'{stream}.log'), 'w') as f:
                    for i, record in enumerate(records):
                        f.write(json.dumps({'ts': T0 + i, 'uid': 'C1', 'id.orig_h': self.ORIG, 'id.orig_p': 50000,
                                            'id.resp_h': self.RESP, **record}) + '\n')
            if conn:
                with open(Path(tmp, 'conn.log'), 'w') as f:
                    for i, record in enumerate(conn):
                        f.write(json.dumps({'ts': T0 + i, 'id.orig_h': self.ORIG, 'id.orig_p': 50000 + i,
                                            'id.resp_h': self.RESP, **record}) + '\n')
            assets, flows, _summary = zeek.to_observations(zeek.read_logs(tmp), ZONES)
        return assets, flows

    def _requests(self, logs, conn=()):
        return {(f['src'], f['dst'], f['proto'], f.get('func', ''), f.get('port')): f['count']
                for f in self._flows(logs, conn)[1]}

    def test_bacnet_requests_from_the_responder(self):
        # 47808 <-> 47808: the side Zeek calls the responder reads properties of the other one too
        requests = self._requests({'bacnet': [
            {'id.orig_p': 47808, 'id.resp_p': 47808, 'is_orig': True, 'pdu_type': 'CONFIRMED_REQUEST',
             'pdu_service': 'read_property'},
            {'id.orig_p': 47808, 'id.resp_p': 47808, 'is_orig': False, 'pdu_type': 'CONFIRMED_REQUEST',
             'pdu_service': 'read_property'},
            {'id.orig_p': 47808, 'id.resp_p': 47808, 'is_orig': False, 'pdu_type': 'COMPLEX_ACK',
             'pdu_service': 'read_property'},
        ], 'bacnet_device_control': [
            {'id.orig_p': 47808, 'id.resp_p': 47808, 'is_orig': True, 'pdu_service': 'reinitialize_device'},
            # The response carries the request's service and a result
            {'id.orig_p': 47808, 'id.resp_p': 47808, 'is_orig': False, 'pdu_service': 'reinitialize_device',
             'result': 'SUCCESS'},
        ]})
        self.assertEqual(requests, {(self.ORIG, self.RESP, 'bacnet', 'read_property', 47808): 1,
                                    (self.RESP, self.ORIG, 'bacnet', 'read_property', 47808): 1,
                                    (self.ORIG, self.RESP, 'bacnet', 'reinitialize_device', 47808): 1})

    def test_dnp3_control_counts_once_and_unsolicited_responses_are_not_requests(self):
        requests = self._requests({
            'dnp3': [{'id.resp_p': 20000, 'fc_request': 'SELECT', 'fc_reply': 'RESPONSE'},
                     {'id.resp_p': 20000, 'fc_request': 'OPERATE', 'fc_reply': 'RESPONSE'},
                     {'id.resp_p': 20000, 'fc_reply': 'UNSOLICITED_RESPONSE'}],
            'dnp3_control': [{'id.resp_p': 20000, 'is_orig': True, 'function_code': 'SELECT'},
                             {'id.resp_p': 20000, 'is_orig': True, 'function_code': 'OPERATE'}],
        })
        self.assertEqual(requests, {(self.ORIG, self.RESP, 'dnp3', 'SELECT', 20000): 1,
                                    (self.ORIG, self.RESP, 'dnp3', 'OPERATE', 20000): 1})

    def test_dnp3_control_alone_still_counts(self):
        requests = self._requests({'dnp3_control': [{'id.resp_p': 20000, 'is_orig': True, 'function_code': 'OPERATE'}]})
        self.assertEqual(requests, {(self.ORIG, self.RESP, 'dnp3', 'OPERATE', 20000): 1})

    def test_enip_encapsulation_and_cip_service_count_once(self):
        requests = self._requests({
            'cip': [{'id.resp_p': 44818, 'direction': 'request', 'cip_service_code': '0x4d', 'cip_service': 'unknown'},
                    {'id.resp_p': 44818, 'direction': 'response', 'cip_service_code': '0x4d',
                     'cip_service': 'unknown'}],
            'enip': [{'id.resp_p': 44818, 'is_orig': True, 'enip_command': 'Send RR Data'},
                     {'id.resp_p': 44818, 'is_orig': True, 'enip_command': 'List Identity'}],
        })
        self.assertEqual(requests, {(self.ORIG, self.RESP, 'cip', 'Write Tag', 44818): 1,
                                    (self.ORIG, self.RESP, 'enip', 'List Identity', 44818): 1})

    def test_cip_services_icsnpp_cannot_name(self):
        requests = self._requests({'cip': [
            # Logix tag services by symbolic path (no class) or on the Symbol object
            {'id.resp_p': 44818, 'direction': 'request', 'cip_service_code': '0x4c', 'cip_service': 'unknown'},
            {'id.resp_p': 44818, 'direction': 'request', 'cip_service_code': '0x4e', 'cip_service': 'unknown',
             'class_id': '0x6b'},
            {'id.resp_p': 44818, 'direction': 'request', 'cip_service_code': '0x4c', 'cip_service': 'unknown',
             'class_id': '0x6c'},
            # PCCC carries another protocol's command: named, not classified
            {'id.resp_p': 44818, 'direction': 'request', 'cip_service_code': '0x4b',
             'cip_service': 'unknown', 'class_id': '0x67'},
            {'id.resp_p': 44818, 'direction': 'request', 'cip_service_code': '0x0e',
             'cip_service': 'Get Attributes Single', 'class_id': '0x01'},
        ]})
        self.assertEqual({func for (_s, _d, _p, func, _port) in requests},
                         {'Read Tag', 'Read Modify Write Tag', 'Read Template', 'Service 0x4b, class 0x67',
                          'Get Attributes Single'})
        classes = {func: functions.classify('ethernet-ip', func) for (_s, _d, _p, func, _port) in requests}
        self.assertEqual(classes, {'Read Tag': 'read', 'Read Modify Write Tag': 'write', 'Read Template': 'read',
                                   'Service 0x4b, class 0x67': 'unclassified', 'Get Attributes Single': 'read'})

    def test_profinet_requests_by_packet_type_and_sender(self):
        requests = self._requests({'profinet_io_cm': [
            {'id.resp_p': 34964, 'source_h': self.ORIG, 'packet_type': 'Request', 'operation_num': 'Write'},
            {'id.resp_p': 34964, 'source_h': self.RESP, 'packet_type': 'Response', 'operation_num': 'Write'},
            {'id.resp_p': 34964, 'source_h': self.RESP, 'packet_type': 'Fragment Acknowledge',
             'operation_num': 'Write'},
            # The device's ApplicationReady to the controller
            {'id.resp_p': 34964, 'source_h': self.RESP, 'packet_type': 'Request', 'operation_num': 'Control'},
        ]})
        self.assertEqual(requests, {(self.ORIG, self.RESP, 'profinet', 'Write', 34964): 1,
                                    (self.RESP, self.ORIG, 'profinet', 'Control', 50000): 1})
        self.assertEqual(functions.classify('profinet', 'Write'), 'write')

    def test_iec104_commands_from_spicy_iec104(self):
        requests = self._requests({
            'iec104_write': [{'id.resp_p': 2404, 'is_orig': True, 'action': 'single_write',
                              'asdu_type': 'C_SC_NA_1', 'cot': 'Act', 'status': 'ok'}],
            'iec104_query': [{'id.resp_p': 2404, 'is_orig': True, 'action': 'interrogation',
                              'asdu_type': 'IEC104::C_IC_NA_1', 'cot': 'Act', 'status': 'ok'}],
            # Only the confirmation was captured, sent by the responder: the command came from the originator
            'iec104_ctrl': [{'id.resp_p': 2404, 'is_orig': False, 'action': 'reset_process',
                             'asdu_type': 'C_RP_NA_1', 'cot': 'Actcon', 'status': 'error'}],
        }, conn=[{'uid': 'C1', 'id.resp_p': 2404, 'proto': 'tcp', 'service': 'spicy_iec104', 'conn_state': 'SF',
                  'history': 'ShADadFf'}])
        self.assertEqual(requests, {(self.ORIG, self.RESP, 'iec104', 'C_SC_NA_1', 2404): 1,
                                    (self.ORIG, self.RESP, 'iec104', 'C_IC_NA_1', 2404): 1,
                                    (self.ORIG, self.RESP, 'iec104', 'C_RP_NA_1', 2404): 1})
        self.assertEqual([functions.classify('iec-104', f) for f in ('C_SC_NA_1', 'C_IC_NA_1', 'C_RP_NA_1')],
                         ['control', 'read', 'control'])

    def test_iec104_on_conn_log_alone(self):
        requests = self._requests({}, conn=[{'uid': 'C9', 'id.resp_p': 2404, 'proto': 'tcp',
                                             'service': 'spicy_iec104', 'conn_state': 'SF', 'history': 'ShADadFf'}])
        self.assertEqual(list(requests), [(self.ORIG, self.RESP, 'spicy_iec104', '', 2404)])
        assets = [{'ip': self.ORIG, 'zone': 'Control room'}, {'ip': self.RESP, 'zone': 'Cell PLCs'}]
        flows = [{'src': self.ORIG, 'dst': self.RESP, 'proto': 'spicy_iec104', 'port': 2404}]
        self.assertEqual(build_plan(assets, flows, {}).flows[0].protocol, 'iec-104')

    def test_mid_stream_session_counts_as_answered(self):
        assets, flows = self._flows({}, conn=[
            # A long-lived Modbus session the capture saw only mid-stream, both sides sending data
            {'uid': 'C1', 'id.resp_p': 502, 'proto': 'tcp', 'service': 'modbus', 'conn_state': 'OTH',
             'history': 'DdA'},
            # Mid-stream with nothing from the responder: not answered
            {'uid': 'C2', 'id.resp_p': 503, 'proto': 'tcp', 'conn_state': 'OTH', 'history': 'D'},
        ])
        self.assertEqual([(f['proto'], f.get('port')) for f in flows], [('modbus', 502)])
        self.assertEqual(next(a for a in assets if a['ip'] == self.RESP)['open_ports'], [502])

    def test_conn_only_fold_keeps_the_transport(self):
        requests = self._requests(
            {'modbus': [{'id.resp_p': 502, 'func': 'READ_COILS', 'pdu_type': 'REQ'}]},
            conn=[{'uid': 'C1', 'id.resp_p': 502, 'proto': 'tcp', 'service': 'modbus', 'conn_state': 'SF',
                   'history': 'ShADadFf'},
                  {'uid': 'C2', 'id.resp_p': 502, 'proto': 'udp', 'conn_state': 'SF'},
                  {'uid': 'C3', 'id.resp_p': 502, 'proto': 'tcp', 'conn_state': 'SF', 'history': 'ShADadFf'}])
        self.assertEqual(requests, {(self.ORIG, self.RESP, 'modbus', 'READ_COILS', 502): 1,
                                    (self.ORIG, self.RESP, 'modbus', '', 502): 1,
                                    (self.ORIG, self.RESP, 'udp/502', '', 502): 1})

    def test_hart_ip_commands(self):
        requests = self._requests({
            'hart_ip_general': [
                {'id.resp_p': 5094, 'header_message_type_message_type': 'Request',
                 'header_message_id': 'Session Initiate'},
                {'id.resp_p': 5094, 'header_message_type_message_type': 'Response',
                 'header_message_id': 'Session Initiate'},
                {'id.resp_p': 5094, 'header_message_type_message_type': 'Request', 'header_message_id': 'Keep Alive'},
                # A HART command passed through to the device, and its answer
                {'id.resp_p': 5094, 'header_message_type_message_type': 'Request',
                 'header_message_id': 'Token Passing PDU', 'token_passing_pdu_command_number': 'Write Polling Address'},
                {'id.resp_p': 5094, 'header_message_type_message_type': 'Response',
                 'header_message_id': 'Token Passing PDU', 'token_passing_pdu_command_number': 'Write Polling Address'},
                {'id.resp_p': 5094, 'header_message_type_message_type': 'Publish', 'header_message_id': 'Direct PDU'},
                # Its commands are in hart_ip_direct_pdu_command
                {'id.resp_p': 5094, 'header_message_type_message_type': 'Request', 'header_message_id': 'Direct PDU'},
            ],
            'hart_ip_direct_pdu_command': [
                {'id.resp_p': 5094, 'direct_pdu_command_command_number': 'Read Primary Variable',
                 'direct_pdu_command_byte_count': 0},
                {'id.resp_p': 5094, 'direct_pdu_command_command_number': 'Read Primary Variable',
                 'direct_pdu_command_byte_count': 6, 'direct_pdu_contents_response_response_code': 0},
                {'id.resp_p': 5094, 'direct_pdu_command_command_number': 'Enter/Exit Fixed Current Mode',
                 'direct_pdu_command_byte_count': 4},
                {'id.resp_p': 5094, 'direct_pdu_command_command_number': 'unknown-0x20b',
                 'direct_pdu_command_byte_count': 2},
            ],
        })
        functions_seen = {func: count for (_s, _d, _p, func, _port), count in requests.items()}
        self.assertEqual(functions_seen, {'Session Initiate': 1, 'Keep Alive': 1, 'Write Polling Address': 1,
                                          'Read Primary Variable': 1, 'Enter/Exit Fixed Current Mode': 1,
                                          'unknown-0x20b': 1})
        self.assertEqual({func: functions.classify('hart-ip', func) for func in functions_seen},
                         {'Session Initiate': 'other', 'Keep Alive': 'other', 'Write Polling Address': 'write',
                          'Read Primary Variable': 'read', 'Enter/Exit Fixed Current Mode': 'control',
                          'unknown-0x20b': 'unclassified'})
        # conn.log names the parser's analyzer
        self.assertEqual(protocol_value('spicy_hart_ip_udp'), 'hart-ip')

    def test_dce_rpc_and_opc_da(self):
        opc = 'unknown-39c13a52-011e-11d0-9675-0020afd8adb3'  # IOPCSyncIO: Zeek has no name for it
        requests = self._requests({'dce_rpc': [
            {'id.resp_p': 135, 'endpoint': 'IObjectExporter', 'operation': 'ServerAlive2'},
            {'uid': 'C2', 'id.resp_p': 49702, 'endpoint': opc, 'operation': 'unknown-4'},
            {'uid': 'C2', 'id.resp_p': 49702, 'endpoint': 'unknown-39c13a4d-011e-11d0-9675-0020afd8adb3',
             'operation': 'unknown-6'},
            {'uid': 'C3', 'id.resp_p': 2250, 'endpoint': 'IWbemServices', 'operation': 'ExecQuery'},
        ]}, conn=[
            {'uid': 'C1', 'id.resp_p': 135, 'proto': 'tcp', 'service': 'dce_rpc', 'conn_state': 'SF',
             'history': 'ShADadFf'},
            # DCOM on another dynamic port, NTLM inside it, without a call Zeek logged
            {'uid': 'C4', 'id.resp_p': 49703, 'proto': 'tcp', 'service': 'ntlm,dce_rpc', 'conn_state': 'SF',
             'history': 'ShADadFf'},
        ])
        self.assertEqual(requests, {
            (self.ORIG, self.RESP, 'dce_rpc', 'IObjectExporter::ServerAlive2', 135): 1,
            (self.ORIG, self.RESP, 'opcda', 'IOPCSyncIO::Write', None): 1,
            (self.ORIG, self.RESP, 'opcda', 'IOPCServer::GetStatus', None): 1,
            (self.ORIG, self.RESP, 'dce_rpc', 'IWbemServices::ExecQuery', None): 1,
            (self.ORIG, self.RESP, 'dce_rpc', '', None): 1,
        })
        assets, flows = self._flows({'dce_rpc': [
            {'id.resp_p': 49702, 'endpoint': opc, 'operation': 'unknown-4'},
            {'id.resp_p': 49702, 'endpoint': opc, 'operation': 'unknown-3'},
            {'id.resp_p': 2250, 'endpoint': 'IWbemServices', 'operation': 'ExecQuery'},
            {'id.resp_p': 135, 'endpoint': 'epmapper', 'operation': 'ept_map'},
        ]})
        plan = build_plan(assets, flows, {})
        by_protocol = {f.protocol: f for f in plan.flows}
        self.assertEqual((by_protocol['opc-da'].access, by_protocol['opc-da'].port_mappings), (['read', 'write'], []))
        self.assertEqual(by_protocol['dce-rpc'].port_mappings, ['tcp/135'])  # not 2250: the endpoint mapper's pick
        self.assertIn('1 call(s) on dynamic ports', by_protocol['dce-rpc'].evidence)
        self.assertEqual(by_protocol['dce-rpc'].name, 'Control room -> Cell PLCs DCE-RPC (MS-RPC)')

    def test_encrypted_opc_ua_is_said_in_the_evidence(self):
        assets = [{'ip': self.ORIG, 'zone': 'Control room'}, {'ip': self.RESP, 'zone': 'Cell PLCs'}]
        flows = [{'src': self.ORIG, 'dst': self.RESP, 'proto': 'opcua', 'func': 'Undecoded message', 'count': 12}]
        flow = build_plan(assets, flows, {}).flows[0]
        self.assertIn('OPC UA: 12 message(s) in encrypted sessions (SignAndEncrypt, as recommended): the service is '
                      'not visible in the capture', flow.evidence)


class SurveyTest(SimpleTestCase):
    """--suggest-zone-map on a capture with a spoofed flood (#67): reserved and quiet networks stay out of the draft."""

    def setUp(self):
        def conn(src, dst, port, service, state, history, proto='tcp'):
            return {'id.orig_h': src, 'id.resp_h': dst, 'id.resp_p': port, 'proto': proto, 'service': service,
                    'conn_state': state, 'history': history}
        records = [conn('10.0.0.7', '10.0.0.5', 80, 'http', 'SF', 'ShADadFf') for _ in range(5)]
        records += [conn('10.0.0.7', '10.0.0.5', 502, 'modbus', 'SF', 'ShADadFf'),
                    conn('10.0.0.7', '10.0.1.9', 161, 'snmp', 'SF', 'Dd', 'udp'),
                    # Spoofed sources of a SYN flood and a UDP flood: nobody answers them
                    conn('255.3.4.5', '10.0.0.5', 502, None, 'S0', 'S'),
                    conn('172.20.5.9', '10.0.0.5', 502, None, 'S0', 'S'),
                    conn('172.20.6.9', '10.0.0.5', 9999, None, 'S0', 'D', 'udp')]
        self.rows, self.public = zeek.survey({'conn': records})

    def test_quiet_and_reserved_networks(self):
        rows = {row['network']: row for row in self.rows}
        self.assertEqual(self.public, 1)  # 255.3.4.5 is reserved: not a plant network
        self.assertEqual(sorted(rows), ['10.0.0.0/24', '10.0.1.0/24', '172.20.5.0/24', '172.20.6.0/24'])
        self.assertEqual({n for n, row in rows.items() if row['quiet']}, {'172.20.5.0/24', '172.20.6.0/24'})
        # Industrial protocols first, even when HTTP carried more
        self.assertEqual(rows['10.0.0.0/24']['services'], [('modbus', 1), ('http', 5), ('udp/9999', 1)])
        lines = zeek.survey_lines(self.rows, self.public)
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[2], 'plus 2 network(s) with 2 host(s) that only sent connections nobody answered '
                                   '(spoofed sources or a flood): 172.20.5.0/24, 172.20.6.0/24; left out of a draft '
                                   'zone map')
        self.assertIn('plus 1 public or reserved address(es)', lines[3])

    def test_draft_leaves_quiet_networks_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            draft = Path(tmp, 'zones.csv')
            self.assertEqual(zeek.write_zone_map_draft(self.rows, draft), 2)
            text = draft.read_text()
        self.assertEqual([line for line in text.splitlines() if not line.startswith('#')][1:],
                         ['10.0.0.0/24,10.0.0.0/24,,', '10.0.1.0/24,10.0.1.0/24,,'])
        self.assertIn('# Left out: 2 network(s) with 2 host(s)', text)


class SplitAndEvidenceTest(SimpleTestCase):
    """The documented split example on a first import, and the wording of scans (#67)."""

    ASSETS = [{'ip': '10.10.10.10', 'zone': 'Cell A'}, {'ip': '10.10.10.11', 'zone': 'Cell A'},
              {'ip': '10.10.10.20', 'zone': 'Cell A', 'purdue_level': '2'},
              {'ip': '10.10.20.5', 'zone': 'Office'}]
    FLOWS = [{'src': '10.10.10.20', 'dst': '10.10.10.10', 'proto': 'modbus', 'func': 'WRITE_SINGLE_REGISTER'}]
    SUMMARY = {'zones': [{'name': 'Cell A', 'purdue_level': '1', 'type': 'ot'}]}

    def test_a_zone_level_places_the_members_without_one(self):
        plan = build_plan(self.ASSETS, self.FLOWS, self.SUMMARY, split_zones=['Cell A'])
        self.assertEqual(plan.not_split, {})
        self.assertEqual({name: (z.purdue_level, sorted(z.member_ips)) for name, z in plan.zones.items()}, {
            'Cell A (control)': ('1', ['10.10.10.10', '10.10.10.11']),
            'Cell A (supervisory)': ('2', ['10.10.10.20']),
            'Office': ('', ['10.10.20.5']),
        })
        self.assertEqual([(f.source, f.destination, f.access) for f in plan.flows],
                         [('Cell A (supervisory)', 'Cell A (control)', ['write'])])
        self.assertEqual(plan.asset_levels, {'10.10.10.20': '2'})  # the zone's level is not the PLCs' own

    def test_without_a_zone_level_the_others_stay(self):
        plan = build_plan(self.ASSETS + [{'ip': '10.10.10.5', 'zone': 'Cell A', 'purdue_level': '1'}], self.FLOWS,
                          {}, split_zones=['Cell A'])
        self.assertEqual(sorted(plan.zones), ['Cell A', 'Cell A (control)', 'Cell A (supervisory)', 'Office'])
        self.assertEqual(sorted(plan.zones['Cell A'].member_ips), ['10.10.10.10', '10.10.10.11'])

    def test_many_port_scans_make_one_line(self):
        scans = [{'ip': f'10.10.20.{n}', 'from': 'Office', 'to': 'Cell A', 'ports': 1000 - n, 'hosts': 2}
                 for n in range(1, 6)]
        flows = [{'src': '10.10.20.5', 'dst': '10.10.10.10', 'proto': 'port scan'}]
        plan = build_plan(self.ASSETS, flows, {**self.SUMMARY, 'scans': scans})
        evidence = plan.flows[0].evidence
        self.assertIn('5 port scans, the largest from 10.10.20.1 (999 ports), 10.10.20.2 (998 ports), 10.10.20.3 '
                      '(997 ports) and 2 more', evidence)
        self.assertNotIn('Port scan from', evidence)
        plan = build_plan(self.ASSETS, flows, {**self.SUMMARY, 'scans': scans[:1]})
        self.assertIn('Port scan from 10.10.20.1: 999 TCP ports tried on 2 host(s)', plan.flows[0].evidence)
        # The scanned PLC is a target, not a server of "port scan"
        target = plan.hosts['10.10.10.10']
        self.assertEqual((target.serves, target.scanned_by), (set(), {'10.10.20.5'}))


class FunctionTableTest(SimpleTestCase):
    """Function names as the ICSNPP parsers write them (#67)."""

    def test_names(self):
        cases = [
            ('ethernet-ip', 'Set Attributes Single', 'write'),
            ('ethernet-ip', 'Write Tag Fragmented', 'write'),
            ('ethernet-ip', 'Initiate Download', 'program'),
            ('ethernet-ip', 'Execute PCCC Service', 'unclassified'),
            ('s7comm', 'PLC Start / Stop', 'control'),
            ('s7comm', 'PLC Copy Ram to Rom', 'program'),
            ('s7comm', 'Activates a PLC module', 'program'),
            ('omron-fins', 'Program Area Protect Clear', 'write'),
            ('omron-fins', 'Parameter Area File Transer', 'write'),
            ('omron-fins', 'Program Area File Transfer', 'program'),
            ('omron-fins', 'File Name Change', 'program'),
            ('omron-fins', 'Access Right Forced Acquire', 'control'),
            ('omron-fins', 'Error Log Read', 'read'),
            ('profinet', 'Read Implicit', 'read'),
            ('profinet', 'Connect', 'control'),
        ]
        self.assertEqual([(p, f, functions.classify(p, f)) for p, f, _c in cases], cases)


class PortScanTest(SimpleTestCase):
    """A scanner tries 120 ports on a PLC; three answer with data, one only completes the handshake."""

    def setUp(self):
        def conn(uid, src, port, state, history, data=10):
            return {'ts': T0, 'uid': uid, 'id.orig_h': src, 'id.resp_h': '10.10.10.10', 'id.resp_p': port,
                    'proto': 'tcp', 'service': None, 'conn_state': state, 'history': history,
                    'orig_bytes': data, 'resp_bytes': data}
        records = [conn(f'R{p}', '10.10.20.9', p, 'REJ', 'Sr', 0) for p in range(1000, 1120)]
        records += [conn('D1', '10.10.20.9', 80, 'SF', 'ShADadFf'), conn('D2', '10.10.20.9', 443, 'SF', 'ShADadFf'),
                    conn('D3', '10.10.20.9', 102, 'SF', 'ShADadFf'), conn('P1', '10.10.20.9', 8080, 'RSTO', 'ShR', 0)]
        # An ordinary client: a handshake without data to 8081 is a probe, its HTTP session is traffic
        records += [conn('P2', '10.10.20.5', 8081, 'RSTO', 'ShR', 0), conn('H1', '10.10.20.5', 80, 'SF', 'ShADadFf')]
        read = {'ts': T0, 'uid': 'D3', 'id.orig_h': '10.10.20.9', 'id.resp_h': '10.10.10.10', 'id.resp_p': 102,
                'is_orig': True, 'function_name': 'Read Variable'}
        # ICSNPP's HART-IP parser misreads the scanner's HTTP probe
        probe = {'ts': T0, 'uid': 'D1', 'id.orig_h': '10.10.20.9', 'id.resp_h': '10.10.10.10', 'id.resp_p': 80,
                 'header_message_type_message_type': 'Request', 'header_message_id': 'unknown-0x7f'}
        logs = {'conn': records, 's7comm': [read], 'hart_ip_general': [probe]}
        self.assets, self.flows, self.summary = zeek.to_observations(logs, ZONES)

    def test_scan_is_reported_and_collapsed(self):
        self.assertEqual(self.summary['scans'], [{'ip': '10.10.20.9', 'from': 'Control room', 'to': 'Cell PLCs',
                                                  'ports': 124, 'hosts': 1}])
        scanner = sorted((f['proto'], f.get('port'), f.get('func', '')) for f in self.flows
                         if f['src'] == '10.10.20.9')
        # Its S7 read stays; everything else it reached is one request without a port, the HART-IP request the
        # parser read in its probe to port 80 included
        self.assertEqual(scanner, [('port scan', None, ''), ('s7comm', 102, 'Read Variable')])
        self.assertEqual(next(f['count'] for f in self.flows if f['proto'] == 'port scan'), 2)
        self.assertFalse([f for f in self.flows if f['proto'] == 'hart-ip'])
        client = sorted(f.get('port') for f in self.flows if f['src'] == '10.10.20.5')
        self.assertEqual(client, [80])  # the probe to 8081 is not traffic
        # Answered ports are open ports, probe or not
        plc = next(a for a in self.assets if a['ip'] == '10.10.10.10')
        self.assertEqual(plc['open_ports'], [80, 102, 443, 8080, 8081])

    def test_plan_names_the_scan(self):
        plan = build_plan(self.assets, self.flows, self.summary)
        flow = next(f for f in plan.flows if f.source == 'Control room' and not f.protocol)
        self.assertEqual(flow.port_mappings, ['tcp/80'])  # the ordinary client's session, none of the scanned ports
        self.assertIn('Port scan from 10.10.20.9: 124 TCP ports tried on 1 host(s)', flow.evidence)
        self.assertNotIn('Protocol not recognised: port scan', flow.evidence)
        self.assertIn('Protocol not recognised: tcp/80', flow.evidence)


class ZoneMapLevelsTest(SimpleTestCase):
    """The HMI and the PLC in one zone map network: the cell's traffic is reported, and --split makes it flows."""

    ZONES = zeek.ZoneMap(networks={'10.10.10.0/24': 'Cell', '10.10.20.0/24': 'Cell'}, levels={'Cell': '1'},
                         address_levels={'10.10.10.10': '1', '10.10.20.5': '2'})

    def setUp(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_logs(tmp)
            self.assets, self.flows, self.summary = zeek.to_observations(zeek.read_logs(tmp), self.ZONES)

    def test_levels_go_to_addresses_and_zones(self):
        levels = {a['ip']: a.get('purdue_level') for a in self.assets}
        self.assertEqual(levels['10.10.20.5'], '2')
        self.assertIsNone(levels['10.10.10.99'])  # the network's level is the zone's, not every asset's
        self.assertIn({'name': 'Cell', 'purdue_level': '1'}, self.summary['zones'])
        plan = build_plan(self.assets, self.flows, self.summary)
        self.assertEqual(plan.zones['Cell'].purdue_level, '1')
        self.assertNotIn('10.10.10.99', plan.asset_levels)

    def test_traffic_inside_a_zone_is_reported(self):
        from netbox_ot.importers.observations import inside_zone_advice
        plan = build_plan(self.assets, self.flows, self.summary)
        self.assertFalse([f for f in plan.flows if f.source == f.destination])
        cell = plan.inside['Cell']
        self.assertEqual((cell.requests, cell.modifying), (5, 2))  # Modbus 3 + S7comm 2; a write and PLC Stop
        self.assertEqual(cell.modifying_senders, {'10.10.20.5'})
        self.assertIn('--split "Cell"', inside_zone_advice(cell))

    def test_split_from_zone_map_levels(self):
        plan = build_plan(self.assets, self.flows, self.summary, split_zones=['Cell'])
        flows = {(f.source, f.destination, f.protocol) for f in plan.flows}
        self.assertIn(('Cell (supervisory)', 'Cell (control)', 's7comm'), flows)
        self.assertIn(('Cell (supervisory)', 'Cell (control)', 'modbus-tcp'), flows)
        self.assertEqual(plan.not_split, {})

    def test_why_a_zone_is_not_split(self):
        assets = [{k: v for k, v in a.items() if k != 'purdue_level'} for a in self.assets]
        plan = build_plan(assets, self.flows, self.summary, split_zones=['Cell', 'Nowhere'])
        self.assertEqual(plan.not_split, {
            'Cell': "its assets are all in one band (control), the zone's level (1) counted for those without their "
                    "own",
            'Nowhere': 'no asset of the input is in this zone'})
        summary = {**self.summary, 'zones': []}
        plan = build_plan(assets, self.flows, summary, split_zones=['Cell'])
        self.assertEqual(plan.not_split, {'Cell': 'none of its assets has a Purdue level'})


def asset(name, ip, site):
    device = create_test_device(name, site=site)
    iface = Interface.objects.create(device=device, name='eth0', type='1000base-t')
    device.primary_ip4 = IPAddress.objects.create(address=f'{ip}/24', assigned_object=iface)
    device.save()
    return device


class ZeekImportCommandTest(TestCase):

    @classmethod
    def setUpTestData(cls):
        from users.models import User
        User.objects.create_superuser('admin')
        cls.site = Site.objects.create(name='Plant', slug='plant')
        cls.plc = asset('plc-1', '10.10.10.10', cls.site)
        cls.hmi = asset('hmi-1', '10.10.20.5', cls.site)
        cell = Zone.objects.create(name='Cell', slug='cell', site=cls.site, purdue_level='1')
        cell.prefixes.add(Prefix.objects.create(prefix='10.10.10.0/24', scope=cls.site))
        cell.devices.add(cls.plc)
        control = Zone.objects.create(name='Control room', slug='control-room', site=cls.site, purdue_level='2')
        control.devices.add(cls.hmi)

    def test_zone_map_from_netbox(self):
        zones = zone_map_from_netbox(self.site)
        self.assertEqual(zones.zone_of('10.10.10.10'), 'Cell')
        self.assertEqual(zones.zone_of('10.10.10.99'), 'Cell')  # prefix
        self.assertEqual(zones.zone_of('10.10.20.5'), 'Control room')  # member address
        self.assertIsNone(zones.zone_of('10.10.20.6'))  # no prefix for the control room

    def test_import_with_zone_map_and_unknown_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_logs(tmp)
            Path(tmp, 'zones.csv').write_text('192.168.50.0/24,MSP,,external\n10.10.30.0/24,Servers,3\n')
            report = Path(tmp, 'unknown.csv')
            out = StringIO()
            call_command('ot_import', tmp, '--site', 'plant', '--zone-map', str(Path(tmp, 'zones.csv')),
                         '--unknown-report', str(report), stdout=out)
            rows = list(csv.DictReader(report.open()))
        output = out.getvalue()
        self.assertIn('Zeek logs: conn (10), modbus (3), s7comm (3)', output)
        self.assertEqual(Zone.objects.get(name='MSP').zone_type, 'external')
        msp = Flow.objects.get(source_zone__name='MSP')
        self.assertEqual((msp.protocol, msp.remote_access, msp.port_mappings), ('rdp', True, ['tcp/3389']))
        s7 = Flow.objects.get(source_zone__name='Control room', destination_zone__name='Cell', protocol='s7comm')
        self.assertEqual(s7.access, ['read', 'control'])
        self.assertEqual(s7.first_seen.isoformat(), '2026-11-01T08:00:20+00:00')
        server = IndustrialService.objects.get(device=self.plc, protocol='s7comm', role='server')
        self.assertEqual(server.service.port_mappings, ['tcp/102'])
        # The unknown host in the cell comes first; the MSP laptop and the server are not in NetBox either
        self.assertEqual(rows[0]['ip'], '10.10.10.99')
        self.assertEqual((rows[0]['zone'], rows[0]['serves']), ('Cell', 'icmp, tcp/445'))  # ICMP has no port
        self.assertEqual({r['ip'] for r in rows}, {'10.10.10.99', '10.10.30.2', '192.168.50.7'})
        self.assertIn('Observed hosts not in NetBox: 3 (3 inside a zone)', output)

    def test_zone_level_is_not_copied_onto_devices(self):
        """A network line's level is the zone's; only an address line sets a device's Purdue level."""
        from netbox_ot.customfields import PURDUE_CF_NAME
        with tempfile.TemporaryDirectory() as tmp:
            write_logs(tmp)
            Path(tmp, 'zones.csv').write_text('10.10.20.0/24,Control room,1\n10.10.10.10,Cell,1\n')
            call_command('ot_import', tmp, '--site', 'plant', '--zone-map', str(Path(tmp, 'zones.csv')),
                         stdout=StringIO())
        self.hmi.refresh_from_db()
        self.plc.refresh_from_db()
        self.assertFalse(self.hmi.custom_field_data.get(PURDUE_CF_NAME))
        self.assertEqual(self.plc.custom_field_data.get(PURDUE_CF_NAME), '1')

    def test_unknown_import_files(self):
        """The bulk-import files load in NetBox's own import forms once a person named role and device type."""
        from dcim.forms import DeviceImportForm, InterfaceImportForm
        from dcim.models import Device
        from ipam.forms import IPAddressImportForm

        with tempfile.TemporaryDirectory() as tmp:
            write_logs(tmp)
            Path(tmp, 'zones.csv').write_text('192.168.50.0/24,MSP,,external\n10.10.30.0/24,Servers,3\n')
            out = StringIO()
            call_command('ot_import', tmp, '--site', 'plant', '--zone-map', str(Path(tmp, 'zones.csv')),
                         '--unknown-import', str(Path(tmp, 'import')), stdout=out)
            files = {p.name: list(csv.DictReader(p.open())) for p in sorted(Path(tmp, 'import').iterdir())}
        self.assertEqual(list(files), ['1-devices.csv', '2-interfaces.csv', '3-ip-addresses.csv'])
        # The MSP laptop is in an external zone: not a device of the plant
        self.assertEqual([d['name'] for d in files['1-devices.csv']],
                         ['unknown-10.10.10.99-plant', 'unknown-10.10.30.2-plant'])
        device = files['1-devices.csv'][0]
        self.assertEqual((device['role'], device['device_type'], device['site']), ('', '', 'Plant'))
        self.assertIn('fill in role, manufacturer, device_type in 1-devices.csv (names as NetBox shows them',
                      out.getvalue())
        self.assertIn('In zone Cell', device['description'])
        self.assertIn('serves icmp, tcp/445', device['description'])
        # The mask of the prefix NetBox has, else /32
        self.assertEqual([a['address'] for a in files['3-ip-addresses.csv']], ['10.10.10.99/24', '10.10.30.2/32'])
        self.assertIn('Bulk-import files for 2 unknown host(s)', out.getvalue())

        self.assertFalse(DeviceImportForm(device).is_valid())  # a person names what it is first
        known = self.plc
        for row in files['1-devices.csv']:
            row.update(role=known.role.name, manufacturer=known.device_type.manufacturer.name,
                       device_type=known.device_type.model)
        for form_class, name in ((DeviceImportForm, '1-devices.csv'), (InterfaceImportForm, '2-interfaces.csv'),
                                 (IPAddressImportForm, '3-ip-addresses.csv')):
            for row in files[name]:
                form = form_class(row)
                self.assertTrue(form.is_valid(), form.errors)
                form.save()
        created = Device.objects.get(name='unknown-10.10.10.99-plant')
        self.assertEqual(str(created.primary_ip4), '10.10.10.99/24')

    def test_unknown_import_for_a_second_plant(self):
        """A second plant on the same addresses: unique names, defaults for role and type, known addresses left out."""
        from dcim.forms import DeviceImportForm, InterfaceImportForm
        from dcim.models import Device
        from ipam.forms import IPAddressImportForm

        Site.objects.create(name='Plant 2', slug='plant-2')
        role, device_type = self.plc.role, self.plc.device_type
        with tempfile.TemporaryDirectory() as tmp:
            write_logs(tmp)
            Path(tmp, 'zones.csv').write_text('10.10.10.0/24,Cell,1,ot\n10.10.20.0/24,Control room,2,ot\n'
                                              '10.10.20.5,Control room,2,\n')
            out = StringIO()
            call_command('ot_import', tmp, '--site', 'plant-2', '--zone-map', str(Path(tmp, 'zones.csv')),
                         '--unknown-import', str(Path(tmp, 'import')), '--unknown-role', role.slug,
                         '--unknown-device-type', device_type.model, stdout=out)
            files = {p.name: list(csv.DictReader(p.open())) for p in sorted(Path(tmp, 'import').iterdir())}
            with self.assertRaisesRegex(CommandError, 'goes with --unknown-import'):
                call_command('ot_import', tmp, '--site', 'plant-2', '--unknown-role', role.slug, stdout=StringIO())
            with self.assertRaisesRegex(CommandError, 'not found in NetBox'):
                call_command('ot_import', tmp, '--site', 'plant-2', '--unknown-import', tmp,
                             '--unknown-device-type', 'nonexistent', stdout=StringIO())
        devices = {d['name']: d for d in files['1-devices.csv']}
        self.assertEqual(sorted(devices), ['unknown-10.10.10.10-plant-2', 'unknown-10.10.10.99-plant-2',
                                           'unknown-10.10.20.5-plant-2'])
        hmi = devices['unknown-10.10.20.5-plant-2']
        self.assertEqual((hmi['role'], hmi['manufacturer'], hmi['device_type'], hmi['cf_ot_purdue_level']),
                         (role.name, device_type.manufacturer.name, device_type.model, '2'))
        self.assertNotIn('fill in', out.getvalue())
        # The global table already holds the first plant's PLC and HMI addresses: left out, with the advice
        self.assertEqual([a['address'] for a in files['3-ip-addresses.csv']], ['10.10.10.99/24'])
        self.assertIn('2 address(es) already exist in the global table', out.getvalue())
        self.assertIn('10.10.20.5: 10.10.20.5/24 on hmi-1', out.getvalue())
        self.assertIn('Give each plant its own VRF and import with --vrf', out.getvalue())
        # The files load as they are; the interface import finds the device of this plant, not of the first one
        for form_class, name in ((DeviceImportForm, '1-devices.csv'), (InterfaceImportForm, '2-interfaces.csv'),
                                 (IPAddressImportForm, '3-ip-addresses.csv')):
            for row in files[name]:
                form = form_class(row)
                self.assertTrue(form.is_valid(), (name, form.errors))
                form.save()
        created = Device.objects.get(name='unknown-10.10.20.5-plant-2')
        self.assertEqual((created.site.slug, created.custom_field_data.get('ot_purdue_level')), ('plant-2', '2'))

    def test_capture_clock_not_set(self):
        """Packet times near 1970: imported as they are, with a warning."""
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'conn.log').write_text(json.dumps({
                'ts': 12.5, 'uid': 'C1', 'id.orig_h': '10.10.20.5', 'id.orig_p': 50000, 'id.resp_h': '10.10.10.10',
                'id.resp_p': 502, 'proto': 'tcp', 'service': 'modbus', 'conn_state': 'SF',
                'history': 'ShADadFf'}) + '\n')
            out = StringIO()
            call_command('ot_import', tmp, '--site', 'plant', '--dry-run', stdout=out)
        self.assertIn('1 flow(s) were first seen before 2000 (the earliest 1970-01-01T00:00:12.500000+00:00): the '
                      "capture's clock was not set", out.getvalue())

    def test_zeek_needs_zones(self):
        empty = Site.objects.create(name='Empty', slug='empty')
        with tempfile.TemporaryDirectory() as tmp:
            write_logs(tmp)
            # A first visit shows the networks of the capture and points at --suggest-zone-map
            out = StringIO()
            with self.assertRaisesRegex(CommandError, 'No zone to place these addresses in yet.*--suggest-zone-map'):
                call_command('ot_import', tmp, '--site', empty.slug, stdout=out)
            self.assertIn('10.10.10.0/24        2 host(s)        4 connection(s), in no zone; serves modbus (1), '
                          's7comm (1), tcp/445 (1)', out.getvalue())
            with self.assertRaisesRegex(CommandError, 'for Zeek logs'):
                call_command('ot_import', tmp, '--site', 'plant', '--format', 'observations',
                             '--zone-map', 'x.csv', stdout=StringIO())

    def test_suggest_zone_map(self):
        empty = Site.objects.create(name='Empty', slug='empty')
        with tempfile.TemporaryDirectory() as tmp:
            write_logs(tmp)
            draft = Path(tmp, 'draft.csv')
            out = StringIO()
            call_command('ot_import', tmp, '--site', empty.slug, '--suggest-zone-map', str(draft), stdout=out)
            self.assertIn('Draft zone map with 4 network(s)', out.getvalue())
            self.assertFalse(Zone.objects.filter(site=empty).exists())  # nothing imported
            lines = [line for line in draft.read_text().splitlines() if not line.startswith('#')]
            self.assertEqual(lines, ['network,zone,purdue_level,type', '10.10.10.0/24,10.10.10.0/24,,',
                                     '10.10.20.0/24,10.10.20.0/24,,', '10.10.30.0/24,10.10.30.0/24,,',
                                     '192.168.50.0/24,192.168.50.0/24,,'])
            self.assertIn('# 10.10.20.0/24: 1 host(s), 1 connection(s); serves rdp (1)', draft.read_text())
            # The draft is a valid zone map as it stands
            self.assertEqual(zeek.ZoneMap.from_csv(draft).zone_of('10.10.10.10'), '10.10.10.0/24')
            # With zones in NetBox only the networks no zone holds are left
            call_command('ot_import', tmp, '--site', 'plant', '--suggest-zone-map', str(draft), stdout=StringIO())
            lines = [line.split(',')[0] for line in draft.read_text().splitlines() if not line.startswith('#')]
            self.assertNotIn('10.10.10.0/24', lines)
