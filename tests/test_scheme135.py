import importlib.util
import base64
import json
import http.client
import csv
import tempfile
import unittest
import urllib.error
from pathlib import Path

import vpngate_manager as manager

spec = importlib.util.spec_from_file_location("mirror135", Path(__file__).resolve().parents[1] / "scripts" / "build_vpngate_mirror.py")
mirror = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mirror)


class Scheme135RemainingTests(unittest.TestCase):
    def test_error_code_extraction_release_messages(self):
        messages = [
            '[错误代码 2009] [ERR_OVPN_TUN_NOT_AVAILABLE] TUN device busy',
            '[错误代码 2001] [ERR_OVPN_CMD_NOT_FOUND] openvpn command not found',
            '[错误代码 2002] [ERR_OVPN_START_FAILED] openvpn start failed',
        ]
        for expected, message in zip(('2009', '2001', '2002'), messages):
            with self.subTest(expected=expected):
                actual = manager.openvpn_error_code(message)
                self.assertIsNotNone(actual)
                self.assertEqual(expected, actual)

    def test_ui_host_is_preserved_and_fresh_default_is_localhost(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            auth = data_dir / 'ui_auth.json'
            auth.write_text(json.dumps({'host': '::', 'username': 'u', 'password': 'p'}), encoding='utf-8')
            with mock.patch.object(manager, 'DATA_DIR', data_dir):
                self.assertEqual('::', manager.load_ui_config()['host'])
            auth.unlink()
            with mock.patch.object(manager, 'DATA_DIR', data_dir), mock.patch.object(manager, 'UI_HOST', '127.0.0.1'):
                self.assertEqual('127.0.0.1', manager.load_ui_config()['host'])

    def test_http_503_is_transient(self):
        self.assertEqual("transient", mirror.classify_failure(urllib.error.HTTPError("x", 503, "busy", {}, None)))

    def test_http_404_is_validation(self):
        self.assertEqual("validation", mirror.classify_failure(urllib.error.HTTPError("x", 404, "no", {}, None)))

    def test_unknown_error_is_not_retryable(self):
        self.assertEqual("unknown", mirror.classify_failure(RuntimeError("x")))

    def test_incomplete_read_keeps_exception_partial_bytes(self):
        from unittest import mock
        class Response:
            status = 200
            headers = {}
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, size): raise http.client.IncompleteRead(b'truncated-body', 10)
        with mock.patch.object(mirror.urllib.request, 'urlopen', return_value=Response()):
            with self.assertRaises(http.client.IncompleteRead) as caught:
                mirror.fetch_snapshot('https://example.invalid/snapshot', 1)
        self.assertEqual(b'truncated-body', caught.exception.snapshot_bytes)

    def test_login_backoff_uses_canonical_key(self):
        manager._login_backoff.clear()
        key, delay = manager.reserve_login_slot("192.0.2.1")
        self.assertEqual(("192.0.2.1", "/api/login"), key)
        self.assertEqual(0, delay)
        manager.clear_login_backoff(key)

    def test_backoff_clear_only_removes_selected_key(self):
        manager._login_backoff.clear()
        a, _ = manager.reserve_login_slot("192.0.2.1")
        b, _ = manager.reserve_login_slot("192.0.2.2")
        manager.clear_login_backoff(a)
        self.assertNotIn(a, manager._login_backoff)
        self.assertIn(b, manager._login_backoff)
        manager.clear_login_backoff(b)


if __name__ == "__main__":
    unittest.main()

class Scheme135GTests(unittest.TestCase):
    def test_structured_exemption_does_not_trust_log_tail(self):
        self.assertFalse(manager.probe_result_is_exempt({'probe_message': '[错误代码 2009] remote says cannot allocate tun'}))
        self.assertFalse(manager.probe_result_is_exempt({'probe_message': 'TLS handshake failed', 'provenance': {}}))
        self.assertTrue(manager.probe_result_is_exempt({'probe_message': 'openvpn missing', 'provenance': {'popen_exception': 'FileNotFoundError'}}))

    def test_pause_state_missing_and_corrupt_semantics(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as td, mock.patch.object(manager, 'PROBE_PAUSE_FILE', Path(td) / 'pause.json'):
            manager._probe_pause_state_loaded = False
            manager.load_probe_pause_state()
            self.assertFalse(manager.probe_is_paused())
            Path(td, 'pause.json').write_text('{bad', encoding='utf-8')
            manager._probe_pause_state_loaded = False
            manager.load_probe_pause_state()
            self.assertTrue(manager.probe_is_paused())

    def test_login_backoff_reservation_is_bounded(self):
        manager._login_backoff.clear()
        key = ('192.0.2.9', '/api/login')
        manager._login_backoff[key] = (6, manager.time.time() + 10000, manager.time.time())
        reserved_key, delay = manager.reserve_login_slot('192.0.2.9')
        self.assertEqual(key, reserved_key)
        self.assertLessEqual(delay, 30)
        manager.clear_login_backoff(key)

    def test_probe_fault_clears_and_episode_decays(self):
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as td, mock.patch.object(manager, 'PROBE_PAUSE_FILE', Path(td) / 'pause.json'), mock.patch.object(manager, 'log_to_json'):
            manager._probe_pause_state_loaded = True
            manager.probe_pause_state.update({'paused': False, 'events': [], 'continuous_since': 0, 'episode': 0, 'started_at': 0})
            manager.record_probe_exemption('openvpn-command-missing', incident=True, automatic=True)
            self.assertTrue(manager.probe_pause_state['continuous_since'])
            manager.probe_pause_state['continuous_since'] = 0
            manager.probe_pause_state['started_at'] = manager.time.time() - 25 * 3600
            manager.probe_pause_state['episode'] = 4
            manager._pause_probing('again', manager.time.time())
            self.assertEqual(1, manager.probe_pause_state['episode'])

    def test_probe_incident_rearms_continuous_cap_after_recovery(self):
        from unittest import mock
        now = 1_800_000_000.0
        manager._probe_pause_state_loaded = True
        manager.probe_pause_state.update({
            'paused': False, 'events': [now - 10], 'continuous_since': 0.0,
            'episode': 1, 'started_at': 0, 'reason': '', 'recheck_successes': 0,
        })
        with mock.patch.object(manager.time, 'time', return_value=now), \
             mock.patch.object(manager, '_probe_pause_save'), \
             mock.patch.object(manager, 'log_to_json'):
            manager.record_probe_exemption('openvpn-command-missing', incident=True)
        self.assertEqual(now, manager.probe_pause_state['continuous_since'])

        later = now + manager.PROBE_PAUSE_WINDOW_SECONDS
        with mock.patch.object(manager.time, 'time', return_value=later), \
             mock.patch.object(manager, '_probe_pause_save'), \
             mock.patch.object(manager, 'log_to_json'):
            self.assertTrue(manager.record_probe_exemption('openvpn-command-missing', incident=False))
        self.assertTrue(manager.probe_pause_state['paused'])

    def test_recheck_allocation_is_tagged(self):
        import json
        from unittest import mock
        seen = []
        with mock.patch.object(manager, 'log_to_json', side_effect=lambda *a: seen.append(a)), mock.patch.object(manager.os.path, 'exists', return_value=False):
            idx = manager.get_free_test_index('', 'recheck')
            manager.release_test_index(idx)
        payloads = [json.loads(call[2]) for call in seen if len(call) > 2 and isinstance(call[2], str) and call[2].startswith('{')]
        self.assertTrue(payloads)
        self.assertTrue(all(item['source'] == 'recheck' for item in payloads))

    def test_snapshot_lf_crlf_equivalence(self):
        import snapshot_utils
        config = 'client\nremote 192.0.2.1 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n</ca>\n<cert>\n-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN PRIVATE KEY-----\nYQ==\n-----END PRIVATE KEY-----\n</key>\n'
        columns = 'HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64'
        row = 'host,192.0.2.1,1,1,1,Country,XX,1,' + base64.b64encode(config.encode()).decode()
        lf = '#' + columns + '\n' + row + '\n'
        lf_rows = snapshot_utils.parse_and_validate_snapshot(lf)
        crlf_rows = snapshot_utils.parse_and_validate_snapshot(lf.replace('\n', '\r\n'))
        self.assertEqual(lf_rows, crlf_rows)
        self.assertEqual(1, len(lf_rows))
        with self.assertRaises((ValueError, csv.Error)):
            snapshot_utils.parse_and_validate_snapshot(lf.replace('\n', '\r'))
