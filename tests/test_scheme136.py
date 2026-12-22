import ast
import gzip
import io
import json
import os
import shutil
import tempfile
import threading
import types
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock
import vpngate_manager as manager


def installer_module():
    text = (manager.ROOT_DIR / 'install.sh').read_text()
    embedded = text.split("cat > /usr/bin/ml <<'EOF'\n", 1)[1].split('\nEOF', 1)[0]
    module = types.ModuleType('installer_ml')
    exec(compile(embedded, 'installer_ml', 'exec'), module.__dict__)
    return module


class Scheme136Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.logs = self.root / 'logs'
        self.logs.mkdir()
        patch = mock.patch.object(manager, 'DATA_DIR', self.root)
        patch.start()
        self.addCleanup(patch.stop)
        self.ml = installer_module()
        self.ml.INSTALL_DIR = str(self.root)
        (self.root / 'vpngate_data').mkdir()
        self.auth = self.root / 'ui_auth.json'
        self.cfg = dict(host='127.0.0.1', port=9182, secret_path='PreservedSecret',
                        username='OriginalUser', password='OriginalPassword', extra={'future': 42})
        self.addCleanup(manager._log_warned.clear)
        manager._log_warned.clear()

    def dayfile(self, age, data=b'{"original":1}\n'):
        name = (datetime.now().date() - timedelta(days=age)).isoformat()
        path = self.logs / (name + '.json')
        path.write_bytes(data)
        return path

    def test_changelog_history_retained(self):
        text = (manager.ROOT_DIR / 'CHANGELOG.md').read_text()
        for version in ('1.3.6', '1.3.5', '1.3.4', '1.3.3', '1.2.9', '1.1.0'):
            self.assertIn(version, text)

    def test_daily_log_cap_exact_bytes_and_no_read(self):
        with mock.patch.object(manager, 'LOG_DAILY_CAP', 200), mock.patch.object(Path, 'read_text', side_effect=AssertionError):
            manager.log_to_json('INFO', 'test', '汉字')
            path = self.day_path()
            size = path.stat().st_size
            with mock.patch.object(manager, 'LOG_DAILY_CAP', size * 2):
                manager.log_to_json('INFO', 'test', '汉字')
                self.assertEqual(path.stat().st_size, size * 2)
                manager.log_to_json('INFO', 'test', '汉字')
                self.assertEqual(path.stat().st_size, size * 2)

    def day_path(self):
        return self.logs / (manager.time.strftime('%Y-%m-%d') + '.json')

    def test_stat_failure_fails_closed_warns_once(self):
        path = self.dayfile(0)
        old = path.read_bytes()
        original = Path.stat
        def stat(p, *args, **kwargs):
            if p == path:
                raise PermissionError('stat denied')
            return original(p, *args, **kwargs)
        with mock.patch.object(Path, 'stat', stat), mock.patch('builtins.print') as warning:
            manager.log_to_json('INFO', 'test', 'x')
            manager.log_to_json('INFO', 'test', 'x')
        self.assertEqual(warning.call_count, 1)
        self.assertEqual(path.read_bytes(), old)

    def test_raw_window_compression_retention(self):
        paths = {age: self.dayfile(age) for age in (0, 1, 2, 3, 29, 30, 40)}
        manager.cleanup_old_logs(self.logs)
        for age in (0, 1, 2):
            self.assertTrue(paths[age].exists())
        for age in (3, 29):
            self.assertFalse(paths[age].exists())
            self.assertEqual(gzip.decompress(paths[age].with_suffix('.json.gz').read_bytes()), b'{"original":1}\n')
        for age in (30, 40):
            self.assertFalse(paths[age].exists())

    def test_crash_temp_and_both_present_recovery(self):
        for archive_data in (b'broken gzip', gzip.compress(b'stale data')):
            with self.subTest(archive=archive_data):
                path = self.dayfile(4)
                temp = path.with_suffix('.json.gz.tmp')
                temp.write_bytes(b'partial')
                archive = path.with_suffix('.json.gz')
                archive.write_bytes(archive_data)
                manager.cleanup_old_logs(self.logs)
                self.assertFalse(temp.exists())
                self.assertEqual(archive.read_bytes(), archive_data)
                unique = archive.with_name(archive.name[:-3] + ".1.gz")
                self.assertEqual(gzip.decompress(unique.read_bytes()), b'{"original":1}\n')
                self.assertFalse(path.exists())

    def test_gzip_outside_locks_and_source_mutation(self):
        path = self.dayfile(4)
        original = shutil.copyfileobj
        def copy(src, dst):
            acquired = []
            def check():
                with manager.lock, manager._LogFileLock():
                    acquired.append(True)
            thread = threading.Thread(target=check)
            thread.start()
            thread.join(3)
            self.assertEqual(acquired, [True])
            original(src, dst)
            path.write_bytes(b'changed')
        with mock.patch.object(manager.shutil, 'copyfileobj', side_effect=copy):
            manager.cleanup_old_logs(self.logs)
        self.assertEqual(path.read_bytes(), b'changed')
        self.assertFalse(path.with_suffix('.json.gz').exists())

    def test_compression_failure_preserves_source(self):
        path = self.dayfile(4)
        with mock.patch.object(manager.os, 'link', side_effect=OSError('install failed')):
            manager.cleanup_old_logs(self.logs)
        self.assertEqual(path.read_bytes(), b'{"original":1}\n')
        self.assertFalse(path.with_suffix('.json.gz.tmp').exists())

    def test_ceiling_prunes_oldest_closed_and_counts_temps(self):
        active = self.dayfile(0, b'a' * 20)
        recent = self.dayfile(1, b'b' * 20)
        oldest = self.dayfile(2, b'c' * 20)
        (self.logs / 'unrelated.tmp').write_bytes(b'x' * 10)
        with mock.patch.object(manager, 'LOG_TOTAL_CAP', 55):
            manager.cleanup_old_logs(self.logs)
        self.assertFalse(oldest.exists())
        self.assertTrue(recent.exists())
        self.assertTrue(active.exists())

    def test_low_disk_prunes_without_compression(self):
        path = self.dayfile(4, b'x' * 100)
        expired = self.dayfile(30)
        with mock.patch.object(manager.shutil, 'disk_usage', return_value=types.SimpleNamespace(free=255 * 1024 * 1024)), \
             mock.patch.object(manager, '_compress_log') as compress:
            manager.cleanup_old_logs(self.logs)
        compress.assert_not_called()
        self.assertTrue(path.exists())
        self.assertFalse(expired.exists())
        with mock.patch.object(manager.shutil, 'disk_usage', return_value=types.SimpleNamespace(free=0)), \
             mock.patch.object(manager, 'LOG_TOTAL_CAP', 10):
            manager.cleanup_old_logs(self.logs)
        self.assertFalse(path.exists())

    def test_active_over_ceiling_warns_and_survives(self):
        path = self.dayfile(0, b'x' * 100)
        with mock.patch.object(manager, 'LOG_TOTAL_CAP', 10), mock.patch('builtins.print') as warning:
            manager.cleanup_old_logs(self.logs)
        self.assertTrue(path.exists())
        self.assertTrue(warning.called)

    def test_independent_hourly_worker_and_main_wiring(self):
        with mock.patch.object(manager, 'cleanup_old_logs') as cleanup, \
             mock.patch.object(manager.time, 'sleep', side_effect=InterruptedError) as sleep:
            with self.assertRaises(InterruptedError):
                manager.log_maintenance_worker()
        cleanup.assert_called_once_with(self.logs)
        sleep.assert_called_once_with(3600)
        tree = ast.parse((manager.ROOT_DIR / 'vpngate_manager.py').read_text())
        main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
        self.assertIn('target=log_maintenance_worker', ast.unparse(main))
        self.assertIn('emit_pending_migration_notice()', ast.unparse(main))

    def test_migration_matrix_identity_and_idempotence(self):
        for host in ('127.0.0.1', 'localhost', '::1', '0.0.0.0', '::', '192.0.2.5', '2001:db8::5'):
            with self.subTest(host=host):
                self.auth.write_text(json.dumps(dict(self.cfg, host=host)))
                with redirect_stdout(io.StringIO()) as output:
                    cfg = manager.load_ui_config()
                    manager.load_ui_config()
                self.assertEqual(cfg['host'], '::' if host == '127.0.0.1' else host)
                for key in ('secret_path', 'username', 'password', 'extra'):
                    self.assertEqual(cfg[key], self.cfg[key])
                self.assertTrue(cfg['ui_host_136_migration_done'])
                self.assertEqual(output.getvalue().count('Panel bind migrated'), 0)
                self.assertEqual(manager._migration_notice_pending, host == '127.0.0.1')
                manager._migration_notice_pending = False

    def test_missing_host_and_new_config_default(self):
        with mock.patch.object(manager, 'UI_HOST', '::'):
            self.assertEqual(manager.load_ui_config()['host'], '::')
            self.auth.write_text(json.dumps({k: v for k, v in self.cfg.items() if k != 'host'}))
            self.assertEqual(manager.load_ui_config()['host'], '::')

    def test_menu_host_change_preserves_marker_and_identity(self):
        self.auth.write_text(json.dumps(self.cfg))
        migrated = manager.load_ui_config()
        ml_auth = self.root / 'vpngate_data/ui_auth.json'
        ml_auth.write_text(json.dumps(migrated))
        with mock.patch.object(self.ml, 'getch', return_value='1'), \
             mock.patch('builtins.input', return_value='1'), \
             mock.patch.object(self.ml, 'ask_restart'), redirect_stdout(io.StringIO()):
            self.ml.configure_web()
        cfg = json.loads(ml_auth.read_text())
        self.assertTrue(cfg['ui_host_136_migration_done'])
        self.auth.write_text(json.dumps(cfg))
        self.assertEqual(manager.load_ui_config()['host'], '127.0.0.1')
        for key in ('secret_path', 'username', 'password', 'extra'):
            self.assertEqual(cfg[key], self.cfg[key])

    def test_writers_preserve_unknown_keys_and_refuse_corrupt_files(self):
        ml_auth = self.root / 'vpngate_data/ui_auth.json'
        for path, writer in ((self.auth, lambda data: manager.write_json(self.auth, data)),
                             (ml_auth, self.ml.save_ui_cfg)):
            with self.subTest(path=path):
                path.write_text(json.dumps(dict(self.cfg, ui_host_136_migration_done=True)))
                updated = dict(self.cfg, ui_host_136_migration_done=True, port=9999)
                writer(updated)
                saved = json.loads(path.read_text())
                self.assertEqual(saved['extra'], self.cfg['extra'])
                self.assertTrue(saved['ui_host_136_migration_done'])
                for corrupt in (b'{broken', b'[]'):
                    path.write_bytes(corrupt)
                    with redirect_stdout(io.StringIO()):
                        try:
                            result = writer({'port': 1})
                        except ValueError:
                            result = False
                    self.assertFalse(result)
                    self.assertEqual(path.read_bytes(), corrupt)

    def test_corrupt_loader_preserves_bytes_and_fallback(self):
        self.auth.write_bytes(b'{broken')
        with redirect_stdout(io.StringIO()):
            cfg = manager.load_ui_config()
        self.assertEqual(cfg['host'], '127.0.0.1')
        self.assertEqual(self.auth.read_bytes(), b'{broken')

    def test_access_host_categories_port_secret(self):
        cfg = dict(self.cfg)
        v4, v6 = '8.8.8.8', '2606:4700:4700::1111'
        for host, expected in (
            ('::', [f'http://{v4}:9182/PreservedSecret/', f'http://[{v6}]:9182/PreservedSecret/']),
            ('0.0.0.0', [f'http://{v4}:9182/PreservedSecret/']),
            ('192.0.2.5', ['http://192.0.2.5:9182/PreservedSecret/']),
            ('2001:db8::5', ['http://[2001:db8::5]:9182/PreservedSecret/'])):
            self.assertEqual(self.ml.panel_access_lines(cfg, host, v4, v6), expected)
        for host in ('127.0.0.1', 'localhost', '::1'):
            lines = '\n'.join(self.ml.panel_access_lines(cfg, host, v4, v6))
            self.assertIn('loopback', lines)
            self.assertIn('ssh -L 9182:127.0.0.1:9182 root@8.8.8.8', lines)
            self.assertIn('http://127.0.0.1:9182/PreservedSecret/', lines)
            self.assertIn('ml ->', lines)

    def test_access_failure_states_no_working_url(self):
        for cfg, host in ((self.cfg, None), ({'_config_error': 'bad'}, '::')):
            lines = '\n'.join(self.ml.panel_access_lines(cfg, host, '8.8.8.8'))
            self.assertIn('could not be verified', lines)
            self.assertNotIn('http://', lines)
            self.assertNotIn('ssh -L', lines)
        for host in ('::', '0.0.0.0'):
            lines = '\n'.join(self.ml.panel_access_lines(self.cfg, host, 'garbage'))
            self.assertIn('could not be detected', lines)
            self.assertNotIn('http://', lines)

    def test_access_completion_and_status_use_shared_logic(self):
        source = (manager.ROOT_DIR / 'install.sh').read_text()
        self.assertIn('/usr/bin/ml --access', source)
        self.assertIn('print_panel_access(output=print_line)', source)
        with mock.patch.object(self.ml, 'load_ui_cfg', return_value=self.cfg), \
             mock.patch.object(self.ml, 'effective_panel_host', return_value=None), \
             mock.patch.object(self.ml.time, 'sleep'), \
             mock.patch.object(self.ml, 'get_public_ip') as public:
            output = []
            self.ml.print_panel_access(wait=True, output=output.append)
        public.assert_not_called()
        self.assertIn('could not be verified', ''.join(output))


    def test_full_config_write_allows_known_key_deletion(self) -> None:
        initial = dict(self.cfg, ui_host_136_migration_done=True)
        manager.write_json(self.auth, initial)
        replacement = dict(initial)
        replacement.pop("password")
        manager.write_json(self.auth, replacement)
        saved = json.loads(self.auth.read_text())
        self.assertNotIn("password", saved)
        self.assertEqual(self.cfg["extra"], saved["extra"])

    def test_missing_ml_config_uses_install_defaults(self) -> None:
        self.assertFalse((self.root / "vpngate_data/ui_auth.json").exists())
        cfg = self.ml.load_ui_cfg()
        self.assertIn("_config_error", cfg)
        self.assertFalse((self.root / "vpngate_data/ui_auth.json").exists())

    def test_false_migration_marker_is_not_treated_as_absent(self) -> None:
        self.auth.write_text(json.dumps(dict(self.cfg, ui_host_136_migration_done=False)))
        cfg = manager.load_ui_config()
        self.assertEqual("127.0.0.1", cfg["host"])
        self.assertFalse(cfg["ui_host_136_migration_done"])


    def test_migration_notice_queued_once_and_emitted_after_tee(self):
        manager._migration_notice_pending = False
        manager._migration_notice_emitted = False
        manager._config_save_warning_emitted = False
        self.auth.write_text(json.dumps(self.cfg))
        with mock.patch.object(manager, "write_json", side_effect=OSError("read-only")), mock.patch("builtins.print") as output:
            manager.load_ui_config()
            manager.load_ui_config()
        warnings = [str(call.args[0]) for call in output.call_args_list if "needs repair" in str(call.args[0])]
        self.assertEqual(len(warnings), 1)
        self.assertTrue(manager._migration_notice_pending)
        path = self.root / "vpngate.log"
        prior = manager.sys.stdout
        try:
            tee = manager.Tee(str(path))
            manager.sys.stdout = tee
            self.assertTrue(manager.emit_pending_migration_notice())
            self.assertFalse(manager.emit_pending_migration_notice())
            tee.file.close()
        finally:
            manager.sys.stdout = prior
        self.assertEqual(path.read_text().count("Panel bind migrated"), 1)
        self.assertTrue(manager._migration_notice_emitted)

    def test_ml_missing_config_refuses_defaults(self):
        ml_auth = self.root / "vpngate_data/ui_auth.json"
        self.assertFalse(ml_auth.exists())
        cfg = self.ml.load_ui_cfg()
        self.assertIn("_config_error", cfg)
        self.assertFalse(ml_auth.exists())
        with mock.patch.object(self.ml, "getch") as getch, redirect_stdout(io.StringIO()) as output:
            self.ml.configure_web()
        getch.assert_not_called()
        self.assertIn("not installed", output.getvalue())
        self.assertFalse(ml_auth.exists())

    def test_legacy_oversized_logs_keep_newest_tail(self):
        active = self.root / "vpngate.log"
        rotated = self.root / "vpngate.log.1"
        with mock.patch.object(manager, "TEE_LOG_CAP", 12):
            active.write_bytes(b"old-data\nNEW-ACTIVE-TAIL\n")
            rotated.write_bytes(b"old-data\nNEW-ROTATED-TAIL\n")
            output = io.StringIO()
            with mock.patch.object(manager.sys, "stdout", output):
                tee = manager.Tee(str(active))
                self.assertLessEqual(active.stat().st_size, 12)
                self.assertLessEqual(rotated.stat().st_size, 12)
                self.assertTrue(active.read_bytes().endswith(b"TAIL\n"))
                self.assertTrue(rotated.read_bytes().endswith(b"TAIL\n"))
                tee.file.close()

    def test_archive_existing_name_is_never_overwritten(self):
        path = self.dayfile(5, b"new source\n")
        archive = path.with_suffix(".json.gz")
        archive.write_bytes(gzip.compress(b"existing archive\n"))
        manager.cleanup_old_logs(self.logs)
        self.assertEqual(gzip.decompress(archive.read_bytes()), b"existing archive\n")
        second = archive.with_name(archive.name[:-3] + ".1.gz")
        self.assertEqual(gzip.decompress(second.read_bytes()), b"new source\n")
        self.assertFalse(path.exists())

    def test_effective_panel_host_canonical_ipv6_and_loopback(self):
        proc = "header\n  0: 00000000000000000000000001000000:2262 00000000000000000000000000000000:0000 0A 0 0 0 100 0 0\n"
        opener = mock.MagicMock()
        opener.open.return_value.__enter__.return_value.status = 200
        with mock.patch("builtins.open", mock.mock_open(read_data=proc)), \
             mock.patch("urllib.request.build_opener", return_value=opener):
            result = self.ml.effective_panel_host(dict(self.cfg, host="0:0:0:0:0:0:0:1", port=8802))
        self.assertEqual(result, "::1")
        self.assertIn("http://[::1]:8802/PreservedSecret/", opener.open.call_args.args[0])

    def test_corrupt_config_connect_persist_does_not_raise_or_overwrite(self):
        self.auth.write_bytes(b"{broken-original")
        previous = manager._connection_config_warning_emitted
        manager._connection_config_warning_emitted = False
        try:
            with redirect_stdout(io.StringIO()):
                self.assertFalse(manager.persist_connection_config(self.auth, dict(self.cfg, connection_enabled=True)))
            self.assertEqual(self.auth.read_bytes(), b"{broken-original")
        finally:
            manager._connection_config_warning_emitted = previous

    def test_secret_reset_access_urls_never_have_invalid_host(self):
        for host in ("::", "0.0.0.0"):
            lines = self.ml.panel_access_lines(dict(self.cfg, secret_path=""), host, "8.8.8.8", "2606:4700:4700::1111")
            self.assertFalse(any("[::]" in line or "//:" in line for line in lines))
            self.assertFalse(any(line.startswith("http://") for line in lines))

    def test_install_script_has_one_complete_fresh_file_initializer(self) -> None:
        source = (manager.ROOT_DIR / "install.sh").read_text()
        self.assertEqual(1, source.count('cat > /usr/bin/ml <<\'EOF\''))
        self.assertEqual(1, source.count('cfg = {\n    "host": "::",'))
        self.assertIn('    "host": "::",\n    "ui_host_136_migration_done": True,', source)

    def test_log_lock_creates_missing_directory_and_has_thread_fallback(self) -> None:
        import shutil as _shutil
        _shutil.rmtree(self.logs)
        with mock.patch.object(manager, "fcntl", None):
            with manager._LogFileLock():
                self.assertTrue(self.logs.exists())

    def test_tee_write_survives_deleted_path(self) -> None:
        path = self.root / "vpngate.log"
        output = io.StringIO()
        with mock.patch.object(manager.sys, "stdout", output):
            tee = manager.Tee(str(path))
            path.unlink()
            tee.write("still works\\n")
            tee.flush()
            tee.file.close()
        self.assertEqual("still works\\n", output.getvalue())
        self.assertTrue(path.exists())


if __name__ == '__main__':
    unittest.main()
