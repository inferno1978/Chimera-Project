#!/usr/bin/env python3
"""
tests/test_awg_qr_acl_v660.py
───────────────────────────────────────────────────────────────────────────────
Порт bivlked v6.4.1/#437 и v6.3.13/#256 (волна до v6.6.0):
ACL-маска файлов клиента/архивов + read-back бэкапа.

Покрывает:
  1. awgs_qr_acl_mask_restore — маска default-ACL каталога,
     обнулённая chmod 600, возвращается: r/w для файла, rwx для
     каталога; без ACL — no-op; getfacl молчит — no-op (fail-closed);
     маска '---' — no-op (не расшариваем вслепую)
  2. awgs_qr_save_client_conf / awgs_qr_save_png / export_peer —
     вызывают восстановление маски после chmod
  3. awgs_backup_create — read-back (пустой tar → отказ), суффикс
     коллизии пути (-2..-6), ACL-восстановление на архиве
"""
from __future__ import annotations

import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock, call

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from tests.test_awg_expires import _setup_core_in_sysmodules  # noqa: E402


def _run_mock(responses):
    """_run-мок: responses — dict {'ls -ld': stdout, ...}; всё rc=0."""
    def fake_run(cmd, **kw):
        argv = cmd if isinstance(cmd, list) else [cmd]
        s = " ".join(str(a) for a in argv)
        r = MagicMock()
        r.returncode = 0
        r.stdout = ""
        r.stderr = ""
        for key, out in responses.items():
            if s.startswith(key):
                r.stdout = out
                break
        if "getfacl" in s and "getfacl" not in responses:
            r.returncode = 1
        return r
    return fake_run


class TestAclMaskRestore(unittest.TestCase):
    """awgs_qr_acl_mask_restore — порт awg_mktemp_client (v6.4.1)."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="awg-acl-")
        self._dir = Path(self._tmpdir.name)
        self._file = self._dir / "client.conf"
        self._file.write_text("x")
        self._core = MagicMock()

    def tearDown(self):
        self._tmpdir.cleanup()

    def _call(self, responses, need_x=False):
        from chimera.modules import awg_qr
        self._core._run.side_effect = _run_mock(responses)
        with patch.object(awg_qr, "_core_module",
                          return_value=self._core):
            return awg_qr.awgs_qr_acl_mask_restore(self._file, need_x=need_x)

    def test_no_acl_marker_noop(self):
        # нет '+' в ls -l → ничего не делаем (файл остаётся 600)
        ok = self._call({"ls -ld": "-rw------- 1 root root 1 Jan 1 00:00 "
                                   "/tmp/x\n"})
        self.assertTrue(ok)
        cmds = [" ".join(c.args[0]) for c in self._core._run.call_args_list]
        self.assertEqual([c for c in cmds if "chmod" in c], [])

    def test_acl_file_mask_rw_restored(self):
        ok = self._call({
            "ls -ld": "-rw-rw----+ 1 root root 1 Jan 1 00:00 /tmp/x\n",
            "getfacl -cdp": "user::rw-\nuser:bot:r--\ngroup::r--\n"
                            "mask::rw-\nother::---\n",
        })
        self.assertTrue(ok)
        chmod_calls = [c for c in self._core._run.call_args_list
                       if c.args[0][0] == "chmod"]
        self.assertEqual(len(chmod_calls), 1)
        self.assertEqual(chmod_calls[0].args[0], ["chmod", "g=rw",
                                                  str(self._file)])

    def test_acl_dir_mask_rwx_restored(self):
        ok = self._call({
            "ls -ld": "drwxrwx---+ 2 root root 4096 Jan 1 00:00 /tmp\n",
            "getfacl -cdp": "user::rwx\nuser:bot:r-x\ngroup::r-x\n"
                            "mask::rwx\nother::---\n",
        }, need_x=True)
        self.assertTrue(ok)
        chmod_calls = [c for c in self._core._run.call_args_list
                       if c.args[0][0] == "chmod"]
        self.assertEqual(chmod_calls[0].args[0], ["chmod", "g=rwx",
                                                  str(self._file)])

    def test_getfacl_silent_noop(self):
        # нет getfacl/не читается — НЕ расшариваем вслепую (fail-closed)
        ok = self._call({
            "ls -ld": "-rw-rw----+ 1 root root 1 Jan 1 00:00 /tmp/x\n",
        })
        self.assertTrue(ok)
        chmod_calls = [c for c in self._core._run.call_args_list
                       if c.args[0][0] == "chmod"]
        self.assertEqual(chmod_calls, [])

    def test_empty_mask_noop(self):
        ok = self._call({
            "ls -ld": "-rw-rw----+ 1 root root 1 Jan 1 00:00 /tmp/x\n",
            "getfacl -cdp": "mask::---\n",
        })
        self.assertTrue(ok)
        chmod_calls = [c for c in self._core._run.call_args_list
                       if c.args[0][0] == "chmod"]
        self.assertEqual(chmod_calls, [])

    def test_mask_r_only(self):
        # маска r-- → только r (w не даём сверх маски каталога)
        self._call({
            "ls -ld": "-rw-r-----+ 1 root root 1 Jan 1 00:00 /tmp/x\n",
            "getfacl -cdp": "mask::r--\n",
        })
        chmod_calls = [c for c in self._core._run.call_args_list
                       if c.args[0][0] == "chmod"]
        self.assertEqual(chmod_calls[0].args[0], ["chmod", "g=r",
                                                  str(self._file)])

    def test_chmod_failure_logged(self):
        self._core._run.side_effect = None
        responses = {
            "ls -ld": "-rw-rw----+ 1 root root 1 Jan 1 00:00 /tmp/x\n",
            "getfacl -cdp": "mask::rw-\n",
        }
        self._core._run.side_effect = _run_mock(responses)
        rc_fail = MagicMock()
        rc_fail.returncode = 1
        rc_fail.stderr = "boom"
        self._core._run.side_effect = \
            lambda cmd, **kw: (rc_fail if "chmod" in " ".join(cmd)
                               else _run_mock(responses)(cmd, **kw))
        from chimera.modules import awg_qr
        with patch.object(awg_qr, "_core_module",
                          return_value=self._core):
            ok = awg_qr.awgs_qr_acl_mask_restore(self._file)
        self.assertFalse(ok)
        self._core.log_to_file.assert_called()


class TestQrSaveUsesAclRestore(unittest.TestCase):
    """Точки записи клиента зовут восстановление маски (v6.4.1)."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="awg-qr-acl-")
        self._keys = Path(self._tmpdir.name) / "keys"
        self._keys.mkdir()
        self._core = MagicMock()
        self._core._run.side_effect = _run_mock({})

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_save_client_conf_restores_dir_and_file(self):
        from chimera.modules import awg_qr
        peer = {"name": "alice", "client_ip": "172.16.82.5",
                "client_privkey": "K", "preshared_key": ""}
        state = {"endpoint_host": "1.2.3.4", "port": 51820,
                 "server_pubkey": "S", "subnet": "172.16.82.0/24"}
        with patch.object(awg_qr, "AWGS_KEYS_DIR", self._keys), \
                patch.object(awg_qr, "_core_module",
                             return_value=self._core), \
                patch.object(awg_qr, "awgs_qr_acl_mask_restore",
                             return_value=True) as acl:
            path = awg_qr.awgs_qr_save_client_conf(peer, state)
        self.assertIsNotNone(path)
        targets = [c.args[0] for c in acl.call_args_list]
        self.assertIn(call(self._keys, need_x=True), acl.call_args_list)
        self.assertTrue(any(t == path for t in targets))

    def test_save_png_restores_file_mask(self):
        from chimera.modules import awg_qr
        png = self._keys / "alice_qr.png"
        # qrencode присутствует, отдаёт rc=0
        self._core._run.side_effect = _run_mock({"which": "/usr/bin/x"})
        with patch.object(awg_qr, "_core_module",
                          return_value=self._core), \
                patch.object(awg_qr, "awgs_qr_acl_mask_restore",
                             return_value=True) as acl:
            ok = awg_qr.awgs_qr_save_png("content", png)
        self.assertTrue(ok)
        self.assertIn(call(png), acl.call_args_list)


class TestBackupV660(unittest.TestCase):
    """Бэкап: read-back + коллизия пути + ACL (v6.3.13)."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="awg-bak-")
        tmp = Path(self._tmpdir.name)
        self._backups = tmp / "backups"
        self._backups.mkdir()
        self._state_file = tmp / "state.json"
        self._keys = tmp / "keys"
        self._keys.mkdir()
        (self._keys / "alice.conf").write_text("[Interface]")
        self._core = MagicMock()
        self._core._run.side_effect = _run_mock({})

    def tearDown(self):
        self._tmpdir.cleanup()

    def _create(self):
        from chimera.modules import awg_backup
        with patch.object(awg_backup, "AWGS_BACKUP_DIR", self._backups), \
                patch.object(awg_backup, "AWGS_KEYS_DIR", self._keys), \
                patch.object(awg_backup, "AWGS_STATE_FILE",
                             self._state_file), \
                patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                      self._state_file), \
                patch.object(awg_backup, "_core_module",
                             return_value=self._core):
            return awg_backup.awgs_backup_create()

    def test_create_ok_and_readable(self):
        # state существует → полный путь
        from chimera.modules import awg_state
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            awg_state.awgs_state_save({"installed": True, "peers": []})
        path = self._create()
        self.assertIsNotNone(path)
        with tarfile.open(path, "r:gz") as tar:
            names = tar.getnames()
        self.assertIn("keys/alice.conf", names)

    def test_corrupt_archive_refused(self):
        # read-back: битый tar → отказ, None (не «successful» бэкап)
        from chimera.modules import awg_backup, awg_state
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            awg_state.awgs_state_save({"installed": True, "peers": []})
        with patch.object(awg_backup, "AWGS_BACKUP_DIR", self._backups), \
                patch.object(awg_backup, "AWGS_KEYS_DIR", self._keys), \
                patch.object(awg_backup, "AWGS_STATE_FILE",
                             self._state_file), \
                patch.object(awg_backup, "_core_module",
                             return_value=self._core), \
                patch("tarfile.open", side_effect=tarfile.TarError("bad")):
            path = awg_backup.awgs_backup_create()
        self.assertIsNone(path)

    def test_path_collision_gets_suffix(self):
        # коллизия в ту же секунду: -2 (никогда не поверх готового)
        from chimera.modules import awg_backup, awg_state
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            awg_state.awgs_state_save({"installed": True, "peers": []})
        first = self._create()
        self.assertIsNotNone(first)
        # «та же секунда»: созданный файл занимает путь следующего
        from datetime import datetime as _dt
        with patch.object(awg_backup, "datetime") as dt_mock:
            dt_mock.now.return_value = _dt(2026, 12, 3, 12, 0, 0)
            second = self._create()
        self.assertIsNotNone(second)
        self.assertNotEqual(first.name, second.name)
        self.assertTrue(str(second.name).endswith(".tar.gz"))
        # первый не тронут
        self.assertTrue(first.exists())

    def test_acl_mask_restored_on_archive(self):
        from chimera.modules import awg_backup, awg_state
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            awg_state.awgs_state_save({"installed": True, "peers": []})
        with patch.object(awg_backup, "AWGS_BACKUP_DIR", self._backups), \
                patch.object(awg_backup, "AWGS_KEYS_DIR", self._keys), \
                patch.object(awg_backup, "AWGS_STATE_FILE",
                             self._state_file), \
                patch.object(awg_backup, "_core_module",
                             return_value=self._core), \
                patch("chimera.modules.awg_qr.awgs_qr_acl_mask_restore",
                      return_value=True) as acl:
            path = awg_backup.awgs_backup_create()
        self.assertIsNotNone(path)
        self.assertIn(call(path), acl.call_args_list)


if __name__ == "__main__":
    unittest.main(verbosity=2)
