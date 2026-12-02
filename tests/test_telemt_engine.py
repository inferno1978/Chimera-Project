#!/usr/bin/env python3
"""
tests/test_telemt_engine.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/telemt_engine.py — управление движком Telemt
(порт «Свой бинарник» + CPU/RAM-лимиты MTProxyL).

Покрывает:
  1.  engine_state_load/save — источник движка.
  2.  limits_current/limits_apply/limits_remove — drop-in CPUQuota/MemoryMax.
  3.  engine_custom_install — валидация входа (url, sha256, нет бинарника).
  4.  engine_status_line — версия + источник + лимиты.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


class _TmpFixture(unittest.TestCase):

    def setUp(self):
        self._tmp = Path(tempfile.mkdtemp())
        import chimera.modules.telemt_engine as te
        self.te = te
        self._state = self._tmp / "telemt-engine.json"
        self._dropin = self._tmp / "limits.conf"
        self._bin = self._tmp / "telemt"
        self._bin.write_text("#!/bin/sh\n")
        self._bin_prev = self._tmp / "telemt.prev"
        self._p = [
            patch.object(te, "STATE_FILE", self._state),
            patch.object(te, "DROPIN_FILE", self._dropin),
            patch.object(te, "DROPIN_DIR", self._tmp),
            patch.object(te, "BIN_PATH", self._bin),
            patch.object(te, "BIN_PREV", self._bin_prev),
        ]
        for p in self._p:
            p.start()

    def tearDown(self):
        for p in self._p:
            p.stop()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)


class TestEngineState(_TmpFixture):

    def test_save_load_roundtrip(self):
        self.te.engine_state_save({"source": "custom", "url": "https://x/y.tar.gz"})
        st = self.te.engine_state_load()
        self.assertEqual(st["source"], "custom")
        self.assertEqual(st["url"], "https://x/y.tar.gz")

    def test_empty_when_no_file(self):
        self.assertEqual(self.te.engine_state_load(), {})

    def test_reset_source_release(self):
        self.te.engine_state_save({"source": "custom", "url": "https://x"})
        with patch.object(self.te, "_installed_version", return_value="3.5.7"):
            self.te.engine_reset_source_release()
        st = self.te.engine_state_load()
        self.assertEqual(st["source"], "release")
        self.assertEqual(st["url"], "")


class TestLimits(_TmpFixture):

    def test_no_limits_by_default(self):
        self.assertEqual(self.te.limits_current(), {"cpus": 0.0, "memory": ""})

    def test_apply_and_read_back(self):
        with patch.object(self.te, "_cpu_cores", return_value=4), \
             patch.object(self.te.subprocess, "run", return_value=None):
            ok, msg = self.te.limits_apply(2, "1G")
        self.assertTrue(ok, msg)
        self.assertIn("CPUQuota=200%", self._dropin.read_text())
        self.assertIn("MemoryMax=1G", self._dropin.read_text())
        cur = self.te.limits_current()
        self.assertEqual(cur["cpus"], 2.0)
        self.assertEqual(cur["memory"], "1G")

    def test_apply_cpu_only(self):
        with patch.object(self.te, "_cpu_cores", return_value=8), \
             patch.object(self.te.subprocess, "run", return_value=None):
            ok, _ = self.te.limits_apply(1.5, "")
        self.assertTrue(ok)
        self.assertIn("CPUQuota=150%", self._dropin.read_text())
        self.assertNotIn("MemoryMax", self._dropin.read_text())

    def test_reject_over_cores(self):
        with patch.object(self.te, "_cpu_cores", return_value=2):
            ok, msg = self.te.limits_apply(3, "1G")
        self.assertFalse(ok)
        self.assertIn("ядер", msg)

    def test_reject_bad_memory(self):
        ok, msg = self.te.limits_apply(1, "abc")
        self.assertFalse(ok)

    def test_remove(self):
        with patch.object(self.te, "_cpu_cores", return_value=4), \
             patch.object(self.te.subprocess, "run", return_value=None):
            self.te.limits_apply(1, "512M")
            ok, msg = self.te.limits_remove()
        self.assertTrue(ok)
        self.assertFalse(self._dropin.exists())
        self.assertEqual(self.te.limits_current(), {"cpus": 0.0, "memory": ""})

    def test_remove_when_absent(self):
        ok, msg = self.te.limits_remove()
        self.assertTrue(ok)


class TestCustomInstallValidation(_TmpFixture):
    """Валидация входа engine_custom_install (до сети)."""

    def test_reject_non_https(self):
        ok, msg = self.te.engine_custom_install("http://x/y")
        self.assertFalse(ok)
        self.assertIn("https", msg)

    def test_reject_bad_sha256(self):
        ok, msg = self.te.engine_custom_install("https://x/y", "zz")
        self.assertFalse(ok)
        self.assertIn("sha256", msg)

    def test_reject_no_binary(self):
        with patch.object(self.te, "BIN_PATH", self._tmp / "nope"):
            ok, msg = self.te.engine_custom_install("https://x/y")
            self.assertFalse(ok)
            self.assertIn("не найден", msg)


class TestStatusLine(_TmpFixture):

    def test_not_installed(self):
        with patch.object(self.te, "BIN_PATH", self._tmp / "nope"):
            self.assertIn("не установлен", self.te.engine_status_line())

    def test_release_plain(self):
        with patch.object(self.te, "_installed_version", return_value="3.5.7"):
            self.assertIn("3.5.7", self.te.engine_status_line())

    def test_custom_marked(self):
        self.te.engine_state_save({"source": "custom", "url": "https://x"})
        with patch.object(self.te, "_installed_version", return_value="3.5.9"):
            self.assertIn("своя сборка", self.te.engine_status_line())

    def test_limits_in_line(self):
        with patch.object(self.te, "_installed_version", return_value="3.5.7"), \
             patch.object(self.te, "limits_current",
                          return_value={"cpus": 2.0, "memory": "1G"}):
            line = self.te.engine_status_line()
            self.assertIn("CPU 2", line)
            self.assertIn("RAM 1G", line)


class TestRollback(_TmpFixture):

    def test_nothing_to_rollback(self):
        ok, msg = self.te.engine_rollback()
        self.assertFalse(ok)
        self.assertIn("нечего", msg)

    def test_rollback_restores_prev(self):
        self._bin_prev.write_text("#!/bin/sh\nprev\n")
        with patch.object(self.te.subprocess, "run", return_value=None), \
             patch.object(self.te, "_installed_version", return_value="3.5.6"):
            ok, msg = self.te.engine_rollback()
        self.assertTrue(ok, msg)
        self.assertIn("prev", self._bin.read_text())

    def test_rebuild_requires_custom(self):
        ok, msg = self.te.engine_rebuild()
        self.assertFalse(ok)
        self.assertIn("не custom", msg)


if __name__ == "__main__":
    unittest.main()
