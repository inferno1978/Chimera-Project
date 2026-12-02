#!/usr/bin/env python3
"""
tests/test_telemt_dc_watch.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/telemt_dc_watch.py — DC-watchdog Telemt
(порт DC-рестарта MTProxyL).

Покрывает:
  1.  _validate_cfg — нормализация порогов/интервалов.
  2.  _restart_pause — охлаждение, удвоение после «не поднялось», потолок.
  3.  dc_watch_cycle — вердикты, уведомления при ИЗМЕНЕНИИ, лестница
      рестартов (streak → restart → cooldown), API недоступен.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

DC_JSON_OK = (0, {"middle_proxy_enabled": True, "dcs": [
    {"dc": 1, "rtt_ms": 10.0, "alive_writers": 4, "required_writers": 4},
    {"dc": 2, "rtt_ms": 20.0, "alive_writers": 4, "required_writers": 4},
]})
DC_JSON_LOW = (0, {"middle_proxy_enabled": True, "dcs": [
    {"dc": 1, "rtt_ms": 10.0, "alive_writers": 1, "required_writers": 4},
    {"dc": 2, "rtt_ms": 20.0, "alive_writers": 1, "required_writers": 4},
]})
DC_JSON_DEAD = (0, {"middle_proxy_enabled": True, "dcs": [
    {"dc": 1, "rtt_ms": 10.0, "alive_writers": 0, "required_writers": 4},
]})


class _CycleFixture(unittest.TestCase):
    """Общая обвязка: tmp-пути конфига/стейта + патч сервисных вызовов."""

    def setUp(self):
        self._tmp = Path(tempfile.mkdtemp())
        import chimera.modules.telemt_dc_watch as dw
        self.dw = dw
        self._cfg = self._tmp / "telemt-dc-watch.json"
        self._state = self._tmp / "telemt-dc-watch-state.json"
        self._xray_state = self._tmp / "state.json"
        self._xray_state.write_text("{}")
        self._p = [
            patch.object(dw, "_WD_CONFIG", self._cfg),
            patch.object(dw, "_WD_STATE", self._state),
            patch.object(dw, "_XRAY_STATE", self._xray_state),
            patch.object(dw, "_LOG", self._tmp / "watch.log"),
        ]
        for p in self._p:
            p.start()
        # сервисные вызовы — заглушки по умолчанию
        self._systemctl_calls: list = []
        self._tg_events: list = []

        class _R:
            returncode = 0
            stdout = "active"
            stderr = ""

        def _sh_fake(cmd, timeout=30):
            self._systemctl_calls.append(cmd)
            return _R()

        self._sh_p = patch.object(dw, "_sh", side_effect=_sh_fake)
        self._sh_p.start()
        self._tg_p = patch.object(dw, "_tg_event",
                                  side_effect=lambda e, d="", cfg=None:
                                  self._tg_events.append((e, d)))
        self._tg_p.start()

    def tearDown(self):
        for p in (self._sh_p, self._tg_p, *self._p):
            p.stop()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _write_cfg(self, **over):
        cfg = dict(self.dw.DEFAULTS)
        cfg.update(over)
        self._cfg.write_text(json.dumps(cfg))

    def _cycle(self, api_result, force=False):
        with patch.object(self.dw, "_api_get_dcs", return_value=api_result):
            return self.dw.dc_watch_cycle(force=force)


class TestValidateCfg(unittest.TestCase):

    def test_clamps(self):
        from chimera.modules.telemt_dc_watch import _validate_cfg
        c = _validate_cfg({"interval_minutes": 0, "threshold_pct": 150,
                           "restart_threshold_pct": -3, "restart_confirm": 99,
                           "cooldown_minutes": -1, "max_pause_minutes": 99999,
                           "notify": "sms", "restart_enabled": "yes"})
        self.assertEqual(c["interval_minutes"], 1)
        self.assertEqual(c["threshold_pct"], 100)
        self.assertEqual(c["restart_threshold_pct"], 0)
        self.assertEqual(c["restart_confirm"], 10)
        self.assertEqual(c["cooldown_minutes"], 1)
        self.assertEqual(c["max_pause_minutes"], 1440)
        self.assertEqual(c["notify"], "tg")
        self.assertTrue(c["restart_enabled"] is True)


class TestRestartPause(unittest.TestCase):

    def test_base_cooldown(self):
        from chimera.modules.telemt_dc_watch import _restart_pause, DEFAULTS
        self.assertEqual(_restart_pause(DEFAULTS, {"restarts": 0}), 5)
        self.assertEqual(_restart_pause(DEFAULTS, {"restarts": 1, "cov": 50}), 5)

    def test_doubling_when_dc_stays_down(self):
        from chimera.modules.telemt_dc_watch import _restart_pause, DEFAULTS
        # после каждого «не поднялось» пауза удваивается
        self.assertEqual(_restart_pause(DEFAULTS, {"restarts": 2, "cov": 50}), 10)
        self.assertEqual(_restart_pause(DEFAULTS, {"restarts": 3, "cov": 50}), 20)

    def test_no_doubling_when_recovered(self):
        from chimera.modules.telemt_dc_watch import _restart_pause, DEFAULTS
        self.assertEqual(_restart_pause(DEFAULTS, {"restarts": 3, "cov": 100}), 5)

    def test_capped_by_max_pause(self):
        from chimera.modules.telemt_dc_watch import _restart_pause, DEFAULTS
        st = {"restarts": 8, "cov": 50}
        self.assertEqual(_restart_pause(DEFAULTS, st), DEFAULTS["max_pause_minutes"])


class TestCycle(_CycleFixture):

    def test_first_pass_fixes_baseline_without_notify(self):
        self._write_cfg(threshold_pct=80)
        self._cycle(DC_JSON_OK, force=True)
        st = json.loads(self._state.read_text())
        self.assertEqual(st["result"], "ok")
        self.assertEqual(st["cov"], 100)
        self.assertEqual(self._tg_events, [])

    def test_verdict_change_sends_notify_once(self):
        self._write_cfg(threshold_pct=80)
        self._cycle(DC_JSON_OK, force=True)     # база: ok
        self._cycle(DC_JSON_LOW)                # → degraded: уведа
        self._cycle(DC_JSON_LOW)                # всё ещё degraded: дубля НЕТ
        self.assertEqual(len(self._tg_events), 1)
        self.assertIn("просада", self._tg_events[0][0].lower())
        self._cycle(DC_JSON_OK)                 # recovery: уведа
        self.assertEqual(len(self._tg_events), 2)
        self.assertIn("восстановление", self._tg_events[1][0].lower())

    def test_notify_none_mutes(self):
        self._write_cfg(threshold_pct=80, notify="none")
        self._cycle(DC_JSON_OK, force=True)
        self._cycle(DC_JSON_LOW)
        self.assertEqual(self._tg_events, [])

    def test_restart_disabled_by_default(self):
        self._write_cfg()                        # restart_enabled = False
        self._cycle(DC_JSON_DEAD, force=True)
        for _ in range(3):
            self._cycle(DC_JSON_DEAD)
        st = json.loads(self._state.read_text())
        self.assertEqual(st.get("restarts", 0), 0)
        self.assertEqual(st["result"], "down")

    def test_restart_after_confirm_streak(self):
        self._write_cfg(threshold_pct=80, restart_enabled=True,
                        restart_threshold_pct=50, restart_confirm=2,
                        cooldown_minutes=5)
        self._cycle(DC_JSON_DEAD, force=True)     # streak 0 (force не считает)
        self._cycle(DC_JSON_DEAD)                 # streak 1 — рано
        st = json.loads(self._state.read_text())
        self.assertEqual(st.get("restarts", 0), 0)
        self._cycle(DC_JSON_DEAD)                 # streak 2 → рестарт
        st = json.loads(self._state.read_text())
        self.assertEqual(st["restarts"], 1)
        # systemctl restart telemt был
        self.assertTrue(any("restart" in " ".join(c) and "telemt" in " ".join(c)
                            for c in self._systemctl_calls), self._systemctl_calls)

    def test_cooldown_blocks_immediate_second_restart(self):
        self._write_cfg(threshold_pct=80, restart_enabled=True,
                        restart_threshold_pct=50, restart_confirm=1,
                        cooldown_minutes=5)
        self._cycle(DC_JSON_DEAD, force=True)
        self._cycle(DC_JSON_DEAD)                 # рестарт 1
        self._cycle(DC_JSON_DEAD)                 # cooldown — НЕ рестартим
        st = json.loads(self._state.read_text())
        self.assertEqual(st["restarts"], 1)
        restarts_before = sum(1 for c in self._systemctl_calls if "restart" in " ".join(c))
        self._cycle(DC_JSON_DEAD)
        st = json.loads(self._state.read_text())
        self.assertEqual(st["restarts"], 1)
        restarts_after = sum(1 for c in self._systemctl_calls if "restart" in " ".join(c))
        self.assertEqual(restarts_before, restarts_after)

    def test_api_unavailable_returns_2(self):
        self._write_cfg()
        rc = self._cycle((3, None))
        self.assertEqual(rc, 2)
        st = json.loads(self._state.read_text())
        self.assertEqual(st["result"], "api_unavailable")

    def test_me_off_rows_empty_warmup(self):
        self._write_cfg()
        self._cycle((0, {"middle_proxy_enabled": True, "dcs": []}), force=True)
        st = json.loads(self._state.read_text())
        self.assertEqual(st["result"], "warmup")

    def test_checked_counter_increments(self):
        self._write_cfg()
        self._cycle(DC_JSON_OK, force=True)
        self._cycle(DC_JSON_OK)
        st = json.loads(self._state.read_text())
        self.assertEqual(st["checked"], 2)


class TestStatusLine(unittest.TestCase):

    def test_not_installed(self):
        import chimera.modules.telemt_dc_watch as dw
        with patch.object(dw, "_unit_enabled", return_value=False), \
             patch.object(dw, "_unit_active", return_value=False):
            self.assertIn("не установлен", dw.dc_watch_status_line())

    def test_ok_state(self):
        import chimera.modules.telemt_dc_watch as dw
        with patch.object(dw, "_unit_enabled", return_value=True), \
             patch.object(dw, "_load_wd_state",
                          return_value={"result": "ok", "cov": 100}):
            line = dw.dc_watch_status_line()
            self.assertIn("watch", line)


if __name__ == "__main__":
    unittest.main()
