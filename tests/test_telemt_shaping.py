#!/usr/bin/env python3
"""
tests/test_telemt_shaping.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/telemt_shaping.py — шейпинг отдачи per-IPv4
(порт lib/shaping.sh из MTProxyL).

Покрывает:
  1.  shaping_rates — формулы manual / fixed / dynamic (бит/с, без 1024).
  2.  _validate_cfg — режимы, диапазоны, гигиена exempt-списков.
  3.  CIDR-хелперы: _valid_cidr / _ip_in_cidr.
  4.  _telemt_ports — порты из telemt.toml ([server].port).
  5.  _filter_handle / _HANDLE_STEP — уникальность хендлов фильтров.
  6.  build-часть shaping_apply — отказ на чужом qdisc (без реального tc).
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

TELEMT_TOML = """\
[general]
fast_mode = true

[server]
port = 8443
"""


class TestRates(unittest.TestCase):
    """Формулы MTProxyL (порт shaping_rates): всё в бит/с."""

    def test_manual(self):
        from chimera.modules.telemt_shaping import shaping_rates
        r = shaping_rates({"mode": "manual", "manual_total_mbps": 900,
                           "manual_ip_mbps": 90})
        self.assertEqual(r["total_bps"], 900_000_000)
        self.assertEqual(r["ip_bps"], 90_000_000)
        self.assertIsNone(r["denominator"])

    def test_fixed(self):
        from chimera.modules.telemt_shaping import shaping_rates
        # channel 1000, reserve 10%, users 10 → total 900М, ip 90М
        r = shaping_rates({"mode": "fixed", "channel_mbps": 1000,
                          "reserve_percent": 10, "expected_users": 10})
        self.assertEqual(r["total_bps"], 900_000_000)
        self.assertEqual(r["ip_bps"], 90_000_000)
        self.assertEqual(r["denominator"], 10)

    def test_dynamic_uses_max(self):
        from chimera.modules.telemt_shaping import shaping_rates
        # active 40 > expected 10 → знаменатель 40
        r = shaping_rates({"mode": "dynamic", "channel_mbps": 1000,
                           "reserve_percent": 10, "expected_users": 10},
                          active=40)
        self.assertEqual(r["denominator"], 40)
        self.assertEqual(r["ip_bps"], 900_000_000 // 40)

    def test_dynamic_low_active_keeps_expected(self):
        from chimera.modules.telemt_shaping import shaping_rates
        r = shaping_rates({"mode": "dynamic", "channel_mbps": 1000,
                           "reserve_percent": 0, "expected_users": 10},
                          active=3)
        self.assertEqual(r["denominator"], 10)

    def test_no_1024_coefficient(self):
        from chimera.modules.telemt_shaping import shaping_rates
        r = shaping_rates({"mode": "manual", "manual_total_mbps": 1,
                           "manual_ip_mbps": 1})
        self.assertEqual(r["total_bps"], 1_000_000)


class TestValidateCfg(unittest.TestCase):

    def test_mode_normalized(self):
        from chimera.modules.telemt_shaping import _validate_cfg
        self.assertEqual(_validate_cfg({"mode": "weird"})["mode"], "manual")

    def test_clamps(self):
        from chimera.modules.telemt_shaping import _validate_cfg
        c = _validate_cfg({"reserve_percent": 95, "expected_users": 1,
                           "channel_mbps": 0})
        self.assertEqual(c["reserve_percent"], 90)
        self.assertEqual(c["expected_users"], 2)
        self.assertEqual(c["channel_mbps"], 1)

    def test_ip_exempt_drops_invalid(self):
        from chimera.modules.telemt_shaping import _validate_cfg
        c = _validate_cfg({"ip_exempt": ["10.0.0.1", "999.1.1.1", "not-ip",
                                         "10.0.0.0/8", "::1"]})
        self.assertEqual(c["ip_exempt"], ["10.0.0.0/8", "10.0.0.1"])

    def test_profile_exempt_dedup_and_filter(self):
        from chimera.modules.telemt_shaping import _validate_cfg
        c = _validate_cfg({"profile_exempt": ["alice", "alice", "не имя", "bob-1_x"]})
        self.assertEqual(c["profile_exempt"], ["alice", "bob-1_x"])


class TestCidrHelpers(unittest.TestCase):

    def test_valid_cidr(self):
        from chimera.modules.telemt_shaping import _valid_cidr
        self.assertTrue(_valid_cidr("10.0.0.0/8"))
        self.assertTrue(_valid_cidr("1.2.3.4"))
        self.assertFalse(_valid_cidr("::1"))          # только v4
        self.assertFalse(_valid_cidr("999.0.0.1"))
        self.assertFalse(_valid_cidr("abc"))

    def test_ip_in_cidr(self):
        from chimera.modules.telemt_shaping import _ip_in_cidr
        self.assertTrue(_ip_in_cidr("10.1.2.3", "10.0.0.0/8"))
        self.assertTrue(_ip_in_cidr("1.2.3.4", "1.2.3.4"))
        self.assertFalse(_ip_in_cidr("11.0.0.1", "10.0.0.0/8"))


class TestTelemtPorts(unittest.TestCase):

    def setUp(self):
        self._tmp = Path(tempfile.mkdtemp())
        import chimera.modules.telemt_shaping as ts
        self.ts = ts
        self._p = patch.object(ts, "TELEMT_CONFIG", self._tmp / "telemt.toml")
        self._p.start()

    def tearDown(self):
        self._p.stop()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_port_parsed(self):
        (self._tmp / "telemt.toml").write_text(TELEMT_TOML)
        self.assertEqual(self.ts._telemt_ports(), [8443])

    def test_fallback_when_no_config(self):
        self.assertEqual(self.ts._telemt_ports(), [8443])


class TestFilterHandles(unittest.TestCase):

    def test_unique_per_minor_and_port(self):
        from chimera.modules.telemt_shaping import _filter_handle, _HANDLE_STEP
        handles = [_filter_handle(m, i) for m in range(1, 6)
                   for i in range(_HANDLE_STEP)]
        self.assertEqual(len(handles), len(set(handles)))

    def test_hex_format(self):
        from chimera.modules.telemt_shaping import _filter_handle
        self.assertEqual(_filter_handle(1, 0), "0x40")
        self.assertEqual(_filter_handle(16, 0), "0x400")


class TestRefuseForeignQdisc(unittest.TestCase):
    """shaping_apply отказывается менять чужой qdisc (порт MTProxyL)."""

    def setUp(self):
        self._tmp = Path(tempfile.mkdtemp())
        import chimera.modules.telemt_shaping as ts
        self.ts = ts
        self._cfgfile = self._tmp / "telemt.toml"
        self._cfgfile.write_text(TELEMT_TOML)
        self._p = [
            patch.object(ts, "TELEMT_CONFIG", self._cfgfile),
            patch.object(ts, "SHAPING_CONFIG", self._tmp / "shaping.json"),
            patch.object(ts, "SHAPING_STATE", self._tmp / "state.json"),
            patch.object(ts, "_default_iface", return_value="eth9"),
            patch.object(ts, "_active_map", return_value=[]),
        ]
        for p in self._p:
            p.start()

    def tearDown(self):
        for p in self._p:
            p.stop()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_refuses_unknown_qdisc(self):
        with patch.object(self.ts, "_root_qdisc_kind", return_value="cake"), \
             patch.object(self.ts, "_sh",
                          return_value=type("R", (), {"returncode": 1,
                                                      "stdout": "", "stderr": ""})()):
            ok, msg = self.ts.shaping_apply(self.ts._load_cfg())
        self.assertFalse(ok)
        self.assertIn("чужой qdisc", msg)

    def test_missing_config_toml(self):
        self._cfgfile.unlink()
        ok, msg = self.ts.shaping_apply(self.ts._load_cfg())
        self.assertFalse(ok)
        self.assertIn("telemt.toml", msg)


if __name__ == "__main__":
    unittest.main()
