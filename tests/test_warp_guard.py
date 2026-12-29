#!/usr/bin/env python3
"""
tests/test_warp_guard.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/warp_guard.py + неинтерактивный путь
_change_warp_endpoint(interactive=...) в chimera/modules/warp.py.

Покрывает:
  1. DEFAULT_CFG / load_cfg / save_cfg — слияние, санитизация, границы
  2. count_flaps / evaluate_window — решающее правило (чистые функции)
  3. _pick_probe_target — режим-осведомлённость проб (FULL vs SELECTIVE)
  4. probe_tick — сборка тика, tick_ok/slow
  5. _trace_via_tunnel — парсинг trace (ip/colo/loc/warp)
  6. _collect_candidates — источники, исключения, сорт, потолок
  7. _heal_gate — кулдаун/лимиты
  8. _heal — успех/провал кандидатов/recent_fail/dry-run/lock
  9. _hygiene_sweep_routes — подчистка хвостов v4/v6
 10. run_once — SKIP, переходы state, TG-события (деградация/успех/отказ)
 11. install/uninstall (tmp-пути)
 12. cli_main — exit-коды
 13. warp.py: неинтерактивная смена endpoint (interactive=False) —
     input() НЕ зовётся, watchdog снимается по машинному критерию
 14. warp.py: _ssh_routes_bypass_tunnel
"""
from __future__ import annotations

import json
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

# Детерминированные валидные ключи-фикстуры (32 байта base64, НЕ секреты):
# пред-полёт стража проверяет именно «base64-ключ 32 байт», поэтому фикстуры
# обязаны быть длино-валидными, но синтетическими.
import base64 as _b64
VALID_PRIV = _b64.b64encode(b"A" * 32).decode()
VALID_PUB = _b64.b64encode(b"B" * 32).decode()
# Фикстурный мусор как в инциденте 29.12 (43 символа — wg отклоняет):
FIXTURE_JUNK_PUB = "FIXTUREPUBLICKEYwarpooltesttesttesttesttes="
VALID_CONF_TMPL = """[Interface]
PrivateKey = %(priv)s
Address = 172.16.0.2/32
Table = off

[Peer]
PublicKey = %(pub)s
AllowedIPs = 0.0.0.0/0
Endpoint = %(ep)s
"""


def _setup_core_in_sysmodules():
    core_path = _PROJECT_ROOT / "chimera" / "_core.py"
    src = core_path.read_text()
    g = {}
    with patch.object(Path, 'mkdir', lambda self, *a, **kw: None), \
         patch.object(Path, 'touch', lambda self, *a, **kw: None), \
         patch.object(Path, 'chmod', lambda self, *a, **kw: None), \
         patch('os.chown', lambda *a, **kw: None), \
         patch('os.geteuid', return_value=0):
        exec(compile(src, str(core_path), "exec"), g)
    fake_core = types.ModuleType("chimera._core")
    fake_core.__dict__.update(g)
    sys.modules["chimera._core"] = fake_core


def _fake_tg_probe_module():
    m = types.ModuleType("chimera.modules.warp_telegram_probe")
    m.probe_all_dcs = lambda: {"ok": True, "warp_up": True}
    m.telegram_status_str = lambda tg: "5/5"
    return m


class WarpGuardBase(unittest.TestCase):
    """База: tmp-пути + фиксированный warp-mock."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self.tmp = tempfile.mkdtemp(prefix="warp-guard-test-")
        from chimera.modules import warp_guard as wg
        from chimera.modules import warp as warp_mod
        self.wg = wg
        self.warp_mod = warp_mod
        self._patches = [
            patch.object(wg, "WARP_GUARD_DIR", Path(self.tmp)),
            patch.object(wg, "WARP_GUARD_CONFIG_FILE", Path(self.tmp) / "warp-guard.json"),
            patch.object(wg, "WARP_GUARD_STATE_FILE", Path(self.tmp) / "warp-guard-state.json"),
            patch.object(wg, "WARP_GUARD_LAST_FILE", Path(self.tmp) / "warp-guard-last.json"),
            patch.object(wg, "WARP_GUARD_LOCK_FILE", Path(self.tmp) / "warp-guard.lock"),
            patch.object(wg, "WARP_GUARD_SNAPSHOT_DIR", Path(self.tmp) / "snaps"),
            patch.object(wg, "WARP_GUARD_LOG_FILE", Path(self.tmp) / "guard.log"),
            patch.object(wg, "WARP_GUARD_CRON_FILE", Path(self.tmp) / "cron.d" / "chimera-warp-guard"),
            patch.object(wg, "WARP_GUARD_CRON_SCRIPT", Path(self.tmp) / "bin" / "chimera-warp-guard.sh"),
            # wgcf-профиль самолечения — только tmp (прод-путь невидим изоляцией
            # и не должен читаться тестами)
            patch.object(wg, "WARP_GUARD_WGCF_PROFILE", Path(self.tmp) / "wgcf-profile.conf"),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def _mock_warp(self, endpoint="162.159.192.1:2408", active=True,
                   routes=("0.0.0.0/1", "128.0.0.0/1")):
        patches = [
            patch.object(self.warp_mod, "_get_warp_endpoint_full", return_value=endpoint),
            patch.object(self.warp_mod, "_warp_service_active", return_value=active),
            patch.object(self.warp_mod, "_ext_state_load",
                         return_value={"warp_active_routes": list(routes)}),
            # пред-полёт стража: валидные ключи по умолчанию (конф здоров —
            # лечение идёт как раньше); тесты битого конфа переопределяют
            patch.object(self.warp_mod, "_parse_wg_config_fields",
                         return_value={"private_key": VALID_PRIV,
                                       "public_key": VALID_PUB,
                                       "endpoint": endpoint, "address": [],
                                       "keepalive": "25", "mtu": None,
                                       "dns": None}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)


class TestDefaultCfg(WarpGuardBase):
    def test_all_keys_have_bounds_or_bool(self):
        from chimera.modules.warp_guard import DEFAULT_CFG, _BOOL_KEYS, _INT_KEYS
        covered = set(_BOOL_KEYS) | set(_INT_KEYS.keys()) | {"probe_ip"}
        self.assertEqual(covered, set(DEFAULT_CFG),
                         "каждый тумблер должен быть валидируемым (bool/int/probe_ip)")

    def test_owner_decisions_encoded(self):
        """Решения владельца: БЕЗ перерегистрации wgcf (429), TG — админский
        бот Химеры, сухой режим по умолчанию выключен."""
        from chimera.modules.warp_guard import DEFAULT_CFG
        self.assertTrue(DEFAULT_CFG["auto_heal"])
        self.assertFalse(DEFAULT_CFG["dry_run"])
        self.assertTrue(DEFAULT_CFG["notify_tg"])
        self.assertIn("scan_on_heal", DEFAULT_CFG)

    def test_no_reregister_key_by_design(self):
        """Перерегистрация wgcf при гигиене ОТСУТСТВУЕТ (429-лимит Cloudflare,
        решение владельца): модуль не содержит wgcf-вызовов вовсе."""
        src = (_PROJECT_ROOT / "chimera" / "modules" / "warp_guard.py").read_text()
        self.assertNotIn("wgcf register", src)
        self.assertNotIn("_wgcf_register", src)


class TestLoadCfg(WarpGuardBase):
    def test_defaults_when_no_file(self):
        self.assertEqual(self.wg.load_cfg()["interval_minutes"], 5)
        self.assertTrue(self.wg.load_cfg()["enabled"])

    def test_merge_and_clamp(self):
        self.wg.WARP_GUARD_CONFIG_FILE.write_text(json.dumps({
            "interval_minutes": 9999, "fail_ticks": 0, "dry_run": "yes",
            "probe_ip": "не-ip", "latency_ms": "2500",
        }))
        cfg = self.wg.load_cfg()
        self.assertEqual(cfg["interval_minutes"], 1440)   # зажат в границы
        self.assertEqual(cfg["fail_ticks"], 1)
        self.assertTrue(cfg["dry_run"])                   # "yes" → bool True
        self.assertEqual(cfg["probe_ip"], "1.1.1.1")      # битый ip → дефолт
        self.assertEqual(cfg["latency_ms"], 2500)         # числовая строка принята

    def test_broken_json_falls_back(self):
        self.wg.WARP_GUARD_CONFIG_FILE.write_text("{битый")
        cfg = self.wg.load_cfg()
        self.assertEqual(cfg["interval_minutes"], 5)

    def test_unknown_keys_dropped(self):
        self.wg.WARP_GUARD_CONFIG_FILE.write_text(json.dumps({
            "interval_minutes": 7, "чужой_ключ": "мусор"}))
        cfg = self.wg.load_cfg()
        self.assertEqual(cfg["interval_minutes"], 7)
        self.assertNotIn("чужой_ключ", cfg)

    def test_save_roundtrip(self):
        cfg = self.wg.load_cfg()
        cfg["cooldown_minutes"] = 33
        self.wg.save_cfg(cfg)
        self.assertEqual(self.wg.load_cfg()["cooldown_minutes"], 33)


class TestEvaluate(WarpGuardBase):
    def _cfg(self, **kw):
        cfg = dict(self.wg.DEFAULT_CFG)
        cfg.update(kw)
        return cfg

    @staticmethod
    def _tick(ok=True, slow=False, hs=10, alive=True):
        return {"ts": time.time(), "alive": alive, "hs_age": hs, "http_n": 3,
                "http_ok": 3 if ok else 0, "http_ms": 50.0, "dns_ok": True,
                "warp_ok": ok, "tick_ok": ok, "slow": slow}

    def test_healthy_window(self):
        ticks = [self._tick() for _ in range(5)]
        ev = self.wg.evaluate_window(ticks, self._cfg())
        self.assertEqual(ev["verdict"], "OK")
        self.assertEqual(ev["reasons"], [])

    def test_no_data(self):
        self.assertEqual(self.wg.evaluate_window([], self._cfg())["verdict"], "NO_DATA")

    def test_degraded_by_fail_ticks(self):
        ticks = [self._tick(), self._tick(ok=False), self._tick(ok=False),
                 self._tick(ok=False)]
        ev = self.wg.evaluate_window(ticks, self._cfg(fail_ticks=3))
        self.assertEqual(ev["verdict"], "DEGRADED")
        self.assertTrue(any("провальных" in r for r in ev["reasons"]))

    def test_below_threshold_is_ok(self):
        ticks = [self._tick(), self._tick(ok=False), self._tick()]
        ev = self.wg.evaluate_window(ticks, self._cfg(fail_ticks=3))
        self.assertEqual(ev["verdict"], "OK")

    def test_degraded_by_slow_ticks(self):
        ticks = [self._tick(slow=True) for _ in range(4)] + [self._tick()]
        ev = self.wg.evaluate_window(ticks, self._cfg(slow_ticks=4))
        self.assertEqual(ev["verdict"], "DEGRADED")
        self.assertTrue(any("медленных" in r for r in ev["reasons"]))

    def test_degraded_by_flaps(self):
        alive = self._tick(hs=10)
        dead = self._tick(hs=None, alive=False, ok=False)
        ticks = [alive, dead, alive, dead, alive, dead, alive]
        ev = self.wg.evaluate_window(ticks, self._cfg(fail_ticks=99, slow_ticks=99))
        self.assertEqual(ev["verdict"], "DEGRADED")
        self.assertGreaterEqual(ev["flaps"], 3)

    def test_count_flaps_dead_alive_pairs(self):
        alive = self._tick(hs=5)
        dead = self._tick(hs=None, alive=False, ok=False)
        self.assertEqual(self.wg.count_flaps([alive, dead, alive], self._cfg()), 1)
        self.assertEqual(self.wg.count_flaps([alive, alive], self._cfg()), 0)
        # старый handshake тоже «мёртв» (порог flap_handshake_age)
        stale = self._tick(hs=9999)
        self.assertEqual(self.wg.count_flaps([alive, stale, alive], self._cfg()), 1)


class TestHandshakeAgeCalibration(WarpGuardBase):
    """Калибровка порога «мёртвого» handshake (живой прецедент PL 29.12.2026):
    WG переkeyится САМ каждые ~120 c (REKEY_AFTER_TIME), жёсткий лимит сессии
    REJECT_AFTER_TIME=180 c; при cron */5 возраст на тике гуляет 0..~125 c.
    Дефолт 90 c рождал ~25% ложных провалов у ЗДОРОВЫХ тиков (http 3/3,
    warp=on, hs 95-112 c) → вечный DEGRADED и лишние гигиены. Дефолт 180:
    обычный rekey не провал и не флап, просроченная сессия — да."""

    def _cfg(self, **kw):
        cfg = dict(self.wg.DEFAULT_CFG)
        cfg.update(kw)
        return cfg

    @staticmethod
    def _tick(hs=10, alive=True, ok=True):
        return {"ts": time.time(), "alive": alive, "hs_age": hs, "http_n": 3,
                "http_ok": 3 if ok else 0, "http_ms": 50.0, "dns_ok": True,
                "warp_ok": ok, "tick_ok": ok, "slow": False}

    def test_default_covers_wg_rekey_cycle(self):
        self.assertGreaterEqual(self.wg.DEFAULT_CFG["flap_handshake_age"], 150)
        self.assertGreaterEqual(self.wg.DEFAULT_CFG["flap_handshake_age"],
                                180)  # REJECT_AFTER_TIME WG

    def test_normal_rekey_hs112_with_green_probes_is_tick_ok(self):
        # ТОЧНЫЙ кейс PL: http 3/3, warp=on, hs=112 c — тик ЗДОРОВ
        self._mock_warp(routes=("0.0.0.0/1", "128.0.0.0/1"))
        with patch.object(self.wg, "_handshake_age", return_value=112), \
             patch.object(self.wg, "_trace_via_tunnel",
                          return_value={"ok": True, "ip": "1.2.3.4",
                                        "colo": "WAW", "loc": "PL",
                                        "warp": "on"}), \
             patch.object(self.wg, "_http_probe_once", return_value=55.0), \
             patch.object(self.wg, "_dns_probe", return_value=True):
            t = self.wg.probe_tick(self._cfg(dns_probe=True))
        self.assertTrue(t["alive"])
        self.assertTrue(t["warp_ok"])
        self.assertTrue(t["tick_ok"])
        self.assertFalse(t["slow"])

    def test_expired_hs_past_reject_after_time_is_fail(self):
        # hs 200 c > REJECT_AFTER_TIME(180): rekey не состоялся — тик провален
        self._mock_warp(routes=("0.0.0.0/1", "128.0.0.0/1"))
        with patch.object(self.wg, "_handshake_age", return_value=200), \
             patch.object(self.wg, "_trace_via_tunnel",
                          return_value={"ok": True, "ip": "1.2.3.4",
                                        "colo": "AMS", "loc": "NL",
                                        "warp": "on"}), \
             patch.object(self.wg, "_http_probe_once", return_value=45.0), \
             patch.object(self.wg, "_dns_probe", return_value=True):
            t = self.wg.probe_tick(self._cfg(dns_probe=False))
        self.assertFalse(t["tick_ok"])

    def test_rekey_crossing_is_not_a_flap_real_death_is(self):
        # hs 50→112→41 (все живы, пробы зелёные) — ОБЫЧНЫЙ rekey, флапов НЕТ
        ticks = [self._tick(hs=50), self._tick(hs=112), self._tick(hs=41)]
        self.assertEqual(self.wg.count_flaps(ticks, self._cfg()), 0)
        # hs 250 (сессия просрочена) → свежий handshake — НАСТОЯЩИЙ флап
        ticks = [self._tick(hs=250), self._tick(hs=15)]
        self.assertEqual(self.wg.count_flaps(ticks, self._cfg()), 1)
        # прежний контракт цел: мёртвый (alive=False) → живой = флап
        alive = self._tick(hs=5)
        dead = self._tick(hs=None, alive=False, ok=False)
        self.assertEqual(self.wg.count_flaps([alive, dead, alive], self._cfg()), 1)


class TestPickProbeTarget(WarpGuardBase):
    def test_full_mode_uses_cf_probe_ip(self):
        self._mock_warp(routes=("0.0.0.0/1", "128.0.0.0/1"))
        ip, full = self.wg._pick_probe_target(self.wg.load_cfg())
        self.assertTrue(full)
        self.assertEqual(ip, "1.1.1.1")

    def test_selective_prefers_32(self):
        self._mock_warp(routes=("149.154.160.0/20", "162.159.192.5/32"))
        ip, full = self.wg._pick_probe_target(self.wg.load_cfg())
        self.assertFalse(full)
        self.assertEqual(ip, "162.159.192.5")

    def test_selective_narrowest_cidr_host(self):
        self._mock_warp(routes=("91.108.4.0/22", "149.154.160.0/20"))
        ip, full = self.wg._pick_probe_target(self.wg.load_cfg())
        self.assertFalse(full)
        # /22 уже /20 → первый хост 91.108.4.0+1
        self.assertEqual(ip, "91.108.4.1")

    def test_no_routes_falls_back_to_probe_ip(self):
        self._mock_warp(routes=())
        ip, full = self.wg._pick_probe_target(self.wg.load_cfg())
        self.assertFalse(full)
        self.assertEqual(ip, "1.1.1.1")


class TestTraceParse(WarpGuardBase):
    def test_trace_fields_parsed(self):
        self._mock_warp()

        class R:
            returncode = 0
            stdout = ("time=1\nip=188.114.97.7\ncolo=AMS\nloc=NL\nwarp=on\n")
            stderr = ""

        with patch.object(self.warp_mod, "_run", return_value=R()):
            tr = self.wg._trace_via_tunnel(8, "1.1.1.1")
        self.assertEqual(tr["ip"], "188.114.97.7")
        self.assertEqual(tr["colo"], "AMS")
        self.assertEqual(tr["loc"], "NL")
        self.assertEqual(tr["warp"], "on")
        self.assertTrue(tr["ok"])

    def test_trace_fail_empty(self):
        self._mock_warp()

        class R:
            returncode = 7
            stdout = ""
            stderr = "fail"

        with patch.object(self.warp_mod, "_run", return_value=R()):
            tr = self.wg._trace_via_tunnel(8, "1.1.1.1")
        self.assertIsNone(tr["colo"])
        self.assertFalse(tr["ok"])


class TestProbeTick(WarpGuardBase):
    def _cfg(self, **kw):
        cfg = dict(self.wg.DEFAULT_CFG)
        cfg.update(kw)
        return cfg

    def test_full_mode_warp_on_is_tick_ok(self):
        self._mock_warp(routes=("0.0.0.0/1", "128.0.0.0/1"))
        with patch.object(self.wg, "_handshake_age", return_value=10), \
             patch.object(self.wg, "_trace_via_tunnel",
                          return_value={"ok": True, "ip": "188.114.97.7",
                                        "colo": "AMS", "loc": "NL", "warp": "on"}), \
             patch.object(self.wg, "_http_probe_once", return_value=45.0), \
             patch.object(self.wg, "_dns_probe", return_value=True):
            t = self.wg.probe_tick(self._cfg(dns_probe=True, tg_dc_probe=False))
        self.assertTrue(t["tick_ok"])
        self.assertFalse(t["slow"])
        self.assertEqual(t["colo"], "AMS")
        self.assertEqual(t["ip"], "188.114.97.7")
        self.assertTrue(t["full_mode"])

    def test_full_mode_warp_off_is_fail(self):
        self._mock_warp(routes=("0.0.0.0/1", "128.0.0.0/1"))
        with patch.object(self.wg, "_handshake_age", return_value=10), \
             patch.object(self.wg, "_trace_via_tunnel",
                          return_value={"ok": True, "ip": "1.2.3.4",
                                        "colo": "DME", "loc": "RU", "warp": "off"}), \
             patch.object(self.wg, "_http_probe_once", return_value=45.0):
            t = self.wg.probe_tick(self._cfg(dns_probe=False))
        self.assertFalse(t["tick_ok"])   # трафик идёт мимо WARP — деградация

    def test_selective_mode_tcp_probe(self):
        self._mock_warp(routes=("149.154.160.0/20",))
        with patch.object(self.wg, "_handshake_age", return_value=10), \
             patch.object(self.wg, "_tcp_probe_ms", return_value=30.0):
            t = self.wg.probe_tick(self._cfg(dns_probe=False))
        self.assertTrue(t["tick_ok"])
        self.assertEqual(t["probe_target"], "149.154.160.1")

    def test_dead_handshake_is_fail(self):
        self._mock_warp(routes=("0.0.0.0/1", "128.0.0.0/1"))
        with patch.object(self.wg, "_handshake_age", return_value=999), \
             patch.object(self.wg, "_trace_via_tunnel",
                          return_value={"ok": True, "ip": "1.2.3.4",
                                        "colo": "AMS", "loc": "NL", "warp": "on"}), \
             patch.object(self.wg, "_http_probe_once", return_value=45.0):
            t = self.wg.probe_tick(self._cfg(dns_probe=False))
        self.assertFalse(t["tick_ok"])   # hs_age > flap_handshake_age

    def test_service_down_is_not_alive(self):
        self._mock_warp(active=False)
        t = self.wg.probe_tick(self._cfg())
        self.assertFalse(t["alive"])
        self.assertFalse(t["tick_ok"])

    def test_slow_by_latency(self):
        self._mock_warp(routes=("0.0.0.0/1", "128.0.0.0/1"))
        with patch.object(self.wg, "_handshake_age", return_value=10), \
             patch.object(self.wg, "_trace_via_tunnel",
                          return_value={"ok": True, "ip": "1.2.3.4",
                                        "colo": "AMS", "loc": "NL", "warp": "on"}), \
             patch.object(self.wg, "_http_probe_once", return_value=5000.0), \
             patch.object(self.wg, "_dns_probe", return_value=True):
            t = self.wg.probe_tick(self._cfg(dns_probe=True, latency_ms=3000))
        self.assertTrue(t["tick_ok"])
        self.assertTrue(t["slow"])

    def test_slow_by_dns(self):
        self._mock_warp(routes=("0.0.0.0/1", "128.0.0.0/1"))
        with patch.object(self.wg, "_handshake_age", return_value=10), \
             patch.object(self.wg, "_trace_via_tunnel",
                          return_value={"ok": True, "ip": "1.2.3.4",
                                        "colo": "AMS", "loc": "NL", "warp": "on"}), \
             patch.object(self.wg, "_http_probe_once", return_value=45.0), \
             patch.object(self.wg, "_dns_probe", return_value=False):
            t = self.wg.probe_tick(self._cfg(dns_probe=True))
        self.assertTrue(t["tick_ok"])
        self.assertTrue(t["slow"])       # кейс 12.2026: живой туннель, мёртвый DNS


class TestCollectCandidates(WarpGuardBase):
    def test_sources_exclude_current_and_recent_fail_sorted_capped(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=())
        cfg = self.wg.load_cfg()
        cfg["candidates_max"] = 2
        cfg["recent_fail_keep"] = 6
        self.wg.WARP_GUARD_STATE_FILE.write_text(json.dumps(
            {"recent_fail": ["188.114.96.1:2408"]}))
        with patch.object(self.warp_mod, "_scan_warp_endpoints",
                          return_value=[{"endpoint": "162.159.193.1:2408",
                                         "rtt_ms": 10.0, "tcp_ok": True},
                                        {"endpoint": "162.159.195.1:2408",
                                         "rtt_ms": 30.0, "tcp_ok": True}]), \
             patch.object(self.warp_mod, "_endpoint_cache_load",
                          return_value={"endpoints": []}), \
             patch.object(self.warp_mod, "_endpoint_history_load", return_value=[]), \
             patch.object(self.warp_mod, "WARP_FALLBACK_ENDPOINTS",
                          ("188.114.96.1:2408", "172.65.4.10:500")), \
             patch.object(self.warp_mod, "_probe_single_endpoint",
                          side_effect=lambda ep: {"endpoint": ep, "tcp_ok": True,
                                                  "icmp_ok": True, "rtt_ms": 20.0}):
            cands = self.wg._collect_candidates(cfg)
        eps = [c["endpoint"] for c in cands]
        self.assertNotIn("162.159.192.1:2408", eps)   # текущий исключён
        self.assertNotIn("188.114.96.1:2408", eps)    # недавний провал исключён
        self.assertEqual(len(cands), 2)               # потолок candidates_max
        self.assertEqual(eps[0], "162.159.193.1:2408")  # сорт по RTT
        self.assertEqual(cands[0]["src"], "scan")

    def test_scan_failure_falls_back_to_fallback_list(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=())
        cfg = self.wg.load_cfg()
        with patch.object(self.warp_mod, "_scan_warp_endpoints",
                          side_effect=RuntimeError("скан умер")), \
             patch.object(self.warp_mod, "_endpoint_cache_load",
                          return_value={"endpoints": []}), \
             patch.object(self.warp_mod, "_endpoint_history_load", return_value=[]), \
             patch.object(self.warp_mod, "WARP_FALLBACK_ENDPOINTS",
                          ("172.65.4.10:500", "162.159.192.1:2408")), \
             patch.object(self.warp_mod, "_probe_single_endpoint",
                          side_effect=lambda ep: {"endpoint": ep, "tcp_ok": ep != "162.159.192.1:2408",
                                                  "icmp_ok": False, "rtt_ms": 15.0}):
            cands = self.wg._collect_candidates(cfg)
        eps = [c["endpoint"] for c in cands]
        self.assertIn("172.65.4.10:500", eps)
        self.assertNotIn("162.159.192.1:2408", eps)   # текущий — не кандидат

    def test_engine_report_working_bypasses_tcp_gate(self):
        """Инцидент 29.12: рабочие TCP-слепые endpoints (пулы 8.x warpscout)
        доходят до кандидатов ТОЛЬКО через отчёт движка (handshake-верификация):
        TCP-зонд им не нужен и вреден. TCP-мёртвые скан-строки отсеиваются,
        engine-строки живут и сортируются по настоящему туннельному RTT."""
        self._mock_warp(endpoint="162.159.192.1:2408", routes=())
        from chimera.modules import warp_endpoint_health as eng_mod
        cfg = self.wg.load_cfg()
        probed = []

        def fake_probe(ep):
            probed.append(ep)
            return {"endpoint": ep, "tcp_ok": False, "icmp_ok": False, "rtt_ms": None}

        with patch.object(self.warp_mod, "_scan_warp_endpoints",
                          return_value=[{"endpoint": "172.65.32.10:500",
                                         "rtt_ms": 39.0, "tcp_ok": True}]), \
             patch.object(self.warp_mod, "_endpoint_cache_load",
                          return_value={"endpoints": []}), \
             patch.object(self.warp_mod, "_endpoint_history_load", return_value=[]), \
             patch.object(self.warp_mod, "WARP_FALLBACK_ENDPOINTS",
                          ("198.51.100.20:8601",)), \
             patch.object(self.warp_mod, "_probe_single_endpoint",
                          side_effect=fake_probe), \
             patch.object(eng_mod, "state_load", return_value={"report": [
                 {"endpoint": "198.51.100.10:928", "verdict": "working",
                  "rtt_ms": 41.8, "loss_pct": 0.0, "score": 84.2},
                 {"endpoint": "172.65.4.231:8662", "verdict": "dead",
                  "rtt_ms": None, "loss_pct": 100.0, "score": 0.0},
             ]}):
            cands = self.wg._collect_candidates(cfg)
        eps = [c["endpoint"] for c in cands]
        # engine-строка working прошла МИМО TCP-гейта
        self.assertIn("198.51.100.10:928", eps)
        self.assertEqual([c for c in cands if c["endpoint"] == "198.51.100.10:928"][0]["src"],
                         "engine")
        # TCP-мёртвая строка движка (dead) не кандидат; TCP-зонд не тратился
        # на engine-строки вовсе
        self.assertNotIn("172.65.4.231:8662", eps)
        self.assertNotIn("198.51.100.10:928", probed)
        # TCP-мёртвый fallback отсеян зондом как раньше; TCP-живой скан — на месте
        self.assertNotIn("198.51.100.20:8601", eps)
        self.assertIn("172.65.32.10:500", eps)
        # сорт по RTT: TCP-скан (39) впереди engine (41.8)
        self.assertEqual(eps, ["172.65.32.10:500", "198.51.100.10:928"])


class TestConfPreflight(WarpGuardBase):
    """Пред-полёт стража: битый конф (фикстурные ключи) запрещает снос
    туннеля; самолечение — каноническая пересборка из wgcf-профиля."""

    def _cfg(self):
        return dict(self.wg.DEFAULT_CFG)

    def test_text_validator(self):
        good = VALID_CONF_TMPL % {"priv": VALID_PRIV, "pub": VALID_PUB,
                                  "ep": "162.159.192.1:2408"}
        self.assertEqual(self.wg._conf_keys_valid_text(good), (True, ""))
        bad = VALID_CONF_TMPL % {"priv": VALID_PRIV, "pub": FIXTURE_JUNK_PUB,
                                 "ep": "162.159.192.1:2408"}
        ok, why = self.wg._conf_keys_valid_text(bad)
        self.assertFalse(ok)
        self.assertIn("PublicKey", why)
        truncated = good.replace(VALID_PUB, VALID_PUB[:40])  # 42 символа
        ok, why = self.wg._conf_keys_valid_text(truncated)
        self.assertFalse(ok)
        self.assertIn("PublicKey", why)

    def test_invalid_conf_aborts_without_teardown(self):
        """Битый конф + профиль недоступен → лечение отменено, смена endpoint
        НЕ вызывается (туннель с живой сессией в ядре не роняем)."""
        conf_path = Path(self.tmp) / "wg-warp.conf"
        conf_path.write_text(VALID_CONF_TMPL % {"priv": VALID_PRIV,
                                                "pub": FIXTURE_JUNK_PUB,
                                                "ep": "162.159.192.1:2408"})
        # WARP_GUARD_WGCF_PROFILE уже указывает на отсутствующий tmp-файл
        change = MagicMock(return_value=True)
        st = {"ticks": [], "recent_fail": [], "events": [], "heal_history": []}
        with patch.object(self.warp_mod, "WG_CONFIG", conf_path), \
             patch.object(self.warp_mod, "_get_warp_endpoint_full",
                          return_value="162.159.192.1:2408"), \
             patch.object(self.warp_mod, "_change_warp_endpoint", change), \
             patch.object(self.wg, "_snapshot", return_value=None):
            rep = self.wg._heal(self._cfg(), st, dry_run=False, reason="test")
        self.assertFalse(rep["healed"])
        self.assertTrue(rep["conf_preflight"].startswith("unrepairable"))
        self.assertTrue(any("туннель не тронут" in e for e in rep["errors"]))
        change.assert_not_called()          # деструктив не случился
        self.assertIsNone(st.get("state"))  # healing не выставлен

    def test_preflight_rebuilds_conf_from_profile(self):
        """Битый конф + живой профиль → каноническая пересборка (Table=off,
        keepalive, endpoint сохранён) → лечение продолжается."""
        conf_path = Path(self.tmp) / "wg-warp.conf"
        conf_path.write_text(VALID_CONF_TMPL % {"priv": VALID_PRIV,
                                                "pub": FIXTURE_JUNK_PUB,
                                                "ep": "198.51.100.10:928"})
        profile_path = Path(self.tmp) / "wgcf-profile.conf"
        profile_path.write_text(
            "[Interface]\n"
            "PrivateKey = %s\n"
            "Address = 172.16.0.2/32\n"
            "DNS = 1.1.1.1\n"
            "\n[Peer]\n"
            "PublicKey = %s\n"
            "AllowedIPs = 0.0.0.0/0\n"
            "Endpoint = engage.cloudflareclient.com:2408\n" % (VALID_PRIV, VALID_PUB))
        st = {"ticks": [], "recent_fail": [], "events": [], "heal_history": []}
        with patch.object(self.warp_mod, "WG_CONFIG", conf_path), \
             patch.object(self.warp_mod, "_get_warp_endpoint_full",
                          return_value="198.51.100.10:928"), \
             patch.object(self.wg, "_snapshot", return_value=None), \
             patch.object(self.wg, "_collect_candidates", return_value=[]):
            rep = self.wg._heal(self._cfg(), st, dry_run=False, reason="test")
        self.assertTrue(rep["conf_preflight"].startswith("rebuilt"))
        rebuilt = conf_path.read_text()
        self.assertIn("PublicKey = %s" % VALID_PUB, rebuilt)
        self.assertIn("Table = off", rebuilt)          # канон install_warp
        self.assertIn("Endpoint = 198.51.100.10:928", rebuilt)  # endpoint сохранён
        self.assertNotIn("DNS =", rebuilt)             # DNS убирается каноном
        self.assertIn("PersistentKeepalive", rebuilt)

    def test_dry_run_reports_conf_state_without_writes(self):
        """Dry-run: состояние конфа в отчёте, записей нет."""
        self._mock_warp(endpoint="162.159.192.1:2408", routes=())
        cfg = self.wg.load_cfg()
        st = {"ticks": [], "recent_fail": [], "events": [], "heal_history": []}
        with patch.object(self.warp_mod, "_change_warp_endpoint") as change, \
             patch.object(self.wg, "_collect_candidates", return_value=[]):
            rep = self.wg._heal(cfg, st, dry_run=True, reason="test")
        self.assertTrue(rep["plan_only"])
        self.assertEqual(rep["conf_preflight"], "ok")
        change.assert_not_called()


class TestHealGate(WarpGuardBase):
    def _cfg(self, **kw):
        cfg = dict(self.wg.DEFAULT_CFG)
        cfg.update(kw)
        return cfg

    def test_cooldown_blocks(self):
        st = {"hour_bucket": time.strftime("%Y-%m-%d %H"), "hour_rebuilds": 0,
              "last_heal_ts": time.time() - 60}
        gate = self.wg._heal_gate(st, self._cfg(cooldown_minutes=20))
        self.assertFalse(gate["ok"])
        self.assertIn("кулдаун", gate["reason"])

    def test_hourly_limit_blocks(self):
        st = {"hour_bucket": time.strftime("%Y-%m-%d %H"),
              "hour_rebuilds": 3, "last_heal_ts": None}
        gate = self.wg._heal_gate(st, self._cfg(max_rebuilds_per_hour=3))
        self.assertFalse(gate["ok"])

    def test_force_bypasses_cooldown_not_limit(self):
        st = {"hour_bucket": time.strftime("%Y-%m-%d %H"), "hour_rebuilds": 0,
              "last_heal_ts": time.time() - 10}
        self.assertTrue(self.wg._heal_gate(st, self._cfg(cooldown_minutes=20), force=True)["ok"])
        st["hour_rebuilds"] = 99
        self.assertFalse(self.wg._heal_gate(st, self._cfg(max_rebuilds_per_hour=3), force=True)["ok"])

    def test_new_hour_resets_counter(self):
        st = {"hour_bucket": "старый-час", "hour_rebuilds": 99, "last_heal_ts": None}
        gate = self.wg._heal_gate(st, self._cfg())
        self.assertTrue(gate["ok"])
        self.assertEqual(st["hour_rebuilds"], 0)


class TestHeal(WarpGuardBase):
    def _cfg(self, **kw):
        cfg = dict(self.wg.DEFAULT_CFG)
        cfg.update(kw)
        return cfg

    def _ok_tick(self):
        return {"ts": time.time(), "alive": True, "hs_age": 10, "http_n": 3,
                "http_ok": 3, "http_ms": 40.0, "dns_ok": True, "warp_ok": True,
                "ip": "188.114.97.7", "colo": "AMS", "loc": "NL",
                "endpoint": "162.159.193.1:2408", "tick_ok": True, "slow": False}

    def test_dry_run_only_plan(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=())
        cfg = self.wg.load_cfg()
        st = {"ticks": [], "recent_fail": [], "events": [], "heal_history": []}
        change = MagicMock(return_value=True)
        with patch.object(self.warp_mod, "_change_warp_endpoint", change), \
             patch.object(self.wg, "_collect_candidates",
                          return_value=[{"endpoint": "162.159.193.1:2408",
                                         "src": "scan", "rtt_ms": 10, "tcp_ok": True}]) as mc:
            rep = self.wg._heal(cfg, st, dry_run=True, reason="test")
        self.assertTrue(rep["plan_only"])
        self.assertFalse(rep["healed"])
        mc.assert_called_once()
        change.assert_not_called()       # dry-run ничего не меняет

    def test_success_first_candidate(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=())
        cfg = self.wg.load_cfg()
        st = {"ticks": [self._ok_tick()], "recent_fail": [], "events": [],
              "heal_history": []}
        change = MagicMock(return_value=True)
        with patch("time.sleep"), \
             patch.object(self.warp_mod, "_change_warp_endpoint", change), \
             patch.object(self.wg, "_collect_candidates",
                          return_value=[{"endpoint": "162.159.193.1:2408",
                                         "src": "scan", "rtt_ms": 10, "tcp_ok": True}]), \
             patch.object(self.wg, "probe_tick", return_value=self._ok_tick()), \
             patch.object(self.wg, "_snapshot", return_value=None), \
             patch.object(self.wg, "_hygiene_sweep_routes", return_value=2) as msweep, \
             patch.object(self.wg, "_active_routes", return_value=[]):
            rep = self.wg._heal(cfg, st, dry_run=False, reason="test")
        self.assertTrue(rep["healed"])
        self.assertEqual(rep["old_endpoint"], "162.159.192.1:2408")
        self.assertEqual(rep["new_endpoint"], "162.159.193.1:2408")
        self.assertEqual(rep["new_colo"], "AMS")
        self.assertEqual(rep["new_ip"], "188.114.97.7")
        self.assertEqual(rep["swept"], 2)
        change.assert_called_once_with("162.159.193.1:2408", interactive=False)

    def test_failed_candidate_rolled_back_and_next_wins(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=())
        cfg = self.wg.load_cfg()
        st = {"ticks": [self._ok_tick()], "recent_fail": [], "events": [],
              "heal_history": []}
        bad_tick = dict(self._ok_tick(), tick_ok=False, warp_ok=False, http_ok=0)
        change = MagicMock(return_value=True)
        with patch("time.sleep"), \
             patch.object(self.warp_mod, "_change_warp_endpoint", change), \
             patch.object(self.wg, "_collect_candidates",
                          return_value=[{"endpoint": "188.114.97.10:500",
                                         "src": "scan", "rtt_ms": 10, "tcp_ok": True},
                                        {"endpoint": "162.159.193.1:2408",
                                         "src": "scan", "rtt_ms": 20, "tcp_ok": True}]), \
             patch.object(self.wg, "probe_tick",
                          side_effect=[bad_tick, self._ok_tick(), self._ok_tick()]), \
             patch.object(self.wg, "_snapshot", return_value=None), \
             patch.object(self.wg, "_hygiene_sweep_routes", return_value=0), \
             patch.object(self.wg, "_active_routes", return_value=[]):
            rep = self.wg._heal(cfg, st, dry_run=False, reason="test")
        self.assertTrue(rep["healed"])
        self.assertEqual(rep["new_endpoint"], "162.159.193.1:2408")
        # плохой кандидат отмечен в отчёте (в state его кладёт run_once)
        self.assertEqual(rep["recent_fail_new"], "188.114.97.10:500")
        # откат к прежнему endpoint перед следующим кандидатом
        calls = [c.args[0] for c in change.call_args_list]
        self.assertEqual(calls[0], "188.114.97.10:500")
        self.assertEqual(calls[1], "162.159.192.1:2408")   # возврат
        self.assertEqual(calls[2], "162.159.193.1:2408")

    def test_change_refused_marks_recent_fail(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=())
        cfg = self.wg.load_cfg()
        st = {"ticks": [self._ok_tick()], "recent_fail": [], "events": [],
              "heal_history": []}
        change = MagicMock(return_value=False)
        with patch.object(self.warp_mod, "_change_warp_endpoint", change), \
             patch.object(self.wg, "_collect_candidates",
                          return_value=[{"endpoint": "172.65.4.10:500",
                                         "src": "fallback", "rtt_ms": None,
                                         "tcp_ok": True}]), \
             patch.object(self.wg, "_snapshot", return_value=None):
            rep = self.wg._heal(cfg, st, dry_run=False, reason="test")
        self.assertFalse(rep["healed"])
        self.assertEqual(rep["recent_fail_new"], "172.65.4.10:500")

    def test_lock_blocks_second_heal(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=())
        cfg = self.wg.load_cfg()
        self.wg.WARP_GUARD_LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
        import fcntl
        holder = self.wg.WARP_GUARD_LOCK_FILE.open("w")
        fcntl.flock(holder, fcntl.LOCK_EX)
        try:
            st = {"ticks": [], "recent_fail": [], "events": [], "heal_history": []}
            rep = self.wg._heal(cfg, st, dry_run=False, reason="test")
            self.assertFalse(rep["healed"])
            self.assertTrue(any("lock" in e for e in rep["errors"]))
        finally:
            fcntl.flock(holder, fcntl.LOCK_UN)
            holder.close()


class TestHygieneSweep(WarpGuardBase):
    def test_stale_v4_removed_desired_kept(self):
        self._mock_warp(routes=("0.0.0.0/1", "128.0.0.0/1"))
        with patch.object(self.wg, "_v6_underlay_alive", return_value=True), \
             patch.object(self.warp_mod, "_run",
                          side_effect=_sh_by_cmd({
                              "ip route show dev wg-warp":
                                  "0.0.0.0/1\n128.0.0.0/1\n10.11.12.0/24\n"})):
            removed = self.wg._hygiene_sweep_routes(
                ["0.0.0.0/1", "128.0.0.0/1"], self.wg.load_cfg())
        self.assertEqual(removed, 1)   # только висячий 10.11.12.0/24

    def test_v6_swept_when_underlay_dead(self):
        self._mock_warp(routes=())
        cmds = []

        def sh(cmd, **kw):
            cmds.append(" ".join(cmd))
            key = " ".join(cmd)
            if "-6 route show" in key:
                return _R("2000::/3 via 2606:4700::1\n")
            return _R("")

        with patch.object(self.wg, "_v6_underlay_alive", return_value=False), \
             patch.object(self.warp_mod, "_run", side_effect=sh):
            removed = self.wg._hygiene_sweep_routes([], self.wg.load_cfg())
        self.assertEqual(removed, 1)
        self.assertTrue(any("-6 route del" in c for c in cmds))

    def test_v6_kept_when_underlay_alive(self):
        self._mock_warp(routes=())
        with patch.object(self.wg, "_v6_underlay_alive", return_value=True), \
             patch.object(self.warp_mod, "_run", side_effect=_sh_by_cmd({})):
            removed = self.wg._hygiene_sweep_routes([], self.wg.load_cfg())
        self.assertEqual(removed, 0)


class _R:
    def __init__(self, stdout="", returncode=0):
        self.stdout = stdout
        self.stderr = ""
        self.returncode = returncode


def _sh_by_cmd(mapping: dict):
    """Мок warp._run по тексту команды (для ip route show ...)."""
    def sh(cmd, **kw):
        key = " ".join(cmd)
        for frag, out in mapping.items():
            if frag in key:
                return _R(out)
        return _R("")
    return sh


class TestRunOnce(WarpGuardBase):
    def _cfg(self, **kw):
        cfg = dict(self.wg.DEFAULT_CFG)
        cfg.update(kw)
        return cfg

    def _ok_tick(self):
        return {"ts": time.time(), "alive": True, "hs_age": 10, "http_n": 3,
                "http_ok": 3, "http_ms": 40.0, "dns_ok": True, "warp_ok": True,
                "ip": "188.114.97.7", "colo": "AMS", "loc": "NL",
                "endpoint": "162.159.192.1:2408", "probe_target": "1.1.1.1",
                "full_mode": True, "tick_ok": True, "slow": False}

    def test_skip_when_warp_not_installed(self):
        with patch.object(self.warp_mod, "_warp_is_installed", return_value=False), \
             patch.object(self.wg, "_tg_notify") as mtg:
            rep = self.wg.run_once(mode="auto", reason="test")
        self.assertEqual(rep["verdict"], "SKIP")
        mtg.assert_not_called()

    def test_degraded_triggers_heal_and_tg_once(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=("0.0.0.0/1", "128.0.0.0/1"))
        cfg = self._cfg(window_minutes=30)
        bad = {"ts": time.time(), "alive": False, "hs_age": None, "http_n": 3,
               "http_ok": 0, "http_ms": None, "dns_ok": None, "warp_ok": False,
               "ip": None, "colo": None, "endpoint": "162.159.192.1:2408",
               "tick_ok": False, "slow": False}
        # окно уже набрано до «критической массы», state ещё healthy →
        # переход healthy→degraded обязан сигнализироваться в TG один раз
        self.wg.WARP_GUARD_STATE_FILE.write_text(json.dumps({
            "state": "healthy",
            "ticks": [dict(bad, ts=time.time() - i * 10) for i in range(3)],
            "events": [], "heal_history": [], "recent_fail": []}))
        healed = {"healed": True, "old_endpoint": "162.159.192.1:2408",
                  "new_endpoint": "162.159.193.1:2408", "old_colo": "DME",
                  "new_colo": "AMS", "old_ip": "1.2.3.4", "new_ip": "188.114.97.7",
                  "tried": 1, "candidates": ["162.159.193.1:2408"], "swept": 1,
                  "errors": [], "reason": "test"}
        with patch.object(self.warp_mod, "_warp_is_installed", return_value=True), \
             patch.object(self.wg, "load_cfg", return_value=cfg), \
             patch.object(self.wg, "probe_tick", return_value=bad), \
             patch.object(self.wg, "_heal", return_value=healed) as mheal, \
             patch.object(self.wg, "_heal_gate", return_value={"ok": True}), \
             patch.object(self.wg, "_tg_notify") as mtg:
            rep = self.wg.run_once(mode="auto", reason="test")
        mheal.assert_called_once()
        self.assertEqual(rep["verdict"], "DEGRADED")
        # деградация + успех пересборки = 2 TG
        texts = [c.args[1] for c in mtg.call_args_list]
        self.assertEqual(len(texts), 2)
        self.assertIn("деградация", texts[0])
        self.assertIn("162.159.192.1:2408", texts[0])
        self.assertIn("162.159.192.1:2408", texts[1])
        self.assertIn("162.159.193.1:2408", texts[1])
        self.assertIn("188.114.97.7", texts[1])   # новый IP выхода
        self.assertIn("DME", texts[1])
        self.assertIn("AMS", texts[1])
        st = self.wg._state_load()
        self.assertEqual(st["state"], "healthy")

    def test_no_renotify_while_still_degraded(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=("0.0.0.0/1", "128.0.0.0/1"))
        cfg = self._cfg()
        bad = {"ts": time.time(), "alive": False, "hs_age": None, "http_n": 3,
               "http_ok": 0, "http_ms": None, "dns_ok": None, "warp_ok": False,
               "ip": None, "colo": None, "endpoint": "162.159.192.1:2408",
               "tick_ok": False, "slow": False}
        # предзаполненное окно уже деградировано и state=degraded
        self.wg.WARP_GUARD_STATE_FILE.write_text(json.dumps({
            "state": "degraded",
            "ticks": [dict(bad, ts=time.time() - i * 10) for i in range(4)],
            "events": [], "heal_history": [], "recent_fail": []}))
        with patch.object(self.warp_mod, "_warp_is_installed", return_value=True), \
             patch.object(self.wg, "load_cfg", return_value=cfg), \
             patch.object(self.wg, "probe_tick", return_value=bad), \
             patch.object(self.wg, "_heal_gate",
                          return_value={"ok": False, "reason": "кулдаун: ещё 5 мин"}), \
             patch.object(self.wg, "_tg_notify") as mtg:
            rep = self.wg.run_once(mode="auto", reason="test")
        mtg.assert_not_called()          # деградация уже сигнализирована
        self.assertEqual(rep["verdict"], "DEGRADED")

    def test_recovery_notified_after_normalize(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=("0.0.0.0/1", "128.0.0.0/1"))
        cfg = self._cfg()
        bad = {"ts": time.time(), "alive": False, "hs_age": None, "http_n": 3,
               "http_ok": 0, "http_ms": None, "dns_ok": None, "warp_ok": False,
               "ip": None, "colo": None, "endpoint": "162.159.192.1:2408",
               "tick_ok": False, "slow": False}
        # только 2 провальных тика в окне (ниже порога 3): один зелёный тик
        # вытянет вердикт в OK, state был degraded → «нормализовался»
        self.wg.WARP_GUARD_STATE_FILE.write_text(json.dumps({
            "state": "degraded",
            "ticks": [dict(bad, ts=time.time() - i * 10) for i in range(2)],
            "events": [], "heal_history": [], "recent_fail": []}))
        with patch.object(self.warp_mod, "_warp_is_installed", return_value=True), \
             patch.object(self.wg, "load_cfg", return_value=cfg), \
             patch.object(self.wg, "probe_tick", return_value=self._ok_tick()), \
             patch.object(self.wg, "_tg_notify") as mtg:
            rep = self.wg.run_once(mode="check", reason="test")
        texts = [c.args[1] for c in mtg.call_args_list]
        self.assertTrue(any("нормализовался" in t for t in texts))
        self.assertEqual(rep["verdict"], "OK")

    def test_check_mode_never_heals(self):
        self._mock_warp(endpoint="162.159.192.1:2408", routes=("0.0.0.0/1", "128.0.0.0/1"))
        cfg = self._cfg()
        bad = {"ts": time.time(), "alive": False, "hs_age": None, "http_n": 3,
               "http_ok": 0, "http_ms": None, "dns_ok": None, "warp_ok": False,
               "ip": None, "colo": None, "endpoint": "162.159.192.1:2408",
               "tick_ok": False, "slow": False}
        self.wg.WARP_GUARD_STATE_FILE.write_text(json.dumps({
            "state": "healthy",
            "ticks": [dict(bad, ts=time.time() - i * 10) for i in range(3)],
            "events": [], "heal_history": [], "recent_fail": []}))
        with patch.object(self.warp_mod, "_warp_is_installed", return_value=True), \
             patch.object(self.wg, "load_cfg", return_value=cfg), \
             patch.object(self.wg, "probe_tick", return_value=bad), \
             patch.object(self.wg, "_heal") as mheal, \
             patch.object(self.wg, "_tg_notify") as mtg:
            self.wg.run_once(mode="check", reason="test")
        mheal.assert_not_called()
        mtg.assert_called_once()         # деградация всё равно сигнализируется


class TestWindowResetAfterHeal(WarpGuardBase):
    """Регресс PL/NL 29.12.2026: успешная гигиена не должна сама себя
    выносить в degraded. Окно (30 мин) после heal_ok оставалось набитым
    провалами/флапами СТАРОГО endpoint'а и рестарта сервиса → через 5 мин
    следующий зелёный cron-тик давал вердикт DEGRADED, состояние
    healthy→degraded и ложный TG-алерт «деградация»; окно старело ещё ~30 мин
    (heal_ok → degraded → (кулдаун) → healthy — пинг-понг в events)."""

    def _cfg(self, **kw):
        cfg = dict(self.wg.DEFAULT_CFG)
        cfg.update(kw)
        return cfg

    def _bad_tick(self, i=0):
        return {"ts": time.time() - i * 10, "alive": False, "hs_age": None,
                "http_n": 3, "http_ok": 0, "http_ms": None, "dns_ok": None,
                "warp_ok": False, "ip": None, "colo": None,
                "endpoint": "162.159.192.1:2408",
                "probe_target": "1.1.1.1", "full_mode": True,
                "tick_ok": False, "slow": False}

    def _ok_tick(self, i=0):
        return {"ts": time.time() - i * 10, "alive": True, "hs_age": 12,
                "http_n": 3, "http_ok": 3, "http_ms": 45.0, "dns_ok": True,
                "warp_ok": True, "ip": "188.114.97.7", "colo": "AMS",
                "loc": "NL", "endpoint": "162.159.193.1:2408",
                "probe_target": "1.1.1.1", "full_mode": True,
                "tick_ok": True, "slow": False}

    def _seed(self, n_bad, state="degraded"):
        self.wg.WARP_GUARD_STATE_FILE.write_text(json.dumps({
            "state": state,
            "ticks": [self._bad_tick(i) for i in range(n_bad)],
            "events": [], "heal_history": [], "recent_fail": []}))

    def _healed(self):
        return {"healed": True, "old_endpoint": "162.159.192.1:2408",
                "new_endpoint": "162.159.193.1:2408", "old_colo": "WAW",
                "new_colo": "WAW", "old_ip": "1.2.3.4",
                "new_ip": "188.114.97.7", "tried": 1,
                "candidates": ["162.159.193.1:2408"], "swept": 1,
                "errors": [], "reason": "test",
                "verify_tick": self._ok_tick()}

    def test_heal_resets_window_and_next_tick_stays_healthy(self):
        self._mock_warp(endpoint="162.159.192.1:2408")
        cfg = self._cfg()
        self._seed(4)                       # 4 провала — уже деградация
        with patch.object(self.warp_mod, "_warp_is_installed", return_value=True), \
             patch.object(self.wg, "load_cfg", return_value=cfg), \
             patch.object(self.wg, "probe_tick", return_value=self._bad_tick()), \
             patch.object(self.wg, "_heal", return_value=self._healed()), \
             patch.object(self.wg, "_heal_gate", return_value={"ok": True}), \
             patch.object(self.wg, "_tg_notify"):
            rep = self.wg.run_once(mode="auto", reason="test")
        self.assertEqual(rep["verdict"], "DEGRADED")
        st = self.wg._state_load()
        self.assertEqual(st["state"], "healthy")
        # окно сброшено: остался ТОЛЬКО зелёный контрольный тик нового
        # endpoint'а — ни одного провала/флапа старого
        self.assertEqual(len(st["ticks"]), 1)
        self.assertTrue(st["ticks"][0]["tick_ok"])
        self.assertEqual(st["ticks"][0]["endpoint"], "162.159.193.1:2408")
        # следующий cron-тик (5 мин спустя) — зелёный: НЕ degraded
        with patch.object(self.warp_mod, "_warp_is_installed", return_value=True), \
             patch.object(self.wg, "load_cfg", return_value=cfg), \
             patch.object(self.wg, "probe_tick", return_value=self._ok_tick()), \
             patch.object(self.wg, "_tg_notify") as mtg:
            rep2 = self.wg.run_once(mode="auto", reason="test")
        self.assertEqual(rep2["verdict"], "OK")
        st2 = self.wg._state_load()
        self.assertEqual(st2["state"], "healthy")
        # и ни одного перехода healthy→degraded после heal_ok
        evs = [e["event"] for e in st2.get("events", [])]
        self.assertIn("heal_ok", evs)
        self.assertNotIn("state_healthy→degraded", evs)
        mtg.assert_not_called()             # без ложного TG-алерта

    def test_failed_heal_keeps_window_evidence(self):
        self._mock_warp(endpoint="162.159.192.1:2408")
        cfg = self._cfg()
        self._seed(4)
        failed = {"healed": False, "old_endpoint": "162.159.192.1:2408",
                  "new_endpoint": None, "tried": 2,
                  "candidates": ["a", "b"], "swept": 0,
                  "errors": ["кандидаты исчерпаны"], "reason": "test"}
        with patch.object(self.warp_mod, "_warp_is_installed", return_value=True), \
             patch.object(self.wg, "load_cfg", return_value=cfg), \
             patch.object(self.wg, "probe_tick", return_value=self._bad_tick()), \
             patch.object(self.wg, "_heal", return_value=failed), \
             patch.object(self.wg, "_heal_gate", return_value={"ok": True}), \
             patch.object(self.wg, "_tg_notify"):
            self.wg.run_once(mode="auto", reason="test")
        st = self.wg._state_load()
        self.assertEqual(st["state"], "degraded")
        # провал гигиены — свидетельства в окне СОХРАНЕНЫ (4 старых + текущий)
        self.assertEqual(len(st["ticks"]), 5)
        self.assertFalse(all(t["tick_ok"] for t in st["ticks"]))

    def test_dry_run_plan_only_keeps_window(self):
        self._mock_warp(endpoint="162.159.192.1:2408")
        cfg = self._cfg()
        self._seed(4, state="healthy")
        plan = {"healed": False, "plan_only": True, "tried": 0,
                "candidates": ["a"], "swept": 0, "errors": [],
                "reason": "test", "old_endpoint": "162.159.192.1:2408"}
        with patch.object(self.warp_mod, "_warp_is_installed", return_value=True), \
             patch.object(self.wg, "load_cfg", return_value=cfg), \
             patch.object(self.wg, "probe_tick", return_value=self._bad_tick()), \
             patch.object(self.wg, "_heal", return_value=plan), \
             patch.object(self.wg, "_heal_gate", return_value={"ok": True}), \
             patch.object(self.wg, "_tg_notify"):
            self.wg.run_once(mode="auto", reason="test")
        st = self.wg._state_load()
        self.assertEqual(st["state"], "healthy")    # dry-run ничего не решает
        self.assertEqual(len(st["ticks"]), 5)       # окно не тронуто

    def test_reset_does_not_mask_bad_new_endpoint(self):
        self._mock_warp(endpoint="162.159.193.1:2408")
        cfg = self._cfg()
        self._seed(4)
        with patch.object(self.warp_mod, "_warp_is_installed", return_value=True), \
             patch.object(self.wg, "load_cfg", return_value=cfg), \
             patch.object(self.wg, "probe_tick", return_value=self._bad_tick()), \
             patch.object(self.wg, "_heal", return_value=self._healed()), \
             patch.object(self.wg, "_heal_gate", return_value={"ok": True}), \
             patch.object(self.wg, "_tg_notify"):
            self.wg.run_once(mode="auto", reason="test")
        # новый endpoint тоже плох: 3 зелёных? нет — 3 провальных тика подряд
        for _ in range(3):
            with patch.object(self.warp_mod, "_warp_is_installed", return_value=True), \
                 patch.object(self.wg, "load_cfg", return_value=cfg), \
                 patch.object(self.wg, "probe_tick", return_value=self._bad_tick()), \
                 patch.object(self.wg, "_heal_gate",
                              return_value={"ok": False, "reason": "кулдаун"}), \
                 patch.object(self.wg, "_tg_notify"):
                rep = self.wg.run_once(mode="check", reason="test")
        self.assertEqual(rep["verdict"], "DEGRADED")
        st = self.wg._state_load()
        self.assertEqual(st["state"], "degraded")


class TestInstallCli(WarpGuardBase):
    def test_install_uninstall_roundtrip(self):
        ok, msg = self.wg.install()
        self.assertTrue(ok)
        self.assertTrue(self.wg.is_installed())
        cron = self.wg.WARP_GUARD_CRON_FILE.read_text()
        self.assertIn("*/5", cron)       # дефолтный интервал
        self.assertIn("run_once(mode='auto'", self.wg.WARP_GUARD_CRON_SCRIPT.read_text())
        ok, _ = self.wg.uninstall()
        self.assertTrue(ok)
        self.assertFalse(self.wg.is_installed())

    def test_cli_exit_codes(self):
        rep_ok = {"verdict": "OK"}
        rep_bad = {"verdict": "DEGRADED"}
        self.assertEqual(self.wg._exit_code(rep_ok), 0)
        self.assertEqual(self.wg._exit_code(rep_bad), 1)
        with patch.object(self.wg, "status_report",
                          return_value={"verdict": "OK", "state": "healthy"}), \
             patch.object(self.wg, "run_once", return_value={"verdict": "OK"}) as mr:
            self.assertEqual(self.wg.cli_main(["--status"]), 0)
            self.assertEqual(self.wg.cli_main(["--check"]), 0)
            mr.assert_called_once_with(mode="check", dry_run=False, reason="manual")

    def test_cli_full_flag_dispatch(self):
        """main.py передаёт флаг ЦЕЛИКОМ ('--warp-guard-install') — cli_main
        обязан распознать его (инцидент деплоя: точное 'in argv' пропустил
        установку, cron не встал)."""
        with patch.object(self.wg, "install", return_value=(True, "ok")) as mi, \
             patch.object(self.wg, "uninstall", return_value=(True, "ok")) as mu:
            self.assertEqual(self.wg.cli_main(["--warp-guard-install"]), 0)
            mi.assert_called_once()
            self.assertEqual(self.wg.cli_main(["--warp-guard-uninstall"]), 0)
            mu.assert_called_once()
        with patch.object(self.wg, "run_once", return_value={"verdict": "OK"}) as mr:
            self.assertEqual(self.wg.cli_main(["--warp-guard-check"]), 0)
            mr.assert_called_once_with(mode="check", dry_run=False, reason="manual")
        with patch.object(self.wg, "run_once", return_value={"verdict": "OK"}) as mr2:
            self.assertEqual(self.wg.cli_main(["--warp-guard-heal", "--dry-run"]), 0)
            mr2.assert_called_once_with(mode="heal", dry_run=True, reason="manual",
                                        force_heal=True)


class TestWarpNonInteractiveChange(unittest.TestCase):
    """warp.py: неинтерактивный путь _change_warp_endpoint(interactive=False)."""

    def setUp(self):
        _setup_core_in_sysmodules()
        from chimera.modules import warp as warp_mod
        self.warp_mod = warp_mod
        self.tmp = tempfile.mkdtemp(prefix="warp-change-test-")
        conf = Path(self.tmp) / "wg-warp.conf"
        conf.write_text("[Interface]\nPrivateKey = XXX\nEndpoint = 162.159.192.1:2408\n")
        backup = Path(self.tmp) / "wg-warp.conf.endpoint-backup"
        self.m_cancel = MagicMock()
        self._patches = [
            patch.object(warp_mod, "WG_CONFIG", conf),
            patch.object(warp_mod, "WG_CONFIG_ENDPOINT_BACKUP", backup),
            patch.object(warp_mod, "_state_get",
                         side_effect=lambda name, default=None:
                             {"WARP_MODE": "full", "WARP_SSH_CLIENT_IP": "1.2.3.4",
                              "WARP_CUSTOM_IPS": [], "WARP_CUSTOM_DOMAINS": []}.get(name, default)),
            patch.object(warp_mod, "_state_set"),
            patch.object(warp_mod, "_warp_state_save_autonomously"),
            patch.object(warp_mod, "_ext_state_save"),
            patch.object(warp_mod, "_ext_state_load", return_value={}),
            patch.object(warp_mod, "_endpoint_history_add"),
            patch.object(warp_mod, "_verify_warp_handshake", return_value=(True, True)),
            patch.object(warp_mod, "_fetch_trace_meta", return_value=("AMS", "NL", True)),
            patch.object(warp_mod, "_probe_single_endpoint",
                         return_value={"endpoint": "x", "tcp_ok": True,
                                       "icmp_ok": True, "rtt_ms": 10.0}),
            patch.object(warp_mod, "_warp_apply_full_mode"),
            patch.object(warp_mod, "_schedule_rollback_watchdog", return_value=True),
            patch.object(warp_mod, "_cancel_rollback_watchdog", self.m_cancel),
            patch.object(warp_mod, "_restore_endpoint_backup"),
            # systemctl restart / прочие shell-вызовы пути смены endpoint
            patch.object(warp_mod, "_run",
                         return_value=types.SimpleNamespace(
                             returncode=0, stdout="", stderr="")),
            patch.dict(sys.modules,
                       {"chimera.modules.warp_telegram_probe": _fake_tg_probe_module()}),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def test_noninteractive_never_calls_input_and_cancels_watchdog(self):
        called_input = MagicMock(side_effect=AssertionError(
            "input() в неинтерактивном пути запрещён"))
        with patch("builtins.input", called_input), \
             patch.object(self.warp_mod, "_ssh_routes_bypass_tunnel", return_value=True):
            ok = self.warp_mod._change_warp_endpoint("162.159.193.1:2408",
                                                     interactive=False)
        self.assertTrue(ok)
        called_input.assert_not_called()
        self.m_cancel.assert_called_once()   # watchdog снят машиной

    def test_noninteractive_ssh_bypass_fail_keeps_watchdog(self):
        with patch("builtins.input", MagicMock(
                side_effect=AssertionError("input() запрещён"))), \
             patch.object(self.warp_mod, "_ssh_routes_bypass_tunnel", return_value=False):
            ok = self.warp_mod._change_warp_endpoint("162.159.193.1:2408",
                                                     interactive=False)
        self.assertFalse(ok)
        self.m_cancel.assert_not_called()    # watchdog доживёт и откатит сам

    def test_interactive_decline_cancels(self):
        with patch("builtins.input", return_value="n"), \
             patch.object(self.warp_mod, "_ssh_routes_bypass_tunnel", return_value=True):
            ok = self.warp_mod._change_warp_endpoint("162.159.193.1:2408",
                                                     interactive=True)
        self.assertFalse(ok)                 # владелец отказался — прежний путь

    def test_same_endpoint_noop(self):
        with patch("builtins.input", MagicMock(side_effect=AssertionError("input()"))):
            ok = self.warp_mod._change_warp_endpoint("162.159.192.1:2408",
                                                     interactive=False)
        self.assertTrue(ok)                  # уже используется — no-op

    def test_dead_probe_rejected_before_any_change(self):
        """Мёртвый кандидат отклоняется ДО любых изменений (апстрим-канон:
        гейт — handshake-проба _probe_endpoint_handshake, не TCP)."""
        with patch("builtins.input", MagicMock(side_effect=AssertionError("input()"))), \
             patch.object(self.warp_mod, "_probe_endpoint_handshake",
                          return_value={"status": "dead",
                                        "reason": "handshake timeout"}):
            ok = self.warp_mod._change_warp_endpoint("10.9.9.9:2408",
                                                     interactive=False)
        self.assertFalse(ok)
        self.m_cancel.assert_not_called()


class TestSshRoutesBypassTunnel(unittest.TestCase):
    def setUp(self):
        _setup_core_in_sysmodules()
        from chimera.modules import warp as warp_mod
        self.warp_mod = warp_mod

    def test_no_live_sessions_true(self):
        with patch.object(self.warp_mod, "_live_ssh_peer_ips", return_value=[]):
            self.assertTrue(self.warp_mod._ssh_routes_bypass_tunnel())

    def test_route_via_wg_is_false(self):
        with patch.object(self.warp_mod, "_live_ssh_peer_ips", return_value=["1.2.3.4"]), \
             patch.object(self.warp_mod, "_run", return_value=_R(
                 "1.2.3.4 via 10.0.0.1 dev wg-warp")):
            self.assertFalse(self.warp_mod._ssh_routes_bypass_tunnel())

    def test_route_via_phys_is_true(self):
        with patch.object(self.warp_mod, "_live_ssh_peer_ips", return_value=["1.2.3.4"]), \
             patch.object(self.warp_mod, "_run", return_value=_R(
                 "1.2.3.4 via 10.0.0.1 dev ens3")):
            self.assertTrue(self.warp_mod._ssh_routes_bypass_tunnel())


if __name__ == "__main__":
    unittest.main()
