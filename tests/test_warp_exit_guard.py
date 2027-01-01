#!/usr/bin/env python3
"""
tests/test_warp_exit_guard.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/warp_exit_guard.py — Exit-WARP Guard, автопилот
туннеля «Exit за Cloudflare WARP» на Exit-нодах (Настройки сети → G, 23.12.2026,
инцидент-мотиватор: чёрная дыра 2.26.х — FULL-сплиты при мёртвом хендшейке
2 ч 14 м, снято вручную).

Слои (паттерн tests/test_warp_exit_toggle.py):
  1. Чистые функции: decide_cycle — вся матрица состояний (чёрная дыра ×
     threshold → fallback; гистерезис recovery; cooldown анти-флаппер;
     внешний FULL → resync armed; стоп юзером → idle без действий; scout
     для stop-режимов; ремайндер), sanitize_config (клампы/unknown/типы,
     fresh ≤ dead), sanitize_runtime (строгая типизация, битые данные),
     парсеры WGF_/WGS_/WGP_/WGR_/WGN_-маркеров (мусор systemctl — мимо),
     cron_expr (разнос минут с :00), append_event (лимит), state_label.
  2. Команды-строители: fallback_cmd (сплиты v4+v6, зачистка транзита
     точная + генерическая, «|| true»), transit_wan_cmd (зеркало WAN,
     -I FORWARD 1/2, MASQUERADE по подсетям, v6 только при v6-WAN),
     scout_conf_cmd (Table=off, вырезание PostUp/PostDown, AppArmor-путь
     /etc/wireguard), scout_probe_cmd (teardown+rm в конце), restore_cmd
     (интеграция: postup FULL v2 из warp_remote — эндпоинты→таблицы→
     rules→транзит→сплиты), node_ip_cmd (rule 30000 канон → глобальный).
  3. Персист (tmp-файл): roundtrip config+runtime, save_runtime не
     затирает config, append_event в файлах.
  4. Интеграция цикла с мок-диспетчером _run (по подстроке команды,
     паттерн _FakeResponses): здоровый armed → none; чёрная дыра ×2 →
     fallback (команды ухода в direct + транзит→WAN до снятия сплитов,
     событие+notify, state=degraded); degraded+оживание ×2 → restore
     (postup-сегменты + trace warp=on, state=armed); restore с провалом
     верификации → повторный fallback (restore_failed); disabled →
     мгновенный выход; эскалация stop при выживших сплитах.
  5. Установка: install_guard (cron-файл + wrapper + flock + PYTHONPATH,
     интервал в cron-выражении, enable), uninstall (файлы сняты, конфиг
     сохранён), header_payload (armed/degraded/выкл/не установлен).
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import warp_exit_guard as weg

# Фикстуры (TEST-NET-2/3 — документированные подсети, leak_guard allowlist)
F_FULL_DEAD = {"conf": True, "svc": 1, "full": True, "full6": True,
               "routes": 4, "awgc": True, "rule": True, "hs": 999999}
F_FULL_ALIVE = dict(F_FULL_DEAD, hs=42)
F_DEG_RECOVER = dict(F_FULL_DEAD, full=False, full6=False, routes=0, hs=37)
F_DEG_DEAD = dict(F_FULL_DEAD, full=False, full6=False, routes=0, hs=999999)


def _cfg(**kw) -> dict:
    cfg = weg.sanitize_config({})
    cfg.update(kw)
    return cfg


def _rt(**kw) -> dict:
    rt = weg.sanitize_runtime({})
    rt.update(kw)
    return rt


class _FakeResponses:
    """Диспетчер _run-ответов по подстроке команды (паттерн
    test_warp_remote/_FakeResponses)."""

    def __init__(self, rules):
        # rules: list[(подстрока, stdout | list[stdout], returncode)]
        self.rules = rules
        self.calls = []

    def respond(self, cmd: str, timeout: int = 40):
        self.calls.append(cmd)
        for sub, out, rc in self.rules:
            if sub in cmd:
                if isinstance(out, list):
                    if len(out) > 1:
                        val = out.pop(0)
                    else:
                        val = out[0]
                    return subprocess.CompletedProcess(
                        [], rc, stdout=val, stderr="")
                return subprocess.CompletedProcess([], rc, stdout=out, stderr="")
        return subprocess.CompletedProcess([], 0, stdout="", stderr="")


_FACTS_ARMED = ("WGF_CONF=1\nWGF_SVC=1\nWGF_FULL=1\nWGF_FULL6=1\n"
                "WGF_ROUTES=4\nWGF_AWGC=0\nWGF_RULE=1\nWGF_HS=42\n")
_FACTS_BLACKHOLE = ("WGF_CONF=1\nWGF_SVC=1\nWGF_FULL=1\nWGF_FULL6=1\n"
                    "WGF_ROUTES=4\nWGF_AWGC=0\nWGF_RULE=1\nWGF_HS=999999\n")
_FACTS_DEGRADED = ("WGF_CONF=1\nWGF_SVC=1\nWGF_FULL=0\nWGF_FULL6=0\n"
                   "WGF_ROUTES=0\nWGF_AWGC=0\nWGF_RULE=1\nWGF_HS=37\n")
_SUBNETS = "WGS_V4=172.16.80.0/24\nWGS_V6=fd66:66:88::/64\n"
_WAN = ("WGR_GW=192.0.2.1\nWGR_IF=ens3\nWGR_V6=2001:db8:42::1\n"
        "WGR_V6GW=fe80::1\nWGR_V6IF=ens3\n")
_NODE_IP = "WGN_IP=198.51.100.10\n"


class TestDecideCycle(unittest.TestCase):
    """Матрица решателя: чистая функция, без файловой системы."""

    def test_blackhole_threshold_then_fallback(self):
        cfg = _cfg()
        rt = _rt(state=weg.ST_ARMED, last_transition_ts=0)
        a, r, rt2 = weg.decide_cycle(F_FULL_DEAD, rt, cfg, now=1000)
        self.assertEqual(a, weg.ACT_NONE)
        self.assertEqual(rt2["fail_count"], 1)
        a, r, rt3 = weg.decide_cycle(F_FULL_DEAD, rt2, cfg, now=1001)
        self.assertEqual(a, weg.ACT_FALLBACK)
        self.assertIn("blackhole", r)
        # счётчик сбрасывается потребителем, но не растёт дальше
        a, r, _ = weg.decide_cycle(F_FULL_DEAD, rt3, cfg, now=1002)
        self.assertEqual(a, weg.ACT_FALLBACK)

    def test_blackhole_single_dead_not_enough(self):
        cfg = _cfg(fail_threshold=3)
        rt = _rt(state=weg.ST_ARMED, last_transition_ts=0)
        a, _, rt2 = weg.decide_cycle(F_FULL_DEAD, rt, cfg, now=1000)
        a, _, rt3 = weg.decide_cycle(F_FULL_DEAD, rt2, cfg, now=1001)
        self.assertEqual(a, weg.ACT_NONE)
        a, _, _ = weg.decide_cycle(F_FULL_DEAD, rt3, cfg, now=1002)
        self.assertEqual(a, weg.ACT_FALLBACK)

    def test_healthy_armed_no_action(self):
        rt = _rt(state=weg.ST_ARMED, last_transition_ts=0)
        a, r, _ = weg.decide_cycle(F_FULL_ALIVE, rt, _cfg(), now=1000)
        self.assertEqual(a, weg.ACT_NONE)
        self.assertEqual(r, "armed_healthy")

    def test_cooldown_blocks_rapid_transitions(self):
        cfg = _cfg(cooldown_sec=300)
        rt = _rt(state=weg.ST_DEGRADED, last_transition_ts=990)
        a, r, _ = weg.decide_cycle(F_DEG_RECOVER, rt, cfg, now=1000)
        self.assertEqual(a, weg.ACT_NONE)
        # 300 сек прошло — переход разрешён
        rt2 = _rt(state=weg.ST_DEGRADED, last_transition_ts=700,
                  recover_count=1)
        a, _, _ = weg.decide_cycle(F_DEG_RECOVER, rt2, cfg, now=1000)
        self.assertEqual(a, weg.ACT_RESTORE)

    def test_degraded_recovery_hysteresis(self):
        cfg = _cfg(recover_threshold=2)
        rt = _rt(state=weg.ST_DEGRADED, last_transition_ts=0)
        a, _, rt2 = weg.decide_cycle(F_DEG_RECOVER, rt, cfg, now=1000)
        self.assertEqual(a, weg.ACT_NONE)
        self.assertEqual(rt2["recover_count"], 1)
        a, _, _ = weg.decide_cycle(F_DEG_RECOVER, rt2, cfg, now=1001)
        self.assertEqual(a, weg.ACT_RESTORE)

    def test_degraded_flapping_resets_recover_counter(self):
        cfg = _cfg()
        rt = _rt(state=weg.ST_DEGRADED, last_transition_ts=0, recover_count=1)
        a, _, rt2 = weg.decide_cycle(F_DEG_DEAD, rt, cfg, now=1000)
        self.assertEqual(a, weg.ACT_NONE)
        self.assertEqual(rt2["recover_count"], 0)

    def test_external_full_detected_resyncs_armed(self):
        rt = _rt(state=weg.ST_DEGRADED, last_transition_ts=0)
        a, r, rt2 = weg.decide_cycle(F_FULL_ALIVE, rt, _cfg(), now=1000)
        self.assertEqual(a, weg.ACT_NONE)
        self.assertEqual(rt2["state"], weg.ST_ARMED)
        self.assertEqual(r, "external_full_healthy")
        # FULL стоит, но хендшейк мёртв (оператор поставил криво) —
        # guard всё равно признает своей заботой и спасёт
        rt3 = _rt(state=weg.ST_DEGRADED, last_transition_ts=0)
        a, r, rt4 = weg.decide_cycle(F_FULL_DEAD, rt3, _cfg(), now=1000)
        self.assertEqual(rt4["state"], weg.ST_ARMED)
        self.assertEqual(r, "external_full_detected")

    def test_idle_syncs_to_armed_when_full_healthy(self):
        rt = _rt(state=weg.ST_IDLE)
        a, r, rt2 = weg.decide_cycle(F_FULL_ALIVE, rt, _cfg(), now=1000)
        self.assertEqual(rt2["state"], weg.ST_ARMED)
        self.assertEqual(r, "sync_armed")

    def test_user_stopped_service_idle_no_action(self):
        f = dict(F_FULL_DEAD, svc=0, full=False, routes=0)
        rt = _rt(state=weg.ST_ARMED)
        a, r, rt2 = weg.decide_cycle(f, rt, _cfg(), now=1000)
        self.assertEqual(a, weg.ACT_NONE)
        self.assertEqual(rt2["state"], weg.ST_IDLE)
        self.assertEqual(r, "service_inactive")

    def test_not_installed_idle(self):
        f = dict(F_FULL_DEAD, conf=False, svc=0, full=False)
        a, r, rt2 = weg.decide_cycle(f, _rt(state=weg.ST_ARMED), _cfg(),
                                     now=1000)
        self.assertEqual((a, rt2["state"]), (weg.ACT_NONE, weg.ST_IDLE))

    def test_scout_modes_for_stopped_by_guard(self):
        """fallback_action=stop: сервис остановлен самим guard'ом —
        восстановление детектится scout-пробой (хендшейка основного
        интерфейса не существует физически)."""
        cfg = _cfg(recover_threshold=2)
        f = dict(F_FULL_DEAD, svc=0, full=False, routes=0)
        rt = _rt(state=weg.ST_DEGRADED, fallback_stopped=True,
                 last_transition_ts=0)
        a, r, rt2 = weg.decide_cycle(f, rt, cfg, now=1000, scout_alive=True)
        self.assertEqual(a, weg.ACT_NONE)
        a, r, _ = weg.decide_cycle(f, rt2, cfg, now=1001, scout_alive=True)
        self.assertEqual(a, weg.ACT_RESTORE)
        # scout мёртв/недоступен — остаёмся на месте
        a, r, _ = weg.decide_cycle(f, rt, cfg, now=1000, scout_alive=False)
        self.assertEqual(a, weg.ACT_NONE)
        a, r, _ = weg.decide_cycle(f, rt, cfg, now=1000, scout_alive=None)
        self.assertEqual(a, weg.ACT_NONE)

    def test_scout_ignored_when_service_active(self):
        """Сервис жив (обычный routes-fallback) — scout не нужен, решает
        хендшейк основного интерфейса (scout_alive=True не должен
        давать restore при мёртвом основном)."""
        rt = _rt(state=weg.ST_DEGRADED, last_transition_ts=0)
        a, _, rt2 = weg.decide_cycle(F_DEG_DEAD, rt, _cfg(), now=1000,
                                     scout_alive=True)
        self.assertEqual(a, weg.ACT_NONE)
        self.assertEqual(rt2["recover_count"], 0)

    def test_reminder_while_degraded(self):
        cfg = _cfg(notify_reminder_min=30)
        rt = _rt(state=weg.ST_DEGRADED, last_notify_ts=1000 - 1800)
        a, r, _ = weg.decide_cycle(F_DEG_DEAD, rt, cfg, now=1000)
        self.assertEqual(a, weg.ACT_REMIND)
        rt2 = _rt(state=weg.ST_DEGRADED, last_notify_ts=1000 - 60)
        a, _, _ = weg.decide_cycle(F_DEG_DEAD, rt2, cfg, now=1000)
        self.assertEqual(a, weg.ACT_NONE)

    def test_fresh_le_dead_invariant_by_config(self):
        cfg = _cfg(handshake_dead_sec=200, handshake_fresh_sec=150)
        f = dict(F_FULL_DEAD, hs=170)
        rt = _rt(state=weg.ST_DEGRADED, last_transition_ts=0)
        # 170: не свежий (restore нельзя), но и FULL нет → ждём
        a, _, _ = weg.decide_cycle(f, rt, cfg, now=1000)
        self.assertEqual(a, weg.ACT_NONE)


class TestSanitize(unittest.TestCase):

    def test_config_defaults_and_clamps(self):
        cfg = weg.sanitize_config({})
        self.assertEqual(cfg["check_interval_min"], 2)
        self.assertFalse(cfg["enabled"])
        bad = weg.sanitize_config({
            "check_interval_min": 0, "handshake_dead_sec": 10,
            "handshake_fresh_sec": 5000, "fail_threshold": 99,
            "fallback_action": "rm -rf", "restore_action": None,
            "enabled": "yes", "unknown_key": 1,
        })
        self.assertEqual(bad["check_interval_min"], 1)
        self.assertEqual(bad["handshake_dead_sec"], 60)
        self.assertEqual(bad["handshake_fresh_sec"], 60)
        self.assertEqual(bad["fail_threshold"], 10)
        self.assertEqual(bad["fallback_action"], "routes")
        self.assertEqual(bad["restore_action"], "full")
        self.assertTrue(bad["enabled"])
        self.assertNotIn("unknown_key", bad)

    def test_config_fresh_le_dead(self):
        cfg = weg.sanitize_config({"handshake_dead_sec": 200,
                                   "handshake_fresh_sec": 999})
        self.assertEqual(cfg["handshake_fresh_sec"], 200)

    def test_runtime_strict_typing(self):
        rt = weg.sanitize_runtime({
            "state": "hacker-state", "fail_count": "3",
            "last_handshake_age": "77", "fallback_stopped": 1,
            "events": [{"ts": 1, "event": "x"}, "junk", 5],
            "last_facts": "not-a-dict",
        })
        self.assertEqual(rt["state"], weg.ST_IDLE)      # неизвестное → дефолт
        self.assertEqual(rt["fail_count"], 3)
        self.assertEqual(rt["last_handshake_age"], 77)
        self.assertIs(rt["fallback_stopped"], True)
        self.assertEqual(len(rt["events"]), 1)
        self.assertEqual(rt["last_facts"], {})
        # битые типы не валят
        rt2 = weg.sanitize_runtime({"fail_count": "abc",
                                    "last_handshake_age": "zz"})
        self.assertEqual(rt2["fail_count"], 0)
        self.assertIsNone(rt2["last_handshake_age"])


class TestParsers(unittest.TestCase):

    def test_parse_local_facts(self):
        out = ("WGF_CONF=1\nWGF_SVC=2\nWGF_FULL=1\nWGF_FULL6=0\n"
               "WGF_ROUTES=7\nWGF_AWGC=1\nWGF_RULE=0\nWGF_HS=42\n"
               "Created symlink /etc/systemd/...\nWGF_BOGUS=9\n")
        f = weg.parse_local_facts(out)
        self.assertTrue(f["conf"])
        self.assertEqual(f["svc"], 2)
        self.assertTrue(f["full"])
        self.assertFalse(f["full6"])
        self.assertEqual(f["routes"], 7)
        self.assertTrue(f["awgc"])
        self.assertFalse(f["rule"])
        self.assertEqual(f["hs"], 42)

    def test_parse_local_facts_empty_and_garbage(self):
        f = weg.parse_local_facts("")
        self.assertFalse(f["conf"])
        self.assertEqual(f["hs"], 999999)
        f2 = weg.parse_local_facts("some systemctl noise")
        self.assertFalse(f2["full"])

    def test_parse_awg_subnets(self):
        v4, v6 = weg.parse_awg_subnets(_SUBNETS)
        self.assertEqual(v4, ["172.16.80.0/24"])
        self.assertEqual(v6, ["fd66:66:88::/64"])
        v4b, v6b = weg.parse_awg_subnets("WGS_V4=\nWGS_V6=\n")
        self.assertEqual((v4b, v6b), ([], []))
        v4c, _ = weg.parse_awg_subnets(
            "WGS_V4=172.16.80.0/24|172.16.90.0/24\nWGS_V6=\n")
        self.assertEqual(len(v4c), 2)

    def test_parse_scout_probe(self):
        self.assertIs(weg.parse_scout_probe("WGP_HS=12\n"), True)
        self.assertIs(weg.parse_scout_probe("WGP_HS=999999\n"), False)
        self.assertIs(weg.parse_scout_probe(""), None)
        self.assertIs(weg.parse_scout_probe("WGP_HS=abc"), None)

    def test_parse_wan_route(self):
        w = weg.parse_wan_route(_WAN)
        self.assertEqual(w["gw"], "192.0.2.1")
        self.assertEqual(w["iface"], "ens3")
        self.assertEqual(w["v6"], "2001:db8:42::1")
        self.assertEqual(w["v6gw"], "fe80::1")
        w2 = weg.parse_wan_route("WGR_GW=\nWGR_IF=\nWGR_V6=\nWGR_V6GW=\n"
                                 "WGR_V6IF=\n")
        self.assertIsNone(w2["gw"])
        self.assertIsNone(w2["v6gw"])

    def test_parse_node_ip(self):
        self.assertEqual(weg.parse_node_ip(_NODE_IP), "198.51.100.10")
        self.assertEqual(weg.parse_node_ip("WGN_IP=\n"), "")

    def test_cron_expr(self):
        self.assertEqual(weg.cron_expr(2), "2-59/2")
        self.assertEqual(weg.cron_expr(1), "1-59/1")
        self.assertEqual(weg.cron_expr(5), "2-59/5")
        self.assertEqual(weg.cron_expr(30), "2-59/30")
        self.assertEqual(weg.cron_expr(60), "3 * * * *")
        self.assertEqual(weg.cron_expr(0), "1-59/1")   # кламп

    def test_append_event_limit(self):
        rt = _rt()
        for i in range(120):
            weg.append_event(rt, "fallback", f"e{i}", now=i, limit=50)
        self.assertEqual(len(rt["events"]), 50)
        self.assertEqual(rt["events"][0]["detail"], "e119")  # свежие сверху

    def test_state_label(self):
        for st in (weg.ST_ARMED, weg.ST_DEGRADED, weg.ST_IDLE):
            label, color = weg.state_label(st)
            self.assertTrue(label)
        label, _ = weg.state_label("???")
        self.assertEqual(label, "?")


class TestCommandBuilders(unittest.TestCase):

    def test_fallback_cmd_splits_and_transit(self):
        cmd = weg.fallback_cmd(["172.16.80.0/24"], ["fd66:66:88::/64"])
        self.assertIn("ip route del 0.0.0.0/1 dev wg-warp", cmd)
        self.assertIn("ip route del 128.0.0.0/1 dev wg-warp", cmd)
        self.assertIn("ip -6 route del ::/1 dev wg-warp", cmd)
        self.assertIn("ip -6 route del 8000::/1 dev wg-warp", cmd)
        # генерическая зачистка по паттерну wg-warp
        self.assertIn("iptables-save", cmd)
        self.assertIn("POSTROUTING", cmd)
        self.assertIn("ip6tables-save", cmd)

    def test_transit_wan_cmd_mirrors_warp_remote_style(self):
        cmd = weg.transit_wan_cmd(["172.16.80.0/24"], ["fd66:66:88::/64"],
                                  "ens3", "ens3")
        self.assertIn("iptables -I FORWARD 1 -i awg0 -o ens3 -j ACCEPT", cmd)
        self.assertIn("RELATED,ESTABLISHED", cmd)
        self.assertIn("-s 172.16.80.0/24 -o ens3 -j MASQUERADE", cmd)
        self.assertIn("ip6tables -I FORWARD 1 -i awg0 -o ens3", cmd)
        self.assertIn("-s fd66:66:88::/64 -o ens3 -j MASQUERADE", cmd)
        # каждый сегмент стойкий к повтору/отсутствию правила
        self.assertIn("|| true", cmd)

    def test_transit_wan_cmd_no_v6_without_v6wan(self):
        cmd = weg.transit_wan_cmd(["172.16.80.0/24"], ["fd66:66:88::/64"],
                                  "ens3", "")
        self.assertNotIn("ip6tables", cmd)

    def test_scout_conf_cmd_apparmor_path_and_strip(self):
        cmd = weg.scout_conf_cmd()
        self.assertIn("/etc/wireguard/wg-guard-probe.conf", cmd)
        self.assertIn("PostUp|PostDown", cmd)      # хуки вырезаются
        self.assertIn("Table = off", cmd)          # AllowedIPs не утащат дефолт

    def test_scout_probe_cmd_teardown(self):
        cmd = weg.scout_probe_cmd(12)
        self.assertIn("wg-quick up wg-guard-probe", cmd)
        self.assertIn("sleep 12", cmd)
        self.assertIn("wg-quick down wg-guard-probe", cmd)
        self.assertIn("rm -f /etc/wireguard/wg-guard-probe.conf", cmd)
        self.assertIn("WGP_HS=", cmd)

    def test_restore_cmd_uses_warp_remote_postup(self):
        """Интеграция: restore строится на postup FULL v2 из warp_remote
        (эндпоинты CF → table 1000 → rules 30000 → транзит → сплиты)."""
        cmd = weg.restore_cmd("192.0.2.1", "ens3", "198.51.100.10",
                              "2001:db8:42::1", "fe80::1",
                              ["172.16.80.0/24"], [])
        self.assertIn("ip route add 0.0.0.0/1 dev wg-warp", cmd)
        self.assertIn("ip route add 128.0.0.0/1 dev wg-warp", cmd)
        self.assertIn("ip rule add pref 30000 from 198.51.100.10", cmd)
        self.assertIn("ip -6 route add ::/1 dev wg-warp", cmd)
        self.assertIn("-o wg-warp -j MASQUERADE", cmd)   # транзит каскада
        self.assertIn("162.159.192.1", cmd)              # эндпоинты CF

    def test_local_facts_cmd_markers(self):
        cmd = weg.local_facts_cmd()
        for marker in ("WGF_CONF", "WGF_SVC", "WGF_FULL", "WGF_FULL6",
                       "WGF_ROUTES", "WGF_AWGC", "WGF_RULE", "WGF_HS"):
            self.assertIn(marker + "=", cmd)
        # транспорт-aware сервис
        self.assertIn("chimera-warp-awg", cmd)
        self.assertIn("wg-quick@wg-warp", cmd)

    def test_node_ip_cmd_prefers_rule30000(self):
        cmd = weg.node_ip_cmd("ens3")
        self.assertIn("pref 30000", cmd)
        self.assertIn("WGN_IP=", cmd)


class TestPersistence(unittest.TestCase):
    """Конфиг+runtime в tmp-файле (реальные пути закрыты патчем)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.cfg_file = base / "warp-exit-guard.json"
        self.legacy_file = base / "warp-guard.json"
        patchers = [
            patch.object(weg, "CONFIG_FILE", self.cfg_file),
            patch.object(weg, "LEGACY_CONFIG_FILE", self.legacy_file),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self._tmp.cleanup()

    def test_roundtrip(self):
        cfg = _cfg(enabled=True, check_interval_min=5)
        rt = _rt(state=weg.ST_ARMED, fail_count=2)
        weg.save_config(cfg, rt)
        raw = json.loads(self.cfg_file.read_text())
        self.assertTrue(raw["enabled"])
        self.assertEqual(raw["check_interval_min"], 5)
        self.assertEqual(raw["state"], "armed")
        self.assertEqual(weg.load_config()["check_interval_min"], 5)
        self.assertEqual(weg.load_runtime()["fail_count"], 2)

    def test_save_runtime_keeps_config(self):
        weg.save_config(_cfg(enabled=True))
        weg.save_runtime(_rt(state=weg.ST_DEGRADED))
        self.assertTrue(weg.load_config()["enabled"])
        self.assertEqual(weg.load_runtime()["state"], weg.ST_DEGRADED)

    def test_broken_json_degrades_to_defaults(self):
        self.cfg_file.write_text("{ not json !!!")
        self.assertEqual(weg.load_config()["check_interval_min"], 2)
        self.assertEqual(weg.load_runtime()["state"], weg.ST_IDLE)


class TestCheckCycleIntegration(unittest.TestCase):
    """run_check_cycle с мок-диспетчером _run: сценарии живой ноды."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        patchers = [
            patch.object(weg, "CONFIG_FILE", base / "warp-exit-guard.json"),
            patch.object(weg, "LEGACY_CONFIG_FILE", base / "warp-guard.json"),
            patch.object(weg, "LOG_FILE", base / "warp-guard.log"),
            patch.object(weg, "CRON_FILE", base / "cron" / "warp-guard"),
            patch.object(weg, "WRAPPER", base / "bin" / "check.sh"),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)
        self.notified = []
        notify_patcher = patch.object(
            weg, "notify", lambda text, cfg=None, force=False:
            self.notified.append(text))
        notify_patcher.start()
        self.addCleanup(notify_patcher.stop)

    def tearDown(self):
        self._tmp.cleanup()

    def _run_cycle(self, resp: _FakeResponses, **cfg_over):
        weg.save_config(_cfg(enabled=True, **cfg_over))
        with patch.object(weg, "_run", resp.respond):
            return weg.run_check_cycle()

    def test_disabled_guard_skips_everything(self):
        weg.save_config(_cfg(enabled=False))
        with patch.object(weg, "_run") as mock_run:
            res = weg.run_check_cycle()
        mock_run.assert_not_called()
        self.assertEqual(res["action"], "disabled")

    def test_healthy_armed_cycle(self):
        resp = _FakeResponses([("WGF_", _FACTS_ARMED, 0)])
        res = self._run_cycle(resp)
        self.assertEqual(res["action"], "none")
        self.assertEqual(res["state"], weg.ST_ARMED)
        self.assertEqual(self.notified, [])

    def test_blackhole_two_cycles_fallback(self):
        # WGF_-последовательность: цикл1 (детект) → цикл2 (детект) →
        # verify после fallback (сплиты сняты — clean)
        _FACTS_CLEAN = ("WGF_CONF=1\nWGF_SVC=1\nWGF_FULL=0\nWGF_FULL6=0\n"
                        "WGF_ROUTES=0\nWGF_AWGC=0\nWGF_RULE=1\n"
                        "WGF_HS=999999\n")
        resp = _FakeResponses([
            ("WGF_", [_FACTS_BLACKHOLE, _FACTS_BLACKHOLE, _FACTS_CLEAN], 0),
            ("WGS_", _SUBNETS, 0),
            ("WGR_", _WAN, 0),
            ("ip route del 0.0.0.0/1", "", 0),
            ("WGN_", "", 0),
        ])
        res1 = self._run_cycle(resp)
        self.assertEqual(res1["action"], "none")
        res2 = self._run_cycle(resp)
        self.assertEqual(res2["action"], "fallback")
        self.assertEqual(res2["state"], weg.ST_DEGRADED)
        # команды ухода в direct действительно ушли
        fb_calls = [c for c in resp.calls
                    if "ip route del 0.0.0.0/1 dev wg-warp" in c]
        self.assertTrue(fb_calls)
        # событие + уведомление
        rt = weg.load_runtime()
        self.assertEqual(rt["events"][0]["event"], "fallback")
        self.assertTrue(any("direct-fallback" in n for n in self.notified))

    def test_fallback_verifies_and_escalates_stop(self):
        """Сплиты выжили после fallback-команды → эскалация systemctl stop
        (связь дороже фичи)."""
        weg.save_config(_cfg(enabled=True))
        # WGF_-последовательность: цикл (детект) → verify-1 (сплиты
        # ЕЩЁ стоят) → verify-2 после эскалации (clean)
        _FACTS_CLEAN = ("WGF_CONF=1\nWGF_SVC=0\nWGF_FULL=0\nWGF_FULL6=0\n"
                        "WGF_ROUTES=0\nWGF_AWGC=0\nWGF_RULE=1\n"
                        "WGF_HS=999999\n")
        seq = iter([_FACTS_BLACKHOLE, _FACTS_BLACKHOLE, _FACTS_CLEAN])

        def fake_facts():
            return weg.parse_local_facts(next(seq))

        rt = _rt(state=weg.ST_ARMED, fail_count=1, last_transition_ts=0)
        weg.save_config(_cfg(enabled=True), rt)
        resp = _FakeResponses([
            ("WGF_", _FACTS_BLACKHOLE, 0),
            ("WGS_", _SUBNETS, 0),
            ("WGR_", _WAN, 0),
            ("systemctl stop", "", 0),
        ])
        with patch.object(weg, "collect_local_facts", fake_facts), \
                patch.object(weg, "_run", resp.respond):
            res = weg.run_check_cycle()
        self.assertEqual(res["action"], "fallback")
        stop_calls = [c for c in resp.calls if "systemctl stop" in c]
        self.assertTrue(stop_calls)

    def test_degraded_recovery_restores_full(self):
        weg.save_config(_cfg(enabled=True),
                        _rt(state=weg.ST_DEGRADED, last_transition_ts=0))
        resp = _FakeResponses([
            ("WGF_", _FACTS_DEGRADED, 0),
            ("WGS_", _SUBNETS, 0),
            ("WGR_", _WAN, 0),
            ("WGN_", _NODE_IP, 0),
            ("ip route add 0.0.0.0/1", "", 0),
        ])
        with patch.object(weg, "_run", resp.respond), \
                patch.object(weg, "trace_check", return_value=True):
            # 1-й цикл: recover_count=1
            res1 = weg.run_check_cycle()
            self.assertEqual(res1["action"], "none")
            # 2-й цикл: restore + верификация
            res2 = weg.run_check_cycle()
        self.assertEqual(res2["action"], "restore")
        self.assertEqual(res2["state"], weg.ST_ARMED)
        restore_calls = [c for c in resp.calls
                         if "ip route add 0.0.0.0/1 dev wg-warp" in c]
        self.assertTrue(restore_calls)
        self.assertTrue(any("FULL восстановлен" in n for n in self.notified))
        self.assertEqual(weg.load_runtime()["events"][0]["event"], "restore")

    def test_restore_verify_fail_rolls_back(self):
        """Commit-confirm: trace не подтвердил warp=on → повторный fallback,
        restore_failed, нода остаётся в direct."""
        weg.save_config(_cfg(enabled=True, verify_timeout_sec=5),
                        _rt(state=weg.ST_DEGRADED, last_transition_ts=0,
                            recover_count=1))
        resp = _FakeResponses([
            ("WGF_", _FACTS_DEGRADED, 0),
            ("WGS_", _SUBNETS, 0),
            ("WGR_", _WAN, 0),
            ("WGN_", _NODE_IP, 0),
            ("ip route add", "", 0),
            ("ip route del", "", 0),
        ])
        with patch.object(weg, "_run", resp.respond), \
                patch.object(weg, "trace_check", return_value=False):
            res = weg.run_check_cycle()
        self.assertEqual(res["action"], "restore")
        self.assertEqual(res["state"], weg.ST_DEGRADED)
        self.assertEqual(weg.load_runtime()["events"][0]["event"],
                         "restore_failed")
        # повторный fallback реально ушёл
        self.assertTrue(any("ip route del 0.0.0.0/1" in c
                            for c in resp.calls))

    def test_dry_run_logs_without_actions(self):
        weg.save_config(_cfg(enabled=True, dry_run=True),
                        _rt(state=weg.ST_ARMED, fail_count=1,
                            last_transition_ts=0))
        resp = _FakeResponses([("WGF_", _FACTS_BLACKHOLE, 0)])
        with patch.object(weg, "_run", resp.respond):
            res = weg.run_check_cycle()
        self.assertEqual(res["action"], "fallback")
        # НИ одной ИЗМЕНЯЮЩЕЙ команды не ушло — только сбор фактов WGF_
        # (команда фактов содержит «ip route show»/«systemctl is-active»
        # — это чтение, не мутация)
        self.assertTrue(all(
            ("ip route del" not in c and "ip route add" not in c
             and "iptables -I" not in c and "iptables -D" not in c
             and "systemctl stop" not in c and "systemctl restart" not in c
             and "systemctl start" not in c and "systemctl enable" not in c
             and "systemctl disable" not in c)
            for c in resp.calls))
        # но состояние честно переключилось (dry-run = репетиция)
        self.assertEqual(res["state"], weg.ST_DEGRADED)


class TestInstallAndHeader(unittest.TestCase):
    """Установка cron/wrapper + header_payload (tmp-пути)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.cfg_file = base / "warp-exit-guard.json"
        self.legacy_file = base / "warp-guard.json"
        self.cron_file = base / "cron" / "warp-guard"
        self.wrapper = base / "bin" / "warp-guard-check.sh"
        self.tunnel_cron = base / "cron" / "chimera-warp-guard"
        patchers = [
            patch.object(weg, "CONFIG_FILE", self.cfg_file),
            patch.object(weg, "LEGACY_CONFIG_FILE", self.legacy_file),
            patch.object(weg, "CRON_FILE", self.cron_file),
            patch.object(weg, "WRAPPER", self.wrapper),
            patch.object(weg, "LOG_FILE", base / "warp-guard.log"),
            patch.object(weg, "TUNNEL_GUARD_CRON_FILE", self.tunnel_cron),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self._tmp.cleanup()

    def test_install_and_cron_content(self):
        ok, msg = weg.install_guard(_cfg(check_interval_min=2), enable=True)
        self.assertTrue(ok, msg)
        cron = self.cron_file.read_text()
        self.assertIn("2-59/2", cron)
        self.assertIn(str(self.wrapper), cron)
        wrapper = self.wrapper.read_text()
        self.assertIn("flock -n", wrapper)
        self.assertIn("run_check_cycle", wrapper)
        self.assertIn("PYTHONPATH", wrapper)
        self.assertTrue(weg.is_guard_installed())

    def test_install_updates_interval(self):
        weg.install_guard(_cfg(check_interval_min=2), enable=True)
        weg.install_guard(_cfg(check_interval_min=10), enable=False)
        self.assertIn("2-59/10", self.cron_file.read_text())
        self.assertTrue(weg.load_config()["enabled"])  # enable не трогаем

    def test_install_coexistence_notice_with_tunnel_guard(self):
        # на ноде стоит и страж туннеля (warp_guard.py → cron
        # chimera-warp-guard): install сообщает о безопасном сосуществовании
        self.tunnel_cron.parent.mkdir(parents=True, exist_ok=True)
        self.tunnel_cron.write_text("# страж туннеля\n")
        ok, msg = weg.install_guard(enable=True)
        self.assertTrue(ok, msg)
        self.assertIn("страж туннеля", msg)
        self.assertIn("разъехались", msg)
        # без стража туннеля заметки нет
        self.tunnel_cron.unlink()
        ok2, msg2 = weg.install_guard(enable=True)
        self.assertTrue(ok2, msg2)
        self.assertNotIn("страж туннеля", msg2)

    def test_uninstall_keeps_config(self):
        weg.install_guard(enable=True)
        ok, _ = weg.uninstall_guard(keep_config=True)
        self.assertTrue(ok)
        self.assertFalse(weg.is_guard_installed())
        self.assertTrue(self.cfg_file.exists())
        ok2, _ = weg.uninstall_guard(keep_config=False)
        self.assertTrue(ok2)
        self.assertFalse(self.cfg_file.exists())

    def test_header_payload_states(self):
        # не установлен → пустая строка (панель не рисует)
        weg.save_config(_cfg(enabled=True), _rt(state=weg.ST_ARMED))
        self.assertEqual(weg.header_payload()["text"], "")
        # установлен+включён+armed
        weg.install_guard(enable=True)
        weg.save_runtime(_rt(state=weg.ST_ARMED,
                             last_check_ts=int(__import__("time").time())))
        p = weg.header_payload()
        self.assertIn("Armed", p["text"])
        self.assertEqual(p["state"], weg.ST_ARMED)
        # degraded
        weg.save_runtime(_rt(state=weg.ST_DEGRADED,
                             last_check_ts=int(__import__("time").time())))
        self.assertIn("Degraded", weg.header_payload()["text"])
        # выключен
        cfg = weg.load_config()
        cfg["enabled"] = False
        weg.save_config(cfg)
        # 39f0719: header_payload отдаёт ТОЛЬКО значение (метку «Guard: »
        # рисует потребитель) — иначе двойной префикс «Guard: Guard:»
        self.assertEqual(weg.header_payload()["text"], "выкл")


class TestLegacyMigration(unittest.TestCase):
    """Разъезд state-файлов со стражем туннеля (02.01.2027):
    warp-guard.json → warp-exit-guard.json. Миграция трогает legacy ТОЛЬКО
    по exit-подписи; конфиг стража туннеля остаётся нетронутым."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self.new_file = base / "warp-exit-guard.json"
        self.legacy_file = base / "warp-guard.json"
        patchers = [
            patch.object(weg, "CONFIG_FILE", self.new_file),
            patch.object(weg, "LEGACY_CONFIG_FILE", self.legacy_file),
            patch.object(weg, "LOG_FILE", base / "warp-guard.log"),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        self._tmp.cleanup()

    def test_pure_exit_state_migrated_and_legacy_removed(self):
        # чистое exit-состояние (старая установка exit-гарда):
        # переносится целиком, legacy убирается
        legacy = _cfg(enabled=True, check_interval_min=7,
                      fallback_action="stop")
        legacy.update(_rt(state=weg.ST_DEGRADED, fail_count=2,
                          events=[{"event": "fallback"}]))
        self.legacy_file.write_text(json.dumps(legacy))
        verdict = weg.migrate_legacy_state_file()
        self.assertTrue(verdict.startswith("migrated"))
        self.assertTrue(self.new_file.exists())
        self.assertFalse(self.legacy_file.exists())
        moved = json.loads(self.new_file.read_text())
        self.assertEqual(moved["check_interval_min"], 7)
        self.assertEqual(moved["state"], weg.ST_DEGRADED)

    def test_tunnel_guard_config_untouched(self):
        # конфиг стража туннеля (warp_guard.DEFAULT_CFG) — НЕ наши данные:
        # не мигрируется, новый файл не создаётся
        tunnel = {"enabled": True, "auto_heal": True, "probe_ip": "1.1.1.1",
                  "flap_handshake_age": 180, "window_minutes": 30,
                  "fail_ticks": 4, "max_rebuilds_per_hour": 3}
        self.legacy_file.write_text(json.dumps(tunnel))
        verdict = weg.migrate_legacy_state_file()
        self.assertTrue(verdict.startswith("skip"))
        self.assertIn("не тронут", verdict)
        self.assertFalse(self.new_file.exists())
        # файл стража туннеля не изменился ни битом
        self.assertEqual(json.loads(self.legacy_file.read_text()), tunnel)

    def test_mixed_file_extracts_exit_keys_only(self):
        # смешанный файл (живой кейс двух стражей на старом коде):
        # забираем ТОЛЬКО exit-ключи, legacy остаётся стражу туннеля
        mixed = {"enabled": True,                       # пересечение схем
                 "check_interval_min": 4,               # exit-подпись
                 "fallback_action": "routes",
                 "state": weg.ST_ARMED,
                 "auto_heal": True,                     # подпись стража туннеля
                 "probe_ip": "1.1.1.1"}
        self.legacy_file.write_text(json.dumps(mixed))
        verdict = weg.migrate_legacy_state_file()
        self.assertTrue(verdict.startswith("migrated"))
        self.assertTrue(self.new_file.exists())
        self.assertTrue(self.legacy_file.exists())      # стражу туннеля — его
        extracted = json.loads(self.new_file.read_text())
        self.assertEqual(extracted["check_interval_min"], 4)
        self.assertNotIn("auto_heal", extracted)         # чужие ключи не тащим
        left = json.loads(self.legacy_file.read_text())
        self.assertEqual(left["probe_ip"], "1.1.1.1")

    def test_idempotent_and_garbage_safe(self):
        # нового нет, legacy нет → тихий skip; битый JSON → skip, файл жив
        self.assertTrue(weg.migrate_legacy_state_file().startswith("skip"))
        self.legacy_file.write_text("{ not json !!!")
        self.assertTrue(weg.migrate_legacy_state_file().startswith("skip"))
        self.assertTrue(self.legacy_file.exists())
        # новый файл уже есть → миграция больше никогда не сработает
        self.new_file.write_text(json.dumps({"enabled": True}))
        self.legacy_file.write_text(json.dumps(
            _cfg(check_interval_min=9)))
        verdict = weg.migrate_legacy_state_file()
        self.assertEqual(verdict, "skip: новый файл уже есть")
        self.assertEqual(json.loads(self.legacy_file.read_text())
                         ["check_interval_min"], 9)

    def test_run_check_cycle_migrates_automatically(self):
        # cron-цикл старой установки сам поднимает состояние (без
        # переустановки): миграция вызывается до чтения конфига
        legacy = _cfg(enabled=False)      # выключен — цикл сразу выйдет
        legacy["check_interval_min"] = 6
        self.legacy_file.write_text(json.dumps(legacy))
        with patch.object(weg, "_run") as mock_run:
            res = weg.run_check_cycle()
        mock_run.assert_not_called()
        self.assertEqual(res["action"], "disabled")
        # состояние переехало, настройка сохранилась
        self.assertTrue(self.new_file.exists())
        self.assertFalse(self.legacy_file.exists())
        self.assertEqual(weg.load_config()["check_interval_min"], 6)


class TestCoreMenuIntegration(unittest.TestCase):
    """Точка диспетчеризации в _core.py: пункт G существует (smoke
    импорта монолита не делаем — heavy; проверяем исходник, паттерн
    test_warp_exit_toggle на диспетчеризацию меню)."""

    def test_core_menu_has_guard_dispatch(self):
        src = (_PROJECT_ROOT / "chimera" / "_core.py").read_text()
        self.assertIn('_box_item("G", f"🛡️  Exit-WARP Guard', src)
        self.assertIn('from chimera.modules.warp_exit_guard import '
                      'do_manage_warp_guard', src)

    def test_status_panel_renders_guard_line(self):
        src = (_PROJECT_ROOT / "chimera" / "modules" /
               "status_panel.py").read_text()
        self.assertIn("_warp_guard_payload", src)
        self.assertIn("warp_guard", src)

    def test_warp_exit_toggle_header_shows_guard(self):
        src = (_PROJECT_ROOT / "chimera" / "modules" /
               "warp_exit_toggle.py").read_text()
        self.assertIn("warp_exit_guard import header_payload", src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
