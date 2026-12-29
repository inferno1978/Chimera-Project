#!/usr/bin/env python3
"""
tests/test_warp_exit_toggle.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/warp_exit_toggle.py — тумблер фичи «Exit за
Cloudflare WARP» на уже установленном сервере (Настройки сети → W, 17.12.2026).

Три слоя (паттерн tests/test_warp_remote.py):
  1. Чистые функции: verdict_from_status (вся матрица on/selective/stalled/
     broken/stopped/off), detect_role (A/B/B-empty), collect_exit_nodes
     (VLESS/AWG/H2 + дедуп + legacy-формат), parse_remote_status (маркеры
     WEX_* + мусор systemctl), full_routes_present/warp_routes_count,
     remote_disable_cmd/remote_hard_off_cmd (маркеры, зачистка маршрутов,
     аккаунт wgcf сохранён), remote_reenable_cmd (enable --now + идемпотентные
     postup-сегменты), header_line_parts (On/Off/Частично + возраст кэша).
  2. Персист warp_exit-секции state.json (tmp-файл): roundtrip,
     node_settings_update не затирает чужие ключи (uuid/warp_*), слияние
     дефолтов при битой записи, record_flow_result (синхронизация с Flow).
  3. Интеграция с фейковым chimera._core + мок _run (диспетчер по подстроке,
     паттерн _FakeResponses test_warp_remote):
       • remote_warp_status: живой → вердикт по фактам; SSH мёртв →
         unreachable с деталью ошибки;
       • action_remote_disable: успех (WEX_OFF_OK + верификация без FULL) и
         верификационный провал (FULL выжил → False, запись broken);
       • action_remote_reenable: успех (маршруты + trace warp=on → on),
         trace пуст + хендшейк мёртв → откат в выключенное (disable-команда
         уходит на ноду);
       • local_warp_status: сборка вердикта из фейкового warp-модуля +
         ip route-вывода (on/stalled/broken/stopped/off);
       • header_payload Режим B: On (N/N) / Частично / Off / нет записей.
  4. Багрепорт 17.12.2026 (внешний статический анализ): редактор
     warp_protect_ips НЕ накатывает FULL поверх SELECTIVE (переприменение —
     только on/stalled); пункт [3] «Удалить полностью» при on — подтверждение
     + hard=True (не дубликат мягкого [2]); --status без установленного WARP
     не печатает сентинел «Хендшейк: 999999 сек назад» (зеркалит TUI-шапку:
     строка только при installed).
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import warp_exit_toggle as wet

# Фикстуры (TEST-NET-2/3 — документированные подсети, leak_guard allowlist)
_NODE_HOST = "93.184.216.34"
_ENTRY_STATE_B = {
    "install_mode": "B",
    "chain_nodes": [{"host": "198.51.100.10"}, {"host": "198.51.100.11"}],
    "h2_exit_enabled": True,
    "hysteria2": {"exit_nodes": [{"ip": "198.51.100.12"}]},
}
_STATUS_ON = ("WEX_CONF=1\nWEX_SVC=1\nWEX_FULL=1\nWEX_ROUTES=2\nWEX_HS=42\n")
_STATUS_OFF_STOPPED = ("WEX_CONF=1\nWEX_SVC=0\nWEX_FULL=0\nWEX_ROUTES=0\n"
                       "WEX_HS=999999\n")
_STATUS_UNINSTALLED = ("WEX_CONF=0\nWEX_SVC=0\nWEX_FULL=0\nWEX_ROUTES=0\n"
                       "WEX_HS=999999\n")


class _FakeResponses:
    """Диспетчер SSH-ответов по подстроке команды (паттерн test_warp_remote)."""

    def __init__(self, rules):
        # rules: list[(подстрока, stdout | list[stdout], returncode)]
        self.rules = rules
        self.calls = []

    def respond(self, cmd: str):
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
        return subprocess.CompletedProcess([], 1, stdout="", stderr="no-rule")


def _install_fake_core(resp: _FakeResponses):
    """Подменяет chimera._core фейком (ленивая привязка warp_exit_toggle)."""
    fake = types.ModuleType("chimera._core")
    fake.log_to_file = lambda *a, **kw: None
    fake.command_exists = lambda cmd: True

    def _fake_run(cmd, capture=False, check=False, env=None, timeout=None, **kw):
        return resp.respond(cmd[-1] if cmd else "")

    fake._run = _fake_run
    sys.modules["chimera._core"] = fake
    return fake


# =============================================================================
#  1. ЧИСТЫЕ ФУНКЦИИ
# =============================================================================
class TestVerdictFromStatus(unittest.TestCase):
    """Матрица вердиктов по объективным фактам."""

    def test_off_when_not_installed(self):
        self.assertEqual(wet.verdict_from_status(False, False, False, 0, 0),
                         wet.VERDICT_OFF)

    def test_stopped_when_installed_inactive(self):
        self.assertEqual(wet.verdict_from_status(True, False, False, 0, 999999),
                         wet.VERDICT_STOPPED)

    def test_on_when_full_and_fresh_handshake(self):
        self.assertEqual(wet.verdict_from_status(True, True, True, 2, 42),
                         wet.VERDICT_ON)
        # граница свежести (180 сек — ещё свежий)
        self.assertEqual(wet.verdict_from_status(True, True, True, 2, 180),
                         wet.VERDICT_ON)

    def test_stalled_when_full_but_dead_handshake(self):
        # FULL-маршруты + мёртвый хендшейк = egress чёрная дыра (хуже Off)
        self.assertEqual(wet.verdict_from_status(True, True, True, 2, 181),
                         wet.VERDICT_STALLED)
        self.assertEqual(wet.verdict_from_status(True, True, True, 2, 999999),
                         wet.VERDICT_STALLED)

    def test_selective_when_routes_without_full(self):
        self.assertEqual(wet.verdict_from_status(True, True, False, 5, 42),
                         wet.VERDICT_SELECTIVE)

    def test_broken_when_active_without_routes(self):
        self.assertEqual(wet.verdict_from_status(True, True, False, 0, 42),
                         wet.VERDICT_BROKEN)


class TestDetectRole(unittest.TestCase):

    def test_mode_a(self):
        self.assertEqual(wet.detect_role({"install_mode": "A"}), "A")

    def test_missing_mode_defaults_a(self):
        self.assertEqual(wet.detect_role({}), "A")

    def test_mode_b_with_nodes(self):
        self.assertEqual(wet.detect_role(_ENTRY_STATE_B), "B")

    def test_mode_b_without_nodes(self):
        self.assertEqual(wet.detect_role({"install_mode": "B"}), "B-empty")


class TestCollectExitNodes(unittest.TestCase):
    """Сбор нод — ЗЕРКАЛО install_prompts.prompt_warp_choice Режима B."""

    def test_vless_chain_nodes(self):
        nodes = wet.collect_exit_nodes({
            "install_mode": "B",
            "chain_nodes": [{"host": "198.51.100.10"}, {"host": "198.51.100.11"}],
        })
        self.assertEqual([n["host"] for n in nodes],
                         ["198.51.100.10", "198.51.100.11"])
        self.assertTrue(all(n["transport"] == "vless" for n in nodes))

    def test_vless_legacy_single_node(self):
        nodes = wet.collect_exit_nodes({"chain_exit_host": "198.51.100.99"})
        self.assertEqual([n["host"] for n in nodes], ["198.51.100.99"])

    def test_awg_replaces_vless(self):
        # AWG активен → VLESS chain_nodes не собирается (как во Flow)
        nodes = wet.collect_exit_nodes({
            "awg_exit_enabled": True, "awg_exit_host": "198.51.100.20",
            "awg_nodes": [{"host": "198.51.100.20"}, {"host": "198.51.100.21"}],
            "chain_nodes": [{"host": "198.51.100.10"}],
        })
        self.assertEqual([n["host"] for n in nodes],
                         ["198.51.100.20", "198.51.100.21"])
        self.assertTrue(all(n["transport"] == "awg" for n in nodes))

    def test_h2_parallel_transport_with_dedup(self):
        nodes = wet.collect_exit_nodes({
            "install_mode": "B",
            "chain_nodes": [{"host": "198.51.100.10"}, {"host": "198.51.100.10"}],
            "h2_exit_enabled": True,
            "hysteria2": {"exit_nodes": [{"ip": "198.51.100.10"},
                                         {"ip": "198.51.100.12"}]},
        })
        self.assertEqual([n["host"] for n in nodes],
                         ["198.51.100.10", "198.51.100.12"])

    def test_empty_state(self):
        self.assertEqual(wet.collect_exit_nodes({}), [])


class TestParseRemoteStatus(unittest.TestCase):

    def test_all_markers_parsed(self):
        st = wet.parse_remote_status(_STATUS_ON)
        self.assertTrue(st["installed"])
        self.assertTrue(st["active"])
        self.assertTrue(st["full"])
        self.assertEqual(st["routes"], 2)
        self.assertEqual(st["handshake_age"], 42)
        self.assertEqual(st["verdict"], wet.VERDICT_ON)
        # FULL v2: WEX_FULL6 отсутствует в старом выводе → full6=False (инфо)
        self.assertFalse(st["full6"])

    def test_full6_marker_parsed(self):
        out = ("WEX_CONF=1\nWEX_SVC=1\nWEX_FULL=1\nWEX_FULL6=1\n"
               "WEX_ROUTES=4\nWEX_HS=42\n")
        st = wet.parse_remote_status(out)
        self.assertTrue(st["full"])
        self.assertTrue(st["full6"])
        self.assertEqual(st["verdict"], wet.VERDICT_ON)

    def test_garbage_lines_ignored(self):
        out = ("Removed symlink /etc/systemd/system/…\n"
               "WEX_CONF=1\nWEX_SVC=1\nWEX_FULL=0\nWEX_ROUTES=3\nWEX_HS=5\n"
               "some systemd noise\n")
        st = wet.parse_remote_status(out)
        self.assertEqual(st["verdict"], wet.VERDICT_SELECTIVE)

    def test_empty_output_is_off(self):
        self.assertEqual(wet.parse_remote_status("")["verdict"], wet.VERDICT_OFF)

    def test_bad_values_keep_defaults(self):
        st = wet.parse_remote_status("WEX_CONF=x\nWEX_HS=abc\n")
        self.assertFalse(st["installed"])
        self.assertEqual(st["handshake_age"], 999999)


class TestRouteParsing(unittest.TestCase):

    def setUp(self):
        self.lines = [
            "0.0.0.0/1 dev wg-warp scope link",
            "128.0.0.0/1 dev wg-warp scope link",
            "default via 198.51.100.1 dev eth0 onlink",
            "198.51.100.10 dev eth0 scope link src 203.0.113.5",
        ]

    def test_full_routes_present(self):
        self.assertTrue(wet.full_routes_present(self.lines))

    def test_half_routes_not_full(self):
        self.assertFalse(wet.full_routes_present(self.lines[:1] + self.lines[2:]))

    def test_no_warp_routes(self):
        self.assertFalse(wet.full_routes_present(self.lines[2:]))
        self.assertEqual(wet.warp_routes_count(self.lines[2:]), 0)

    def test_count(self):
        self.assertEqual(wet.warp_routes_count(self.lines), 2)


class TestCommandBuilders(unittest.TestCase):
    """Команды нодам: маркеры, полнота зачистки, идемпотентность."""

    def test_disable_cmd_stops_and_disables_and_cleans(self):
        cmd = wet.remote_disable_cmd()
        self.assertIn("systemctl stop wg-quick@wg-warp", cmd)
        self.assertIn("systemctl disable wg-quick@wg-warp", cmd)
        self.assertIn("ip route del 0.0.0.0/1 dev wg-warp", cmd)
        self.assertIn("ip route del 128.0.0.0/1 dev wg-warp", cmd)
        # FULL v2: v6-сплиты/rules/таблица тоже чистятся
        self.assertIn("ip -6 route del ::/1 dev wg-warp", cmd)
        self.assertIn("ip -6 route del 8000::/1 dev wg-warp", cmd)
        self.assertIn("ip -6 rule del pref 30000", cmd)
        self.assertIn("ip -6 route del table 1000 default", cmd)
        self.assertIn("ip rule del pref 30000", cmd)
        self.assertIn("ip route del table 1000 default", cmd)
        self.assertIn("rm -f /etc/warp-remote-confirmed", cmd)
        self.assertTrue(cmd.endswith("echo WEX_OFF_OK"))
        # транзит AWG-каскада (инцидент 18.12.2026): без подсетей — байт-в-байт
        # как раньше (обратная совместимость), с подсетями — явная зачистка
        self.assertNotIn("awg0", cmd)
        cmd_tr = wet.remote_disable_cmd(["172.16.91.0/24"], ["fd66:66:91::/64"])
        self.assertIn("iptables -D FORWARD -i awg0 -o wg-warp -j ACCEPT", cmd_tr)
        self.assertIn("ip6tables -D FORWARD -i awg0 -o wg-warp -j ACCEPT", cmd_tr)
        self.assertIn("iptables -t nat -D POSTROUTING -s 172.16.91.0/24 -o wg-warp", cmd_tr)
        self.assertIn("ip6tables -t nat -D POSTROUTING -s fd66:66:91::/64 -o wg-warp", cmd_tr)
        self.assertTrue(cmd_tr.endswith("echo WEX_OFF_OK"))
        self.assertIn("iptables -D FORWARD -i awg0", wet.remote_hard_off_cmd(
            ["172.16.91.0/24"], None))

    def test_hard_off_removes_conf_keeps_account(self):
        cmd = wet.remote_hard_off_cmd()
        self.assertIn("rm -f /etc/wireguard/wg-warp.conf", cmd)
        self.assertTrue(cmd.endswith("echo WEX_HARD_OK"))
        # аккаунт wgcf СОХРАНЯЕТСЯ (анти-429 — переустановка без регистрации)
        self.assertNotIn("wgcf-account.toml", cmd)

    def test_reenable_cmd_enable_start_and_postup(self):
        cmd = wet.remote_reenable_cmd(["198.51.100.10"], "198.51.100.1",
                                      "eth0", "203.0.113.5")
        self.assertIn("systemctl enable wg-quick@wg-warp", cmd)
        self.assertIn("systemctl start wg-quick@wg-warp", cmd)
        # идемпотентные postup-сегменты (warp_remote.postup_cmd FULL v2):
        # эндпоинты (первый аргумент), таблица 1000, split-default,
        # policy-rule — для конфигов БЕЗ PostUp
        self.assertIn("ip route replace 198.51.100.10/32 via 198.51.100.1 "
                      "dev eth0 onlink || true", cmd)
        self.assertIn("ip route replace table 1000 default via 198.51.100.1 "
                      "dev eth0 onlink || true", cmd)
        self.assertIn("ip route add 0.0.0.0/1 dev wg-warp 2>/dev/null || true", cmd)
        self.assertIn("pref 30000 from 203.0.113.5 lookup 1000", cmd)
        self.assertTrue(cmd.endswith("echo WEX_ON_OK"))

    def test_reenable_cmd_full_v2_defaults_and_v6(self):
        """FULL v2: без явных эндпоинтов — дефолтный набор CF-констант;
        при v6 на ноде — v6-сегменты (table 1000 v6 + from-rule v6 +
        ::/1 + 8000::/1), иначе v6-утечка через провайдера."""
        cmd = wet.remote_reenable_cmd(None, "10.0.0.1", "ens3",
                                      "93.184.216.34",
                                      v6="2001:db8::2", v6gw="2001:db8::1")
        # дефолтные эндпоинты CF (анти-петля) — вместо host-маршрутов флота
        for ep in ("162.159.192.1/32", "162.159.192.2/32",
                   "162.159.193.10/32", "162.159.143.174/32"):
            self.assertIn(f"ip route replace {ep} via 10.0.0.1 dev ens3 "
                          "onlink || true", cmd)
        # v6-сегменты FULL v2
        self.assertIn("ip -6 route replace table 1000 default via 2001:db8::1 "
                      "dev ens3 onlink || true", cmd)
        self.assertIn("ip -6 rule add pref 30000 from 2001:db8::2 lookup 1000 "
                      "2>/dev/null || true", cmd)
        self.assertIn("ip -6 route add ::/1 dev wg-warp 2>/dev/null || true", cmd)
        self.assertIn("ip -6 route add 8000::/1 dev wg-warp 2>/dev/null || true", cmd)
        # без v6 — v6-сегментов нет
        cmd4 = wet.remote_reenable_cmd(None, "10.0.0.1", "ens3", "93.184.216.34")
        self.assertNotIn("ip -6 ", cmd4)

    def test_status_cmd_all_markers(self):
        cmd = wet.remote_status_cmd()
        for marker in ("WEX_CONF", "WEX_SVC", "WEX_FULL", "WEX_FULL6",
                       "WEX_ROUTES", "WEX_HS"):
            self.assertIn(f"echo {marker}=", cmd)
        self.assertIn("/etc/wireguard/wg-warp.conf", cmd)
        self.assertIn("latest-handshakes", cmd)
        self.assertIn("ip -6 route show ::/1 dev wg-warp", cmd)
        self.assertIn("ip -6 route show 8000::/1 dev wg-warp", cmd)


class TestHeaderLineParts(unittest.TestCase):

    def test_on_with_mode(self):
        text, color = wet.header_line_parts(wet.VERDICT_ON, mode="full")
        self.assertEqual(text, "On (full)")
        self.assertEqual(color, wet.GREEN)

    def test_off_dim(self):
        text, color = wet.header_line_parts(wet.VERDICT_OFF)
        self.assertEqual(text, "Off")
        self.assertEqual(color, wet.DIM)

    def test_problem_red(self):
        _, color = wet.header_line_parts(wet.VERDICT_BROKEN)
        self.assertEqual(color, wet.RED)
        _, color = wet.header_line_parts(wet.VERDICT_STALLED)
        self.assertEqual(color, wet.RED)

    def test_nodes_all_on(self):
        text, _ = wet.header_line_parts(wet.VERDICT_ON, nodes_on=3, nodes_total=3)
        self.assertEqual(text, "On (3/3)")

    def test_nodes_partial(self):
        text, color = wet.header_line_parts("partial", nodes_on=1, nodes_total=3)
        self.assertEqual(text, "Частично (1/3)")
        self.assertEqual(color, wet.YELLOW)

    def test_age_suffix(self):
        text, _ = wet.header_line_parts(wet.VERDICT_OFF, age_sec=300)
        self.assertIn("5 мин назад", text)
        text, _ = wet.header_line_parts(wet.VERDICT_OFF, age_sec=10)
        self.assertIn("только что", text)


# =============================================================================
#  2. ПЕРСИСТ warp_exit-СЕКЦИИ (tmp state.json)
# =============================================================================
class TestWarpExitState(unittest.TestCase):
    """fcntl-персист секции warp_exit: только свой ключ, чужие не трогаем."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.state_path = Path(self._tmp.name) / "state.json"
        # Реалистичный state: чужие ключи обязаны выжить
        self.state_path.write_text(json.dumps({
            "uuid": "a8010369-521b-40e2-8900-a5548a4c4f54",
            "warp_installed": True, "warp_mode": "full",
            "install_mode": "B",
            "chain_nodes": [{"host": "198.51.100.10"}],
        }, ensure_ascii=False))
        self._patcher = patch.object(wet, "STATE_FILE", self.state_path)
        self._patcher.start()
        self.addCleanup(self._patcher.stop)
        self.addCleanup(self._tmp.cleanup)

    def _read(self) -> dict:
        return json.loads(self.state_path.read_text())

    def test_roundtrip(self):
        wet.node_settings_update("198.51.100.10", ssh_port=2222,
                                 auth_method="password")
        sec = wet.warp_exit_load()
        self.assertEqual(sec["nodes"]["198.51.100.10"]["ssh_port"], 2222)

    def test_other_keys_survive(self):
        wet.node_settings_update("198.51.100.10", ssh_port=2222)
        st = self._read()
        self.assertEqual(st["uuid"], "a8010369-521b-40e2-8900-a5548a4c4f54")
        self.assertEqual(st["warp_mode"], "full")
        self.assertEqual(st["warp_exit"]["nodes"]["198.51.100.10"]["ssh_port"],
                         2222)

    def test_update_merges_not_replaces(self):
        wet.node_settings_update("198.51.100.10", ssh_port=2222)
        wet.node_settings_update("198.51.100.10", auth_method="password")
        rec = wet.warp_exit_load()["nodes"]["198.51.100.10"]
        self.assertEqual(rec["ssh_port"], 2222)
        self.assertEqual(rec["auth_method"], "password")

    def test_node_settings_defaults_and_merge(self):
        # записи нет → дефолты
        self.assertEqual(wet.node_settings("203.0.113.9"),
                         {"ssh_port": 22, "auth_method": "key"})
        # битая запись → дефолты + выжившие поля
        wet.node_settings_update("203.0.113.9", ssh_port="not-int",
                                 auth_method="password")
        got = wet.node_settings("203.0.113.9")
        self.assertEqual(got["auth_method"], "password")

    def test_record_node_status(self):
        wet.record_node_status("198.51.100.10", wet.VERDICT_ON,
                               transport="vless", detail="egress 104.28.1.2")
        rec = wet.warp_exit_load()["nodes"]["198.51.100.10"]
        self.assertEqual(rec["last_status"], "on")
        self.assertEqual(rec["transport"], "vless")
        self.assertEqual(rec["detail"], "egress 104.28.1.2")
        self.assertIsInstance(rec["last_check_ts"], int)

    def test_record_flow_result_sync(self):
        # Точка синхронизации с _warp_flow_apply: успех → on, сбой → off
        wet.record_flow_result([
            {"host": "198.51.100.10", "transport": "vless", "ok": True},
            {"host": "198.51.100.11", "transport": "awg", "ok": False},
        ])
        nodes = wet.warp_exit_load()["nodes"]
        self.assertEqual(nodes["198.51.100.10"]["last_status"], "on")
        self.assertEqual(nodes["198.51.100.11"]["last_status"], "off")

    def test_missing_state_file(self):
        self.state_path.unlink()
        # Чтение отсутствующего — пустая секция, не исключение
        self.assertEqual(wet.warp_exit_load(), {"nodes": {}})


    def test_reenable_cmd_awg_transit_in_postup(self):
        """Reenable с подсетями каскада: postup несёт транзит awg0↔wg-warp
        (старые конфиги без персистентности тоже получают правила —
        инцидент 18.12.2026); без подсетей — не касается awg0."""
        cmd = wet.remote_reenable_cmd(None, "10.0.0.1", "ens3", "5.6.7.8",
                                      awg_v4nets=["172.16.91.0/24"],
                                      awg_v6nets=["fd66:66:91::/64"])
        self.assertIn("iptables -I FORWARD 1 -i awg0 -o wg-warp -j ACCEPT", cmd)
        self.assertIn("ip6tables -I FORWARD 1 -i awg0 -o wg-warp -j ACCEPT", cmd)
        self.assertIn("iptables -t nat -A POSTROUTING -s 172.16.91.0/24 -o wg-warp", cmd)
        self.assertTrue(cmd.endswith("echo WEX_ON_OK"))
        plain = wet.remote_reenable_cmd(None, "10.0.0.1", "ens3", "5.6.7.8")
        self.assertNotIn("awg0", plain)


# =============================================================================
#  3. ИНТЕГРАЦИЯ: SSH-действия с фейковым _core (паттерн test_warp_remote)
# =============================================================================
class TestRemoteActions(unittest.TestCase):
    """Действия над нодой через мок SSH."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.state_path = Path(self._tmp.name) / "state.json"
        self.state_path.write_text("{}")
        self._p_state = patch.object(wet, "STATE_FILE", self.state_path)
        self._p_state.start()
        self._saved_core = sys.modules.get("chimera._core")
        self.addCleanup(self._restore)

    def _restore(self):
        self._p_state.stop()
        self._tmp.cleanup()
        if self._saved_core is not None:
            sys.modules["chimera._core"] = self._saved_core
        else:
            sys.modules.pop("chimera._core", None)

    def test_remote_status_on(self):
        resp = _FakeResponses([("WEX_CONF", _STATUS_ON, 0)])
        _install_fake_core(resp)
        st = wet.remote_warp_status(_NODE_HOST)
        self.assertTrue(st["reachable"])
        self.assertEqual(st["verdict"], wet.VERDICT_ON)

    def test_remote_status_ssh_dead(self):
        resp = _FakeResponses([("WEX_CONF", "", 255)])
        # rc=255 → в stderr последняя строка = причина
        resp.rules = [("WEX_CONF", subprocess.CompletedProcess(
            [], 255, stdout="", stderr="ssh: connect to host timed out"), 255)]
        _install_fake_core(resp)

        # Перепишем respond: правило с CompletedProcess-объектом вернёт его
        def _respond(cmd):
            return subprocess.CompletedProcess(
                [], 255, stdout="", stderr="ssh: connect to host timed out")
        resp.respond = _respond
        st = wet.remote_warp_status(_NODE_HOST)
        self.assertFalse(st["reachable"])
        self.assertEqual(st["verdict"], wet.VERDICT_UNREACHABLE)
        self.assertIn("timed out", st["error"])

    def test_remote_disable_success(self):
        # disable → WEX_OFF_OK; верификация: stopped (маршрутов нет)
        resp = _FakeResponses([
            ("WEX_OFF_OK", "WEX_OFF_OK\n", 0),
            ("WEX_CONF", _STATUS_OFF_STOPPED, 0),
        ])
        _install_fake_core(resp)
        ok = wet.action_remote_disable(_NODE_HOST)
        self.assertTrue(ok)
        # ssh-вызовы: disable-команда + статус-верификация
        self.assertTrue(any("WEX_OFF_OK" in c for c in resp.calls))
        self.assertTrue(any("WEX_CONF" in c for c in resp.calls))
        rec = wet.warp_exit_load()["nodes"][_NODE_HOST]
        self.assertEqual(rec["last_status"], "stopped")

    def test_remote_disable_verification_fail_full_alive(self):
        # disable → маркер OK, но FULL-маршруты выжили → False + честный статус
        resp = _FakeResponses([
            ("WEX_OFF_OK", "WEX_OFF_OK\n", 0),
            ("WEX_CONF", _STATUS_ON, 0),
        ])
        _install_fake_core(resp)
        ok = wet.action_remote_disable(_NODE_HOST)
        self.assertFalse(ok)
        rec = wet.warp_exit_load()["nodes"][_NODE_HOST]
        self.assertEqual(rec["last_status"], "on")
        self.assertIn("FULL жив", rec.get("detail", ""))

    def test_remote_disable_hard_removes_conf(self):
        resp = _FakeResponses([
            ("WEX_HARD_OK", "WEX_HARD_OK\n", 0),
            ("WEX_CONF", _STATUS_UNINSTALLED, 0),
        ])
        _install_fake_core(resp)
        ok = wet.action_remote_disable(_NODE_HOST, hard=True)
        self.assertTrue(ok)
        self.assertTrue(any("rm -f /etc/wireguard/wg-warp.conf" in c
                            for c in resp.calls))
        rec = wet.warp_exit_load()["nodes"][_NODE_HOST]
        self.assertEqual(rec["last_status"], "off")

    def test_remote_reenable_success(self):
        # статус: stopped → gw/iface → пуск → FULL + trace warp=on
        resp = _FakeResponses([
            ("WEX_CONF", [_STATUS_OFF_STOPPED, _STATUS_ON, _STATUS_ON], 0),
            ("ip route show default",
             "default via 198.51.100.1 dev eth0\n", 0),
            ("SSH_CONNECTION", "203.0.113.5 51234 93.184.216.34 22\n", 0),
            ("WEX_ON_OK", "WEX_ON_OK\n", 0),
            ("cdn-cgi/trace", "warp=on ip=104.28.5.9\n", 0),
        ])
        fake = _install_fake_core(resp)
        ok = wet.action_remote_reenable(_NODE_HOST)
        self.assertTrue(ok)
        rec = wet.warp_exit_load()["nodes"][_NODE_HOST]
        self.assertEqual(rec["last_status"], "on")
        self.assertIn("104.28.5.9", rec.get("detail", ""))
        # FULL v2: Entry/наш IP НЕ хост-маршрутизируются — весь трафик
        # ноды (включая mtr до флота) идёт за CF; защита — from-rule
        self.assertFalse(any("ip route replace 203.0.113.5/32" in c
                             for c in resp.calls), resp.calls)
        # ...эндпоинты CF — да (анти-петля)
        self.assertTrue(any("ip route replace 162.159.192.1/32" in c
                            for c in resp.calls), resp.calls)
        # ...генерический from-rule защиты ноды (SSH/каскад напрямую)
        self.assertTrue(any("pref 30000 from 93.184.216.34 lookup 1000" in c
                            for c in resp.calls), resp.calls)

    def test_remote_reenable_rolls_back_on_dead_handshake(self):
        # пуск прошёл, но trace пуст и хендшейк мёртв → откат (disable)
        resp = _FakeResponses([
            ("WEX_CONF", [_STATUS_OFF_STOPPED,
                          "WEX_CONF=1\nWEX_SVC=1\nWEX_FULL=1\nWEX_ROUTES=2\n"
                          "WEX_HS=999999\n"], 0),
            ("ip route show default",
             "default via 198.51.100.1 dev eth0\n", 0),
            ("SSH_CONNECTION", "203.0.113.5 51234 93.184.216.34 22\n", 0),
            ("WEX_ON_OK", "WEX_ON_OK\n", 0),
            ("cdn-cgi/trace", "", 0),
            ("WEX_OFF_OK", "WEX_OFF_OK\n", 0),
        ])
        _install_fake_core(resp)
        ok = wet.action_remote_reenable(_NODE_HOST)
        self.assertFalse(ok)
        # откатная disable-команда реально ушла на ноду
        self.assertTrue(any("systemctl stop wg-quick@wg-warp" in c
                            for c in resp.calls))

    def test_remote_reenable_cascade_transit_applied_and_verified(self):
        """Каскад-exit (инцидент 18.12.2026): probe подсетей awg0 ДО пуска →
        postup с транзитом awg0↔wg-warp → транзит проверен после пуска
        (AWGC_TR_OK) → успех (egress за CF)."""
        resp = _FakeResponses([
            ("WEX_CONF", [_STATUS_OFF_STOPPED, _STATUS_ON, _STATUS_ON], 0),
            ("ip route show default",
             "default via 198.51.100.1 dev eth0\n", 0),
            ("SSH_CONNECTION", "203.0.113.5 51234 93.184.216.34 22\n", 0),
            ("ip link show awg0",
             "AWGC_V4=172.16.91.0/24\nAWGC_V6=fd66:66:91::/64\n", 0),
            ("WEX_ON_OK", "WEX_ON_OK\n", 0),
            ("echo AWGC_TR_OK", "AWGC_TR_OK\n", 0),
            ("cdn-cgi/trace", "warp=on ip=104.28.5.9\n", 0),
        ])
        _install_fake_core(resp)
        ok = wet.action_remote_reenable(_NODE_HOST)
        self.assertTrue(ok)
        # probe выполнен, postup ушёл с транзитом каскада
        self.assertTrue(any("ip link show awg0" in c for c in resp.calls))
        on_calls = [c for c in resp.calls if "WEX_ON_OK" in c]
        self.assertTrue(on_calls)
        self.assertIn("iptables -I FORWARD 1 -i awg0 -o wg-warp -j ACCEPT",
                      on_calls[0])
        self.assertIn("ip6tables -t nat -A POSTROUTING -s fd66:66:91::/64 "
                      "-o wg-warp -j MASQUERADE", on_calls[0])
        # транзит проверен после пуска (до trace-вердикта)
        self.assertTrue(any("echo AWGC_TR_OK" in c for c in resp.calls))

    def test_remote_reenable_cascade_transit_fail_rolls_back(self):
        """Каскад-exit, транзит не встал после пуска (AWGC_TR_NO) →
        откат в выключенное (FULL без транзита = чёрная дыра каскада,
        инцидент 18.12.2026) + disable-команда с зачисткой транзита
        (probe в disable тоже видит подсети)."""
        resp = _FakeResponses([
            ("WEX_CONF", [_STATUS_OFF_STOPPED, _STATUS_ON,
                          _STATUS_OFF_STOPPED, _STATUS_OFF_STOPPED], 0),
            ("ip route show default",
             "default via 198.51.100.1 dev eth0\n", 0),
            ("SSH_CONNECTION", "203.0.113.5 51234 93.184.216.34 22\n", 0),
            ("ip link show awg0",
             "AWGC_V4=172.16.91.0/24\nAWGC_V6=fd66:66:91::/64\n", 0),
            ("WEX_ON_OK", "WEX_ON_OK\n", 0),
            ("echo AWGC_TR_OK", "AWGC_TR_NO\n", 0),
            ("WEX_OFF_OK", "WEX_OFF_OK\n", 0),
        ])
        _install_fake_core(resp)
        ok = wet.action_remote_reenable(_NODE_HOST)
        self.assertFalse(ok)
        # откат выполнен и унёс зачистку транзита (probe в disable сработал)
        off_calls = [c for c in resp.calls if "WEX_OFF_OK" in c]
        self.assertTrue(off_calls)
        self.assertIn("iptables -D FORWARD -i awg0 -o wg-warp -j ACCEPT",
                      off_calls[0])
        # итоговый статус — выключено (rollback успешен; broken-запись
        # перезаписана финальным stopped от disable)
        rec = wet.warp_exit_load()["nodes"][_NODE_HOST]
        self.assertEqual(rec["last_status"], "stopped")

    def test_remote_reenable_no_conf(self):
        # конфига нет → быстрый пуск невозможен (нужна установка)
        resp = _FakeResponses([("WEX_CONF", _STATUS_UNINSTALLED, 0)])
        _install_fake_core(resp)
        ok = wet.action_remote_reenable(_NODE_HOST)
        self.assertFalse(ok)
        rec = wet.warp_exit_load()["nodes"][_NODE_HOST]
        self.assertEqual(rec["last_status"], "off")


class TestLocalWarpStatus(unittest.TestCase):
    """Сборка локального вердикта: фейковый warp-модуль + ip route."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.state_path = Path(self._tmp.name) / "state.json"
        self._p_state = patch.object(wet, "STATE_FILE", self.state_path)
        self._p_state.start()
        self._saved = {
            "core": sys.modules.get("chimera._core"),
            "warp": sys.modules.get("chimera.modules.warp"),
        }
        self.addCleanup(self._restore)

    def _restore(self):
        self._p_state.stop()
        self._tmp.cleanup()
        for name, mod in self._saved.items():
            key = ("chimera._core" if name == "core"
                   else "chimera.modules.warp")
            if mod is not None:
                sys.modules[key] = mod
            else:
                sys.modules.pop(key, None)

    def _install(self, *, installed=True, active=True, hs_epoch=1,
                 mode="full", routes_out=None):
        self.state_path.write_text(json.dumps({
            "install_mode": "A", "warp_mode": mode,
            "warp_protect_ips": ["198.51.100.10"],
            "warp_ssh_ip": "203.0.113.5",
        }))
        fake_warp = types.ModuleType("chimera.modules.warp")
        fake_warp._warp_is_installed = lambda: installed
        fake_warp._warp_service_active = lambda: active
        fake_warp._warp_service_name = lambda: "wg-quick@wg-warp"
        fake_warp._transport_label = lambda: "WARP (kernel WG)"
        fake_warp._wg_runtime_endpoint = lambda: "engage.cloudflareclient.com:2408"
        fake_warp._wg_latest_handshake = lambda: hs_epoch
        sys.modules["chimera.modules.warp"] = fake_warp

        fake_core = types.ModuleType("chimera._core")
        fake_core._run = lambda cmd, **kw: subprocess.CompletedProcess(
            [], 0, stdout=routes_out or "", stderr="")
        sys.modules["chimera._core"] = fake_core

    _FULL_ROUTES = ("0.0.0.0/1 dev wg-warp scope link\n"
                    "128.0.0.0/1 dev wg-warp scope link\n"
                    "default via 198.51.100.1 dev eth0\n")

    def test_verdict_on(self):
        import time as _t
        self._install(hs_epoch=int(_t.time()) - 10,
                      routes_out=self._FULL_ROUTES)
        st = wet.local_warp_status()
        self.assertEqual(st["verdict"], wet.VERDICT_ON)
        self.assertEqual(st["mode"], "full")
        self.assertEqual(st["protect_ips"], ["198.51.100.10"])

    def test_verdict_stalled(self):
        # FULL-маршруты стоят, хендшейк протух (epoch=1 → возраст огромный)
        self._install(hs_epoch=1, routes_out=self._FULL_ROUTES)
        st = wet.local_warp_status()
        self.assertEqual(st["verdict"], wet.VERDICT_STALLED)

    def test_verdict_stopped(self):
        self._install(active=False, routes_out="")
        st = wet.local_warp_status()
        self.assertEqual(st["verdict"], wet.VERDICT_STOPPED)

    def test_verdict_off(self):
        self._install(installed=False, active=False, routes_out="")
        st = wet.local_warp_status()
        self.assertEqual(st["verdict"], wet.VERDICT_OFF)

    def test_warp_module_failure_degrades(self):
        # старая установка без модуля warp → не исключение, verdict off
        self.state_path.write_text(json.dumps({"install_mode": "A"}))
        sys.modules.pop("chimera.modules.warp", None)
        real_import = __builtins__["__import__"] if isinstance(
            __builtins__, dict) else __builtins__.__import__

        def _blocked(name, *a, **kw):
            if name == "chimera.modules.warp":
                raise ImportError("no warp module")
            return real_import(name, *a, **kw)

        import builtins
        with patch.object(builtins, "__import__", side_effect=_blocked):
            st = wet.local_warp_status()
        self.assertEqual(st["verdict"], wet.VERDICT_OFF)


class TestHeaderPayloadModeB(unittest.TestCase):
    """Шапка главного меню (Режим B): кэш state.json без SSH."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.state_path = Path(self._tmp.name) / "state.json"
        self._p = patch.object(wet, "STATE_FILE", self.state_path)
        self._p.start()
        self.addCleanup(self._p.stop)
        self.addCleanup(self._tmp.cleanup)

    def _write_state(self, nodes: dict):
        self.state_path.write_text(json.dumps({
            "install_mode": "B",
            "chain_nodes": [{"host": h} for h in ("198.51.100.10",
                                                  "198.51.100.11")],
            "warp_exit": {"nodes": nodes},
        }))

    def test_all_on(self):
        self._write_state({
            "198.51.100.10": {"last_status": "on", "last_check_ts": 1},
            "198.51.100.11": {"last_status": "on", "last_check_ts": 1},
        })
        p = wet.header_payload()
        self.assertEqual(p["role"], "B")
        self.assertEqual(p["verdict"], wet.VERDICT_ON)
        self.assertIn("On (2/2)", p["text"])

    def test_partial(self):
        self._write_state({
            "198.51.100.10": {"last_status": "on", "last_check_ts": 1},
            "198.51.100.11": {"last_status": "off", "last_check_ts": 1},
        })
        p = wet.header_payload()
        self.assertIn("Частично (1/2)", p["text"])

    def test_all_off(self):
        self._write_state({
            "198.51.100.10": {"last_status": "off", "last_check_ts": 1},
            "198.51.100.11": {"last_status": "stopped", "last_check_ts": 1},
        })
        p = wet.header_payload()
        self.assertIn("Off", p["text"])

    def test_no_records_hint(self):
        self._write_state({})
        p = wet.header_payload()
        self.assertIn("Сеть → W", p["text"])

    def test_unreachable_flagged_but_not_off(self):
        # unreachable ≠ знание «выключено»: честный флаг SSH ✗
        self._write_state({
            "198.51.100.10": {"last_status": "on", "last_check_ts": 1},
            "198.51.100.11": {"last_status": "unreachable",
                              "last_check_ts": 1},
        })
        p = wet.header_payload()
        self.assertIn("SSH ✗1", p["text"])
        self.assertIn("Частично", p["text"])


# =============================================================================
#  4. БАГРЕПОРТ 17.12.2026 (внешний статический анализ)
# =============================================================================
class TestProtectIpsMenuReapply(unittest.TestCase):
    """bugreport №5: редактор warp_protect_ips не должен накатывать FULL
    поверх SELECTIVE напрямую через _warp_apply_full_mode (без
    commit-confirm и смены режима за спиной пользователя)."""

    def _run_menu(self, inputs, verdict, active=True):
        fake_warp = types.ModuleType("chimera.modules.warp")
        fake_warp._state_set = MagicMock()
        fake_warp._state_get = MagicMock(return_value="203.0.113.5")
        fake_warp._warp_state_save_autonomously = MagicMock()
        fake_warp._warp_apply_full_mode = MagicMock()
        st = {"verdict": verdict, "active": active}
        out = io.StringIO()
        with patch.object(wet, "_warp_module", return_value=fake_warp), \
             patch.object(wet, "_state_json_read",
                          return_value={"warp_protect_ips": []}), \
             patch.object(wet, "local_warp_status", return_value=st), \
             patch.object(wet.os, "system", lambda *a, **k: None), \
             patch("builtins.input", side_effect=inputs), \
             redirect_stdout(out):
            wet._menu_protect_ips()
        return fake_warp, out.getvalue()

    def test_selective_does_not_apply_full(self):
        fake_warp, out = self._run_menu(
            ["a", "198.51.100.7", "q"], wet.VERDICT_SELECTIVE)
        fake_warp._warp_apply_full_mode.assert_not_called()
        self.assertIn("SELECTIVE не меняется", out)

    def test_on_reapplies_full_with_new_list(self):
        fake_warp, _ = self._run_menu(
            ["a", "198.51.100.7", "q"], wet.VERDICT_ON)
        fake_warp._warp_apply_full_mode.assert_called_once_with(
            "203.0.113.5", extra_protect_ips=["198.51.100.7"])
        # список сохранён в state
        args = fake_warp._state_set.call_args
        self.assertEqual(args.args[0], "WARP_PROTECT_IPS")
        self.assertEqual(args.args[1], ["198.51.100.7"])

    def test_stalled_reapplies_full(self):
        # FULL стоит, но хендшейк мёртв — это активный FULL, переприменяем
        fake_warp, _ = self._run_menu(
            ["a", "198.51.100.7", "q"], wet.VERDICT_STALLED)
        fake_warp._warp_apply_full_mode.assert_called_once()

    def test_inactive_selective_not_touched(self):
        fake_warp, _ = self._run_menu(
            ["a", "198.51.100.7", "q"], wet.VERDICT_SELECTIVE, active=False)
        fake_warp._warp_apply_full_mode.assert_not_called()


class TestNodeMenuHardDelete(unittest.TestCase):
    """bugreport №6: пункт [3] «Удалить полностью» при verdict=on должен
    спрашивать подтверждение и звать action_remote_disable(hard=True),
    а не дублировать мягкое выключение [2] (hard=False без вопросов)."""

    _ST_ON = {"verdict": wet.VERDICT_ON, "active": True, "service": "wg",
              "detail": "", "mode": "full", "routes": 2, "handshake_age": 5}
    _NODE = {"host": "198.51.100.10", "transport": "vless"}

    def _run_menu(self, inputs, confirm=True):
        disable = MagicMock(return_value=True)
        out = io.StringIO()
        with patch.object(wet, "_probe_node", return_value=self._ST_ON), \
             patch.object(wet, "action_remote_disable", disable), \
             patch.object(wet, "_prompt_yes_no", return_value=confirm), \
             patch.object(wet, "_creds_for", return_value=("key", "", 22)), \
             patch.object(wet.os, "system", lambda *a, **k: None), \
             patch("builtins.input", side_effect=inputs), \
             redirect_stdout(out):
            wet._menu_node(self._NODE)
        return disable

    def test_hard_delete_on_verdict_on_confirmed(self):
        # [3] → подтверждение y → действие → «Нажмите Enter» → q (выход)
        disable = self._run_menu(["3", "", "q"], confirm=True)
        disable.assert_called_once_with("198.51.100.10", "key", "", 22,
                                        hard=True)

    def test_hard_delete_on_verdict_on_declined(self):
        disable = self._run_menu(["3", "", "q"], confirm=False)
        disable.assert_not_called()

    def test_soft_option_2_still_soft(self):
        # пункт [2] при on — мягкое выключение (hard=False), как и прежде
        disable = self._run_menu(["2", "", "q"])
        disable.assert_called_once_with("198.51.100.10", "key", "", 22,
                                        hard=False)


class TestCliStatusHandshake(unittest.TestCase):
    """bugreport №7: --status без установленного WARP печатал
    «Хендшейк: 999999 сек назад» (сентинел). Строка — только при
    installed, зеркально шапке TUI (_render_header_block)."""

    def _run_cli(self, installed, handshake_age=999999):
        payload = {"role": "A", "color": "", "text": "On", "nodes_total": 0}
        st = {"installed": installed, "active": installed,
              "service": "wg-quick@wg-warp" if installed else "—",
              "mode": "full" if installed else "",
              "handshake_age": handshake_age}
        out = io.StringIO()
        with patch.object(wet, "header_payload", return_value=payload), \
             patch.object(wet, "_state_json_read", return_value={}), \
             patch.object(wet, "local_warp_status", return_value=st), \
             redirect_stdout(out):
            wet._cli_status()
        return out.getvalue()

    def test_not_installed_hides_handshake_sentinel(self):
        out = self._run_cli(installed=False)
        self.assertNotIn("999999", out)
        self.assertNotIn("Хендшейк", out)

    def test_installed_shows_handshake_age(self):
        out = self._run_cli(installed=True, handshake_age=42)
        self.assertIn("42 сек назад", out)


# =============================================================================
#  6. РЕГРЕСС 29.12.2026 (скриншот владельца): [CRITICAL] TypeError:
#     _run() got an unexpected keyword argument 'timeout' — меню «w» →
#     check_all_nodes → remote_warp_status → _ssh_run → core._run(timeout=…).
#     Мок в тестах (_fake_run с timeout=None в сигнатуре и **kw) маскировал
#     контракт — реальный chimera._core._run параметра не имел. chain_nodes.py
#     (внешний IP через echo-сервис) звал core._run с timeout=5 так же, но
#     глотал TypeError через except Exception — тихо мёртвый путь.
# =============================================================================
class TestCoreRunTimeoutContract(unittest.TestCase):
    """Контракт РЕАЛЬНОГО chimera._core._run: принимает и соблюдает timeout.
    Паттерн _setup_core_in_sysmodules (test_ipban/test_port_registry): исходник
    _core.py исполняется с нейтрализацией mkdir/touch/chmod — в тест попадает
    НАСТОЯЩАЯ функция _run, не мок (мок с **kw и маскировал баг)."""

    @classmethod
    def setUpClass(cls):
        core_path = _PROJECT_ROOT / "chimera" / "_core.py"
        src = core_path.read_text()
        g = {}
        with patch.object(Path, 'mkdir', lambda self, *a, **kw: None), \
             patch.object(Path, 'touch', lambda self, *a, **kw: None), \
             patch.object(Path, 'chmod', lambda self, *a, **kw: None), \
             patch('os.chown', lambda *a, **kw: None), \
             patch('os.geteuid', return_value=0):
            exec(compile(src, str(core_path), "exec"), g)
        cls.core = types.ModuleType("chimera._core")
        cls.core.__dict__.update(g)
        sys.modules["chimera._core"] = cls.core

    def test_run_accepts_timeout_kwarg(self):
        # Точный репродукт вызова из _ssh_run: capture+check=False+env+timeout
        r = self.core._run(["python3", "-c", "print('wex-ok')"],
                           capture=True, check=False,
                           env={"PATH": os.environ["PATH"]}, timeout=30)
        self.assertEqual(r.returncode, 0)
        self.assertIn("wex-ok", r.stdout)

    def test_run_enforces_timeout(self):
        # Мёртвая команда с таймаутом → TimeoutExpired (контракт subprocess.run)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.core._run(["sleep", "5"], capture=True, check=False,
                           timeout=1)


class TestSshRunTimeoutPath(unittest.TestCase):
    """_ssh_run: TimeoutExpired от _run → честный rc=124 с пояснением
    (нода не «крашит» меню check_all_nodes, а помечается недостижимой)."""

    def test_timeout_becomes_rc124(self):
        fake = types.ModuleType("chimera._core")

        def _run_to(*a, **kw):
            raise subprocess.TimeoutExpired(cmd=a[0] if a else "ssh",
                                            timeout=kw.get("timeout", 0))

        fake._run = _run_to
        fake.log_to_file = lambda *a, **kw: None

        fake_wr = types.ModuleType("chimera.modules.warp_remote")
        fake_wr._build_ssh_base = lambda host, auth, pwd, port: (
            ["ssh", "-o", "BatchMode=yes"], {})

        saved_core = sys.modules.get("chimera._core")
        saved_wr = sys.modules.get("chimera.modules.warp_remote")
        sys.modules["chimera._core"] = fake
        sys.modules["chimera.modules.warp_remote"] = fake_wr
        try:
            r = wet._ssh_run(_NODE_HOST, "true", "password", "secret", 22,
                             timeout=7)
        finally:
            for key, saved in (("chimera._core", saved_core),
                               ("chimera.modules.warp_remote", saved_wr)):
                if saved is not None:
                    sys.modules[key] = saved
                else:
                    sys.modules.pop(key, None)
        self.assertEqual(r.returncode, 124)
        self.assertIn("timeout", (r.stderr or "").lower())
        self.assertIn("7", (r.stderr or ""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
