#!/usr/bin/env python3
"""
tests/test_port_knocking.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/port_knocking.py.

Покрывает:
  1. _pk_state_load / _pk_state_save — JSON I/O с дефолтами + merge
  2. _pk_validate / _pk_validate_int — валидация конфига (ranges, types)
  3. _pk_build_iptables_rules — структура правил IPv4 (6 rules/port, 3+3)
  4. _pk_build_ip6tables_rules — структура правил IPv6 (5 rules/port, 2+3)
  5. _pk_build_ipset_create_cmd / _pk_build_ipset_create_cmd_v6 — ipset create
  6. _pk_recent_name / _pk_recent_name_v6 — имена recent-таблиц per port
  7. _pk_install — clean-before-install, UFW delete, IPv4+IPv6 rules
  8. _pk_remove — delete by line number (Bug 1), UFW restore, both ipsets
  9. _pk_is_active — проверка через iptables ИЛИ ip6tables
  10. _pk_status — форматированный статус с IPv4+IPv6
  11. _pk_test_knock — тест knocking (mock socket+ipset) для IPv4 и IPv6
  12. do_manage_port_knocking — функция-точка-входа существует

Все вызовы iptables/ip6tables/ipset/ufw — mock'd через _fake_run. Реальных
сетевых операций нет (socket в _pk_test_knock — mock'd через patch).
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


def _cp(cmd, rc=0, stdout="", stderr=""):
    """Фабрика CompletedProcess."""
    return subprocess.CompletedProcess(list(cmd), rc, stdout, stderr)


class _PortKnockingBase(unittest.TestCase):
    """Базовый класс с патчингом state file, _run и _tg_notify_event.

    _fake_run симулирует iptables/ip6tables/ufw/ipset:
      • хранит правила в _iptables_rules / _ip6tables_rules (list of spec strings)
      • -C проверяет наличие правила по подстроке
      • -I/-A добавляет правило в список
      • -D INPUT <N> удаляет по номеру строки (Bug 1 fix)
      • -L INPUT --line-numbers -n возвращает все правила с номерами строк
      • -S INPUT возвращает все правила как `-A INPUT <spec>`
      • ipset create/list/flush/destroy — симулируются через _ipset_exists/entries
      • ufw — no-op (всегда rc=0)
    """

    def setUp(self):
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state_file = self._tmpdir / "port_knocking.json"
        self._calls: list[list] = []
        # Симулируемое состояние iptables INPUT (list of spec strings)
        self._iptables_rules: list[str] = []
        # Симулируемое состояние ip6tables INPUT (list of spec strings)
        self._ip6tables_rules: list[str] = []
        # Симулируемое состояние ipset
        self._ipset_exists = {
            "xray_knocked":       False,
            "xray_knocked6":      False,
            "clients_wl_v4":      True,
            "xray_manual_ban":    True,
            "xray_manual_ban6":   True,
        }
        self._ipset_entries = {
            "xray_knocked":       0,
            "xray_knocked6":      0,
            "clients_wl_v4":      5,
            "xray_manual_ban":    2,
            "xray_manual_ban6":   1,
        }
        # Симулируемый вывод ipset list для теста knocked IPs
        self._ipset_list_lines = {
            "xray_knocked":   "Name: xray_knocked\nNumber of entries: 0\n",
            "xray_knocked6":  "Name: xray_knocked6\nNumber of entries: 0\n",
        }
        self._patches = [
            patch("chimera.modules.port_knocking._PK_STATE_FILE",
                  self._state_file),
            patch("chimera.modules.port_knocking._run", self._fake_run),
            patch("chimera.modules.port_knocking._tg_notify_event"),
            patch("chimera.modules.port_knocking._pk_persist"),
        ]
        for p in self._patches:
            p.start()
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for p in self._patches:
            p.stop()
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _fake_run(self, cmd, capture=False, check=False, quiet=False,
                  timeout=30):
        self._calls.append(list(cmd))
        if not cmd:
            return _cp(cmd, 0, "", "")
        table = cmd[0]

        # iptables / ip6tables — общая обработка (Bug 1: -D by line number)
        if table in ("iptables", "ip6tables"):
            rules = (self._iptables_rules if table == "iptables"
                     else self._ip6tables_rules)
            return self._fake_table_cmd(cmd, rules)

        # ipset
        if table == "ipset":
            return self._fake_ipset_cmd(cmd)

        # ufw — no-op (Bug 3: ufw delete/allow)
        if table == "ufw":
            return _cp(cmd, 0, "", "")

        # default
        return _cp(cmd, 0, "", "")

    def _fake_table_cmd(self, cmd, rules):
        # -C INPUT <spec> — check if rule exists (substring)
        if cmd[1:3] == ["-C", "INPUT"]:
            spec_str = " ".join(str(c) for c in cmd[3:])
            for rule in rules:
                if spec_str in rule or rule in spec_str:
                    return _cp(cmd, 0, "", "")
            return _cp(cmd, 1, "", "rule not found")
        # -I INPUT <pos> <spec> — позиционная вставка как в живом iptables
        # (bug 1.1: тесты порядка tiers зависят от реальной семантики -I;
        # pos вне 1..len+1 → rc=1 «Index of insertion too big»)
        if cmd[1:3] == ["-I", "INPUT"]:
            spec_str = " ".join(str(c) for c in cmd[4:])
            try:
                pos = int(cmd[3])
            except (ValueError, IndexError):
                return _cp(cmd, 1, "", "bad position")
            if not (1 <= pos <= len(rules) + 1):
                return _cp(cmd, 1, "",
                           "Index of insertion too big")
            rules.insert(pos - 1, spec_str)
            return _cp(cmd, 0, "", "")
        # -A INPUT <spec>
        if cmd[1:3] == ["-A", "INPUT"]:
            rules.append(" ".join(str(c) for c in cmd[3:]))
            return _cp(cmd, 0, "", "")
        # -D INPUT <N>  (delete by line number — Bug 1 fix)
        # OR -D INPUT <spec> (legacy fallback — not used by new code)
        if cmd[1:3] == ["-D", "INPUT"]:
            if len(cmd) >= 4 and str(cmd[3]).isdigit():
                n = int(cmd[3])
                if 1 <= n <= len(rules):
                    rules.pop(n - 1)
                    return _cp(cmd, 0, "", "")
                return _cp(cmd, 1, "", "line number out of range")
            # legacy: delete by spec
            spec_str = " ".join(str(c) for c in cmd[3:])
            for i, rule in enumerate(rules):
                if spec_str in rule or rule in spec_str:
                    rules.pop(i)
                    return _cp(cmd, 0, "", "")
            return _cp(cmd, 1, "", "rule not found")
        # -L INPUT --line-numbers -n
        if cmd[1:3] == ["-L", "INPUT"]:
            out = "Chain INPUT (policy ACCEPT)\n" \
                  "num  pkts bytes target  prot opt in out source dest\n"
            for i, rule in enumerate(rules, 1):
                out += f"{i}    0  0  ACCEPT  ...  {rule}\n"
            return _cp(cmd, 0, out, "")
        # -S INPUT — list all rules
        if cmd[1:3] == ["-S", "INPUT"]:
            out = "\n".join("-A INPUT " + r for r in rules)
            if out:
                out += "\n"
            return _cp(cmd, 0, out, "")
        return _cp(cmd, 0, "", "")

    def _fake_ipset_cmd(self, cmd):
        # ipset create <name> hash:ip timeout N [family inet6] -exist
        if cmd[1] == "create":
            name = cmd[2] if len(cmd) > 2 else ""
            # detect IPv6 by "family inet6" arg
            self._ipset_exists[name] = True
            return _cp(cmd, 0, "", "")
        # ipset list <name>
        if cmd[1] == "list":
            name = cmd[2] if len(cmd) > 2 else ""
            if not self._ipset_exists.get(name, False):
                return _cp(cmd, 1, "", "set does not exist")
            return _cp(cmd, 0, self._ipset_list_lines.get(
                name, f"Name: {name}\nNumber of entries: "
                f"{self._ipset_entries.get(name, 0)}\n"), "")
        # ipset flush <name>
        if cmd[1] == "flush":
            name = cmd[2] if len(cmd) > 2 else ""
            if name in self._ipset_entries:
                self._ipset_entries[name] = 0
            return _cp(cmd, 0, "", "")
        # ipset destroy <name>
        if cmd[1] == "destroy":
            name = cmd[2] if len(cmd) > 2 else ""
            self._ipset_exists[name] = False
            return _cp(cmd, 0, "", "")
        # ipset del <name> <ip>
        if cmd[1] == "del":
            return _cp(cmd, 0, "", "")
        # ipset test <name> <ip> — returns 0 if IP is in set, 1 if not
        if cmd[1] == "test":
            return _cp(cmd, 1, "", "IP not in set")  # default: not in set
        # ipset save <name>
        if cmd[1] == "save":
            return _cp(cmd, 0, "", "")
        return _cp(cmd, 0, "", "")


# =============================================================================
#  1. STATE LOAD/SAVE
# =============================================================================
class TestStateLoadSave(_PortKnockingBase):

    def test_load_returns_default_when_no_file(self):
        from chimera.modules.port_knocking import (
            _pk_state_load, _pk_default_state,
        )
        state = _pk_state_load()
        default = _pk_default_state()
        self.assertEqual(state, default)
        self.assertFalse(state["enabled"])
        self.assertEqual(state["ports"], [443])
        self.assertEqual(state["knock_count"], 3)
        self.assertEqual(state["knock_window_sec"], 10)
        self.assertEqual(state["whitelist_ttl_sec"], 3600)

    def test_load_returns_default_on_corrupt(self):
        from chimera.modules.port_knocking import _pk_state_load
        self._state_file.write_text("{invalid json")
        state = _pk_state_load()
        self.assertFalse(state["enabled"])
        self.assertEqual(state["knock_count"], 3)

    def test_save_then_load(self):
        from chimera.modules.port_knocking import (
            _pk_state_load, _pk_state_save,
        )
        state = {
            "enabled":           True,
            "ports":             [9443],
            "knock_count":       5,
            "knock_window_sec":  30,
            "whitelist_ttl_sec": 7200,
            "log_success":       True,
            "installed_at":      "2026-09-24T15:00:00Z",
        }
        _pk_state_save(state)
        loaded = _pk_state_load()
        self.assertTrue(loaded["enabled"])
        self.assertEqual(loaded["ports"], [9443])
        self.assertEqual(loaded["knock_count"], 5)
        self.assertEqual(loaded["knock_window_sec"], 30)
        self.assertEqual(loaded["whitelist_ttl_sec"], 7200)
        self.assertTrue(loaded["log_success"])

    def test_save_sets_chmod_600(self):
        from chimera.modules.port_knocking import _pk_state_save
        _pk_state_save({
            "enabled": False, "ports": [443], "knock_count": 3,
            "knock_window_sec": 10, "whitelist_ttl_sec": 3600,
            "log_success": False, "installed_at": "",
        })
        mode = stat.S_IMODE(os.stat(self._state_file).st_mode)
        self.assertEqual(mode, 0o600)

    def test_load_merges_with_defaults(self):
        """Лишние/отсутствующие поля мержатся с дефолтами (обратная совместимость)."""
        from chimera.modules.port_knocking import _pk_state_load
        # state без log_success и installed_at (старый формат)
        self._state_file.write_text(json.dumps({
            "enabled": True, "ports": [443], "knock_count": 3,
            "knock_window_sec": 10, "whitelist_ttl_sec": 3600,
        }))
        state = _pk_state_load()
        self.assertTrue(state["enabled"])
        # log_success и installed_at — из дефолтов
        self.assertFalse(state["log_success"])
        self.assertEqual(state["installed_at"], "")

    def test_default_state_has_expected_fields(self):
        from chimera.modules.port_knocking import _pk_default_state
        d = _pk_default_state()
        for key in ("enabled", "ports", "knock_count", "knock_window_sec",
                    "whitelist_ttl_sec", "log_success", "installed_at"):
            self.assertIn(key, d)
        self.assertIsInstance(d["ports"], list)
        self.assertFalse(d["enabled"])


# =============================================================================
#  2. VALIDATION
# =============================================================================
class TestValidation(_PortKnockingBase):

    def test_validate_int_ok(self):
        from chimera.modules.port_knocking import _pk_validate_int
        ok, msg = _pk_validate_int(5, 1, 20, "knock_count")
        self.assertTrue(ok)
        self.assertEqual(msg, "")

    def test_validate_int_below_range(self):
        from chimera.modules.port_knocking import _pk_validate_int
        ok, msg = _pk_validate_int(0, 1, 20, "knock_count")
        self.assertFalse(ok)
        self.assertIn("knock_count", msg)

    def test_validate_int_above_range(self):
        from chimera.modules.port_knocking import _pk_validate_int
        ok, _ = _pk_validate_int(25, 1, 20, "knock_count")
        self.assertFalse(ok)

    def test_validate_int_not_int(self):
        from chimera.modules.port_knocking import _pk_validate_int
        ok, _ = _pk_validate_int("abc", 1, 20, "knock_count")
        self.assertFalse(ok)

    def test_validate_valid_state(self):
        from chimera.modules.port_knocking import (
            _pk_validate, _pk_default_state,
        )
        errors = _pk_validate(_pk_default_state())
        self.assertEqual(errors, [])

    def test_validate_knock_count_too_high(self):
        from chimera.modules.port_knocking import (
            _pk_validate, _pk_default_state,
        )
        state = _pk_default_state()
        state["knock_count"] = 25
        errors = _pk_validate(state)
        self.assertEqual(len(errors), 1)
        self.assertIn("knock_count", errors[0])

    def test_validate_knock_window_too_high(self):
        from chimera.modules.port_knocking import (
            _pk_validate, _pk_default_state,
        )
        state = _pk_default_state()
        state["knock_window_sec"] = 500
        errors = _pk_validate(state)
        self.assertEqual(len(errors), 1)

    def test_validate_ttl_too_low(self):
        from chimera.modules.port_knocking import (
            _pk_validate, _pk_default_state,
        )
        state = _pk_default_state()
        state["whitelist_ttl_sec"] = 30
        errors = _pk_validate(state)
        self.assertEqual(len(errors), 1)

    def test_validate_port_out_of_range(self):
        from chimera.modules.port_knocking import (
            _pk_validate, _pk_default_state,
        )
        state = _pk_default_state()
        state["ports"] = [70000]
        errors = _pk_validate(state)
        self.assertEqual(len(errors), 1)
        self.assertIn("port", errors[0])

    def test_validate_ports_not_list(self):
        from chimera.modules.port_knocking import (
            _pk_validate, _pk_default_state,
        )
        state = _pk_default_state()
        state["ports"] = "not a list"
        errors = _pk_validate(state)
        self.assertEqual(len(errors), 1)


# =============================================================================
#  3. BUILD IPTABLES RULES (IPv4)
# =============================================================================
class TestBuildIptablesRules(_PortKnockingBase):

    def test_returns_eight_rules_per_port(self):
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        rules = _pk_build_iptables_rules(443, _pk_default_state())
        # 5 INSERT (manual_ban, autoban, wl, scanners, knocked) + 3 APPEND = 8
        self.assertEqual(len(rules), 8)

    def test_first_five_are_inserts_at_positions_1_to_5(self):
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        rules = _pk_build_iptables_rules(443, _pk_default_state())
        for i in range(5):
            self.assertEqual(rules[i]["op"], "insert")
        self.assertEqual([r["pos"] for r in rules[:5]], [1, 2, 3, 4, 5])

    def test_last_three_are_appends(self):
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        rules = _pk_build_iptables_rules(443, _pk_default_state())
        for i in range(5, 8):
            self.assertEqual(rules[i]["op"], "append")

    def test_insert_rules_reference_correct_ipsets(self):
        """bug 1.1: порядок tiers — баны → wl → сканеры → knocked."""
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        rules = _pk_build_iptables_rules(443, _pk_default_state())
        # Rule 1 (pos 1): DROP from xray_manual_ban
        self.assertIn("xray_manual_ban", rules[0]["spec"])
        self.assertIn("DROP", rules[0]["spec"])
        # Rule 2 (pos 2): DROP from xray_autoban (bug 1.1 — баны AutoBan
        # не обходятся knocking'ом)
        self.assertIn("xray_autoban", rules[1]["spec"])
        self.assertIn("DROP", rules[1]["spec"])
        # Rule 3 (pos 3): ACCEPT from clients_wl_v4 (ipmask-1: актуальное имя сета)
        self.assertIn("clients_wl_v4", rules[2]["spec"])
        self.assertIn("ACCEPT", rules[2]["spec"])
        # Rule 4 (pos 4): DROP from SCANNERS-BLOCK-V4 (bug 1.1 — базы
        # rkn-guard выше knocked, но НИЖЕ wl — wl остаётся рабочим)
        self.assertIn("SCANNERS-BLOCK-V4", rules[3]["spec"])
        self.assertIn("DROP", rules[3]["spec"])
        # Rule 5 (pos 5): ACCEPT from xray_knocked
        self.assertIn("xray_knocked", rules[4]["spec"])
        self.assertIn("ACCEPT", rules[4]["spec"])

    def test_scanners_drop_above_knocked_accept_and_below_wl(self):
        """bug 1.1 (главная инварианта): SCANNERS-BLOCK DROP стоит МЕЖДУ
        wl-ACCEPT и knocked-ACCEPT — сканеры не проходят по ретраям,
        доверенные клиенты из подсетей сканеров проходят по wl."""
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        rules = _pk_build_iptables_rules(443, _pk_default_state())
        pos = {}
        for r in rules:
            if r["op"] != "insert":
                continue
            for name in ("xray_manual_ban", "xray_autoban", "clients_wl_v4",
                         "SCANNERS-BLOCK-V4", "xray_knocked"):
                if name in r["spec"]:
                    pos[name] = r["pos"]
        self.assertLess(pos["xray_manual_ban"], pos["xray_autoban"])
        self.assertLess(pos["xray_autoban"], pos["clients_wl_v4"])
        self.assertLess(pos["clients_wl_v4"], pos["SCANNERS-BLOCK-V4"])
        self.assertLess(pos["SCANNERS-BLOCK-V4"], pos["xray_knocked"])

    def test_append_rules_use_recent_module(self):
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        rules = _pk_build_iptables_rules(443, _pk_default_state())
        # Rule 6 (append idx 0): recent --set
        self.assertIn("recent", rules[5]["spec"])
        self.assertIn("--set", rules[5]["spec"])
        self.assertIn("KNOCK443", rules[5]["spec"])
        # Rule 7 (append idx 1): recent --rcheck --hitcount + add-set
        # Bug 5 fix: -j SET --add-set (not -m set --add-set)
        self.assertIn("--rcheck", rules[6]["spec"])
        self.assertIn("--hitcount", rules[6]["spec"])
        self.assertIn("3", rules[6]["spec"])  # default knock_count=3
        self.assertIn("--add-set", rules[6]["spec"])
        self.assertIn("xray_knocked", rules[6]["spec"])
        # Rule 8 (append idx 2): --syn -j DROP
        self.assertIn("DROP", rules[7]["spec"])
        self.assertIn("--syn", rules[7]["spec"])

    def test_all_rules_have_comment_tag(self):
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state, _PK_COMMENT_TAG,
        )
        rules = _pk_build_iptables_rules(443, _pk_default_state())
        for rule in rules:
            self.assertIn(_PK_COMMENT_TAG, rule["spec"])

    def test_dport_in_all_rules(self):
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        rules = _pk_build_iptables_rules(9443, _pk_default_state())
        for rule in rules:
            self.assertIn("9443", rule["spec"])

    def test_recent_name_unique_per_port(self):
        """Уникальные recent-имена per port (лимит xt_recent)."""
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        rules_443  = _pk_build_iptables_rules(443, _pk_default_state())
        rules_9443 = _pk_build_iptables_rules(9443, _pk_default_state())
        names_443  = [s for r in rules_443  for s in r["spec"]
                      if str(s).startswith("KNOCK")]
        names_9443 = [s for r in rules_9443 for s in r["spec"]
                      if str(s).startswith("KNOCK")]
        self.assertIn("KNOCK443", names_443)
        self.assertNotIn("KNOCK9443", names_443)
        self.assertIn("KNOCK9443", names_9443)
        self.assertNotIn("KNOCK443", names_9443)

    def test_knock_count_propagates_to_hitcount(self):
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        state = _pk_default_state()
        state["knock_count"] = 5
        rules = _pk_build_iptables_rules(443, state)
        # Rule 7 (rcheck) должен иметь --hitcount 5
        self.assertIn("5", rules[6]["spec"])

    def test_knock_window_propagates_to_seconds(self):
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        state = _pk_default_state()
        state["knock_window_sec"] = 42
        rules = _pk_build_iptables_rules(443, state)
        # Rule 7 (rcheck) должен иметь --seconds 42
        self.assertIn("42", rules[6]["spec"])

    def test_uses_j_set_addset_not_m_set_addset(self):
        """Bug 5 fix: -j SET --add-set (iptables-nft compatible)."""
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_default_state,
        )
        rules = _pk_build_iptables_rules(443, _pk_default_state())
        # Rule 7: -j SET --add-set xray_knocked src
        rule7 = rules[6]["spec"]
        # has "-j SET"
        j_set_idx = -1
        for i, s in enumerate(rule7):
            if s == "-j":
                j_set_idx = i
                break
        self.assertGreaterEqual(j_set_idx, 0)
        self.assertLess(j_set_idx + 1, len(rule7))
        self.assertEqual(rule7[j_set_idx + 1], "SET")
        self.assertIn("--add-set", rule7)


# =============================================================================
#  4. BUILD IP6TABLES RULES (IPv6) — NEW
# =============================================================================
class TestBuildIp6tablesRules(_PortKnockingBase):

    def test_returns_six_rules_per_port(self):
        """IPv6: 3 INSERT (ban6, scanners6, knocked6) + 3 APPEND = 6
        (no clients_wl / xray_autoban rules for IPv6 — см. шапку модуля)."""
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        rules = _pk_build_ip6tables_rules(443, _pk_default_state())
        self.assertEqual(len(rules), 6)

    def test_first_three_are_inserts_at_positions_1_2_3(self):
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        rules = _pk_build_ip6tables_rules(443, _pk_default_state())
        for i in range(3):
            self.assertEqual(rules[i]["op"], "insert")
        self.assertEqual([r["pos"] for r in rules[:3]], [1, 2, 3])

    def test_last_three_are_appends(self):
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        rules = _pk_build_ip6tables_rules(443, _pk_default_state())
        for i in range(3, 6):
            self.assertEqual(rules[i]["op"], "append")

    def test_insert_rules_reference_correct_v6_ipsets(self):
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        rules = _pk_build_ip6tables_rules(443, _pk_default_state())
        # Rule 1 (pos 1): DROP from xray_manual_ban6
        self.assertIn("xray_manual_ban6", rules[0]["spec"])
        self.assertIn("DROP", rules[0]["spec"])
        # Rule 2 (pos 2): DROP from SCANNERS-BLOCK-V6 (bug 1.1 — базы
        # rkn-guard выше knocked6-ACCEPT)
        self.assertIn("SCANNERS-BLOCK-V6", rules[1]["spec"])
        self.assertIn("DROP", rules[1]["spec"])
        # Rule 3 (pos 3): ACCEPT from xray_knocked6
        self.assertIn("xray_knocked6", rules[2]["spec"])
        self.assertIn("ACCEPT", rules[2]["spec"])

    def test_no_clients_wl_and_no_autoban_in_ipv6_rules(self):
        """No clients_wl_v4 / xray_autoban rules for IPv6 (wl — IPv4-only в
        knocking-цепочке; autoban сканирует error.log только по IPv4)."""
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        rules = _pk_build_ip6tables_rules(443, _pk_default_state())
        for r in rules:
            self.assertNotIn("clients_wl_v4", r["spec"])
            self.assertNotIn("xray_autoban", r["spec"])

    def test_append_rules_use_recent_v6_name(self):
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        rules = _pk_build_ip6tables_rules(443, _pk_default_state())
        # Rule 4 (append idx 0): recent --set with KNOCK443v6
        self.assertIn("recent", rules[3]["spec"])
        self.assertIn("--set", rules[3]["spec"])
        self.assertIn("KNOCK443v6", rules[3]["spec"])
        # Rule 5 (append idx 1): recent --rcheck + add-set xray_knocked6
        self.assertIn("--rcheck", rules[4]["spec"])
        self.assertIn("--hitcount", rules[4]["spec"])
        self.assertIn("3", rules[4]["spec"])  # default knock_count=3
        self.assertIn("--add-set", rules[4]["spec"])
        self.assertIn("xray_knocked6", rules[4]["spec"])
        # Rule 6 (append idx 2): --syn -j DROP
        self.assertIn("DROP", rules[5]["spec"])
        self.assertIn("--syn", rules[5]["spec"])

    def test_all_rules_have_comment_tag(self):
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state, _PK_COMMENT_TAG,
        )
        rules = _pk_build_ip6tables_rules(443, _pk_default_state())
        for rule in rules:
            # IPv6 comments use suffixed form (e.g. "chimera-port-knocking:DROP-ban6"),
            # so check substring via joined string (not exact element match).
            spec_str = " ".join(str(s) for s in rule["spec"])
            self.assertIn(_PK_COMMENT_TAG, spec_str,
                          f"comment tag not in spec: {spec_str}")

    def test_dport_in_all_rules(self):
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        rules = _pk_build_ip6tables_rules(9443, _pk_default_state())
        for rule in rules:
            self.assertIn("9443", rule["spec"])

    def test_recent_name_v6_unique_per_port(self):
        """IPv6 recent names per port: KNOCK443v6 vs KNOCK9443v6."""
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        rules_443  = _pk_build_ip6tables_rules(443, _pk_default_state())
        rules_9443 = _pk_build_ip6tables_rules(9443, _pk_default_state())
        names_443  = [s for r in rules_443  for s in r["spec"]
                      if str(s).startswith("KNOCK")]
        names_9443 = [s for r in rules_9443 for s in r["spec"]
                      if str(s).startswith("KNOCK")]
        self.assertIn("KNOCK443v6", names_443)
        self.assertNotIn("KNOCK9443v6", names_443)
        self.assertIn("KNOCK9443v6", names_9443)
        self.assertNotIn("KNOCK443v6", names_9443)

    def test_ipv6_recent_names_differ_from_ipv4(self):
        """IPv6 names must differ from IPv4 (separate xt_recent tables)."""
        from chimera.modules.port_knocking import (
            _pk_build_iptables_rules, _pk_build_ip6tables_rules,
            _pk_default_state,
        )
        v4 = _pk_build_iptables_rules(443, _pk_default_state())
        v6 = _pk_build_ip6tables_rules(443, _pk_default_state())
        v4_names = [s for r in v4 for s in r["spec"]
                    if str(s).startswith("KNOCK")]
        v6_names = [s for r in v6 for s in r["spec"]
                    if str(s).startswith("KNOCK")]
        # No overlap
        self.assertEqual(set(v4_names) & set(v6_names), set())
        self.assertIn("KNOCK443", v4_names)
        self.assertIn("KNOCK443v6", v6_names)

    def test_knock_count_propagates_to_v6_hitcount(self):
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        state = _pk_default_state()
        state["knock_count"] = 5
        rules = _pk_build_ip6tables_rules(443, state)
        self.assertIn("5", rules[4]["spec"])

    def test_knock_window_propagates_to_v6_seconds(self):
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        state = _pk_default_state()
        state["knock_window_sec"] = 42
        rules = _pk_build_ip6tables_rules(443, state)
        self.assertIn("42", rules[4]["spec"])

    def test_v6_uses_j_set_addset(self):
        """Bug 5 fix: -j SET --add-set (ip6tables-nft compatible)."""
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state,
        )
        rules = _pk_build_ip6tables_rules(443, _pk_default_state())
        rule5 = rules[4]["spec"]
        j_set_idx = -1
        for i, s in enumerate(rule5):
            if s == "-j":
                j_set_idx = i
                break
        self.assertGreaterEqual(j_set_idx, 0)
        self.assertLess(j_set_idx + 1, len(rule5))
        self.assertEqual(rule5[j_set_idx + 1], "SET")
        self.assertIn("--add-set", rule5)

    def test_v6_comment_suffixes(self):
        """IPv6 rules use suffixed comments like chimera-port-knocking:DROP-ban6."""
        from chimera.modules.port_knocking import (
            _pk_build_ip6tables_rules, _pk_default_state, _PK_COMMENT_TAG,
        )
        rules = _pk_build_ip6tables_rules(443, _pk_default_state())
        # Find the comment string in each rule spec
        comments_found = []
        for r in rules:
            for i, s in enumerate(r["spec"]):
                if s == "--comment" and i + 1 < len(r["spec"]):
                    comments_found.append(r["spec"][i + 1])
        self.assertEqual(len(comments_found), 6)
        for c in comments_found:
            self.assertTrue(c.startswith(_PK_COMMENT_TAG + ":"),
                            f"comment '{c}' should start with tag prefix")
            self.assertTrue(c.endswith("6"),
                            f"comment '{c}' should end with 6 for IPv6")


# =============================================================================
#  5. BUILD IPSET CREATE CMD
# =============================================================================
class TestBuildIpsetCreateCmd(_PortKnockingBase):

    def test_v4_returns_correct_command(self):
        from chimera.modules.port_knocking import (
            _pk_build_ipset_create_cmd, _pk_default_state, _PK_KNOCKED_SET,
        )
        cmd = _pk_build_ipset_create_cmd(_pk_default_state())
        self.assertEqual(cmd[0], "ipset")
        self.assertEqual(cmd[1], "create")
        self.assertEqual(cmd[2], _PK_KNOCKED_SET)
        self.assertIn("hash:ip", cmd)
        self.assertIn("timeout", cmd)
        self.assertIn("3600", cmd)  # default ttl
        # Bug 4 fix: -exist (with dash), not "exist"
        self.assertIn("-exist", cmd)
        # IPv4 — no family inet6
        self.assertNotIn("inet6", cmd)
        self.assertNotIn("family", cmd)

    def test_v4_uses_state_ttl(self):
        from chimera.modules.port_knocking import (
            _pk_build_ipset_create_cmd, _pk_default_state,
        )
        state = _pk_default_state()
        state["whitelist_ttl_sec"] = 7200
        cmd = _pk_build_ipset_create_cmd(state)
        self.assertIn("7200", cmd)

    def test_v6_returns_correct_command(self):
        from chimera.modules.port_knocking import (
            _pk_build_ipset_create_cmd_v6, _pk_default_state,
            _PK_KNOCKED_SET_V6,
        )
        cmd = _pk_build_ipset_create_cmd_v6(_pk_default_state())
        self.assertEqual(cmd[0], "ipset")
        self.assertEqual(cmd[1], "create")
        self.assertEqual(cmd[2], _PK_KNOCKED_SET_V6)
        self.assertIn("hash:ip", cmd)
        self.assertIn("timeout", cmd)
        self.assertIn("3600", cmd)
        # IPv6 — family inet6
        self.assertIn("family", cmd)
        self.assertIn("inet6", cmd)
        # Bug 4 fix: -exist
        self.assertIn("-exist", cmd)

    def test_v6_uses_state_ttl(self):
        from chimera.modules.port_knocking import (
            _pk_build_ipset_create_cmd_v6, _pk_default_state,
        )
        state = _pk_default_state()
        state["whitelist_ttl_sec"] = 7200
        cmd = _pk_build_ipset_create_cmd_v6(state)
        self.assertIn("7200", cmd)
        self.assertIn("inet6", cmd)


# =============================================================================
#  6. RECENT NAME
# =============================================================================
class TestRecentName(_PortKnockingBase):

    def test_v4_returns_knock_prefix(self):
        from chimera.modules.port_knocking import _pk_recent_name
        self.assertEqual(_pk_recent_name(443), "KNOCK443")
        self.assertEqual(_pk_recent_name(9443), "KNOCK9443")
        self.assertEqual(_pk_recent_name(8080), "KNOCK8080")

    def test_v6_returns_knock_v6_prefix(self):
        from chimera.modules.port_knocking import _pk_recent_name_v6
        self.assertEqual(_pk_recent_name_v6(443), "KNOCK443v6")
        self.assertEqual(_pk_recent_name_v6(9443), "KNOCK9443v6")
        self.assertEqual(_pk_recent_name_v6(8080), "KNOCK8080v6")


# =============================================================================
#  7. INSTALL (clean-before-install + UFW delete + IPv4 + IPv6)
# =============================================================================
class TestInstall(_PortKnockingBase):

    def test_install_creates_both_ipsets_and_rules(self):
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _PK_KNOCKED_SET,
            _PK_KNOCKED_SET_V6, _PK_AUTOBAN_SET,
        )
        state = _pk_default_state()
        ok = _pk_install(state)
        self.assertTrue(ok)
        # ipset create calls: v4 + v6 + autoban-контейнер (bug 1.1)
        create_calls = [c for c in self._calls
                        if c[:2] == ["ipset", "create"]]
        self.assertEqual(len(create_calls), 3)
        self.assertTrue(any(_PK_KNOCKED_SET in c for c in create_calls))
        self.assertTrue(any(_PK_KNOCKED_SET_V6 in c for c in create_calls))
        self.assertTrue(any(_PK_AUTOBAN_SET in c for c in create_calls))
        # iptables -I rules: 4 приоритетных (manual_ban, autoban, wl,
        # knocked — SCANNERS-BLOCK-V4 пропущен, сета нет в базе теста) +
        # 3 хвостовых (07.12.2026: хвостовые INSERT перед ufw-цепочками)
        insert_calls = [c for c in self._calls
                        if c[:3] == ["iptables", "-I", "INPUT"]]
        append_calls = [c for c in self._calls
                        if c[:3] == ["iptables", "-A", "INPUT"]]
        self.assertEqual(len(insert_calls), 7)
        self.assertEqual(len(append_calls), 0)
        # ip6tables -I rules: 2 приоритетных (ban6 — сет есть в базе теста;
        # knocked6; scanners6 пропущен — сета нет) + 3 хвостовых
        # (bug 1.1: хвостовые INSERT перед ufw-цепочками)
        insert_v6 = [c for c in self._calls
                     if c[:3] == ["ip6tables", "-I", "INPUT"]]
        append_v6 = [c for c in self._calls
                     if c[:3] == ["ip6tables", "-A", "INPUT"]]
        self.assertEqual(len(insert_v6), 5)
        self.assertEqual(len(append_v6), 0)

    def test_tail_rules_inserted_before_ufw_chains(self):
        """07.12.2026: DROP/recent должны стоять ПЕРЕД ufw-цепочками.

        Иначе ufw deny (DPI-detector, fail2ban) дропает пакет раньше, чем
        срабатывает порог recent, — забаненный клиент не может постучаться
        после истечения TTL (живой инцидент 07.12.2026: два клиентских
        IP из ufw-user-input DROP с комментарием xray-dpi-detector).
        bug 1.1 (доделка): инвариант усилен — ВЕСЬ PK-блок (включая
        knocked-ACCEPT) обязан стоять выше первой ufw-цепочки, а внутри
        блока сохраняется tier-порядок: knocked-ACCEPT выше хвостов,
        default-deny DROP — последний из PK-правил (иначе knocking
        умирает: SYN дропается до достижения knocked-ACCEPT).
        """
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _PK_COMMENT_TAG,
        )
        self._iptables_rules = ["-j ufw-before-logging-input",
                                "-j ufw-before-input"]
        state = _pk_default_state()
        self.assertTrue(_pk_install(state))
        # 1) Все PK-правила — ВЫШЕ первой ufw-цепочки
        ufw_idx = [i for i, r in enumerate(self._iptables_rules)
                   if "-j ufw-" in r]
        self.assertTrue(ufw_idx, "ufw-цепочки исчезли из симулируемого INPUT")
        first_ufw = min(ufw_idx)
        pk_idx = [i for i, r in enumerate(self._iptables_rules)
                  if _PK_COMMENT_TAG in r]
        self.assertTrue(pk_idx, "PK-правила не найдены в итоговом INPUT")
        for i in pk_idx:
            self.assertLess(i, first_ufw,
                            f"PK-правило ниже ufw-цепочек: "
                            f"{self._iptables_rules[i]}")
        # 2) knocked-ACCEPT выше recent-трекинга (кто постучался —
        #    проходит ДО трекинга/default-deny)
        knocked_i = next(i for i, r in enumerate(self._iptables_rules)
                         if "xray_knocked src" in r and "ACCEPT" in r)
        recent_i = [i for i, r in enumerate(self._iptables_rules)
                    if "recent" in r]
        self.assertTrue(recent_i)
        for i in recent_i:
            self.assertGreater(i, knocked_i,
                               "recent-правило выше knocked-ACCEPT")
        # 3) default-deny DROP — последнее из PK-правил (ниже хвостов,
        #    но выше ufw)
        drop_i = [i for i, r in enumerate(self._iptables_rules)
                  if _PK_COMMENT_TAG in r and "-j DROP" in r
                  and "syn" in r]
        self.assertTrue(drop_i, "нет вставки DROP-правила")
        self.assertEqual(max(drop_i), max(pk_idx),
                         "default-deny DROP не замыкает PK-блок")

    def test_install_calls_remove_first(self):
        """Bug 2 fix: install() calls _pk_remove() before installing.

        Verify that iptables -L INPUT --line-numbers -n is called
        (which is what _pk_remove uses to find old rules).
        """
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state,
        )
        ok = _pk_install(_pk_default_state())
        self.assertTrue(ok)
        # _pk_remove calls iptables -L INPUT --line-numbers -n
        list_v4 = [c for c in self._calls
                   if c[:3] == ["iptables", "-L", "INPUT"]]
        self.assertGreater(len(list_v4), 0)
        # _pk_remove calls ip6tables -L INPUT --line-numbers -n
        list_v6 = [c for c in self._calls
                   if c[:3] == ["ip6tables", "-L", "INPUT"]]
        self.assertGreater(len(list_v6), 0)
        # First table call should be -L (from _pk_remove), not -I/-A
        table_calls = [c for c in self._calls
                       if c[0] in ("iptables", "ip6tables")]
        self.assertGreater(len(table_calls), 0)
        self.assertEqual(table_calls[0][1], "-L",
                         f"first table call should be -L, got {table_calls[0]}")

    def test_install_deletes_ufw_rules_for_each_port(self):
        """Bug 3 fix: ufw delete allow <port>/tcp for each port."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state,
        )
        state = _pk_default_state()
        state["ports"] = [443, 9443]
        ok = _pk_install(state)
        self.assertTrue(ok)
        # ufw delete allow <port>/tcp for each port
        ufw_delete = [c for c in self._calls
                      if c[:3] == ["ufw", "delete", "allow"]]
        self.assertEqual(len(ufw_delete), 2)
        # Verify both ports are present
        port_strs = [f"{p}/tcp" for p in (443, 9443)]
        for ps in port_strs:
            self.assertTrue(any(ps in c for c in ufw_delete),
                            f"ufw delete for {ps} not found")

    def test_install_idempotent_second_run_reinstalls(self):
        """Bug 2 fix: second install calls _pk_remove first (clears old),
        then reinstalls fresh rules."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state,
        )
        # First install
        ok = _pk_install(_pk_default_state())
        self.assertTrue(ok)
        # Reset calls — second install
        self._calls.clear()
        # After first install, _iptables_rules has 7 rules + _ip6tables_rules has 5.
        # Second install calls _pk_remove → deletes all 12 rules, then reinstalls.
        ok2 = _pk_install(_pk_default_state())
        self.assertTrue(ok2)
        # _pk_remove was called: iptables -L INPUT invoked
        list_v4 = [c for c in self._calls
                   if c[:3] == ["iptables", "-L", "INPUT"]]
        self.assertGreater(len(list_v4), 0)
        # After remove, install re-adds rules: 4 приоритетных INSERT +
        # 3 хвостовых INSERT перед ufw-цепочками (07.12.2026 — не APPEND)
        insert_calls = [c for c in self._calls
                        if c[:3] == ["iptables", "-I", "INPUT"]]
        append_calls = [c for c in self._calls
                        if c[:3] == ["iptables", "-A", "INPUT"]]
        self.assertEqual(len(insert_calls), 7)
        self.assertEqual(len(append_calls), 0)
        # IPv6 rules also reinstalled: 2 приоритетных (ban6 + knocked6;
        # scanners6 пропущен) + 3 хвостовых INSERT
        insert_v6 = [c for c in self._calls
                     if c[:3] == ["ip6tables", "-I", "INPUT"]]
        self.assertEqual(len(insert_v6), 5)
        append_v6 = [c for c in self._calls
                     if c[:3] == ["ip6tables", "-A", "INPUT"]]
        self.assertEqual(len(append_v6), 0)

    def test_reapply_preserves_tier_order_no_duplicates(self):
        """bug 1.1: re-apply (смена параметров) сохраняет канонический
        порядок tiers и не плодит дубли — SCANNERS-BLOCK DROP обязан
        остаться МЕЖДУ wl-ACCEPT и knocked-ACCEPT."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _PK_COMMENT_TAG,
        )
        # rkn-guard установлен ДО PK: сеты существуют
        self._ipset_exists["SCANNERS-BLOCK-V4"] = True
        self._ipset_exists["SCANNERS-BLOCK-V6"] = True
        state = _pk_default_state()
        self.assertTrue(_pk_install(state))

        def _tier_positions(rules):
            pos = {}
            for idx, r in enumerate(rules):
                if _PK_COMMENT_TAG not in r:
                    continue
                for name in ("xray_manual_ban", "xray_autoban",
                             "clients_wl_v4", "SCANNERS-BLOCK-V4",
                             "xray_knocked"):
                    if f"--match-set {name} src" in r and name not in pos:
                        pos[name] = idx
            return pos

        pos1 = _tier_positions(self._iptables_rules)
        self.assertEqual(len(pos1), 5, "не все tier-правила найдены")
        # re-apply (новые параметры — полный пересбор)
        state["knock_window_sec"] = 20
        self.assertTrue(_pk_install(state))
        pos2 = _tier_positions(self._iptables_rules)
        self.assertEqual(len(pos2), 5)
        # порядок tiers сохранён: баны → wl → сканеры → knocked
        self.assertLess(pos2["xray_manual_ban"], pos2["xray_autoban"])
        self.assertLess(pos2["xray_autoban"], pos2["clients_wl_v4"])
        self.assertLess(pos2["clients_wl_v4"], pos2["SCANNERS-BLOCK-V4"])
        self.assertLess(pos2["SCANNERS-BLOCK-V4"], pos2["xray_knocked"])
        # дублей нет: каждое PK-правило ровно одно
        pk_rules = [r for r in self._iptables_rules if _PK_COMMENT_TAG in r]
        self.assertEqual(len(pk_rules), len(set(pk_rules)),
                         "после re-apply появились дубли правил")
        self.assertEqual(len(pk_rules), 8)  # 5 INSERT + 3 хвостовых

    def test_install_skips_if_no_ports(self):
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state,
        )
        state = _pk_default_state()
        state["ports"] = []
        ok = _pk_install(state)
        self.assertFalse(ok)

    def test_install_returns_false_on_invalid_state(self):
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state,
        )
        state = _pk_default_state()
        state["knock_count"] = 25  # out of range
        ok = _pk_install(state)
        self.assertFalse(ok)

    def test_install_updates_state_enabled_true(self):
        from chimera.modules.port_knocking import (
            _pk_install, _pk_state_load, _pk_default_state,
        )
        _pk_install(_pk_default_state())
        state = _pk_state_load()
        self.assertTrue(state["enabled"])
        self.assertNotEqual(state["installed_at"], "")

    def test_install_multiple_ports(self):
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state,
        )
        state = _pk_default_state()
        state["ports"] = [443, 9443]
        ok = _pk_install(state)
        self.assertTrue(ok)
        # IPv4: 7 rules per port × 2 ports = 14, все INSERT (07.12.2026)
        insert_calls = [c for c in self._calls
                        if c[:3] == ["iptables", "-I", "INPUT"]]
        append_calls = [c for c in self._calls
                        if c[:3] == ["iptables", "-A", "INPUT"]]
        self.assertEqual(len(insert_calls), 14)
        self.assertEqual(len(append_calls), 0)
        # IPv6: 5 rules per port × 2 ports = 10, все INSERT
        # (ban6 + knocked6 + 3 хвостовых; scanners6 пропущен)
        insert_v6 = [c for c in self._calls
                     if c[:3] == ["ip6tables", "-I", "INPUT"]]
        append_v6 = [c for c in self._calls
                     if c[:3] == ["ip6tables", "-A", "INPUT"]]
        self.assertEqual(len(insert_v6), 10)
        self.assertEqual(len(append_v6), 0)

    def test_install_skips_clients_wl_if_ipset_missing(self):
        """If clients_wl ipset doesn't exist, skip its rule (don't crash)."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state,
        )
        self._ipset_exists["clients_wl_v4"] = False
        ok = _pk_install(_pk_default_state())
        self.assertTrue(ok)
        # 3 приоритетных (ban + autoban + knocked; wl и scanners пропущены)
        # + 3 хвостовых = 6
        insert_calls = [c for c in self._calls
                        if c[:3] == ["iptables", "-I", "INPUT"]]
        self.assertEqual(len(insert_calls), 6)

    def test_install_skips_manual_ban6_if_ipset_missing(self):
        """If xray_manual_ban6 ipset doesn't exist, skip its IPv6 rule."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state,
        )
        self._ipset_exists["xray_manual_ban6"] = False
        ok = _pk_install(_pk_default_state())
        self.assertTrue(ok)
        # 1 приоритетный (knocked6; ban6 и scanners6 пропущены) + 3 хвостовых = 4
        insert_v6 = [c for c in self._calls
                     if c[:3] == ["ip6tables", "-I", "INPUT"]]
        self.assertEqual(len(insert_v6), 4)

    # ── bug 1.1: условные scanners-правила + безусловный autoban ──────────

    def test_install_scanners_rule_when_set_exists(self):
        """bug 1.1: сет SCANNERS-BLOCK-V4 существует (rkn-guard установлен
        ДО PK) → DROP-правило ставится МЕЖДУ wl и knocked."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _PK_SCANNERS_SET, _PK_COMMENT_TAG,
        )
        self._ipset_exists[_PK_SCANNERS_SET] = True
        self.assertTrue(_pk_install(_pk_default_state()))
        insert_calls = [c for c in self._calls
                        if c[:3] == ["iptables", "-I", "INPUT"]]
        # 5 приоритетных + 3 хвостовых = 8
        self.assertEqual(len(insert_calls), 8)
        sc = [c for c in insert_calls if _PK_SCANNERS_SET in c]
        self.assertEqual(len(sc), 1, "scanners-DROP обязан стоять ровно один раз")
        # Порядок в живой цепочке: wl → SCANNERS-BLOCK → knocked
        pos = {}
        for idx, r in enumerate(self._iptables_rules):
            if _PK_COMMENT_TAG not in r:
                continue
            for name in ("clients_wl_v4", _PK_SCANNERS_SET, "xray_knocked"):
                if f"--match-set {name} src" in r and name not in pos:
                    pos[name] = idx
        self.assertIn(_PK_SCANNERS_SET, pos)
        self.assertLess(pos["clients_wl_v4"], pos[_PK_SCANNERS_SET])
        self.assertLess(pos[_PK_SCANNERS_SET], pos["xray_knocked"])

    def test_install_skips_scanners_rule_when_set_absent(self):
        """bug 1.1: сета SCANNERS-BLOCK-V4 нет (rkn-guard не установлен) →
        правило пропускается, установка не падает (iptables -I на
        отсутствующем сете = ошибка)."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _PK_SCANNERS_SET,
        )
        self._ipset_exists[_PK_SCANNERS_SET] = False
        self.assertTrue(_pk_install(_pk_default_state()))
        sc = [c for c in self._calls
              if c[:3] == ["iptables", "-I", "INPUT"]
              and _PK_SCANNERS_SET in c]
        self.assertEqual(sc, [], "правило по отсутствующему сету не ставится")

    def test_install_scanners_v6_rule_when_set_exists(self):
        """bug 1.1: IPv6 — SCANNERS-BLOCK-V6 между ban6 и knocked6."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _PK_SCANNERS_SET_V6,
        )
        self._ipset_exists["xray_manual_ban6"] = True
        self._ipset_exists[_PK_SCANNERS_SET_V6] = True
        self.assertTrue(_pk_install(_pk_default_state()))
        insert_v6 = [c for c in self._calls
                     if c[:3] == ["ip6tables", "-I", "INPUT"]]
        # ban6 + scanners6 + knocked6 + 3 хвостовых = 6
        self.assertEqual(len(insert_v6), 6)
        self.assertTrue(any(_PK_SCANNERS_SET_V6 in c for c in insert_v6))
        idx_sc = next(i for i, r in enumerate(self._ip6tables_rules)
                      if _PK_SCANNERS_SET_V6 in r)
        idx_knocked6 = next(i for i, r in enumerate(self._ip6tables_rules)
                            if "xray_knocked6 src" in r)
        self.assertLess(idx_sc, idx_knocked6)

    def test_install_autoban_rule_always_present(self):
        """bug 1.1: DROP по xray_autoban ставится ВСЕГДА (контейнер создаёт
        сам install) — баны AutoBan не обходят knocking с первого бана."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _PK_AUTOBAN_SET,
        )
        # xray_autoban изначально не существует — install создаёт сам
        self.assertNotIn(_PK_AUTOBAN_SET, self._ipset_exists)
        self.assertTrue(_pk_install(_pk_default_state()))
        # сет создан
        self.assertTrue(self._ipset_exists.get(_PK_AUTOBAN_SET),
                        "install обязан создать контейнер xray_autoban")
        # правило стоит (выше wl)
        ab = [c for c in self._calls
              if c[:3] == ["iptables", "-I", "INPUT"]
              and _PK_AUTOBAN_SET in c]
        self.assertEqual(len(ab), 1)
        idx_ab = next(i for i, r in enumerate(self._iptables_rules)
                      if f"--match-set {_PK_AUTOBAN_SET} src" in r)
        idx_wl = next(i for i, r in enumerate(self._iptables_rules)
                      if "clients_wl_v4 src" in r)
        self.assertLess(idx_ab, idx_wl,
                        "autoban-DROP обязан стоять выше wl-ACCEPT")

    def test_install_position_clamped_on_thin_chain(self):
        """Кламп позиции: на «тонкой» цепочке (1 чужое правило, сетов
        manual_ban/wl/scanners нет) INSERT с позицией > len+1 не падает
        (fake возвращает rc=1 на выход за границы — кламп не даёт этому
        случиться), относительный порядок autoban → knocked сохраняется."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _PK_COMMENT_TAG,
        )
        self._iptables_rules = [
            "-m conntrack --ctstate ESTABLISHED -j ACCEPT"]
        self._ipset_exists["xray_manual_ban"] = False
        self._ipset_exists["clients_wl_v4"] = False
        self.assertTrue(_pk_install(_pk_default_state()))
        pos = {}
        for idx, r in enumerate(self._iptables_rules):
            if _PK_COMMENT_TAG not in r:
                continue
            for name in ("xray_autoban", "xray_knocked"):
                if f"--match-set {name} src" in r and name not in pos:
                    pos[name] = idx
        self.assertIn("xray_autoban", pos)
        self.assertIn("xray_knocked", pos)
        self.assertLess(pos["xray_autoban"], pos["xray_knocked"],
                        "относительный порядок tiers обязан сохраняться")


# =============================================================================
#  8. REMOVE (delete by line number, both tables, UFW restore)
# =============================================================================
class TestRemove(_PortKnockingBase):

    def test_remove_deletes_rules_by_line_number(self):
        """Bug 1 fix: delete by line number, not by comment."""
        from chimera.modules.port_knocking import (
            _pk_remove, _PK_COMMENT_TAG,
        )
        # Pre-populate _iptables_rules with 6 of our rules (with comment tag)
        # + 1 non-our rule that should NOT be touched.
        rules_with_tag = [
            f"-p tcp --dport 443 -m set --match-set xray_manual_ban src "
            f"-j DROP -m comment --comment {_PK_COMMENT_TAG}",
            f"-p tcp --dport 443 -m set --match-set clients_wl_v4 src "
            f"-j ACCEPT -m comment --comment {_PK_COMMENT_TAG}",
            f"-p tcp --dport 443 -m set --match-set xray_knocked src "
            f"-j ACCEPT -m comment --comment {_PK_COMMENT_TAG}",
            f"-p tcp --dport 443 --syn -m recent --name KNOCK443 --set "
            f"-m comment --comment {_PK_COMMENT_TAG}",
            f"-p tcp --dport 443 --syn -m recent --name KNOCK443 --rcheck "
            f"--seconds 10 --hitcount 3 -j SET --add-set xray_knocked src "
            f"-m comment --comment {_PK_COMMENT_TAG}",
            f"-p tcp --dport 443 --syn -j DROP -m comment "
            f"--comment {_PK_COMMENT_TAG}",
            # one extra non-our rule — should NOT be touched
            "-p tcp --dport 22 -j ACCEPT",
        ]
        self._iptables_rules.extend(rules_with_tag)
        # ipset exists
        self._ipset_exists["xray_knocked"] = True

        ok = _pk_remove()
        self.assertTrue(ok)
        # All 6 our rules deleted, the non-our rule (port 22) untouched
        self.assertEqual(len(self._iptables_rules), 1)
        self.assertIn("dport 22", self._iptables_rules[0])
        # -D was called 6 times (once per our rule)
        delete_calls = [c for c in self._calls
                        if c[:3] == ["iptables", "-D", "INPUT"]]
        self.assertEqual(len(delete_calls), 6)
        # Bug 1 fix: each -D call has a numeric line number (not a spec)
        for c in delete_calls:
            self.assertEqual(len(c), 4,
                             f"-D call should be 'iptables -D INPUT <N>', got {c}")
            self.assertTrue(str(c[3]).isdigit(),
                            f"Expected numeric line number, got: {c}")
        # ipset flush + destroy called
        flush_calls = [c for c in self._calls
                       if c[:2] == ["ipset", "flush"]]
        destroy_calls = [c for c in self._calls
                         if c[:2] == ["ipset", "destroy"]]
        self.assertEqual(len(flush_calls), 1)
        self.assertEqual(len(destroy_calls), 1)
        self.assertIn("xray_knocked", flush_calls[0])
        self.assertIn("xray_knocked", destroy_calls[0])
        # ipset no longer exists
        self.assertFalse(self._ipset_exists["xray_knocked"])

    def test_remove_deletes_bottom_up(self):
        """Bug 1 fix: line numbers sorted descending (bottom-up delete)."""
        from chimera.modules.port_knocking import (
            _pk_remove, _PK_COMMENT_TAG,
        )
        # 3 of our rules + 1 non-our rule (non-our rule is last, no tag)
        for i in range(3):
            self._iptables_rules.append(
                f"-p tcp --dport {443 + i} -j DROP "
                f"-m comment --comment {_PK_COMMENT_TAG}"
            )
        self._iptables_rules.append("-p tcp --dport 22 -j ACCEPT")
        self._ipset_exists["xray_knocked"] = True

        _pk_remove()
        # First -D should be line 3 (highest of our-tagged rules), then 2, then 1
        delete_calls = [c for c in self._calls
                        if c[:3] == ["iptables", "-D", "INPUT"]]
        self.assertEqual(len(delete_calls), 3)
        line_nums = [int(c[3]) for c in delete_calls]
        self.assertEqual(line_nums, [3, 2, 1])

    def test_remove_deletes_ip6tables_rules_too(self):
        """Remove also handles ip6tables rules (IPv6 support)."""
        from chimera.modules.port_knocking import (
            _pk_remove, _PK_COMMENT_TAG,
        )
        # 2 IPv6 rules with our tag
        self._ip6tables_rules.extend([
            f"-p tcp --dport 443 -m set --match-set xray_knocked6 src "
            f"-j ACCEPT -m comment --comment {_PK_COMMENT_TAG}:ACCEPT-knocked6",
            f"-p tcp --dport 443 --syn -j DROP -m comment --comment "
            f"{_PK_COMMENT_TAG}:DROP-default6",
        ])
        self._ipset_exists["xray_knocked6"] = True

        _pk_remove()
        # ip6tables -L called
        list_v6 = [c for c in self._calls
                   if c[:3] == ["ip6tables", "-L", "INPUT"]]
        self.assertGreater(len(list_v6), 0)
        # ip6tables -D called 2 times (once per IPv6 rule)
        delete_v6 = [c for c in self._calls
                     if c[:3] == ["ip6tables", "-D", "INPUT"]]
        self.assertEqual(len(delete_v6), 2)
        for c in delete_v6:
            self.assertTrue(str(c[3]).isdigit(),
                            f"Expected numeric line number, got: {c}")
        # All IPv6 rules deleted
        self.assertEqual(len(self._ip6tables_rules), 0)
        # ipset xray_knocked6 destroyed
        self.assertFalse(self._ipset_exists["xray_knocked6"])

    def test_remove_destroys_both_ipsets(self):
        """Both xray_knocked (IPv4) and xray_knocked6 (IPv6) destroyed."""
        from chimera.modules.port_knocking import (
            _pk_remove, _PK_KNOCKED_SET, _PK_KNOCKED_SET_V6,
        )
        self._ipset_exists["xray_knocked"] = True
        self._ipset_exists["xray_knocked6"] = True
        _pk_remove()
        self.assertFalse(self._ipset_exists["xray_knocked"])
        self.assertFalse(self._ipset_exists["xray_knocked6"])
        destroy_calls = [c for c in self._calls
                         if c[:2] == ["ipset", "destroy"]]
        destroyed_names = [c[2] for c in destroy_calls]
        self.assertIn(_PK_KNOCKED_SET, destroyed_names)
        self.assertIn(_PK_KNOCKED_SET_V6, destroyed_names)

    def test_remove_restores_ufw_when_was_enabled(self):
        """Bug 3 fix: restore ufw allow <port>/tcp when was previously enabled."""
        from chimera.modules.port_knocking import (
            _pk_remove, _pk_state_save, _pk_default_state,
        )
        # Save state as enabled with ports
        state = _pk_default_state()
        state["enabled"] = True
        state["ports"] = [443, 9443]
        _pk_state_save(state)
        self._ipset_exists["xray_knocked"] = True

        _pk_remove()
        # ufw allow called for each port (with comment)
        ufw_allow = [c for c in self._calls
                     if c[:2] == ["ufw", "allow"]]
        self.assertEqual(len(ufw_allow), 2)
        for c in ufw_allow:
            # ufw allow <port>/tcp comment "chimera-vless VLESS REALITY :<port>"
            self.assertIn("comment", c)
            # The whole command joined should contain the comment string
            call_str = " ".join(c)
            self.assertIn("chimera-vless", call_str,
                          f"comment not found in {call_str}")
            self.assertIn("VLESS REALITY", call_str)

    def test_remove_does_not_restore_ufw_when_not_enabled(self):
        """Don't restore UFW if module was not enabled (fresh install case)."""
        from chimera.modules.port_knocking import (
            _pk_remove, _pk_default_state,
        )
        # state not enabled (default)
        _pk_remove()
        ufw_allow = [c for c in self._calls if c[:2] == ["ufw", "allow"]]
        self.assertEqual(len(ufw_allow), 0)

    def test_remove_no_rules_no_crash(self):
        """remove() безопасен когда правил нет."""
        from chimera.modules.port_knocking import _pk_remove
        # _iptables_rules empty, ipset doesn't exist
        ok = _pk_remove()
        self.assertTrue(ok)
        # iptables -L INPUT called (Bug 1 fix uses -L, not -S)
        list_calls = [c for c in self._calls
                      if c[:3] == ["iptables", "-L", "INPUT"]]
        self.assertEqual(len(list_calls), 1)
        # ip6tables -L INPUT also called
        list_v6 = [c for c in self._calls
                   if c[:3] == ["ip6tables", "-L", "INPUT"]]
        self.assertEqual(len(list_v6), 1)

    def test_remove_updates_state_enabled_false(self):
        from chimera.modules.port_knocking import (
            _pk_remove, _pk_state_save, _pk_state_load, _pk_default_state,
        )
        state = _pk_default_state()
        state["enabled"] = True
        state["installed_at"] = "2026-09-24T15:00:00Z"
        _pk_state_save(state)
        _pk_remove()
        loaded = _pk_state_load()
        self.assertFalse(loaded["enabled"])
        self.assertEqual(loaded["installed_at"], "")

    def test_remove_does_not_touch_clients_wl_ipset(self):
        """clients_wl_v4 и xray_manual_ban(6) — чужие ipsets, не flush/destroy."""
        from chimera.modules.port_knocking import _pk_remove
        self._ipset_exists["xray_knocked"] = True
        self._ipset_exists["xray_knocked6"] = True
        _pk_remove()
        # clients_wl_v4 and xray_manual_ban(6) still exist
        self.assertTrue(self._ipset_exists["clients_wl_v4"])
        self.assertTrue(self._ipset_exists["xray_manual_ban"])
        self.assertTrue(self._ipset_exists["xray_manual_ban6"])
        # no flush/destroy for clients_wl_v4 or xray_manual_ban(6)
        for call in self._calls:
            if call[:2] in (["ipset", "flush"], ["ipset", "destroy"]):
                self.assertNotIn("clients_wl_v4", call)
                self.assertNotIn("xray_manual_ban", call)

    def test_remove_does_not_destroy_autoban_ipset(self):
        """bug 1.1: xray_autoban — контейнер банов AutoBan (данные чужие),
        при снятии PK НЕ уничтожается (как clients_wl/xray_manual_ban);
        уничтожаются только PK-собственные xray_knocked(6) с TTL-данными."""
        from chimera.modules.port_knocking import (
            _pk_remove, _PK_AUTOBAN_SET,
        )
        self._ipset_exists["xray_knocked"] = True
        self._ipset_exists["xray_knocked6"] = True
        self._ipset_exists[_PK_AUTOBAN_SET] = True
        _pk_remove()
        # knocked-сеты уничтожены
        self.assertFalse(self._ipset_exists["xray_knocked"])
        self.assertFalse(self._ipset_exists["xray_knocked6"])
        # контейнер autoban жив
        self.assertTrue(self._ipset_exists.get(_PK_AUTOBAN_SET),
                        "xray_autoban не должен уничтожаться при remove")
        for call in self._calls:
            if call[:2] in (["ipset", "flush"], ["ipset", "destroy"]):
                self.assertNotIn(_PK_AUTOBAN_SET, call,
                                 "flush/destroy по xray_autoban запрещён")


# =============================================================================
#  9. IS_ACTIVE (iptables OR ip6tables)
# =============================================================================
class TestIsActive(_PortKnockingBase):

    def test_is_active_false_when_no_rules(self):
        from chimera.modules.port_knocking import _pk_is_active
        self.assertFalse(_pk_is_active())

    def test_is_active_true_when_iptables_rules_present(self):
        from chimera.modules.port_knocking import (
            _pk_is_active, _PK_COMMENT_TAG,
        )
        self._iptables_rules.append(
            f"-p tcp --dport 443 -j DROP -m comment --comment "
            f"{_PK_COMMENT_TAG}"
        )
        self.assertTrue(_pk_is_active())

    def test_is_active_true_when_ip6tables_rules_present(self):
        """IPv6 support: _pk_is_active checks ip6tables too."""
        from chimera.modules.port_knocking import (
            _pk_is_active, _PK_COMMENT_TAG,
        )
        self._ip6tables_rules.append(
            f"-p tcp --dport 443 -j DROP -m comment --comment "
            f"{_PK_COMMENT_TAG}:DROP-default6"
        )
        self.assertTrue(_pk_is_active())

    def test_is_active_checks_both_tables(self):
        """_pk_is_active should call both iptables -S and ip6tables -S."""
        from chimera.modules.port_knocking import _pk_is_active
        _pk_is_active()
        # Both tables queried via -S INPUT
        ipt_calls = [c for c in self._calls
                     if c[:3] == ["iptables", "-S", "INPUT"]]
        ip6t_calls = [c for c in self._calls
                      if c[:3] == ["ip6tables", "-S", "INPUT"]]
        self.assertEqual(len(ipt_calls), 1)
        self.assertEqual(len(ip6t_calls), 1)


# =============================================================================
#  10. STATUS
# =============================================================================
class TestStatus(_PortKnockingBase):

    def test_status_returns_string(self):
        from chimera.modules.port_knocking import _pk_status
        s = _pk_status()
        self.assertIsInstance(s, str)
        self.assertGreater(len(s), 0)

    def test_status_contains_key_fields(self):
        from chimera.modules.port_knocking import _pk_status
        s = _pk_status()
        self.assertIn("Port Knocking", s)
        self.assertIn("Ports:", s)
        self.assertIn("Knock:", s)
        self.assertIn("Whitelist TTL:", s)
        # IPv4 ipset
        self.assertIn("xray_knocked:", s)
        # IPv6 ipset (new)
        self.assertIn("xray_knocked6:", s)
        # default ports
        self.assertIn("443", s)

    def test_status_inactive_when_no_rules(self):
        from chimera.modules.port_knocking import _pk_status
        s = _pk_status()
        self.assertIn("inactive", s)

    def test_status_shows_both_rule_counts(self):
        """Status shows iptables=X, ip6tables=Y rule counts."""
        from chimera.modules.port_knocking import (
            _pk_status, _PK_COMMENT_TAG,
        )
        # Add rules to both tables
        self._iptables_rules.append(
            f"-p tcp --dport 443 -j DROP -m comment --comment {_PK_COMMENT_TAG}"
        )
        self._ip6tables_rules.append(
            f"-p tcp --dport 443 -j DROP -m comment --comment "
            f"{_PK_COMMENT_TAG}:v6"
        )
        s = _pk_status()
        self.assertIn("iptables=1", s)
        self.assertIn("ip6tables=1", s)

    def test_status_contains_guard_line(self):
        """bug 1.1: статус показывает интеграционный Guard-статус — какие
        блокировки реально дропаются выше knocked-ACCEPT."""
        from chimera.modules.port_knocking import _pk_status
        s = _pk_status()
        self.assertIn("Guard:", s)
        self.assertIn("xray_autoban=", s)
        # rkn-guard не установлен (сетов нет) — статус это показывает
        self.assertIn("нет", s)

    def test_status_guard_line_reflects_scanners_sets(self):
        """Guard-строка отражает живые сеты SCANNERS-BLOCK (rkn-guard вкл)."""
        from chimera.modules.port_knocking import _pk_status
        self._ipset_exists["SCANNERS-BLOCK-V4"] = True
        self._ipset_exists["SCANNERS-BLOCK-V6"] = True
        s = _pk_status()
        self.assertIn("Guard:", s)
        self.assertIn("SCANNERS-BLOCK v4/v6=вкл/вкл", s)


# =============================================================================
#  11. TEST KNOCK (mock socket + ipset) — IPv4 + IPv6
# =============================================================================
class TestTestKnock(_PortKnockingBase):

    def _mock_public_ips(self):
        """Patch _get_server_ipv4 and _get_server_ipv6 to return test IPs."""
        return [
            patch("chimera.modules.port_knocking._get_server_ipv4",
                  return_value="192.0.2.1"),
            patch("chimera.modules.port_knocking._get_server_ipv6",
                  return_value="2001:db8::1"),
        ]

    def test_test_knock_returns_dict_with_expected_fields(self):
        from chimera.modules.port_knocking import _pk_test_knock
        self._ipset_exists["xray_knocked"] = True
        self._ipset_list_lines["xray_knocked"] = (
            "Name: xray_knocked\nNumber of entries: 1\n"
            "192.0.2.1 timeout 3599\n"
        )
        patches = self._mock_public_ips()
        with patch("chimera.modules.port_knocking.socket.socket") as msock, \
             patches[0], patches[1]:
            msock.return_value.connect_ex.return_value = 0
            result = _pk_test_knock(443)
        self.assertIsInstance(result, dict)
        self.assertEqual(result["port"], 443)
        self.assertEqual(result["knock_count"], 3)
        self.assertIn("sent_syns", result)
        self.assertIn("in_xray_knocked", result)
        self.assertIn("success", result)
        self.assertIn("ipv6_available", result)
        self.assertIn("ipv6_sent_syns", result)
        self.assertIn("in_xray_knocked6", result)
        self.assertIn("ipv6_success", result)
        self.assertIn("ipv4_ip", result)
        self.assertIn("ipv6_ip", result)

    def test_test_knock_success_when_ip_in_set(self):
        from chimera.modules.port_knocking import _pk_test_knock
        self._ipset_exists["xray_knocked"] = True
        self._ipset_list_lines["xray_knocked"] = (
            "Name: xray_knocked\nNumber of entries: 1\n"
            "192.0.2.1 timeout 3599\n"
        )
        patches = self._mock_public_ips()
        with patch("chimera.modules.port_knocking.socket.socket") as msock, \
             patches[0], patches[1]:
            msock.return_value.connect_ex.return_value = 0
            result = _pk_test_knock(443)
        self.assertTrue(result["success"])
        self.assertTrue(result["in_xray_knocked"])

    def test_test_knock_fail_when_ip_not_in_set(self):
        from chimera.modules.port_knocking import _pk_test_knock
        self._ipset_exists["xray_knocked"] = True
        self._ipset_list_lines["xray_knocked"] = (
            "Name: xray_knocked\nNumber of entries: 0\n"
        )
        patches = self._mock_public_ips()
        with patch("chimera.modules.port_knocking.socket.socket") as msock, \
             patches[0], patches[1]:
            msock.return_value.connect_ex.return_value = 0
            result = _pk_test_knock(443)
        self.assertFalse(result["success"])
        self.assertFalse(result["in_xray_knocked"])

    def test_test_knock_clears_ip_before_test(self):
        """Перед тестом публичный IP должен быть удалён из ipset."""
        from chimera.modules.port_knocking import _pk_test_knock
        self._ipset_exists["xray_knocked"] = True
        self._ipset_exists["xray_knocked6"] = True
        patches = self._mock_public_ips()
        with patch("chimera.modules.port_knocking.socket.socket") as msock, \
             patches[0], patches[1]:
            msock.return_value.connect_ex.return_value = 0
            _pk_test_knock(443)
        del_calls = [c for c in self._calls if c[:2] == ["ipset", "del"]]
        self.assertGreaterEqual(len(del_calls), 1)
        # IPv4 public IP del
        self.assertTrue(any("192.0.2.1" in c for c in del_calls))
        # IPv6 public IP del when available
        if any("2001:db8::1" in c for c in del_calls):
            self.assertGreaterEqual(len(del_calls), 2)

    def test_test_knock_ipv6_path_runs_when_available(self):
        """When IPv6 available, IPv6 knock path is executed with public IP."""
        from chimera.modules.port_knocking import _pk_test_knock
        self._ipset_exists["xray_knocked6"] = True
        self._ipset_list_lines["xray_knocked6"] = (
            "Name: xray_knocked6\nNumber of entries: 1\n"
            "2001:db8::1 timeout 3599\n"
        )
        patches = self._mock_public_ips()
        with patch("chimera.modules.port_knocking.socket.socket") as msock, \
             patches[0], patches[1]:
            msock.return_value.connect_ex.return_value = 0
            result = _pk_test_knock(443)
        self.assertTrue(result["ipv6_available"])
        self.assertEqual(result["ipv6_sent_syns"], 3)
        self.assertTrue(result["in_xray_knocked6"])
        self.assertTrue(result["ipv6_success"])

    def test_test_knock_ipv6_skipped_when_unavailable(self):
        """When IPv6 socket fails (no AF_INET6), IPv6 path is skipped."""
        from chimera.modules.port_knocking import _pk_test_knock
        patches = self._mock_public_ips()
        with patch("chimera.modules.port_knocking.socket.socket") as msock, \
             patches[0], patches[1]:
            msock.return_value.connect_ex.return_value = 0
            with patch("chimera.modules.port_knocking._pk_ipv6_available",
                       return_value=False):
                result = _pk_test_knock(443)
        self.assertFalse(result["ipv6_available"])
        self.assertEqual(result["ipv6_sent_syns"], 0)
        self.assertFalse(result["in_xray_knocked6"])
        self.assertFalse(result["ipv6_success"])
        del_calls = [c for c in self._calls if c[:2] == ["ipset", "del"]]
        for c in del_calls:
            self.assertNotIn("2001:db8::1", c)


# =============================================================================
#  12a. GUARD-ИНТЕГРАЦИЯ (bug 1.1: rkn-guard/AutoBan выше knocked-ACCEPT)
# =============================================================================
class TestGuardIntegration(_PortKnockingBase):
    """pk_ensure_guard_rules — хук для поздней установки rkn-guard.

    Сценарий: PK установлен БЕЗ rkn-guard (scanners-правила пропущены —
    сетов не было) → rkn-guard ставит сеты → хук добавляет DROP над
    knocked-ACCEPT, без полного re-apply (без окна UFW).
    """

    def _pk_installed(self, scanners=False):
        """Устанавливает PK; при scanners=True сеты SCANNERS-BLOCK есть."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _PK_COMMENT_TAG,
        )
        if scanners:
            self._ipset_exists["SCANNERS-BLOCK-V4"] = True
            self._ipset_exists["SCANNERS-BLOCK-V6"] = True
        self.assertTrue(_pk_install(_pk_default_state()))
        self._calls.clear()

    def test_ensure_adds_scanners_rule_above_knocked_when_set_appears(self):
        """PK без rkn-guard → сеты появились → хук ставит DROP НАД
        knocked-ACCEPT (и ПОД wl) — канонический порядок из шапки."""
        from chimera.modules.port_knocking import (
            pk_ensure_guard_rules, _PK_COMMENT_TAG, _PK_SCANNERS_SET,
        )
        self._pk_installed(scanners=False)
        # rkn-guard «установился» после PK
        self._ipset_exists[_PK_SCANNERS_SET] = True
        self._ipset_exists["SCANNERS-BLOCK-V6"] = True
        added = pk_ensure_guard_rules()
        self.assertEqual(added, 2, "v4 + v6 scanners-правила")
        # порядок в живой цепочке: wl → SCANNERS-BLOCK → knocked
        pos = {}
        for idx, r in enumerate(self._iptables_rules):
            if _PK_COMMENT_TAG not in r:
                continue
            for name in ("clients_wl_v4", _PK_SCANNERS_SET, "xray_knocked"):
                if f"--match-set {name} src" in r and name not in pos:
                    pos[name] = idx
        self.assertIn(_PK_SCANNERS_SET, pos, "scanners-правило не вставлено")
        self.assertLess(pos["clients_wl_v4"], pos[_PK_SCANNERS_SET])
        self.assertLess(pos[_PK_SCANNERS_SET], pos["xray_knocked"])
        # persist после изменений (reboot: rules.v4 + ipset-boot.conf)
        self.assertTrue(any(c[0] == "iptables" and "-I" in c[:3]
                            and _PK_SCANNERS_SET in c
                            for c in self._calls))

    def test_ensure_noop_when_rule_already_present(self):
        """Идемпотентность: rkn-guard стоял ДО PK (правило уже в install) →
        повторный хук ничего не добавляет."""
        from chimera.modules.port_knocking import pk_ensure_guard_rules
        self._pk_installed(scanners=True)  # правило уже поставлено install'ом
        added = pk_ensure_guard_rules()
        self.assertEqual(added, 0)
        # повторно — тоже ничего
        self.assertEqual(pk_ensure_guard_rules(), 0)

    def test_ensure_noop_when_pk_inactive(self):
        """PK выключен → хук no-op (вызывается из rkn_guard при любом
        раскладе, не должен трогать чужой файрволл)."""
        from chimera.modules.port_knocking import (
            pk_ensure_guard_rules, _PK_SCANNERS_SET,
        )
        # PK не установлен: правил нет, state disabled
        self._ipset_exists[_PK_SCANNERS_SET] = True
        self.assertEqual(pk_ensure_guard_rules(), 0)
        # и включённый state без живых правил — тоже no-op (rules missing)
        from chimera.modules.port_knocking import (
            _pk_state_save, _pk_default_state,
        )
        st = _pk_default_state()
        st["enabled"] = True
        _pk_state_save(st)
        self.assertEqual(pk_ensure_guard_rules(), 0)

    def test_ensure_noop_when_set_missing(self):
        """Сета нет (rkn-guard не ставили/сняли) → правило не добавляется
        (iptables -I по отсутствующему сету = ошибка)."""
        from chimera.modules.port_knocking import pk_ensure_guard_rules
        self._pk_installed(scanners=False)
        self.assertEqual(pk_ensure_guard_rules(), 0)

    def test_ensure_v6_uses_knocked6_anchor(self):
        """IPv6: хук ищет якорь xray_knocked6 (не v4-имя!) и вставляет
        scanners6-правило над ним."""
        from chimera.modules.port_knocking import (
            pk_ensure_guard_rules, _PK_COMMENT_TAG, _PK_SCANNERS_SET_V6,
        )
        self._pk_installed(scanners=False)
        self._ipset_exists["SCANNERS-BLOCK-V4"] = True
        self._ipset_exists[_PK_SCANNERS_SET_V6] = True
        added = pk_ensure_guard_rules()
        self.assertEqual(added, 2)
        v6_sc = [r for r in self._ip6tables_rules
                 if _PK_COMMENT_TAG in r and _PK_SCANNERS_SET_V6 in r]
        self.assertEqual(len(v6_sc), 1)
        idx_sc = self._ip6tables_rules.index(v6_sc[0])
        idx_knocked6 = next(i for i, r in enumerate(self._ip6tables_rules)
                            if "xray_knocked6 src" in r)
        self.assertLess(idx_sc, idx_knocked6,
                        "scanners6-правило обязано стоять выше knocked6-ACCEPT")


class TestAutobanStateHint(_PortKnockingBase):
    """_pk_autoban_active — детектор для TUI-предупреждения (bug 1.1c):
    читает state-файл autoban напрямую, без побочных эффектов."""

    def test_false_when_no_state_file(self):
        from chimera.modules.port_knocking import _pk_autoban_active
        with patch("chimera.modules.autoban._XRAY_BAN_STATE",
                   self._tmpdir / "nonexistent.json"):
            self.assertFalse(_pk_autoban_active())

    def test_true_when_enabled(self):
        from chimera.modules.port_knocking import _pk_autoban_active
        ab = self._tmpdir / "autoban.json"
        ab.write_text(json.dumps({"enabled": True, "banned": {}}))
        with patch("chimera.modules.autoban._XRAY_BAN_STATE", ab):
            self.assertTrue(_pk_autoban_active())

    def test_true_when_banned_nonempty(self):
        from chimera.modules.port_knocking import _pk_autoban_active
        ab = self._tmpdir / "autoban.json"
        ab.write_text(json.dumps({"enabled": False,
                                  "banned": {"192.0.2.7": {}}}))
        with patch("chimera.modules.autoban._XRAY_BAN_STATE", ab):
            self.assertTrue(_pk_autoban_active())

    def test_false_when_disabled_and_empty(self):
        from chimera.modules.port_knocking import _pk_autoban_active
        ab = self._tmpdir / "autoban.json"
        ab.write_text(json.dumps({"enabled": False, "banned": {}}))
        with patch("chimera.modules.autoban._XRAY_BAN_STATE", ab):
            self.assertFalse(_pk_autoban_active())


# =============================================================================
#  12b. MENU WIRING — bug 2.1 (clients_wl в [PK], работает в Режиме A)
# =============================================================================
class TestMenuWiring(unittest.TestCase):
    """Меню и точки интеграции существуют (source-маркеры)."""

    def test_menu_function_exists(self):
        from chimera.modules.port_knocking import do_manage_port_knocking
        self.assertTrue(callable(do_manage_port_knocking))

    def test_all_public_functions_exist(self):
        """Все публичные функции из spec существуют."""
        import chimera.modules.port_knocking as pk
        for fn_name in ("do_manage_port_knocking", "_pk_state_load",
                        "_pk_state_save", "_pk_install", "_pk_remove",
                        "_pk_status", "_pk_is_active", "_pk_test_knock",
                        "_pk_build_iptables_rules",
                        "_pk_build_ip6tables_rules",
                        "_pk_build_ipset_create_cmd",
                        "_pk_build_ipset_create_cmd_v6",
                        "_pk_build_autoban_ipset_create_cmd",
                        "pk_ensure_guard_rules",
                        "_pk_recent_name", "_pk_recent_name_v6",
                        "_pk_validate"):
            self.assertTrue(callable(getattr(pk, fn_name, None)),
                            f"missing: {fn_name}")

    def test_constants_exist(self):
        """Ключевые константы определены (IPv4 + IPv6 + интеграционные)."""
        import chimera.modules.port_knocking as pk
        # IPv4
        self.assertEqual(pk._PK_KNOCKED_SET, "xray_knocked")
        self.assertEqual(pk._PK_MANUAL_BAN_SET, "xray_manual_ban")
        self.assertEqual(pk._PK_WL_SET, "clients_wl_v4")
        # IPv6 (new)
        self.assertEqual(pk._PK_KNOCKED_SET_V6, "xray_knocked6")
        self.assertEqual(pk._PK_MANUAL_BAN_SET_V6, "xray_manual_ban6")
        # Интеграционные (bug 1.1)
        self.assertEqual(pk._PK_AUTOBAN_SET, "xray_autoban")
        self.assertEqual(pk._PK_SCANNERS_SET, "SCANNERS-BLOCK-V4")
        self.assertEqual(pk._PK_SCANNERS_SET_V6, "SCANNERS-BLOCK-V6")
        # Shared
        self.assertEqual(pk._PK_COMMENT_TAG, "chimera-port-knocking")
        self.assertEqual(pk._DEFAULT_KNOCK_COUNT, 3)
        self.assertEqual(pk._DEFAULT_KNOCK_WINDOW_SEC, 10)
        self.assertEqual(pk._DEFAULT_WHITELIST_TTL_SEC, 3600)

    def test_menu_has_item_7_whitelist_wiring(self):
        """bug 2.1: в [PK] есть пункт [7] — управление clients_wl через
        user_ip_whitelist.do_manage_user_ip_whitelist (ленивый импорт —
        работает в Режиме A без ingress_geoip)."""
        from chimera.modules.port_knocking import do_manage_port_knocking
        import inspect
        src = inspect.getsource(do_manage_port_knocking)
        self.assertIn('"7"', src)
        self.assertIn("user_ip_whitelist", src)
        self.assertIn("do_manage_user_ip_whitelist", src)

    def test_menu_has_guard_warning_wiring(self):
        """bug 1.1c: меню показывает предупреждение о порядке блокировок
        при активном PK + rkn-guard/AutoBan."""
        from chimera.modules.port_knocking import do_manage_port_knocking
        import inspect
        src = inspect.getsource(do_manage_port_knocking)
        self.assertIn("_pk_autoban_active", src,
                      "меню должно детектить AutoBan для предупреждения")
        self.assertIn("Интеграция с блокировками", src)
        self.assertIn("SCANNERS-BLOCK", src)

    def test_menu_whitelist_vs_ipban_allowlist_documented(self):
        """bug 2.1: в меню/подменю отражена связь clients_wl (обход
        knocking) vs ipban allowlist [6] (исключения из банов)."""
        import chimera.modules.port_knocking as pk
        import inspect
        src_menu = inspect.getsource(pk.do_manage_port_knocking)
        self.assertIn("clients_wl", src_menu)
        # пункт называет white list и его назначение
        self.assertIn("Белый список клиентов", src_menu)

    def test_module_ast_parses(self):
        """Модуль — синтаксически валидный Python (ast.parse не падает)."""
        import ast
        src = (_PROJECT_ROOT / "chimera" / "modules" /
               "port_knocking.py").read_text()
        ast.parse(src)  # raises if invalid


class TestPkPersistSyncsIpsetBoot(unittest.TestCase):
    """_pk_persist — синхронизация ipset-boot.conf вместо legacy-файла (кейс №10).

    Legacy /etc/iptables/ipsets никто не читал при загрузке, а повторные
    аппенды дублировали create-строки. Теперь persist синхронизирует
    /etc/iptables/ipset-boot.conf (восстанавливается telemt-iptables
    первым ExecStart — до iptables-restore, иначе restore падает на
    --match-set по xray_knocked).
    """

    def test_sync_called_and_legacy_append_gone(self):
        from chimera.modules import port_knocking as pk
        import inspect
        with patch.object(pk, "_run"), \
             patch("chimera.modules.ipset_boot_sync.sync_ipset_boot_conf") as mock_sync:
            pk._pk_persist()
        mock_sync.assert_called_once()
        # из кода убран аппенд в legacy-файл
        src = inspect.getsource(pk._pk_persist)
        self.assertNotIn('"/etc/iptables/ipsets"', src)
        self.assertNotIn('"a")', src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
