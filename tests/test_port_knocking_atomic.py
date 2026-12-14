#!/usr/bin/env python3
"""
tests/test_port_knocking_atomic.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты ТРАНЗАКЦИОННОСТИ установки port knocking (инцидент 02.12.2026,
каскад RU(entry, xray:443) → NL(exit, xyloss.online:9443), причина B).

Установка была «наполовину»: сняли `ufw allow 443/tcp`, но iptables-правила
knocking (`-m recent`, ipset `xray_knocked`) НЕ применились → порт 443 закрыт
для всех. Фикс в репо: атомарная установка в chimera/modules/port_knocking.py —
проба применимости правил в цепочке-песочнице CHIMERA-PK-PROBE ДО снятия UFW
+ полный откат через _pk_remove() при падении любого шага ПОСЛЕ снятия UFW.

Покрывает:
  1. Probe fail (правила не применимы на системе) → ufw НЕ трогался
     (ни delete, ни allow), enabled=false, ipset'ы за собой снесены.
  2. Падение правила ПОСЛЕ снятия ufw (iptables -I INPUT … failed) →
     полный откат: `ufw allow` восстановлен, правила сняты, ipsets
     destroyed, enabled=false — финальное состояние согласовано.
  3. Happy path → ufw снят, правила применены (IPv4 + IPv6),
     enabled=true, проба в песочнице не оставила мусора в INPUT.
  4. Проба применимости сама по себе: -A в песочнице с rc!=0 →
     _pk_probe_rules возвращает (False, причина).

Все iptables/ip6tables/ipset/ufw — mock'd через _fake_run (копия
инфраструктуры tests/test_port_knocking.py + симуляция цепочки-песочницы
CHIMERA-PK-PROBE и точечный отказ правил). Реальных операций с файрволлом нет.
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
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


class _PortKnockingAtomicBase(unittest.TestCase):
    """База с патчингом state file, _run и _tg_notify_event.

    Копия _PortKnockingBase из tests/test_port_knocking.py, расширенная:
      • симуляция цепочки-песочницы CHIMERA-PK-PROBE (-N/-A/-F/-X);
      • self._probe_fail — отказ применения spec'а в песочнице (probe fail);
      • self._fail_substring — rc!=0 для команд INPUT, содержащих подстроку
        (падение правила ПОСЛЕ снятия UFW — откат).
    """

    # Зовётся ДО setUp-патчей — держим имя синхронно с модулем
    _PROBE_CHAIN = "CHIMERA-PK-PROBE"

    def setUp(self):
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state_file = self._tmpdir / "port_knocking.json"
        self._calls: list[list] = []
        self._iptables_rules: list[str] = []
        self._ip6tables_rules: list[str] = []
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
        self._ipset_list_lines = {
            "xray_knocked":   "Name: xray_knocked\nNumber of entries: 0\n",
            "xray_knocked6":  "Name: xray_knocked6\nNumber of entries: 0\n",
        }
        # Инъекции отказов (по умолчанию — всё успешно)
        self._probe_fail = False
        self._fail_substring: str | None = None
        # Симуляция цепочки-песочницы
        self._probe_created = {"iptables": False, "ip6tables": False}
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
        if table in ("iptables", "ip6tables"):
            if len(cmd) > 2 and str(cmd[2]) == self._PROBE_CHAIN:
                return self._fake_probe_cmd(cmd)
            rules = (self._iptables_rules if table == "iptables"
                     else self._ip6tables_rules)
            return self._fake_table_cmd(cmd, rules, table)
        if table == "ipset":
            return self._fake_ipset_cmd(cmd)
        if table == "ufw":
            return _cp(cmd, 0, "", "")
        return _cp(cmd, 0, "", "")

    def _fake_probe_cmd(self, cmd):
        """Симуляция цепочки-песочницы CHIMERA-PK-PROBE (-N/-A/-F/-X)."""
        table = cmd[0]
        op = cmd[1]
        if op == "-N":
            if self._probe_created.get(table):
                return _cp(cmd, 1, "", "Chain already exists")
            self._probe_created[table] = True
            return _cp(cmd, 0, "", "")
        if op == "-A":
            if self._probe_fail:
                # «xt_recent недоступен» — отказ применимости spec'а
                return _cp(cmd, 1, "",
                           "iptables: No chain/target/match by that name")
            return _cp(cmd, 0, "", "")
        if op in ("-F", "-X"):
            if op == "-X":
                self._probe_created[table] = False
            return _cp(cmd, 0, "", "")
        return _cp(cmd, 0, "", "")

    def _fake_table_cmd(self, cmd, rules, table):
        # -C INPUT <spec> — check if rule exists (substring)
        if cmd[1:3] == ["-C", "INPUT"]:
            spec_str = " ".join(str(c) for c in cmd[3:])
            for rule in rules:
                if spec_str in rule or rule in spec_str:
                    return _cp(cmd, 0, "", "")
            return _cp(cmd, 1, "", "rule not found")
        # -I INPUT <pos> <spec>
        if cmd[1:3] == ["-I", "INPUT"]:
            if self._fail_substring and self._fail_substring in " ".join(
                    str(c) for c in cmd):
                return _cp(cmd, 1, "",
                           "iptables: No chain/target/match by that name")
            rules.append(" ".join(str(c) for c in cmd[4:]))
            return _cp(cmd, 0, "", "")
        # -A INPUT <spec>
        if cmd[1:3] == ["-A", "INPUT"]:
            if self._fail_substring and self._fail_substring in " ".join(
                    str(c) for c in cmd):
                return _cp(cmd, 1, "",
                           "iptables: No chain/target/match by that name")
            rules.append(" ".join(str(c) for c in cmd[3:]))
            return _cp(cmd, 0, "", "")
        # -D INPUT <N>  (delete by line number)
        if cmd[1:3] == ["-D", "INPUT"]:
            if len(cmd) >= 4 and str(cmd[3]).isdigit():
                n = int(cmd[3])
                if 1 <= n <= len(rules):
                    rules.pop(n - 1)
                    return _cp(cmd, 0, "", "")
                return _cp(cmd, 1, "", "line number out of range")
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
        # -S INPUT
        if cmd[1:3] == ["-S", "INPUT"]:
            out = "\n".join("-A INPUT " + r for r in rules)
            if out:
                out += "\n"
            return _cp(cmd, 0, out, "")
        return _cp(cmd, 0, "", "")

    def _fake_ipset_cmd(self, cmd):
        if cmd[1] == "create":
            name = cmd[2] if len(cmd) > 2 else ""
            self._ipset_exists[name] = True
            return _cp(cmd, 0, "", "")
        if cmd[1] == "list":
            name = cmd[2] if len(cmd) > 2 else ""
            if not self._ipset_exists.get(name, False):
                return _cp(cmd, 1, "", "set does not exist")
            return _cp(cmd, 0, self._ipset_list_lines.get(
                name, f"Name: {name}\nNumber of entries: "
                f"{self._ipset_entries.get(name, 0)}\n"), "")
        if cmd[1] == "flush":
            name = cmd[2] if len(cmd) > 2 else ""
            if name in self._ipset_entries:
                self._ipset_entries[name] = 0
            return _cp(cmd, 0, "", "")
        if cmd[1] == "destroy":
            name = cmd[2] if len(cmd) > 2 else ""
            self._ipset_exists[name] = False
            return _cp(cmd, 0, "", "")
        if cmd[1] == "del":
            return _cp(cmd, 0, "", "")
        if cmd[1] == "test":
            return _cp(cmd, 1, "", "IP not in set")
        return _cp(cmd, 0, "", "")

    # ── Вспомогательные ───────────────────────────────────────────────────
    def _ufw_calls(self, *prefix):
        """Все ufw-вызовы (или с заданным префиксом)."""
        return [c for c in self._calls
                if c[0] == "ufw" and (not prefix or tuple(c[1:1+len(prefix)]) == prefix)]


# =============================================================================
#  ПРОБА ПРИМЕНИМОСТИ (probe в песочнице, инцидент 02.12.2026, причина B)
# =============================================================================
class TestProbeRules(_PortKnockingAtomicBase):

    def test_probe_ok_when_all_specs_apply(self):
        """Все spec'ы применимы → (True, '')."""
        from chimera.modules.port_knocking import (
            _pk_probe_rules, _pk_default_state,
        )
        ok, why = _pk_probe_rules(_pk_default_state())
        self.assertTrue(ok)
        self.assertEqual(why, "")
        # Песочница не оставлена ни в одной таблице: последний вызов по
        # каждой таблице — -X (cleanup), не -N/-A
        for table in ("iptables", "ip6tables"):
            probe_ops = [c[1] for c in self._calls
                         if c[0] == table and len(c) > 2
                         and str(c[2]) == self._PROBE_CHAIN]
            self.assertEqual(probe_ops[-1], "-X",
                             f"песочница {table} должна быть удалена (-X)")
        # INPUT не тронут пробой
        input_ops = [c[1] for c in self._calls
                     if c[0] in ("iptables", "ip6tables")
                     and len(c) > 1 and c[1] in ("-I", "-A", "-D")
                     and len(c) > 2 and str(c[2]) == "INPUT"]
        self.assertEqual(input_ops, [])

    def test_probe_fails_when_spec_rejected(self):
        """Отказ применения spec'а в песочнице → (False, причина)."""
        from chimera.modules.port_knocking import (
            _pk_probe_rules, _pk_default_state,
        )
        self._probe_fail = True
        ok, why = _pk_probe_rules(_pk_default_state())
        self.assertFalse(ok)
        self.assertIn("iptables", why)


# =============================================================================
#  ТРАНЗАКЦИОННЫЙ INSTALL (инцидент 02.12.2026, причина B)
# =============================================================================
class TestInstallAtomic(_PortKnockingAtomicBase):

    def test_probe_fail_ufw_untouched_state_disabled(self):
        """(a) Проба провалилась (правила не применимы) → отмена ДО снятия
        UFW: ufw НЕ трогали вообще, enabled=false, ipset'ы снесены."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _pk_state_load,
            _PK_KNOCKED_SET, _PK_KNOCKED_SET_V6,
        )
        self._probe_fail = True
        ok = _pk_install(_pk_default_state())
        self.assertFalse(ok, "probe fail → установка обязана провалиться")
        # UFW не трогали ВООБЩЕ (ни delete, ни allow)
        ufw_calls = [c for c in self._calls if c[0] == "ufw"]
        self.assertEqual(ufw_calls, [],
                         "при отказе пробы ufw не должен вызываться вовсе")
        # Наши правила не ставились в INPUT
        self.assertEqual(self._iptables_rules, [])
        self.assertEqual(self._ip6tables_rules, [])
        # ipset'ы за собой снесены
        self.assertFalse(self._ipset_exists[_PK_KNOCKED_SET])
        self.assertFalse(self._ipset_exists[_PK_KNOCKED_SET_V6])
        # state: не включён
        state = _pk_state_load()
        self.assertFalse(state["enabled"])

    def test_rule_fail_after_ufw_delete_full_rollback(self):
        """(b) Падение правила ПОСЛЕ снятия ufw → полный откат:
        ufw allow восстановлен (после delete), правила сняты, ipsets
        destroyed, enabled=false — состояние согласовано."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _pk_state_load,
            _PK_KNOCKED_SET, _PK_KNOCKED_SET_V6,
        )
        # Отказ только правила ACCEPT для xray_knocked (INSERT #3) —
        # падение СЕРЕДИНЫ установки: ufw уже снят, правило не ставится
        self._fail_substring = "--match-set xray_knocked src"
        ok = _pk_install(_pk_default_state())
        self.assertFalse(ok, "падение после снятия ufw → провал + откат")
        # ufw delete был...
        ufw_delete = [c for c in self._calls
                      if c[:3] == ["ufw", "delete", "allow"]]
        self.assertEqual(len(ufw_delete), 1)
        # ...и ufw allow ВОССТАНОВЛЕН после него
        ufw_allow = [c for c in self._calls
                     if c[:3] == ["ufw", "allow", "443/tcp"]]
        self.assertEqual(len(ufw_allow), 1,
                        "откат обязан вернуть ufw allow 443/tcp")
        i_del = self._calls.index(ufw_delete[0])
        i_allow = self._calls.index(ufw_allow[0])
        self.assertGreater(i_allow, i_del,
                           "ufw allow должен идти ПОСЛЕ ufw delete (откат)")
        # Наши правила из INPUT сняты
        self.assertEqual(self._iptables_rules, [],
                         "правила обязаны быть сняты откатом")
        self.assertEqual(self._ip6tables_rules, [])
        # ipset'ы destroyed
        self.assertFalse(self._ipset_exists[_PK_KNOCKED_SET])
        self.assertFalse(self._ipset_exists[_PK_KNOCKED_SET_V6])
        # state: enabled=false (не «включён без правил»)
        state = _pk_state_load()
        self.assertFalse(state["enabled"])
        self.assertEqual(state["installed_at"], "")

    def test_happy_path_ufw_deleted_rules_applied(self):
        """(c) Happy path → ufw снят, правила применены (IPv4+IPv6),
        enabled=true, отката не было (ufw allow НЕ вызывался)."""
        from chimera.modules.port_knocking import (
            _pk_install, _pk_default_state, _pk_state_load,
        )
        ok = _pk_install(_pk_default_state())
        self.assertTrue(ok)
        # ufw delete allow 443/tcp — ровно один раз
        ufw_delete = [c for c in self._calls
                      if c[:3] == ["ufw", "delete", "allow"]]
        self.assertEqual(len(ufw_delete), 1)
        # ufw allow НЕ вызывался — отката не было
        ufw_allow = [c for c in self._calls
                     if c[:3] == ["ufw", "allow", "443/tcp"]]
        self.assertEqual(ufw_allow, [])
        # Правила применены: IPv4 7 шт (4 INSERT-tier: ban+autoban+wl+
        # knocked, scanners пропущен; + 3 хвостовых INSERT), IPv6 5 шт
        # (ban6 + knocked6 + 3 хвостовых; scanners6 пропущен) — bug 1.1
        self.assertEqual(len(self._iptables_rules), 7)
        self.assertEqual(len(self._ip6tables_rules), 5)
        # state включён
        state = _pk_state_load()
        self.assertTrue(state["enabled"])
        self.assertNotEqual(state["installed_at"], "")


if __name__ == "__main__":
    unittest.main()
