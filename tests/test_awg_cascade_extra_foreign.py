#!/usr/bin/env python3
"""
tests/test_awg_cascade_extra_foreign.py
───────────────────────────────────────────────────────────────────────────────
Порт bivlked v6.6.0 (#440): EXTRA_FOREIGN_NETS каскада — адреса/сети
через зарубежный выход ВОПРЕКИ российскому списку.

Покрывает:
  1. awgs_cascade_extra_foreign_parse — нормализация: голый IP → /32,
     strict=False («хостовая» сеть → сетевая), v6 → None, префикс < 8 →
     None (гвард, как strict() апстрима), мусор/пусто → None
  2. load/save — ключ state, дубликат не размножается
  3. apply — ipset create/restore/swap + mark-правило -I ПЕРВЫМ; пустой
     список → дрен правила + destroy set; негодные записи — счёт bad
  4. LB-ветка _awgs_cascade_apply_iptables — правило снимается, set
     уничтожается, диспетчер ставится (LB владеет маршрутизацией)
  5. boot-скрипт _awgs_cascade_create_routing_script — блок 1.7 с
     литеральными add-строками; пустой список → destroy-блок; правило
     ставится -I PREROUTING 1 (выше прямого плеча)
  6. reapply — apply + перегенерация скрипта + restart юнита
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock, call

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from tests.test_awg_expires import _setup_core_in_sysmodules  # noqa: E402


def _mod():
    from chimera.modules import awg_cascade as m
    return m


class _TmpCascadeBase(unittest.TestCase):
    """База: state + cascade-пути во временный каталог."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="awg-ef-")
        tmp = Path(self._tmpdir.name)
        self._state_file = tmp / "state.json"
        self._cascade_dir = tmp / "cascade"
        self._cascade_dir.mkdir(parents=True, exist_ok=True)
        self._script = self._cascade_dir / "awg-routing.sh"
        self._core = MagicMock()

    def tearDown(self):
        self._tmpdir.cleanup()

    def _save(self, state: dict):
        from chimera.modules import awg_state
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            self.assertTrue(awg_state.awgs_state_save(state))

    def _cascade_patches(self):
        m = _mod()
        return [
            patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                  self._state_file),
            patch.object(m, "AWGS_CASCADE_DIR", self._cascade_dir),
            patch.object(m, "AWGS_ROUTING_SCRIPT", self._script),
            patch.object(m, "_core_module", return_value=self._core),
        ]


class TestParse(unittest.TestCase):
    """Нормализация записей (strict-семантика /8-гарда)."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_bare_ip_normalized_to_32(self):
        self.assertEqual(_mod().awgs_cascade_extra_foreign_parse("1.2.3.4"),
                         "1.2.3.4/32")

    def test_cidr_kept_and_host_bits_normalized(self):
        # strict=False: хостовые биты обнуляются (как наследование
        # маршрута) — «45.155.201.7/24» это сеть 45.155.201.0/24
        self.assertEqual(
            _mod().awgs_cascade_extra_foreign_parse("45.155.201.7/24"),
            "45.155.201.0/24")

    def test_prefix_below_8_rejected(self):
        # /7 и короче — как strict() апстрима: почти весь интернет
        self.assertIsNone(
            _mod().awgs_cascade_extra_foreign_parse("0.0.0.0/1"))
        self.assertIsNone(
            _mod().awgs_cascade_extra_foreign_parse("10.0.0.0/7"))

    def test_prefix_8_ok(self):
        self.assertEqual(
            _mod().awgs_cascade_extra_foreign_parse("10.0.0.0/8"),
            "10.0.0.0/8")

    def test_v6_rejected(self):
        self.assertIsNone(
            _mod().awgs_cascade_extra_foreign_parse("fd66:66::/48"))

    def test_garbage_and_empty(self):
        m = _mod()
        self.assertIsNone(m.awgs_cascade_extra_foreign_parse(""))
        self.assertIsNone(m.awgs_cascade_extra_foreign_parse("youtube.com"))
        self.assertIsNone(m.awgs_cascade_extra_foreign_parse(None))

    def test_whitespace_stripped(self):
        self.assertEqual(
            _mod().awgs_cascade_extra_foreign_parse("  1.2.3.4  "),
            "1.2.3.4/32")


class TestLoadSave(_TmpCascadeBase):
    """state-ключ списка."""

    def test_roundtrip(self):
        m = _mod()
        self._save({"installed": True,
                    "cascade_extra_foreign": ["1.2.3.4/32"]})
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            got = m.awgs_cascade_extra_foreign_load()
            self.assertEqual(got, ["1.2.3.4/32"])
            self.assertTrue(m.awgs_cascade_extra_foreign_save(["10.0.0.0/8"]))
            self.assertEqual(m.awgs_cascade_extra_foreign_load(),
                             ["10.0.0.0/8"])

    def test_missing_key_empty(self):
        m = _mod()
        self._save({"installed": True})
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            self.assertEqual(m.awgs_cascade_extra_foreign_load(), [])


class TestApply(_TmpCascadeBase):
    """apply: ipset-подмена + mark-правило; пустой список — чистка."""

    def _commands(self):
        out = []
        for c in self._core._run.call_args_list:
            argv = c.args[0] if c.args else []
            if isinstance(argv, (list, tuple)):
                out.append(" ".join(str(a) for a in argv))
            else:
                out.append(str(argv))
        return out

    def test_empty_list_drains_rule_and_destroys(self):
        m = _mod()
        self._save({"installed": True})
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch.object(m, "_core_module", return_value=self._core):
            ok, bad = m.awgs_cascade_extra_foreign_apply()
        self.assertTrue(ok)
        self.assertEqual(bad, 0)
        cmds = self._commands()
        self.assertTrue(any(f"ipset destroy {m.AWGS_EXTRA_FOREIGN_SET}"
                            in c for c in cmds))
        self.assertTrue(any("while iptables -t mangle -D PREROUTING"
                            in c for c in cmds))

    def test_nonempty_list_swap_and_first_rule(self):
        m = _mod()
        self._save({"installed": True,
                    "cascade_extra_foreign": ["1.2.3.4",
                                              "10.0.0.0/8",
                                              "bad-entry"]})
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch.object(m, "_core_module", return_value=self._core):
            ok, bad = m.awgs_cascade_extra_foreign_apply()
        self.assertTrue(ok)
        self.assertEqual(bad, 1)
        cmds = self._commands()
        # атомарная подмена набора
        self.assertTrue(any(f"ipset create {m.AWGS_EXTRA_FOREIGN_SET} "
                            "hash:net" in c for c in cmds))
        self.assertTrue(any(f"ipset swap {m.AWGS_EXTRA_FOREIGN_SET}_new"
                            in c for c in cmds))
        # правило вставляется (-I) с fwmark каскада
        self.assertTrue(any(" -I PREROUTING " in c
                            and m.AWGS_EXTRA_FOREIGN_SET in c
                            and str(m.AWGS_CASCADE_FWMARK) in c
                            for c in cmds))
        # в restore попадают валидные, НЕ попадает мусор
        restore_call = next(c for c in self._core._run.call_args_list
                            if c.args[0][:2] == ["ipset", "restore"])
        restored = restore_call.kwargs.get("input_text") or ""
        self.assertIn("add awg_extra_foreign_new 1.2.3.4/32", restored)
        self.assertIn("add awg_extra_foreign_new 10.0.0.0/8", restored)
        self.assertNotIn("bad-entry", restored)

    def test_duplicates_not_duplicated_in_set(self):
        m = _mod()
        self._save({"installed": True,
                    "cascade_extra_foreign": ["1.2.3.4", "1.2.3.4/32"]})
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch.object(m, "_core_module", return_value=self._core):
            ok, bad = m.awgs_cascade_extra_foreign_apply()
        self.assertEqual(bad, 0)
        restore_call = next(c for c in self._core._run.call_args_list
                            if c.args[0][:2] == ["ipset", "restore"])
        restored = restore_call.kwargs.get("input_text") or ""
        self.assertEqual(
            restored.count("add awg_extra_foreign_new 1.2.3.4/32"), 1)


class TestApplyIptablesLbBranch(_TmpCascadeBase):
    """LB-режим: правило extra_foreign снимается, LB владеет путями."""

    def test_lb_branch_drains_and_calls_dispatcher(self):
        m = _mod()
        self._save({"installed": True,
                    "cascade_extra_foreign": ["1.2.3.4/32"]})
        lb = MagicMock()
        drained = []
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch.object(m, "_core_module", return_value=self._core), \
                patch("chimera.modules.awg_cascade_lb.lb_is_on",
                      return_value=True), \
                patch.object(m, "awgs_cascade_extra_foreign_drain",
                             side_effect=lambda: drained.append(1)), \
                patch("chimera.modules.awg_cascade_lb.lb_dispatcher_install",
                      return_value=True) as disp:
            ok = m._awgs_cascade_apply_iptables("172.16.61.0/24")
        self.assertTrue(ok)
        self.assertEqual(len(drained), 1)
        disp.assert_called_once()
        cmds = []
        for c in self._core._run.call_args_list:
            argv = c.args[0] if c.args else []
            cmds.append(" ".join(str(a) for a in argv)
                        if isinstance(argv, (list, tuple)) else str(argv))
        self.assertTrue(any(
            f"ipset destroy {m.AWGS_EXTRA_FOREIGN_SET}" in c
            for c in cmds))


class TestBootScript(_TmpCascadeBase):
    """Блок 1.7 в awg-routing.sh (список литералом — как upstream)."""

    def _gen(self, entries):
        m = _mod()
        self._save({"installed": True, "cascade_role": "entry",
                    "cascade_subnet": "172.16.61.0/24",
                    "cascade_extra_foreign": entries})
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch.object(m, "AWGS_CASCADE_DIR", self._cascade_dir), \
                patch.object(m, "AWGS_ROUTING_SCRIPT", self._script), \
                patch.object(m, "AWGS_RU_ZONE_FALLBACK_FILE",
                             self._cascade_dir / "ru.zone.fallback"), \
                patch.object(m, "awgs_cascade_install_fallback_snapshot",
                             lambda: None), \
                patch("chimera.modules.awg_cascade_lb.lb_is_on",
                      return_value=False):
            m._awgs_cascade_create_routing_script("172.16.61.0/24")
        return self._script.read_text()

    def test_block_present_with_entries(self):
        text = self._gen(["1.2.3.4/32", "198.51.100.0/24"])
        self.assertIn("# 1.7 EXTRA_FOREIGN_NETS", text)
        self.assertIn(
            f"ipset create awg_extra_foreign hash:net", text)
        self.assertIn("ipset add awg_extra_foreign 1.2.3.4/32 -exist", text)
        self.assertIn(
            "ipset add awg_extra_foreign 198.51.100.0/24 -exist", text)
        # правило ПЕРВЫМ в PREROUTING (выше прямого плеча RU)
        self.assertIn("iptables -t mangle -I PREROUTING 1 -i awg0 "
                      "-m set --match-set awg_extra_foreign dst", text)
        # дрен перед вставкой — идемпотентность
        self.assertIn("while iptables -t mangle -D PREROUTING -i awg0 "
                      "-m set --match-set awg_extra_foreign", text)

    def test_empty_list_destroy_block(self):
        text = self._gen([])
        self.assertIn("список пуст — правило снято, set убран", text)
        self.assertIn("ipset destroy awg_extra_foreign 2>/dev/null", text)
        self.assertNotIn("-I PREROUTING 1 -i awg0 -m set "
                         "--match-set awg_extra_foreign", text)

    def test_invalid_entries_not_embedded(self):
        # негодные записи не вшиваются в скрипт (валятся на parse)
        text = self._gen(["1.2.3.4/32", "garbage"])
        self.assertIn("1.2.3.4/32", text)
        self.assertNotIn("garbage", text)


class TestReapply(_TmpCascadeBase):
    """reapply: apply + create_script + restart юнита (канон set_exit_all)."""

    def test_calls_apply_script_restart(self):
        m = _mod()
        self._save({"installed": True, "cascade_role": "entry",
                    "cascade_subnet": "172.16.61.0/24"})
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch.object(m, "_awgs_cascade_apply_iptables",
                             return_value=None) as apply_mock, \
                patch.object(m, "_awgs_cascade_create_routing_script",
                             return_value=None) as script_mock, \
                patch.object(m, "_core_module", return_value=self._core):
            ok = m.awgs_cascade_extra_foreign_reapply()
        self.assertTrue(ok)
        apply_mock.assert_called_once()
        script_mock.assert_called_once()
        cmds = []
        for c in self._core._run.call_args_list:
            argv = c.args[0] if c.args else []
            cmds.append(" ".join(str(a) for a in argv)
                        if isinstance(argv, (list, tuple)) else str(argv))
        self.assertTrue(any("restart awg-cascade-routing" in c
                            for c in cmds))

    def test_exit_role_refused(self):
        m = _mod()
        self._save({"installed": True, "cascade_role": "exit"})
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            self.assertFalse(m.awgs_cascade_extra_foreign_reapply())


class TestRuleForm(_TmpCascadeBase):
    """Единая форма правила для apply/скрипта/доков."""

    def test_rule_string(self):
        m = _mod()
        rule = m.awgs_cascade_extra_foreign_rule()
        self.assertIn(f"-m set --match-set {m.AWGS_EXTRA_FOREIGN_SET} dst",
                      rule)
        self.assertIn(f"--set-mark {m.AWGS_CASCADE_FWMARK}", rule)
        self.assertIn("-i awg0", rule)


if __name__ == "__main__":
    unittest.main(verbosity=2)
