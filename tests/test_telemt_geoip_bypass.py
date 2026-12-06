#!/usr/bin/env python3
"""
tests/test_telemt_geoip_bypass.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/telemt_geoip_bypass.py — GEOIP-обход SYN-лимита
(порт data/rules.sh из MTPROTO_FIX_By_MEKO).
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import telemt_geoip_bypass as gb


class TestValidateCcList(unittest.TestCase):

    def test_valid(self):
        self.assertIsNone(gb.validate_cc_list("RU,CN,IR,VN,CU,SO,NP,TM,OM,UA"))
        self.assertIsNone(gb.validate_cc_list("RU"))

    def test_lowercase_rejected(self):
        self.assertIsNotNone(gb.validate_cc_list("ru"))

    def test_three_letters(self):
        self.assertIsNotNone(gb.validate_cc_list("RUS"))

    def test_empty(self):
        self.assertIsNotNone(gb.validate_cc_list(""))
        self.assertIsNotNone(gb.validate_cc_list(","))


class TestValidateCfg(unittest.TestCase):

    def test_defaults(self):
        c = gb._validate_cfg({})
        self.assertEqual(c["cc_list"], gb.DEFAULT_CC_LIST)
        self.assertFalse(c["enabled"])
        self.assertEqual(c["port"], 0)

    def test_bad_cc_falls_back(self):
        c = gb._validate_cfg({"cc_list": "xx,ZZZ"})
        self.assertEqual(c["cc_list"], gb.DEFAULT_CC_LIST)

    def test_port_bounds(self):
        self.assertEqual(gb._validate_cfg({"port": 70000})["port"], 0)
        self.assertEqual(gb._validate_cfg({"port": "443"})["port"], 443)
        self.assertEqual(gb._validate_cfg({"port": "abc"})["port"], 0)

    def test_port_upper_zero(self):
        self.assertEqual(gb._validate_cfg({"port": -1})["port"], 0)


class TestCfgRoundTrip(unittest.TestCase):

    def test_save_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(gb, "GEOIP_CONFIG", Path(tmp) / "geoip.json"):
                gb._save_cfg({"enabled": True, "cc_list": "RU,CN", "port": 8443})
                c = gb._load_cfg()
                self.assertTrue(c["enabled"])
                self.assertEqual(c["cc_list"], "RU,CN")
                self.assertEqual(c["port"], 8443)

    def test_load_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(gb, "GEOIP_CONFIG", Path(tmp) / "nope.json"):
                c = gb._load_cfg()
                self.assertEqual(c, gb._validate_cfg({}))

    def test_load_garbage(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "g.json"
            p.write_text("{not json")
            with patch.object(gb, "GEOIP_CONFIG", p):
                self.assertEqual(gb._load_cfg(), gb._validate_cfg({}))


class TestTelemtPort(unittest.TestCase):

    def test_port_from_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "telemt.toml"
            p.write_text("[server]\nport = 8443\n")
            with patch.object(gb, "CONFIG_FILE", p):
                self.assertEqual(gb._telemt_port(), 8443)

    def test_no_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "telemt.toml"
            p.write_text("[server]\nother = 1\n")
            with patch.object(gb, "CONFIG_FILE", p):
                self.assertEqual(gb._telemt_port(), 0)

    def test_no_file(self):
        with patch.object(gb, "CONFIG_FILE", Path("/nonexistent/toml")):
            self.assertEqual(gb._telemt_port(), 0)

    def test_geoip_port_priority(self):
        # cfg.port > telemt.toml > 443
        self.assertEqual(gb.geoip_port({"port": 9443, "cc_list": "RU"}), 9443)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.toml"
            p.write_text("port = 4443\n")
            with patch.object(gb, "CONFIG_FILE", p):
                self.assertEqual(gb.geoip_port({"port": 0, "cc_list": "RU"}), 4443)
        with patch.object(gb, "CONFIG_FILE", Path("/nonexistent/t")):
            self.assertEqual(gb.geoip_port({"port": 0, "cc_list": "RU"}), 443)


class TestGeoipDetection(unittest.TestCase):

    def test_module_available_via_lsmod(self):
        with patch.object(gb, "_sh", return_value=gb._sh(["true"])) as m:
            # _sh(["sh","-c","lsmod | grep -q ..."]) — rc 0 → True
            with patch.object(gb.subprocess, "run") as run:
                run.return_value = gb.subprocess.CompletedProcess(
                    args=[], returncode=0, stdout="", stderr="")
                self.assertTrue(gb.geoip_module_available())

    def test_geoip_db_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(gb, "GEOIP_DB_DIR", Path(tmp)):
                self.assertFalse(gb.geoip_db_present())
                Path(tmp, "RU.iv4").write_bytes(b"\0" * 8)
                self.assertTrue(gb.geoip_db_present())

    def test_geoip_tool_in_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp) / "xt_geoip_dl"
            tool.write_text("#!/bin/sh\n")
            tool.chmod(0o755)
            # command -v в PATH нет → ищем в каталогах
            with patch.object(gb, "_GEOIP_TOOL_DIRS", (tmp,)), \
                 patch.object(gb, "_sh", return_value=gb.subprocess.CompletedProcess(
                     args=[], returncode=1, stdout="", stderr="")):
                self.assertEqual(gb._geoip_tool("xt_geoip_dl"), str(tool))

    def test_geoip_tool_not_found(self):
        with patch.object(gb, "_GEOIP_TOOL_DIRS", ("/nonexistent",)), \
             patch.object(gb, "_sh", return_value=gb.subprocess.CompletedProcess(
                 args=[], returncode=1, stdout="", stderr="")):
            self.assertIsNone(gb._geoip_tool("xt_geoip_dl"))


class TestRules(unittest.TestCase):

    def test_rule_present(self):
        with patch.object(gb, "_sh", return_value=gb.subprocess.CompletedProcess(
                args=[], returncode=0, stdout="", stderr="")):
            self.assertTrue(gb.geoip_rule_present(443, "RU,CN"))
        with patch.object(gb, "_sh", return_value=gb.subprocess.CompletedProcess(
                args=[], returncode=1, stdout="", stderr="")):
            self.assertFalse(gb.geoip_rule_present(443, "RU,CN"))

    def test_drop_rule_command_shape(self):
        cmds = []

        def fake_sh(cmd, **kw):
            cmds.append(cmd)
            return gb.subprocess.CompletedProcess(args=cmd, returncode=1,
                                                   stdout="", stderr="")

        with patch.object(gb, "_sh", side_effect=fake_sh):
            n = gb._drop_rule(8443, "RU,CN")
        self.assertEqual(n, 0)
        self.assertEqual(cmds[0][0], "iptables")
        self.assertEqual(cmds[0][1], "-D")
        self.assertIn("--src-cc", cmds[0])
        self.assertIn("8443", cmds[0])

    def test_drop_rule_removes_all(self):
        # rc 0 трижды, потом 1 → удалено 3
        seq = [gb.subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
               for _ in range(3)] + \
              [gb.subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="")]

        def fake_sh(cmd, **kw):
            return seq.pop(0)

        with patch.object(gb, "_sh", side_effect=fake_sh):
            self.assertEqual(gb._drop_rule(443, "RU"), 3)


class TestApplyRemove(unittest.TestCase):

    def _ok_sh(self, rc=0):
        return gb.subprocess.CompletedProcess(args=[], returncode=rc,
                                             stdout="", stderr="")

    def test_apply_full_flow(self):
        log = []
        state = {"deletable": 1}

        def fake_sh(cmd, **kw):
            log.append(cmd)
            # iptables/ip6tables -D удаляет правило, ПОКА оно есть;
            # когда правил больше нет — rc≠0. _drop_rule крутится «до
            # первого отказа»: мок, всегда возвращающий rc=0, зацикливает
            # его вечно (инцидент 06.12.2026: гейт-таймаут 240с на
            # test_apply_full_flow). Одна «удаляемая» копия на семейство
            # (v4 и v6 — раздельные счётчики).
            if len(cmd) > 1 and cmd[1] == "-D":
                fam = cmd[0]
                if state.setdefault(fam, 1) > 0:
                    state[fam] -= 1
                    return self._ok_sh()
                return self._ok_sh(rc=1)
            return self._ok_sh()

        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(gb, "GEOIP_CONFIG", Path(tmp) / "s.json"), \
                 patch.object(gb, "GEOIP_CRON", Path(tmp) / "cron.d" / "xt_geoip"), \
                 patch.object(gb, "_install_xtables_addons", return_value=True), \
                 patch.object(gb, "_build_geoip_db", return_value=True), \
                 patch.object(gb, "_sh", side_effect=fake_sh):
                ok, msg = gb.geoip_bypass_apply({"enabled": False,
                                                 "cc_list": "RU,CN",
                                                 "port": 8443})
        self.assertTrue(ok)
        self.assertIn("установлен", msg)
        insert_cmds = [c for c in log if c[:2] == ["iptables", "-I"]]
        self.assertTrue(any("8443" in c for c in insert_cmds))
        self.assertTrue(any("geoip" in c for c in insert_cmds))

    def test_apply_fails_without_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(gb, "GEOIP_CONFIG", Path(tmp) / "s.json"), \
                 patch.object(gb, "_install_xtables_addons", return_value=False):
                ok, msg = gb.geoip_bypass_apply({})
        self.assertFalse(ok)
        self.assertIn("xt_geoip", msg)

    def test_remove_flow(self):
        removed = []
        state = {"deletable": 1}

        def fake_sh(cmd, **kw):
            removed.append(cmd)
            # Как и в test_apply_full_flow: -D успешен, пока правило
            # есть (одна копия на семейство), дальше rc≠0 — иначе
            # _drop_rule крутится вечно на всегда-успешном моке.
            if len(cmd) > 1 and cmd[1] == "-D":
                fam = cmd[0]
                if state.setdefault(fam, 1) > 0:
                    state[fam] -= 1
                    return self._ok_sh()
                return self._ok_sh(rc=1)
            return self._ok_sh()

        with tempfile.TemporaryDirectory() as tmp:
            cron = Path(tmp) / "xt_geoip"
            cron.write_text("#!/bin/bash\n")
            with patch.object(gb, "GEOIP_CONFIG", Path(tmp) / "s.json"), \
                 patch.object(gb, "GEOIP_CRON", cron), \
                 patch.object(gb, "_sh", side_effect=fake_sh):
                ok, msg = gb.geoip_bypass_remove()
        self.assertTrue(ok)
        self.assertFalse(cron.exists())
        self.assertTrue(any(c[:2] == ["iptables", "-D"] for c in removed))

    def test_cron_body_contains_tools(self):
        self.assertIn("xt_geoip_dl", gb._CRON_BODY)
        self.assertIn("xt_geoip_build", gb._CRON_BODY)
        self.assertIn("/usr/libexec/xtables-addons", gb._CRON_BODY)

    def test_install_cron(self):
        with tempfile.TemporaryDirectory() as tmp:
            cron = Path(tmp) / "xt_geoip"
            with patch.object(gb, "GEOIP_CRON", cron):
                self.assertTrue(gb._install_cron())
            self.assertTrue(cron.exists())
            self.assertEqual(cron.stat().st_mode & 0o777, 0o755)


class TestStatusLine(unittest.TestCase):

    def test_disabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(gb, "GEOIP_CONFIG", Path(tmp) / "s.json"), \
                 patch.object(gb, "CONFIG_FILE", Path("/nonexistent/t")):
                self.assertIn("выключен", gb.geoip_status_line())

    def test_enabled_active_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(gb, "GEOIP_CONFIG", Path(tmp) / "s.json"), \
                 patch.object(gb, "CONFIG_FILE", Path("/nonexistent/t")), \
                 patch.object(gb, "geoip_rule_present", return_value=True):
                gb._save_cfg({"enabled": True, "cc_list": "RU", "port": 443})
                line = gb.geoip_status_line()
        self.assertIn("вкл", line)

    def test_enabled_no_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(gb, "GEOIP_CONFIG", Path(tmp) / "s.json"), \
                 patch.object(gb, "CONFIG_FILE", Path("/nonexistent/t")), \
                 patch.object(gb, "geoip_rule_present", return_value=False):
                gb._save_cfg({"enabled": True, "cc_list": "RU", "port": 443})
                self.assertIn("правила нет", gb.geoip_status_line())


if __name__ == "__main__":
    unittest.main(verbosity=2)
