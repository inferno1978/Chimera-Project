#!/usr/bin/env python3
"""
tests/test_geoip_block.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/geoip_block.py.

Три слоя (bugreport 17.12.2026 — внешний статический анализ):
  1. Чистые функции: _is_geoip_module_rule (маркер/легаси/чужие правила),
     _find_wide_terminal_index (catch-all/balancer-терминал, узкие правила,
     отсутствие терминала), _rule_has_geoip_ref.
  2. Генераторы правил: allowlist/blocklist — валидный для Xray-core ключ
     "source": ["geoip:cc"] (не sing-box'овский "geoip" и не "ip"),
     маркер comment="geoip_block", AWG → direct-local.
  3. Интеграция _geoip_apply_routing / _geoip_remove_all на tmp-конфиге:
     вставка ПЕРЕД catch-all (после системных/пользовательских правил),
     валидация кандидата ДО записи (провал → конфиг не тронут),
     полный откат текста при неподнятии Xray, идемпотентность
     (повторный apply не дублирует), выживание custom:/ru_subnets_ripe,
     удаление легаси-правил (ключ "geoip", безкомментарный block).
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import io
import json
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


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
    import types as _types
    fake_core = _types.ModuleType("chimera._core")
    fake_core.__dict__.update(g)
    sys.modules["chimera._core"] = fake_core


# Канонический системный блок правил (как генерирует xray_install.py)
_STATS_RULE = {"type": "field", "inboundTag": ["xray-stats-api"],
               "outboundTag": "xray-stats-api"}
_LOCALHOST_RULE = {"type": "field", "ip": ["127.0.0.1/32", "::1/128"],
                   "outboundTag": "direct"}
_BT_RULE = {"type": "field", "protocol": ["bittorrent"], "outboundTag": "BLOCK"}
_CATCHALL_RULE = {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
# Пользовательское правило менеджера routing_rules.py (маркер custom:)
_CUSTOM_RULE = {"type": "field", "domain": ["geosite:category-ads-all"],
                "outboundTag": "block", "comment": "custom:block-ads"}
# Правило модуля РФ-подсетей (маркер ru_subnets_ripe)
_RIPE_RULE = {"type": "field", "ip": ["203.0.113.0/24"], "outboundTag": "direct",
              "comment": "ru_subnets_ripe"}

_ALLOW_RULE = {"type": "field", "source": ["geoip:ru"], "outboundTag": "direct",
               "comment": "geoip_block"}
_ALLOW_AWG_RULE = {"type": "field", "source": ["geoip:ru"],
                   "outboundTag": "direct-local", "comment": "geoip_block"}
_BLOCKALL_RULE = {"type": "field", "source": ["0.0.0.0/0", "::/0"],
                  "outboundTag": "block", "comment": "geoip_block"}
_SCANNER_RULE = {"type": "field", "source": ["198.20.69.74/31"],
                 "outboundTag": "block", "comment": "geoip_block"}


# =============================================================================
#  1. ЧИСТЫЕ ФУНКЦИИ
# =============================================================================
class TestIsGeoipModuleRule(unittest.TestCase):
    """_is_geoip_module_rule — детектор правил модуля."""

    def setUp(self):
        _setup_core_in_sysmodules()
        from chimera.modules import geoip_block
        self.geo = geoip_block

    def test_marker_positive(self):
        self.assertTrue(self.geo._is_geoip_module_rule(_ALLOW_RULE))
        self.assertTrue(self.geo._is_geoip_module_rule(_ALLOW_AWG_RULE))
        self.assertTrue(self.geo._is_geoip_module_rule(_BLOCKALL_RULE))
        self.assertTrue(self.geo._is_geoip_module_rule(_SCANNER_RULE))

    def test_legacy_geoip_key_positive(self):
        # легаси-мусор старых версий: невалидный ключ "geoip" (Xray его
        # игнорирует → правило без условий → мёртвый сервис)
        self.assertTrue(self.geo._is_geoip_module_rule(
            {"type": "field", "geoip": ["ru"], "outboundTag": "direct"}))
        self.assertTrue(self.geo._is_geoip_module_rule(
            {"type": "field", "geoip": ["cn"], "outboundTag": "block"}))

    def test_legacy_bare_block_positive(self):
        # безкомментарный block (старые blocklist/сканеры/allowlist catch-all)
        self.assertTrue(self.geo._is_geoip_module_rule(
            {"type": "field", "ip": ["0.0.0.0/0", "::/0"],
             "outboundTag": "block"}))

    def test_user_custom_rule_negative(self):
        self.assertFalse(self.geo._is_geoip_module_rule(_CUSTOM_RULE))

    def test_other_modules_negative(self):
        self.assertFalse(self.geo._is_geoip_module_rule(_RIPE_RULE))
        self.assertFalse(self.geo._is_geoip_module_rule(_BT_RULE))

    def test_system_rules_negative(self):
        self.assertFalse(self.geo._is_geoip_module_rule(_STATS_RULE))
        self.assertFalse(self.geo._is_geoip_module_rule(_LOCALHOST_RULE))
        self.assertFalse(self.geo._is_geoip_module_rule(_CATCHALL_RULE))

    def test_not_a_dict_negative(self):
        self.assertFalse(self.geo._is_geoip_module_rule("block"))
        self.assertFalse(self.geo._is_geoip_module_rule(None))
        self.assertFalse(self.geo._is_geoip_module_rule(["block"]))


class TestFindWideTerminalIndex(unittest.TestCase):
    """_find_wide_terminal_index — позиция вставки правил модуля."""

    def setUp(self):
        _setup_core_in_sysmodules()
        from chimera.modules import geoip_block
        self.geo = geoip_block

    def test_catchall_last(self):
        rules = [_STATS_RULE, _LOCALHOST_RULE, _BT_RULE, _CATCHALL_RULE]
        self.assertEqual(self.geo._find_wide_terminal_index(rules), 3)

    def test_catchall_in_middle(self):
        rules = [_STATS_RULE, _CATCHALL_RULE, _LOCALHOST_RULE]
        self.assertEqual(self.geo._find_wide_terminal_index(rules), 1)

    def test_balancer_terminal(self):
        bal = {"type": "field", "network": "tcp,udp",
               "balancerTag": "chain-balancer"}
        rules = [_STATS_RULE, _LOCALHOST_RULE, bal]
        self.assertEqual(self.geo._find_wide_terminal_index(rules), 2)

    def test_narrow_network_rule_is_not_terminal(self):
        # network + ip — узкое правило, не терминал
        rules = [{"type": "field", "network": "tcp",
                  "ip": ["10.0.0.0/8"], "outboundTag": "direct"}]
        self.assertEqual(self.geo._find_wide_terminal_index(rules), 1)

    def test_no_terminal_appends(self):
        rules = [_STATS_RULE, _LOCALHOST_RULE]
        self.assertEqual(self.geo._find_wide_terminal_index(rules), 2)

    def test_inbound_tag_rule_is_not_terminal(self):
        rules = [_STATS_RULE]
        self.assertEqual(self.geo._find_wide_terminal_index(rules), 1)


class TestRuleHasGeoipRef(unittest.TestCase):
    """_rule_has_geoip_ref — нужна ли geoip.dat для правил."""

    def setUp(self):
        _setup_core_in_sysmodules()
        from chimera.modules import geoip_block
        self.geo = geoip_block

    def test_source_geoip_positive(self):
        self.assertTrue(self.geo._rule_has_geoip_ref([_ALLOW_RULE]))

    def test_plain_cidr_negative(self):
        self.assertFalse(self.geo._rule_has_geoip_ref([_SCANNER_RULE]))
        self.assertFalse(self.geo._rule_has_geoip_ref([_BLOCKALL_RULE]))

    def test_empty_negative(self):
        self.assertFalse(self.geo._rule_has_geoip_ref([]))


# =============================================================================
#  2. ГЕНЕРАТОРЫ ПРАВИЛ (валидный Xray-синтаксис + маркер)
# =============================================================================
class TestRuleBuilders(unittest.TestCase):
    """Генераторы: source-семантика, маркер, без sing-box'овского "geoip"."""

    def setUp(self):
        _setup_core_in_sysmodules()
        from chimera.modules import geoip_block
        self.geo = geoip_block
        self._captured = []
        core = MagicMock()
        core.info = core.success = (lambda *a, **k: None)
        core.warn = MagicMock()          # assert_not_called для SSH-страшилки
        core.AWG_EXIT_ENABLED = False
        self._core = core
        self._p_core = patch.object(self.geo, "_core_module",
                                     return_value=core)
        self._p_apply = patch.object(
            self.geo, "_geoip_apply_routing",
            side_effect=lambda rules: (self._captured.append(rules), True)[1])
        self._p_core.start()
        self._p_apply.start()
        self.addCleanup(self._p_core.stop)
        self.addCleanup(self._p_apply.stop)

    def test_allowlist_rule_shape(self):
        self.geo._geoip_set_allowlist(["RU", "KZ"])
        self.assertEqual(len(self._captured), 1)
        rules = self._captured[0]
        # 1) валидный ключ source (Xray-core), НЕ "geoip" (sing-box) и НЕ "ip"
        self.assertEqual(rules[0].get("source"), ["geoip:ru", "geoip:kz"])
        self.assertNotIn("geoip", rules[0])
        self.assertNotIn("ip", rules[0])
        # 2) allow → direct, всё остальное → block
        self.assertEqual(rules[0]["outboundTag"], "direct")
        self.assertEqual(rules[1]["source"], ["0.0.0.0/0", "::/0"])
        self.assertEqual(rules[1]["outboundTag"], "block")
        # 3) маркер модуля на обоих правилах
        for r in rules:
            self.assertEqual(r.get("comment"), "geoip_block")
        # 4) SSH-страшилки нет — SSH не проходит через Xray; предупреждение
        #    говорит о КЛИЕНТСКИХ подключениях
        all_warns = " ".join(str(c) for c in self._core.warn.call_args_list)
        self.assertNotIn("потеряете SSH", all_warns)
        self.assertIn("клиент", all_warns)

    def test_allowlist_awg_direct_local(self):
        self._core.AWG_EXIT_ENABLED = True
        self.geo._geoip_set_allowlist(["RU"])
        rules = self._captured[0]
        self.assertEqual(rules[0]["outboundTag"], "direct-local")

    def test_country_block_rule_shape(self):
        self.geo._geoip_add_country_block(["CN", "KP"])
        rules = self._captured[0]
        self.assertEqual(rules[0].get("source"), ["geoip:cn", "geoip:kp"])
        self.assertEqual(rules[0]["outboundTag"], "block")
        self.assertNotIn("geoip", rules[0])
        self.assertEqual(rules[0].get("comment"), "geoip_block")

    def test_scanner_block_rule_shape(self):
        self.geo._geoip_add_scanner_block()
        rules = self._captured[0]
        # source (IP источника), не "ip" (адрес назначения)
        self.assertIn("source", rules[0])
        self.assertNotIn("ip", rules[0])
        self.assertIn("198.20.69.74/31", rules[0]["source"])
        self.assertEqual(rules[0]["outboundTag"], "block")
        self.assertEqual(rules[0].get("comment"), "geoip_block")


# =============================================================================
#  3. ИНТЕГРАЦИЯ: apply / remove на tmp-конфиге
# =============================================================================
class _RunDispatcher:
    """Мок core._run: systemctl-вызовы по подстроке argv."""

    def __init__(self, active: bool = True):
        self.calls = []
        self.active = active

    def __call__(self, cmd, **kwargs):
        self.calls.append(list(cmd))
        r = MagicMock()
        if "is-active" in cmd:
            r.stdout = "active" if self.active else "failed"
        else:
            r.stdout = ""
        return r


class TestApplyRouting(unittest.TestCase):
    """_geoip_apply_routing: порядок правил, валидация, откат, идемпотентность."""

    def setUp(self):
        _setup_core_in_sysmodules()
        from chimera.modules import geoip_block
        self.geo = geoip_block
        self._tmp = Path(tempfile.mkdtemp())
        self._cfg = self._tmp / "config.json"
        self._orig_text = json.dumps({
            "outbounds": [{"protocol": "vless", "tag": "vless-in"}],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
                _STATS_RULE, _LOCALHOST_RULE, _CUSTOM_RULE, _RIPE_RULE,
                _CATCHALL_RULE,
            ]},
        }, indent=2, ensure_ascii=False)
        self._cfg.write_text(self._orig_text)
        self._dispatcher = _RunDispatcher(active=True)
        core = MagicMock()
        core.CONFIG_DIR = self._tmp
        core.XRAY_BIN = "/nonexistent/xray"       # валидация-функция не важна
        core._run = self._dispatcher
        core._nginx_restart_if_reality = lambda: None
        core._set_config_owner = lambda p: None
        core.info = core.success = core.warn = (lambda *a, **k: None)
        core.AWG_EXIT_ENABLED = False
        self._p_core = patch.object(self.geo, "_core_module",
                                    return_value=core)
        self._p_core.start()
        # фейковый split_tunnel (geo-файлы «доступны»)
        fake_st = types.ModuleType("chimera.modules.split_tunnel")
        fake_st._geo_files_available = lambda auto_copy=True: True
        self._saved_st = sys.modules.get("chimera.modules.split_tunnel")
        sys.modules["chimera.modules.split_tunnel"] = fake_st
        self._p_sleep = patch.object(self.geo.time, "sleep", lambda s: None)
        self._p_sleep.start()
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        self._p_core.stop()
        self._p_sleep.stop()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)
        if self._saved_st is not None:
            sys.modules["chimera.modules.split_tunnel"] = self._saved_st
        else:
            sys.modules.pop("chimera.modules.split_tunnel", None)

    def _read_cfg(self) -> dict:
        return json.loads(self._cfg.read_text())

    def test_success_inserts_before_catchall(self):
        with patch.object(self.geo, "_validate_candidate_xray",
                          return_value=(True, "")) as v:
            ok = self.geo._geoip_apply_routing([_ALLOW_RULE, _BLOCKALL_RULE])
        self.assertTrue(ok)
        v.assert_called_once()
        rules = self._read_cfg()["routing"]["rules"]
        self.assertEqual(rules, [
            _STATS_RULE, _LOCALHOST_RULE, _CUSTOM_RULE, _RIPE_RULE,
            _ALLOW_RULE, _BLOCKALL_RULE, _CATCHALL_RULE,
        ])
        # blackhole outbound добавлен
        tags = [ob.get("tag") for ob in self._read_cfg()["outbounds"]]
        self.assertIn("block", tags)

    def test_validation_rejected_config_untouched(self):
        with patch.object(self.geo, "_validate_candidate_xray",
                          return_value=(False, "this rule has no effective "
                                              "fields")):
            ok = self.geo._geoip_apply_routing([_ALLOW_RULE])
        self.assertFalse(ok)
        # конфиг не тронут — байт-в-байт
        self.assertEqual(self._cfg.read_text(), self._orig_text)
        # рестарт не выполнялся
        self.assertFalse(any("restart" in " ".join(c)
                             for c in self._dispatcher.calls))

    def test_rollback_on_dead_xray(self):
        self._dispatcher.active = False   # is-active → failed
        with patch.object(self.geo, "_validate_candidate_xray",
                          return_value=(True, "")):
            ok = self.geo._geoip_apply_routing([_ALLOW_RULE, _BLOCKALL_RULE])
        self.assertFalse(ok)
        # ПОЛНЫЙ откат: файл байт-в-байт исходный
        self.assertEqual(self._cfg.read_text(), self._orig_text)
        # рестарт был дважды (применение + после отката)
        restarts = [c for c in self._dispatcher.calls
                    if "restart" in " ".join(c)]
        self.assertEqual(len(restarts), 2)

    def test_idempotent_no_duplicates(self):
        with patch.object(self.geo, "_validate_candidate_xray",
                          return_value=(True, "")):
            self.assertTrue(self.geo._geoip_apply_routing(
                [_ALLOW_RULE, _BLOCKALL_RULE]))
            self.assertTrue(self.geo._geoip_apply_routing(
                [_ALLOW_RULE, _BLOCKALL_RULE]))
        rules = self._read_cfg()["routing"]["rules"]
        allow_rules = [r for r in rules if r.get("comment") == "geoip_block"]
        self.assertEqual(len(allow_rules), 2)   # без дублей

    def test_legacy_geoip_rules_replaced(self):
        # легаси-мусор старых версий в живом конфиге → чистится при apply
        cfg = self._read_cfg()
        cfg["routing"]["rules"].insert(0, {"type": "field", "geoip": ["ru"],
                                            "outboundTag": "direct"})
        cfg["routing"]["rules"].insert(0, {"type": "field", "geoip": ["cn"],
                                           "outboundTag": "block"})
        self._cfg.write_text(json.dumps(cfg, indent=2, ensure_ascii=False))
        with patch.object(self.geo, "_validate_candidate_xray",
                          return_value=(True, "")):
            self.assertTrue(self.geo._geoip_apply_routing([_SCANNER_RULE]))
        rules = self._read_cfg()["routing"]["rules"]
        self.assertFalse(any("geoip" in r for r in rules if r.get("geoip")))
        self.assertTrue(any(r.get("comment") == "geoip_block" for r in rules))
        # пользовательские/чужие правила выжили
        self.assertIn(_CUSTOM_RULE, rules)
        self.assertIn(_RIPE_RULE, rules)

    def test_geo_files_missing_aborts(self):
        sys.modules["chimera.modules.split_tunnel"]._geo_files_available = \
            lambda auto_copy=True: False
        try:
            ok = self.geo._geoip_apply_routing([_ALLOW_RULE])
        finally:
            sys.modules["chimera.modules.split_tunnel"]._geo_files_available = \
                lambda auto_copy=True: True
        self.assertFalse(ok)
        self.assertEqual(self._cfg.read_text(), self._orig_text)


class TestRemoveAll(unittest.TestCase):
    """_geoip_remove_all: маркер + легаси уходят, чужие выживают."""

    def setUp(self):
        _setup_core_in_sysmodules()
        from chimera.modules import geoip_block
        self.geo = geoip_block
        self._tmp = Path(tempfile.mkdtemp())
        self._cfg = self._tmp / "config.json"
        self._cfg.write_text(json.dumps({
            "outbounds": [
                {"protocol": "vless", "tag": "vless-in"},
                {"protocol": "blackhole", "tag": "block"},
            ],
            "routing": {"rules": [
                _STATS_RULE,
                # свежие правила модуля (маркер)
                _ALLOW_RULE, _BLOCKALL_RULE, _SCANNER_RULE,
                # легаси старых версий: ключ "geoip" + безкомментарный block
                {"type": "field", "geoip": ["ru"], "outboundTag": "direct"},
                {"type": "field", "ip": ["0.0.0.0/0", "::/0"],
                 "outboundTag": "block"},
                # чужие — обязаны выжить
                _CUSTOM_RULE, _RIPE_RULE, _BT_RULE, _CATCHALL_RULE,
            ]},
        }, indent=2, ensure_ascii=False))
        core = MagicMock()
        core.CONFIG_DIR = self._tmp
        core._run = _RunDispatcher(active=True)
        core._nginx_restart_if_reality = lambda: None
        core._set_config_owner = lambda p: None
        core.warn = core.success = core.info = (lambda *a, **k: None)
        self._p_core = patch.object(self.geo, "_core_module",
                                    return_value=core)
        self._p_sleep = patch.object(self.geo.time, "sleep", lambda s: None)
        self._p_core.start()
        self._p_sleep.start()
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        self._p_core.stop()
        self._p_sleep.stop()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_removes_module_rules_only(self):
        self.geo._geoip_remove_all()
        cfg = json.loads(self._cfg.read_text())
        rules = cfg["routing"]["rules"]
        self.assertEqual(rules, [_STATS_RULE, _CUSTOM_RULE, _RIPE_RULE,
                                 _BT_RULE, _CATCHALL_RULE])
        # blackhole outbound удалён
        tags = [ob.get("tag") for ob in cfg["outbounds"]]
        self.assertNotIn("block", tags)
        self.assertIn("vless-in", tags)


if __name__ == "__main__":
    unittest.main(verbosity=2)
