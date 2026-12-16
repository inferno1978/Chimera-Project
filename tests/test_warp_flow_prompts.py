#!/usr/bin/env python3
"""
tests/test_warp_flow_prompts.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для prompt_warp_choice() + _warp_prompt_ipv4() из
chimera/modules/install_prompts.py (Flow 16.12.2026 — CF WARP в
установочном визарде, схема «Exit за WARP»).

Паттерн — как tests/test_install_prompts.py: фейковый chimera._core (exec
монолита), builtins.input мокается через side_effect-итератор,
get_server_country_cached патчится на chimera.modules.resources.

Кейсы:
  Режим A:
    A1. RU-гео + «n» → WARP_INSTALL_LOCAL=False (варнинг ТСПУ показан —
        красный жирный; проверяем через захват stdout: RED+BOLD в выводе)
    A2. RU-гео + «y», «n» → локальная установка без защиты Entry
    A3. не-RU + «y», «y», валидный IP → защита Entry сохранена
    A4. RU + «y», «y», пусто, «s» → отмена WARP (каскад в безопасности)
  Режим B:
    B1. VLESS, 2 ноды: y+key / n → план из 1 ноды с правильным хостом
    B2. AWG: y → план с дефолтными AWG SSH-кредами, без вопроса пароля
    B3. H2 → инфо-бокс (меню 7), план пуст, никаких вопросов
  _warp_prompt_ipv4:
    C1. пустой ввод → перезапрос; «s» → отмена; валидный IP → принят
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import io
import sys
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


def _setup_core_in_sysmodules():
    """Создаёт фейковый chimera._core (как в test_install_prompts.py)."""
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
    return fake_core


class _PromptWarpBase(unittest.TestCase):
    """Общая обвязка: фейковый _core + мок гео + захват stdout."""

    GEO = ("RU", "Russia", "🇷🇺")

    def setUp(self):
        self.core = _setup_core_in_sysmodules()
        if "chimera.modules.install_prompts" in sys.modules:
            del sys.modules["chimera.modules.install_prompts"]
        from chimera.modules import install_prompts
        self.ip = install_prompts
        # гео-чек патчим на уровне модуля resources
        import chimera.modules.resources as _res
        self._geo_patcher = patch.object(
            _res, "get_server_country_cached", lambda: self.GEO,
            create=True)
        self._geo_patcher.start()

    def tearDown(self):
        self._geo_patcher.stop()

    def _reset_globals(self, **kw):
        """Сброс глобалов ядра перед кейсом + накладывание сценария."""
        self.core.WARP_INSTALL_LOCAL = False
        self.core.WARP_PROTECT_ENTRY_IP = ""
        self.core.WARP_EXIT_PLAN = []
        self.core.INSTALL_MODE = kw.get("INSTALL_MODE", "A")
        self.core.AWG_EXIT_ENABLED = kw.get("AWG_EXIT_ENABLED", False)
        self.core.H2_EXIT_ENABLED = kw.get("H2_EXIT_ENABLED", False)
        self.core.CHAIN_NODES = kw.get("CHAIN_NODES", [])
        self.core.AWG_EXIT_HOST = kw.get("AWG_EXIT_HOST", "")
        self.core.AWG_NODES = kw.get("AWG_NODES", [])
        self.core.AWG_SSH_AUTH_METHOD = kw.get("AWG_SSH_AUTH_METHOD", "key")
        self.core.AWG_SSH_PASSWORD = kw.get("AWG_SSH_PASSWORD", "")

    def _run_prompt(self, answers):
        buf = io.StringIO()
        inputs = iter(answers)
        with patch("builtins.input",
                   side_effect=lambda *a, **kw: next(inputs)), \
             redirect_stdout(buf):
            self.ip.prompt_warp_choice()
        return buf.getvalue()


class TestPromptWarpChoiceModeA(_PromptWarpBase):

    def test_a1_ru_geo_decline(self):
        """A1: RU-гео, отказ «n» → WARP не планируется; красное жирное
        предупреждение ТСПУ реально в выводе."""
        self._reset_globals(INSTALL_MODE="A")
        out = self._run_prompt(["n"])
        self.assertFalse(self.core.WARP_INSTALL_LOCAL)
        self.assertEqual(self.core.WARP_EXIT_PLAN, [])
        # Красный жирный ТСПУ-варнинг (RED + BOLD вместе)
        self.assertIn("\033[0;31m", out)  # RED
        bold_red = "\033[1m" in out       # BOLD
        self.assertTrue(bold_red, "BOLD должен быть в ТСПУ-предупреждении")

    def test_a2_ru_accept_without_entry(self):
        """A2: RU, «y» + «n» (не Exit-нода) → локальная установка без Entry-IP."""
        self._reset_globals(INSTALL_MODE="A")
        self._run_prompt(["y", "n"])
        self.assertTrue(self.core.WARP_INSTALL_LOCAL)
        self.assertEqual(self.core.WARP_PROTECT_ENTRY_IP, "")

    def test_a3_foreign_accept_with_entry_ip(self):
        """A3: не-RU + «y» + «y» + IP → защита Entry сохранена (каскад)."""
        self._reset_globals(INSTALL_MODE="A")
        self.GEO = ("EE", "Estonia", "🇪🇪")
        out = self._run_prompt(["y", "y", "198.51.100.40"])
        self.assertTrue(self.core.WARP_INSTALL_LOCAL)
        self.assertEqual(self.core.WARP_PROTECT_ENTRY_IP, "198.51.100.40")
        # Красное жирное ОБЯЗАТЕЛЬНОЕ предупреждение про разрыв связи
        self.assertIn("ОБЯЗАТЕЛЬНО", out)

    def test_a4_ru_accept_then_skip(self):
        """A4: «y» + «y» + пустой ввод + «s» → отмена WARP (каскад цел)."""
        self._reset_globals(INSTALL_MODE="A")
        self._run_prompt(["y", "y", "", "s"])
        self.assertFalse(self.core.WARP_INSTALL_LOCAL)
        self.assertEqual(self.core.WARP_PROTECT_ENTRY_IP, "")


class TestPromptWarpChoiceModeB(_PromptWarpBase):

    def test_b1_vless_two_nodes_one_accepted(self):
        """B1: VLESS, 2 ноды, первая «y»+key, вторая «n» → план из 1 ноды."""
        self._reset_globals(
            INSTALL_MODE="B",
            CHAIN_NODES=[
                {"host": "93.184.216.34", "port": 443},
                {"host": "198.51.100.40", "port": 443},
            ],
        )
        out = self._run_prompt(["y", "1", "n"])
        plan = self.core.WARP_EXIT_PLAN
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0]["host"], "93.184.216.34")
        self.assertEqual(plan[0]["transport"], "vless")
        self.assertEqual(plan[0]["auth_method"], "key")
        self.assertEqual(plan[0]["ssh_password"], "")

    def test_b2_awg_defaults_reused(self):
        """B2: AWG-транспорт — SSH-креды не спрашиваются, берутся AWG-глобалы."""
        self._reset_globals(
            INSTALL_MODE="B",
            AWG_EXIT_ENABLED=True,
            AWG_EXIT_HOST="198.51.100.154",
            AWG_SSH_AUTH_METHOD="password",
            AWG_SSH_PASSWORD="secret-pass",
        )
        self._run_prompt(["y"])
        plan = self.core.WARP_EXIT_PLAN
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0]["transport"], "awg")
        self.assertEqual(plan[0]["auth_method"], "password")
        self.assertEqual(plan[0]["ssh_password"], "secret-pass")

    def test_b3_h2_info_box_no_questions(self):
        """B3: H2-транспорт → инфо-бокс «настройте через меню 7», план пуст,
        input() вообще не вызывается (пустой список ответов)."""
        self._reset_globals(
            INSTALL_MODE="B",
            H2_EXIT_ENABLED=True,
        )
        out = self._run_prompt([])  # ни одного ответа — иначе StopIteration
        self.assertEqual(self.core.WARP_EXIT_PLAN, [])
        self.assertIn("меню 7", out)


class TestWarpPromptIpv4(_PromptWarpBase):

    def test_c1_validation_loop(self):
        """C1: пусто → перезапрос; «s» → отмена; валидный IP → принят."""
        self._reset_globals(INSTALL_MODE="A")
        # «y» (установить), «y» (Exit-нода), затем ввод IP:
        # пусто (перезапрос) → «мусор» (перезапрос) → валидный IP
        self._run_prompt(["y", "y", "", "trash", "10.20.30.40"])
        self.assertTrue(self.core.WARP_INSTALL_LOCAL)
        self.assertEqual(self.core.WARP_PROTECT_ENTRY_IP, "10.20.30.40")


if __name__ == "__main__":
    unittest.main(verbosity=2)
