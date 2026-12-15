#!/usr/bin/env python3
"""
tests/test_tg_bot.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/tg_bot.py.

Покрывает:
  1. _get_vless_link — генерация VLESS-ссылки (reality + xhttp, Mode B/AWG)
  2. tg_load / tg_save — JSON I/O
  3. _bot_load / _bot_save — JSON I/O
  4. _load_state — чтение state.json
  5. _generate_bot_script — smoke-тест валидности синтаксиса (ast.parse)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
    import types
    fake_core = types.ModuleType("chimera._core")
    fake_core.__dict__.update(g)
    sys.modules["chimera._core"] = fake_core


class TestGetVlessLink(unittest.TestCase):
    """_get_vless_link — генерация VLESS-ссылки."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state = self._tmpdir / "state.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch_state(self, state_dict):
        self._state.write_text(json.dumps(state_dict))
        return patch("chimera.modules.tg_bot._STATE_FILE", self._state)

    def test_reality_mode(self):
        from chimera.modules.tg_bot import _get_vless_link
        state = {
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
            "reality_dest": "dest.example.com:443",
            "fingerprint": "chrome",
            "xtls_flow": "xtls-rprx-vision",
        }
        with self._patch_state(state):
            link = _get_vless_link()
        self.assertTrue(link.startswith("vless://test-uuid@"))
        self.assertIn("vpn.example.com", link)
        self.assertIn("security=reality", link)
        self.assertIn("pbk=PUBKEY", link)
        self.assertIn("sid=abcd1234", link)
        self.assertIn("flow=xtls-rprx-vision", link)

    def test_reality_mode_b_awg_uses_reality_dest_sni(self):
        """Mode B + AWG: SNI берётся из reality_dest, а не domain."""
        from chimera.modules.tg_bot import _get_vless_link
        state = {
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "public_key": "PUBKEY",
            "short_id": "abcd",
            "reality_dest": "dest.example.com:443",
            "awg_exit_enabled": True,
            "install_mode": "B",
        }
        with self._patch_state(state):
            link = _get_vless_link()
        self.assertIn("sni=dest.example.com", link)

    def test_reality_mode_a_uses_domain_sni(self):
        """Mode A: SNI берётся из domain."""
        from chimera.modules.tg_bot import _get_vless_link
        state = {
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "public_key": "PUBKEY",
            "short_id": "abcd",
            "reality_dest": "dest.example.com:443",
            "install_mode": "A",
        }
        with self._patch_state(state):
            link = _get_vless_link()
        self.assertIn("sni=vpn.example.com", link)

    def test_xhttp_mode(self):
        from chimera.modules.tg_bot import _get_vless_link
        state = {
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "xhttp",
            "xhttp_path": "/xhttp",
            "xhttp_mode": "stream-up",
            "fingerprint": "chrome",
            "server_port": 443,
        }
        with self._patch_state(state):
            link = _get_vless_link()
        self.assertIn("type=xhttp", link)
        self.assertIn("security=tls", link)
        self.assertIn("path=/xhttp", link)

    def test_xhttp_reality_mode(self):
        """xHTTP + REALITY: type=xhttp + security=reality, path/mode, БЕЗ flow."""
        from chimera.modules.tg_bot import _get_vless_link
        state = {
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "xhttp_reality",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
            "xhttp_path": "/xhttp",
            "xhttp_mode": "stream-up",
            "fingerprint": "chrome",
            "server_port": 443,
        }
        with self._patch_state(state):
            link = _get_vless_link()
        self.assertTrue(link.startswith(
            "vless://test-uuid@vpn.example.com:443?"))
        self.assertIn("encryption=none", link)
        self.assertIn("security=reality", link)
        self.assertIn("sni=vpn.example.com", link)
        self.assertIn("fp=chrome", link)
        self.assertIn("pbk=PUBKEY", link)
        self.assertIn("sid=abcd1234", link)
        self.assertIn("type=xhttp", link)
        self.assertIn("path=/xhttp", link)
        self.assertIn("mode=stream-up", link)
        self.assertNotIn("flow=", link)

    def test_xhttp_reality_mode_b_awg_uses_reality_dest_sni(self):
        """xHTTP+REALITY наследует SNI-правило REALITY: Mode B + AWG → reality_dest."""
        from chimera.modules.tg_bot import _get_vless_link
        state = {
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "xhttp_reality",
            "public_key": "PUBKEY",
            "short_id": "abcd",
            "xhttp_path": "/xhttp",
            "reality_dest": "dest.example.com:443",
            "awg_exit_enabled": True,
            "install_mode": "B",
        }
        with self._patch_state(state):
            link = _get_vless_link()
        self.assertIn("sni=dest.example.com", link)
        self.assertNotIn("flow=", link)

    def test_returns_empty_when_no_domain(self):
        from chimera.modules.tg_bot import _get_vless_link
        state = {"uuid": "test-uuid"}
        with self._patch_state(state):
            self.assertEqual(_get_vless_link(), "")

    def test_returns_empty_when_no_uuid(self):
        from chimera.modules.tg_bot import _get_vless_link
        state = {"domain": "vpn.example.com"}
        with self._patch_state(state):
            self.assertEqual(_get_vless_link(), "")

    def test_reality_without_flow(self):
        """Без xtls_flow — параметр flow не добавляется."""
        from chimera.modules.tg_bot import _get_vless_link
        state = {
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "public_key": "PUBKEY",
            "short_id": "abcd",
            "reality_dest": "dest:443",
            "xtls_flow": "",
        }
        with self._patch_state(state):
            link = _get_vless_link()
        self.assertNotIn("flow=", link)

    def test_default_fingerprint_is_chrome(self):
        from chimera.modules.tg_bot import _get_vless_link
        state = {
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "public_key": "PUBKEY",
            "short_id": "abcd",
            "reality_dest": "dest:443",
        }
        with self._patch_state(state):
            link = _get_vless_link()
        self.assertIn("fp=chrome", link)


class TestTgLoadSave(unittest.TestCase):
    """tg_load / tg_save — JSON I/O."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._notif = self._tmpdir / "telegram.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch(self):
        return patch("chimera.modules.tg_bot._NOTIF_FILE", self._notif)

    def test_load_returns_empty_when_no_file(self):
        from chimera.modules.tg_bot import tg_load
        with self._patch():
            self.assertEqual(tg_load(), {})

    def test_save_then_load(self):
        from chimera.modules.tg_bot import tg_load, tg_save
        with self._patch():
            tg_save({"bot_token": "abc", "admin_id": "123"})
            loaded = tg_load()
        self.assertEqual(loaded["bot_token"], "abc")
        self.assertEqual(loaded["admin_id"], "123")

    def test_save_sets_chmod_600(self):
        import stat
        from chimera.modules.tg_bot import tg_save
        with self._patch():
            tg_save({"x": 1})
        mode = stat.S_IMODE(os.stat(self._notif).st_mode)
        self.assertEqual(mode, 0o600)


class TestTgSendProxy(unittest.TestCase):
    """tg_send / tg_send_code — поддержка необязательного proxy (curl -x)."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._notif = self._tmpdir / "telegram.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _write_cfg(self, proxy=None):
        cfg = {"token": "T", "chat_id": "C"}
        if proxy is not None:
            cfg["proxy"] = proxy
        self._notif.write_text(json.dumps(cfg), encoding="utf-8")

    def _patch(self):
        return patch("chimera.modules.tg_bot._NOTIF_FILE", self._notif)

    def test_proxy_adds_x_flag(self):
        from chimera.modules import tg_bot
        from unittest.mock import MagicMock
        self._write_cfg(proxy="http://127.0.0.1:25181")
        resp = MagicMock(stdout="200", returncode=0)
        with self._patch(), \
             patch.object(tg_bot, "_run", return_value=resp) as m:
            self.assertTrue(tg_bot.tg_send("msg", "T", "C"))
            cmd = m.call_args[0][0] if m.call_args else m.call_args[1]
            # cmd может прийти позиционно или через capture-kwargs
            flat = cmd if isinstance(cmd, list) else cmd.get("args", cmd)
            self.assertIn("-x", flat)
            self.assertEqual(flat[flat.index("-x") + 1],
                             "http://127.0.0.1:25181")

    def test_no_proxy_keeps_old_behavior(self):
        from chimera.modules import tg_bot
        from unittest.mock import MagicMock
        self._write_cfg()
        resp = MagicMock(stdout="200", returncode=0)
        with self._patch(), \
             patch.object(tg_bot, "_run", return_value=resp) as m:
            self.assertTrue(tg_bot.tg_send("msg", "T", "C"))
            cmd = m.call_args[0][0] if m.call_args else m.call_args[1]
            flat = cmd if isinstance(cmd, list) else cmd.get("args", cmd)
            self.assertNotIn("-x", flat)

    def test_send_code_returns_http_code(self):
        from chimera.modules import tg_bot
        from unittest.mock import MagicMock
        self._write_cfg()
        resp = MagicMock(stdout="401", returncode=0)
        with self._patch(), \
             patch.object(tg_bot, "_run", return_value=resp):
            self.assertEqual(tg_bot.tg_send_code("msg", "T", "C"), "401")

    def test_diag_msg_known_codes(self):
        from chimera.modules.tg_bot import tg_send_diag_msg
        self.assertIn("нет связи", tg_send_diag_msg("000"))
        self.assertIn("токен", tg_send_diag_msg("401"))
        self.assertIn("chat_id", tg_send_diag_msg("400"))
        self.assertIn("заблокирован", tg_send_diag_msg("403"))
        self.assertIn("flood", tg_send_diag_msg("429"))
        self.assertTrue(tg_send_diag_msg("500").startswith("HTTP 500"))

    def test_send_code_no_config(self):
        from chimera.modules import tg_bot
        with self._patch():   # файла нет
            self.assertEqual(tg_bot.tg_send_code("msg"), "no-config")


class TestBotLoadSave(unittest.TestCase):
    """_bot_load / _bot_save — JSON I/O."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._bot = self._tmpdir / "tg_bot.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch(self):
        return patch("chimera.modules.tg_bot._BOT_FILE", self._bot)

    def test_load_returns_empty_when_no_file(self):
        from chimera.modules.tg_bot import _bot_load
        with self._patch():
            self.assertEqual(_bot_load(), {})

    def test_save_then_load(self):
        from chimera.modules.tg_bot import _bot_load, _bot_save
        with self._patch():
            _bot_save({"users": {"alice": "uuid1"}})
            loaded = _bot_load()
        self.assertIn("alice", loaded["users"])


class TestLoadState(unittest.TestCase):
    """_load_state — чтение state.json."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state = self._tmpdir / "state.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch(self):
        return patch("chimera.modules.tg_bot._STATE_FILE", self._state)

    def test_returns_empty_when_no_file(self):
        from chimera.modules.tg_bot import _load_state
        with self._patch():
            self.assertEqual(_load_state(), {})

    def test_returns_state(self):
        from chimera.modules.tg_bot import _load_state
        self._state.write_text(json.dumps({"domain": "x.com"}))
        with self._patch():
            st = _load_state()
        self.assertEqual(st["domain"], "x.com")


class TestGenerateBotScriptSyntax(unittest.TestCase):
    """_generate_bot_script — smoke-тест валидности синтаксиса через ast.parse.

    Функция генерирует Python-скрипт через f-string с экранированием {{ }} для
    фигурных скобок вложенного кода. Ошибка экранирования (как в awg_cascade.py)
    приведёт к NameError или SyntaxError в сгенерированном коде — ast.parse
    ловит именно этот класс ошибок.
    """

    def setUp(self):
        _setup_core_in_sysmodules()

    def _bot_cfg(self, **overrides):
        base = {
            "token": "123456:ABC-DEF",
            "admin_id": "111111111",
            "allowed_users": [111111111, 222222222],
            "invite_tokens": {"abc123": {"created": "2026-01-01T00:00:00"}},
        }
        base.update(overrides)
        return base

    def _notif_cfg(self, **overrides):
        base = {"token": "", "chat_id": ""}
        base.update(overrides)
        return base

    def test_normal_values_produce_valid_syntax(self):
        """Обычные значения — ast.parse не должен поднимать SyntaxError."""
        import ast
        from chimera.modules.tg_bot import _generate_bot_script
        script = _generate_bot_script(self._bot_cfg(), self._notif_cfg())
        # Если экранирование сломано — ast.parse поднимает SyntaxError
        ast.parse(script)

    def test_empty_values_produce_valid_syntax(self):
        """Пустые/дефолтные значения — ast.parse не должен падать."""
        import ast
        from chimera.modules.tg_bot import _generate_bot_script
        cfg = self._bot_cfg(token="", admin_id="", allowed_users=[], invite_tokens={})
        script = _generate_bot_script(cfg, self._notif_cfg())
        ast.parse(script)

    def test_token_with_double_quotes_produces_valid_syntax(self):
        """Token с двойными кавычками — json.dumps корректно экранирует ".

        После фикса: token проходит через json.dumps(ensure_ascii=False),
        который добавляет внешние кавычки и экранирует внутренние как \\".
        ast.parse должен пройти БЕЗ исключения, а значение TOKEN в AST
        должно совпадать с исходным token (кавычка сохранена как часть строки).
        """
        import ast
        from chimera.modules.tg_bot import _generate_bot_script
        cfg = self._bot_cfg(token='abc"def')
        script = _generate_bot_script(cfg, self._notif_cfg())
        # ast.parse должен пройти без SyntaxError
        tree = ast.parse(script)
        # Проверяем что TOKEN содержит исходное значение с кавычкой
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "TOKEN":
                        self.assertIsInstance(node.value, ast.Constant)
                        self.assertEqual(node.value.value, 'abc"def')

    def test_token_with_backslash_produces_valid_syntax(self):
        r"""Token с обратным слэшем — json.dumps корректно экранирует \.

        После фикса: token проходит через json.dumps, который экранирует \ как \\.
        ast.parse проходит чисто, а значение TOKEN в AST соответствует исходному
        token с обратным слэшем как есть (без интерпретации как escape-последовательности).
        """
        import ast
        from chimera.modules.tg_bot import _generate_bot_script
        cfg = self._bot_cfg(token=r"abc\def")
        script = _generate_bot_script(cfg, self._notif_cfg())
        # ast.parse должен пройти без SyntaxError
        tree = ast.parse(script)
        # Проверяем что TOKEN содержит исходное значение с \
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "TOKEN":
                        self.assertIsInstance(node.value, ast.Constant)
                        self.assertEqual(node.value.value, r"abc\def")

    def test_token_with_newline_and_unicode_produces_valid_syntax(self):
        """Token с переносом строки и юникодом (эмодзи) — json.dumps корректно
        экранирует \\n как \\\\n и сохраняет emoji через ensure_ascii=False.

        ast.parse проходит чисто, а значение TOKEN в AST соответствует
        исходному token с переносом строки и эмодзи как есть.
        """
        import ast
        from chimera.modules.tg_bot import _generate_bot_script
        cfg = self._bot_cfg(token="abc\ndef🚀")
        script = _generate_bot_script(cfg, self._notif_cfg())
        # ast.parse должен пройти без SyntaxError
        tree = ast.parse(script)
        # Проверяем что TOKEN содержит исходное значение
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "TOKEN":
                        self.assertIsInstance(node.value, ast.Constant)
                        self.assertEqual(node.value.value, "abc\ndef🚀")

    def test_token_with_curly_braces_produces_valid_syntax(self):
        """Token с фигурными скобками — проверка что { } не ломают f-string.

        ВНИМАНИЕ: token с { или } вставляется в f-строку через {token} и Python
        интерпретирует это как подстановку значения переменной token (правильно).
        Но если экранирование {{ }} сломано — {def} внутри f-string может
        быть интерпретировано как подстановка переменной def → NameError при
        генерации. В текущей реализации {token} правильно подставляется и
        фигурные скобки в значении попадают в результат как литералы.

        Однако ast.parse НЕ падает на {def} в обычной строке "abc{def}ghi"
        — это валидный Python. Проблема возникнет только при выполнении
        скрипта (если {def} встретится внутри f-string сгенерированного кода).

        Тест фиксирует что генерация не падает и синтаксис результата валиден.
        """
        import ast
        from chimera.modules.tg_bot import _generate_bot_script
        cfg = self._bot_cfg(token="abc{def}ghi")
        script = _generate_bot_script(cfg, self._notif_cfg())
        # Проверяем что ast.parse проходит (синтаксис валиден)
        ast.parse(script)
        # Проверяем что token правильно подставлен как строковый литерал
        tree = ast.parse(script)
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "TOKEN":
                        self.assertIsInstance(node.value, ast.Constant)
                        self.assertEqual(node.value.value, "abc{def}ghi")

    def test_normal_values_have_token_admin_botfile_statef_as_strings(self):
        """Дополнительно: TOKEN/ADMIN_ID/BOT_FILE/STATE_F — строковые литералы.

        Через ast.walk находим присваивания и проверяем что значения —
        Constant/str, чтобы поймать случай, если экранирование сломает
        саму подстановку значения.
        """
        import ast
        from chimera.modules.tg_bot import _generate_bot_script
        cfg = self._bot_cfg(token="test_token", admin_id="12345")
        script = _generate_bot_script(cfg, self._notif_cfg())
        tree = ast.parse(script)

        # Собираем все присваивания на module level
        assignments = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assignments[target.id] = node.value

        # TOKEN = "..." — строковый литерал
        self.assertIn("TOKEN", assignments)
        token_val = assignments["TOKEN"]
        self.assertIsInstance(token_val, ast.Constant)
        self.assertIsInstance(token_val.value, str)
        self.assertEqual(token_val.value, "test_token")

        # ADMIN_ID = "..." — строковый литерал
        self.assertIn("ADMIN_ID", assignments)
        admin_val = assignments["ADMIN_ID"]
        self.assertIsInstance(admin_val, ast.Constant)
        self.assertIsInstance(admin_val.value, str)
        self.assertEqual(admin_val.value, "12345")

        # BOT_FILE = Path("...") — Call с строковым аргументом
        self.assertIn("BOT_FILE", assignments)
        bot_file_val = assignments["BOT_FILE"]
        self.assertIsInstance(bot_file_val, ast.Call)
        # первый аргумент — строковый литерал
        arg = bot_file_val.args[0]
        self.assertIsInstance(arg, ast.Constant)
        self.assertIsInstance(arg.value, str)

        # STATE_F = Path("...") — Call с строковым аргументом
        self.assertIn("STATE_F", assignments)
        state_f_val = assignments["STATE_F"]
        self.assertIsInstance(state_f_val, ast.Call)
        arg = state_f_val.args[0]
        self.assertIsInstance(arg, ast.Constant)
        self.assertIsInstance(arg.value, str)

    def test_generated_script_contains_handlers(self):
        """Сгенерированный скрипт содержит все handler-функции."""
        import ast
        from chimera.modules.tg_bot import _generate_bot_script
        script = _generate_bot_script(self._bot_cfg(), self._notif_cfg())
        tree = ast.parse(script)

        # Собираем все function definitions
        func_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                func_names.add(node.name)

        for handler in ("handle_start", "handle_config", "handle_status",
                        "handle_users", "handle_invite", "handle_broadcast",
                        "handle_help", "process_update", "main",
                        "get_vless_link", "_bot_load", "_bot_save",
                        "_state", "api", "send",
                        "handle_nodes", "handle_menu",
                        "_tcp_ping_ms", "_active_node_key"):
            with self.subTest(handler=handler):
                self.assertIn(handler, func_names)

    def test_generated_script_has_main_guard(self):
        """Сгенерированный скрипт имеет if __name__ == '__main__' guard."""
        import ast
        from chimera.modules.tg_bot import _generate_bot_script
        script = _generate_bot_script(self._bot_cfg(), self._notif_cfg())
        tree = ast.parse(script)

        # Ищем if __name__ == "__main__"
        found = False
        for node in ast.walk(tree):
            if isinstance(node, ast.If):
                test = node.test
                if isinstance(test, ast.Compare):
                    if (isinstance(test.left, ast.Name)
                            and test.left.id == "__name__"):
                        for comp in test.comparators:
                            if (isinstance(comp, ast.Constant)
                                    and comp.value == "__main__"):
                                found = True
        self.assertTrue(found, "if __name__ == '__main__' guard not found")


class TestGeneratedScriptVlessLink(unittest.TestCase):
    """get_vless_link В СГЕНЕРИРОВАННОМ inner-скрипте — поведенческий тест.

    ast.parse (TestGenerateBotScriptSyntax) ловит только ошибки экранирования
    {{ }}. Здесь скрипт реально исполняется через exec() (main-guard не
    срабатывает: __name__ внутри exec-неймспейса != "__main__"), подменяется
    STATE_F и проверяется КАНОНИЧЕСКИЙ формат ссылок всех трёх режимов.
    """

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state = self._tmpdir / "state.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _get_inner_link(self, state_dict):
        from chimera.modules.tg_bot import _generate_bot_script
        script = _generate_bot_script(
            {"token": "123456:ABC-DEF", "admin_id": "111111111",
             "allowed_users": [], "invite_tokens": {}},
            {"token": "", "chat_id": ""})
        ns = {}
        exec(compile(script, "inner_bot.py", "exec"), ns)
        self._state.write_text(json.dumps(state_dict))
        ns["STATE_F"] = self._state
        return ns["get_vless_link"]()

    def test_xhttp_reality_canonical_link(self):
        """xHTTP+REALITY: security=reality + type=xhttp + mode, БЕЗ flow."""
        link = self._get_inner_link({
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "xhttp_reality",
            "public_key": "PUBKEY",
            "short_id": "abcd",
            "xhttp_path": "/xhttp",
            "xhttp_mode": "stream-up",
            "fingerprint": "chrome",
            "server_port": 443,
        })
        self.assertTrue(link.startswith(
            "vless://test-uuid@vpn.example.com:443?"))
        self.assertIn("encryption=none", link)
        self.assertIn("security=reality", link)
        self.assertIn("pbk=PUBKEY", link)
        self.assertIn("sid=abcd", link)
        self.assertIn("type=xhttp", link)
        self.assertIn("path=/xhttp", link)
        self.assertIn("mode=stream-up", link)
        self.assertNotIn("flow=", link)
        self.assertIn("#VLESS-xHTTP-REALITY", link)

    def test_xhttp_reality_mode_b_awg_sni(self):
        """Mode B + AWG: SNI из reality_dest (правило REALITY унаследовано)."""
        link = self._get_inner_link({
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "xhttp_reality",
            "public_key": "PUBKEY",
            "short_id": "abcd",
            "xhttp_path": "/xhttp",
            "reality_dest": "dest.example.com:443",
            "awg_exit_enabled": True,
            "install_mode": "B",
        })
        self.assertIn("sni=dest.example.com", link)
        self.assertNotIn("flow=", link)

    def test_reality_regression(self):
        """Регрессия: классическая REALITY-ветка inner-скрипта не изменилась."""
        link = self._get_inner_link({
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "reality",
            "public_key": "PUBKEY",
            "short_id": "abcd",
            "xtls_flow": "xtls-rprx-vision",
        })
        self.assertIn("type=tcp", link)
        self.assertIn("security=reality", link)
        self.assertIn("flow=xtls-rprx-vision", link)
        self.assertIn("#VLESS-REALITY", link)


class TestGeneratedBotHardening(unittest.TestCase):
    """Харденинг сгенерированного админ-бота (инцидент 08.10.2026, RU-2).

    Мёртвый IPv6-маршрут убивал urllib-поллинг (Errno 101 Network is
    unreachable) — urllib, в отличие от curl, не умеет happy-eyeballs.
    Плюс mieru-прокси транзиентно рвёт отдельные запросы (~1 на 2-3 мин
    поллинга) — один разрыв не должен стоить потерянного сообщения.
    """

    def _script(self):
        from chimera.modules.tg_bot import _generate_bot_script
        cfg = {"token": "123456:ABC", "admin_id": "111",
               "allowed_users": [111], "invite_tokens": {}}
        notif = {"token": "123456:ABC", "chat_id": "111", "events": {}}
        return _generate_bot_script(cfg, notif)

    def test_ipv4_first_pinning_present(self):
        """В преамбуле сгенерированного скрипта — IPv4-first обёртка getaddrinfo."""
        script = self._script()
        self.assertIn("_gai_ipv4_first", script)
        self.assertIn("_socket.getaddrinfo = _gai_ipv4_first", script)

    def test_api_retries_present(self):
        """api() делает до 3 попыток с паузой 2с и логирует номер попытки."""
        script = self._script()
        self.assertIn("for _att in range(1, 4):", script)
        self.assertIn("time.sleep(2)", script)
        self.assertIn('f"API error {method} (попытка {_att}/3): {e}"', script)

    def test_api_proxy_support_present(self):
        """Прокси из telegram.json (фикс 004cccf, рефактор 13.10.2026).

        Было: urllib + ProxyHandler. Стало: http.client keep-alive,
        _api_connect() открывает HTTP CONNECT-туннель при новом
        соединении; proxy-ключ по-прежнему читается из telegram.json.
        Тест актуализирован под новую реализацию (маркер ProxyHandler
        исчез вместе с urllib — функционал сохранён).
        """
        script = self._script()
        self.assertIn('str(_pc.get("proxy") or "").strip()', script)
        self.assertIn("_api_connect", script)
        self.assertIn('conn.set_tunnel("api.telegram.org", 443)', script)

    def test_send_routes_via_api(self):
        """send() идёт через api() — наследует прокси и ретраи, не дублирует логику."""
        script = self._script()
        self.assertIn('def send(chat_id, text, parse_mode="HTML"):\n    api("sendMessage"', script)

    def test_hardened_script_still_compiles(self):
        import ast
        ast.parse(self._script())


class TestGeneratedNodeBoard(unittest.TestCase):
    """Статус-борд exit-нод (фичареквест 05.12.2026, ревизия 06.12.2026):
    /menu шлёт ТОЛЬКО клавиатуру — борд приходит по кнопке «🔗 Ноды»
    или /nodes; состав: ✅ up / 🚫 down, TCP-ping мс, 👑 у активной
    ноды — лидера по трафику из наблюдателей каскада (не протухший
    SmartBalancer active_node_idx: с переходом на нативный
    chain-balancer Xray индекс не обновляется)."""

    def _script(self):
        from chimera.modules.tg_bot import _generate_bot_script
        cfg = {"token": "123456:ABC", "admin_id": "111",
               "allowed_users": [111], "invite_tokens": {}}
        notif = {"token": "123456:ABC", "chat_id": "111", "events": {}}
        return _generate_bot_script(cfg, notif)

    def test_board_helpers_present(self):
        """_tcp_ping_ms (TCP-connect timing) и _active_node_key (корона
        по лидеру трафика) присутствуют в сгенерированном скрипте."""
        script = self._script()
        self.assertIn("def _tcp_ping_ms(", script)
        self.assertIn("def _active_node_key(", script)
        self.assertIn("create_connection", script)
        # Источники активности: наблюдатели трафика каскада + фолбэк SB
        self.assertIn("exit_traffic_watcher.json", script)
        self.assertIn("exit_switch_watcher.json", script)
        self.assertIn("smart_balancer.json", script)
        self.assertIn("last_traffic_ts", script)
        # Данных нет → короны нет, но борд честно об этом пишет
        self.assertIn("Активная нода не определена", script)

    def test_board_icons_present(self):
        """Иконки канона борта: ✅ up, 🚫 down, 👑 активная (и легенда)."""
        script = self._script()
        self.assertIn("✅", script)
        self.assertIn("🚫", script)
        self.assertIn("👑", script)
        self.assertIn("✅ up · 🚫 down · 👑 активная", script)

    def test_menu_keyboard_only(self):
        """handle_menu шлёт ТОЛЬКО клавиатуру: /menu не вызывает
        handle_nodes (репорт 06.12.2026: борд при /menu приходил
        дважды — сразу с меню И по кнопке «Ноды»; теперь только
        по кнопке /nodes)."""
        import ast
        tree = ast.parse(self._script())
        menu_fn = nodes_fn = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                if node.name == "handle_menu":
                    menu_fn = node
                elif node.name == "handle_nodes":
                    nodes_fn = node
        self.assertIsNotNone(menu_fn, "handle_menu не найден")
        self.assertIsNotNone(nodes_fn, "handle_nodes не найден")
        called = any(
            isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
            and n.func.id == "handle_nodes"
            for n in ast.walk(menu_fn)
        )
        self.assertFalse(
            called,
            "/menu вызывает handle_nodes — борд приходит вместе с меню "
            "(репорт 06.12.2026: должно быть только по кнопке)")
        # ...и handle_menu шлёт только sendMessage с клавиатурой
        api_calls = [n for n in ast.walk(menu_fn)
                     if isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Name)
                     and n.func.id == "api"]
        self.assertEqual(len(api_calls), 1,
                         "handle_menu должен делать ровно один api-вызов "
                         "(клавиатура), без второго сообщения")

    def test_nodes_button_wiring(self):
        """Кнопка «🔗 Ноды» из /menu и команда /nodes ведут на борд:
        dispatch обоих путей вызывает handle_nodes."""
        import ast
        tree = ast.parse(self._script())
        calls = [
            n for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Name)
            and n.func.id == "handle_nodes"
        ]
        # как минимум: dispatch текстовых команд + dispatch callback-кнопок
        self.assertGreaterEqual(
            len(calls), 2,
            f"ожидалось ≥2 вызова handle_nodes (команда /nodes + кнопка), "
            f"найдено {len(calls)}")

    def test_board_ping_parallel(self):
        """Замер пинга параллелен (ThreadPoolExecutor.map) — 5 нод × 3с
        таймаута последовательно = 15с ожидания, борд должен приходить
        за ~3с."""
        script = self._script()
        self.assertIn("ThreadPoolExecutor", script)
        # handle_nodes сам мапит пул (не только /status-агрегатор)
        import re
        m = re.search(r"def handle_nodes.*?def handle_probe", script, re.S)
        self.assertIsNotNone(m, "handle_nodes не найден в сгенерированном")
        self.assertIn("ThreadPoolExecutor", m.group(0))

    def test_board_still_compiles(self):
        """Борд не ломает синтаксис сгенерированного скрипта."""
        import ast
        ast.parse(self._script())


class TestDeployHelperScripts(unittest.TestCase):
    """Модульный _deploy_helper_scripts (инцидент 15.12.2026).

    chimera-remote-cmd.py / chimera-remote-status.py нужны ботам в
    /usr/local/bin, но раньше их не деплоил НИКТО — все каскадные
    секции админ-бота сыпали «[Errno 2] No such file or directory».
    """

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._dst = self._tmpdir / "bin"
        self._dst.mkdir()

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _deploy(self, src_roots=None):
        from chimera.modules.tg_bot import _deploy_helper_scripts
        if src_roots is None:
            src_roots = [_PROJECT_ROOT]
        return _deploy_helper_scripts(dst_root=self._dst, src_roots=src_roots)

    def test_deploys_both_scripts_from_repo_tree(self):
        """Оба helper'а копируются из scripts/ проекта с правами 0o755."""
        status = self._deploy()
        self.assertEqual(status["chimera-remote-cmd.py"], "deployed")
        self.assertEqual(status["chimera-remote-status.py"], "deployed")
        for name in ("chimera-remote-cmd.py", "chimera-remote-status.py"):
            dst = self._dst / name
            self.assertTrue(dst.is_file(), f"{name} не задеплоен")
            src = _PROJECT_ROOT / "scripts" / name
            self.assertEqual(dst.read_bytes(), src.read_bytes(),
                             f"{name}: содержимое отличается от источника")
            self.assertEqual(dst.stat().st_mode & 0o111, 0o111,
                             f"{name}: нет исполняемого бита")

    def test_idempotent_kept_and_mtime_untouched(self):
        """Повторный деплой — «kept», файл не переписывается (mtime тот же)."""
        self._deploy()
        before = (self._dst / "chimera-remote-cmd.py").stat().st_mtime_ns
        status = self._deploy()
        self.assertEqual(status["chimera-remote-cmd.py"], "kept")
        self.assertEqual(status["chimera-remote-status.py"], "kept")
        after = (self._dst / "chimera-remote-cmd.py").stat().st_mtime_ns
        self.assertEqual(before, after, "идемпотентный деплой переписал файл")

    def test_stale_copy_replaced(self):
        """Отличающееся содержимое в /usr/local/bin — заменяется на источник."""
        stale = self._dst / "chimera-remote-cmd.py"
        stale.write_bytes(b"#!/usr/bin/env python3\n# stale old version\n")
        status = self._deploy()
        self.assertEqual(status["chimera-remote-cmd.py"], "deployed")
        src = _PROJECT_ROOT / "scripts" / "chimera-remote-cmd.py"
        self.assertEqual(stale.read_bytes(), src.read_bytes())

    def test_missing_source_reports_and_skips(self):
        """Источника нет — «missing-source», файлы не создаются, исключений нет."""
        empty_root = self._tmpdir / "empty-install"
        empty_root.mkdir()
        status = self._deploy(src_roots=[empty_root])
        self.assertEqual(status["chimera-remote-cmd.py"], "missing-source")
        self.assertEqual(status["chimera-remote-status.py"], "missing-source")
        self.assertFalse((self._dst / "chimera-remote-cmd.py").exists())

    def test_install_and_regenerate_call_deploy(self):
        """Source-scan контракт: установка и перегенерация ОБЕИХ ботов
        вызывают _deploy_helper_scripts (упущение любой — регресс к Errno 2)."""
        import ast as _ast

        def _fn_src(path, fn_name):
            tree = _ast.parse(Path(path).read_text())
            for node in _ast.walk(tree):
                if isinstance(node, _ast.FunctionDef) and node.name == fn_name:
                    return node
            return None

        tg_bot = _PROJECT_ROOT / "chimera" / "modules" / "tg_bot.py"
        tg_client = _PROJECT_ROOT / "chimera" / "modules" / "tg_client_bot.py"
        for path, fns in (
            (tg_bot, ("_install_bot_service", "_regenerate_bot")),
            (tg_client, ("install_client_bot_service", "regenerate_client_bot")),
        ):
            for fn_name in fns:
                node = _fn_src(path, fn_name)
                self.assertIsNotNone(node, f"{fn_name} не найден в {path.name}")
                called = any(
                    isinstance(n, _ast.Call) and isinstance(n.func, _ast.Name)
                    and n.func.id == "_deploy_helper_scripts"
                    for n in _ast.walk(node)
                )
                self.assertTrue(
                    called,
                    f"{path.name}:{fn_name} не вызывает _deploy_helper_scripts — "
                    "каскадные команды бота снова лягут с Errno 2 "
                    "(инцидент 15.12.2026)")


class TestGeneratedScriptSelfHeal(unittest.TestCase):
    """Self-heal helper'ов В СГЕНЕРИРОВАННОМ inner-скрипте (инцидент
    15.12.2026): восстановление chimera-remote-cmd.py локально, автодеплой
    на peer через SSH и внятные ошибки вместо сырого Errno 2.

    Паттерн TestGeneratedScriptVlessLink: скрипт исполняется через exec(),
    REMOTE_BIN/INSTALLER_ROOT подменяются на tmp — тесты герметичны
    (реальный /usr/local/bin не трогается).
    """

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._bin = self._tmpdir / "bin"
        self._bin.mkdir()
        self._root = self._tmpdir / "install"
        self._root.mkdir()
        self._log = self._tmpdir / "chimera.log"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _ns(self, with_source: bool):
        """exec inner-скрипта + подмена путей на tmp.

        with_source=True — в дереве установки есть scripts/
        chimera-remote-cmd.py (self-heal может развернуть).
        Кандидаты источника сужены до INSTALLER_ROOT — тест не зависит
        от /opt/chimera и $HOME машины прогона.
        """
        from chimera.modules.tg_bot import _generate_bot_script
        script = _generate_bot_script(
            {"token": "123456:ABC-DEF", "admin_id": "111111111",
             "allowed_users": [], "invite_tokens": {}},
            {"token": "", "chat_id": ""})
        ns = {}
        exec(compile(script, "inner_bot.py", "exec"), ns)
        ns["REMOTE_BIN"] = self._bin
        ns["REMOTE_CMD"] = self._bin / "chimera-remote-cmd.py"
        ns["INSTALLER_ROOT"] = self._root
        ns["LOG_F"] = self._log
        ns["_local_script_candidates"] = (
            lambda name: [self._root / "scripts" / name])
        if with_source:
            scripts = self._root / "scripts"
            scripts.mkdir(exist_ok=True)
            (scripts / "chimera-remote-cmd.py").write_bytes(
                b"#!/usr/bin/env python3\n# fake remote-cmd for self-heal test\n")
            (scripts / "chimera-remote-status.py").write_bytes(
                b"#!/usr/bin/env python3\n# fake remote-status for self-heal test\n")
        return ns

    # ── маркеры структуры ──────────────────────────────────────────────────

    def test_selfheal_helpers_present(self):
        """Хелперы self-heal + константы в сгенерированном скрипте."""
        ns = self._ns(with_source=False)
        for name in ("_ensure_local_script", "_deploy_script_to_peer",
                     "_is_missing_script_error", "_local_script_candidates"):
            self.assertIn(name, ns, f"{name} отсутствует в inner-скрипте")
        self.assertIn("_REMOTE_CMD_MISSING_HINT", ns)
        self.assertTrue(str(ns["REMOTE_CMD"]).endswith("chimera-remote-cmd.py"))
        # INSTALLER_ROOT — реальный корень на момент генерации (не пустышка)
        self.assertTrue(ns["INSTALLER_ROOT"].is_absolute())

    # ── _ensure_local_script ───────────────────────────────────────────────

    def test_ensure_local_script_present_true(self):
        """Скрипт уже на месте — True, ничего не делает."""
        ns = self._ns(with_source=True)
        (self._bin / "chimera-remote-cmd.py").write_bytes(b"#!/usr/bin/env python3\n# existing\n")
        self.assertTrue(ns["_ensure_local_script"]("chimera-remote-cmd.py"))
        # содержимое не тронуто (это НЕ источник)
        self.assertIn(b"existing",
                      (self._bin / "chimera-remote-cmd.py").read_bytes())

    def test_ensure_local_script_deploys_from_installer_tree(self):
        """Скрипта нет — разворачивается из дерева установки (chmod 755)."""
        ns = self._ns(with_source=True)
        self.assertFalse((self._bin / "chimera-remote-cmd.py").exists())
        self.assertTrue(ns["_ensure_local_script"]("chimera-remote-cmd.py"))
        deployed = self._bin / "chimera-remote-cmd.py"
        self.assertTrue(deployed.is_file())
        self.assertEqual(
            deployed.read_bytes(),
            (self._root / "scripts" / "chimera-remote-cmd.py").read_bytes())
        self.assertEqual(deployed.stat().st_mode & 0o111, 0o111)

    def test_ensure_local_script_nowhere_false(self):
        """Скрипта нет нигде — False без исключений (только лог)."""
        ns = self._ns(with_source=False)
        self.assertFalse(ns["_ensure_local_script"]("chimera-remote-cmd.py"))
        self.assertFalse((self._bin / "chimera-remote-cmd.py").exists())

    def test_ensure_local_script_empty_file_replaced(self):
        """Пустой файл (0 байт) считается отсутствующим — заменяется."""
        ns = self._ns(with_source=True)
        (self._bin / "chimera-remote-cmd.py").write_bytes(b"")
        self.assertTrue(ns["_ensure_local_script"]("chimera-remote-cmd.py"))
        self.assertGreater(
            (self._bin / "chimera-remote-cmd.py").stat().st_size, 0)

    # ── _is_missing_script_error ───────────────────────────────────────────

    def test_missing_script_error_signatures(self):
        """Оба реальных формата: root-peer (Errno 2/127) и sudo-peer
        (sudo: command not found); прочие ошибки — False."""
        ns = self._ns(with_source=False)
        f = ns["_is_missing_script_error"]
        self.assertTrue(f(
            "/usr/local/bin/chimera-remote-cmd.py: No such file or directory",
            "chimera-remote-cmd.py"))
        self.assertTrue(f(
            "sudo: /usr/local/bin/chimera-remote-cmd.py: command not found",
            "chimera-remote-cmd.py"))
        self.assertFalse(f("ssh: connect to host 1.2.3.4: Connection timed out",
                           "chimera-remote-cmd.py"))
        self.assertFalse(f(None, "chimera-remote-cmd.py"))
        self.assertFalse(f("", "chimera-remote-cmd.py"))

    # ── _deploy_script_to_peer ─────────────────────────────────────────────

    def test_deploy_to_peer_root_argv(self):
        """Root-peer: tee + chmod, без sudo; контент передаётся в stdin."""
        import types as _types
        from subprocess import CompletedProcess
        ns = self._ns(with_source=True)
        ns["_ensure_local_script"]("chimera-remote-cmd.py")
        calls = []

        def _fake_run(*a, **kw):
            calls.append((a, kw))
            return CompletedProcess(args=list(a[0]) if a else [], returncode=0)

        ns["subprocess"] = _types.SimpleNamespace(run=_fake_run)
        peer = {"host": "203.0.113.9", "user": "root", "port": 22, "sudo": False}
        self.assertTrue(ns["_deploy_script_to_peer"](peer, "chimera-remote-cmd.py"))
        argv, kwargs = calls[0]
        ssh_cmd = list(argv[0])
        self.assertEqual(ssh_cmd[0], "ssh")
        self.assertIn("203.0.113.9", ssh_cmd)
        self.assertNotIn("sudo", ssh_cmd)
        self.assertEqual(
            ssh_cmd[-1],
            "tee /usr/local/bin/chimera-remote-cmd.py > /dev/null && "
            "chmod 755 /usr/local/bin/chimera-remote-cmd.py")
        self.assertEqual(
            kwargs.get("input"),
            (self._bin / "chimera-remote-cmd.py").read_bytes())

    def test_deploy_to_peer_sudo_argv(self):
        """Sudo-peer: sudo -n tee + sudo -n chmod, target user@host."""
        import types as _types
        from subprocess import CompletedProcess
        ns = self._ns(with_source=True)
        ns["_ensure_local_script"]("chimera-remote-cmd.py")
        calls = []

        def _fake_run(*a, **kw):
            calls.append((a, kw))
            return CompletedProcess(args=list(a[0]) if a else [], returncode=0)

        ns["subprocess"] = _types.SimpleNamespace(run=_fake_run)
        peer = {"host": "203.0.113.9", "user": "ops", "port": 2222, "sudo": True}
        self.assertTrue(ns["_deploy_script_to_peer"](peer, "chimera-remote-cmd.py"))
        ssh_cmd = list(calls[0][0][0])
        self.assertIn("ops@203.0.113.9", ssh_cmd)
        self.assertIn("-p", ssh_cmd)
        self.assertEqual(
            ssh_cmd[-1],
            "sudo -n tee /usr/local/bin/chimera-remote-cmd.py > /dev/null && "
            "sudo -n chmod 755 /usr/local/bin/chimera-remote-cmd.py")

    def test_deploy_to_peer_empty_host_false(self):
        """Пир без host — False, subprocess не вызывается."""
        import types as _types
        ns = self._ns(with_source=True)
        ns["_ensure_local_script"]("chimera-remote-cmd.py")
        calls = []
        ns["subprocess"] = _types.SimpleNamespace(
            run=lambda *a, **kw: calls.append((a, kw)))
        self.assertFalse(ns["_deploy_script_to_peer"]({"host": ""}, "chimera-remote-cmd.py"))
        self.assertEqual(len(calls), 0)

    # ── _exec_cascade (локальная ветка primary) ────────────────────────────

    def test_exec_cascade_local_missing_script_hint(self):
        """Скрипта нет и source нет — внятный вердикт вместо Errno 2
        (регрессия инцидента 15.12.2026: сырой [Errno 2] уходил в чат)."""
        import types as _types
        ns = self._ns(with_source=False)
        calls = []
        ns["subprocess"] = _types.SimpleNamespace(
            run=lambda *a, **kw: calls.append((a, kw)))
        results = ns["_exec_cascade"](None, "f2b")
        self.assertEqual(len(results), 1)
        name, result = results[0]
        self.assertEqual(name, "primary")
        self.assertFalse(result["ok"])
        self.assertIn("chimera-remote-cmd.py", result["output"])
        self.assertNotIn("Errno", result["output"])
        # локальный exec даже не пытался стартовать
        self.assertEqual(len(calls), 0)

    def test_exec_cascade_local_selfheal_then_exec(self):
        """Скрипта нет, но source есть — self-heal разворачивает и команда
        исполняется (argv[0] = REMOTE_CMD, не хардкод пути)."""
        import types as _types
        from subprocess import CompletedProcess
        ns = self._ns(with_source=True)
        calls = []

        def _fake_run(*a, **kw):
            calls.append((a, kw))
            return CompletedProcess(args=a[0] if a else [], returncode=0,
                                    stdout='{"ok": true, "output": "fine"}')
        ns["subprocess"] = _types.SimpleNamespace(run=_fake_run)
        results = ns["_exec_cascade"](None, "f2b")
        self.assertEqual(len(results), 1)
        name, result = results[0]
        self.assertEqual(name, "primary")
        self.assertTrue(result["ok"])
        self.assertEqual(result["output"], "fine")
        # скрипт реально развёрнут self-heal'ом и исполнен
        self.assertTrue((self._bin / "chimera-remote-cmd.py").is_file())
        argv = calls[0][0][0]
        self.assertEqual(str(ns["REMOTE_CMD"]), argv[0])
        self.assertIn("f2b", argv)

    # ── _exec_remote_via_ssh (retry на peer) ───────────────────────────────

    def test_exec_remote_via_ssh_missing_script_retry(self):
        """Peer без скрипта: деплой через SSH + повтор — команда проходит."""
        import types as _types
        from subprocess import CompletedProcess
        from unittest.mock import MagicMock
        ns = self._ns(with_source=True)
        deploys = MagicMock(return_value=True)
        ns["_deploy_script_to_peer"] = deploys
        runs = []

        def _fake_run(cmd, **kw):
            runs.append(list(cmd))
            if len(runs) == 1:
                return CompletedProcess(args=cmd, returncode=127,
                    stderr="/usr/local/bin/chimera-remote-cmd.py: "
                           "No such file or directory")
            return CompletedProcess(args=cmd, returncode=0,
                                    stdout='{"ok": true, "output": "peer fine"}')
        ns["subprocess"] = _types.SimpleNamespace(run=_fake_run)
        peer = {"host": "203.0.113.9", "user": "root", "port": 22, "sudo": False}
        result = ns["_exec_remote_via_ssh"](peer, "f2b")
        self.assertTrue(result["ok"])
        self.assertEqual(result["output"], "peer fine")
        self.assertEqual(deploys.call_count, 1)
        self.assertEqual(len(runs), 2, "после деплоя — ровно один повтор")

    def test_exec_remote_via_ssh_other_error_no_retry(self):
        """Недоступность peer — НЕ триггерит автодеплой (только missing-script)."""
        import types as _types
        from subprocess import CompletedProcess
        from unittest.mock import MagicMock
        ns = self._ns(with_source=True)
        deploys = MagicMock(return_value=True)
        ns["_deploy_script_to_peer"] = deploys
        ns["subprocess"] = _types.SimpleNamespace(
            run=lambda cmd, **kw: CompletedProcess(
                args=cmd, returncode=255,
                stderr="ssh: connect to host 203.0.113.9 port 22: "
                       "Connection timed out"))
        peer = {"host": "203.0.113.9", "user": "root", "port": 22, "sudo": False}
        result = ns["_exec_remote_via_ssh"](peer, "f2b")
        self.assertFalse(result["ok"])
        self.assertIn("SSH exit=255", result["output"])
        deploys.assert_not_called()

    def test_exec_remote_via_ssh_deploy_fails_friendly_error(self):
        """Деплой не удался — внятная причина с рецептом, не сырой stderr."""
        import types as _types
        from subprocess import CompletedProcess
        from unittest.mock import MagicMock
        ns = self._ns(with_source=True)
        ns["_deploy_script_to_peer"] = MagicMock(return_value=False)
        ns["subprocess"] = _types.SimpleNamespace(
            run=lambda cmd, **kw: CompletedProcess(
                args=cmd, returncode=127,
                stderr="/usr/local/bin/chimera-remote-cmd.py: "
                       "No such file or directory"))
        peer = {"host": "203.0.113.9", "user": "root", "port": 22, "sudo": False}
        result = ns["_exec_remote_via_ssh"](peer, "f2b")
        self.assertFalse(result["ok"])
        self.assertIn("не установлен на peer", result["output"])
        self.assertIn("scripts/chimera-remote-cmd.py", result["output"])

    # ── _remote_status_dict (sudo-сигнатура + retry) ───────────────────────

    def test_remote_status_dict_sudo_missing_retry(self):
        """Sudo-peer без remote-status.py (sudo: command not found) —
        деплой + повтор собирает сводку."""
        import types as _types
        from subprocess import CompletedProcess
        from unittest.mock import MagicMock
        ns = self._ns(with_source=True)
        ns["_deploy_script_to_peer"] = MagicMock(return_value=True)
        runs = []

        def _fake_run(cmd, **kw):
            runs.append(list(cmd))
            if len(runs) == 1:
                return CompletedProcess(args=cmd, returncode=1,
                    stderr="sudo: /usr/local/bin/chimera-remote-status.py: "
                           "command not found")
            return CompletedProcess(args=cmd, returncode=0,
                                    stdout='{"host": "s2", "xray": "active"}')
        ns["subprocess"] = _types.SimpleNamespace(run=_fake_run)
        peer = {"host": "203.0.113.9", "user": "ops", "port": 22,
                "sudo": True, "name": "Server 2"}
        data = ns["_remote_status_dict"](peer)
        self.assertNotIn("error", data)
        self.assertEqual(data["name"], "Server 2")
        self.assertEqual(data["ip"], "203.0.113.9")
        self.assertFalse(data["local"])
        self.assertEqual(len(runs), 2)

    # ── _fetch_remote_config (retry) ───────────────────────────────────────

    def test_fetch_remote_config_missing_script_retry(self):
        """Фетч конфига с peer без скрипта — деплой + повтор отдаёт конфиг."""
        import types as _types
        from subprocess import CompletedProcess
        from unittest.mock import MagicMock
        ns = self._ns(with_source=True)
        ns["_deploy_script_to_peer"] = MagicMock(return_value=True)
        runs = []
        inner = '{"vless": "vless://link"}'

        def _fake_run(cmd, **kw):
            runs.append(list(cmd))
            if len(runs) == 1:
                return CompletedProcess(args=cmd, returncode=127,
                    stderr="bash: /usr/local/bin/chimera-remote-cmd.py: "
                           "No such file or directory")
            return CompletedProcess(args=cmd, returncode=0,
                                    stdout='{"ok": true, "output": '
                                           + f'"{inner.replace(chr(34), chr(92)+chr(34))}"'
                                           + '}')
        ns["subprocess"] = _types.SimpleNamespace(run=_fake_run)
        peer = {"host": "203.0.113.9", "user": "root", "port": 22, "sudo": False}
        cfg = ns["_fetch_remote_config"](peer)
        self.assertNotIn("error", cfg)
        self.assertEqual(cfg["vless"], "vless://link")
        self.assertEqual(len(runs), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)

