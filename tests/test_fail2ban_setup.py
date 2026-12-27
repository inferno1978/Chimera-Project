#!/usr/bin/env python3
"""
tests/test_fail2ban_setup.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/fail2ban_setup.py (TG-уведомления о банах).

Кейс 27.12.2026: VPS Manager слал владельцу отчёты о банах fail2ban, а
штатный монитор Химеры молчал — события fail2ban-бан в конвейере
уведомлений не существовало. Добавлено: action chimera-telegram +
автономный скрипт отправки + jail.d-обвязка + CLI/меню.

Покрывает:
  1. _f2b_notify_script_body — контракт автономного скрипта (синтаксис,
     telegram.json, флаг events.fail2ban_ban, proxy, заголовок-канон,
     GeoIP-кеш; поведенческие прогоны main() на фейковом subprocess)
  2. install_f2b_notify — артефакты, валидация fail2ban-client -t,
     откат при провале, restart-политика (reload действия не применяет)
  3. remove_f2b_notify — удаление артефактов
  4. f2b_notify_status — сводка состояния
  5. setup_fail2ban — обвязка установки уведомлений
  6. tg_bot — событие fail2ban_ban в конвейере (иконка, флаг, меню)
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


class _FakeResult:
    def __init__(self, rc=0, stdout="", stderr=""):
        self.returncode = rc
        self.stdout = stdout
        self.stderr = stderr


class _FakeRunner:
    """Фейковый core._run: пишет историю, отвечает по префиксу команды.

    Сигнатура повторяет НАСТОЯЩИЙ core._run (без **kw!) — передача
    лишнего kwarg (напр. timeout, которого у ядра нет) роняет тест
    так же, как прод (живой случай RU2 27.12.2026).
    """

    def __init__(self, t_ok=True, active="active"):
        self.calls = []
        self.t_ok = t_ok
        self.active = active

    def __call__(self, args, check=True, quiet=False, capture=False,
                 input_text=None, env=None, cwd=None):
        self.calls.append(list(args))
        if args[:2] == ["fail2ban-client", "-t"]:
            if self.t_ok:
                return _FakeResult(0, "OK: configuration test is successful")
            return _FakeResult(1, "ERROR: test failed")
        if args[:2] == ["systemctl", "is-active"]:
            return _FakeResult(0, self.active)
        return _FakeResult(0)


# ══════════════════════════════════════════════════════════════════════════════
#  1. Скрипт отправки: контракт + поведение
# ══════════════════════════════════════════════════════════════════════════════

class TestNotifyScriptBody(unittest.TestCase):
    """_f2b_notify_script_body — контракт автономного скрипта отправки."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def _body(self):
        from chimera.modules.fail2ban_setup import _f2b_notify_script_body
        return _f2b_notify_script_body()

    def test_valid_python_syntax(self):
        compile(self._body(), "xray-f2b-notify.sh", "exec")

    def test_reads_telegram_json_each_run(self):
        body = self._body()
        self.assertIn("/var/lib/xray-installer/telegram.json", body)
        self.assertIn("TG_CONFIG", body)

    def test_respects_event_flag_before_network(self):
        """events.fail2ban_ban=false → тихий выход ДО curl (канон tg_send)."""
        body = self._body()
        self.assertIn("'fail2ban_ban'", body)
        # флаг проверяется до сборки curl-команды: порядок return раньше cmd
        flag_pos = body.index("'fail2ban_ban'")
        send_pos = body.index("sendMessage")
        self.assertLess(flag_pos, send_pos)

    def test_sends_via_telegram_api_html(self):
        body = self._body()
        self.assertIn("api.telegram.org/bot", body)
        self.assertIn("sendMessage", body)
        self.assertIn("parse_mode=HTML", body)

    def test_proxy_support(self):
        self.assertIn("'-x'", self._body())

    def test_header_canon_name_domain_ip(self):
        """Заголовок [имя · домен · IP] — канон node_identity."""
        body = self._body()
        self.assertIn("server_name", body)
        self.assertIn("state.json", body)
        self.assertIn("server_ip", body)

    def test_geo_cache_and_ttl(self):
        body = self._body()
        self.assertIn("f2b_notify_geo.json", body)
        self.assertIn("ip-api.com", body)
        self.assertIn("GEO_TTL", body)

    def test_no_chimera_imports(self):
        """Автономность: скрипт не импортирует chimera (переживает 04:30)."""
        for line in self._body().splitlines():
            if line.startswith("import ") or line.startswith("from "):
                self.assertNotIn("chimera", line,
                                 f"скрипт не должен зависеть от chimera: {line}")

    def test_ban_icon_and_wording(self):
        body = self._body()
        self.assertIn("Fail2Ban забанил IP", body)


class TestNotifyScriptBehavior(unittest.TestCase):
    """Поведенческие прогоны main() скрипта на фейковом subprocess."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        from chimera.modules.fail2ban_setup import _f2b_notify_script_body
        self._ns = {}
        exec(compile(_f2b_notify_script_body(), "f2b-notify", "exec"),
             self._ns)
        # подмена путей на tmp
        self._ns["TG_CONFIG"] = self._tmpdir / "telegram.json"
        self._ns["STATE_FILE"] = self._tmpdir / "state.json"
        self._ns["GEO_CACHE"] = self._tmpdir / "geo.json"
        self._ns["LOG_FILE"] = self._tmpdir / "notify.log"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _tg_cfg(self, **events):
        cfg = {"token": "TESTTOKEN", "chat_id": "42",
               "server_name": "RU2", "server_ip": "192.0.2.9"}
        if events:
            cfg["events"] = events
        self._ns["TG_CONFIG"].write_text(json.dumps(cfg))

    def _fake_subprocess(self):
        outer = self

        class FakeProc:
            def run(self, cmd, **kw):
                joined = " ".join(cmd)
                if "ip-api.com" in joined:
                    return _FakeResult(0, b'{"status":"success",'
                                          b'"countryCode":"NL",'
                                          b'"country":"Netherlands"}')
                if "sendMessage" in joined:
                    outer._sent = cmd
                    return _FakeResult(0, b"200")
                return _FakeResult(0, b"")

        f = FakeProc()
        self._ns["subprocess"] = f
        return f

    def test_sends_ban_notification(self):
        self._tg_cfg()
        self._fake_subprocess()
        with patch.object(sys, "argv", ["x", "203.0.113.7", "sshd"]):
            self._ns["main"]()
        cmd = self._sent
        joined = " ".join(cmd)
        self.assertIn("sendMessage", joined)
        text = [a for a in cmd if a.startswith("text=")][0]
        self.assertIn("Fail2Ban забанил IP 203.0.113.7", text)
        self.assertIn("sshd", text)
        self.assertIn("RU2", text)            # заголовок ноды
        self.assertTrue(text.startswith("text=🛡️"))  # иконка события
        self.assertIn("🇳🇱", text)             # GeoIP-флаг
        self.assertIn("Netherlands", text)

    def test_event_off_silent(self):
        self._tg_cfg(fail2ban_ban=False)
        self._fake_subprocess()
        self._sent = None
        with patch.object(sys, "argv", ["x", "203.0.113.7", "sshd"]):
            self._ns["main"]()
        self.assertIsNone(self._sent)

    def test_no_token_silent(self):
        self._ns["TG_CONFIG"].write_text(json.dumps({"chat_id": "42"}))
        self._fake_subprocess()
        self._sent = None
        with patch.object(sys, "argv", ["x", "203.0.113.7", "sshd"]):
            self._ns["main"]()
        self.assertIsNone(self._sent)

    def test_geo_cache_written(self):
        self._tg_cfg()
        self._fake_subprocess()
        with patch.object(sys, "argv", ["x", "203.0.113.8", "xray-reality"]):
            self._ns["main"]()
        cache = json.loads(self._ns["GEO_CACHE"].read_text())
        self.assertIn("203.0.113.8", cache)

    def test_send_log_written(self):
        self._tg_cfg()
        self._fake_subprocess()
        with patch.object(sys, "argv", ["x", "203.0.113.9", "sshd"]):
            self._ns["main"]()
        log = self._ns["LOG_FILE"].read_text()
        self.assertIn("sshd 203.0.113.9 -> HTTP 200", log)


# ══════════════════════════════════════════════════════════════════════════════
#  2-4. install / remove / status
# ══════════════════════════════════════════════════════════════════════════════

class _InstallBase(unittest.TestCase):
    """База: фейковое ядро + tmp-пути артефактов."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._action = self._tmpdir / "action.d" / "chimera-telegram.conf"
        self._jail = self._tmpdir / "jail.d" / "chimera-tg-notify.conf"
        self._script = self._tmpdir / "bin" / "xray-f2b-notify.sh"
        self._geo = self._tmpdir / "geo.json"
        self._tg = self._tmpdir / "telegram.json"
        self._digest_script = self._tmpdir / "bin" / "xray-f2b-digest.sh"
        self._digest_cron = self._tmpdir / "cron.d" / "chimera-f2b-digest"
        self._digest_journal = self._tmpdir / "f2b_digest_journal.jsonl"
        self._digest_state = self._tmpdir / "f2b_digest_state.json"
        self._patches = [
            patch("chimera.modules.fail2ban_setup._F2B_ACTION_CONF", self._action),
            patch("chimera.modules.fail2ban_setup._F2B_JAIL_OVERRIDE", self._jail),
            patch("chimera.modules.fail2ban_setup._F2B_NOTIFY_SCRIPT", self._script),
            patch("chimera.modules.fail2ban_setup._F2B_GEO_CACHE", self._geo),
            patch("chimera.modules.fail2ban_setup._TG_NOTIF_FILE", self._tg),
            # digest-артефакты (install_f2b_notify ставит связкой, кейс 28.12)
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_SCRIPT",
                  self._digest_script),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_CRON",
                  self._digest_cron),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_JOURNAL",
                  self._digest_journal),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_STATE",
                  self._digest_state),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)
        self._runner = _FakeRunner()
        core = sys.modules["chimera._core"]
        self._core_patches = [
            patch.object(core, "_run", self._runner),
            patch.object(core, "command_exists", lambda c: True),
        ]
        for p in self._core_patches:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _restarts(self):
        return [c for c in self._runner.calls
                if c[:2] == ["systemctl", "restart"]]


class TestInstallF2bNotify(_InstallBase):
    """install_f2b_notify — артефакты, валидация, откат, restart-политика."""

    def test_install_writes_three_artifacts(self):
        from chimera.modules.fail2ban_setup import install_f2b_notify
        self.assertTrue(install_f2b_notify())
        self.assertTrue(self._action.exists())
        self.assertTrue(self._jail.exists())
        self.assertTrue(self._script.exists())

    def test_action_conf_content(self):
        from chimera.modules.fail2ban_setup import install_f2b_notify
        install_f2b_notify()
        text = self._action.read_text()
        self.assertIn("norestored = true", text)
        self.assertIn("actionban = /usr/local/bin/xray-f2b-notify.sh <ip> <name>",
                      text)

    def test_jail_override_keeps_default_banaction(self):
        from chimera.modules.fail2ban_setup import install_f2b_notify
        install_f2b_notify()
        text = self._jail.read_text()
        self.assertIn("[DEFAULT]", text)
        self.assertIn("%(action_)s", text)
        self.assertIn("chimera-telegram", text)

    def test_script_is_executable(self):
        import stat
        from chimera.modules.fail2ban_setup import install_f2b_notify
        install_f2b_notify()
        mode = stat.S_IMODE(os.stat(self._script).st_mode)
        self.assertTrue(mode & 0o111, "скрипт должен быть исполняемым")

    def test_restart_applied_and_validated(self):
        """-t ДО рестарта; применение — restart (reload действия не берёт)."""
        from chimera.modules.fail2ban_setup import install_f2b_notify
        install_f2b_notify()
        cmds = self._runner.calls
        t_idx = next(i for i, c in enumerate(cmds)
                     if c[:2] == ["fail2ban-client", "-t"])
        r_idx = next(i for i, c in enumerate(cmds)
                     if c[:2] == ["systemctl", "restart"])
        self.assertLess(t_idx, r_idx, "валидация -t должна идти ДО рестарта")
        self.assertGreaterEqual(len(self._restarts()), 1)

    def test_no_restart_when_disabled(self):
        from chimera.modules.fail2ban_setup import install_f2b_notify
        install_f2b_notify(restart=False)
        self.assertEqual(self._restarts(), [])

    def test_invalid_config_rolls_back(self):
        from chimera.modules.fail2ban_setup import install_f2b_notify
        self._runner.t_ok = False
        self.assertFalse(install_f2b_notify())
        self.assertFalse(self._action.exists())
        self.assertFalse(self._jail.exists())
        self.assertFalse(self._script.exists())
        self.assertEqual(self._restarts(), [],
                         "рестарт при провале валидации не нужен")

    def test_unhealthy_after_restart_rolls_back(self):
        """Fail2ban не поднялся → откат + повторный рестарт без action."""
        from chimera.modules.fail2ban_setup import install_f2b_notify
        self._runner.active = "failed"
        self.assertFalse(install_f2b_notify())
        self.assertFalse(self._action.exists())
        self.assertFalse(self._jail.exists())
        # два рестарта: с action и откатный
        self.assertEqual(len(self._restarts()), 2)

    def test_fail2ban_absent_refuses(self):
        core = sys.modules["chimera._core"]
        with patch.object(core, "command_exists", lambda c: False):
            from chimera.modules.fail2ban_setup import install_f2b_notify
            self.assertFalse(install_f2b_notify())
        self.assertFalse(self._action.exists())


class TestRemoveF2bNotify(_InstallBase):
    """remove_f2b_notify — удаление артефактов и рестарт."""

    def test_remove_deletes_artifacts(self):
        from chimera.modules.fail2ban_setup import (
            install_f2b_notify, remove_f2b_notify)
        install_f2b_notify()
        self.assertTrue(remove_f2b_notify())
        self.assertFalse(self._action.exists())
        self.assertFalse(self._jail.exists())
        self.assertFalse(self._script.exists())
        self.assertFalse(self._geo.exists())
        self.assertGreaterEqual(len(self._restarts()), 1)

    def test_remove_when_not_installed_is_ok(self):
        from chimera.modules.fail2ban_setup import remove_f2b_notify
        self.assertTrue(remove_f2b_notify())


class TestF2bNotifyStatus(_InstallBase):
    """f2b_notify_status — сводка состояния."""

    def _install(self):
        from chimera.modules.fail2ban_setup import install_f2b_notify
        install_f2b_notify(restart=False)

    def test_all_good(self):
        from chimera.modules.fail2ban_setup import f2b_notify_status
        self._install()
        self._tg.write_text(json.dumps(
            {"token": "T", "chat_id": "1", "events": {}}))
        st = f2b_notify_status()
        self.assertTrue(st["files"])
        self.assertTrue(st["tg_configured"])
        self.assertTrue(st["event_enabled"])   # отсутствующий флаг = ВКЛ
        self.assertTrue(st["f2b_active"])

    def test_event_off(self):
        from chimera.modules.fail2ban_setup import f2b_notify_status
        self._install()
        self._tg.write_text(json.dumps(
            {"token": "T", "chat_id": "1",
             "events": {"fail2ban_ban": False}}))
        st = f2b_notify_status()
        self.assertFalse(st["event_enabled"])

    def test_nothing_installed(self):
        from chimera.modules.fail2ban_setup import f2b_notify_status
        st = f2b_notify_status()
        self.assertFalse(st["files"])
        self.assertFalse(st["tg_configured"])
        self.assertTrue(st["event_enabled"], "дефолт события — ВКЛ")


class TestSetupWiresNotify(unittest.TestCase):
    """setup_fail2ban — обвязка установки уведомлений (регрессия)."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_setup_fail2ban_calls_install(self):
        """Хвост setup_fail2ban ставит уведомления (без доп. рестарта)."""
        src = (_PROJECT_ROOT / "chimera" / "modules" /
               "fail2ban_setup.py").read_text(encoding="utf-8")
        self.assertIn("install_f2b_notify(restart=False)", src)


# ══════════════════════════════════════════════════════════════════════════════
#  5. tg_bot: событие fail2ban_ban в конвейере
# ══════════════════════════════════════════════════════════════════════════════

class TestTgBotFail2BanEvent(unittest.TestCase):
    """fail2ban_ban — событие конвейера tg_notify_event (кейс 27.12.2026)."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._notif = self._tmpdir / "telegram.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _cfg(self, **events):
        cfg = {"token": "T", "chat_id": "1"}
        if events:
            cfg["events"] = events
        self._notif.write_text(json.dumps(cfg))

    def test_event_sends_with_shield_icon(self):
        import chimera.modules.tg_bot as tg_bot
        self._cfg(fail2ban_ban=True)
        with patch.object(tg_bot, "_NOTIF_FILE", self._notif), \
             patch.object(tg_bot, "tg_send") as send, \
             patch.object(tg_bot, "_log"):
            tg_bot.tg_notify_event(
                "fail2ban_ban", "Fail2Ban забанил IP 203.0.113.5 (jail: sshd)")
        send.assert_called_once()
        text = send.call_args[0][0]
        self.assertTrue(text.startswith("🛡️ <b>["))
        self.assertIn("Fail2Ban забанил IP 203.0.113.5", text)
        self.assertIn("(jail: sshd)", text)

    def test_event_off_no_send(self):
        import chimera.modules.tg_bot as tg_bot
        self._cfg(fail2ban_ban=False)
        with patch.object(tg_bot, "_NOTIF_FILE", self._notif), \
             patch.object(tg_bot, "tg_send") as send, \
             patch.object(tg_bot, "_log"):
            tg_bot.tg_notify_event("fail2ban_ban", "x")
        send.assert_not_called()

    def test_event_in_all_menu_lists(self):
        """Иконки + event_labels + ev_keys/ev_labels меню [5]→[3]."""
        src = (_PROJECT_ROOT / "chimera" / "modules" /
               "tg_bot.py").read_text(encoding="utf-8")
        self.assertGreaterEqual(src.count('"fail2ban_ban"'), 3)
        self.assertIn('"Fail2Ban: IP забанен"', src)

    def test_menu_item_9_opens_f2b_notify(self):
        src = (_PROJECT_ROOT / "chimera" / "modules" /
               "tg_bot.py").read_text(encoding="utf-8")
        self.assertIn('_box_item("9"', src)
        self.assertIn("do_manage_f2b_notify", src)


if __name__ == "__main__":
    unittest.main()
