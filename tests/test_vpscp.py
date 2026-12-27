"""
tests/test_vpscp.py
───────────────────────────────────────────────────────────────────────────────
Тесты модуля chimera/modules/vpscp.py — интеграции VPS Manager Telegram Bot
(vendor/tgbotvpscp, jatixs, GPLv3) в Химеру.

Покрытие:
  1. TestStateSaveLoad     — ключ-неймспейс "vpscp" в state.json (flock-канон
                             warp_pool: чужие ключи не трогаем, дефолты мержатся)
  2. TestFernetKey         — генерация DATA_ENCRYPTION_KEY (base64url 32 байта,
                             эквивалент cryptography.Fernet без cryptography)
  3. TestEnvFile           — .env 1:1 write_env_file(deploy.sh): roundtrip,
                             поля systemd-режима, сохранение прежнего ключа
                             шифрования, installstate
  4. TestDeploySource      — staging-swap: развёртывание vendor-кода, перенос
                             state-каталогов/.env, атомарность, чистка previous
  5. TestVendorAssets      — карта 12 web-ассетов, URL-кандидаты (npm → 3 CDN,
                             прямой URL), скачивание: skip/fallback/prev-копия
  6. TestUnits             — юниты 1:1 deploy.sh: tg-bot (secure→User=tgbot,
                             OnFailure, SuccessExitStatus=75, runtime_guard) и
                             tg-watchdog (oneshot, venv-python, --crash-alert)
  7. TestMigrations        — aerich init-db (свежая) / migrate+upgrade (существ.),
                             migrate.py --lang ru, secure → sudo -u tgbot
  8. TestCliWrapper        — tgcp-bot: cd /opt/tg-bot + venv manage.py "$@"
  9. TestInstall           — полный флоу установки: выбор портов (_ask_port),
                             .env (WEB_PUBLIC_URL из nginx front, пароль WebUI),
                             юниты, state.json, регистрация backend-порта,
                             Web-выкл → disabled без портов
 10. TestStatus            — статус: парсинг .env/юнитов/смоук-код
 11. TestUpdate           — редеплой + pip + upgrade + INSTALLED_VERSION + рестарт
 12. TestUninstall         — юниты/wrapper удалены, front+реестр очищены, wipe
 13. TestMenu              — TUI-меню: вход/выход, пункт 1 (статус)
 14. TestAskPort           — выбор порта: валидация диапазона, конфликты
                             port_registry (exclude_service), цикл повторного
                             ввода, Q-отмена, default по Enter
 15. TestPromptConfig      — интерактивный опрос: валидация токена/ID

ВСЁ через моки: vpscp._run (единственная точка subprocess — патчится целиком),
модульные константы-пути (INSTALL_ROOT/BOT_UNIT/…) → tmp, соседи
(panel_nginx_front, port_registry) — patch атрибутов реальных модулей.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import vpscp  # noqa: E402


# ── Фейковый _run: запись команд + настраиваемые ответы ─────────────────────
class FakeRunner:
    """Единый фейк vpscp._run: пишет все команды, отвечает по предикатам."""

    def __init__(self):
        self.calls: list = []
        self.handlers: list = []          # (predicate, rc, stdout, writer)

    def add(self, predicate, rc=0, stdout="", writer=None):
        self.handlers.append((predicate, rc, stdout, writer))

    def __call__(self, cmd, capture=False, check=False, quiet=False,
                 cwd=None, env=None):
        self.calls.append(list(cmd))
        for predicate, rc, stdout, writer in self.handlers:
            if predicate(cmd):
                if writer:
                    writer(cmd)
                return subprocess.CompletedProcess(cmd, rc, stdout=stdout, stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")


class _VpscpCase(unittest.TestCase):
    """База: tmp-пути вместо прод-констант + замоканные логи."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="vpscp_test_")
        tmp = Path(self._tmp.name)
        self.root = tmp / "tg-bot"
        self.vendor = tmp / "vendor" / "tgbotvpscp"
        self.state_file = tmp / "state.json"
        self._make_fake_vendor()
        self.runner = FakeRunner()
        patches = [
            mock.patch.object(vpscp, "INSTALL_ROOT", self.root),
            mock.patch.object(vpscp, "VENV_PATH", self.root / "venv"),
            mock.patch.object(vpscp, "ENV_FILE", self.root / ".env"),
            mock.patch.object(vpscp, "INSTALLSTATE", self.root / "installstate"),
            mock.patch.object(vpscp, "BOT_UNIT", tmp / "tg-bot.service"),
            mock.patch.object(vpscp, "WATCHDOG_UNIT", tmp / "tg-watchdog.service"),
            mock.patch.object(vpscp, "CLI_WRAPPER", tmp / "bin-tgcp-bot"),
            mock.patch.object(vpscp, "DEPLOY_DIR", tmp / "tgbot-deploy"),
            mock.patch.object(vpscp, "VENDOR_SRC", self.vendor),
            mock.patch.object(vpscp, "NGINX_STATE_FILE", tmp / "vpscp_front.json"),
            mock.patch.object(vpscp, "_LOG_FILE", tmp / "chimera.log"),
            mock.patch.object(vpscp, "_run", self.runner),
            # _pause() → незамоканный input(): на не-tty stdin (гейт ci_suite
            # читает манифест ИЗ ТОГО ЖЕ дескриптора) input() вычитывает
            # буферизованный кусок ~4КБ — 84 строки манифеста, 76 модулей
            # молча выпадали из гейта (ok=304 при fail=0). Мокаем везде.
            mock.patch.object(vpscp, "_pause", lambda: None),
            mock.patch.object(vpscp, "_info", lambda *a, **k: None),
            mock.patch.object(vpscp, "_ok", lambda *a, **k: None),
            mock.patch.object(vpscp, "_warn", lambda *a, **k: None),
            mock.patch.object(vpscp, "_err", lambda *a, **k: None),
            mock.patch.object(vpscp, "_state_file", lambda: self.state_file),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self._tmp.cleanup)

    def _make_fake_vendor(self) -> None:
        """Мини-вендор: ровно то, что трогает модуль."""
        self.vendor.mkdir(parents=True, exist_ok=True)
        self.root.mkdir(parents=True, exist_ok=True)
        (self.vendor / "bot.py").write_text("# bot\n", encoding="utf-8")
        (self.vendor / "requirements.txt").write_text("aiogram==3.29.1\n",
                                                      encoding="utf-8")
        (self.vendor / "README.md").write_text(
            "badge/version-v1.29.0-blue\n", encoding="utf-8")
        (self.vendor / "watchdog.py").write_text("# watchdog\n", encoding="utf-8")
        (self.vendor / "scripts").mkdir(exist_ok=True)
        (self.vendor / "scripts" / "runtime_guard.py").write_text(
            "# guard\n", encoding="utf-8")

    def _fake_install(self, mode: str = "secure", web_url: str = "") -> None:
        """Сымитировать существующую установку (код + .env)."""
        (self.root / "bot.py").write_text("# bot\n", encoding="utf-8")
        env = {
            "TG_BOT_TOKEN": "111:AAA", "INSTALL_MODE": mode,
            "WEB_SERVER_PORT": "8180", "ENABLE_WEB_UI": "true",
            "INSTALLED_VERSION": "1.29.0",
        }
        lines = [f'{k}="{v}"' for k, v in env.items()]
        if web_url:
            lines.append(f'WEB_PUBLIC_URL="{web_url}"')
        (self.root / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ── 1. Состояние ─────────────────────────────────────────────────────────────
class TestStateSaveLoad(_VpscpCase):

    def test_defaults_when_empty(self):
        st = vpscp.vpscp_state()
        self.assertEqual(st["web_port"], vpscp.BACKEND_DEFAULT_PORT)
        self.assertFalse(st["enabled"])

    def test_save_namespace_only(self):
        self.state_file.write_text(json.dumps({"other": {"x": 1}}), encoding="utf-8")
        vpscp._vpscp_state_save({"enabled": True, "mode": "root",
                                  "web_port": 9000, "web_enabled": True,
                                  "https_port": 9001, "domain": "d.org",
                                  "url": "https://d.org:9001", "version": "1.2.3",
                                  "installed_at": "now"})
        raw = json.loads(self.state_file.read_text(encoding="utf-8"))
        self.assertEqual(raw["other"], {"x": 1})
        self.assertEqual(raw["vpscp"]["mode"], "root")
        self.assertEqual(vpscp.vpscp_state()["web_port"], 9000)

    def test_edit_merges(self):
        vpscp._vpscp_state_save({"enabled": True, "mode": "secure",
                                  "web_port": 8180, "web_enabled": True,
                                  "https_port": 8443, "domain": "", "url": "",
                                  "version": "1", "installed_at": "x"})
        vpscp._vpscp_edit(lambda s: {**s, "version": "2"})
        self.assertEqual(vpscp.vpscp_state()["version"], "2")
        self.assertTrue(vpscp.vpscp_state()["enabled"])


# ── 2. Ключ шифрования ───────────────────────────────────────────────────────
class TestFernetKey(unittest.TestCase):

    def test_fernet_key_format(self):
        import base64
        k = vpscp._fernet_key()
        raw = base64.urlsafe_b64decode(k.encode())
        self.assertEqual(len(raw), 32)

    def test_fernet_key_unique(self):
        self.assertNotEqual(vpscp._fernet_key(), vpscp._fernet_key())


# ── 3. .env ──────────────────────────────────────────────────────────────────
class TestEnvFile(_VpscpCase):

    CFG = {"token": "111:AAA", "admin_id": "42", "admin_username": "admin",
           "bot_name": "VPS Bot", "client_id": "111", "client_secret": "s",
           "web_port": 8180, "sentry_dsn": "", "mode": "secure", "data_key": ""}

    def test_roundtrip_and_systemd_fields(self):
        web = {"enabled": True, "url": "https://p.org:8443", "domain": "p.org",
               "https_port": 8443, "web_port": 8180, "initial_password": "Pass1234"}
        vpscp._env_write(dict(self.CFG), web)
        env = vpscp._env_read()
        self.assertEqual(env["TG_BOT_TOKEN"], "111:AAA")
        self.assertEqual(env["WEB_SERVER_HOST"], "127.0.0.1")
        self.assertEqual(env["DEPLOY_MODE"], "systemd")
        self.assertEqual(env["INSTALL_MODE"], "secure")
        self.assertEqual(env["WEB_PUBLIC_URL"], "https://p.org:8443")
        self.assertEqual(env["ENABLE_WEB_UI"], "true")
        self.assertEqual(env["WEB_TLS_MODE"], "external")
        self.assertEqual(env["TG_WEB_INITIAL_PASSWORD"], "Pass1234")
        self.assertEqual(env["INSTALLED_VERSION"], "1.29.0")
        self.assertTrue((self.root / "installstate").read_text().startswith(
            "install_mode=secure\n"))

    def test_web_disabled(self):
        web = {"enabled": False, "url": "", "domain": "", "https_port": 443,
               "web_port": 8180}
        vpscp._env_write(dict(self.CFG), web)
        env = vpscp._env_read()
        self.assertEqual(env["ENABLE_WEB_UI"], "false")
        self.assertEqual(env["WEB_TLS_MODE"], "disabled")
        self.assertEqual(env["WEB_PUBLIC_URL"], "")
        self.assertEqual(env["TG_WEB_INITIAL_PASSWORD"], "")

    def test_previous_data_key_preserved(self):
        (self.root / ".env").write_text('DATA_ENCRYPTION_KEY="OLDKEY"\n',
                                        encoding="utf-8")
        cfg = dict(self.CFG)
        cfg["data_key"] = vpscp._env_read().get("DATA_ENCRYPTION_KEY", "")
        self.assertEqual(cfg["data_key"], "OLDKEY")
        vpscp._env_write(cfg, {"enabled": False, "url": "", "domain": "",
                               "https_port": 443, "web_port": 8180})
        self.assertEqual(vpscp._env_read()["DATA_ENCRYPTION_KEY"], "OLDKEY")


# ── 4. Развёртывание кода ────────────────────────────────────────────────────
class TestDeploySource(_VpscpCase):

    def test_fresh_deploy(self):
        ok, msg = vpscp._deploy_source()
        self.assertTrue(ok)
        self.assertEqual(msg, "")
        self.assertTrue((self.root / "bot.py").is_file())
        self.assertTrue((self.root / "logs" / "bot").is_dir())
        self.assertTrue((self.root / "config").is_dir())

    def test_state_dirs_and_env_preserved(self):
        self._fake_install()
        (self.root / "config").mkdir(exist_ok=True)
        (self.root / "config" / "nodes.json").write_text("{}", encoding="utf-8")
        (self.root / "core" / "static" / "vendor").mkdir(parents=True)
        (self.root / "core" / "static" / "vendor" / "chart.js").write_text(
            "x", encoding="utf-8")
        self.assertTrue(vpscp._deploy_source()[0])
        self.assertTrue((self.root / "config" / "nodes.json").is_file())
        self.assertTrue((self.root / "core" / "static" / "vendor" / "chart.js").is_file())
        self.assertEqual(vpscp._env_read()["TG_BOT_TOKEN"], "111:AAA")
        # мусора staging/previous не осталось
        leftovers = [p.name for p in self.root.parent.iterdir()
                     if ".staging." in p.name or ".previous." in p.name]
        self.assertEqual(leftovers, [])

    def test_missing_vendor_source(self):
        with mock.patch.object(vpscp, "VENDOR_SRC", Path(self._tmp.name) / "nope"):
            ok, msg = vpscp._deploy_source()
            self.assertFalse(ok)
            self.assertIn("вендор-источник", msg)


# ── 5. Web-ассеты ────────────────────────────────────────────────────────────
class TestVendorAssets(_VpscpCase):

    def test_asset_map(self):
        self.assertEqual(len(vpscp.WEB_ASSETS), 12)
        names = list(vpscp.WEB_ASSETS)
        self.assertEqual(len(set(names)), len(names))
        direct = [n for n, s in vpscp.WEB_ASSETS.items() if s.startswith("https://")]
        self.assertEqual(sorted(direct),
                         ["telegram-login.js", "telegram-web-app.js"])

    def test_asset_urls(self):
        self.assertEqual(vpscp._asset_urls("telegram-login.js"),
                         ["https://oauth.telegram.org/js/telegram-login.js"])
        urls = vpscp._asset_urls("chart.js")
        self.assertEqual(len(urls), 3)
        self.assertIn("https://cdn.jsdelivr.net/npm/", urls[0])
        self.assertIn("https://unpkg.com/", urls[2])

    def test_download_skips_existing(self):
        vdir = self.root / "core" / "static" / "vendor"
        vdir.mkdir(parents=True)
        for name in vpscp.WEB_ASSETS:
            (vdir / name).write_text("old", encoding="utf-8")
        ok, failed = vpscp._download_vendor_assets(None)
        self.assertTrue(ok)
        self.assertEqual(failed, "")
        self.assertFalse(any(c[0] == "curl" for c in self.runner.calls))

    def test_download_via_curl_then_prev_fallback(self):
        def write_out(cmd):
            out = cmd[cmd.index("-o") + 1]
            Path(out).write_text("cdn-content-123", encoding="utf-8")

        self.runner.add(lambda c: c[0] == "curl", rc=0, writer=write_out)
        ok, failed = vpscp._download_vendor_assets(None)
        self.assertTrue(ok)
        self.assertTrue((self.root / "core" / "static" / "vendor"
                         / "chart.js").is_file())

        # теперь CDN мёртв, живёт копия прежней установки
        self.runner.handlers.clear()
        prev = Path(self._tmp.name) / "prev" / "vendor"
        prev.mkdir(parents=True)
        (prev / "xterm.js").write_text("prev-content", encoding="utf-8")
        (self.root / "core" / "static" / "vendor" / "xterm.js").unlink()
        ok, failed = vpscp._download_vendor_assets(prev)
        self.assertTrue(ok)
        self.assertEqual((self.root / "core" / "static" / "vendor"
                          / "xterm.js").read_text(), "prev-content")

    def test_download_all_fail(self):
        self.runner.add(lambda c: c[0] == "curl", rc=22)
        ok, failed = vpscp._download_vendor_assets(None)
        self.assertFalse(ok)
        self.assertIn("chart.js", failed)


# ── 6. systemd-юниты ─────────────────────────────────────────────────────────
class TestUnits(_VpscpCase):

    def test_bot_unit_secure(self):
        text = vpscp._bot_unit_text("secure")
        self.assertIn("User=tgbot\n", text)
        self.assertIn("OnFailure=tg-watchdog.service\n", text)
        self.assertIn("SuccessExitStatus=75\n", text)
        self.assertIn("ExecStart=/usr/bin/python3 .runtime_guard.py agent\n", text)
        self.assertIn("EnvironmentFile=", text)
        self.assertIn("Restart=always\n", text)

    def test_bot_unit_root(self):
        self.assertIn("User=root\n", vpscp._bot_unit_text("root"))

    def test_watchdog_unit(self):
        text = vpscp._watchdog_unit_text("secure")
        self.assertIn("Type=oneshot\n", text)
        self.assertIn("User=tgbot\n", text)
        self.assertIn("--crash-alert", text)
        self.assertIn("watchdog.py", text)

    def test_write_units_files_and_systemctl(self):
        vpscp._deploy_source()
        ok, msg = vpscp._write_units("secure", start=True)
        self.assertTrue(ok)
        self.assertEqual(msg, "")
        unit = vpscp.BOT_UNIT.read_text(encoding="utf-8")
        self.assertIn("User=tgbot", unit)
        self.assertTrue((self.root / ".runtime_guard.py").is_file())
        joined = [" ".join(c) for c in self.runner.calls]
        self.assertTrue(any("daemon-reload" in j for j in joined))
        self.assertEqual(sum("enable tg-bot" in j for j in joined), 1)
        self.assertTrue(any("restart tg-bot" in j for j in joined))


# ── 7. Миграции ───────────────────────────────────────────────────────────────
class TestMigrations(_VpscpCase):

    def _aerich_present(self):
        (self.root / "venv" / "bin").mkdir(parents=True, exist_ok=True)
        (self.root / "venv" / "bin" / "aerich").write_text("#!/bin/sh\n",
                                                           encoding="utf-8")

    def test_init_db_fresh(self):
        self._aerich_present()
        self.assertTrue(vpscp._run_migrations("root")[0])
        cmd = " ".join(self.runner.calls[-1])
        self.assertIn("init-db", cmd)
        self.assertIn("migrate.py", cmd)
        self.assertIn("--lang ru", cmd)
        self.assertIn("set -a; source", cmd)

    def test_upgrade_existing(self):
        self._aerich_present()
        (self.root / "migrations" / "models").mkdir(parents=True)
        self.assertTrue(vpscp._run_migrations("root")[0])
        cmd = " ".join(self.runner.calls[-1])
        self.assertIn("migrate --name update", cmd)
        self.assertIn("upgrade", cmd)
        self.assertNotIn("init-db", cmd)

    def test_secure_runs_as_tgbot(self):
        self._aerich_present()
        self.assertTrue(vpscp._run_migrations("secure")[0])
        cmd = self.runner.calls[-1]
        self.assertEqual(cmd[:3], ["sudo", "-u", "tgbot"])

    def test_no_aerich_binary(self):
        ok, msg = vpscp._run_migrations("root")
        self.assertFalse(ok)
        self.assertIn("Aerich", msg)


# ── 8. CLI-обёртка ───────────────────────────────────────────────────────────
class TestCliWrapper(_VpscpCase):

    def test_wrapper_content(self):
        ok, msg = vpscp._write_cli_wrapper()
        self.assertTrue(ok)
        text = vpscp.CLI_WRAPPER.read_text(encoding="utf-8")
        self.assertIn("cd " + str(vpscp.INSTALL_ROOT), text)
        self.assertIn('manage.py "$@"', text)


# ── 8b. CLI-проксирование (webpass/stats) ────────────────────────────────────
class TestCliPassthrough(_VpscpCase):

    def test_webpass_calls_tgcp_bot(self):
        self._fake_install()
        vpscp.CLI_WRAPPER.write_text("#!/bin/bash\n", encoding="utf-8")
        with mock.patch.object(vpscp.os, "geteuid", return_value=0):
            self.assertTrue(vpscp.vpscp_webpass())
        self.assertEqual(self.runner.calls[-1],
                         [str(vpscp.CLI_WRAPPER), "webpass"])
        self.assertEqual(vpscp._env_read()["TG_WEB_INITIAL_PASSWORD"], "")

    def test_stats_not_installed(self):
        self.assertFalse(vpscp.vpscp_stats())


# ── 9. Установка ─────────────────────────────────────────────────────────────
class TestInstall(_VpscpCase):

    CFG = {"token": "111:AAA", "admin_id": "42", "admin_username": "admin",
           "bot_name": "VPS Bot", "client_id": "111", "client_secret": "",
           "web_port": 8180, "sentry_dsn": "", "mode": "secure",
           "web_enabled": True}

    def _run_install(self, web_enabled=True, web_port=8281, front_port=9443):
        def _fake_venv(as_user=True):
            # venv «создан»: миграции видят aerich-бинарь; контракт (ok, msg)
            (vpscp.VENV_PATH / "bin").mkdir(parents=True, exist_ok=True)
            (vpscp.VENV_PATH / "bin" / "aerich").write_text("#!/bin/sh\n",
                                                            encoding="utf-8")
            return True, ""

        with mock.patch.object(vpscp, "_prompt_config",
                               return_value=dict(self.CFG, web_enabled=web_enabled)), \
             mock.patch.object(vpscp.os, "geteuid", return_value=0), \
             mock.patch.object(vpscp, "_make_venv", side_effect=_fake_venv) as mkvenv, \
             mock.patch.object(vpscp, "_ensure_service_user",
                               return_value=(True, "")), \
             mock.patch.object(vpscp, "_download_vendor_assets",
                               return_value=(True, "")), \
             mock.patch.object(vpscp, "_smoke_backend", return_value=True), \
             mock.patch.object(vpscp, "_ask_port",
                               side_effect=[web_port, front_port]) as ask_port, \
             mock.patch.object(vpscp, "_register_backend_port",
                               return_value=(True, "")) as reg_port, \
             mock.patch.object(
                 vpscp, "_nginx_front_install_interactive",
                 return_value={"enabled": True, "url": "https://p.org:8443",
                               "domain": "p.org", "https_port": 8443}) as front:
            ok = vpscp.vpscp_install()
        return ok, mkvenv, reg_port, front, ask_port

    def test_full_install(self):
        ok, mkvenv, reg_port, front, ask_port = self._run_install()
        self.assertTrue(ok)
        mkvenv.assert_called_once_with(True)          # secure → от tgbot
        # Порты ВЫБРАНЫ на установке (не хардкод) и доехали до всех мест:
        front.assert_called_once_with(8281, 9443)     # backend + front
        reg_port.assert_called_once_with(8281)         # port_registry (loopback)
        env = vpscp._env_read()
        self.assertEqual(env["WEB_SERVER_PORT"], "8281")
        self.assertEqual(env["WEB_PUBLIC_URL"], "https://p.org:8443")
        self.assertEqual(env["ENABLE_WEB_UI"], "true")
        self.assertEqual(env["TG_BOT_TOKEN"], "111:AAA")
        self.assertEqual(len(env["TG_WEB_INITIAL_PASSWORD"]), 12)
        self.assertTrue(vpscp.BOT_UNIT.is_file())
        self.assertTrue(vpscp.CLI_WRAPPER.is_file())
        self.assertTrue(vpscp.vpscp_installed())
        st = vpscp.vpscp_state()
        self.assertTrue(st["enabled"])
        self.assertEqual(st["web_port"], 8281)         # выбранный порт — в state
        self.assertEqual(st["https_port"], 9443)
        self.assertEqual(st["url"], "https://p.org:8443")
        self.assertEqual(st["version"], "1.29.0")
        joined = [" ".join(c) for c in self.runner.calls]
        self.assertTrue(any("chown -R tgbot:tgbot" in j for j in joined))

    def test_install_webui_disabled(self):
        ok, mkvenv, reg_port, front, ask_port = self._run_install(web_enabled=False)
        self.assertTrue(ok)
        # Web-выкл: ни портов, ни фронта, ни регистрации в port_registry
        front.assert_not_called()
        ask_port.assert_not_called()
        reg_port.assert_not_called()
        env = vpscp._env_read()
        self.assertEqual(env["ENABLE_WEB_UI"], "false")
        self.assertEqual(env["WEB_TLS_MODE"], "disabled")
        self.assertTrue(vpscp.vpscp_state()["enabled"])

    def test_install_port_cancel_aborts(self):
        # Отмена выбора порта (Q) прерывает установку ДО деплоя
        with mock.patch.object(vpscp, "_prompt_config",
                               return_value=dict(self.CFG, web_enabled=True)), \
             mock.patch.object(vpscp.os, "geteuid", return_value=0), \
             mock.patch.object(vpscp, "_ask_port", return_value=None):
            self.assertFalse(vpscp.vpscp_install())
        self.assertFalse(vpscp.vpscp_installed())

    def test_install_not_root(self):
        with mock.patch.object(vpscp.os, "geteuid", return_value=1000):
            self.assertFalse(vpscp.vpscp_install())


# ── 10. Статус ───────────────────────────────────────────────────────────────
class TestStatus(_VpscpCase):

    def test_status_active(self):
        self._fake_install()
        self.runner.add(lambda c: c[:3] == ["systemctl", "is-active", "--quiet"],
                        rc=0)
        self.runner.add(
            lambda c: len(c) > 2 and c[0] == "curl", rc=0, stdout="200")
        out = vpscp.vpscp_status(verbose=True)
        self.assertTrue(out["installed"])
        self.assertTrue(out["bot_active"])
        self.assertTrue(out["backend_ok"])
        self.assertEqual(out["web_port"], "8180")

    def test_status_stopped(self):
        self._fake_install()
        self.runner.add(lambda c: c[:2] == ["systemctl", "is-active"], rc=3)
        out = vpscp.vpscp_status(verbose=False)
        self.assertFalse(out["bot_active"])
        self.assertFalse(out["backend_ok"])

    def test_status_not_installed(self):
        out = vpscp.vpscp_status(verbose=False)
        self.assertFalse(out["installed"])


# ── 11. Обновление ────────────────────────────────────────────────────────────
class TestUpdate(_VpscpCase):

    def test_update_flow(self):
        self._fake_install(mode="secure", web_url="https://p.org:8443")
        (self.root / "venv" / "bin").mkdir(parents=True, exist_ok=True)
        (self.root / "venv" / "bin" / "aerich").write_text("#!/bin/sh\n",
                                                           encoding="utf-8")
        (self.root / "migrations" / "models").mkdir(parents=True)
        with mock.patch.object(vpscp.os, "geteuid", return_value=0), \
             mock.patch.object(vpscp, "_download_vendor_assets",
                               return_value=(True, "")), \
             mock.patch.object(vpscp, "_smoke_backend", return_value=True):
            self.assertTrue(vpscp.vpscp_update())
        joined = [" ".join(c) for c in self.runner.calls]
        self.assertTrue(any("pip install -r" in j for j in joined))
        self.assertTrue(any("upgrade" in j for j in joined))
        self.assertTrue(any("restart tg-bot" in j for j in joined))
        self.assertEqual(vpscp._env_read()["INSTALLED_VERSION"], "1.29.0")
        self.assertEqual(vpscp.vpscp_state()["version"], "1.29.0")

    def test_update_not_installed(self):
        with mock.patch.object(vpscp.os, "geteuid", return_value=0):
            self.assertFalse(vpscp.vpscp_update())


# ── 12. Удаление ──────────────────────────────────────────────────────────────
class TestUninstall(_VpscpCase):

    def test_uninstall_keep_data(self):
        from chimera.modules import panel_nginx_front as pnf
        from chimera.modules import port_registry as preg
        self._fake_install()
        vpscp.BOT_UNIT.write_text("[Unit]\n", encoding="utf-8")
        vpscp.WATCHDOG_UNIT.write_text("[Unit]\n", encoding="utf-8")
        vpscp.CLI_WRAPPER.write_text("#!/bin/bash\n", encoding="utf-8")
        with mock.patch.object(vpscp.os, "geteuid", return_value=0), \
             mock.patch.object(vpscp, "_ask_box", side_effect=["n", "yes"]), \
             mock.patch.object(pnf, "panel_nginx_front_remove") as rm_front, \
             mock.patch.object(preg, "port_unregister") as unreg:
            self.assertTrue(vpscp.vpscp_uninstall())
        rm_front.assert_called_once()
        unreg.assert_called_once_with("vpscp_web")
        self.assertFalse(vpscp.BOT_UNIT.is_file())
        self.assertFalse(vpscp.CLI_WRAPPER.is_file())
        self.assertTrue(self.root.is_dir())           # данные сохранены
        self.assertFalse(vpscp.vpscp_state()["enabled"])
        joined = [" ".join(c) for c in self.runner.calls]
        self.assertTrue(any("stop tg-bot" in j for j in joined))
        self.assertTrue(any("daemon-reload" in j for j in joined))

    def test_uninstall_wipe(self):
        self._fake_install()
        with mock.patch.object(vpscp.os, "geteuid", return_value=0), \
             mock.patch.object(vpscp, "_ask_box", side_effect=["y", "yes"]):
            self.assertTrue(vpscp.vpscp_uninstall())
        self.assertFalse(self.root.exists())

    def test_uninstall_cancelled(self):
        self._fake_install()
        with mock.patch.object(vpscp.os, "geteuid", return_value=0), \
             mock.patch.object(vpscp, "_ask_box", side_effect=["n", "no"]):
            self.assertFalse(vpscp.vpscp_uninstall())
        self.assertTrue(self.root.is_dir())


# ── 13. Меню ────────────────────────────────────────────────────────────────
class TestMenu(_VpscpCase):

    def test_menu_exit(self):
        with mock.patch.object(vpscp.os, "system", lambda *a, **k: 0), \
             mock.patch("builtins.input", side_effect=["0"]):
            vpscp.do_vpscp_menu()                     # не падает и выходит

    def test_menu_status_then_exit(self):
        self._fake_install()
        self.runner.add(lambda c: c[:2] == ["systemctl", "is-active"], rc=3)
        self.runner.add(lambda c: c[0] == "curl", rc=0, stdout="200")
        # _pause замокан в setUp — его ввод не ест элемент side_effect
        with mock.patch.object(vpscp.os, "system", lambda *a, **k: 0), \
             mock.patch("builtins.input", side_effect=["1", "0"]):
            vpscp.do_vpscp_menu()

    def test_menu_not_installed_shows_install(self):
        with mock.patch.object(vpscp.os, "system", lambda *a, **k: 0), \
             mock.patch("builtins.input", side_effect=["0"]):
            vpscp.do_vpscp_menu()


# ── 14. Выбор порта (канон triple_panel._ask_web_port) ───────────────────────
class TestAskPort(_VpscpCase):

    def test_validate_range(self):
        ok, conflicts = vpscp._validate_port(80, "vpscp_web")
        self.assertFalse(ok)
        self.assertIn("1024-65535", conflicts[0])
        ok, _ = vpscp._validate_port(70000, "vpscp_web")
        self.assertFalse(ok)

    def test_validate_free_and_conflict(self):
        with mock.patch.object(vpscp, "_port_conflicts", return_value=[]):
            ok, conflicts = vpscp._validate_port(8180, "vpscp_web")
            self.assertTrue(ok)
            self.assertEqual(conflicts, [])
        with mock.patch.object(vpscp, "_port_conflicts", return_value=[
                {"type": "registry", "detail": "занят b4 (b4_web)", "service": "b4_web"}]):
            ok, conflicts = vpscp._validate_port(8180, "vpscp_web")
            self.assertFalse(ok)
            self.assertEqual(len(conflicts), 1)

    def test_ask_port_loop_then_choice(self):
        # «abc» — не число; «22» — конфликт (ниже 1024); «8181» — ок
        with mock.patch.object(vpscp, "_ask_box",
                               side_effect=["abc", "22", "8181"]) as ask, \
             mock.patch.object(vpscp, "_port_conflicts", return_value=[]):
            port = vpscp._ask_port("ТЕСТ", 8180, "vpscp_web", "подсказка")
        self.assertEqual(port, 8181)
        self.assertEqual(ask.call_count, 3)

    def test_ask_port_conflict_shown_and_retry(self):
        conflicts = [{"type": "registry", "detail": "занят b4 (b4_web)"}]
        with mock.patch.object(vpscp, "_ask_box", side_effect=["9700", "8182"]), \
             mock.patch.object(vpscp, "_port_conflicts",
                               side_effect=[conflicts, []]):
            port = vpscp._ask_port("ТЕСТ", 8180, "vpscp_web", "подсказка")
        self.assertEqual(port, 8182)

    def test_ask_port_cancel(self):
        with mock.patch.object(vpscp, "_ask_box", return_value="q"):
            self.assertIsNone(vpscp._ask_port("ТЕСТ", 8180, "vpscp_web", "h"))

    def test_ask_port_default_on_enter(self):
        # _box_ask возвращает default при пустом вводе — порт по умолчанию
        with mock.patch.object(vpscp, "_ask_box", return_value="8180"), \
             mock.patch.object(vpscp, "_port_conflicts", return_value=[]):
            self.assertEqual(
                vpscp._ask_port("ТЕСТ", 8180, "vpscp_web", "h"), 8180)


# ── 15. Интерактивный опрос ──────────────────────────────────────────────────
class TestPromptConfig(_VpscpCase):

    def test_prompt_valid_inputs(self):
        answers = [
            "123456789:AAAbbbcccdddeeefffggg",   # токен
            "42",                                 # admin id
            "",                                   # username
            "",                                   # bot name → default
            "",                                   # client id → default из токена
            "",                                   # client secret
            "",                                   # sentry
            "1",                                  # режим secure
            "y",                                  # web ui
        ]
        with mock.patch("builtins.input", side_effect=answers):
            cfg = vpscp._prompt_config()
        self.assertEqual(cfg["token"], "123456789:AAAbbbcccdddeeefffggg")
        self.assertEqual(cfg["admin_id"], "42")
        self.assertEqual(cfg["client_id"], "123456789")
        self.assertEqual(cfg["mode"], "secure")
        self.assertTrue(cfg["web_enabled"])
        # Порты спрашиваются ОТДЕЛЬНЫМ шагом (_ask_port), не здесь
        self.assertNotIn("web_port", cfg)

    def test_prompt_rejects_bad_token_then_ok(self):
        answers = ["not-a-token", "123456789:AAAbbbcccdddeeefffggg",
                   "7", "", "", "", "", "", "2", "n"]
        with mock.patch("builtins.input", side_effect=answers):
            cfg = vpscp._prompt_config()
        self.assertEqual(cfg["mode"], "root")
        self.assertFalse(cfg["web_enabled"])


if __name__ == "__main__":
    unittest.main()
