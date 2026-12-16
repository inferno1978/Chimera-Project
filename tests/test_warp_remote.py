#!/usr/bin/env python3
"""
tests/test_warp_remote.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/warp_remote.py (Flow 16.12.2026 — «Exit за
WARP», удалённая установка WARP на exit-ноду по SSH).

Два слоя:
  1. Чистые функции (без SSH): parse_default_route, sanitize_protect_ips,
     wgcf_download_urls, protective_route_cmd, rollback_cmd, watchdog_cmd.
  2. Интеграционный smoke warp_remote_install() с фейковым chimera._core
     (types.ModuleType — паттерн ленивой привязки warp_remote._core_module())
     и моком _run, диспетчеризующим SSH-ответы по подстроке команды.

Ключевые сценарии:
  • полный успех: SSH жив → FULL → warp=on → маркер + отмена watchdog
  • SSH недоступен → False + боксы-инструкция (без исключений)
  • warp≠on при верификации → немедленный rollback split-default
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import subprocess
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


class _FakeResponses:
    """Диспетчер ответов на SSH-команды по подстроке (первое совпадение)."""

    def __init__(self, rules):
        # rules: list[(подстрока, stdout, returncode)]
        self.rules = rules
        self.calls = []

    def respond(self, cmd: str):
        self.calls.append(cmd)
        for sub, out, rc in self.rules:
            if sub in cmd:
                return subprocess.CompletedProcess([], rc, stdout=out, stderr="")
        return subprocess.CompletedProcess([], 1, stdout="", stderr="no-rule")


def _install_fake_core(resp: _FakeResponses):
    """Подменяет chimera._core фейком (ленивая привязка warp_remote)."""
    fake = types.ModuleType("chimera._core")
    fake.log_to_file = lambda *a, **kw: None
    fake.command_exists = lambda cmd: True

    def _fake_run(cmd, capture=False, check=False, env=None, timeout=None, **kw):
        # ssh-команда — последний элемент argv
        target = cmd[-1] if cmd else ""
        return resp.respond(target)

    fake._run = _fake_run
    sys.modules["chimera._core"] = fake
    return fake


class TestWarpRemotePureFunctions(unittest.TestCase):
    """Чистые функции — без SSH и без _core."""

    def setUp(self):
        if "chimera.modules.warp_remote" in sys.modules:
            del sys.modules["chimera.modules.warp_remote"]
        from chimera.modules import warp_remote
        self.wr = warp_remote

    def test_parse_default_route_via(self):
        self.assertEqual(
            self.wr.parse_default_route("default via 10.0.0.1 dev ens3 onlink"),
            ("10.0.0.1", "ens3"))

    def test_parse_default_route_onlink(self):
        self.assertEqual(self.wr.parse_default_route("default dev eth0"),
                         (None, "eth0"))

    def test_parse_default_route_garbage(self):
        self.assertEqual(self.wr.parse_default_route(""), (None, None))
        self.assertEqual(self.wr.parse_default_route("10.0.0.0/8 dev eth0"),
                         (None, None))
        self.assertEqual(self.wr.parse_default_route(None), (None, None))

    def test_sanitize_protect_ips(self):
        self.assertEqual(
            self.wr.sanitize_protect_ips(
                ["1.2.3.4", "1.2.3.4/32", "bad", None, "5.6.7.8", "1.2.3.4"]),
            ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(self.wr.sanitize_protect_ips(None), [])

    def test_wgcf_download_urls_three_mirrors(self):
        urls = self.wr.wgcf_download_urls("amd64", "v2.2.31")
        self.assertEqual(len(urls), 3)
        self.assertTrue(urls[0].startswith(
            "https://github.com/ViRb3/wgcf/releases/download/v2.2.31/"))
        self.assertIn("ghproxy.net", urls[1])
        self.assertIn("mirror.ghproxy.com", urls[2])

    def test_protective_route_cmd_with_gw(self):
        self.assertEqual(
            self.wr.protective_route_cmd("1.2.3.4", "10.0.0.1", "ens3"),
            "ip route replace 1.2.3.4/32 via 10.0.0.1 dev ens3 onlink")

    def test_protective_route_cmd_onlink(self):
        self.assertEqual(
            self.wr.protective_route_cmd("1.2.3.4", None, "eth0"),
            "ip route replace 1.2.3.4/32 dev eth0")

    def test_rollback_cmd_splits_default(self):
        cmd = self.wr.rollback_cmd()
        self.assertIn("0.0.0.0/1", cmd)
        self.assertIn("128.0.0.0/1", cmd)
        self.assertIn("wg-warp", cmd)

    def test_watchdog_cmd_has_marker_and_unit(self):
        cmd = self.wr.watchdog_cmd(120)
        self.assertIn("systemd-run", cmd)
        self.assertIn("--unit=warp-remote-confirm", cmd)
        self.assertIn("--on-active=120s", cmd)
        self.assertIn(self.wr.REMOTE_CONFIRM_MARKER, cmd)
        self.assertIn(self.wr.rollback_cmd().split(";")[0], cmd)


class TestWarpRemoteInstallIntegration(unittest.TestCase):
    """warp_remote_install с фейковым SSH-каналом (через подмену _core._run)."""

    def setUp(self):
        if "chimera.modules.warp_remote" in sys.modules:
            del sys.modules["chimera.modules.warp_remote"]
        self._saved_core = sys.modules.get("chimera._core")

    def tearDown(self):
        if self._saved_core is not None:
            sys.modules["chimera._core"] = self._saved_core
        else:
            sys.modules.pop("chimera._core", None)

    def _load(self, resp):
        _install_fake_core(resp)
        from chimera.modules import warp_remote
        return warp_remote

    def test_success_full_path(self):
        """Полный путь успеха: регистрация→сервис→защита→FULL→warp=on→маркер."""
        resp = _FakeResponses([
            ("echo WARP_REMOTE_OK", "WARP_REMOTE_OK\n", 0),
            ("ip route show default", "default via 185.10.10.1 dev eth0\n", 0),
            ("echo $SSH_CLIENT", "5.5.5.5 51234 22\n", 0),
            ("os-release", "ID=ubuntu\n", 0),
            ("apt-get install", "", 0),
            ("command -v wg-quick", "WG_OK\n", 0),
            ("uname -m", "x86_64\n", 0),
            ("api.github.com", '"tag_name": "v2.2.31"\n', 0),
            ("WGCF_EXISTS", "WGCF_EXISTS\n", 0),
            ("test -f /root/warp-wgcf/wgcf-account.toml", "ACC_OK\n", 0),
            ("wgcf generate", "CONF_OK\n", 0),
            ("systemctl is-active wg-quick@wg-warp", "active\nSVC_OK\n", 0),
            ("getent ahostsv4", "162.159.193.10\n162.159.193.11\n", 0),
            ("PROTECT_OK", "PROTECT_OK\n", 0),
            ("ip route add 0.0.0.0/1", "2\nFULL_OK\n", 0),
            ("echo SSH_ALIVE_OK", "SSH_ALIVE_OK\n", 0),
            ("cdn-cgi/trace", "warp=on\nip=104.28.1.1\n", 0),
            ("touch /etc/warp-remote-confirmed", "", 0),
        ])
        wr = self._load(resp)
        ok = wr.warp_remote_install(
            "93.184.216.34", auth_method="key",
            protect_ips=["5.5.5.5"], quiet=True)
        self.assertTrue(ok)
        # Маркер подтверждения создан (watchdog отменён)
        self.assertTrue(any("touch /etc/warp-remote-confirmed" in c for c in resp.calls))
        # Защитные маршруты: наш IP (5.5.5.5 из SSH_CLIENT) + endpoint CF
        protect_calls = [c for c in resp.calls if "ip route replace" in c]
        self.assertTrue(any("5.5.5.5/32 via 185.10.10.1" in c for c in protect_calls),
                        protect_calls)
        self.assertTrue(any("162.159.193.10/32" in c for c in protect_calls),
                        protect_calls)
        # FULL применён (split-default)
        self.assertTrue(any("0.0.0.0/1" in c for c in resp.calls))

    def test_ssh_unavailable_returns_false(self):
        """SSH не отвечает → False (без исключений, установка прервана ДО
        любых изменений на ноде)."""
        resp = _FakeResponses([])  # ни одна команда не матчится → rc=1
        wr = self._load(resp)
        ok = wr.warp_remote_install("1.2.3.4", quiet=True)
        self.assertFalse(ok)
        # После провала echo WARP_REMOTE_OK удалённых изменений быть не должно
        self.assertEqual(len(resp.calls), 1)

    def test_warp_not_on_triggers_rollback(self):
        """Верификация: туннель поднят, SSH жив, но warp≠on (ТСПУ-подобный
        кейс) → немедленный rollback split-default."""
        resp = _FakeResponses([
            ("echo WARP_REMOTE_OK", "WARP_REMOTE_OK\n", 0),
            ("ip route show default", "default via 185.10.10.1 dev eth0\n", 0),
            ("echo $SSH_CLIENT", "5.5.5.5 51234 22\n", 0),
            ("os-release", "ID=ubuntu\n", 0),
            ("apt-get install", "", 0),
            ("command -v wg-quick", "WG_OK\n", 0),
            ("uname -m", "x86_64\n", 0),
            ("api.github.com", '"tag_name": "v2.2.31"\n', 0),
            ("WGCF_EXISTS", "WGCF_EXISTS\n", 0),
            ("test -f /root/warp-wgcf/wgcf-account.toml", "ACC_OK\n", 0),
            ("wgcf generate", "CONF_OK\n", 0),
            ("systemctl is-active wg-quick@wg-warp", "active\nSVC_OK\n", 0),
            ("getent ahostsv4", "162.159.193.10\n", 0),
            ("PROTECT_OK", "PROTECT_OK\n", 0),
            ("ip route add 0.0.0.0/1", "2\nFULL_OK\n", 0),
            ("echo SSH_ALIVE_OK", "SSH_ALIVE_OK\n", 0),
            # trace БЕЗ warp=on — как при ТСПУ-блокировке хендшейка
            ("cdn-cgi/trace", "warp=off\nip=185.10.10.20\n", 0),
            ("ip route del 0.0.0.0/1", "", 0),
        ])
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install("93.184.216.34", quiet=True)
        self.assertFalse(ok)
        # Rollback выполнен, маркер НЕ создан
        self.assertTrue(any("ip route del 0.0.0.0/1" in c for c in resp.calls))
        self.assertFalse(any("touch /etc/warp-remote-confirmed" in c
                              for c in resp.calls))

    def test_register_429_retries_then_fail(self):
        """Регистрация CF: все попытки мимо (429-подобный ответ без файла
        аккаунта) → False, никакие маршруты не применяются."""
        resp = _FakeResponses([
            ("echo WARP_REMOTE_OK", "WARP_REMOTE_OK\n", 0),
            ("ip route show default", "default via 185.10.10.1 dev eth0\n", 0),
            ("echo $SSH_CLIENT", "5.5.5.5 51234 22\n", 0),
            ("os-release", "ID=ubuntu\n", 0),
            ("apt-get install", "", 0),
            ("command -v wg-quick", "WG_OK\n", 0),
            ("uname -m", "x86_64\n", 0),
            ("api.github.com", '"tag_name": "v2.2.31"\n', 0),
            ("WGCF_EXISTS", "WGCF_EXISTS\n", 0),
            # нет правила для test -f аккаунта → rc=1 → регистрация;
            # wgcf register не создаёт файл → все ретраи мимо
        ])
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install("93.184.216.34", quiet=True)
        self.assertFalse(ok)
        # Ровно 1 + len((30, 60)) = 3 попытки регистрации
        reg_calls = [c for c in resp.calls if "wgcf register" in c]
        self.assertEqual(len(reg_calls), 3)
        # Маршруты FULL не применялись
        self.assertFalse(any("0.0.0.0/1" in c for c in resp.calls))


if __name__ == "__main__":
    unittest.main(verbosity=2)
