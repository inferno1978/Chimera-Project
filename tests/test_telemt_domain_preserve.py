#!/usr/bin/env python3
"""
tests/test_telemt_domain_preserve.py
───────────────────────────────────────────────────────────────────────────────
Регресс-тесты фикса кейса 03.12.2026:
«при настройке mtproto (telemt) сбрасываются настройки домена и впн ломается.
Помогает только переустановка» (жалоба оператора 03.12 07:17).

ROOT CAUSE (три дефекта, все в chimera/modules/mtproto.py):
  1. При (пере)установке «поверх» («конфиг и данные сохраняются») выбор
     fake-TLS домена ПРИНУДИТЕЛЬНО предлагался заново — пункт «сохранить
     текущий» отсутствовал. Любой промах в перевыборе менял tls_domain →
     ee-часть (domain.hex) ВСЕХ выданных tg://proxy-ссылок менялась → VPN
     у живых клиентов умирал молча.
  2. _select_own_domain_submenu: пустой Enter в «Домен:» молча возвращал
     «ivi.ru» («откат к donor-режиму с ivi.ru») — тихий сброс домена.
  3. Неудача re-setup own-site (certbot rate-limit / nginx reload race)
     звала _cleanup_own_site → УДАЛЯЛА рабочий vhost+webroot ранее
     работавшей установки → маскировка домена умирала; смена домена не
     мигрировала старый в tls_domains.

FIX (проверяется здесь):
  A. _select_domain(current_domain=..., current_mask_port=...) — пункт
     «0 — сохранить текущий», дефолт Enter; own-site → OwnSiteConfig с
     preserved=True; donor → текущий домен как str.
  B. _select_own_domain_submenu — переспрос вместо молчаливого ivi.ru;
     EOF → _Cancelled (конфиг не трогается).
  C. _setup_own_site — снапшот vhost до попытки; при неудаче
     _rollback_own_site восстанавливает рабочий vhost байт-в-байт.
  D. _migrate_old_domain_to_tls_domains — смена домена сохраняет прежний
     в censorship.tls_domains (штатный механизм Telemt: старые ee-ссылки
     продолжают работать после смены основного).
  E. _get_mask_settings — чтение текущих own-site настроек из
     telemt.toml (own-site vs donor-режим vs отсутствие конфига).
"""
from __future__ import annotations

import sys
import tempfile
import types
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import mtproto


# ─── Общие хелперы ──────────────────────────────────────────────────────────

def _ui_patches(stack: ExitStack, mod) -> None:
    """Стандартные no-op UI-патчи (как _enter_mtproto_ui_patches в
    test_telemt_nginx_fallback.py — proto_ask мокается отдельно в тестах)."""
    for name in ("_banner", "_box_top", "_box_row", "_box_sep", "_box_item",
                 "_box_bot", "_box_info", "_box_ok", "_box_err", "_box_warn",
                 "_ok", "_err", "_warn", "_info"):
        stack.enter_context(patch.object(mod, name))
    stack.enter_context(patch("builtins.print"))


# ─── E. _get_mask_settings ──────────────────────────────────────────────────

class TestGetMaskSettings(unittest.TestCase):
    """Чтение текущих own-site настроек из telemt.toml."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.cfg = Path(self._tmp.name) / "telemt.toml"

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, text: str):
        self.cfg.write_text(text)
        with patch.object(mtproto, "CONFIG_FILE", self.cfg):
            return mtproto._get_mask_settings()

    def test_own_site_config(self):
        r = self._run(
            '[censorship]\ntls_domain = "telemt.example.com"\n'
            'mask_host = "127.0.0.1"\nmask_port = 8444\n'
            'fake_cert_len = 2048\ntls_emulation = true\n')
        self.assertEqual(r, ("127.0.0.1", 8444, True))

    def test_donor_config_is_empty_tuple(self):
        # Донор-режим: mask_port=443 пишется БЕЗ mask_host и tls_emulation.
        r = self._run(
            '[censorship]\ntls_domain = "ivi.ru"\n'
            'mask_port = 443\nfake_cert_len = 2048\n')
        self.assertEqual(r, ("", 0, False))

    def test_missing_file(self):
        with patch.object(mtproto, "CONFIG_FILE",
                          Path(self._tmp.name) / "nope.toml"):
            self.assertEqual(mtproto._get_mask_settings(), ("", 0, False))

    def test_broken_file(self):
        self.cfg.write_text("not a toml \x00\xff")
        with patch.object(mtproto, "CONFIG_FILE", self.cfg):
            self.assertEqual(mtproto._get_mask_settings(), ("", 0, False))

    def test_emulation_false_is_donor(self):
        r = self._run(
            '[censorship]\ntls_domain = "telemt.example.com"\n'
            'mask_host = "127.0.0.1"\nmask_port = 8444\n'
            'tls_emulation = false\n')
        self.assertEqual(r, ("", 0, False))


# ─── D. _migrate_old_domain_to_tls_domains ─────────────────────────────────

class TestMigrateOldDomain(unittest.TestCase):
    """Смена основного домена → прежний в censorship.tls_domains."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.extras = Path(self._tmp.name) / "telemt-extras.json"

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, old: str, new: str, existing=None):
        if existing is not None:
            self.extras.write_text(
                __import__("json").dumps({"tls_domains": existing}))
        with patch.object(mtproto, "TELEMT_EXTRAS_FILE", self.extras), \
             patch.object(mtproto, "_save_telemt_extras",
                          side_effect=lambda ex: self.extras.write_text(
                              __import__("json").dumps(ex))):
            return mtproto._migrate_old_domain_to_tls_domains(old, new), \
                   __import__("json").loads(self.extras.read_text()) \
                   if self.extras.exists() else None

    def test_old_domain_added(self):
        ok, saved = self._run("old.example.com", "new.example.com")
        self.assertTrue(ok)
        self.assertIn("old.example.com", saved["tls_domains"])

    def test_noop_when_same_domain(self):
        ok, saved = self._run("same.example.com", "same.example.com")
        self.assertFalse(ok)
        self.assertIsNone(saved)

    def test_noop_when_already_present(self):
        ok, saved = self._run("old.example.com", "new.example.com",
                              existing=["old.example.com"])
        self.assertFalse(ok)
        self.assertIn("old.example.com", saved["tls_domains"])

    def test_noop_when_empty(self):
        ok, saved = self._run("", "new.example.com")
        self.assertFalse(ok)
        self.assertIsNone(saved)

    def test_dedup_against_new_domain(self):
        # Старый домен не может быть добавлен, если совпадает с новым.
        ok, saved = self._run("new.example.com", "new.example.com",
                              existing=["other.example.com"])
        self.assertFalse(ok)


# ─── A. _select_domain: пункт «0 — сохранить текущий» ──────────────────────

class TestSelectDomainKeep(unittest.TestCase):
    """Дефолт Enter при (пере)установке поверх — сохранить текущий домен."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.cfg = Path(self._tmp.name) / "telemt.toml"

    def tearDown(self):
        self._tmp.cleanup()

    def _select(self, answers, current_domain, current_mask_port,
                mask_ready=True):
        """answers — очередь ответов proto_ask (первый — выбор в меню)."""
        it = iter(answers)
        with ExitStack() as stack:
            _ui_patches(stack, mtproto)
            stack.enter_context(patch.object(
                mtproto, "proto_ask",
                side_effect=lambda *a, **kw: next(it)))
            stack.enter_context(patch.object(
                mtproto, "_check_mask_backend_ready", return_value=mask_ready))
            return mtproto._select_domain(
                telemt_port=8443,
                current_domain=current_domain,
                current_mask_port=current_mask_port)

    def test_keep_own_site_enter_default(self):
        """Enter (пустой ввод → дефолт 0) → OwnSiteConfig(preserved=True)."""
        r = self._select([""], "telemt.example.com", 8444, mask_ready=True)
        self.assertIsInstance(r, mtproto.OwnSiteConfig)
        self.assertEqual(r.domain, "telemt.example.com")
        self.assertEqual(r.mask_port, 8444)
        self.assertEqual(r.mask_host, "127.0.0.1")
        self.assertTrue(r.preserved,
                        "сохранение текущей own-site установки — preserved=True")

    def test_keep_donor_domain(self):
        """Донор-режим: пункт 0 возвращает текущий домен как str."""
        r = self._select(["0"], "ivi.ru", 0)
        self.assertEqual(r, "ivi.ru")

    def test_explicit_zero_keeps(self):
        r = self._select(["0"], "telemt.example.com", 8444)
        self.assertIsInstance(r, mtproto.OwnSiteConfig)
        self.assertTrue(r.preserved)

    def test_keep_dead_nginx_decline_then_exit(self):
        """Nginx мёртв + отказ («N») → меню заново → выход «Q» без возврата
        preserved-конфига по мёртвому nginx без явного подтверждения."""
        r = self._select(["0", "N", "Q"], "telemt.example.com", 8444,
                         mask_ready=False)
        # «Q» — выход из выбора (прежнее поведение меню) — просто str,
        # НЕ preserved-OwnSiteConfig с мёртвым nginx.
        self.assertNotIsInstance(r, mtproto.OwnSiteConfig)

    def test_keep_dead_nginx_force_yes(self):
        """Nginx мёртв, но оператор настаивает («y») → preserved=True."""
        r = self._select(["0", "y"], "telemt.example.com", 8444,
                         mask_ready=False)
        self.assertIsInstance(r, mtproto.OwnSiteConfig)
        self.assertEqual(r.domain, "telemt.example.com")
        self.assertTrue(r.preserved)

    def test_no_current_domain_old_behavior(self):
        """Без current_domain дефолт — «1» (старое поведение не сломано):
        пустой Enter ведёт в подменю своего домена (input → мок)."""
        it = iter([""])
        with ExitStack() as stack:
            _ui_patches(stack, mtproto)
            stack.enter_context(patch.object(
                mtproto, "proto_ask",
                side_effect=lambda *a, **kw: next(it)))
            stack.enter_context(patch.object(
                mtproto, "_select_own_domain_submenu",
                return_value="fresh.example.com"))
            r = mtproto._select_domain(telemt_port=8443)
        self.assertEqual(r, "fresh.example.com")


# ─── B. _select_own_domain_submenu: нет молчаливого ivi.ru ─────────────────

class TestNoSilentIviFallback(unittest.TestCase):
    """Пустой/битый ввод домена больше не сбрасывает tls_domain на ivi.ru."""

    def _submenu(self, inputs, mode="2"):
        it = iter(inputs)
        with ExitStack() as stack:
            _ui_patches(stack, mtproto)
            stack.enter_context(patch.object(
                mtproto, "proto_ask",
                side_effect=lambda *a, **kw: next(it)))
            stack.enter_context(patch("builtins.input", side_effect=lambda *a: next(it)))
            stack.enter_context(patch.object(
                mtproto, "_setup_own_site",
                side_effect=lambda d, p: mtproto.OwnSiteConfig(
                    domain=d, mask_host="127.0.0.1", mask_port=8444)))
            return mtproto._select_own_domain_submenu(8443)

    def test_empty_input_then_valid(self):
        """Пустой Enter → переспрос → валидный домен (НЕ ivi.ru)."""
        r = self._submenu(["2", "", "telemt.example.com"])
        self.assertIsInstance(r, mtproto.OwnSiteConfig)
        self.assertEqual(r.domain, "telemt.example.com")
        self.assertNotEqual(r.domain, "ivi.ru")

    def test_invalid_then_valid(self):
        r = self._submenu(["1", "не домен", "my.example.org"])
        self.assertEqual(r, "my.example.org")

    def test_eof_raises_cancelled(self):
        """EOF (неинтерактивный запуск) → _Cancelled, конфиг не тронут."""
        with ExitStack() as stack:
            _ui_patches(stack, mtproto)
            stack.enter_context(patch.object(
                mtproto, "proto_ask", return_value="2"))
            stack.enter_context(patch("builtins.input",
                                      side_effect=EOFError))
            with self.assertRaises(mtproto._Cancelled):
                mtproto._select_own_domain_submenu(8443)


# ─── C. _setup_own_site: восстановление рабочего vhost при неудаче ─────────

class TestSetupOwnSiteVhostRestore(unittest.TestCase):
    """Неудача re-setup НЕ удаляет рабочий vhost — восстанавливает его."""

    def test_certbot_failure_restores_prev_vhost(self):
        """Рабочий vhost существовал; obtain_ssl_cert упал → vhost восстановлен
        байт-в-байт, _cleanup_own_site НЕ вызван."""
        from tests.test_telemt_nginx_fallback import _enter_mtproto_ui_patches

        tmp = tempfile.mkdtemp()
        conf_dir = Path(tmp) / "conf.d"
        conf_dir.mkdir()
        vhost = conf_dir / "telemt.example.com"
        prev_text = ("# WORKING VHOST\nserver {\n listen 8444 ssl;\n"
                     " server_name telemt.example.com;\n}\n")
        vhost.write_text(prev_text)

        mock_core = MagicMock()
        mock_core.PARAM_DOMAIN = "vless.example.com"
        mock_core.NGINX_CONF_DIR = conf_dir
        mock_core.find_nginx_bin = lambda: "/usr/sbin/nginx"
        mock_core._run = MagicMock(return_value=MagicMock(returncode=0, stderr=""))
        original_core = sys.modules.get("chimera._core")
        sys.modules["chimera._core"] = mock_core
        cleanup_calls = []
        try:
            with ExitStack() as stack:
                _enter_mtproto_ui_patches(stack, mtproto)
                stack.enter_context(patch.object(
                    mtproto, "_pick_local_nginx_port", return_value=8444))
                stack.enter_context(patch.object(
                    mtproto, "_cleanup_own_site",
                    side_effect=lambda d: cleanup_calls.append(d)))
                stack.enter_context(patch.object(
                    mtproto, "_rollback_own_site",
                    side_effect=mtproto._rollback_own_site))
                stack.enter_context(patch(
                    "chimera.modules.nginx_setup.setup_nginx_temp",
                    side_effect=lambda domain=None: vhost.write_text(
                        "# TEMP ACME VHOST\n")))
                stack.enter_context(patch(
                    "chimera.modules.ssl_certbot.obtain_ssl_cert",
                    side_effect=RuntimeError("rate limited")))
                result = mtproto._setup_own_site("telemt.example.com", 8443)
        finally:
            if original_core is not None:
                sys.modules["chimera._core"] = original_core
            else:
                sys.modules.pop("chimera._core", None)

        self.assertIsInstance(result, mtproto.OwnSiteConfig)
        self.assertEqual(result.mask_port, 0, "неудача certbot → откат")
        self.assertEqual(cleanup_calls, [],
                         "рабочий vhost НЕ удаляется (настройки домена не сброшены)")
        self.assertEqual(vhost.read_text(), prev_text,
                         "vhost восстановлен байт-в-байт из снапшота")

    def test_rollback_no_prev_vhost_full_cleanup(self):
        """Свежая установка (vhost не существовал) → прежний полный cleanup."""
        with ExitStack() as stack:
            _ui_patches(stack, mtproto)
            stack.enter_context(patch.object(
                mtproto, "_cleanup_own_site", return_value=None))
            mtproto._rollback_own_site("fresh.example.com", None)
        # _cleanup_own_site был вызван (patch.object с return_value —
        # проверяем через отдельный мок с записью):
        calls = []
        with patch.object(mtproto, "_cleanup_own_site",
                          side_effect=lambda d: calls.append(d)):
            mtproto._rollback_own_site("fresh.example.com", None)
        self.assertEqual(calls, ["fresh.example.com"])


if __name__ == "__main__":
    unittest.main()
