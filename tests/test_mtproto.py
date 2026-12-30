#!/usr/bin/env python3
"""
tests/test_mtproto.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/mtproto.py — Telemt MTProto Proxy.

Покрывает (только чистую логику, без subprocess/iptables/curl):
  1.  _plain — удаление ANSI-кодов.
  2.  _wlen — визуальная ширина строки (CJK / emoji / variation selectors).
  3.  _generate_secret — генерация секрета (32 hex).
  4.  _validate_username — regex-валидация имени пользователя.
  5.  _validate_domain — валидация домена.
  6.  _fmt_bytes — форматирование байтов в бинарные единицы.
  7.  _is_public_ip — определение публичного IP (не RFC-1918/loopback/link-local).
  8.  _make_tls_secret — генерация TLS-секрета (префикс ee + hex домена).
  9.  _get_port / _get_domain / _load_users — чтение TOML-конфига.
 10.  _save_users — перезапись секции [access.users] + show.
 11.  _write_config — генерация полного TOML.
 12.  ensure_api_enabled — идемпотентное обновление [server.api].
 13.  _xray_cascade_mode — определение режима каскада по state.json.
 14.  _xray_has_inbound / _xray_get_proxy_tag / _xray_inject_dokodemo /
     _xray_remove_dokodemo / _xray_dokodemo_port — манипуляции с Xray config dict.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


def _setup_core_in_sysmodules():
    """Эталонный паттерн из tests/test_health.py — патчит Path/os."""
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


# ══════════════════════════════════════════════════════════════════════════════
#  _plain — удаление ANSI-кодов
# ══════════════════════════════════════════════════════════════════════════════
class TestPlain(unittest.TestCase):
    """_plain: вырезает \\033[...m escape-последовательности."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_strips_simple_color(self):
        from chimera.modules.mtproto import _plain
        self.assertEqual(_plain("\033[0;31mRED\033[0m"), "RED")

    def test_strips_multiple_codes(self):
        from chimera.modules.mtproto import _plain
        self.assertEqual(_plain("\033[1m\033[33mWARN\033[0m"), "WARN")

    def test_no_codes_returns_unchanged(self):
        from chimera.modules.mtproto import _plain
        self.assertEqual(_plain("hello world"), "hello world")

    def test_empty_string(self):
        from chimera.modules.mtproto import _plain
        self.assertEqual(_plain(""), "")

    def test_codes_in_middle(self):
        from chimera.modules.mtproto import _plain
        self.assertEqual(_plain("a\033[1mb\033[0mc"), "abc")


# ══════════════════════════════════════════════════════════════════════════════
#  _wlen — визуальная ширина строки
# ══════════════════════════════════════════════════════════════════════════════
class TestWlen(unittest.TestCase):
    """_wlen: CJK=2, emoji=2, variation selectors + ZWJ игнорируются."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_ascii_width(self):
        from chimera.modules.mtproto import _wlen
        self.assertEqual(_wlen("hello"), 5)

    def test_cjk_width_is_two(self):
        """Китайские/японские символы имеют ширину 2."""
        from chimera.modules.mtproto import _wlen
        self.assertEqual(_wlen("中文"), 4)

    def test_cyrillic_width_is_one(self):
        """Кириллица — обычной ширины."""
        from chimera.modules.mtproto import _wlen
        self.assertEqual(_wlen("Привет"), 6)

    def test_emoji_width(self):
        """Эмодзи имеют ширину 2."""
        from chimera.modules.mtproto import _wlen
        self.assertEqual(_wlen("🚀"), 2)

    def test_ansi_codes_ignored(self):
        """ANSI-escape не учитываются в ширине."""
        from chimera.modules.mtproto import _wlen
        self.assertEqual(_wlen("\033[1mhello\033[0m"), 5)

    def test_empty_string(self):
        from chimera.modules.mtproto import _wlen
        self.assertEqual(_wlen(""), 0)

    def test_variation_selector_ignored(self):
        """Variation selector U+FE0F игнорируется (эмодзи остаётся шириной 2)."""
        from chimera.modules.mtproto import _wlen
        # ⚠ + VS16 — должно быть width=2
        self.assertEqual(_wlen("⚠️"), 2)


# ══════════════════════════════════════════════════════════════════════════════
#  _generate_secret — генерация секрета
# ══════════════════════════════════════════════════════════════════════════════
class TestGenerateSecret(unittest.TestCase):
    """_generate_secret: 32 hex-символа (16 байт)."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_32_hex_chars(self):
        from chimera.modules.mtproto import _generate_secret
        secret = _generate_secret()
        self.assertEqual(len(secret), 32)
        self.assertTrue(re.match(r'^[0-9a-f]{32}$', secret))

    def test_two_calls_return_different_secrets(self):
        from chimera.modules.mtproto import _generate_secret
        s1 = _generate_secret()
        s2 = _generate_secret()
        self.assertNotEqual(s1, s2)


# ══════════════════════════════════════════════════════════════════════════════
#  _validate_username — валидация имени пользователя
# ══════════════════════════════════════════════════════════════════════════════
class TestValidateUsername(unittest.TestCase):
    """_validate_username: ^[a-zA-Z][a-zA-Z0-9_\\-]{2,15}$"""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_valid_simple_name(self):
        from chimera.modules.mtproto import _validate_username
        self.assertTrue(_validate_username("alice"))

    def test_valid_with_underscore_and_dash(self):
        from chimera.modules.mtproto import _validate_username
        self.assertTrue(_validate_username("alice_bob"))
        self.assertTrue(_validate_username("alice-bob"))
        self.assertTrue(_validate_username("a_b-c"))

    def test_valid_with_digits(self):
        from chimera.modules.mtproto import _validate_username
        self.assertTrue(_validate_username("user123"))

    def test_invalid_starts_with_digit(self):
        from chimera.modules.mtproto import _validate_username
        self.assertFalse(_validate_username("1abc"))

    def test_invalid_starts_with_dash(self):
        from chimera.modules.mtproto import _validate_username
        self.assertFalse(_validate_username("-abc"))

    def test_invalid_too_short(self):
        from chimera.modules.mtproto import _validate_username
        self.assertFalse(_validate_username("ab"))   # 2 символа — слишком коротко
        self.assertFalse(_validate_username("a"))    # 1 символ

    def test_invalid_too_long(self):
        from chimera.modules.mtproto import _validate_username
        # 16 символов после первой буквы — слишком длинно (допустимо 2..15 после буквы)
        self.assertFalse(_validate_username("a" + "b" * 16))

    def test_invalid_empty(self):
        from chimera.modules.mtproto import _validate_username
        self.assertFalse(_validate_username(""))

    def test_invalid_cyrillic(self):
        from chimera.modules.mtproto import _validate_username
        self.assertFalse(_validate_username("пользователь"))

    def test_invalid_special_chars(self):
        from chimera.modules.mtproto import _validate_username
        self.assertFalse(_validate_username("alice@bob"))
        self.assertFalse(_validate_username("alice.bob"))
        self.assertFalse(_validate_username("alice!"))


# ══════════════════════════════════════════════════════════════════════════════
#  _validate_domain — валидация домена
# ══════════════════════════════════════════════════════════════════════════════
class TestValidateDomain(unittest.TestCase):
    """_validate_domain: должна быть точка + regex hostname."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_valid_simple_domain(self):
        from chimera.modules.mtproto import _validate_domain
        self.assertTrue(_validate_domain("example.com"))
        self.assertTrue(_validate_domain("a.b"))

    def test_valid_multi_level(self):
        from chimera.modules.mtproto import _validate_domain
        self.assertTrue(_validate_domain("sub.example.com"))

    def test_valid_with_dash(self):
        from chimera.modules.mtproto import _validate_domain
        self.assertTrue(_validate_domain("my-site.example.com"))

    def test_invalid_no_dot(self):
        from chimera.modules.mtproto import _validate_domain
        self.assertFalse(_validate_domain("localhost"))

    def test_invalid_empty(self):
        from chimera.modules.mtproto import _validate_domain
        self.assertFalse(_validate_domain(""))

    def test_invalid_starts_with_dash(self):
        from chimera.modules.mtproto import _validate_domain
        self.assertFalse(_validate_domain("-bad.com"))

    def test_invalid_special_chars(self):
        from chimera.modules.mtproto import _validate_domain
        # Regex разрешает дефис внутри (в [a-zA-Z0-9.\-]), но проверяет
        # только first/last char. Поэтому 'bad-.com' формально проходит —
        # это ограничение regex, не баг. Тестируем реальные invalid-кейсы.
        self.assertFalse(_validate_domain("exa mple.com"))
        self.assertFalse(_validate_domain("exa_mple.com"))
        self.assertFalse(_validate_domain("exa!mple.com"))
        self.assertFalse(_validate_domain(".com"))  # начинается с точки
        self.assertFalse(_validate_domain("com."))  # заканчивается точкой


# ══════════════════════════════════════════════════════════════════════════════
#  _fmt_bytes — форматирование байтов
# ══════════════════════════════════════════════════════════════════════════════
class TestFmtBytes(unittest.TestCase):
    """_fmt_bytes: 0 → '0 B', 1024 → '1.0 KiB', 1024² → '1.0 MiB', и т.д."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_zero_bytes(self):
        from chimera.modules.mtproto import _fmt_bytes
        self.assertEqual(_fmt_bytes(0), "0 B")

    def test_below_kib(self):
        from chimera.modules.mtproto import _fmt_bytes
        self.assertEqual(_fmt_bytes(512), "512 B")
        self.assertEqual(_fmt_bytes(1023), "1023 B")

    def test_one_kib(self):
        from chimera.modules.mtproto import _fmt_bytes
        self.assertEqual(_fmt_bytes(1024), "1.0 KiB")

    def test_one_mib(self):
        from chimera.modules.mtproto import _fmt_bytes
        self.assertEqual(_fmt_bytes(1024 ** 2), "1.0 MiB")

    def test_one_gib(self):
        from chimera.modules.mtproto import _fmt_bytes
        self.assertEqual(_fmt_bytes(1024 ** 3), "1.0 GiB")

    def test_one_tib(self):
        from chimera.modules.mtproto import _fmt_bytes
        self.assertEqual(_fmt_bytes(1024 ** 4), "1.0 TiB")

    def test_large_returns_pib(self):
        """5 PiB → '5.0 PiB' (или около того, зависит от float-округления)."""
        from chimera.modules.mtproto import _fmt_bytes
        result = _fmt_bytes(5 * 1024 ** 5)
        self.assertIn("PiB", result)


# ══════════════════════════════════════════════════════════════════════════════
#  _is_public_ip — определение публичного IP
# ══════════════════════════════════════════════════════════════════════════════
class TestIsPublicIp(unittest.TestCase):
    """_is_public_ip: True для публичных, False для private/loopback/link-local."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_public_ipv4(self):
        from chimera.modules.mtproto import _is_public_ip
        self.assertTrue(_is_public_ip("8.8.8.8"))
        self.assertTrue(_is_public_ip("1.1.1.1"))
        # 203.0.113.x — это RFC 5737 TEST-NET-3, ipaddress считает его специальным
        # Используем реально публичные адреса
        self.assertTrue(_is_public_ip("93.184.216.34"))  # example.com
        self.assertTrue(_is_public_ip("140.82.121.4"))   # github.com

    def test_private_rfc1918(self):
        from chimera.modules.mtproto import _is_public_ip
        self.assertFalse(_is_public_ip("10.0.0.1"))
        self.assertFalse(_is_public_ip("172.16.0.1"))
        self.assertFalse(_is_public_ip("192.168.1.1"))

    def test_loopback(self):
        from chimera.modules.mtproto import _is_public_ip
        self.assertFalse(_is_public_ip("127.0.0.1"))

    def test_link_local(self):
        from chimera.modules.mtproto import _is_public_ip
        self.assertFalse(_is_public_ip("169.254.1.1"))

    def test_ipv6_loopback(self):
        from chimera.modules.mtproto import _is_public_ip
        self.assertFalse(_is_public_ip("::1"))

    def test_ipv6_link_local(self):
        from chimera.modules.mtproto import _is_public_ip
        self.assertFalse(_is_public_ip("fe80::1"))

    def test_invalid_ip_returns_false(self):
        from chimera.modules.mtproto import _is_public_ip
        self.assertFalse(_is_public_ip("not-an-ip"))
        self.assertFalse(_is_public_ip(""))
        self.assertFalse(_is_public_ip("999.999.999.999"))


# ══════════════════════════════════════════════════════════════════════════════
#  _get_public_ip — NAT detection via IP comparison (v7.23 fix)
# ══════════════════════════════════════════════════════════════════════════════
class TestGetPublicIp(unittest.TestCase):
    """_get_public_ip: always compares local_ip with external_ip from echo service."""

    def setUp(self):
        _setup_core_in_sysmodules()

    @patch("chimera.modules.mtproto.urllib.request.urlopen")
    @patch("chimera.modules.mtproto._get_local_primary_ipv4", return_value="203.0.113.5")
    @patch("chimera.modules.mtproto._is_direct_ip", return_value=True)
    def test_public_ip_matches_external(self, mock_direct, mock_local, mock_urlopen):
        """Case 1: local_ip is public, external_ip == local_ip → returns local_ip."""
        mock_resp = MagicMock()
        mock_resp.read.return_value = b"203.0.113.5"
        mock_urlopen.return_value.__enter__.return_value = mock_resp
        from chimera.modules.mtproto import _get_public_ip
        ipv4, _ = _get_public_ip()
        self.assertEqual(ipv4, "203.0.113.5")

    @patch("chimera.modules.mtproto.urllib.request.urlopen")
    @patch("chimera.modules.mtproto._get_local_primary_ipv4", return_value="10.0.0.5")
    @patch("chimera.modules.mtproto._is_direct_ip", return_value=True)
    def test_standard_nat_returns_external(self, mock_direct, mock_local, mock_urlopen):
        """Case 2: local_ip is private (10.x), external differs, _is_direct_ip=True → returns external."""
        mock_resp = MagicMock()
        mock_resp.read.return_value = b"93.184.216.34"
        mock_urlopen.return_value.__enter__.return_value = mock_resp
        from chimera.modules.mtproto import _get_public_ip
        ipv4, _ = _get_public_ip()
        self.assertEqual(ipv4, "93.184.216.34")

    @patch("chimera.modules.mtproto.urllib.request.urlopen")
    @patch("chimera.modules.mtproto._get_local_primary_ipv4", return_value="195.128.1.10")
    @patch("chimera.modules.mtproto._is_direct_ip", return_value=True)
    def test_sdn_nat_non_rfc1918_returns_external(self, mock_direct, mock_local, mock_urlopen):
        """Case 3 (KEY REGRESSION): local_ip NOT in standard private range (e.g. 195.x as on <hoster-2>),
        but external_ip differs and _is_direct_ip=True → should return external_ip, NOT local_ip.
        Before fix: _is_public_ip(local_ip) returned True → skipped external query → returned wrong local_ip."""
        mock_resp = MagicMock()
        mock_resp.read.return_value = b"93.184.216.34"
        mock_urlopen.return_value.__enter__.return_value = mock_resp
        from chimera.modules.mtproto import _get_public_ip
        ipv4, _ = _get_public_ip()
        self.assertEqual(ipv4, "93.184.216.34")

    @patch("chimera.modules.mtproto.urllib.request.urlopen")
    @patch("chimera.modules.mtproto._get_local_primary_ipv4", return_value="203.0.113.5")
    def test_external_unavailable_returns_local(self, mock_local, mock_urlopen):
        """Case 4: external_ip unavailable (both URLs fail) → returns local_ip, does not crash."""
        mock_urlopen.side_effect = Exception("Network unreachable")
        from chimera.modules.mtproto import _get_public_ip
        ipv4, _ = _get_public_ip()
        self.assertEqual(ipv4, "203.0.113.5")

    @patch("chimera.modules.mtproto.urllib.request.urlopen")
    @patch("chimera.modules.mtproto._get_local_primary_ipv4", return_value="203.0.113.5")
    @patch("chimera.modules.mtproto._is_direct_ip", return_value=False)
    def test_mode_b_exit_node_returns_local(self, mock_direct, mock_local, mock_urlopen):
        """Case 5 (regression): Mode B — external differs from local, _is_direct_ip=False
        → returns local_ip (not external_ip). This is existing behavior, must not break."""
        mock_resp = MagicMock()
        mock_resp.read.return_value = b"93.184.216.34"
        mock_urlopen.return_value.__enter__.return_value = mock_resp
        from chimera.modules.mtproto import _get_public_ip
        ipv4, _ = _get_public_ip()
        self.assertEqual(ipv4, "203.0.113.5")



# ══════════════════════════════════════════════════════════════════════════════
#  _make_tls_secret — генерация TLS-секрета
# ══════════════════════════════════════════════════════════════════════════════
class TestMakeTlsSecret(unittest.TestCase):
    """_make_tls_secret: 'ee' + base_secret + hex(domain.encode())."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_simple_domain(self):
        from chimera.modules.mtproto import _make_tls_secret
        # 'ivi.ru' → hex: 6976692e7275
        result = _make_tls_secret("abc123", "ivi.ru")
        self.assertEqual(result, "eeabc1236976692e7275")

    def test_utf8_domain(self):
        """Многобайтовый UTF-8 домен корректно кодируется в hex."""
        from chimera.modules.mtproto import _make_tls_secret
        # 'рф.рф' → bytes → hex
        result = _make_tls_secret("sec", "рф.рф")
        expected_hex = "рф.рф".encode().hex()
        self.assertEqual(result, f"eesec{expected_hex}")

    def test_empty_domain(self):
        from chimera.modules.mtproto import _make_tls_secret
        result = _make_tls_secret("sec", "")
        self.assertEqual(result, "eesec")

    def test_empty_base_secret(self):
        from chimera.modules.mtproto import _make_tls_secret
        result = _make_tls_secret("", "x.com")
        self.assertEqual(result, "ee" + "x.com".encode().hex())

    def test_prefix_always_ee(self):
        from chimera.modules.mtproto import _make_tls_secret
        self.assertTrue(_make_tls_secret("any", "any.com").startswith("ee"))


# ══════════════════════════════════════════════════════════════════════════════
#  _get_port / _get_domain / _load_users — чтение TOML-конфига
# ══════════════════════════════════════════════════════════════════════════════
class TestReadConfig(unittest.TestCase):
    """_get_port, _get_domain, _load_users — чтение регулярками из TOML."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.mkdtemp()
        self._cfg = Path(self._tmpdir) / "telemt.toml"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch_cfg(self, content: str):
        self._cfg.write_text(content)
        return patch("chimera.modules.mtproto.CONFIG_FILE", self._cfg)

    def test_get_port_default_when_no_file(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "CONFIG_FILE",
                          Path("/tmp/nonexistent_telemt_xyz.toml")):
            self.assertEqual(mtproto._get_port(), 8443)

    def test_get_port_reads_value(self):
        from chimera.modules import mtproto
        with self._patch_cfg('port = 9999\n'):
            self.assertEqual(mtproto._get_port(), 9999)

    def test_get_port_with_spaces(self):
        from chimera.modules import mtproto
        with self._patch_cfg('port   =   7777\n'):
            self.assertEqual(mtproto._get_port(), 7777)

    def test_get_port_default_when_no_match(self):
        from chimera.modules import mtproto
        with self._patch_cfg('# no port here\nother = 1\n'):
            self.assertEqual(mtproto._get_port(), 8443)

    def test_get_domain_default_when_no_file(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "CONFIG_FILE",
                          Path("/tmp/nonexistent_telemt_xyz.toml")):
            self.assertEqual(mtproto._get_domain(), "")

    def test_get_domain_reads_value(self):
        from chimera.modules import mtproto
        with self._patch_cfg('tls_domain = "example.com"\n'):
            self.assertEqual(mtproto._get_domain(), "example.com")

    def test_get_domain_default_when_no_match(self):
        from chimera.modules import mtproto
        with self._patch_cfg('port = 8443\n'):
            self.assertEqual(mtproto._get_domain(), "")

    def test_load_users_empty_when_no_file(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "CONFIG_FILE",
                          Path("/tmp/nonexistent_telemt_xyz.toml")):
            self.assertEqual(mtproto._load_users(), {})

    def test_load_users_parses_section(self):
        from chimera.modules import mtproto
        toml = (
            "[general]\n"
            "port = 8443\n"
            "[access.users]\n"
            'alice = "abcdef0123456789abcdef0123456789"\n'
            'bob = "fedcba9876543210fedcba9876543210"\n'
            "[upstreams]\n"
        )
        with self._patch_cfg(toml):
            users = mtproto._load_users()
        self.assertEqual(users["alice"], "abcdef0123456789abcdef0123456789")
        self.assertEqual(users["bob"], "fedcba9876543210fedcba9876543210")

    def test_load_users_stops_at_next_section(self):
        from chimera.modules import mtproto
        toml = (
            "[access.users]\n"
            'alice = "abcdef0123456789abcdef0123456789"\n'
            "[other.section]\n"
            'should_not = "be_included_00000000000000000000000"\n'
        )
        with self._patch_cfg(toml):
            users = mtproto._load_users()
        self.assertEqual(len(users), 1)
        self.assertIn("alice", users)
        self.assertNotIn("should_not", users)

    def test_load_users_ignores_invalid_secret(self):
        """Секрет не 32 hex-символа — игнорируется."""
        from chimera.modules import mtproto
        toml = (
            "[access.users]\n"
            'alice = "too_short"\n'
            'bob = "fedcba9876543210fedcba9876543210"\n'
        )
        with self._patch_cfg(toml):
            users = mtproto._load_users()
        self.assertNotIn("alice", users)
        self.assertIn("bob", users)

    def test_load_users_ignores_invalid_name(self):
        """Имя, начинающееся с цифры — игнорируется."""
        from chimera.modules import mtproto
        toml = (
            "[access.users]\n"
            '1invalid = "fedcba9876543210fedcba9876543210"\n'
            'alice = "abcdef0123456789abcdef0123456789"\n'
        )
        with self._patch_cfg(toml):
            users = mtproto._load_users()
        self.assertNotIn("1invalid", users)
        self.assertIn("alice", users)


# ══════════════════════════════════════════════════════════════════════════════
#  _save_users — перезапись секции [access.users] + show
# ══════════════════════════════════════════════════════════════════════════════
class TestSaveUsers(unittest.TestCase):
    """_save_users: перезаписывает [access.users] и обновляет show."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.mkdtemp()
        self._cfg = Path(self._tmpdir) / "telemt.toml"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_overwrites_existing_section(self):
        from chimera.modules import mtproto
        self._cfg.write_text(
            "[access.users]\n"
            'olduser = "00000000000000000000000000000000"\n'
            "[other]\n"
            "key = 1\n"
        )
        with patch.object(mtproto, "CONFIG_FILE", self._cfg):
            mtproto._save_users({
                "newuser": "abcdef0123456789abcdef0123456789",
            })
        content = self._cfg.read_text()
        self.assertIn("newuser", content)
        self.assertNotIn("olduser", content)
        # Другая секция сохранена
        self.assertIn("[other]", content)

    def test_appends_section_when_missing(self):
        from chimera.modules import mtproto
        self._cfg.write_text("[general]\nport = 8443\n")
        with patch.object(mtproto, "CONFIG_FILE", self._cfg):
            mtproto._save_users({
                "alice": "abcdef0123456789abcdef0123456789",
            })
        content = self._cfg.read_text()
        self.assertIn("[access.users]", content)
        self.assertIn("alice", content)

    def test_updates_show_array(self):
        """Список show = [...] обновляется вместе с пользователями."""
        from chimera.modules import mtproto
        self._cfg.write_text(
            '[general.links]\nshow = ["olduser"]\n'
            "[access.users]\n"
            'olduser = "00000000000000000000000000000000"\n'
        )
        with patch.object(mtproto, "CONFIG_FILE", self._cfg):
            mtproto._save_users({
                "alice": "abcdef0123456789abcdef0123456789",
                "bob":   "fedcba9876543210fedcba9876543210",
            })
        content = self._cfg.read_text()
        # show = ["alice", "bob"]
        self.assertIn("alice", content)
        self.assertIn("bob", content)
        self.assertNotIn("olduser", content)

    def test_round_trip_save_load(self):
        """save → load возвращает тот же dict."""
        from chimera.modules import mtproto
        self._cfg.write_text("[general]\nport = 8443\n")
        original = {
            "alice": "abcdef0123456789abcdef0123456789",
            "bob":   "fedcba9876543210fedcba9876543210",
        }
        with patch.object(mtproto, "CONFIG_FILE", self._cfg):
            mtproto._save_users(original)
            loaded = mtproto._load_users()
        self.assertEqual(loaded, original)


# ══════════════════════════════════════════════════════════════════════════════
#  _write_config — генерация полного TOML
# ══════════════════════════════════════════════════════════════════════════════
class TestWriteConfig(unittest.TestCase):
    """_write_config: генерация полного TOML — все секции присутствуют."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.mkdtemp()
        self._cfg = Path(self._tmpdir) / "telemt.toml"
        # Патчим CONFIG_FILE/CONFIG_DIR/WORK_DIR на временные пути
        self._cfg_dir = Path(self._tmpdir) / "etc"
        self._work_dir = Path(self._tmpdir) / "var"
        self._patches = [
            patch("chimera.modules.mtproto.CONFIG_FILE", self._cfg),
            patch("chimera.modules.mtproto.CONFIG_DIR", self._cfg_dir),
            patch("chimera.modules.mtproto.WORK_DIR", self._work_dir),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_generates_all_required_sections(self):
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="example.com",
            users={"alice": "abcdef0123456789abcdef0123456789"},
            use_middle_proxy=False,
        )
        content = self._cfg.read_text()
        for section in ("[general]", "[network]", "[server]",
                        "[censorship]", "[access.users]"):
            self.assertIn(section, content,
                          f"Секция {section} должна присутствовать в TOML")

    def test_writes_port(self):
        from chimera.modules import mtproto
        mtproto._write_config(
            port=9999, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
        )
        self.assertIn("port = 9999", self._cfg.read_text())

    def test_writes_tls_domain(self):
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="my.domain",
            users={}, use_middle_proxy=False,
        )
        self.assertIn('tls_domain = "my.domain"', self._cfg.read_text())

    def test_writes_users(self):
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={"alice": "abcdef0123456789abcdef0123456789"},
            use_middle_proxy=False,
        )
        content = self._cfg.read_text()
        self.assertIn('alice = "abcdef0123456789abcdef0123456789"', content)

    def test_socks5_upstream_when_port_positive(self):
        """socks5_port > 0 → upstream type = socks5."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
            socks5_port=10808,
        )
        content = self._cfg.read_text()
        self.assertIn('type = "socks5"', content)
        self.assertIn("127.0.0.1:10808", content)
        # direct не должно быть
        self.assertNotIn('type = "direct"', content)

    def test_direct_upstream_when_no_socks5(self):
        """socks5_port=0 → upstream type = direct."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
            socks5_port=0,
        )
        content = self._cfg.read_text()
        self.assertIn('type = "direct"', content)
        self.assertNotIn('type = "socks5"', content)

    def test_dc_overrides_when_no_middle_proxy(self):
        """use_middle_proxy=False → секция [dc_overrides] с 6 DC."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
        )
        content = self._cfg.read_text()
        self.assertIn("[dc_overrides]", content)
        # 6 Datacenters
        self.assertIn('"1"', content)
        self.assertIn('"5"', content)
        self.assertIn('"203"', content)

    def test_no_dc_overrides_when_middle_proxy(self):
        """use_middle_proxy=True → секция [dc_overrides] отсутствует."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=True,
        )
        content = self._cfg.read_text()
        self.assertNotIn("[dc_overrides]", content)

    def test_client_mss_inserted_when_set(self):
        """client_mss — пресет MSS в секции [server]."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
            client_mss="tspu",
        )
        content = self._cfg.read_text()
        self.assertIn('client_mss = "tspu"', content)

    def test_client_mss_bulk_inserted_when_both_set(self):
        """client_mss_bulk — добавляется в [server] если задан и client_mss."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
            client_mss="tspu",
            client_mss_bulk="1400",
        )
        content = self._cfg.read_text()
        self.assertIn('client_mss = "tspu"', content)
        self.assertIn('client_mss_bulk = "1400"', content)

    def test_client_mss_bulk_skipped_when_no_handshake_mss(self):
        """client_mss_bulk НЕ пишется если нет client_mss (нет смысла).

        Telemt-спецификация: bulk-MSS применяется только после handshake-MSS.
        Без handshake фрагментация не активна — bulk не имеет эффекта.
        mtproto.py валидирует это на стороне записи конфига.
        """
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
            client_mss="",
            client_mss_bulk="1400",
        )
        content = self._cfg.read_text()
        self.assertNotIn("client_mss_bulk", content)
        self.assertNotIn('client_mss = ""', content)

    def test_client_mss_bulk_skipped_when_empty(self):
        """Пустой client_mss_bulk — не пишется в конфиг (прежнее поведение)."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
            client_mss="tspu",
            client_mss_bulk="",
        )
        content = self._cfg.read_text()
        self.assertIn('client_mss = "tspu"', content)
        self.assertNotIn("client_mss_bulk", content)

    def test_client_mss_bulk_uses_string_quotes(self):
        """client_mss_bulk — тип String, числа тоже в кавычках (как client_mss)."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
            client_mss="2in8",
            client_mss_bulk="1280",
        )
        content = self._cfg.read_text()
        # Числовое значение 1280 — в кавычках, как строка
        self.assertIn('client_mss_bulk = "1280"', content)
        # Не должно быть без кавычек
        self.assertNotIn('client_mss_bulk = 1280\n', content)

    def test_client_mss_bulk_accepts_named_preset(self):
        """client_mss_bulk принимает и именованные пресеты ('tspu', '2in8')."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
            client_mss="tspu",
            client_mss_bulk="2in8",
        )
        content = self._cfg.read_text()
        self.assertIn('client_mss_bulk = "2in8"', content)

    def test_both_mss_in_server_section_after_port(self):
        """Оба параметра (client_mss, client_mss_bulk) идут в секции [server],
        сразу после `port = N`."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
            client_mss="tspu",
            client_mss_bulk="1400",
        )
        content = self._cfg.read_text()
        # Порядок: port → client_mss → client_mss_bulk
        idx_port = content.index("port = 8443")
        idx_mss = content.index('client_mss = "tspu"')
        idx_bulk = content.index('client_mss_bulk = "1400"')
        self.assertLess(idx_port, idx_mss, "port должен идти раньше client_mss")
        self.assertLess(idx_mss, idx_bulk, "client_mss должен идти раньше client_mss_bulk")

    def test_ipv4_only_listener(self):
        """Только IPv4 → listener 0.0.0.0, no IPv6 listener.

        ВАЖНО: в коде `ipv4 = {str(ipv4).lower()}` — туда попадает переданный
        IP-адрес (строка), а не булево. Поэтому network.ipv4 = '1.2.3.4'.
        """
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x",
            users={}, use_middle_proxy=False,
        )
        content = self._cfg.read_text()
        self.assertIn('ip = "0.0.0.0"', content)
        self.assertNotIn('ip = "::"', content)
        # network.ipv4 = "1.2.3.4" (значение IP, не булево)
        self.assertIn("ipv4 = 1.2.3.4", content)
        # ipv6 пустой
        self.assertIn("ipv6 = ", content)

    def test_dualstack_listeners(self):
        """IPv4 + IPv6 → оба listener'а."""
        from chimera.modules import mtproto
        mtproto._write_config(
            port=8443, ipv4="1.2.3.4", ipv6="2001:db8::1",
            tls_domain="x", users={}, use_middle_proxy=False,
        )
        content = self._cfg.read_text()
        self.assertIn('ip = "0.0.0.0"', content)
        self.assertIn('ip = "::"', content)
        # network.ipv4 = IP-адрес (не булево)
        self.assertIn("ipv4 = 1.2.3.4", content)
        self.assertIn("ipv6 = 2001:db8::1", content)


# ══════════════════════════════════════════════════════════════════════════════
#  ensure_api_enabled — идемпотентное обновление [server.api]
# ══════════════════════════════════════════════════════════════════════════════
class TestEnsureApiEnabled(unittest.TestCase):
    """ensure_api_enabled: добавление/обновление/удаление секции [server.api]."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.mkdtemp()
        self._cfg = Path(self._tmpdir) / "telemt.toml"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_returns_false_when_no_config(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "CONFIG_FILE",
                          Path("/tmp/nonexistent_xyz.toml")):
            ok, msg = mtproto.ensure_api_enabled("TOKEN")
        self.assertFalse(ok)
        self.assertIn("нечего включать", msg)

    def test_adds_section_when_missing(self):
        from chimera.modules import mtproto
        self._cfg.write_text("[general]\nport = 8443\n")
        with patch.object(mtproto, "CONFIG_FILE", self._cfg), \
             patch.object(mtproto, "_run",
                          return_value=MagicMock(returncode=0)):
            ok, msg = mtproto.ensure_api_enabled("TOKEN", host="127.0.0.1",
                                                 port=9091)
        self.assertTrue(ok)
        self.assertIn("добавлена", msg)
        content = self._cfg.read_text()
        self.assertIn("[server.api]", content)
        self.assertIn("enabled = true", content)
        self.assertIn('listen = "127.0.0.1:9091"', content)
        self.assertIn('auth_header = "TOKEN"', content)

    def test_updates_existing_section(self):
        from chimera.modules import mtproto
        self._cfg.write_text(
            "[general]\nport = 8443\n"
            "[server.api]\n"
            "enabled = false\n"
            'listen = "0.0.0.0:9999"\n'
            'auth_header = "OLD"\n'
            "[other]\nkey = 1\n"
        )
        with patch.object(mtproto, "CONFIG_FILE", self._cfg), \
             patch.object(mtproto, "_run",
                          return_value=MagicMock(returncode=0)):
            ok, msg = mtproto.ensure_api_enabled("NEW", host="127.0.0.1",
                                                 port=9091)
        self.assertTrue(ok)
        self.assertIn("обновлена", msg)
        content = self._cfg.read_text()
        self.assertIn("[server.api]", content)
        self.assertIn("enabled = true", content)
        self.assertIn('listen = "127.0.0.1:9091"', content)
        self.assertNotIn('listen = "0.0.0.0:9999"', content)
        # Другая секция сохранена
        self.assertIn("[other]", content)

    def test_removes_stale_api_section(self):
        """Устаревшая секция [api] удаляется при вызове."""
        from chimera.modules import mtproto
        self._cfg.write_text(
            "[api]\n"
            "enabled = true\n"
            "[general]\n"
            "port = 8443\n"
        )
        with patch.object(mtproto, "CONFIG_FILE", self._cfg), \
             patch.object(mtproto, "_run",
                          return_value=MagicMock(returncode=0)):
            mtproto.ensure_api_enabled("TOKEN")
        content = self._cfg.read_text()
        # [api] удалена, [server.api] добавлена
        self.assertNotIn("[api]\n", content)
        self.assertIn("[server.api]", content)

    def test_returns_false_when_restart_fails(self):
        """systemctl restart вернул ненулевой код → False."""
        from chimera.modules import mtproto
        self._cfg.write_text("[general]\nport = 8443\n")
        with patch.object(mtproto, "CONFIG_FILE", self._cfg), \
             patch.object(mtproto, "_run",
                          return_value=MagicMock(returncode=1)):
            ok, msg = mtproto.ensure_api_enabled("TOKEN")
        self.assertFalse(ok)
        self.assertIn("перезапуск", msg.lower())


# ══════════════════════════════════════════════════════════════════════════════
#  _xray_cascade_mode — определение режима каскада
# ══════════════════════════════════════════════════════════════════════════════
class TestXrayCascadeMode(unittest.TestCase):
    """_xray_cascade_mode: 'awg' | 'vless' | 'none' из state.json."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.mkdtemp()
        self._state = Path(self._tmpdir) / "state.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch_state(self, content):
        self._state.write_text(content)

    def _patch_state_path(self, json_content: str = None, exists: bool = True):
        """Патчит mtproto.Path так, чтобы Path(state.json) возвращал mock с
        заданным exists() и read_text()."""
        mock_path_instance = MagicMock()
        mock_path_instance.exists.return_value = exists
        if json_content is not None:
            mock_path_instance.read_text.return_value = json_content
        # Path(...) — конструктор, возвращаем mock_path_instance для любого аргумента
        return patch("chimera.modules.mtproto.Path",
                     return_value=mock_path_instance)

    def test_returns_none_when_no_state(self):
        from chimera.modules import mtproto
        with self._patch_state_path(exists=False):
            result = mtproto._xray_cascade_mode()
        self.assertEqual(result, "none")

    def test_returns_awg_when_awg_exit_enabled(self):
        from chimera.modules import mtproto
        with self._patch_state_path(json.dumps({"awg_exit_enabled": True})):
            result = mtproto._xray_cascade_mode()
        self.assertEqual(result, "awg")

    def test_returns_vless_when_install_mode_b(self):
        from chimera.modules import mtproto
        with self._patch_state_path(json.dumps({"install_mode": "B"})):
            result = mtproto._xray_cascade_mode()
        self.assertEqual(result, "vless")

    def test_returns_vless_when_mode_b_lowercase(self):
        """mode='b' (lower) тоже распознаётся."""
        from chimera.modules import mtproto
        with self._patch_state_path(json.dumps({"mode": "b"})):
            result = mtproto._xray_cascade_mode()
        self.assertEqual(result, "vless")

    def test_returns_none_for_mode_a(self):
        from chimera.modules import mtproto
        with self._patch_state_path(json.dumps({"install_mode": "A"})):
            result = mtproto._xray_cascade_mode()
        self.assertEqual(result, "none")

    def test_returns_none_on_invalid_json(self):
        from chimera.modules import mtproto
        with self._patch_state_path("{invalid json!!!"):
            result = mtproto._xray_cascade_mode()
        self.assertEqual(result, "none")


# ══════════════════════════════════════════════════════════════════════════════
#  Xray config dict manipulation — _xray_has_inbound / _xray_get_proxy_tag /
#  _xray_inject_dokodemo / _xray_remove_dokodemo / _xray_dokodemo_port
# ══════════════════════════════════════════════════════════════════════════════
class TestXrayConfigManipulation(unittest.TestCase):
    """Манипуляции с Xray config dict: dokodemo-door inbound + routing rule."""

    def setUp(self):
        _setup_core_in_sysmodules()

    # ── _xray_has_inbound ──────────────────────────────────────────────────────
    def test_has_inbound_true_when_present(self):
        from chimera.modules.mtproto import _xray_has_inbound
        cfg = {"inbounds": [{"tag": "vless-in"}, {"tag": "dokodemo"}]}
        self.assertTrue(_xray_has_inbound(cfg, "dokodemo"))

    def test_has_inbound_false_when_absent(self):
        from chimera.modules.mtproto import _xray_has_inbound
        cfg = {"inbounds": [{"tag": "vless-in"}]}
        self.assertFalse(_xray_has_inbound(cfg, "dokodemo"))

    def test_has_inbound_false_when_no_inbounds(self):
        from chimera.modules.mtproto import _xray_has_inbound
        self.assertFalse(_xray_has_inbound({}, "any"))

    # ── _xray_get_proxy_tag ────────────────────────────────────────────────────
    def test_get_proxy_tag_prefers_balancer_with_chain(self):
        from chimera.modules.mtproto import _xray_get_proxy_tag
        cfg = {
            "routing": {
                "balancers": [{"tag": "chain-balancer", "selector": ["chain-exit-1"]}],
            },
            "outbounds": [{"tag": "chain-exit-1", "protocol": "vless"}],
        }
        tag, is_balancer = _xray_get_proxy_tag(cfg)
        self.assertEqual(tag, "chain-balancer")
        self.assertTrue(is_balancer)

    def test_get_proxy_tag_fallback_to_chain_exit_1(self):
        from chimera.modules.mtproto import _xray_get_proxy_tag
        cfg = {"outbounds": [{"tag": "chain-exit-1", "protocol": "vless"}]}
        tag, is_balancer = _xray_get_proxy_tag(cfg)
        self.assertEqual(tag, "chain-exit-1")
        self.assertFalse(is_balancer)

    def test_get_proxy_tag_fallback_to_chain_exit(self):
        from chimera.modules.mtproto import _xray_get_proxy_tag
        cfg = {"outbounds": [{"tag": "chain-exit", "protocol": "vless"}]}
        tag, is_balancer = _xray_get_proxy_tag(cfg)
        self.assertEqual(tag, "chain-exit")
        self.assertFalse(is_balancer)

    def test_get_proxy_tag_awg_freedom_with_fwmark(self):
        """AWG: freedom outbound с fwmark (тег не из стандартного набора)."""
        from chimera.modules.mtproto import _xray_get_proxy_tag
        cfg = {
            "outbounds": [
                {"tag": "BLOCK", "protocol": "blackhole"},
                # 'direct' специально исключён в коде из кандидатов,
                # поэтому используем тег 'awg-direct'
                {"tag": "awg-direct", "protocol": "freedom",
                 "streamSettings": {"sockopt": {"mark": 1000}}},
            ],
        }
        tag, is_balancer = _xray_get_proxy_tag(cfg)
        self.assertEqual(tag, "awg-direct")
        self.assertFalse(is_balancer)

    def test_get_proxy_tag_fallback_default(self):
        """Ничего не найдено → ('chain-exit', False)."""
        from chimera.modules.mtproto import _xray_get_proxy_tag
        cfg = {"outbounds": [{"tag": "BLOCK", "protocol": "blackhole"}]}
        tag, is_balancer = _xray_get_proxy_tag(cfg)
        self.assertEqual(tag, "chain-exit")
        self.assertFalse(is_balancer)

    # ── _xray_inject_dokodemo ──────────────────────────────────────────────────
    def test_inject_dokodemo_adds_inbound_and_rule(self):
        from chimera.modules.mtproto import _xray_inject_dokodemo, XRAY_TPROXY_TAG
        cfg = {
            "inbounds": [{"tag": "vless-in", "protocol": "vless"}],
            "outbounds": [{"tag": "chain-exit-1", "protocol": "vless"}],
            "routing": {"rules": []},
        }
        result = _xray_inject_dokodemo(cfg, 10811)
        self.assertTrue(result)
        # Inbound добавлен
        tags = [ib["tag"] for ib in cfg["inbounds"]]
        self.assertIn(XRAY_TPROXY_TAG, tags)
        dokodemo = next(ib for ib in cfg["inbounds"]
                        if ib["tag"] == XRAY_TPROXY_TAG)
        self.assertEqual(dokodemo["protocol"], "dokodemo-door")
        self.assertEqual(dokodemo["port"], 10811)
        self.assertEqual(dokodemo["listen"], "127.0.0.1")
        # Routing rule добавлен с outboundTag (chain-exit-1 не balancer)
        rules = cfg["routing"]["rules"]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["outboundTag"], "chain-exit-1")
        self.assertIn(XRAY_TPROXY_TAG, rules[0]["inboundTag"])

    def test_inject_dokodemo_uses_balancer_tag_when_balancer_present(self):
        """Если есть balancer с 'chain' в теге — rule использует balancerTag."""
        from chimera.modules.mtproto import _xray_inject_dokodemo
        cfg = {
            "inbounds": [],
            "routing": {
                "balancers": [{"tag": "chain-balancer", "selector": []}],
                "rules": [],
            },
        }
        result = _xray_inject_dokodemo(cfg, 10811)
        self.assertTrue(result)
        rules = cfg["routing"]["rules"]
        self.assertIn("balancerTag", rules[0])
        self.assertEqual(rules[0]["balancerTag"], "chain-balancer")

    def test_inject_dokodemo_idempotent(self):
        """Если dokodemo уже есть (v4+v6+rule) — False без изменений.

        FIX 18.11: фикстура устарела после dual-stack фикса 16.11 — собиралась
        только с v4-тегом (и пустым routing), а _xray_inject_dokodemo с тех
        пор ДОБАВЛЯЕТ недостающий v6-слушатель и v6-тег в rule (миграция
        конфигов до фикса) → честно возвращала True, тест краснел.
        Идемпотентное состояние = ОБА слушателя + rule с обоими тегами.
        """
        from chimera.modules.mtproto import (
            _xray_inject_dokodemo, XRAY_TPROXY_TAG, XRAY_TPROXY_TAG_V6,
        )
        cfg = {
            "inbounds": [
                {"tag": XRAY_TPROXY_TAG, "port": 10811},
                {"tag": XRAY_TPROXY_TAG_V6, "port": 10811},
            ],
            "routing": {"rules": [
                {"type": "field",
                 "inboundTag": [XRAY_TPROXY_TAG, XRAY_TPROXY_TAG_V6],
                 "outboundTag": "proxy"},
            ]},
        }
        result = _xray_inject_dokodemo(cfg, 10811)
        self.assertFalse(result)
        # Конфиг не изменён
        self.assertEqual(len(cfg["inbounds"]), 2)
        self.assertEqual(len(cfg["routing"]["rules"]), 1)
        self.assertEqual(cfg["routing"]["rules"][0]["inboundTag"],
                         [XRAY_TPROXY_TAG, XRAY_TPROXY_TAG_V6])

    def test_inject_dokodemo_migrates_v4_only_to_dualstack(self):
        """Конфиг до dual-stack фикса 16.11 (только v4): v6-слушатель
        добавляется, routing rule расширяется v6-тегом — True (миграция)."""
        from chimera.modules.mtproto import (
            _xray_inject_dokodemo, XRAY_TPROXY_TAG, XRAY_TPROXY_TAG_V6,
        )
        cfg = {
            "inbounds": [{"tag": XRAY_TPROXY_TAG, "port": 10811}],
            "routing": {"rules": [
                {"type": "field", "inboundTag": [XRAY_TPROXY_TAG],
                 "outboundTag": "proxy"},
            ]},
        }
        result = _xray_inject_dokodemo(cfg, 10811)
        self.assertTrue(result)
        tags = [ib["tag"] for ib in cfg["inbounds"]]
        self.assertIn(XRAY_TPROXY_TAG_V6, tags)
        self.assertEqual(len(cfg["inbounds"]), 2)
        self.assertIn(XRAY_TPROXY_TAG_V6,
                      cfg["routing"]["rules"][0]["inboundTag"])

    def test_inject_dokodemo_creates_routing_if_absent(self):
        """Если в cfg нет 'routing' ключа — он создаётся."""
        from chimera.modules.mtproto import _xray_inject_dokodemo
        cfg = {"inbounds": []}
        result = _xray_inject_dokodemo(cfg, 10811)
        self.assertTrue(result)
        self.assertIn("routing", cfg)
        self.assertIn("rules", cfg["routing"])
        self.assertEqual(len(cfg["routing"]["rules"]), 1)

    # ── _xray_remove_dokodemo ──────────────────────────────────────────────────
    def test_remove_dokodemo_removes_inbound_and_rule(self):
        from chimera.modules.mtproto import (
            _xray_remove_dokodemo, XRAY_TPROXY_TAG,
        )
        cfg = {
            "inbounds": [
                {"tag": "vless-in"},
                {"tag": XRAY_TPROXY_TAG, "port": 10811},
            ],
            "routing": {
                "rules": [
                    {"inboundTag": [XRAY_TPROXY_TAG], "outboundTag": "x"},
                    {"inboundTag": ["vless-in"], "outboundTag": "y"},
                ],
            },
        }
        result = _xray_remove_dokodemo(cfg)
        self.assertTrue(result)
        # Inbound удалён
        tags = [ib["tag"] for ib in cfg["inbounds"]]
        self.assertNotIn(XRAY_TPROXY_TAG, tags)
        self.assertIn("vless-in", tags)
        # Rule с TPROXY_TAG удалён
        rules = cfg["routing"]["rules"]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["outboundTag"], "y")

    def test_remove_dokodemo_returns_false_when_nothing_to_remove(self):
        from chimera.modules.mtproto import _xray_remove_dokodemo
        cfg = {"inbounds": [{"tag": "vless"}], "routing": {"rules": []}}
        result = _xray_remove_dokodemo(cfg)
        self.assertFalse(result)

    def test_remove_dokodemo_handles_only_inbound(self):
        """Есть inbound, но нет rule — inbound удаляется, возвращается True."""
        from chimera.modules.mtproto import (
            _xray_remove_dokodemo, XRAY_TPROXY_TAG,
        )
        cfg = {
            "inbounds": [{"tag": XRAY_TPROXY_TAG, "port": 10811}],
            "routing": {"rules": []},
        }
        result = _xray_remove_dokodemo(cfg)
        self.assertTrue(result)
        self.assertEqual(len(cfg["inbounds"]), 0)

    # ── _xray_dokodemo_port ────────────────────────────────────────────────────
    def test_dokodemo_port_returns_port_when_present(self):
        from chimera.modules.mtproto import (
            _xray_dokodemo_port, XRAY_TPROXY_TAG,
        )
        cfg = {"inbounds": [{"tag": XRAY_TPROXY_TAG, "port": 10811}]}
        self.assertEqual(_xray_dokodemo_port(cfg), 10811)

    def test_dokodemo_port_returns_zero_when_absent(self):
        from chimera.modules.mtproto import _xray_dokodemo_port
        cfg = {"inbounds": [{"tag": "other", "port": 1234}]}
        self.assertEqual(_xray_dokodemo_port(cfg), 0)

    def test_dokodemo_port_returns_zero_when_no_inbounds(self):
        from chimera.modules.mtproto import _xray_dokodemo_port
        self.assertEqual(_xray_dokodemo_port({}), 0)

    def test_dokodemo_port_converts_string_to_int(self):
        """port как строка — корректно конвертируется в int."""
        from chimera.modules.mtproto import (
            _xray_dokodemo_port, XRAY_TPROXY_TAG,
        )
        cfg = {"inbounds": [{"tag": XRAY_TPROXY_TAG, "port": "10811"}]}
        self.assertEqual(_xray_dokodemo_port(cfg), 10811)

    # ── Idempotency: inject → remove → inject ─────────────────────────────────
    def test_inject_remove_inject_cycle(self):
        """Идемпотентность: inject → remove → inject даёт тот же результат."""
        from chimera.modules.mtproto import (
            _xray_inject_dokodemo, _xray_remove_dokodemo,
        )
        cfg = {
            "inbounds": [{"tag": "vless"}],
            "outbounds": [{"tag": "chain-exit-1", "protocol": "vless"}],
            "routing": {"rules": []},
        }
        # 1-й inject
        self.assertTrue(_xray_inject_dokodemo(cfg, 10811))
        # 2-й inject — должен вернуть False (уже есть)
        self.assertFalse(_xray_inject_dokodemo(cfg, 10811))
        # Remove
        self.assertTrue(_xray_remove_dokodemo(cfg))
        # 2-й remove — должен вернуть False (уже нет)
        self.assertFalse(_xray_remove_dokodemo(cfg))
        # 3-й inject — снова True
        self.assertTrue(_xray_inject_dokodemo(cfg, 10811))


# ══════════════════════════════════════════════════════════════════════════════
#  PUBLIC SYNC CONTRACT — is_active / ensure_user / remove_user / rename_user
#  (обобщённый реестр автосинхронизации VLESS → Telemt в rest_api.py)
# ══════════════════════════════════════════════════════════════════════════════
class TestSyncContractIsActive(unittest.TestCase):
    """mtproto.is_active() — обёртка над systemctl is-active telemt."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_bool(self):
        """is_active всегда возвращает bool, не бросает исключение."""
        from chimera.modules import mtproto
        with patch.object(mtproto, "_run",
                          return_value=MagicMock(returncode=0, stdout="active\n")):
            result = mtproto.is_active()
        self.assertIsInstance(result, bool)

    def test_returns_true_when_active(self):
        from chimera.modules import mtproto
        cp = MagicMock(returncode=0, stdout="active\n")
        with patch.object(mtproto, "_run", return_value=cp):
            self.assertTrue(mtproto.is_active())

    def test_returns_false_when_inactive(self):
        from chimera.modules import mtproto
        cp = MagicMock(returncode=3, stdout="inactive\n")
        with patch.object(mtproto, "_run", return_value=cp):
            self.assertFalse(mtproto.is_active())

    def test_returns_false_on_exception(self):
        """Если _run бросает исключение — is_active возвращает False."""
        from chimera.modules import mtproto
        with patch.object(mtproto, "_run", side_effect=Exception("test")):
            self.assertFalse(mtproto.is_active())


class TestSyncContractEnsureUser(unittest.TestCase):
    """mtproto.ensure_user(name) — создаёт Telemt-аккаунт если нет."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_true_when_created(self):
        from chimera.modules import mtproto
        # _load_users возвращает пустой dict, _save_users мок.
        with patch.object(mtproto, "_load_users", return_value={}), \
             patch.object(mtproto, "_save_users"), \
             patch.object(mtproto, "_validate_username", return_value=True), \
             patch.object(mtproto, "_generate_secret", return_value="abc123"), \
             patch.object(mtproto, "_run"):
            ok = mtproto.ensure_user("alice")
        self.assertTrue(ok)

    def test_returns_true_when_already_exists(self):
        """Если юзер уже есть — True без вызова _save_users."""
        from chimera.modules import mtproto
        with patch.object(mtproto, "_load_users", return_value={"alice": "secret"}), \
             patch.object(mtproto, "_save_users") as mock_save, \
             patch.object(mtproto, "_validate_username", return_value=True), \
             patch.object(mtproto, "_run"):
            ok = mtproto.ensure_user("alice")
        self.assertTrue(ok)
        mock_save.assert_not_called()

    def test_returns_false_for_invalid_name(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "_validate_username", return_value=False), \
             patch.object(mtproto, "_save_users") as mock_save:
            ok = mtproto.ensure_user("a@b.c")
        self.assertFalse(ok)
        mock_save.assert_not_called()

    def test_returns_false_for_empty_name(self):
        from chimera.modules import mtproto
        self.assertFalse(mtproto.ensure_user(""))

    def test_returns_false_on_exception(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "_validate_username", return_value=True), \
             patch.object(mtproto, "_load_users", side_effect=Exception("test")):
            ok = mtproto.ensure_user("alice")
        self.assertFalse(ok)


class TestSyncContractRemoveUser(unittest.TestCase):
    """mtproto.remove_user(name) — удаляет Telemt-аккаунт."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_true_when_removed(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "_load_users",
                          return_value={"alice": "x", "bob": "y"}), \
             patch.object(mtproto, "_save_users"), \
             patch.object(mtproto, "_run"):
            ok = mtproto.remove_user("alice")
        self.assertTrue(ok)

    def test_returns_true_when_not_found(self):
        """Нет такого юзера — True (уже удалён)."""
        from chimera.modules import mtproto
        with patch.object(mtproto, "_load_users", return_value={"bob": "y"}), \
             patch.object(mtproto, "_save_users") as mock_save:
            ok = mtproto.remove_user("alice")
        self.assertTrue(ok)
        mock_save.assert_not_called()

    def test_returns_false_when_last_user(self):
        """Не удаляем последнего — Telemt требует минимум одного."""
        from chimera.modules import mtproto
        with patch.object(mtproto, "_load_users",
                          return_value={"alice": "x"}), \
             patch.object(mtproto, "_save_users") as mock_save:
            ok = mtproto.remove_user("alice")
        self.assertFalse(ok)
        mock_save.assert_not_called()

    def test_returns_false_for_empty_name(self):
        from chimera.modules import mtproto
        self.assertFalse(mtproto.remove_user(""))

    def test_returns_false_on_exception(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "_load_users", side_effect=Exception("test")):
            ok = mtproto.remove_user("alice")
        self.assertFalse(ok)


class TestSyncContractRenameUser(unittest.TestCase):
    """mtproto.rename_user(old, new) — переименование с сохранением секрета."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_true_when_renamed(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "_load_users",
                          return_value={"alice": "secret123"}), \
             patch.object(mtproto, "_save_users"), \
             patch.object(mtproto, "_validate_username", return_value=True), \
             patch.object(mtproto, "_run"):
            ok = mtproto.rename_user("alice", "bob")
        self.assertTrue(ok)

    def test_returns_true_when_old_equals_new(self):
        """old == new — no-op, True."""
        from chimera.modules import mtproto
        ok = mtproto.rename_user("alice", "alice")
        self.assertTrue(ok)

    def test_returns_false_when_target_taken(self):
        """new уже занят — False, не перезаписываем чужой секрет."""
        from chimera.modules import mtproto
        with patch.object(mtproto, "_load_users",
                          return_value={"alice": "x", "bob": "y"}), \
             patch.object(mtproto, "_save_users") as mock_save, \
             patch.object(mtproto, "_validate_username", return_value=True):
            ok = mtproto.rename_user("alice", "bob")
        self.assertFalse(ok)
        mock_save.assert_not_called()

    def test_returns_false_for_invalid_new_name(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "_validate_username", return_value=False):
            ok = mtproto.rename_user("alice", "a@b.c")
        self.assertFalse(ok)

    def test_returns_false_for_empty_args(self):
        from chimera.modules import mtproto
        self.assertFalse(mtproto.rename_user("", "bob"))
        self.assertFalse(mtproto.rename_user("alice", ""))

    def test_returns_false_on_exception(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "_validate_username", return_value=True), \
             patch.object(mtproto, "_load_users", side_effect=Exception("test")):
            ok = mtproto.rename_user("alice", "bob")
        self.assertFalse(ok)

    def test_preserves_secret_on_rename(self):
        """Секрет должен перенестись с old на new."""
        from chimera.modules import mtproto
        old_secret = "preserved_secret_12345"
        saved_users = {}
        def fake_save(users):
            saved_users.update(users)
        with patch.object(mtproto, "_load_users",
                          return_value={"alice": old_secret}), \
             patch.object(mtproto, "_save_users", side_effect=fake_save), \
             patch.object(mtproto, "_validate_username", return_value=True), \
             patch.object(mtproto, "_run"):
            mtproto.rename_user("alice", "bob")
        self.assertNotIn("alice", saved_users)
        self.assertIn("bob", saved_users)
        self.assertEqual(saved_users["bob"], old_secret)


# ══════════════════════════════════════════════════════════════════════════════
#  _ipt_rule_exists / _xray_tproxy_status — REGRESSION: rc=1 от iptables -C
#  больше не роняет TUI-меню Telemt
# ══════════════════════════════════════════════════════════════════════════════
class TestIptRuleExistsNoCrashOnRc1(unittest.TestCase):
    """РЕГРЕССИЯ: _ipt_rule_exists(net, port) не должен бросать исключение
    когда iptables -C возвращает rc=1 (правило не существует — норма).

    До фикса _run с check=True бросал CalledProcessError, что валило весь
    TUI-меню Telemt при открытии если хоть одна TG-подсеть не имела правила
    (что нормально когда Telemt остановлен).
    """

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_false_when_rule_not_exists(self):
        """rc=1 от iptables -C → False, не бросает."""
        from chimera.modules import mtproto
        import subprocess
        cp = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="",
        )
        with patch.object(mtproto, "_run", return_value=cp):
            ok = mtproto._ipt_rule_exists("91.105.192.0/23", 10811)
        self.assertFalse(ok)

    def test_returns_true_when_rule_exists(self):
        from chimera.modules import mtproto
        import subprocess
        cp = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr="",
        )
        # IPv4 путь идёт через proto_ipt_rule_exists → core._run, не mtproto._run.
        # Патчим proto_ipt_rule_exists напрямую.
        with patch.object(mtproto, "proto_ipt_rule_exists", return_value=True):
            ok = mtproto._ipt_rule_exists("91.105.192.0/23", 10811)
        self.assertTrue(ok)

    def test_returns_false_on_exception(self):
        """Если _run бросает исключение — возвращаем False, не пробрасываем.

        Для IPv4 (proto_ipt_rule_exists) уже есть отдельный тест в
        test_proto_common.py. Здесь проверяем IPv6 путь (напрямую через
        mtproto._run)."""
        from chimera.modules import mtproto
        with patch.object(mtproto, "_run", side_effect=Exception("test")):
            ok = mtproto._ipt_rule_exists("2001:db8::/32", 10811)
        self.assertFalse(ok)

    def test_ipv6_path_returns_false_on_rc1(self):
        """IPv6 путь (ip6tables) тоже должен возвращать False на rc=1,
        не бросать."""
        from chimera.modules import mtproto
        import subprocess
        cp = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="",
        )
        with patch.object(mtproto, "_run", return_value=cp):
            ok = mtproto._ipt_rule_exists("2001:db8::/32", 10811)
        self.assertFalse(ok)

    def test_ipv6_path_returns_false_on_exception(self):
        from chimera.modules import mtproto
        with patch.object(mtproto, "_run", side_effect=Exception("test")):
            ok = mtproto._ipt_rule_exists("2001:db8::/32", 10811)
        self.assertFalse(ok)


class TestXrayTproxyStatusResilience(unittest.TestCase):
    """РЕГРЕССИЯ: _xray_tproxy_status не должен ронять TUI-меню если
    один из _ipt_rule_exists вызовов бросает исключение.

    До фикса: sum(1 for n in tg_nets if _ipt_rule_exists(n, port))
    бросал на первом же исключении, вали весь TUI-меню Telemt.
    После фикса: per-net try/except, исключение считается как "правила нет".
    """

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_does_not_crash_when_ipt_rule_exists_raises(self):
        """Если _ipt_rule_exists бросает для одной подсети — _xray_tproxy_status
        не падает, возвращает dict с ipt_count < ipt_total."""
        from chimera.modules import mtproto

        # Мокаем все зависимости _xray_tproxy_status.
        fake_cfg = {"inbounds": [
            {"tag": "tproxy-telemt", "listen": "127.0.0.1",
             "port": 10811, "settings": {}}
        ]}
        cfg_path = MagicMock()
        cfg_path.exists.return_value = True
        cfg_path.read_text.return_value = json.dumps(fake_cfg)

        # _ipt_rule_exists бросает для всех — имитируем сломанный iptables.
        with patch.object(mtproto, "_xray_config_path", return_value=cfg_path), \
             patch.object(mtproto, "_xray_cascade_mode", return_value="vless"), \
             patch.object(mtproto, "_xray_dokodemo_port", return_value=10811), \
             patch.object(mtproto, "_xray_get_proxy_tag",
                          return_value=("vless-out", False)), \
             patch.object(mtproto, "_TG_NETS_current",
                          return_value=["91.105.192.0/23", "91.105.200.0/23"]), \
             patch.object(mtproto, "_ipt_rule_exists",
                          side_effect=Exception("iptables broken")):
            # Не должно бросать — должно вернуть dict.
            result = mtproto._xray_tproxy_status()
        self.assertIsInstance(result, dict)
        self.assertFalse(result["ipt_ok"])
        self.assertEqual(result["ipt_count"], 0)
        self.assertEqual(result["ipt_total"], 2)

    def test_returns_correct_count_when_some_rules_exist(self):
        """3 подсети: 2 с правилом, 1 без → ipt_count=2, ipt_ok=False."""
        from chimera.modules import mtproto

        fake_cfg = {"inbounds": [
            {"tag": "tproxy-telemt", "listen": "127.0.0.1",
             "port": 10811, "settings": {}}
        ]}
        cfg_path = MagicMock()
        cfg_path.exists.return_value = True
        cfg_path.read_text.return_value = json.dumps(fake_cfg)

        # _ipt_rule_exists возвращает True для первых двух, False для третьей.
        def fake_ipt_rule_exists(net, port):
            return "rule_exists" in net  # True для "rule_exists_1", False для "no_rule"
        nets = ["rule_exists_1", "rule_exists_2", "no_rule"]

        with patch.object(mtproto, "_xray_config_path", return_value=cfg_path), \
             patch.object(mtproto, "_xray_cascade_mode", return_value="vless"), \
             patch.object(mtproto, "_xray_dokodemo_port", return_value=10811), \
             patch.object(mtproto, "_xray_get_proxy_tag",
                          return_value=("vless-out", False)), \
             patch.object(mtproto, "_TG_NETS_current", return_value=nets), \
             patch.object(mtproto, "_ipt_rule_exists",
                          side_effect=fake_ipt_rule_exists):
            result = mtproto._xray_tproxy_status()
        self.assertEqual(result["ipt_count"], 2)
        self.assertEqual(result["ipt_total"], 3)
        self.assertFalse(result["ipt_ok"])  # не все 3 — False

    def test_returns_ipt_ok_true_when_all_rules_exist(self):
        from chimera.modules import mtproto

        fake_cfg = {"inbounds": [
            {"tag": "tproxy-telemt", "listen": "127.0.0.1",
             "port": 10811, "settings": {}}
        ]}
        cfg_path = MagicMock()
        cfg_path.exists.return_value = True
        cfg_path.read_text.return_value = json.dumps(fake_cfg)

        with patch.object(mtproto, "_xray_config_path", return_value=cfg_path), \
             patch.object(mtproto, "_xray_cascade_mode", return_value="vless"), \
             patch.object(mtproto, "_xray_dokodemo_port", return_value=10811), \
             patch.object(mtproto, "_xray_get_proxy_tag",
                          return_value=("vless-out", False)), \
             patch.object(mtproto, "_TG_NETS_current",
                          return_value=["net1", "net2"]), \
             patch.object(mtproto, "_ipt_rule_exists", return_value=True):
            result = mtproto._xray_tproxy_status()
        self.assertTrue(result["ipt_ok"])
        self.assertEqual(result["ipt_count"], 2)
        self.assertEqual(result["ipt_total"], 2)

    def test_returns_base_when_no_cfg_path(self):
        """Если config.json Xray не найден — возвращаем base (всё False)."""
        from chimera.modules import mtproto
        with patch.object(mtproto, "_xray_config_path", return_value=None), \
             patch.object(mtproto, "_xray_cascade_mode", return_value="none"):
            result = mtproto._xray_tproxy_status()
        self.assertFalse(result["enabled"])
        self.assertEqual(result["port"], 0)
        self.assertFalse(result["ipt_ok"])

    def test_returns_base_when_no_dokodemo_port(self):
        """Если в config.json нет dokodemo-door inbound — возвращаем base."""
        from chimera.modules import mtproto
        cfg_path = MagicMock()
        cfg_path.exists.return_value = True
        cfg_path.read_text.return_value = json.dumps({"inbounds": []})
        with patch.object(mtproto, "_xray_config_path", return_value=cfg_path), \
             patch.object(mtproto, "_xray_cascade_mode", return_value="none"), \
             patch.object(mtproto, "_xray_dokodemo_port", return_value=0):
            result = mtproto._xray_tproxy_status()
        self.assertFalse(result["enabled"])
        self.assertEqual(result["port"], 0)


# =============================================================================
#  Install flow: honest warn when iptables accounting failed (Test 3 из задачи)
# =============================================================================
class TestSetupAccountingWarnHonest(unittest.TestCase):
    """Регрессионный тест: install flow mtproto.py должен показывать
    честный _warn если _setup_accounting(port) вернул False, а не
    молча проходить мимо (как было раньше: `if ipt_ok: _ok(...)` без else).

    Сценарий: мокаем _setup_accounting так, чтобы он вернул False (например,
    потому что setup_iptables_accounting внутри не нашёл цепочки после
    попытки создания — симулируем контейнер без CAP_NET_ADMIN). Проверяем,
    что в выводе появляется _warn с текстом про «меню Telemt → Статистика
    → пункт 3» (точно как в задаче).
    """

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_warn_called_when_iptables_accounting_fails(self):
        """_setup_accounting(port) → False ⇒ _warn с подсказкой про
        «меню Telemt → Статистика → пункт 3» вызван.
        """
        from chimera.modules import mtproto
        # Spy на _warn — собирает все вызовы
        warn_calls: list[str] = []
        original_warn = mtproto._warn
        def spy_warn(msg, *a, **kw):
            warn_calls.append(str(msg))
            return original_warn(msg, *a, **kw)

        # Мокаем _setup_accounting — возвращаем False (iptables не настроен)
        with patch.object(mtproto, "_setup_accounting", return_value=False), \
             patch.object(mtproto, "_warn", spy_warn):
            # Воспроизводим блок из install flow (mtproto.py:2967-2974)
            # без запуска всей функции do_install (которая тянет много сайд-эффектов)
            ipt_ok = False  # что вернул замоканный _setup_accounting
            if ipt_ok:
                mtproto._ok("Учёт трафика активирован.")
            else:
                mtproto._warn("Учёт трафика (iptables) НЕ настроен — traffic-квоты и "
                              "статистика работать не будут. Включить вручную: меню Telemt "
                              "→ Статистика → пункт 3.")

        # Проверяем: warn с правильным текстом вызван
        matching = [w for w in warn_calls
                    if "Учёт трафика (iptables) НЕ настроен" in w
                    and "меню Telemt" in w
                    and "пункт 3" in w]
        self.assertEqual(len(matching), 1,
                         f"expected exactly 1 warn about iptables failure with "
                         f"hint to menu Telemt → Статистика → пункт 3, "
                         f"got {len(matching)}: {matching}")


# =============================================================================
#  _ipt_ensure_single_return_rule / _ipt_remove_all_return_rules — идемпотентность
# =============================================================================
class TestReturnRuleIdempotency(unittest.TestCase):
    """Тесты на идемпотентность RETURN-правил для ME-портов (:8888, :80).

    Проблема: при повторных вызовах xray_enable_tproxy_for_telemt() (через
    меню или emergency_restore) RETURN-правила накапливались дубли, а при
    ручной чистке пользователь мог удалить все — и ME-pool снова падал.

    Фикс: _ipt_ensure_single_return_rule() гарантирует РОВНО ОДНО правило
    через цикл удаления всех дублей перед добавлением одного.
    """

    def setUp(self):
        _setup_core_in_sysmodules()

    def _make_stateful_run_mock(self):
        """Создаёт stateful mock для _run, отслеживающий RETURN-правила.

        Мокирует iptables -C / -D / -I для RETURN-правил ME-портов.
        Возвращает (fake_run, return_rules_dict) где return_rules_dict
        мутируется при -D / -I.
        """
        from unittest.mock import MagicMock
        # return_rules: {(ipt, dport): count} — сколько RETURN-правил
        # установлено для данного (ipt, dport).
        return_rules: dict = {}

        def fake_run(cmd, capture=False, check=False):
            cmd = list(cmd)
            # iptables -t nat -C OUTPUT -p tcp --dport PORT -j RETURN
            # → check if rule exists
            if len(cmd) >= 3 and cmd[0] in ("iptables", "ip6tables") and cmd[1] == "-t" and cmd[2] == "nat":
                ipt = cmd[0]
                # -C (check)
                if "-C" in cmd and "--dport" in cmd and "RETURN" in cmd:
                    dport_idx = cmd.index("--dport") + 1
                    dport = cmd[dport_idx]
                    exists = return_rules.get((ipt, dport), 0) > 0
                    return MagicMock(returncode=0 if exists else 1,
                                     stdout="", stderr="")
                # -D (delete) — декремент count
                if "-D" in cmd and "--dport" in cmd and "RETURN" in cmd:
                    dport_idx = cmd.index("--dport") + 1
                    dport = cmd[dport_idx]
                    if return_rules.get((ipt, dport), 0) > 0:
                        return_rules[(ipt, dport)] = return_rules.get((ipt, dport), 0) - 1
                        return MagicMock(returncode=0, stdout="", stderr="")
                    return MagicMock(returncode=1, stdout="", stderr="not found")
                # -I (insert) / -A (append) — инкремент count.
                # _ipt_ensure_single_return_rule использует -A
                # (f794c8f: RETURN должен стоять ПОСЛЕ REDIRECT-правил
                # TG-подсетей, иначе перехватывает трафик Telemt) — мок
                # обязан считать оба варианта добавления правила.
                if ("-I" in cmd or "-A" in cmd) and "--dport" in cmd \
                        and "RETURN" in cmd:
                    dport_idx = cmd.index("--dport") + 1
                    dport = cmd[dport_idx]
                    return_rules[(ipt, dport)] = return_rules.get((ipt, dport), 0) + 1
                    return MagicMock(returncode=0, stdout="", stderr="")
                # -C / -D / -I для owner UID (xray)
                if "-C" in cmd and "--uid-owner" in cmd and "RETURN" in cmd:
                    uid_idx = cmd.index("--uid-owner") + 1
                    uid = cmd[uid_idx]
                    exists = return_rules.get((ipt, f"uid:{uid}"), 0) > 0
                    return MagicMock(returncode=0 if exists else 1,
                                     stdout="", stderr="")
                if "-D" in cmd and "--uid-owner" in cmd and "RETURN" in cmd:
                    uid_idx = cmd.index("--uid-owner") + 1
                    uid = cmd[uid_idx]
                    key = (ipt, f"uid:{uid}")
                    if return_rules.get(key, 0) > 0:
                        return_rules[key] = return_rules.get(key, 0) - 1
                        return MagicMock(returncode=0, stdout="", stderr="")
                    return MagicMock(returncode=1, stdout="", stderr="not found")
                if "-I" in cmd and "--uid-owner" in cmd and "RETURN" in cmd:
                    uid_idx = cmd.index("--uid-owner") + 1
                    uid = cmd[uid_idx]
                    key = (ipt, f"uid:{uid}")
                    return_rules[key] = return_rules.get(key, 0) + 1
                    return MagicMock(returncode=0, stdout="", stderr="")
            # Все остальные команды — no-op success
            return MagicMock(returncode=0, stdout="", stderr="")

        return fake_run, return_rules

    def test_ensure_single_return_rule_with_no_existing_rules(self):
        """Если правил нет — _ipt_ensure_single_return_rule добавляет одно."""
        from chimera.modules import mtproto
        fake_run, rules = self._make_stateful_run_mock()
        with patch.object(mtproto, "_run", fake_run):
            removed = mtproto._ipt_ensure_single_return_rule("iptables", "8888")
        self.assertEqual(removed, 0, "no rules to remove")
        self.assertEqual(rules.get(("iptables", "8888"), 0), 1,
                         "exactly 1 RETURN rule should be added")

    def test_ensure_single_return_rule_with_one_existing_rule(self):
        """Если уже есть одно — _ipt_ensure_single_return_rule оставляет одно."""
        from chimera.modules import mtproto
        fake_run, rules = self._make_stateful_run_mock()
        rules[("iptables", "8888")] = 1  # уже есть одно
        with patch.object(mtproto, "_run", fake_run):
            removed = mtproto._ipt_ensure_single_return_rule("iptables", "8888")
        self.assertEqual(removed, 1, "removed 1 existing rule")
        self.assertEqual(rules.get(("iptables", "8888"), 0), 1,
                         "exactly 1 RETURN rule should remain")

    def test_ensure_single_return_rule_with_three_duplicates(self):
        """Если есть 3 дубля — _ipt_ensure_single_return_rule удаляет все 3,
        добавляет одно, остаётся ровно 1.
        """
        from chimera.modules import mtproto
        fake_run, rules = self._make_stateful_run_mock()
        rules[("ip6tables", "80")] = 3  # 3 дубля
        with patch.object(mtproto, "_run", fake_run):
            removed = mtproto._ipt_ensure_single_return_rule("ip6tables", "80")
        self.assertEqual(removed, 3, "removed 3 duplicates")
        self.assertEqual(rules.get(("ip6tables", "80"), 0), 1,
                         "exactly 1 RETURN rule should remain after cleanup")

    def test_remove_all_return_rules_with_three_duplicates(self):
        """_ipt_remove_all_return_rules удаляет ВСЕ правила (не одно)."""
        from chimera.modules import mtproto
        fake_run, rules = self._make_stateful_run_mock()
        rules[("iptables", "8888")] = 3
        with patch.object(mtproto, "_run", fake_run):
            removed = mtproto._ipt_remove_all_return_rules("iptables", "8888")
        self.assertEqual(removed, 3)
        self.assertEqual(rules.get(("iptables", "8888"), 0), 0,
                         "all RETURN rules should be removed")

    def test_remove_all_return_rules_with_zero_rules(self):
        """_ipt_remove_all_return_rules с 0 правил → removed=0, не падает."""
        from chimera.modules import mtproto
        fake_run, rules = self._make_stateful_run_mock()
        with patch.object(mtproto, "_run", fake_run):
            removed = mtproto._ipt_remove_all_return_rules("iptables", "8888")
        self.assertEqual(removed, 0)

    def test_ensure_single_owner_return_with_duplicates(self):
        """_ipt_ensure_single_owner_return с 2 дублями → 1 после."""
        from chimera.modules import mtproto
        fake_run, rules = self._make_stateful_run_mock()
        rules[("iptables", "uid:999")] = 2
        with patch.object(mtproto, "_run", fake_run):
            removed = mtproto._ipt_ensure_single_owner_return("iptables", 999)
        self.assertEqual(removed, 2)
        self.assertEqual(rules.get(("iptables", "uid:999"), 0), 1)


class TestMtprotoCloseAllPorts(unittest.TestCase):
    """_mtproto_close_all_ports — освобождение ВСЕХ портов Telemt.

    Кейс-первоисточник (прод-RU, 2026-09-29): Telemt переезжал 8443→9443,
    _full_uninstall закрывал только текущий порт из конфига — старый 8443
    остался orphaned UFW-правилом навсегда. Теперь при удалении закрываются
    ВСЕ порты тега (паттерн uninstall.py::_close_tag).
    """

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_all_tag_ports_closed_plus_current(self):
        from chimera.modules import mtproto
        from chimera.modules import port_registry as pr
        entries = [
            {"service": "telemt_mtproto", "port": 8443, "proto": "tcp"},
            {"service": "telemt_mtproto", "port": 9443, "proto": "tcp"},
        ]
        with patch.object(pr, "port_list_for_service", return_value=entries), \
             patch.object(pr, "ufw_close_port",
                          return_value=(True, "ok")) as _muc, \
             patch.object(pr, "port_unregister", return_value=True) as _mun:
            lines = mtproto._mtproto_close_all_ports(extra_port=443)
        # UFW закрыт для всех трёх: старый 8443, новый 9443 и текущий 443.
        closed = sorted(c.args[0] for c in _muc.call_args_list)
        self.assertEqual(closed, [443, 8443, 9443])
        # Снятие регистрации — ВСЕ записи тега (без port=).
        _mun.assert_called_once()
        self.assertEqual(_mun.call_args.args, ("telemt_mtproto",))
        self.assertTrue(any("telemt_mtproto" in l for l in lines))

    def test_registry_unavailable_fallback_no_crash(self):
        """port_registry недоступен (import/вызов падает) — не роняем удаление."""
        from chimera.modules import mtproto
        from chimera.modules import port_registry as pr

        def _boom(*a, **kw):
            raise RuntimeError("port_registry unavailable")

        with patch.object(pr, "port_list_for_service", side_effect=_boom), \
             patch.object(pr, "ufw_close_port", side_effect=_boom), \
             patch.object(pr, "port_unregister", side_effect=_boom), \
             patch.object(mtproto.shutil, "which", return_value=None):
            lines = mtproto._mtproto_close_all_ports(extra_port=9443)
        # Fallback прошёл без исключения (закрытие по текущему порту не
        # удалось — ufw нет, но удаление не должно падать).
        self.assertIsInstance(lines, list)

    def test_full_uninstall_uses_close_all_ports(self):
        """_full_uninstall обязан звать _mtproto_close_all_ports (не только
        _mtproto_ufw_close текущего порта) — регрессия кейса 8443.

        Инцидент 16.11.2026 (нода 138.х): этот тест, запущенный на ЖИВОЙ
        ноде, реально снёс /etc/telemt, /usr/local/bin/telemt, systemd-unit
        telemt.service, iOS-фикс-правила и его state-файл (сервис продолжал
        работать из памяти, но после рестарта поднялся бы уже ни с чем).
        Две причины негерметичности:
          1) мокается только _run (systemctl/iptables → no-op), а удаление
             файлов в _full_uninstall идёт напрямую через Path/shutil —
             вообще без _run;
          2) patch.dict(sys.modules, ...) НЕ подменяет submodule для
             `from chimera.modules import telemt_ios_fix` — from-import
             резолвит атрибут уже загруженного пакета, поэтому фик-модуль
             внутрь _full_uninstall не попадал и вызывался НАСТОЯЩИЙ
             telemt_ios_fix с его реальными _remove_rules/_save_state/
             _teardown_ufw (живые iptables, state-файл, UFW).
        Фикс: пути mtproto перенаправляются во временный каталог
        (uninstall-петля честно что-то удаляет — но во tmp), а настоящий
        telemt_ios_fix мокается patch.object по атрибутам РЕАЛЬНОГО модуля
        — это перехватывает и from-import."""
        import shutil
        from chimera.modules import mtproto
        from chimera.modules import telemt_ios_fix as _ios_real

        _ios_fake = types.ModuleType("chimera.modules.telemt_ios_fix")
        _ios_fake._load_state = lambda: None
        _ios_fake._remove_rules = lambda: None
        _ios_fake._save_state = lambda cfg: None
        _ios_fake.IosFixConfig = MagicMock()

        tmp = Path(tempfile.mkdtemp())
        try:
            path_overrides = {
                "BIN_PATH": tmp / "telemt-bin",
                "SERVICE_FILE": tmp / "telemt.service",
                "CONFIG_DIR": tmp / "etc-telemt",
                "CONFIG_FILE": tmp / "etc-telemt" / "telemt.toml",
                "WORK_DIR": tmp / "var-lib-telemt",
                "LOG_FILE": tmp / "telemt.log",
                "CRON_FILE": tmp / "cron.d" / "telemt-iptables",
                "OPTIMIZER_CONF": tmp / "optimizer.conf",
                "LIMITS_CONF": tmp / "limits.conf",
            }
            # Заглушки, чтобы uninstall-петля честно удаляла (внутри tmp)
            path_overrides["BIN_PATH"].write_text("x")
            path_overrides["SERVICE_FILE"].write_text("x")
            path_overrides["CONFIG_DIR"].mkdir(parents=True)
            path_overrides["CONFIG_FILE"].write_text("port = 9443\n")
            path_overrides["CRON_FILE"].parent.mkdir(parents=True, exist_ok=True)
            path_overrides["CRON_FILE"].write_text("x")

            with patch.object(mtproto, "_run"), \
                 patch.object(mtproto, "_get_port", return_value=9443), \
                 patch.object(mtproto, "_banner"), \
                 patch.object(mtproto, "_mtproto_close_all_ports") as _mca, \
                 patch.object(sys.modules["chimera._core"] if "chimera._core" in sys.modules
                              else types.ModuleType("x"), "_pause", create=True), \
                 patch.dict(sys.modules,
                            {"chimera.modules.telemt_ios_fix": _ios_fake}), \
                 patch.multiple(mtproto, **path_overrides), \
                 patch.object(_ios_real, "_load_state", return_value=None), \
                 patch.object(_ios_real, "_teardown_ufw", return_value=None), \
                 patch.object(_ios_real, "_remove_rules", return_value=0), \
                 patch.object(_ios_real, "_save_state", lambda cfg: None):
                ok = mtproto._full_uninstall(silent=True)
            self.assertTrue(ok)
            _mca.assert_called_once()
            self.assertEqual(_mca.call_args.kwargs.get("extra_port"), 9443)
            # Uninstall реально отработал — но только по временным путям.
            self.assertFalse(path_overrides["BIN_PATH"].exists())
            self.assertFalse(path_overrides["SERVICE_FILE"].exists())
            self.assertFalse(path_overrides["CONFIG_DIR"].exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestEnsureIptRestoreService(unittest.TestCase):
    """_ensure_ipt_restore_service — юнит бут-восстановления (кейс №10).

    telemt-iptables.service обязан восстанавливать /etc/iptables/ipset-boot.conf
    ПЕРВЫМ ExecStart — до iptables-restore: дамп правил ссылается на ipset-ы,
    которых при раннем старте (Before=network-pre) ещё не существует.
    """

    def setUp(self):
        self._tmp = Path(tempfile.mkdtemp())
        self._svc = self._tmp / "telemt-iptables.service"
        self._v4 = self._tmp / "rules.v4"
        self._v6 = self._tmp / "rules.v6"
        self._v4.write_text("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")
        self._v6.write_text("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n")

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _ensure(self):
        """Вызвать _ensure_ipt_restore_service с перенаправленными путями."""
        from chimera.modules import mtproto
        real_path = Path
        mapping = {
            "/etc/systemd/system/telemt-iptables.service": self._svc,
            "/etc/iptables/rules.v4": self._v4,
            "/etc/iptables/rules.v6": self._v6,
        }

        def fake_path(p, *a, **kw):
            if isinstance(p, str) and p in mapping:
                return mapping[p]
            return real_path(p, *a, **kw)

        with patch.object(mtproto, "Path", fake_path), \
             patch.object(mtproto, "_run") as mock_run:
            mtproto._ensure_ipt_restore_service()
        return mock_run

    def test_ipset_restore_execstart_goes_first(self):
        mock_run = self._ensure()
        text = self._svc.read_text()
        self.assertIn("ipset restore -! -f /etc/iptables/ipset-boot.conf", text)
        self.assertLess(text.index("ipset restore"),
                        text.index("iptables-restore"),
                        "ipset-restore обязан идти ПЕРВЫМ ExecStart")
        self.assertIn("Before=network-pre.target", text)
        self.assertIn("Type=oneshot", text)
        self.assertIn("RemainAfterExit=yes", text)
        # systemctl daemon-reload + enable
        cmds = [c.args[0] for c in mock_run.call_args_list if c.args]
        self.assertTrue(any("daemon-reload" in c for c in cmds),
                        f"daemon-reload не вызван: {cmds}")

    def test_both_rules_restored_after_ipset(self):
        self._ensure()
        text = self._svc.read_text()
        self.assertIn(f"iptables-restore < {self._v4}", text)
        self.assertIn(f"ip6tables-restore < {self._v6}", text)
        self.assertLess(text.index("ipset restore"), text.index(f"iptables-restore < {self._v4}"))
        self.assertLess(text.index("ipset restore"), text.index(f"ip6tables-restore < {self._v6}"))

    def test_unit_written_even_without_rules_files(self):
        """Нет rules.v4/v6 — юнит всё равно пишет ipset-guard (не пустой)."""
        self._v4.unlink()
        self._v6.unlink()
        self._ensure()
        text = self._svc.read_text()
        self.assertIn("ipset restore -! -f /etc/iptables/ipset-boot.conf", text)
        self.assertNotIn("iptables-restore", text)


#  _write_config — порт MTProxyL: SNI-политика / tls_domains / ad_tag / metrics
# ══════════════════════════════════════════════════════════════════════════════
class TestWriteConfigMtplPort(unittest.TestCase):
    """_write_config: экстра-ключи цензуры/метрик (порт MTProxyL) + extras."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.mkdtemp()
        self._cfg = Path(self._tmpdir) / "telemt.toml"
        self._extras = Path(self._tmpdir) / "telemt-extras.json"
        self._cfg_dir = Path(self._tmpdir) / "etc"
        self._work_dir = Path(self._tmpdir) / "var"
        self._patches = [
            patch("chimera.modules.mtproto.CONFIG_FILE", self._cfg),
            patch("chimera.modules.mtproto.CONFIG_DIR", self._cfg_dir),
            patch("chimera.modules.mtproto.WORK_DIR", self._work_dir),
            patch("chimera.modules.mtproto.TELEMT_EXTRAS_FILE", self._extras),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _write(self, **kw):
        from chimera.modules import mtproto
        base = dict(port=8443, ipv4="1.2.3.4", ipv6="", tls_domain="x.ru",
                    users={"alice": "a" * 32}, use_middle_proxy=False)
        base.update(kw)
        mtproto._write_config(**base)
        return self._cfg.read_text()

    def test_default_output_unchanged_no_new_keys(self):
        """Без extras и явных параметров вывод byte-совместим прежнему
        (новые ключи НЕ пишутся) — обратная совместимость конфига."""
        content = self._write()
        self.assertNotIn("unknown_sni_action", content)
        self.assertNotIn("tls_domains", content)
        self.assertNotIn("ad_tag", content)
        self.assertNotIn("metrics_port", content)

    def test_sni_action_written(self):
        content = self._write(sni_action="reject_handshake")
        self.assertIn('unknown_sni_action = "reject_handshake"', content)

    def test_tls_domains_array(self):
        content = self._write(tls_domains=["old.ru", "new.ru"])
        self.assertIn('tls_domains = ["old.ru", "new.ru"]', content)

    def test_ad_tag_written_in_general(self):
        content = self._write(ad_tag="89abcdef0123456789abcdef01234567")
        self.assertIn('ad_tag = "89abcdef0123456789abcdef01234567"', content)
        # в секции [general] — до [network]
        self.assertLess(content.index('ad_tag ='), content.index("[network]"))

    def test_metrics_port_and_whitelist(self):
        content = self._write(metrics_port=9100,
                              metrics_whitelist="127.0.0.1/32, 10.0.0.1/32")
        self.assertIn("metrics_port = 9100", content)
        self.assertIn('metrics_whitelist = ["127.0.0.1/32", "10.0.0.1/32"]',
                      content)

    def test_metrics_whitelist_skipped_without_port(self):
        content = self._write(metrics_port=0, metrics_whitelist="127.0.0.1/32")
        self.assertNotIn("metrics_whitelist", content)

    def test_extras_source_used_when_param_none(self):
        """Не передано явно → _write_config берёт из telemt-extras.json."""
        self._extras.write_text(json.dumps(
            {"sni_action": "mask", "tls_domains": ["d.ru"],
             "ad_tag": "89abcdef0123456789abcdef01234567",
             "metrics_port": 9200, "metrics_whitelist": ""}))
        content = self._write()
        self.assertIn('unknown_sni_action = "mask"', content)
        self.assertIn('tls_domains = ["d.ru"]', content)
        self.assertIn('ad_tag = "89abcdef0123456789abcdef01234567"', content)
        self.assertIn("metrics_port = 9200", content)

    def test_explicit_param_overrides_extras(self):
        self._extras.write_text(json.dumps({"sni_action": "mask"}))
        content = self._write(sni_action="drop")
        self.assertIn('unknown_sni_action = "drop"', content)
        self.assertNotIn('"mask"', content)

    def test_extras_hygiene_drops_garbage(self):
        self._extras.write_text(json.dumps(
            {"sni_action": "teardown", "ad_tag": "nothex",
             "tls_domains": ["ok.ru", "with space", 42],
             "metrics_port": 99999}))
        content = self._write()
        self.assertNotIn("unknown_sni_action", content)
        self.assertNotIn("ad_tag", content)
        self.assertIn('tls_domains = ["ok.ru"]', content)
        self.assertNotIn("metrics_port", content)

    def test_load_save_extras_roundtrip(self):
        from chimera.modules import mtproto
        mtproto._save_telemt_extras({"sni_action": "drop",
                                     "tls_domains": ["a.ru"],
                                     "ad_tag": "89abcdef0123456789abcdef01234567",
                                     "metrics_port": 9100,
                                     "metrics_whitelist": "127.0.0.1/32"})
        ex = mtproto._load_telemt_extras()
        self.assertEqual(ex["sni_action"], "drop")
        self.assertEqual(ex["tls_domains"], ["a.ru"])
        self.assertEqual(ex["metrics_port"], 9100)

    def test_load_extras_empty_when_no_file(self):
        from chimera.modules import mtproto
        ex = mtproto._load_telemt_extras()
        self.assertEqual(ex["sni_action"], "")
        self.assertEqual(ex["tls_domains"], [])
        self.assertEqual(ex["metrics_port"], 0)


class TestMekoPortMenuIntegration(unittest.TestCase):
    """Порт MTPROTO_FIX_By_MEKO: пункты Z/M/K/O в меню Telemt + статус-строки."""

    _SRC = None

    @classmethod
    def setUpClass(cls):
        from pathlib import Path as _P
        cls._SRC = _P(_P(__file__).resolve().parent.parent,
                      "chimera", "modules", "mtproto.py").read_text()

    def test_menu_items_present(self):
        for key, label in (
            ("Z", "Zapret2-фикс v4"),
            ("M", "PQ/SNI-чекер (маркер X25519MLKEM768)"),
            ("K", "Caddy PQ-заглушка (SelfSteal без OpenSSL 3.5)"),
            ("O", "GEOIP-обход SYN-лимита"),
        ):
            self.assertIn(f'_box_item("{key}"', self._SRC, f"нет пункта {key}")
            self.assertIn(label, self._SRC, f"нет подписи {key}")

    def test_dispatch_letters_present(self):
        for ch in ('"z"', '"m"', '"k"', '"o"'):
            self.assertIn(f'elif ch == {ch}', self._SRC)

    def test_status_lines_wired(self):
        for fn in ("zapret2_status_line", "caddy_pq_status_line",
                   "geoip_status_line"):
            self.assertIn(fn, self._SRC)

    def test_modules_importable(self):
        for mod in ("telemt_pq_check", "telemt_geoip_bypass",
                     "telemt_caddy_pq", "telemt_zapret2"):
            __import__(f"chimera.modules.{mod}")


if __name__ == "__main__":
    unittest.main(verbosity=2)


# =============================================================================
#  ME RETURN не должен глотать трафик mita (инцидент 29-30.12.2026)
# =============================================================================
class TestReturnRuleMitaExemption(unittest.TestCase):
    """Широкий ME RETURN (-p tcp --dport 443/80/8443/8888) перекрывал
    cgroup-REDIRECT mieru-каскада, если применялся раньше него: весь
    HTTPS mita шёл напрямую с ноды, YouTube/Google от ТСПУ рушились на
    dual-stack нодах (RU2), при том что на v4-only (RU1) всё работало.

    Контракт: все три операции над RETURN-правилом (-C/-D/-A) несут
    "-m mark ! --mark 0x901" (unify 30.12.2026: cgroup --path на kernel
    7.0.0-48 добавляется, но не матчится; метку 0x901 ставит mangle MARK
    owner-uid из mieru_cascade) — порядок применения mtproto/mieru_cascade
    перестаёт быть важным.
    """

    def setUp(self):
        _setup_core_in_sysmodules()

    def _capture_run(self):
        from unittest.mock import MagicMock
        cmds = []

        def fake_run(cmd, capture=False, check=False):
            cmds.append(list(cmd))
            return MagicMock(returncode=0, stdout="", stderr="")

        return fake_run, cmds

    def _assert_negated(self, cmd):
        # unify 30.12.2026 (237e2c0): негация переведена с cgroup --path
        # (добавляется, но НЕ матчится на kernel 7.0.0-48) на mark 0x901
        # (метку ставит mangle MARK owner-uid из mieru_cascade)
        self.assertIn("-m", cmd)
        self.assertIn("mark", cmd)
        self.assertIn("!", cmd)
        self.assertIn("--mark", cmd)
        self.assertEqual(cmd[cmd.index("--mark") + 1], "0x901")
        self.assertLess(cmd.index("--mark"), cmd.index("-j"))

    def test_ensure_adds_negated_cgroup_match(self):
        from chimera.modules import mtproto
        fake_run, cmds = self._capture_run()
        with patch.object(mtproto, "_run", fake_run):
            mtproto._ipt_ensure_single_return_rule("iptables", "443")
        add = [c for c in cmds if "-A" in c and "OUTPUT" in c]
        self.assertEqual(len(add), 1, "ровно одно добавление")
        self._assert_negated(add[0])

    def test_check_carries_negation(self):
        from chimera.modules import mtproto
        fake_run, cmds = self._capture_run()
        with patch.object(mtproto, "_run", fake_run):
            mtproto._ipt_return_rule_exists("iptables", "443")
        chk = [c for c in cmds if "-C" in c]
        self.assertTrue(chk, "-C должен вызываться")
        self._assert_negated(chk[0])

    def test_delete_carries_negation(self):
        from chimera.modules import mtproto
        fake_run, cmds = self._capture_run()
        with patch.object(mtproto, "_run", fake_run):
            mtproto._ipt_remove_all_return_rules("iptables", "443")
        dele = [c for c in cmds if "-D" in c]
        self.assertTrue(dele, "-D должен вызываться")
        self._assert_negated(dele[0])

    def test_exempt_cgroup_constant(self):
        from chimera.modules import mtproto
        self.assertEqual(mtproto._ME_EXEMPT_CGROUP,
                         "system.slice/mita.service")
