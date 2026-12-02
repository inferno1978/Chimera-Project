#!/usr/bin/env python3
"""
tests/test_telemt_expert.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/telemt_expert.py — эксперт-каталог Telemt
(порт каталога MTProxyL).

Покрывает:
  1.  Целостность каталога: секции, уникальность (section, key), поля.
  2.  Валидаторы: bool / range / enum / url / ipv4 / ipport / cidr_list /
      domain_list / ad_tag / client_mss / web_carriers / synlimit / f32.
  3.  expert_toml_value — TOML-литерал по типу (bool/raw, string/enum в
      кавычках, string[], carrier_list=false).
  4.  Overrides-файл: save/load/delete/clear + замена существующего.
  5.  _merge_key_into_lines: замена в секции, вставка в конец секции,
      создание отсутствующей секции, первый [[server.listeners]],
      секция users не трогается.
  6.  expert_apply: бэкап, запись, hot/needs-restart, параметр вне каталога.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


class TestCatalog(unittest.TestCase):
    """Целостность каталога параметров (порт expert_catalog.sh MTProxyL)."""

    def test_catalog_sections_match_menu(self):
        from chimera.modules.telemt_expert import CATALOG, EXPERT_SECTIONS
        cat_sections = {e[0] for e in CATALOG}
        self.assertEqual(cat_sections, set(EXPERT_SECTIONS))

    def test_catalog_unique_keys(self):
        from chimera.modules.telemt_expert import CATALOG
        seen = set()
        for e in CATALOG:
            key = (e[0], e[1])
            self.assertNotIn(key, seen, f"дубль {key}")
            seen.add(key)

    def test_catalog_size_plausible(self):
        # полный каталог MTProxyL ~190 параметров — усечься не должны
        from chimera.modules.telemt_expert import CATALOG
        self.assertGreaterEqual(len(CATALOG), 180)

    def test_catalog_entry_shape(self):
        from chimera.modules.telemt_expert import CATALOG
        for e in CATALOG:
            self.assertEqual(len(e), 8, f"запись {e[:2]} не 8 полей")
            self.assertIn(e[2], ("bool", "u8", "u16", "u32", "u64", "usize",
                                 "f32", "string", "string[]", "carrier_list",
                                 "enum"))
            self.assertIsInstance(e[4], bool)  # hot
            self.assertTrue(e[5])              # validator непустой

    def test_key_telemt_grammar_present(self):
        from chimera.modules.telemt_expert import expert_find
        # опорные ключи порта MTProxyL
        for sec, key in (("censorship", "unknown_sni_action"),
                         ("censorship", "tls_domains"),
                         ("general", "ad_tag"),
                         ("server", "metrics_port"),
                         ("server", "metrics_whitelist"),
                         ("general", "me_direct_to_me_recovery_enabled"),
                         ("general", "me_direct_to_me_recovery_hysteresis_secs"),
                         ("server.api", "listen"),
                         ("server.conntrack_control", "backend")):
            self.assertIsNotNone(expert_find(sec, key), f"нет [{sec}] {key}")

    def test_sections_keys_of_section(self):
        from chimera.modules.telemt_expert import expert_keys_of_section
        self.assertIn("unknown_sni_action", expert_keys_of_section("censorship"))
        self.assertIn("tls_domain", expert_keys_of_section("censorship"))


class TestValidators(unittest.TestCase):
    """Валидаторы значений (порт bash-валидаторов MTProxyL)."""

    def setUp(self):
        from chimera.modules.telemt_expert import validate_value
        self.v = validate_value

    def test_bool(self):
        self.assertIsNone(self.v("bool", "true"))
        self.assertIsNone(self.v("bool", "false"))
        self.assertIsNotNone(self.v("bool", "yes"))

    def test_range(self):
        self.assertIsNone(self.v("range:1:65535", "443"))
        self.assertIsNotNone(self.v("range:1:65535", "70000"))
        self.assertIsNotNone(self.v("range:1:65535", "abc"))

    def test_enum(self):
        self.assertIsNone(self.v("enum:drop,mask,accept,reject_handshake", "drop"))
        self.assertIsNotNone(self.v("enum:drop,mask,accept,reject_handshake", "teardown"))

    def test_url(self):
        self.assertIsNone(self.v("url", "https://x.example"))
        self.assertIsNotNone(self.v("url", "ftp://x"))

    def test_ipv4(self):
        self.assertIsNone(self.v("ipv4", "10.0.0.1"))
        self.assertIsNotNone(self.v("ipv4", "10.0.0.256"))
        self.assertIsNotNone(self.v("ipv4", "not-ip"))

    def test_ipport(self):
        self.assertIsNone(self.v("custom:ipport", "127.0.0.1:9091"))
        self.assertIsNotNone(self.v("custom:ipport", "127.0.0.1"))
        self.assertIsNotNone(self.v("custom:ipport", "h:99999"))

    def test_cidr_list(self):
        self.assertIsNone(self.v("custom:cidr_list", "127.0.0.1/32,::1/128"))
        self.assertIsNotNone(self.v("custom:cidr_list", "127.0.0.1"))     # без /len
        self.assertIsNotNone(self.v("custom:cidr_list", "[127.0.0.1/32]")) # со скобками
        self.assertIsNone(self.v("custom:cidr_list", ""))                  # пусто = ок

    def test_ad_tag(self):
        self.assertIsNone(self.v("custom:ad_tag", "89abcdef0123456789abcdef01234567"))
        self.assertIsNone(self.v("custom:ad_tag", ""))
        self.assertIsNotNone(self.v("custom:ad_tag", "zz"))

    def test_client_mss(self):
        for ok in ("", "tspu", "2in8", "extreme-low", "256", "4096"):
            self.assertIsNone(self.v("custom:client_mss", ok))
        for bad in ("87", "5000", "auto"):
            self.assertIsNotNone(self.v("custom:client_mss", bad))

    def test_tls_domain(self):
        self.assertIsNone(self.v("custom:tls_domain", "m.beboo.ru"))
        self.assertIsNotNone(self.v("custom:tls_domain", "no dot"))
        self.assertIsNotNone(self.v("custom:tls_domain", "a/b"))
        self.assertIsNotNone(self.v("custom:tls_domain", ""))

    def test_domain_list(self):
        self.assertIsNone(self.v("custom:domain_list", "a.ru, b.com"))
        self.assertIsNotNone(self.v("custom:domain_list", "a.ru,,b.com"))

    def test_web_carriers(self):
        self.assertIsNone(self.v("custom:web_carriers", "false"))
        self.assertIsNone(self.v("custom:web_carriers", "https,websocket-lanes"))
        self.assertIsNotNone(self.v("custom:web_carriers", "quic"))
        self.assertIsNotNone(self.v("custom:web_carriers", "https,https"))

    def test_synlimit(self):
        self.assertIsNone(self.v("custom:synlimit", "nftables"))
        self.assertIsNotNone(self.v("custom:synlimit", "tc"))

    def test_rpc_proxy_req(self):
        self.assertIsNone(self.v("custom:rpc_proxy_req", "0"))
        self.assertIsNone(self.v("custom:rpc_proxy_req", "60"))
        self.assertIsNotNone(self.v("custom:rpc_proxy_req", "5"))

    def test_f32_0_1(self):
        self.assertIsNone(self.v("custom:f32_0_1", "0.8"))
        self.assertIsNotNone(self.v("custom:f32_0_1", "1.2"))
        self.assertIsNotNone(self.v("custom:f32_0_1", "abc"))

    def test_u16_empty_default_allowed(self):
        # general.links.public_port имеет пустой дефолт — range не должен падать
        self.assertIsNone(self.v("range:1:65535", ""))


class TestTomlValue(unittest.TestCase):
    """expert_toml_value: TOML-литерал по типу из каталога."""

    def test_numeric_types_raw(self):
        from chimera.modules.telemt_expert import CATALOG, expert_toml_value
        e = next(x for x in CATALOG if x[2] == "u64")
        self.assertEqual(expert_toml_value(e, "300"), "300")

    def test_bool_raw(self):
        from chimera.modules.telemt_expert import CATALOG, expert_toml_value
        e = next(x for x in CATALOG if x[2] == "bool")
        self.assertEqual(expert_toml_value(e, "true"), "true")

    def test_string_quoted(self):
        from chimera.modules.telemt_expert import CATALOG, expert_toml_value
        e = next(x for x in CATALOG if x[2] == "string" and x[0] == "general")
        self.assertEqual(expert_toml_value(e, "proxy-secret"), '"proxy-secret"')

    def test_enum_quoted(self):
        # у MTProxyL enum пишется строкой в кавычках: unknown_sni_action = "drop"
        from chimera.modules.telemt_expert import expert_find, expert_toml_value
        e = expert_find("censorship", "unknown_sni_action")
        self.assertEqual(expert_toml_value(e, "mask"), '"mask"')

    def test_string_array(self):
        from chimera.modules.telemt_expert import expert_find, expert_toml_value
        e = expert_find("censorship", "tls_domains")
        self.assertEqual(expert_toml_value(e, "a.ru, b.com"), '["a.ru", "b.com"]')

    def test_carrier_list_false_is_bool(self):
        from chimera.modules.telemt_expert import expert_find, expert_toml_value
        e = expert_find("web", "carriers")
        self.assertEqual(expert_toml_value(e, "false"), "false")
        self.assertEqual(expert_toml_value(e, "https"), '["https"]')

    def test_unknown_param_fallback(self):
        from chimera.modules.telemt_expert import expert_toml_value
        self.assertEqual(expert_toml_value(None, "true"), "true")
        self.assertEqual(expert_toml_value(None, "42"), "42")
        self.assertEqual(expert_toml_value(None, "word"), '"word"')


class TestOverrides(unittest.TestCase):
    """Хранилище оверрайдов: /etc/telemt/expert.conf → секция|ключ|значение."""

    def setUp(self):
        self._tmp = Path(tempfile.mkdtemp())
        self._p = [
            patch("chimera.modules.telemt_expert.OVERRIDES_FILE",
                  self._tmp / "expert.conf"),
        ]
        for p in self._p:
            p.start()

    def tearDown(self):
        for p in self._p:
            p.stop()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_save_load_delete(self):
        from chimera.modules import telemt_expert as ex
        ex.expert_override_save("censorship", "unknown_sni_action", "mask")
        ex.expert_override_save("general", "log_level", "debug")
        self.assertEqual(ex.expert_overrides_count(), 2)
        self.assertEqual(ex.expert_override_value("censorship", "unknown_sni_action"), "mask")
        # замена, не дубль
        ex.expert_override_save("censorship", "unknown_sni_action", "drop")
        self.assertEqual(ex.expert_overrides_count(), 2)
        self.assertEqual(ex.expert_override_value("censorship", "unknown_sni_action"), "drop")
        # удаление
        ex.expert_override_delete("general", "log_level")
        self.assertEqual(ex.expert_overrides_count(), 1)
        ex.expert_overrides_clear()
        self.assertEqual(ex.expert_overrides_count(), 0)

    def test_value_with_pipe_survives_roundtrip(self):
        from chimera.modules import telemt_expert as ex
        ex.expert_override_save("my.sec", "k", "a|b")
        self.assertEqual(ex.expert_override_value("my.sec", "k"), "a|b")


class TestMergeIntoLines(unittest.TestCase):
    """_merge_key_into_lines: секционный replace-or-insert."""

    BASE = [
        "# generated by Chimera",
        "", "[general]",
        "prefer_ipv6 = false",
        "fast_mode = true",
        "", "[server]",
        "port = 8443",
        "", "[[server.listeners]]",
        'ip = "0.0.0.0"',
        "", "[[server.listeners]]",
        'ip = "::"',
        "", "[censorship]",
        'tls_domain = "x.ru"',
        "mask = true",
        "", "[access.users]",
        'alice = "deadbeef"',
    ]

    def test_replace_existing_key_in_section(self):
        from chimera.modules.telemt_expert import _merge_key_into_lines
        out = _merge_key_into_lines(list(self.BASE), "general", "fast_mode", "false")
        self.assertIn("fast_mode = false", out)
        self.assertNotIn("fast_mode = true", out)
        # порядок и чужие строки не тронуты
        self.assertIn('prefer_ipv6 = false', out)

    def test_insert_key_into_existing_section(self):
        from chimera.modules.telemt_expert import _merge_key_into_lines
        out = _merge_key_into_lines(list(self.BASE), "general", "ad_tag", '"aa"')
        self.assertIn('ad_tag = "aa"', out)
        # вставлен В КОНЦЕ секции general — до [server]
        self.assertLess(out.index('ad_tag = "aa"'), out.index("[server]"))

    def test_create_missing_section(self):
        from chimera.modules.telemt_expert import _merge_key_into_lines
        out = _merge_key_into_lines(list(self.BASE), "logging", "destination", '"syslog"')
        self.assertIn("[logging]", out)
        self.assertIn('destination = "syslog"', out)

    def test_listeners_first_block_only(self):
        from chimera.modules.telemt_expert import _merge_key_into_lines
        out = _merge_key_into_lines(list(self.BASE), "server.listeners",
                                    "reuse_allow", "true")
        # ключ попал в ПЕРВЫЙ блок — до второго [[server.listeners]]
        idx = out.index("reuse_allow = true")
        second = out.index('ip = "::"')
        self.assertLess(idx, second)
        self.assertEqual(out.count("reuse_allow = true"), 1)

    def test_users_section_untouched(self):
        from chimera.modules.telemt_expert import _merge_key_into_lines
        out = _merge_key_into_lines(list(self.BASE), "censorship",
                                    "unknown_sni_action", '"mask"')
        self.assertIn('alice = "deadbeef"', out)
        self.assertEqual(out.count('alice = "deadbeef"'), 1)


class TestExpertApply(unittest.TestCase):
    """expert_apply: бэкап, запись, hot-reload, параметр вне каталога."""

    def setUp(self):
        self._tmp = Path(tempfile.mkdtemp())
        self._cfg = self._tmp / "telemt.toml"
        self._cfg.write_text("\n".join(TestMergeIntoLines.BASE) + "\n")
        self._p = [
            patch("chimera.modules.telemt_expert.CONFIG_FILE", self._cfg),
            patch("chimera.modules.telemt_expert.OVERRIDES_FILE",
                  self._tmp / "expert.conf"),
        ]
        for p in self._p:
            p.start()

    def tearDown(self):
        for p in self._p:
            p.stop()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_apply_writes_overrides_and_backup(self):
        from chimera.modules import telemt_expert as ex
        ex.expert_override_save("censorship", "unknown_sni_action", "mask")
        ex.expert_override_save("general", "ad_tag",
                                "89abcdef0123456789abcdef01234567")
        ok, msg = ex.expert_apply(apply_service=False)
        self.assertTrue(ok, msg)
        content = self._cfg.read_text()
        self.assertIn('unknown_sni_action = "mask"', content)
        self.assertIn('ad_tag = "89abcdef0123456789abcdef01234567"', content)
        # юзер цел
        self.assertIn('alice = "deadbeef"', content)
        # бэкап рядом создан
        backups = list(self._tmp.glob("telemt.toml.backup-*"))
        self.assertEqual(len(backups), 1)
        self.assertIn("alice", backups[0].read_text())

    def test_apply_reports_restart_needed_for_cold_params(self):
        from chimera.modules import telemt_expert as ex
        # censorship.unknown_sni_action — hot=False у telemt → рестарт
        ex.expert_override_save("censorship", "unknown_sni_action", "drop")
        ok, msg = ex.expert_apply(apply_service=False)
        self.assertTrue(ok)
        self.assertIn("перезапуск", msg)

    def test_apply_hot_param_signals_sighup(self):
        from chimera.modules import telemt_expert as ex
        ex.expert_override_save("general", "log_level", "debug")  # hot=True
        with patch("chimera.modules.telemt_expert.subprocess") as sub:
            sub.run.return_value.returncode = 0
            ok, msg = ex.expert_apply(apply_service=True)
        self.assertTrue(ok)
        self.assertIn("SIGHUP", msg)
        sub.run.assert_called_once()

    def test_unknown_param_applied_with_warning(self):
        from chimera.modules import telemt_expert as ex
        ex.expert_override_save("my.custom", "raw_key", "true")
        ok, msg = ex.expert_apply(apply_service=False)
        self.assertTrue(ok)
        self.assertIn("вне каталога", msg.lower())
        self.assertIn("my.custom", msg)

    def test_apply_without_overrides_is_noop(self):
        from chimera.modules import telemt_expert as ex
        before = self._cfg.read_text()
        ok, _ = ex.expert_apply(apply_service=False)
        self.assertTrue(ok)
        self.assertEqual(self._cfg.read_text(), before)


class TestStatusLine(unittest.TestCase):
    """expert_status_line: счётчики оверрайдов."""

    def test_empty_overrides(self):
        from chimera.modules import telemt_expert as ex
        with patch.object(ex, "expert_overrides_count", return_value=0):
            line = ex.expert_status_line()
            self.assertIn("оверрайдов нет", ex._plain(line))

if __name__ == "__main__":
    unittest.main()
