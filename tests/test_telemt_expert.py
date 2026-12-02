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


# ══════════════════════════════════════════════════════════════════════════════
#  Пагинация + переключатели (инцидент 03.12.2026: «как перейти на следующую
#  страницу?» / «не понятно, как задаются параметры»)
# ══════════════════════════════════════════════════════════════════════════════
class TestPaginate(unittest.TestCase):
    """box_renderer.paginate — единая арифметика страниц TUI-меню."""

    def _pg(self, *a):
        from chimera.modules.box_renderer import paginate
        return paginate(*a)

    def test_basic_slice(self):
        # 67 параметров (general) на страницах по 24 → 3 страницы
        self.assertEqual(self._pg(67, 0, 24), (0, 24, 3))
        self.assertEqual(self._pg(67, 1, 24), (24, 48, 3))
        self.assertEqual(self._pg(67, 2, 24), (48, 67, 3))

    def test_short_list_single_page(self):
        self.assertEqual(self._pg(10, 0, 24), (0, 10, 1))
        self.assertEqual(self._pg(24, 0, 24), (0, 24, 1))
        self.assertEqual(self._pg(25, 0, 24), (0, 24, 2))

    def test_page_clamped(self):
        # страница за пределами зажимается к последней (список укоротился)
        self.assertEqual(self._pg(30, 9, 24), (24, 30, 2))
        self.assertEqual(self._pg(30, -5, 24), (0, 24, 2))

    def test_empty_list_one_page(self):
        # пустой список → одна «пустая» страница, не «страница 1/0»
        self.assertEqual(self._pg(0, 0, 24), (0, 0, 1))

    def test_bad_per_page(self):
        self.assertEqual(self._pg(10, 0, 0), (0, 10, 1))
        self.assertEqual(self._pg(10, 2, -3), (0, 10, 1))


class TestChoiceOptions(unittest.TestCase):
    """_choice_options: закрытое множество значений → выбор без клавиатуры."""

    def _opts(self, sec, key):
        from chimera.modules.telemt_expert import _choice_options, expert_find
        return _choice_options(expert_find(sec, key))

    def test_bool_entry(self):
        opts = self._opts("general", "fast_mode")
        self.assertEqual(opts, [("true", "Включить"), ("false", "Выключить")])

    def test_enum_entry(self):
        opts = self._opts("censorship", "unknown_sni_action")
        vals = [v for v, _ in opts]
        self.assertEqual(vals, ["drop", "mask", "accept", "reject_handshake"])

    def test_enum_by_validator_only(self):
        # network.prefer: тип u8, валидатор enum:4,6 — тоже закрытое множество
        opts = self._opts("network", "prefer")
        self.assertEqual([v for v, _ in opts], ["4", "6"])

    def test_synlimit_entry(self):
        opts = self._opts("server.listeners", "synlimit")
        self.assertEqual([v for v, _ in opts], ["false", "iptables", "nftables"])
        self.assertEqual(opts[0][1], "Выключить")

    def test_free_form_returns_none(self):
        self.assertIsNone(self._opts("general", "proxy_secret_path"))   # путь
        self.assertIsNone(self._opts("general", "proxy_secret_url"))    # url
        self.assertIsNone(self._opts("general", "ad_tag"))              # custom:ad_tag
        self.assertIsNone(self._opts("censorship", "tls_domains"))      # список

    def test_none_entry_returns_none(self):
        from chimera.modules.telemt_expert import _choice_options
        self.assertIsNone(_choice_options(None))

    def test_catalog_closed_set_coverage(self):
        # все bool/enum/synlimit параметры каталога получают переключатели
        from chimera.modules.telemt_expert import CATALOG, _choice_options
        closed = sum(1 for e in CATALOG if _choice_options(e) is not None)
        n_bool = sum(1 for e in CATALOG if e[2] == "bool")
        n_enum = sum(1 for e in CATALOG if e[5].startswith("enum:"))
        self.assertEqual(closed, n_bool + n_enum + 1)  # +1 synlimit


class TestBoolState(unittest.TestCase):
    """_bool_state: true/false → вкл/выкл (человекочитаемое состояние)."""

    def test_mapping(self):
        from chimera.modules.telemt_expert import _bool_state
        self.assertEqual(_bool_state("true"), "вкл")
        self.assertEqual(_bool_state("False"), "выкл")
        self.assertEqual(_bool_state(" true "), "вкл")

    def test_garbage_visible_as_is(self):
        from chimera.modules.telemt_expert import _bool_state
        self.assertEqual(_bool_state("maybe"), "maybe")
        self.assertEqual(_bool_state(""), "")


class TestSectionMenuFlow(unittest.TestCase):
    """Сквозной прогон _menu_section/_edit_param на моках ввода:
    пагинация [+] / [-], выбор параметра номером, переключатель bool,
    enum-выбор номером, сброс оверрайда [X], удаление по номеру [D]."""

    def setUp(self):
        import io
        import contextlib
        self._tmp = Path(tempfile.mkdtemp())
        self._cfg = self._tmp / "telemt.toml"
        self._cfg.write_text("[general]\nfast_mode = true\n")
        self._p = [
            patch("chimera.modules.telemt_expert.OVERRIDES_FILE",
                  self._tmp / "expert.conf"),
            patch("chimera.modules.telemt_expert.CONFIG_FILE", self._cfg),
            patch("os.system", lambda *a, **k: 0),
            patch("builtins.input", lambda *a, **k: ""),
        ]
        for p in self._p:
            p.start()
        self._stdout = io.StringIO()
        self._ctx = contextlib.redirect_stdout(self._stdout)
        self._ctx.__enter__()

    def tearDown(self):
        self._ctx.__exit__(None, None, None)
        for p in self._p:
            p.stop()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _drive(self, answers: list):
        """Прогнать _menu_section('general') со сценарными ответами proto_ask."""
        from chimera.modules import telemt_expert as ex
        it = iter(answers)

        def fake_ask(prompt, default="", c=False):
            return next(it)

        with patch.object(ex, "proto_ask", side_effect=fake_ask):
            ex._menu_section("general")
        return self._stdout.getvalue()

    def _drive_edit(self, key, answers):
        from chimera.modules import telemt_expert as ex
        it = iter(answers)

        def fake_ask(prompt, default="", c=False):
            return next(it)

        with patch.object(ex, "proto_ask", side_effect=fake_ask):
            ex._edit_param("general", key)
        return self._stdout.getvalue()

    def test_bool_toggle_saves_override(self):
        from chimera.modules import telemt_expert as ex
        out = self._drive(["1", "1", "0"])   # №1 config_strict → Включить → выход
        self.assertIn("Включить", out)
        self.assertIn("ВЫКЛЮЧЕН", out)       # текущее состояние (def false)
        self.assertEqual(ex.expert_override_value("general", "config_strict"),
                         "true")

    def test_bool_toggle_off(self):
        from chimera.modules import telemt_expert as ex
        self._drive(["3", "2", "0"])          # №3 fast_mode → Выключить
        self.assertEqual(ex.expert_override_value("general", "fast_mode"),
                         "false")

    def test_pagination_reaches_all_pages(self):
        out = self._drive(["+", "+", "-", "0"])   # 1→2→3→2→выход
        self.assertIn("страница 1/3", out)
        self.assertIn("страница 2/3", out)
        self.assertIn("страница 3/3", out)
        self.assertIn("… и ещё 43", out)          # 67 - 24 на первой странице

    def test_number_past_page_ignored(self):
        # «25» за пределами страницы (24 строки) игнорируется, меню живо
        out = self._drive(["25", "0"])
        self.assertIn("страница 1/3", out)

    def test_delete_override_by_number(self):
        from chimera.modules import telemt_expert as ex
        ex.expert_override_save("general", "fast_mode", "false")
        out = self._drive(["d", "3", "0"])   # [D] → №3 fast_mode → выход
        self.assertIn("удалён", out)
        self.assertIsNone(ex.expert_override_value("general", "fast_mode"))

    def test_delete_override_wrong_number_warns(self):
        from chimera.modules import telemt_expert as ex
        ex.expert_override_save("general", "fast_mode", "false")
        out = self._drive(["d", "2", "0"])   # №2 prefer_ipv6 — без оверрайда
        self.assertIn("нет оверрайда", out)
        self.assertEqual(ex.expert_override_value("general", "fast_mode"),
                         "false")

    def test_edit_param_reset_via_x(self):
        from chimera.modules import telemt_expert as ex
        ex.expert_override_save("general", "fast_mode", "false")
        out = self._drive_edit("fast_mode", ["x"])
        self.assertIn("удалён", out)
        self.assertIsNone(ex.expert_override_value("general", "fast_mode"))

    def test_edit_param_enum_choice_by_number(self):
        from chimera.modules import telemt_expert as ex
        out = self._drive_edit("log_level", ["2"])   # enum → verbose
        self.assertIn("verbose", out)
        self.assertEqual(ex.expert_override_value("general", "log_level"),
                         "verbose")

    def test_edit_param_free_input_still_validates(self):
        from chimera.modules import telemt_expert as ex
        # proxy_secret_url — свободный ввод; мусор отклоняется валидатором url
        out = self._drive_edit("proxy_secret_url", ["ftp://x"])
        self.assertIn("отклонено", out)
        self.assertIsNone(ex.expert_override_value("general", "proxy_secret_url"))
        # вторым заходом — корректный URL сохраняется
        out = self._drive_edit("proxy_secret_url", ["https://ok.example"])
        self.assertEqual(ex.expert_override_value("general", "proxy_secret_url"),
                         "https://ok.example")

    def test_cancel_does_not_save(self):
        from chimera.modules import telemt_expert as ex
        self._drive(["1", "0", "0"])   # выбрал №1, отмена, выход
        self.assertIsNone(ex.expert_override_value("general", "config_strict"))

if __name__ == "__main__":
    unittest.main()
