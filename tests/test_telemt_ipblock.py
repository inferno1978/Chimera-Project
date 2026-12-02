#!/usr/bin/env python3
"""
tests/test_telemt_ipblock.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/telemt_ipblock.py — блок-лист IP через nftables
(порт lib/ipblock.sh из MTProxyL).

Покрывает:
  1.  _family — IPv4 / IPv6 / мусор.
  2.  _validate_cfg — действие, дубли, выкидывание мусора.
  3.  build_nft_script — таблица, set'ы v4/v6 с interval/auto-merge/counter,
      chain prerouting, drop/reject, delete-транзакция.
  4.  ipblock_add / ipblock_del / ipblock_clear / import / export.
  5.  ipblock_hits — разбор counter packets/bytes.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


class TestFamily(unittest.TestCase):

    def test_v4(self):
        from chimera.modules.telemt_ipblock import _family
        self.assertEqual(_family("1.2.3.4"), 4)
        self.assertEqual(_family("10.0.0.0/8"), 4)

    def test_v6(self):
        from chimera.modules.telemt_ipblock import _family
        self.assertEqual(_family("2001:db8::1"), 6)
        self.assertEqual(_family("2a09:bac::/32"), 6)

    def test_invalid(self):
        from chimera.modules.telemt_ipblock import _family
        self.assertIsNone(_family("999.1.2.3"))
        self.assertIsNone(_family("not ip"))
        self.assertIsNone(_family(""))
        self.assertIsNone(_family("1.2.3.4/99"))


class TestValidateCfg(unittest.TestCase):

    def test_action_normalized(self):
        from chimera.modules.telemt_ipblock import _validate_cfg
        self.assertEqual(_validate_cfg({"action": "teardown"})["action"], "drop")

    def test_dedup_and_filter_entries(self):
        from chimera.modules.telemt_ipblock import _validate_cfg
        c = _validate_cfg({"entries": [
            {"value": "1.2.3.4", "comment": "a"},
            {"value": "1.2.3.4", "comment": "dup"},
            {"value": "bad value", "comment": ""},
            "10.0.0.0/8",
        ]})
        self.assertEqual([e["value"] for e in c["entries"]],
                         ["1.2.3.4", "10.0.0.0/8"])

    def test_str_entry_accepted(self):
        from chimera.modules.telemt_ipblock import _validate_cfg
        c = _validate_cfg({"entries": ["5.6.7.8"]})
        self.assertEqual(c["entries"][0]["value"], "5.6.7.8")


class TestBuildNftScript(unittest.TestCase):

    def test_table_and_sets(self):
        from chimera.modules.telemt_ipblock import build_nft_script, IPBLOCK_TABLE
        with patch("chimera.modules.telemt_ipblock.nft_table_active",
                   return_value=False):
            script = build_nft_script({"action": "drop",
                                       "entries": [{"value": "1.2.3.4",
                                                    "comment": ""}]})
        self.assertIn(f"table inet {IPBLOCK_TABLE}", script)
        self.assertIn("type ipv4_addr", script)
        self.assertIn("type ipv6_addr", script)
        self.assertIn("flags interval", script)
        self.assertIn("auto-merge", script)
        self.assertIn("counter", script)
        self.assertIn("elements = { 1.2.3.4 }", script)
        self.assertIn("chain prerouting", script)
        self.assertIn("type filter hook prerouting priority filter - 10; policy accept;",
                      script)

    def test_verdict_drop_vs_reject(self):
        from chimera.modules.telemt_ipblock import build_nft_script
        with patch("chimera.modules.telemt_ipblock.nft_table_active",
                   return_value=False):
            drop = build_nft_script({"action": "drop", "entries": []})
            rej = build_nft_script({"action": "reject", "entries": []})
        self.assertIn("counter drop", drop)
        self.assertIn("counter reject", rej)

    def test_delete_prefix_only_when_active(self):
        from chimera.modules.telemt_ipblock import build_nft_script, IPBLOCK_TABLE
        with patch("chimera.modules.telemt_ipblock.nft_table_active",
                   return_value=True):
            script = build_nft_script({"action": "drop", "entries": []})
        self.assertIn(f"delete table inet {IPBLOCK_TABLE}", script)
        # одна транзакция: delete + create в одном файле
        self.assertLess(script.index("delete table"),
                        script.rindex(f"table inet {IPBLOCK_TABLE}"))

    def test_v4_and_v6_split(self):
        from chimera.modules.telemt_ipblock import build_nft_script
        with patch("chimera.modules.telemt_ipblock.nft_table_active",
                   return_value=False):
            script = build_nft_script({"action": "drop", "entries": [
                {"value": "1.2.3.4", "comment": ""},
                {"value": "2a09:db8::/32", "comment": ""},
            ]})
        self.assertIn("elements = { 1.2.3.4 }", script)
        self.assertIn("elements = { 2a09:db8::/32 }", script)


class _CfgFixture(unittest.TestCase):
    """Патч конфига на tmp + apply-заглушка."""

    def setUp(self):
        self._tmp = Path(tempfile.mkdtemp())
        import chimera.modules.telemt_ipblock as ib
        self.ib = ib
        self._cfgfile = self._tmp / "telemt-ipblock.json"
        self._p = [
            patch.object(ib, "IPBLOCK_CONFIG", self._cfgfile),
        ]
        for p in self._p:
            p.start()
        self._apply_p = patch.object(ib, "ipblock_apply",
                                     side_effect=lambda cfg=None: (True, "ok"))
        self._apply_p.start()

    def tearDown(self):
        for p in (self._apply_p, *self._p):
            p.stop()
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _entries(self):
        import json
        return json.loads(self._cfgfile.read_text())["entries"]


class TestAddDelClear(_CfgFixture):

    def test_add_and_dupe(self):
        ok, msg = self.ib.ipblock_add("203.0.113.5", "spammer", apply=False)
        self.assertTrue(ok)
        self.assertEqual(len(self._entries()), 1)
        ok, msg = self.ib.ipblock_add("203.0.113.5", "again", apply=False)
        self.assertFalse(ok)
        self.assertEqual(len(self._entries()), 1)

    def test_add_invalid(self):
        ok, msg = self.ib.ipblock_add("not-ip", apply=False)
        self.assertFalse(ok)

    def test_del(self):
        self.ib.ipblock_add("203.0.113.5", apply=False)
        ok, _ = self.ib.ipblock_del("203.0.113.5", apply=False)
        self.assertTrue(ok)
        self.assertEqual(self._entries(), [])
        ok, _ = self.ib.ipblock_del("203.0.113.5", apply=False)
        self.assertFalse(ok)

    def test_clear(self):
        self.ib.ipblock_add("1.1.1.1", apply=False)
        self.ib.ipblock_add("2.2.2.2", apply=False)
        ok, msg = self.ib.ipblock_clear(apply=False)
        self.assertTrue(ok)
        self.assertEqual(self._entries(), [])


class TestImportExport(_CfgFixture):

    def test_import_comments_and_filtering(self):
        ok, msg = self.ib.ipblock_import_text(
            "1.2.3.4  # спамер\n5.6.7.8\nbroken\n10.0.0.0/8 # nets\n1.2.3.4\n",
            replace=False)
        self.assertTrue(ok)
        entries = self._entries()
        self.assertEqual([e["value"] for e in entries],
                         ["1.2.3.4", "5.6.7.8", "10.0.0.0/8"])
        self.assertEqual(entries[0]["comment"], "спамер")

    def test_import_replace(self):
        self.ib.ipblock_add("9.9.9.9", apply=False)
        self.ib.ipblock_import_text("1.2.3.4\n", replace=True)
        self.assertEqual([e["value"] for e in self._entries()], ["1.2.3.4"])

    def test_export_roundtrip(self):
        self.ib.ipblock_add("1.2.3.4", "test", apply=False)
        self.ib.ipblock_add("10.0.0.0/8", "", apply=False)
        text = self.ib.ipblock_export_text()
        self.assertIn("1.2.3.4  # test", text)
        self.assertIn("10.0.0.0/8", text)
        # roundtrip через import с replace
        self.ib.ipblock_import_text(text, replace=True)
        self.assertEqual(len(self._entries()), 2)


class TestHits(unittest.TestCase):

    def test_parse_counters(self):
        import chimera.modules.telemt_ipblock as ib
        out = ib.ipblock_hits()
        with patch.object(ib, "_sh", return_value=type(
                "R", (), {"returncode": 0, "stdout":
                "chain prerouting\n"
                "ip saddr @v4 counter packets 42 bytes 1000000 drop\n"
                "ip6 saddr @v6 counter packets 7 bytes 3000 drop",
                "stderr": ""})()):
            hits = ib.ipblock_hits()
        self.assertEqual(hits["v4"], (42, 1_000_000))
        self.assertEqual(hits["v6"], (7, 3000))


class TestStatusLine(unittest.TestCase):

    def test_disabled(self):
        import chimera.modules.telemt_ipblock as ib
        with patch.object(ib, "_load_cfg",
                          return_value=ib._validate_cfg({"enabled": False})):
            self.assertIn("выключен", ib.ipblock_status_line())

    def test_enabled_counts(self):
        import chimera.modules.telemt_ipblock as ib
        with patch.object(ib, "_load_cfg",
                          return_value=ib._validate_cfg(
                              {"enabled": True, "action": "drop",
                               "entries": [{"value": "1.2.3.4", "comment": ""}]})), \
             patch.object(ib, "ipblock_hits",
                          return_value={"v4": (5, 100), "v6": (0, 0)}):
            line = ib.ipblock_status_line()
            self.assertIn("1 запис", line)
            self.assertIn("drop", line)
            self.assertIn("5 пак", line)


class TestMenuFlow(unittest.TestCase):
    """Меню: пагинация [+] / [-] и удаление записи номером страницы
    (инцидент 03.12.2026 — «как перейти на следующую страницу?»)."""

    def _drive(self, entries, answers):
        import io
        import contextlib
        import chimera.modules.telemt_ipblock as ib
        cfg = ib._validate_cfg({"enabled": True, "action": "drop",
                                "entries": entries})
        it = iter(answers)
        out = io.StringIO()
        del_calls = []

        def fake_del(entry, apply=True):
            del_calls.append(entry)
            return True, f"удалено {entry}"

        with patch.object(ib, "_load_cfg", return_value=cfg), \
             patch.object(ib, "nft_table_active", return_value=False), \
             patch.object(ib, "ipblock_hits",
                          return_value={"v4": (0, 0), "v6": (0, 0)}), \
             patch("chimera.modules.proto_common.proto_ask",
                   side_effect=lambda p, default="", c=False: next(it)), \
             patch.object(ib, "ipblock_del", side_effect=fake_del), \
             patch("os.system", lambda *a, **k: 0), \
             patch("builtins.input", lambda *a, **k: ""), \
             contextlib.redirect_stdout(out):
            ib.ipblock_menu()
        return out.getvalue(), del_calls

    @staticmethod
    def _entries(n):
        return [{"value": f"10.0.{i // 256}.{i % 256}", "comment": f"c{i}"}
                for i in range(1, n + 1)]

    def test_delete_by_number_uses_page_entry(self):
        out, calls = self._drive(self._entries(10), ["3", "5", "q"])
        self.assertEqual(calls, ["10.0.0.5"])   # №5 → пятая запись
        self.assertIn("удалено", out)

    def test_delete_by_typed_address_still_works(self):
        out, calls = self._drive(self._entries(3), ["3", "9.9.9.9", "q"])
        self.assertEqual(calls, ["9.9.9.9"])

    def test_delete_number_out_of_page_rejected(self):
        # страница 1 вмещает 18 записей; №20 на ней нет — отказ без удаления
        out, calls = self._drive(self._entries(25), ["3", "20", "q"])
        self.assertEqual(calls, [])
        self.assertIn("Нет номера 20", out)

    def test_pagination_walks_pages(self):
        # 40 записей → 3 страницы по 18; [+] листает, [-] возвращается
        out, calls = self._drive(self._entries(40),
                                 ["+", "+", "-", "q"])
        self.assertEqual(calls, [])
        self.assertIn("страница 1/3", out)
        self.assertIn("страница 2/3", out)
        self.assertIn("страница 3/3", out)
        self.assertIn("… и ещё 22", out)   # 40 - 18 на первой странице

    def test_single_page_no_pager_items(self):
        # короткий список — пунктов [+]/[-] нет, «страница» не упоминается
        out, calls = self._drive(self._entries(5), ["q"])
        self.assertEqual(calls, [])
        self.assertNotIn("Следующая страница", out)
        self.assertNotIn("страница", out)


if __name__ == "__main__":
    unittest.main()
