#!/usr/bin/env python3
"""
tests/test_awg_block_ru.py
───────────────────────────────────────────────────────────────────────────────
Порт bivlked v6.3.10–v6.3.13 (block-ru) в chimera/modules/awg_block_ru.py.

Покрывает:
  1. block_ru_list_ok — валидация списка (v6.3.11): >= 1000 сетей,
     каждая строка — IPv4-CIDR; /8-гард (0.0.0.0/1 бракует список),
     октет 256, префикс 33, мусорная строка
  2. block_ru_extra_lines — block-ru.extra: голый IP, комментарий,
     сеть шире /8 — пропуск с причиной (не срыв)
  3. _cache_ok / _cache_is_snapshot — кэш со строкой source (v6.3.12)
  4. block_ru_fetch — цепочка источников: валидный ответ, мусор →
     следующий URL, все молчат → False; снимок опознаётся по URL
  5. _br_rule_inert — Docker-aware судейство (v6.3.13): мосты docker0/
     br-hex, DROP/REJECT, RETURN в подцепочке vs в самой FORWARD,
     ACCEPT, переход в цепочку (рекурсивно, глубина), кавычки
  6. block_ru_apply — rc-модель: apply по кэшу; update при «только
     снимок + живой кэш» → держим прежний (rc=3); ничего нет → rc=1
  7. cli() — маршрутизация действий и коды
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from tests.test_awg_expires import _setup_core_in_sysmodules  # noqa: E402


def _big_zone(n: int = 1500, prefix: int = 24) -> str:
    """Правдоподобный список: n сетей 45.155.X.Y/24 (ASN-подобные)."""
    lines = []
    a, b = 45, 1
    for i in range(n):
        lines.append(f"{a}.{155 + (i // 250) % 40}.{(i % 250) + 1}.{(i % 253) + 1}/{prefix}")
    return "\n".join(lines) + "\n"


class _TmpBlockRuBase(unittest.TestCase):
    """База: block-ru пути во временный каталог, core замокан."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="awg-bru-")
        tmp = Path(self._tmpdir.name)
        self._zone = tmp / "block-ru.zone"
        self._extra = tmp / "block-ru.extra"
        self._lock = tmp / ".block-ru.lock"
        self._awg_dir = tmp

    def tearDown(self):
        self._tmpdir.cleanup()

    def _mod(self):
        from chimera.modules import awg_block_ru as m
        return m

    def _path_patches(self):
        m = self._mod()
        return [
            patch.object(m, "AWGS_BLOCK_RU_ZONE", self._zone),
            patch.object(m, "AWGS_BLOCK_RU_EXTRA", self._extra),
            patch.object(m, "AWGS_BLOCK_RU_LOCK", self._lock),
            patch.object(m, "AWGS_AWG_DIR", self._awg_dir),
        ]

    def _fake_core(self, run_side_effect=None):
        core = MagicMock()
        if run_side_effect is not None:
            core._run.side_effect = run_side_effect
        return core


class TestListOk(unittest.TestCase):
    """Валидация списка (list_ok/strict, v6.3.11)."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_valid_list(self):
        from chimera.modules.awg_block_ru import block_ru_list_ok
        ok, n, bad = block_ru_list_ok(_big_zone())
        self.assertTrue(ok)
        self.assertEqual(n, 1500)
        self.assertEqual(bad, 0)

    def test_too_few_nets_rejected(self):
        from chimera.modules.awg_block_ru import block_ru_list_ok
        ok, n, _ = block_ru_list_ok(_big_zone(999))
        self.assertFalse(ok)
        self.assertEqual(n, 999)

    def test_prefix_below_8_rejects_whole_list(self):
        # /8-гард (v6.3.11): 0.0.0.0/1 закрыл бы почти весь интернет
        from chimera.modules.awg_block_ru import block_ru_list_ok
        text = _big_zone() + "0.0.0.0/1\n"
        ok, _, bad = block_ru_list_ok(text)
        self.assertFalse(ok)
        self.assertEqual(bad, 1)

    def test_octet_256_rejected(self):
        from chimera.modules.awg_block_ru import block_ru_list_ok
        ok, _, bad = block_ru_list_ok(_big_zone() + "256.0.0.0/24\n")
        self.assertFalse(ok)
        self.assertEqual(bad, 1)

    def test_prefix_33_rejected(self):
        from chimera.modules.awg_block_ru import block_ru_list_ok
        ok, _, _ = block_ru_list_ok(_big_zone() + "1.2.3.4/33\n")
        self.assertFalse(ok)

    def test_comments_and_empty_ignored(self):
        from chimera.modules.awg_block_ru import block_ru_list_ok
        text = "# source: test\n\n; legacy\n" + _big_zone()
        ok, n, bad = block_ru_list_ok(text)
        self.assertTrue(ok)
        self.assertEqual(bad, 0)

    def test_bare_ip_is_not_valid_zone_line(self):
        # в ЗОНЕ нужен CIDR (голый IP — только в extra)
        from chimera.modules.awg_block_ru import block_ru_list_ok
        ok, _, _ = block_ru_list_ok(_big_zone() + "1.2.3.4\n")
        self.assertFalse(ok)


class TestExtraLines(_TmpBlockRuBase):
    """block-ru.extra — свои адреса (v6.3.11: шире /8 — пропуск)."""

    def test_bare_ip_accepted(self):
        m = self._mod()
        self._extra.write_text("1.2.3.4\n5.6.7.8\n")
        with patch.object(m, "_log"):
            with self._path_patches()[0], self._path_patches()[1]:
                got = m.block_ru_extra_lines()
        self.assertEqual(sorted(got), ["1.2.3.4", "5.6.7.8"])

    def test_comment_and_blank_skipped(self):
        m = self._mod()
        self._extra.write_text("# свой CDN\n\n1.2.3.4 # инлайн\n")
        with patch.object(m, "_log"):
            with patch.object(m, "AWGS_BLOCK_RU_EXTRA", self._extra):
                got = m.block_ru_extra_lines()
        self.assertEqual(got, ["1.2.3.4"])

    def test_wider_than_8_skipped_with_reason(self):
        m = self._mod()
        self._extra.write_text("0.0.0.0/1\n")
        logged = []
        with patch.object(m, "_log",
                          side_effect=lambda lvl, msg: logged.append(msg)):
            with patch.object(m, "AWGS_BLOCK_RU_EXTRA", self._extra):
                got = m.block_ru_extra_lines()
        self.assertEqual(got, [])
        self.assertTrue(any("пропущена" in l for l in logged))

    def test_garbage_skipped(self):
        m = self._mod()
        self._extra.write_text("not-an-ip\n")
        with patch.object(m, "_log"):
            with patch.object(m, "AWGS_BLOCK_RU_EXTRA", self._extra):
                got = m.block_ru_extra_lines()
        self.assertEqual(got, [])

    def test_missing_file_empty(self):
        m = self._mod()
        with patch.object(m, "AWGS_BLOCK_RU_EXTRA", self._extra):
            self.assertEqual(m.block_ru_extra_lines(), [])


class TestCacheHelpers(_TmpBlockRuBase):
    """Кэш: годность + строка источника (v6.3.12)."""

    def test_cache_ok(self):
        m = self._mod()
        self._zone.write_text(f"# source: x\n{_big_zone()}")
        with patch.object(m, "AWGS_BLOCK_RU_ZONE", self._zone):
            self.assertTrue(m._cache_ok())

    def test_cache_bad_false(self):
        m = self._mod()
        self._zone.write_text(_big_zone(10))
        with patch.object(m, "AWGS_BLOCK_RU_ZONE", self._zone):
            self.assertFalse(m._cache_ok())

    def test_cache_missing_false(self):
        m = self._mod()
        with patch.object(m, "AWGS_BLOCK_RU_ZONE", self._zone):
            self.assertFalse(m._cache_ok())

    def test_snapshot_detection(self):
        m = self._mod()
        self._zone.write_text(
            f"# source: https://raw.githubusercontent.com/bivlked/"
            f"amneziawg-installer/v6.6.0/cascade/ru.zone\n{_big_zone()}")
        with patch.object(m, "AWGS_BLOCK_RU_ZONE", self._zone):
            self.assertTrue(m._cache_is_snapshot())
        self._zone.write_text(
            f"# source: https://www.ipdeny.com/x\n{_big_zone()}")
        with patch.object(m, "AWGS_BLOCK_RU_ZONE", self._zone):
            self.assertFalse(m._cache_is_snapshot())


class TestFetch(_TmpBlockRuBase):
    """Цепочка источников ipdeny → ipverse → снимок."""

    def test_valid_first_url(self):
        m = self._mod()
        urls = ["https://ipdeny/x", "https://ipverse/y"]
        with patch("chimera.modules.awg_cascade_mirrors."
                   "get_ru_zone_mirrors", return_value=urls):
            with patch("urllib.request.urlopen") as ur:
                ctx = MagicMock()
                ctx.__enter__.return_value.read.return_value = \
                    _big_zone().encode()
                ur.return_value = ctx
                ok, text, src, snap = m.block_ru_fetch()
        self.assertTrue(ok)
        self.assertEqual(src, urls[0])
        self.assertFalse(snap)
        self.assertIn("45.", text)

    def test_garbage_falls_to_next_url(self):
        m = self._mod()
        urls = ["https://ipdeny/x", "https://ipverse/y"]
        with patch("chimera.modules.awg_cascade_mirrors."
                   "get_ru_zone_mirrors", return_value=urls):
            with patch("urllib.request.urlopen") as ur:
                bad = MagicMock()
                bad.__enter__.return_value.read.return_value = \
                    b"<html>Not Found</html>"
                good = MagicMock()
                good.__enter__.return_value.read.return_value = \
                    _big_zone().encode()
                ur.side_effect = [bad, good]
                ok, text, src, _ = m.block_ru_fetch()
        self.assertTrue(ok)
        self.assertEqual(src, urls[1])

    def test_all_fail(self):
        m = self._mod()
        with patch("chimera.modules.awg_cascade_mirrors."
                   "get_ru_zone_mirrors",
                   return_value=["https://ipdeny/x"]):
            with patch("urllib.request.urlopen",
                       side_effect=OSError("down")):
                with patch.object(m, "_log"):
                    ok, text, src, snap = m.block_ru_fetch()
        self.assertFalse(ok)
        self.assertEqual(text, "")

    def test_snapshot_url_flag(self):
        m = self._mod()
        urls = ["https://raw.githubusercontent.com/bivlked/"
                "amneziawg-installer/v6.6.0/cascade/ru.zone"]
        with patch("chimera.modules.awg_cascade_mirrors."
                   "get_ru_zone_mirrors", return_value=urls):
            with patch("urllib.request.urlopen") as ur:
                ctx = MagicMock()
                ctx.__enter__.return_value.read.return_value = \
                    _big_zone().encode()
                ur.return_value = ctx
                ok, _, src, snap = m.block_ru_fetch()
        self.assertTrue(ok)
        self.assertTrue(snap)


class TestRuleInert(_TmpBlockRuBase):
    """Docker-aware судейство правил выше нашего (v6.3.13)."""

    def setUp(self):
        super().setUp()
        m = self._mod()
        self._core = self._fake_core()
        self._patcher = patch.object(m, "_core_module",
                                     return_value=self._core)
        self._patcher.start()

    def tearDown(self):
        self._patcher.stop()
        super().tearDown()

    def test_docker_bridge_inert(self):
        m = self._mod()
        self.assertTrue(m._br_rule_inert(
            "-A FORWARD -i docker0 -j ACCEPT"))
        self.assertTrue(m._br_rule_inert(
            "-A FORWARD -o br-0123456789ab -j DROP"))

    def test_docker_negation_is_dangerous(self):
        m = self._mod()
        self.assertFalse(m._br_rule_inert(
            "-A FORWARD ! -i docker0 -j ACCEPT"))

    def test_drop_reject_inert(self):
        m = self._mod()
        self.assertTrue(m._br_rule_inert("-A FORWARD -s 1.2.3.4 -j DROP"))
        self.assertTrue(m._br_rule_inert("-A FORWARD -j REJECT"))

    def test_return_in_forward_is_dangerous(self):
        # RETURN в самой FORWARD отдаёт пакет политике (upstream: опасен)
        m = self._mod()
        self.assertFalse(m._br_rule_inert("-A FORWARD -j RETURN"))

    def test_return_in_subchain_inert(self):
        m = self._mod()
        self.assertTrue(m._br_rule_inert(
            "-A DOCKER-USER -j RETURN", depth=1))

    def test_accept_is_dangerous(self):
        m = self._mod()
        self.assertFalse(m._br_rule_inert("-A FORWARD -j ACCEPT"))

    def test_jump_to_all_inert_chain_inert(self):
        m = self._mod()
        self._core._run.side_effect = None
        self._core._run.return_value = MagicMock(
            stdout="-A DOCKER-USER -i docker0 -j DROP\n"
                   "-A DOCKER-USER -j RETURN\n")
        self.assertTrue(m._br_rule_inert("-A FORWARD -j DOCKER-USER"))

    def test_jump_to_chain_with_accept_dangerous(self):
        m = self._mod()
        self._core._run.side_effect = None
        self._core._run.return_value = MagicMock(
            stdout="-A DOCKER-USER -j ACCEPT\n")
        self.assertFalse(m._br_rule_inert("-A FORWARD -j DOCKER-USER"))

    def test_quoted_docker_not_matched(self):
        # значение в кавычках (комментарий/стринг) не считается мостовым
        m = self._mod()
        self.assertFalse(m._br_rule_inert(
            '-A FORWARD -m comment --comment "docker0" -j ACCEPT'))

    def test_depth_limit(self):
        m = self._mod()
        self._core._run.side_effect = None
        self._core._run.return_value = MagicMock(
            stdout="-A A -j B\n")
        # глубина 4 → отказ (консервативно)
        self.assertFalse(m._br_rule_inert("-A FORWARD -j A", depth=4))


class TestApplyRcModel(_TmpBlockRuBase):
    """rc-модель apply/update (v6.3.12: keep-прежнего, rc=3, rc=1)."""

    def setUp(self):
        super().setUp()
        self.entries = 0
        self.rule = False
        self.restored = ""
        self.calls = []
        m = self._mod()
        self._core = self._fake_core(run_side_effect=self._run_map)
        self._patcher = patch.object(m, "_core_module",
                                     return_value=self._core)
        self._patcher.start()

    def tearDown(self):
        self._patcher.stop()
        super().tearDown()

    def _run_map(self, cmd, **kw):
        """Мок _run: ipset/iptables отвечают согласованно.

        Состояние держим на инстансе: entries, rule, calls, restored.
        """
        argv = cmd if isinstance(cmd, list) else [cmd]
        r = MagicMock()
        r.returncode = 0
        r.stdout = ""
        r.stderr = ""
        s = " ".join(argv)
        self.calls.append(s)
        if s.startswith("ipset list "):
            r.stdout = f"Name: {argv[2]}\nNumber of entries: {self.entries}\n"
        elif s.startswith("iptables -S FORWARD"):
            rules = []
            if self.rule:
                rules.append("-A FORWARD -i awg0 -m set --match-set "
                             "awg_block_ru dst -j REJECT "
                             "--reject-with icmp-admin-prohibited")
            r.stdout = "\n".join(rules) + ("\n" if rules else "")
        elif s == "ipset restore -exist":
            self.restored = kw.get("input_text") or ""
        elif " -C FORWARD " in s:
            # проверка наличия правила — по состоянию
            r.returncode = 0 if self.rule else 1
        elif " -I FORWARD 1 " in s:
            self.rule = True
        elif " -D FORWARD " in s:
            r.returncode = 0 if self.rule else 1
            self.rule = False
        return r

    def test_apply_from_cache_rc0(self):
        m = self._mod()
        self._zone.write_text(
            f"# source: https://www.ipdeny.com/x\n{_big_zone()}")
        # load() успешен → entries появляется после restore
        def bump(cmd, **kw):
            r = self._run_map(cmd, **kw)
            if " ".join(cmd if isinstance(cmd, list) else [cmd]) \
                    == "ipset restore -exist":
                self.entries = 1500
            return r
        self._core._run.side_effect = bump
        with patch.object(m, "AWGS_BLOCK_RU_ZONE", self._zone), \
                patch.object(m, "AWGS_BLOCK_RU_LOCK", self._lock), \
                patch.object(m, "AWGS_BLOCK_RU_EXTRA", self._extra), \
                patch.object(m, "AWGS_AWG_DIR", self._awg_dir):
            rc = m.block_ru_apply(update=False)
        self.assertEqual(rc, 0)
        # кэш не тронут (не переписан — fetched=False)
        self.assertIn("# source: https://www.ipdeny.com/x",
                      self._zone.read_text())
        # правило добавлено
        self.assertTrue(any(" -I FORWARD 1 " in c for c in self.calls))

    def test_update_only_snapshot_with_live_cache_rc3(self):
        # v6.3.12: ответил только снимок, кэш живой (ipdeny) — держим
        # прежний, rc=3; fetch НЕ переписывает кэш, текст не грузится
        m = self._mod()
        self._zone.write_text(
            f"# source: https://www.ipdeny.com/x\n{_big_zone()}")
        snap_url = ("https://raw.githubusercontent.com/bivlked/"
                    "amneziawg-installer/v6.6.0/cascade/ru.zone")
        fake_fetch = (True, _big_zone(), snap_url, True)
        with patch.object(m, "AWGS_BLOCK_RU_ZONE", self._zone), \
                patch.object(m, "AWGS_BLOCK_RU_LOCK", self._lock), \
                patch.object(m, "AWGS_BLOCK_RU_EXTRA", self._extra), \
                patch.object(m, "AWGS_AWG_DIR", self._awg_dir), \
                patch.object(m, "block_ru_fetch", return_value=fake_fetch):
            rc = m.block_ru_apply(update=True)
        self.assertEqual(rc, 3)
        # прежний кэш на месте (снимок его НЕ затёр)
        self.assertIn("ipdeny", self._zone.read_text())

    def test_update_no_fetch_no_cache_rc1(self):
        m = self._mod()
        with patch.object(m, "AWGS_BLOCK_RU_ZONE", self._zone), \
                patch.object(m, "AWGS_BLOCK_RU_LOCK", self._lock), \
                patch.object(m, "AWGS_BLOCK_RU_EXTRA", self._extra), \
                patch.object(m, "AWGS_AWG_DIR", self._awg_dir), \
                patch.object(m, "block_ru_fetch",
                             return_value=(False, "", "", False)):
            rc = m.block_ru_apply(update=True)
        self.assertEqual(rc, 1)

    def test_update_live_source_replaces_cache(self):
        # живой источник (ipdeny) — грузится и кэш переписывается (keep)
        m = self._mod()
        self._zone.write_text(
            f"# source: https://www.ipdeny.com/old\n{_big_zone(1200)}")
        live_url = "https://www.ipdeny.com/new"
        fake_fetch = (True, _big_zone(1500), live_url, False)

        def bump(cmd, **kw):
            r = self._run_map(cmd, **kw)
            if " ".join(cmd if isinstance(cmd, list) else [cmd]) \
                    == "ipset restore -exist":
                self.entries = 1500
            return r
        self._core._run.side_effect = bump
        with patch.object(m, "AWGS_BLOCK_RU_ZONE", self._zone), \
                patch.object(m, "AWGS_BLOCK_RU_LOCK", self._lock), \
                patch.object(m, "AWGS_BLOCK_RU_EXTRA", self._extra), \
                patch.object(m, "AWGS_AWG_DIR", self._awg_dir), \
                patch.object(m, "block_ru_fetch", return_value=fake_fetch):
            rc = m.block_ru_apply(update=True)
        self.assertEqual(rc, 0)
        self.assertIn("# source: https://www.ipdeny.com/new",
                      self._zone.read_text())


class TestCli(unittest.TestCase):
    """cli() — маршрутизация и коды wrapper'а."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_unknown_action_rc2(self):
        from chimera.modules.awg_block_ru import cli
        with patch("sys.stderr"):
            self.assertEqual(cli("explode"), 2)

    def test_status_rc0(self):
        from chimera.modules import awg_block_ru as m
        st = {"enabled": True, "active": True, "rule": True,
              "rule_first": True, "networks": 10, "source": "x",
              "rule_above_bad": "", "extra": 0}
        with patch.object(m, "awgs_block_ru_status", return_value=st), \
                patch("builtins.print"):
            self.assertEqual(m.cli("status"), 0)


class TestBrLock(_TmpBlockRuBase):
    """flock-блокировка помощника."""

    def test_lock_acquire_release(self):
        import fcntl
        m = self._mod()
        with patch.object(m, "AWGS_BLOCK_RU_LOCK", self._lock), \
                patch.object(m, "AWGS_AWG_DIR", self._awg_dir):
            with m._BrLock():
                fd2 = self._lock.open("a")
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(fd2, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    fd2.close()
            # после выхода — свободна
            fd2 = self._lock.open("a")
            try:
                fcntl.flock(fd2, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd2, fcntl.LOCK_UN)
            finally:
                fd2.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
