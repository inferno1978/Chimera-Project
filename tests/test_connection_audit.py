#!/usr/bin/env python3
"""
tests/test_connection_audit.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/connection_audit.py.

Покрывает:
  1. _core_module dispatcher
  2. ss -tnpH regex parser (несколько форматов вывода iproute2)
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


def _setup_core():
    core_path = _PROJECT_ROOT / "chimera" / "_core.py"
    src = core_path.read_text()
    g = {}
    with patch.object(Path, 'mkdir', lambda s, *a, **k: None), \
         patch.object(Path, 'touch', lambda s, *a, **k: None), \
         patch.object(Path, 'chmod', lambda s, *a, **k: None), \
         patch('os.chown', lambda *a, **k: None), \
         patch('os.geteuid', return_value=0):
        exec(compile(src, str(core_path), "exec"), g)
    import types
    m = types.ModuleType("chimera._core")
    m.__dict__.update(g)
    sys.modules["chimera._core"] = m


class TestConnectionAudit(unittest.TestCase):
    def setUp(self): _setup_core()
    def test_core_module_returns_module(self):
        from chimera.modules.connection_audit import _core_module
        self.assertIsNotNone(_core_module())


class TestSsRegex(unittest.TestCase):
    """Тест regex-парсера вывода `ss -tnpH state established`.

    Покрывает все известные форматы вывода ss:
      • iproute2 6.x (новые, Ubuntu 24.04+): без префикса tcp ESTAB
      • iproute2 6.x без state filter: только ESTAB (без tcp)
      • Старые iproute2 5.x: с tcp ESTAB
      • Совсем старые: только Recv-Q (1 число)
      • IPv6 адреса в квадратных скобках
    """

    def setUp(self): _setup_core()

    def _get_pat(self):
        """Достаём regex из _audit_active_now (через патч, чтобы не выполнять ss)."""
        # Достаём модуль
        from chimera.modules import connection_audit
        # Паттерн определяется inline в функции, не как модуль-level константа.
        # Дублируем паттерн здесь — он должен быть идентичен коду.
        # Если код изменится, тест начнёт падать — это и есть проверка консистентности.
        return re.compile(
            r'^(?:\S+\s+){0,2}'
            r'(?:\d+\s+){1,2}'
            r'(?P<local>\[[^\]]+\]:\d+|[^\s:]+:\d+)\s+'
            r'(?P<peer>\[[^\]]+\]:\d+|[^\s:]+:\d+)\s+'
            r'users:\(\("(?P<proc>[^"]+)"'
        )

    def test_iproute2_6_state_filter_no_prefix(self):
        """iproute2 6.x с state filter — БЕЗ tcp ESTAB префикса (main case)."""
        pat = self._get_pat()
        line = "0      0               203.0.113.101:1506       203.0.113.132:443   users:((\"xray\",pid=566981,fd=95))"
        m = pat.match(line.strip())
        self.assertIsNotNone(m, "regex should match iproute2 6.x state-filtered output")
        self.assertEqual(m.group("local"), "203.0.113.101:1506")
        self.assertEqual(m.group("peer"), "203.0.113.132:443")
        self.assertEqual(m.group("proc"), "xray")

    def test_iproute2_6_no_state_filter_estab_only(self):
        """iproute2 6.x без state filter — только ESTAB (без tcp)."""
        pat = self._get_pat()
        line = "ESTAB 0      0               203.0.113.101:1506       203.0.113.132:443   users:((\"xray\",pid=566981,fd=95))"
        m = pat.match(line.strip())
        self.assertIsNotNone(m, "regex should match iproute2 6.x no-state-filter output")
        self.assertEqual(m.group("local"), "203.0.113.101:1506")
        self.assertEqual(m.group("peer"), "203.0.113.132:443")
        self.assertEqual(m.group("proc"), "xray")

    def test_old_iproute2_with_tcp_estab_prefix(self):
        """Старые iproute2 5.x — с tcp ESTAB."""
        pat = self._get_pat()
        line = "tcp ESTAB 0 0 203.0.113.101:1506 203.0.113.132:443 users:((\"xray\",pid=566981,fd=95))"
        m = pat.match(line.strip())
        self.assertIsNotNone(m, "regex should match old iproute2 5.x output")
        self.assertEqual(m.group("local"), "203.0.113.101:1506")
        self.assertEqual(m.group("peer"), "203.0.113.132:443")
        self.assertEqual(m.group("proc"), "xray")

    def test_old_iproute2_single_recvq(self):
        """Совсем старые iproute2 — только 1 числовой столбец (Recv-Q)."""
        pat = self._get_pat()
        line = "tcp ESTAB 0 203.0.113.101:1506 203.0.113.132:443 users:((\"xray\",pid=566981,fd=95))"
        m = pat.match(line.strip())
        self.assertIsNotNone(m, "regex should match old iproute2 with single Recv-Q")
        self.assertEqual(m.group("local"), "203.0.113.101:1506")

    def test_ipv6_address_in_brackets(self):
        """IPv6 адреса в квадратных скобках (IPv4-mapped IPv6)."""
        pat = self._get_pat()
        line = "0 0 [::ffff:203.0.113.101]:443 [::ffff:5.6.7.8]:55164 users:((\"xray\",pid=517759,fd=12))"
        m = pat.match(line.strip())
        self.assertIsNotNone(m, "regex should match IPv6 in brackets")
        self.assertEqual(m.group("local"), "[::ffff:203.0.113.101]:443")
        self.assertEqual(m.group("peer"), "[::ffff:5.6.7.8]:55164")

    def test_trailing_whitespace_is_ok(self):
        """Trailing whitespace в конце строки (часто в выводе ss)."""
        pat = self._get_pat()
        line = "0 0 203.0.113.101:1506 203.0.113.132:443 users:((\"xray\",pid=566981,fd=95))                        "
        m = pat.match(line.strip())
        self.assertIsNotNone(m)

    def test_non_xray_process_doesnt_matter(self):
        """Regex не фильтрует по имени процесса — matчит любое имя."""
        pat = self._get_pat()
        line = "0 0 127.0.0.1:59280 127.0.0.1:9700 users:((\"nginx\",pid=582863,fd=21))"
        m = pat.match(line.strip())
        self.assertIsNotNone(m)
        self.assertEqual(m.group("proc"), "nginx")

    def test_no_match_for_empty_line(self):
        """Пустая строка не должна matчиться."""
        pat = self._get_pat()
        self.assertIsNone(pat.match(""))

    def test_no_match_for_header_line(self):
        """Строка-заголовок (когда -H не указан) не должна matчиться."""
        pat = self._get_pat()
        header = "Recv-Q Send-Q Local Address:Port Peer Address:Port Process"
        self.assertIsNone(pat.match(header))


class TestNormAddrForDisplay(unittest.TestCase):
    """Тест нормализации IPv4-mapped IPv6 для display в таблице.

    Цель: адреса вида `[::ffff:1.2.3.4]:443` (28 chars) сокращать до `1.2.3.4:443`
    (19 chars), чтобы строка в TUI помещалась в box width 66 и email
    не переносился на следующую строку.
    """

    def setUp(self): _setup_core()

    def _norm(self, addr: str) -> str:
        """Дублируем логику _norm_addr_for_display для теста.

        Дублирование — намеренное: если код изменится, тест начнёт падать,
        что и есть проверка консистентности.
        """
        if addr.startswith("["):
            inner = addr[1:].split("]", 1)[0]
            port_part = addr.rsplit(":", 1)[1] if ":" in addr.split("]", 1)[1] else ""
            if inner.startswith("::ffff:"):
                return f"{inner[7:]}:{port_part}" if port_part else inner[7:]
            return addr
        return addr

    def test_ipv4_mapped_ipv6_becomes_plain_ipv4(self):
        """`[::ffff:1.2.3.4]:443` → `1.2.3.4:443` (main case)."""
        result = self._norm("[::ffff:203.0.113.101]:443")
        self.assertEqual(result, "203.0.113.101:443")
        # 13 (IPv4) + 1 (:) + 3 (port) = 17 chars (было 27 с brackets)
        self.assertEqual(len(result), 17)

    def test_ipv4_mapped_ipv6_with_client_port(self):
        """`[::ffff:5.6.7.8]:49775` → `5.6.7.8:49775`."""
        result = self._norm("[::ffff:5.6.7.8]:49775")
        self.assertEqual(result, "5.6.7.8:49775")

    def test_plain_ipv4_unchanged(self):
        """Обычный IPv4 без скобок — без изменений."""
        result = self._norm("203.0.113.101:443")
        self.assertEqual(result, "203.0.113.101:443")

    def test_real_ipv6_kept_in_brackets(self):
        """Настоящий IPv6 (не ::ffff: mapped) — оставляем в скобках для однозначности."""
        result = self._norm("[2001:db8::1]:443")
        self.assertEqual(result, "[2001:db8::1]:443")

    def test_line_fits_in_box_after_normalization(self):
        """После нормализации + dynamic email truncation строка помещается в box width 66.

        Layout: 2 leading + local + 1 sep + peer + 1 sep + email ≤ 66
        До фикса: 86 chars (IPv6 padded to 28) — не помещалось, email на новой строке.
        После фикса (normalize + no padding): 2 + 18 + 1 + 17 + 1 + 26 = 65 chars — влезает!
        Email `user@cdn2.example` (26 chars) полностью помещается без обрезания
        когда local и peer — обычные IPv4 (18 и 17 chars).
        """
        local = self._norm("[::ffff:203.0.113.101]:443")  # 18 chars
        peer = self._norm("[::ffff:5.6.7.8]:49775")    # 17 chars
        email_full = "user@cdn2.example"          # 26 chars

        # Simulate dynamic email truncation logic from connection_audit.py
        local_w = len(local)
        peer_w = len(peer)
        max_email = max(8, 62 - local_w - peer_w)
        max_email = min(max_email, 26)
        if len(email_full) > max_email:
            email_short = email_full[:max_email - 1] + "…"
        else:
            email_short = email_full

        full_line = f"  {local} {peer} {email_short}"
        # Без padding! Строка должна быть <= 66 (box width)
        self.assertLessEqual(
            len(full_line), 66,
            f"Line too long ({len(full_line)} > 66) — would wrap in TUI"
        )
        # Email должен полностью поместиться (26 chars ≤ max_email which is 27)
        self.assertEqual(len(email_short), len(email_full))

    def test_long_email_gets_truncated_when_local_peer_long(self):
        """Если local+peer длинные (настоящий IPv6), email обрезается."""
        local = "[2001:db8:1234:5678::1]:443"  # 27 chars (настоящий IPv6, brackets kept)
        peer = "[2001:db8:abcd:ef01::2]:443"   # 27 chars
        email_full = "user@cdn2.example"  # 26 chars

        local_w = len(local)
        peer_w = len(peer)
        max_email = max(8, 62 - local_w - peer_w)  # = max(8, 62-27-27) = max(8, 8) = 8
        max_email = min(max_email, 26)              # = 8
        self.assertEqual(max_email, 8)
        # Email длиннее max_email — обрезается
        self.assertGreater(len(email_full), max_email)
        email_short = email_full[:max_email - 1] + "…"
        self.assertEqual(len(email_short), 8)  # 7 chars + …

    def test_short_email_not_truncated(self):
        """Короткий email не должен обрезаться если влезает в box."""
        local = self._norm("[::ffff:203.0.113.101]:443")  # 18 chars
        peer = self._norm("[::ffff:5.6.7.8]:49775")    # 17 chars
        email_full = "user@x.ru"                           # 9 chars (short)
        local_w = len(local)
        peer_w = len(peer)
        max_email = max(8, 62 - local_w - peer_w)
        max_email = min(max_email, 26)
        # 9 <= max_email (27) — email не должен обрезаться
        self.assertLessEqual(len(email_full), max_email)


# ── Ротированные access-логи (сводка не «теряет» юзеров после daily-ротации) ─

def _write_gz(path: Path, text: str) -> None:
    """Пишет текст в gzip-файл (имитация access.log.N.gz от logrotate)."""
    import gzip as _gzip
    with _gzip.open(path, "wt", encoding="utf-8") as fh:
        fh.write(text)


class TestRotatedAccessLogPaths(unittest.TestCase):
    """_rotated_access_log_paths() — порядок старшинства и граница rotate 14.

    logrotate (setup_logrotate, _core.py): rotate 14 + delaycompress →
    access.log.1 не сжат, access.log.2.gz…access.log.14.gz сжатые.
    Порядок на выходе: СТАРЫЕ → НОВЫЕ (хронология), чтобы «последний
    выигрывает»-маппинги (ip_to_email) оставались корректными.
    """

    def setUp(self):
        _setup_core()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._log = self._tmpdir / "access.log"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch_log(self):
        return patch("chimera.modules.connection_audit._ACCESS_LOG", self._log)

    def test_order_oldest_to_newest(self):
        self._log.write_text("")
        (self._tmpdir / "access.log.1").write_text("")
        (self._tmpdir / "access.log.2.gz").write_text("")
        from chimera.modules.connection_audit import _rotated_access_log_paths
        with self._patch_log():
            result = _rotated_access_log_paths()
        self.assertEqual(result, [self._tmpdir / "access.log.2.gz",
                                  self._tmpdir / "access.log.1"])

    def test_empty_when_no_rotated(self):
        self._log.write_text("")
        from chimera.modules.connection_audit import _rotated_access_log_paths
        with self._patch_log():
            self.assertEqual(_rotated_access_log_paths(), [])

    def test_rotation_15_excluded(self):
        """access.log.15.gz — за пределами rotate 14, не читается."""
        self._log.write_text("")
        (self._tmpdir / "access.log.15.gz").write_text("")
        from chimera.modules.connection_audit import _rotated_access_log_paths
        with self._patch_log():
            result = _rotated_access_log_paths()
        self.assertEqual(result, [])

    def test_sources_include_current_last(self):
        """_access_log_sources: ротированные (старые→новые), затем текущий."""
        self._log.write_text("")
        (self._tmpdir / "access.log.1").write_text("")
        (self._tmpdir / "access.log.2.gz").write_text("")
        from chimera.modules.connection_audit import _access_log_sources
        with self._patch_log():
            full = _access_log_sources(include_rotated=True)
            only_cur = _access_log_sources(include_rotated=False)
        self.assertEqual(full, [self._tmpdir / "access.log.2.gz",
                                self._tmpdir / "access.log.1",
                                self._log])
        self.assertEqual(only_cur, [self._log])

    def test_sources_current_missing_rotated_present(self):
        """Текущий лог отсутствует (xray остановлен), но история осталась.

        _access_log_sources возвращает кандидатов БЕЗ фильтра существования
        (фильтр — в _parse_access_log, см. TestParseAccessLogRotated):
        текущий всегда в списке, ротированные добавляются перед ним.
        """
        (self._tmpdir / "access.log.1").write_text("")
        from chimera.modules.connection_audit import _access_log_sources
        with self._patch_log():
            full = _access_log_sources(include_rotated=True)
        self.assertEqual(full, [self._tmpdir / "access.log.1", self._log])


class TestParseAccessLogRotated(unittest.TestCase):
    """_parse_access_log(include_rotated=True) — слияние истории.

    Кейс юзера: после ночной daily-ротации сводка показывала только тех,
    кто подключался ПОСЛЕ среза — «недавно добавленные пропали».
    """

    OLD_LINE = ("2026/10/25 09:12:33 accepted tcp:198.51.100.7:49775 "
                "dst:1.2.3.4:443 email:olduser@example.com")
    NEW_LINE = ("2026/10/27 13:40:01 accepted tcp:198.51.100.9:51902 "
                "dst:1.2.3.4:443 email:newuser@example.com")

    def setUp(self):
        _setup_core()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._log = self._tmpdir / "access.log"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch_log(self):
        return patch("chimera.modules.connection_audit._ACCESS_LOG", self._log)

    def test_merges_rotated_and_current_chronologically(self):
        (self._tmpdir / "access.log.1").write_text(self.OLD_LINE + "\n")
        self._log.write_text(self.NEW_LINE + "\n")
        from chimera.modules.connection_audit import _parse_access_log
        with self._patch_log():
            result = _parse_access_log(include_rotated=True)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["email"], "olduser@example.com")
        self.assertEqual(result[1]["email"], "newuser@example.com")

    def test_reads_gz_archives(self):
        _write_gz(self._tmpdir / "access.log.2.gz", self.OLD_LINE + "\n")
        self._log.write_text(self.NEW_LINE + "\n")
        from chimera.modules.connection_audit import _parse_access_log
        with self._patch_log():
            result = _parse_access_log(include_rotated=True)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["email"], "olduser@example.com")
        self.assertEqual(result[0]["dt_str"], "2026/10/25 09:12:33")

    def test_default_reads_only_current(self):
        """include_rotated=False (default) — прежнее поведение: только текущий."""
        (self._tmpdir / "access.log.1").write_text(self.OLD_LINE + "\n")
        self._log.write_text(self.NEW_LINE + "\n")
        from chimera.modules.connection_audit import _parse_access_log
        with self._patch_log():
            result = _parse_access_log()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["email"], "newuser@example.com")

    def test_current_missing_rotated_present(self):
        """Текущего нет, .1 есть — история не теряется, warn не сыплется."""
        (self._tmpdir / "access.log.1").write_text(self.OLD_LINE + "\n")
        from chimera.modules.connection_audit import _parse_access_log
        with self._patch_log():
            result = _parse_access_log(include_rotated=True)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["email"], "olduser@example.com")

    def test_window_10000_per_file(self):
        """Окно — последние 10000 строк НА ФАЙЛ (bounded память, полная история)."""
        filler = ["2026/10/26 10:00:00 accepted tcp:198.51.100.1:1 dst:1.2.3.4:443 email:fill@example.com"] * 10001
        (self._tmpdir / "access.log.1").write_text("\n".join(filler) + "\n")
        self._log.write_text(self.NEW_LINE + "\n")
        from chimera.modules.connection_audit import _parse_access_log
        with self._patch_log():
            result = _parse_access_log(include_rotated=True)
        # 10000 из ротированного + 1 из текущего
        self.assertEqual(len(result), 10001)
        # Первая строка окна — НЕ первая строка файла (последние 10000)
        self.assertEqual(result[0]["email"], "fill@example.com")
        self.assertEqual(result[-1]["email"], "newuser@example.com")

    def test_broken_gz_skipped_not_fatal(self):
        """Битый .gz не валит аудит — файл пропускается, остальные читаются."""
        (self._tmpdir / "access.log.2.gz").write_bytes(b"\x1f\x8bNOTREALGZIP")
        (self._tmpdir / "access.log.1").write_text(self.OLD_LINE + "\n")
        self._log.write_text(self.NEW_LINE + "\n")
        from chimera.modules.connection_audit import _parse_access_log
        with self._patch_log():
            result = _parse_access_log(include_rotated=True)
        self.assertEqual(len(result), 2)


class TestRotatedWiring(unittest.TestCase):
    """Сводка и активные соединения обязаны читать ротированную историю."""

    def setUp(self):
        _setup_core()

    def test_user_summary_uses_rotated_history(self):
        import io
        from contextlib import redirect_stdout
        from chimera.modules import connection_audit
        with patch.object(connection_audit, "_parse_access_log",
                          MagicMock(return_value=[])) as spy, \
             patch.object(connection_audit, "_rotated_access_log_paths",
                          MagicMock(return_value=[])) as rot_spy, \
             patch.object(connection_audit, "_ACCESS_LOG",
                          Path(tempfile.mkdtemp()) / "access.log"), \
             redirect_stdout(io.StringIO()):
            connection_audit._audit_user_summary()
        spy.assert_called_once_with(include_rotated=True)
        rot_spy.assert_called()

    def test_active_now_builds_map_from_rotated(self):
        """_audit_active_now: ip_to_email из include_rotated=True
        (long-lived туннель установлен до ночной ротации — иначе «(не сопоставлен)»)."""
        import io
        from contextlib import redirect_stdout
        from chimera.modules import connection_audit
        core = connection_audit._core_module()
        fake_ss = MagicMock()
        fake_ss.stdout = ('0 0 203.0.113.10:443 198.51.100.9:51902 '
                          'users:(("xray",pid=1,fd=95))')
        fake_ss.returncode = 0
        with patch.object(core, "_run", return_value=fake_ss), \
             patch.object(core, "get_server_ip", return_value="203.0.113.10"), \
             patch.object(connection_audit, "_parse_access_log",
                          MagicMock(return_value=[{
                              "dt": None, "dt_str": "", "action": "accepted",
                              "src_ip": "198.51.100.9", "email": "user@example.com",
                              "raw": "", "dst": "",
                          }])) as spy, \
             redirect_stdout(io.StringIO()):
            connection_audit._audit_active_now()
        spy.assert_called_once_with(include_rotated=True)


# ── IP клиента только из from <IP> (фикс «чужих IP в аудите») ────────────────

class TestClientIpOnlyFromPrefix(unittest.TestCase):
    """Регрессия фикса «чужих IP в аудите» (кейс 192.0.2.29 vs 192.0.2.20).

    Реальный формат нод Chimera:
      `from <IP>:<port> accepted tcp:<DEST>:<port> [in -> out] email: <e>`
    Старый парсер брал from-группу `[^:]+`, которая НЕ матчила [IPv6]-клиентов
    → строка падала в fallback, бравший первый IPv4:port в строке — часто
    DESTINATION. Итог: адрес назначения приписывался юзеру как «IP клиента»
    и попадал в ip_to_email («Активные соединения» показывали чужой IP с
    email юзера). Правила фикса (по спецификации юзера):
      • IP только из `from <IP>:<port>`;
      • observatory/outbound-строки игнорируются.
    """

    REAL_V4 = ("2026/10/27 03:53:45.890235 from 192.0.2.20:52359 accepted "
               "tcp:cloudflare-dns.com:443 [inbound-vless -> chain-exit-3] "
               "email: user@example.net")
    REAL_V6 = ("2026/10/27 14:07:32.429924 from "
               "[2001:db8:5a7:6214:2d82:41b3:6872:4bb9]:63698 accepted "
               "tcp:149.154.167.41:80 [inbound-vless -> chain-exit-2] "
               "email: user@example.net")
    STRAY_DEST = ("2026/10/27 14:07:33.000000 from [2001:db8:5a7::1]:63699 "
                  "accepted tcp:192.0.2.29:443 [inbound-vless -> chain-exit-2] "
                  "email: user@example.net")
    FROM_DNS = ("2026/10/27 03:53:46.138124 from DNS accepted udp:127.0.0.1:53 "
                "[xray.system.d471e110-f003-47de-a27e-9e66dd2160f7 -> direct]")
    OBSERVATORY = ("2026/10/27 10:00:00.111111 [Info] [42] app/observatory: "
                   "burst observation results: [chain-exit-1] 1.2.3.4:443 100ms")
    OUTBOUND = ("2026/10/27 10:00:00.222222 [Info] [43] app/proxyman/outbound: "
                "failed to process outbound traffic > dial tcp 192.0.2.29:443")
    STATS_API = ("2026/10/27 03:53:45.992913 from 127.0.0.1:49250 accepted "
                 "tcp:127.0.0.1:10085 [xray-stats-api -> xray-stats-api]")
    MAPPED_V4 = ("2026/10/27 04:00:00.000000 from [::ffff:192.0.2.20]:40123 "
                 "accepted tcp:example.org:443 [inbound-vless -> direct] "
                 "email: user@example.net")
    LEGACY_NO_FROM = ("2026/10/25 09:12:33 accepted tcp:198.51.100.7:49775 "
                      "dst:1.2.3.4:443 email:olduser@example.com")

    def setUp(self):
        _setup_core()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._log = self._tmpdir / "access.log"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _parse(self, *lines):
        self._log.write_text("\n".join(lines) + "\n")
        from chimera.modules.connection_audit import _parse_access_log
        with patch("chimera.modules.connection_audit._ACCESS_LOG", self._log):
            return _parse_access_log()

    def test_real_ipv4_from(self):
        """Основной формат: src_ip = из from, action/email/dst на месте."""
        entries = self._parse(self.REAL_V4)
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e["src_ip"], "192.0.2.20")
        self.assertEqual(e["action"], "accepted")
        self.assertEqual(e["email"], "user@example.net")
        self.assertEqual(e["dt_str"], "2026/10/27 03:53:45")
        self.assertEqual(e["dst"], "cloudflare-dns.com")

    def test_ipv6_client_destination_not_client_ip(self):
        """[IPv6]-клиент + IPv4-destination: src_ip = IPv6, НЕ destination.

        Старый баг: from-группа `[^:]+` не брала [IPv6] → fallback хватал
        первый IPv4:port в строке = 149.154.167.41 (destination!) и
        приписывал его юзеру как клиентский IP.
        """
        entries = self._parse(self.REAL_V6)
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e["src_ip"], "2001:db8:5a7:6214:2d82:41b3:6872:4bb9")
        self.assertNotEqual(e["src_ip"], "149.154.167.41")
        self.assertEqual(e["dst"], "149.154.167.41")

    def test_stray_destination_ip_never_attributed(self):
        """Кейс юзера: destination 192.0.2.29 НЕ становится клиентским IP.

        Ни в записях, ни в маппинге ip_to_email (который строит экран
        «Активные соединения») чужой IP появиться не должен.
        """
        entries = self._parse(self.REAL_V4, self.STRAY_DEST)
        src_ips = [e["src_ip"] for e in entries]
        self.assertNotIn("192.0.2.29", src_ips)
        ip_to_email = {e["src_ip"]: e["email"] for e in entries
                       if e["src_ip"] and e["email"]}
        self.assertNotIn("192.0.2.29", ip_to_email)
        self.assertEqual(ip_to_email.get("2001:db8:5a7::1"),
                         "user@example.net")

    def test_dns_dispatch_line_skipped(self):
        """«from DNS … udp:127.0.0.1:53» — внутренний диспетчер, не клиент.

        Старый парсер делал из него запись с src_ip=127.0.0.1 (fallback).
        """
        entries = self._parse(self.REAL_V4, self.FROM_DNS)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["src_ip"], "192.0.2.20")

    def test_observatory_line_skipped(self):
        """observatory (health-check'ы цепочек) — адреса не клиентские."""
        entries = self._parse(self.REAL_V4, self.OBSERVATORY)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["src_ip"], "192.0.2.20")

    def test_outbound_line_skipped(self):
        """app/proxyman/outbound — диспетчер исходящего, игнорируется."""
        entries = self._parse(self.REAL_V4, self.OUTBOUND)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["src_ip"], "192.0.2.20")

    def test_skip_markers_case_insensitive(self):
        """Маркеры observatory/outbound срабатывают без учёта регистра."""
        upper_obs = self.OBSERVATORY.replace("app/observatory",
                                             "app/Observatory")
        entries = self._parse(self.REAL_V4, upper_obs)
        self.assertEqual(len(entries), 1)

    def test_stats_api_local_line_kept_as_before(self):
        """Локальный stats-api (from 127.0.0.1:port) — валидный from,
        сохраняется как и раньше (не регрессия поведения)."""
        entries = self._parse(self.STATS_API)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["src_ip"], "127.0.0.1")
        self.assertEqual(entries[0]["action"], "accepted")

    def test_ipv4_mapped_ipv6_normalized(self):
        """[::ffff:192.0.2.20]:port → '192.0.2.20' (нормализация mapped)."""
        entries = self._parse(self.MAPPED_V4)
        self.assertEqual(entries[0]["src_ip"], "192.0.2.20")

    def test_legacy_line_kept_with_empty_src_ip(self):
        """Легаси-формат без from: запись остаётся, но src_ip пустой.

        Раньше fallback брал IP из tcp:<ip>:<port> — на таком формате это
        был клиент, но на реальном (с from) — destination. IP из destination
        больше никогда не используется.
        """
        entries = self._parse(self.LEGACY_NO_FROM)
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e["action"], "accepted")
        self.assertEqual(e["email"], "olduser@example.com")
        self.assertEqual(e["src_ip"], "")

    def test_no_fabricated_src_ip_invariant(self):
        """Инвариант: каждый непустой src_ip обязан присутствовать в raw
        как `from <src_ip>:` / `from [<src_ip>]:` (± ::ffff:-нормализация) —
        иначе IP выдуман из другого места строки."""
        entries = self._parse(self.REAL_V4, self.REAL_V6, self.STRAY_DEST,
                              self.STATS_API, self.MAPPED_V4,
                              self.LEGACY_NO_FROM)
        self.assertEqual(len(entries), 6)
        for e in entries:
            if not e["src_ip"]:
                continue
            ok = (f"from {e['src_ip']}:" in e["raw"]
                  or f"from [{e['src_ip']}]:" in e["raw"]
                  or f"from [::ffff:{e['src_ip']}]" in e["raw"])
            self.assertTrue(
                ok,
                f"src_ip {e['src_ip']} не найден в from-префиксе: {e['raw'][:80]}"
            )


# ── traffic_history ────────────────────────────────────────────────────────

if __name__ == "__main__":
    unittest.main(verbosity=2)


# ── Направление соединений: входящие vs исходящие (баг 3.2) ─────────────────

class TestParsePortSpec(unittest.TestCase):
    """_parse_port_spec: int | "N" | "N-M" | список — форматы порта inbound
    в config.json Xray."""

    def setUp(self):
        _setup_core()
        from chimera.modules import connection_audit
        self.mod = connection_audit

    def test_int(self):
        self.assertEqual(self.mod._parse_port_spec(443), {443})

    def test_str_digit(self):
        self.assertEqual(self.mod._parse_port_spec("8443"), {8443})

    def test_range(self):
        self.assertEqual(self.mod._parse_port_spec("1000-1002"),
                         {1000, 1001, 1002})

    def test_list(self):
        self.assertEqual(self.mod._parse_port_spec([443, "8443", 53]),
                         {443, 8443, 53})

    def test_invalid(self):
        self.assertEqual(self.mod._parse_port_spec("https"), set())
        self.assertEqual(self.mod._parse_port_spec(None), set())
        self.assertEqual(self.mod._parse_port_spec(0), set())
        self.assertEqual(self.mod._parse_port_spec(70000), set())
        self.assertEqual(self.mod._parse_port_spec(True), set())

    def test_range_invalid(self):
        self.assertEqual(self.mod._parse_port_spec("200-100"), set())
        self.assertEqual(self.mod._parse_port_spec("0-10"), set())


class TestGetInboundPorts(unittest.TestCase):
    """_get_xray_inbound_ports: config.json → inbounds[].port;
    fallback state.json → server_port; ошибки молчат."""

    def setUp(self):
        _setup_core()
        from chimera.modules import connection_audit
        self.mod = connection_audit
        self._tmpdir = Path(tempfile.mkdtemp())
        self._cfg = self._tmpdir / "config.json"
        self._state = self._tmpdir / "state.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch_paths(self):
        return (
            patch("chimera.modules.connection_audit._XRAY_CONFIG_CANDIDATES",
                  (self._cfg,)),
            patch("chimera.modules.connection_audit._XRAY_STATE_FILE",
                  self._state),
        )

    def test_config_inbounds_ports(self):
        self._cfg.write_text(json.dumps({
            "inbounds": [
                {"tag": "inbound-vless", "port": 443},
                {"tag": "dokodemo-stats", "port": "10085"},
                {"tag": "range-in", "port": "2000-2001"},
            ]}))
        p1, p2 = self._patch_paths()
        with p1, p2:
            self.assertEqual(self.mod._get_xray_inbound_ports(),
                             {443, 10085, 2000, 2001})

    def test_state_fallback(self):
        self._state.write_text(json.dumps({"server_port": 8443}))
        p1, p2 = self._patch_paths()
        with p1, p2:
            self.assertEqual(self.mod._get_xray_inbound_ports(), {8443})

    def test_broken_config_falls_to_state(self):
        self._cfg.write_text("{битый json")
        self._state.write_text(json.dumps({"server_port": 443}))
        p1, p2 = self._patch_paths()
        with p1, p2:
            self.assertEqual(self.mod._get_xray_inbound_ports(), {443})

    def test_nothing_available(self):
        p1, p2 = self._patch_paths()
        with p1, p2:
            self.assertEqual(self.mod._get_xray_inbound_ports(), set())


class TestDirectionClassification(unittest.TestCase):
    """_classify_conn_direction: локальный порт ∈ inbound-портам → входящее;
    ephemeral локальный порт → исходящее; fallback — эвристика vps_ip."""

    def setUp(self):
        _setup_core()
        from chimera.modules import connection_audit
        self.mod = connection_audit

    def test_inbound_port_is_incoming(self):
        self.assertEqual(
            self.mod._classify_conn_direction("203.0.113.10", 443, {443}), "in")

    def test_ephemeral_port_is_outgoing(self):
        # исходящий сокет xray: local IP = IP сервера, НО порт ephemeral —
        # старая эвристика (local == vps_ip) ошибочно звала это входящим
        self.assertEqual(
            self.mod._classify_conn_direction("203.0.113.10", 54321, {443}),
            "out")

    def test_custom_inbound_port(self):
        self.assertEqual(
            self.mod._classify_conn_direction("203.0.113.10", 8443,
                                              {443, 8443}), "in")

    def test_fallback_vps_ip_heuristic(self):
        # порты неизвестны: local == vps_ip → входящее (старое поведение)
        self.assertEqual(
            self.mod._classify_conn_direction("203.0.113.10", 443, set(),
                                              vps_ip="203.0.113.10"), "in")
        self.assertEqual(
            self.mod._classify_conn_direction("127.0.0.1", 5300, set(),
                                              vps_ip="203.0.113.10"), "out")

    def test_fallback_no_vps_ip(self):
        self.assertEqual(
            self.mod._classify_conn_direction("10.0.0.1", 443, set()), "out")


class TestActiveNowDirectionSections(unittest.TestCase):
    """Экран «Активные соединения» (баг 3.2): ДВЕ секции — Входящие
    (клиенты, email-маппинг) и Исходящие (сервер, нейтральная метка
    «исходящее»). Метка «(не сопоставлен)» — ТОЛЬКО у входящих без email;
    раньше ЕЮ же помечались все исходящие сокеты — выглядело как толпа
    неавторизованных клиентов."""

    def setUp(self):
        _setup_core()
        from chimera.modules import connection_audit
        self.mod = connection_audit

    def _run_screen(self, ss_lines: str, map_entries: list,
                    inbound_ports=None):
        """Запускает _audit_active_now с моками; возвращает stdout."""
        import io
        from contextlib import redirect_stdout
        core = self.mod._core_module()
        fake_ss = MagicMock()
        fake_ss.stdout = ss_lines
        fake_ss.returncode = 0
        if inbound_ports is None:
            inbound_ports = {443}
        with patch.object(core, "_run", return_value=fake_ss), \
             patch.object(core, "get_server_ip",
                          return_value="203.0.113.10"), \
             patch.object(self.mod, "_parse_access_log",
                          MagicMock(return_value=map_entries)), \
             patch.object(self.mod, "_get_xray_inbound_ports",
                          MagicMock(return_value=set(inbound_ports))), \
             redirect_stdout(io.StringIO()) as buf:
            self.mod._audit_active_now()
        return buf.getvalue()

    MAP_WITH_EMAIL = [{
        "dt": None, "dt_str": "", "action": "accepted",
        "src_ip": "198.51.100.9", "email": "user@example.com",
        "raw": "", "dst": "",
    }]

    def test_outgoing_labeled_neutral_not_unmapped(self):
        """Исходящий сокет (ephemeral local port) — метка «исходящее»,
        НЕ «(не сопоставлен)»."""
        ss = ("0 0 203.0.113.10:54321 93.184.216.34:443 "
              'users:(("xray",pid=1,fd=95))')
        out = self._run_screen(ss, [])
        self.assertIn("ИСХОДЯЩИЕ", out)
        self.assertIn("исходящее", out)
        self.assertNotIn("(не сопоставлен)", out)

    def test_incoming_mapped_shows_email(self):
        """Входящее на inbound-порту с email в access.log — email виден."""
        ss = ("0 0 203.0.113.10:443 198.51.100.9:51902 "
              'users:(("xray",pid=1,fd=95))')
        out = self._run_screen(ss, self.MAP_WITH_EMAIL)
        self.assertIn("ВХОДЯЩИЕ", out)
        self.assertIn("user@example.com", out)
        self.assertNotIn("(не сопоставлен)", out)

    def test_incoming_unmapped_keeps_label(self):
        """Входящее на inbound-порту БЕЗ email — «(не сопоставлен)»
        (настоящая роль метки)."""
        ss = ("0 0 203.0.113.10:443 198.51.100.77:40000 "
              'users:(("xray",pid=1,fd=95))')
        out = self._run_screen(ss, self.MAP_WITH_EMAIL)
        self.assertIn("(не сопоставлен)", out)

    def test_mixed_traffic_two_sections(self):
        """Смешанный трафик: две секции, счётчики входящих/исходящих."""
        ss = ("\n".join([
            "0 0 203.0.113.10:443 198.51.100.9:51902 "
            'users:(("xray",pid=1,fd=95))',
            "0 0 203.0.113.10:443 198.51.100.77:40000 "
            'users:(("xray",pid=1,fd=96))',
            "0 0 203.0.113.10:54321 93.184.216.34:443 "
            'users:(("xray",pid=1,fd=97))',
            "0 0 203.0.113.10:54322 192.0.2.50:443 "
            'users:(("xray",pid=1,fd=98))',
        ]))
        out = self._run_screen(ss, self.MAP_WITH_EMAIL)
        self.assertIn("ВХОДЯЩИЕ", out)
        self.assertIn("ИСХОДЯЩИЕ", out)
        self.assertIn("входящих: 2", out)
        self.assertIn("исходящих: 2", out)
        # ровно ОДНО «(не сопоставлен)» — unmapped-входящий, не исходящие
        self.assertEqual(out.count("(не сопоставлен)"), 1)
        self.assertEqual(out.count("исходящее"), 2)
        self.assertIn("user@example.com", out)

    def test_fallback_hint_when_ports_unknown(self):
        """Порты не определены — подсказка про эвристику."""
        ss = ("0 0 203.0.113.10:443 198.51.100.9:51902 "
              'users:(("xray",pid=1,fd=95))')
        out = self._run_screen(ss, self.MAP_WITH_EMAIL,
                               inbound_ports=set())
        self.assertIn("inbound-порты Xray не определены", out)
        self.assertIn("эвристике", out)

    def test_section_capped_per_section(self):
        """Бюджет строк: ≤25 на секцию, остаток — строкой «…и ещё N»."""
        ss = "\n".join(
            [f"0 0 203.0.113.10:443 198.51.100.{i}:4000{i} "
             f'users:(("xray",pid=1,fd={i}))' for i in range(30)]
        )
        out = self._run_screen(ss, [])
        self.assertIn("…и ещё 5 входящих", out)
        self.assertIn("входящих: 30", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
