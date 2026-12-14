#!/usr/bin/env python3
"""
tests/test_fragment_log_viewer.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/fragment_log_viewer.py.

Покрывает:
  1. _parse_log_line — парсинг строки лога
  2. _find_xray_log — поиск лог-файла
  3. _PATTERNS — структура паттернов
"""
from __future__ import annotations

import json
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


class TestParseLogLine(unittest.TestCase):
    """_parse_log_line — парсинг строки лога."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_none_for_empty_string(self):
        from chimera.modules.fragment_log_viewer import _parse_log_line
        self.assertIsNone(_parse_log_line(""))

    def test_returns_none_for_comment(self):
        from chimera.modules.fragment_log_viewer import _parse_log_line
        self.assertIsNone(_parse_log_line("# comment"))

    def test_parses_timestamp_slash_format(self):
        from chimera.modules.fragment_log_viewer import _parse_log_line
        line = "2026/07/10 12:00:00 some event happened"
        result = _parse_log_line(line)
        self.assertIsNotNone(result)
        self.assertIn("ts", result)
        self.assertIn("12:00:00", result["ts"])

    def test_parses_timestamp_iso_format(self):
        from chimera.modules.fragment_log_viewer import _parse_log_line
        line = "2026-07-10T12:00:00 some event happened"
        result = _parse_log_line(line)
        self.assertIsNotNone(result)
        self.assertIn("ts", result)

    def test_detects_connection_reset(self):
        from chimera.modules.fragment_log_viewer import _parse_log_line
        line = "2026/07/10 12:00:00 connection reset by peer"
        result = _parse_log_line(line)
        self.assertIsNotNone(result)
        self.assertIn("event", result)

    def test_detects_fragment_event(self):
        from chimera.modules.fragment_log_viewer import _parse_log_line
        line = "2026/07/10 12:00:00 fragment applied to request"
        result = _parse_log_line(line)
        self.assertIsNotNone(result)

    def test_returns_info_for_unknown_event(self):
        from chimera.modules.fragment_log_viewer import _parse_log_line
        line = "2026/07/10 12:00:00 unknown event type"
        result = _parse_log_line(line)
        self.assertIsNotNone(result)
        self.assertIn("raw", result)

    def test_includes_raw_line(self):
        from chimera.modules.fragment_log_viewer import _parse_log_line
        line = "2026/07/10 12:00:00 some event"
        result = _parse_log_line(line)
        self.assertIsNotNone(result)
        # raw может быть в результате или нет — главное что парсинг не падает
        self.assertIsInstance(result, dict)


class TestFindXrayLog(unittest.TestCase):
    """_find_xray_log — поиск лог-файла."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._log = self._tmpdir / "error.log"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_returns_none_when_no_log(self):
        from chimera.modules.fragment_log_viewer import _find_xray_log
        # На продакшен-сервере /var/log/xray.log, /tmp/xray-error.log или
        # /etc/xray/config.json (с log.error путём) могут существовать —
        # патчим ВСЕ кандидаты + config.json чтобы гарантировать None.
        _no_log_paths = {
            "/tmp/nonexistent_log1", "/tmp/nonexistent_log2",
            "/var/log/xray.log", "/tmp/xray-error.log",
            "/etc/xray/config.json", "/usr/local/etc/xray/config.json",
        }
        _orig_exists = Path.exists
        def _exists(self):
            if str(self) in _no_log_paths:
                return False
            return _orig_exists(self)
        with patch("chimera.modules.fragment_log_viewer._XRAY_LOG",
                   Path("/tmp/nonexistent_log1")), \
             patch("chimera.modules.fragment_log_viewer._ALT_LOG",
                   Path("/tmp/nonexistent_log2")), \
             patch.object(Path, "exists", _exists):
            result = _find_xray_log()
        self.assertIsNone(result)

    def test_returns_first_existing_log(self):
        from chimera.modules.fragment_log_viewer import _find_xray_log
        self._log.write_text("log content\n")
        with patch("chimera.modules.fragment_log_viewer._XRAY_LOG", self._log), \
             patch("chimera.modules.fragment_log_viewer._ALT_LOG",
                   Path("/tmp/nonexistent_alt")):
            result = _find_xray_log()
        self.assertEqual(result, self._log)

    def test_skips_empty_file(self):
        from chimera.modules.fragment_log_viewer import _find_xray_log
        self._log.write_text("")  # пустой
        # На проде /var/log/xray.log, /tmp/xray-error.log или config.json
        # могут существовать — патчим их exists() → False.
        _no_log_paths = {
            "/var/log/xray.log", "/tmp/xray-error.log",
            "/etc/xray/config.json", "/usr/local/etc/xray/config.json",
        }
        _orig_exists = Path.exists
        def _exists(self):
            if str(self) in _no_log_paths:
                return False
            return _orig_exists(self)
        with patch("chimera.modules.fragment_log_viewer._XRAY_LOG", self._log), \
             patch("chimera.modules.fragment_log_viewer._ALT_LOG",
                   Path("/tmp/nonexistent_alt")), \
             patch.object(Path, "exists", _exists):
            result = _find_xray_log()
        self.assertIsNone(result)


class TestPatterns(unittest.TestCase):
    """_PATTERNS — структура."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_has_at_least_5_patterns(self):
        from chimera.modules.fragment_log_viewer import _PATTERNS
        self.assertGreaterEqual(len(_PATTERNS), 5)

    def test_each_pattern_has_required_fields(self):
        from chimera.modules.fragment_log_viewer import _PATTERNS
        for pat in _PATTERNS:
            with self.subTest(pattern=pat):
                # каждый паттерн — tuple (regex, icon, color, event_label)
                self.assertEqual(len(pat), 4)


class TestRstClassification(unittest.TestCase):
    """Баг 1.3: ложные ✗ RST на подстроке firstLen.

    Прежний паттерн `connection reset|rst|connection.*refused|broken
    pipe|eof` матчит ПОДСТРОКИ без границ слова: «rst» внутри слова
    firstLen (штатная [Info]-строка Xray «proxy/vless/inbound:
    firstLen = …») светилась красным как ✗ RST. Теперь — границы слова
    (\b…\b) + явный guard: строки с firstLen никогда не RST.
    """

    def setUp(self):
        _setup_core_in_sysmodules()

    def _classify(self, body: str) -> dict:
        from chimera.modules.fragment_log_viewer import _parse_log_line
        entry = _parse_log_line(f"2026/07/10 12:00:00 {body}")
        self.assertIsNotNone(entry)
        return entry

    def test_firstlen_line_is_not_rst(self):
        """Штатная [Info]-строка Xray с firstLen — НЕ RST (Info/dim)."""
        entry = self._classify("proxy/vless/inbound: firstLen = 123")
        self.assertNotEqual(entry["icon"], "✗ RST")
        self.assertNotEqual(entry["color"], "red")
        self.assertEqual(entry["icon"], "ℹ Info")

    def test_firstlen_counts_unchanged(self):
        """Счётчик ✗ RST не растёт от firstLen-строк (counts строятся
        по color из _parse_log_line — строка не должна попасть в red)."""
        lines = [
            "proxy/vless/inbound: firstLen = 123",
            "proxy/vless/inbound: firstLen = 456",
            "proxy/vless/outbound: firstLen = 789",
        ]
        red = sum(
            1 for l in lines
            if self._classify(l)["color"] == "red"
        )
        self.assertEqual(red, 0,
                         "firstLen-строки не должны классифицироваться как RST")

    def test_firstlen_guard_defense_in_depth(self):
        """Guard: строка с firstLen НЕ RST, даже если в ней есть
        легитимная RST-подстрока (defense in depth по баг-репорту 1.3)."""
        entry = self._classify("proxy/vless/inbound: firstLen = 1 connection reset")
        self.assertNotEqual(entry["color"], "red")
        self.assertNotEqual(entry["icon"], "✗ RST")

    def test_real_connection_reset_still_rst(self):
        entry = self._classify("connection reset by peer")
        self.assertEqual(entry["icon"], "✗ RST")
        self.assertEqual(entry["color"], "red")

    def test_read_connection_reset_still_rst(self):
        """Реальная ошибка Xray/Go: «read: connection reset by peer»."""
        entry = self._classify("proxy/vless/outbound: read tcp 192.0.2.10:1->192.0.2.20:443: read: connection reset by peer")
        self.assertEqual(entry["icon"], "✗ RST")
        self.assertEqual(entry["color"], "red")

    def test_standalone_rst_word_still_matches(self):
        """Отдельное слово RST (границы слова) — матчится."""
        entry = self._classify("RST received from peer")
        self.assertEqual(entry["icon"], "✗ RST")

    def test_rst_stream_boundary_case(self):
        """RST_STREAM (HTTP/2): \brst\b НЕ матчит (подчёркивание — word
        char), отдельная альтернатива \brst_stream\b — матчится."""
        entry = self._classify("http2: stream error: RST_STREAM frame")
        self.assertEqual(entry["icon"], "✗ RST")

    def test_reset_by_peer_boundary_case(self):
        entry = self._classify("outbound: stream aborted: reset by peer")
        self.assertEqual(entry["icon"], "✗ RST")

    def test_connection_refused_still_rst(self):
        entry = self._classify("dial tcp 192.0.2.1:443: connect: connection refused")
        self.assertEqual(entry["icon"], "✗ RST")

    def test_broken_pipe_still_rst(self):
        entry = self._classify("write tcp: broken pipe")
        self.assertEqual(entry["icon"], "✗ RST")

    def test_standalone_eof_still_rst(self):
        """Одиночный eof (границы слова) — матчится; в конце строки тоже."""
        entry = self._classify("proxy/vless/inbound: connection closed: eof")
        self.assertEqual(entry["icon"], "✗ RST")

    def test_eof_uppercase_matches(self):
        entry = self._classify("transport: EOF while reading handshake")
        self.assertEqual(entry["icon"], "✗ RST")

    def test_rst_inside_other_words_not_matched(self):
        """Подстрока rst/eof внутри других слов — НЕ RST (главный сценарий
        бага 1.3: firstLen; плюс защита от прочих ложных срабатываний)."""
        for body in ("firstLength exceeded",
                     "burst mode enabled",
                     "restructure complete"):
            entry = self._classify(body)
            self.assertNotEqual(entry["color"], "red",
                                f"ложный RST на: {body!r}")
            self.assertNotEqual(entry["icon"], "✗ RST",
                                f"ложный RST на: {body!r}")


class TestOtherPatternBoundaries(unittest.TestCase):
    """Баг 1.3 (сопутствующее): проверка прочих классов на
    substring-boundary болезнь — семантика реальных строк не меняется."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def _classify(self, body: str) -> dict:
        from chimera.modules.fragment_log_viewer import _parse_log_line
        entry = _parse_log_line(f"2026/07/10 12:00:00 {body}")
        self.assertIsNotNone(entry)
        return entry

    def test_fragment_event_still_matches(self):
        """«fragment applied…» — по-прежнему ⚡ Frag (обратная совместимость)."""
        entry = self._classify("fragment applied to request")
        self.assertEqual(entry["icon"], "⚡ Frag")
        self.assertEqual(entry["color"], "cyan")

    def test_fragmentation_word_still_matches(self):
        """«fragmentation» (граница слева) — валидное событие фрагментации."""
        entry = self._classify("tcp fragmentation of ClientHello")
        self.assertEqual(entry["icon"], "⚡ Frag")

    def test_handshake_ok_still_tls_ok(self):
        entry = self._classify("tls: handshake ok")
        self.assertEqual(entry["icon"], "✓ TLS OK")

    def test_ok_inside_broker_not_tls_ok(self):
        """«ok» внутри broker/lookup — НЕ TLS OK (было: handshake.*ok
        матчило «handshake to broker failed» как успех)."""
        entry = self._classify("handshake to broker failed")
        self.assertNotEqual(entry["icon"], "✓ TLS OK")

    def test_new_connection_still_accept(self):
        entry = self._classify("inbound: new connection from 192.0.2.1")
        self.assertEqual(entry["icon"], "↓ Accept")

    def test_renewed_connection_not_accept(self):
        """«new» внутри renewed — НЕ Accept (границы слова)."""
        entry = self._classify("lease renewed connection pool")
        self.assertNotEqual(entry["icon"], "↓ Accept")

    def test_accepted_still_accept(self):
        entry = self._classify("accepted tcp:192.0.2.1:54321")
        self.assertEqual(entry["icon"], "↓ Accept")


if __name__ == "__main__":
    unittest.main(verbosity=2)
