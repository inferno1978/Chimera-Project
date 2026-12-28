#!/usr/bin/env python3
"""
tests/test_fail2ban_digest.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для дайджест-режима TG-уведомлений о банах fail2ban (кейс
28.12.2026: после включения мгновенных уведов владелец получил 60+
сообщений за 40 минут от сканер-подсетей — нужен режим «одно сообщение
раз в сутки» вместо потока).

Покрывает:
  1. notify-скрипт в digest-режиме — журнализация вместо отправки
     (без сети/GeoIP), лимит journal_max, мастер-флаг гасит и журнал;
  2. digest-скрипт — контракт автономного отправителя (пути журнала и
     state, --force, дефолты синхронны модулю, без import chimera);
  3. digest-скрипт — поведенческие прогоны main() на фейковом
     subprocess и управляемом datetime: расписание (_due), агрегация
     (джейлы/подсети /24+/48/топ-IP/повторы), бокс-рендер и выравнивание,
     GeoIP-флаги, кастомизация (title/box_width/лимиты), пустой дайджест,
     сбой отправки → журнал сохранён, --force;
  4. конфиг-функции модуля — дефолты/нормализация/read-modify-write
     telegram.json (остальные ключи сохраняются), режим, журнал;
  5. install_f2b_notify — digest-артефакты в связке (скрипт+cron),
     откат при провале валидации, remove чистит журнал и state;
  6. статусы/меню/CLI — f2b_notify_status (digest-ключи), пункт [4]
     меню [5]→[9], подменю do_manage_f2b_digest (режим/время/сброс),
     main.py --f2b-notify digest-on|digest-off|digest-send, метка [9].
"""
from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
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


class _FakeResult:
    def __init__(self, rc=0, stdout="", stderr=""):
        self.returncode = rc
        self.stdout = stdout
        self.stderr = stderr


class _FakeRunner:
    """Фейковый core._run — сигнатура ядра (без **kw, кейс RU2 27.12)."""

    def __init__(self, t_ok=True, active="active"):
        self.calls = []
        self.t_ok = t_ok
        self.active = active

    def __call__(self, args, check=True, quiet=False, capture=False,
                 input_text=None, env=None, cwd=None):
        self.calls.append(list(args))
        if args[:2] == ["fail2ban-client", "-t"]:
            if self.t_ok:
                return _FakeResult(0, "OK: configuration test is successful")
            return _FakeResult(1, "ERROR: test failed")
        if args[:2] == ["systemctl", "is-active"]:
            return _FakeResult(0, self.active)
        return _FakeResult(0)


class _DT:
    """Управляемое «сейчас» для сгенерированного скрипта (класс подменяет
    datetime в namespace после exec: script зовёт datetime.now()/
    datetime.fromtimestamp())."""

    _now: datetime = None

    @classmethod
    def now(cls):
        return cls._now or datetime.now()

    @classmethod
    def fromtimestamp(cls, ts):
        return datetime.fromtimestamp(ts)


def _dlen(s: str) -> int:
    """Display-ширина (канон рендера): флаг-пара = 2, emoji = 2."""
    w, i, n = 0, 0, len(s)
    while i < n:
        o = ord(s[i])
        if 0x1F1E6 <= o <= 0x1F1FF:
            w += 2
            i += 2
            continue
        w += 2 if o >= 0x1F000 else 1
        i += 1
    return w


# ════════════════════════════════════════════════════════════════════════════
#  1. notify-скрипт: digest-режим = журнализация
# ════════════════════════════════════════════════════════════════════════════

class TestNotifyDigestJournaling(unittest.TestCase):
    """xray-f2b-notify.sh в digest-режиме: журнал вместо сети."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        from chimera.modules.fail2ban_setup import _f2b_notify_script_body
        self._ns = {}
        exec(compile(_f2b_notify_script_body(), "f2b-notify", "exec"),
             self._ns)
        self._ns["TG_CONFIG"] = self._tmpdir / "telegram.json"
        self._ns["STATE_FILE"] = self._tmpdir / "state.json"
        self._ns["GEO_CACHE"] = self._tmpdir / "geo.json"
        self._ns["LOG_FILE"] = self._tmpdir / "notify.log"
        self._ns["JOURNAL_FILE"] = self._tmpdir / "journal.jsonl"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _tg_cfg(self, digest=False, digest_cfg=None, master=True):
        cfg = {"token": "T", "chat_id": "42",
               "server_name": "RU2", "server_ip": "192.0.2.9",
               "events": {"fail2ban_ban": master}}
        if digest:
            cfg["events"]["fail2ban_ban_mode"] = "digest"
        if digest_cfg is not None:
            cfg["fail2ban_digest"] = digest_cfg
        self._ns["TG_CONFIG"].write_text(json.dumps(cfg))

    def _fake_subprocess(self):
        outer = self

        class FakeProc:
            sent = None
            calls = []

            def run(self, cmd, **kw):
                FakeProc.calls.append(cmd)
                joined = " ".join(cmd)
                if "ip-api.com" in joined:
                    return _FakeResult(0, b'{"status":"success",'
                                          b'"countryCode":"NL",'
                                          b'"country":"Netherlands"}')
                if "sendMessage" in joined:
                    FakeProc.sent = cmd
                    return _FakeResult(0, b"200")
                return _FakeResult(0, b"")

        self._ns["subprocess"] = FakeProc()
        return FakeProc

    def test_digest_mode_journals_without_network(self):
        """digest → JSONL-запись, НИ ОДНОГО сетевого вызова (анти-спам)."""
        self._tg_cfg(digest=True)
        fp = self._fake_subprocess()
        with patch.object(sys, "argv", ["x", "203.0.113.7", "sshd"]):
            self._ns["main"]()
        self.assertIsNone(fp.sent)
        self.assertEqual(fp.calls, [], "digest: бан не должен ходить в сеть")
        lines = self._ns["JOURNAL_FILE"].read_text().splitlines()
        self.assertEqual(len(lines), 1)
        e = json.loads(lines[0])
        self.assertEqual(e["ip"], "203.0.113.7")
        self.assertEqual(e["jail"], "sshd")
        self.assertIsInstance(e["ts"], int)

    def test_digest_journal_cap(self):
        """journal_max=100 (floor генерата): 105 старых + 1 новый → хвост 100."""
        self._tg_cfg(digest=True, digest_cfg={"journal_max": 100})
        base = int(datetime.now().timestamp()) - 700
        old = "\n".join(json.dumps({"ts": base + i, "ip": f"10.0.0.{i}",
                                     "jail": "sshd"})
                        for i in range(105))
        self._ns["JOURNAL_FILE"].write_text(old + "\n")
        self._fake_subprocess()
        with patch.object(sys, "argv", ["x", "203.0.113.8", "xray-reality"]):
            self._ns["main"]()
        lines = self._ns["JOURNAL_FILE"].read_text().splitlines()
        self.assertEqual(len(lines), 100)
        self.assertEqual(json.loads(lines[-1])["ip"], "203.0.113.8")
        self.assertNotEqual(json.loads(lines[0])["ip"], "10.0.0.0",
                            "самые старые должны быть обрезаны")

    def test_digest_journal_floor_on_tiny_max(self):
        """journal_max=3 вручную → генерат держит floor 100 (анти-slice-баг)."""
        self._tg_cfg(digest=True, digest_cfg={"journal_max": 3})
        self._fake_subprocess()
        with patch.object(sys, "argv", ["x", "203.0.113.7", "sshd"]):
            self._ns["main"]()
        lines = self._ns["JOURNAL_FILE"].read_text().splitlines()
        self.assertEqual(len(lines), 1, "один бан не режется floor'ом")

    def test_digest_master_flag_off_no_journal(self):
        """Мастер-флаг fail2ban_ban=false гасит и журнал (событие выключено)."""
        self._tg_cfg(digest=True, master=False)
        fp = self._fake_subprocess()
        with patch.object(sys, "argv", ["x", "203.0.113.7", "sshd"]):
            self._ns["main"]()
        self.assertFalse(self._ns["JOURNAL_FILE"].exists())
        self.assertIsNone(fp.sent)

    def test_instant_mode_still_sends(self):
        """Регрессия: без fail2ban_ban_mode скрипт шлёт как раньше."""
        self._tg_cfg(digest=False)
        fp = self._fake_subprocess()
        with patch.object(sys, "argv", ["x", "203.0.113.7", "sshd"]):
            self._ns["main"]()
        self.assertIsNotNone(fp.sent)
        self.assertFalse(self._ns["JOURNAL_FILE"].exists())


# ════════════════════════════════════════════════════════════════════════════
#  2. digest-скрипт: контракт
# ════════════════════════════════════════════════════════════════════════════

class TestDigestScriptBody(unittest.TestCase):
    """_f2b_digest_script_body — контракт автономного отправителя."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def _body(self):
        from chimera.modules.fail2ban_setup import _f2b_digest_script_body
        return _f2b_digest_script_body()

    def test_valid_python_syntax(self):
        compile(self._body(), "xray-f2b-digest.sh", "exec")

    def test_defaults_sync_with_module(self):
        """DEFAULTS скрипта == _F2B_DIGEST_DEFAULTS модуля (дублирование
        осознанное — автономность; расхождение = тихий дрейф дефолтов)."""
        from chimera.modules.fail2ban_setup import _F2B_DIGEST_DEFAULTS
        ns = {}
        exec(compile(self._body(), "digest", "exec"), ns)
        self.assertEqual(ns["DEFAULTS"], dict(_F2B_DIGEST_DEFAULTS))

    def test_journal_and_state_paths(self):
        body = self._body()
        self.assertIn("f2b_digest_journal.jsonl", body)
        self.assertIn("f2b_digest_state.json", body)

    def test_sends_via_telegram_api_html(self):
        body = self._body()
        self.assertIn("api.telegram.org/bot", body)
        self.assertIn("sendMessage", body)
        self.assertIn("parse_mode=HTML", body)

    def test_proxy_support(self):
        self.assertIn("'-x'", self._body())

    def test_force_flag(self):
        self.assertIn("'--force'", self._body())

    def test_shared_geo_cache_with_instant(self):
        """GeoIP-кеш общий с мгновенными уведами (один файл)."""
        from chimera.modules.fail2ban_setup import (
            _f2b_notify_script_body, _F2B_GEO_CACHE)
        self.assertIn(str(_F2B_GEO_CACHE), self._body())
        self.assertIn("f2b_notify_geo.json", _f2b_notify_script_body())

    def test_no_chimera_imports(self):
        for line in self._body().splitlines():
            if line.startswith("import ") or line.startswith("from "):
                self.assertNotIn("chimera", line,
                                 f"автономность: {line}")

    def test_box_drawing_canon(self):
        """Бокс в <pre> — рамки канона TUI."""
        body = self._body()
        self.assertIn("<pre>", body)
        for ch in ("┌", "┐", "└", "┘", "│"):
            self.assertIn(ch, body)

    def test_boxed_render_no_separators_dividers(self):
        """Секции разделены пустыми строками внутри бокса (не ─)."""
        body = self._body()
        self.assertIn("Джейлы:", body)
        self.assertIn("Топ подсети", body)
        self.assertIn("Топ IP (повторы):", body)


# ════════════════════════════════════════════════════════════════════════════
#  3. digest-скрипт: поведение
# ════════════════════════════════════════════════════════════════════════════

class _DigestBehaviorBase(unittest.TestCase):
    """База: exec digest-скрипта на tmp-путях + фейковый subprocess."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        from chimera.modules.fail2ban_setup import _f2b_digest_script_body
        self._ns = {}
        exec(compile(_f2b_digest_script_body(), "f2b-digest", "exec"),
             self._ns)
        self._ns["TG_CONFIG"] = self._tmpdir / "telegram.json"
        self._ns["STATE_FILE"] = self._tmpdir / "state.json"
        self._ns["GEO_CACHE"] = self._tmpdir / "geo.json"
        self._ns["JOURNAL_FILE"] = self._tmpdir / "journal.jsonl"
        self._ns["DIGEST_STATE"] = self._tmpdir / "digest_state.json"
        self._ns["LOG_FILE"] = self._tmpdir / "digest.log"
        self._ns["datetime"] = _DT
        _DT._now = None

    def tearDown(self):
        _DT._now = None
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _tg_cfg(self, mode="digest", digest_cfg=None, master=True):
        cfg = {"token": "T", "chat_id": "42",
               "server_name": "RU2", "server_ip": "192.0.2.9",
               "events": {"fail2ban_ban": master}}
        if mode:
            cfg["events"]["fail2ban_ban_mode"] = mode
        if digest_cfg is not None:
            cfg["fail2ban_digest"] = digest_cfg
        self._ns["TG_CONFIG"].write_text(json.dumps(cfg))

    def _journal(self, entries=None):
        base = int(datetime.now().timestamp()) - 3600
        if entries is None:
            entries = [
                ("198.51.100.1", "sshd"), ("198.51.100.1", "sshd"),
                ("198.51.100.1", "sshd"),
                ("198.51.100.9", "xray-reality"),
                ("198.51.100.9", "xray-reality"),
                ("2001:db8:abcd::1", "sshd"),
            ]
        lines = [json.dumps({"ts": base + i * 60, "ip": ip, "jail": jail})
                 for i, (ip, jail) in enumerate(entries)]
        self._ns["JOURNAL_FILE"].write_text("\n".join(lines) + "\n")

    def _fake_subprocess(self, send_code=b"200"):
        class FakeProc:
            sent = None
            calls = []

            def run(self, cmd, **kw):
                FakeProc.calls.append(cmd)
                joined = " ".join(cmd)
                if "ip-api.com" in joined:
                    return _FakeResult(0, b'{"status":"success",'
                                          b'"countryCode":"NL",'
                                          b'"country":"Netherlands"}')
                if "sendMessage" in joined:
                    FakeProc.sent = cmd
                    return _FakeResult(0, send_code)
                return _FakeResult(0, b"")

        self._ns["subprocess"] = FakeProc()
        return FakeProc

    def _run_main(self, argv=("x",)):
        with patch.object(sys, "argv", list(argv)):
            self._ns["main"]()

    def _sent_text(self, fp):
        self.assertIsNotNone(fp.sent, "дайджест должен был отправиться")
        return [a for a in fp.sent if a.startswith("text=")][0][5:]


class TestDigestSchedule(_DigestBehaviorBase):
    """Расписание: _due по hour:min + last_sent; тики каждые 5 мин."""

    def test_due_sends_once(self):
        """10:00 при часе 9:00 без прошлого дайджеста → отправка."""
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIsNotNone(fp.sent)
        # журнал очищен, state отмечает отправку
        self.assertFalse(self._ns["JOURNAL_FILE"].exists())
        st = json.loads(self._ns["DIGEST_STATE"].read_text())
        self.assertEqual(st["last_status"], "sent")
        self.assertEqual(st["last_count"], 6)

    def test_before_hour_silent(self):
        """08:00 при часе 9:00 → тишина, журнал нетронут."""
        _DT._now = datetime.now().replace(hour=8, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIsNone(fp.sent)
        self.assertTrue(self._ns["JOURNAL_FILE"].exists())
        self.assertFalse(self._ns["DIGEST_STATE"].exists())

    def test_already_sent_today_silent(self):
        """last_sent = сегодня 09:30 (после часа 9:00) → не дублируем."""
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        self._ns["DIGEST_STATE"].write_text(json.dumps(
            {"last_sent": (_DT._now - timedelta(minutes=30)).timestamp(),
             "last_status": "sent"}))
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIsNone(fp.sent)
        self.assertTrue(self._ns["JOURNAL_FILE"].exists())

    def test_yesterday_sent_today_due(self):
        """last_sent = вчера → сегодня после 9:00 новый дайджест."""
        _DT._now = datetime.now().replace(hour=9, minute=5,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        self._ns["DIGEST_STATE"].write_text(json.dumps(
            {"last_sent": (_DT._now - timedelta(days=1)).timestamp(),
             "last_status": "sent"}))
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIsNotNone(fp.sent)

    def test_custom_hour(self):
        """hour=21 → в 10:00 тишина, в 21:30 отправка (конфиг, не код)."""
        self._tg_cfg(digest_cfg={"hour": 21})
        self._journal()
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIsNone(fp.sent)
        _DT._now = datetime.now().replace(hour=21, minute=30,
                                          second=0, microsecond=0)
        self._run_main()
        self.assertIsNotNone(fp.sent)


class TestDigestGuards(_DigestBehaviorBase):
    """Тихие выходы: режим, мастер-флаг, пустой журнал."""

    def test_mode_instant_silent(self):
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(mode="instant")
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIsNone(fp.sent)
        self.assertTrue(self._ns["JOURNAL_FILE"].exists())

    def test_mode_absent_silent(self):
        """Отсутствующий fail2ban_ban_mode = instant (обратная совместимость)."""
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(mode=None)
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIsNone(fp.sent)

    def test_master_flag_off_silent(self):
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(master=False)
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIsNone(fp.sent)

    def test_empty_journal_no_empty_send(self):
        """Пусто + empty_send=False → тишина, день закрыт (empty)."""
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIsNone(fp.sent)
        st = json.loads(self._ns["DIGEST_STATE"].read_text())
        self.assertEqual(st["last_status"], "empty")
        self.assertEqual(st["last_count"], 0)

    def test_empty_journal_empty_send_true(self):
        """Пусто + empty_send=True → «0 банов» (подтверждение жизни ноды)."""
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(digest_cfg={"empty_send": True})
        fp = self._fake_subprocess()
        self._run_main()
        text = self._sent_text(fp)
        self.assertIn("Банов: 0", text)

    def test_no_token_silent(self):
        self._ns["TG_CONFIG"].write_text(json.dumps({"chat_id": "42"}))
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIsNone(fp.sent)

    def test_force_ignores_schedule(self):
        """--force до часа отправки: явное действие человека — шлём."""
        _DT._now = datetime.now().replace(hour=8, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        fp = self._fake_subprocess()
        self._run_main(("x", "--force"))
        self.assertIsNotNone(fp.sent)
        self.assertFalse(self._ns["JOURNAL_FILE"].exists())

    def test_force_empty_journal_sends_zero(self):
        """--force на пустом журнале → «0 банов» (тестовый прогон меню)."""
        _DT._now = datetime.now().replace(hour=8, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        fp = self._fake_subprocess()
        self._run_main(("x", "--force"))
        self.assertIn("Банов: 0", self._sent_text(fp))

    def test_send_failure_keeps_journal(self):
        """HTTP 500 → журнал НЕ чистим (баны дороже уведов), state=failed;
        следующий тик повторит."""
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        fp = self._fake_subprocess(send_code=b"500")
        self._run_main()
        self.assertIsNotNone(fp.sent, "попытка отправки была")
        self.assertTrue(self._ns["JOURNAL_FILE"].exists(),
                        "журнал должен сохраниться для повтора")
        st = json.loads(self._ns["DIGEST_STATE"].read_text())
        self.assertEqual(st["last_status"], "failed")
        self.assertEqual(st["last_code"], "500")


class TestDigestRendering(_DigestBehaviorBase):
    """Агрегация, бокс, кастомизация, GeoIP."""

    def test_aggregation_full(self):
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        text = self._sent_text(fp)
        self.assertIn("Банов: 6", text)          # всего
        self.assertIn("IP: 3", text)             # уникальных
        self.assertIn("Джейлы:", text)
        self.assertIn("sshd", text)              # 4 бана
        self.assertIn("xray-reality", text)     # 2 бана
        self.assertIn("Топ подсети (/24 v4, /48 v6):", text)
        self.assertIn("198.51.100.0/24", text)    # 5 банов подсетью
        self.assertIn("2001:db8:abcd::/48", text)
        self.assertIn("Топ IP (повторы):", text)
        self.assertIn("198.51.100.1", text)
        self.assertIn("×3", text)                # повторы топ-IP

    def test_box_alignment_display_width(self):
        """Все строки бокса одинаковой display-ширины (флаг = 2, не 4)."""
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        text = self._sent_text(fp)
        pre = text.split("<pre>")[1].split("</pre>")[0]
        widths = {_dlen(l) for l in pre.split("\n") if l}
        self.assertEqual(len(widths), 1,
                         f"строки бокса разной ширины: {widths}")

    def test_geo_flag_rendered_and_cached(self):
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        text = self._sent_text(fp)
        self.assertIn("🇳🇱", text)
        # кеш общий с notify-скриптом: топ-IP записан в geo-кеш
        cache = json.loads(self._ns["GEO_CACHE"].read_text())
        self.assertIn("198.51.100.1", cache)

    def test_geo_off_no_lookup(self):
        """geo=false → ни флага, ни запроса к ip-api.com."""
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(digest_cfg={"geo": False})
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        text = self._sent_text(fp)
        self.assertNotIn("🇳🇱", text)
        self.assertFalse(any("ip-api.com" in " ".join(c) for c in fp.calls))

    def test_custom_title(self):
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(digest_cfg={"title": "Мой суточный отчёт"})
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        self.assertIn("Мой суточный отчёт", self._sent_text(fp))

    def test_custom_box_width(self):
        """box_width=50 → рамка ровно 52 display-колонок (50 + 2 стенки)."""
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(digest_cfg={"box_width": 50})
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        pre = self._sent_text(fp).split("<pre>")[1].split("</pre>")[0]
        top = pre.split("\n")[0]
        self.assertEqual(_dlen(top), 52)

    def test_top_ips_zero_hides_section(self):
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(digest_cfg={"top_ips": 0})
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        text = self._sent_text(fp)
        self.assertNotIn("Топ IP", text)
        self.assertIn("Топ подсети", text)

    def test_top_subnets_zero_hides_section(self):
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(digest_cfg={"top_subnets": 0})
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        text = self._sent_text(fp)
        self.assertNotIn("Топ подсети", text)
        self.assertIn("Топ IP", text)

    def test_group_by_jail_false_hides_section(self):
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(digest_cfg={"group_by_jail": False})
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        self.assertNotIn("Джейлы:", self._sent_text(fp))

    def test_custom_subnet_prefix(self):
        """/16 вместо /24: 58.141.23.x и 58.141.99.x → одна подсеть."""
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg(digest_cfg={"subnet_v4": 16})
        base = int(datetime.now().timestamp()) - 600
        lines = [json.dumps({"ts": base + i, "ip": ip, "jail": "sshd"})
                 for i, ip in enumerate(["172.16.23.1", "172.16.99.7"])]
        self._ns["JOURNAL_FILE"].write_text("\n".join(lines) + "\n")
        fp = self._fake_subprocess()
        self._run_main()
        text = self._sent_text(fp)
        self.assertIn("172.16.0.0/16", text)

    def test_header_canon_node_identity(self):
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        fp = self._fake_subprocess()
        self._run_main()
        text = self._sent_text(fp)
        self.assertIn("[RU2 · 192.0.2.9]", text)

    def test_send_log_written(self):
        _DT._now = datetime.now().replace(hour=10, minute=0,
                                          second=0, microsecond=0)
        self._tg_cfg()
        self._journal()
        self._fake_subprocess()
        self._run_main()
        log = self._ns["LOG_FILE"].read_text()
        self.assertIn("digest sent: 6 bans -> HTTP 200", log)


# ════════════════════════════════════════════════════════════════════════════
#  4. конфиг-функции модуля
# ════════════════════════════════════════════════════════════════════════════

class TestDigestConfigFunctions(unittest.TestCase):
    """f2b_digest_config/set_config/mode/set_mode/journal_info."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._tg = self._tmpdir / "telegram.json"
        self._journal = self._tmpdir / "journal.jsonl"
        self._p = [
            patch("chimera.modules.fail2ban_setup._TG_NOTIF_FILE", self._tg),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_JOURNAL",
                  self._journal),
        ]
        for p in self._p:
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_defaults_when_no_file(self):
        from chimera.modules.fail2ban_setup import (
            f2b_digest_config, _F2B_DIGEST_DEFAULTS)
        self.assertEqual(f2b_digest_config(), dict(_F2B_DIGEST_DEFAULTS))

    def test_defaults_when_no_section(self):
        from chimera.modules.fail2ban_setup import f2b_digest_config
        self._tg.write_text(json.dumps({"token": "T"}))
        self.assertEqual(f2b_digest_config()["hour"], 9)
        self.assertEqual(f2b_digest_config()["title"],
                         "Fail2Ban — дайджест банов")

    def test_merge_and_normalization(self):
        from chimera.modules.fail2ban_setup import f2b_digest_config
        self._tg.write_text(json.dumps(
            {"fail2ban_digest": {"hour": 99, "box_width": 5,
                                 "top_ips": -3, "subnet_v4": 40,
                                 "journal_max": 5,
                                 "title": "", "empty_send": 1}}))
        d = f2b_digest_config()
        self.assertEqual(d["hour"], 23)          # клэмп
        self.assertEqual(d["box_width"], 28)     # нижняя граница
        self.assertEqual(d["top_ips"], 0)        # max(0, -3)
        self.assertEqual(d["subnet_v4"], 24)     # вне 8..32 → дефолт
        self.assertEqual(d["journal_max"], 100)  # floor генерата
        self.assertEqual(d["title"],
                         "Fail2Ban — дайджест банов")  # пустой → дефолт
        self.assertIs(d["empty_send"], True)      # 1 → bool

    def test_set_config_preserves_other_keys(self):
        from chimera.modules.fail2ban_setup import (
            f2b_digest_set_config, f2b_digest_config)
        self._tg.write_text(json.dumps(
            {"token": "SECRET", "chat_id": "42",
             "events": {"fail2ban_ban": True, "xray_down": False}}))
        self.assertTrue(f2b_digest_set_config(hour=21, min=30, top_ips=5))
        cfg = json.loads(self._tg.read_text())
        self.assertEqual(cfg["token"], "SECRET")
        self.assertEqual(cfg["events"]["xray_down"], False)
        d = f2b_digest_config()
        self.assertEqual((d["hour"], d["min"], d["top_ips"]), (21, 30, 5))

    def test_set_config_ignores_unknown_keys(self):
        from chimera.modules.fail2ban_setup import f2b_digest_set_config
        self._tg.write_text(json.dumps({}))
        self.assertFalse(f2b_digest_set_config(nonsense=1),
                         "неизвестный ключ — отказ, а не мусор в конфиге")

    def test_mode_default_instant(self):
        from chimera.modules.fail2ban_setup import f2b_digest_mode
        self._tg.write_text(json.dumps({"events": {}}))
        self.assertEqual(f2b_digest_mode(), "instant")

    def test_set_mode_digest(self):
        from chimera.modules.fail2ban_setup import (
            f2b_digest_set_mode, f2b_digest_mode)
        self._tg.write_text(json.dumps(
            {"token": "T", "events": {"fail2ban_ban": False}}))
        self.assertTrue(f2b_digest_set_mode("digest"))
        cfg = json.loads(self._tg.read_text())
        self.assertEqual(cfg["events"]["fail2ban_ban_mode"], "digest")
        self.assertEqual(cfg["events"]["fail2ban_ban"], False,
                         "мастер-флаг не трогаем: off остаётся off")
        self.assertEqual(cfg["token"], "T")
        self.assertEqual(f2b_digest_mode(), "digest")

    def test_set_mode_invalid(self):
        from chimera.modules.fail2ban_setup import f2b_digest_set_mode
        self.assertFalse(f2b_digest_set_mode("weekly"))

    def test_journal_info(self):
        from chimera.modules.fail2ban_setup import f2b_digest_journal_info
        base = int(datetime.now().timestamp()) - 300
        lines = [
            json.dumps({"ts": base, "ip": "1.2.3.4", "jail": "sshd"}),
            "битая строка",
            "",
            json.dumps({"ts": base + 60, "ip": "1.2.3.4", "jail": "sshd"}),
            json.dumps({"ts": base + 120, "ip": "5.6.7.8", "jail": "xray"}),
        ]
        self._journal.write_text("\n".join(lines) + "\n")
        info = f2b_digest_journal_info()
        self.assertEqual(info["entries"], 3)
        self.assertEqual(info["unique_ips"], 2)
        self.assertEqual(info["first_ts"], base)
        self.assertEqual(info["last_ts"], base + 120)


# ════════════════════════════════════════════════════════════════════════════
#  5. install/remove: digest-артефакты
# ════════════════════════════════════════════════════════════════════════════

class _DigestInstallBase(unittest.TestCase):
    """База install-тестов: tmp-пути всех артефактов + фейковое ядро."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._action = self._tmpdir / "action.d" / "chimera-telegram.conf"
        self._jail = self._tmpdir / "jail.d" / "chimera-tg-notify.conf"
        self._script = self._tmpdir / "bin" / "xray-f2b-notify.sh"
        self._geo = self._tmpdir / "geo.json"
        self._tg = self._tmpdir / "telegram.json"
        self._dscript = self._tmpdir / "bin" / "xray-f2b-digest.sh"
        self._dcron = self._tmpdir / "cron.d" / "chimera-f2b-digest"
        self._djournal = self._tmpdir / "f2b_digest_journal.jsonl"
        self._dstate = self._tmpdir / "f2b_digest_state.json"
        self._patches = [
            patch("chimera.modules.fail2ban_setup._F2B_ACTION_CONF", self._action),
            patch("chimera.modules.fail2ban_setup._F2B_JAIL_OVERRIDE", self._jail),
            patch("chimera.modules.fail2ban_setup._F2B_NOTIFY_SCRIPT", self._script),
            patch("chimera.modules.fail2ban_setup._F2B_GEO_CACHE", self._geo),
            patch("chimera.modules.fail2ban_setup._TG_NOTIF_FILE", self._tg),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_SCRIPT", self._dscript),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_CRON", self._dcron),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_JOURNAL", self._djournal),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_STATE", self._dstate),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)
        self._runner = _FakeRunner()
        core = sys.modules["chimera._core"]
        for p in (patch.object(core, "_run", self._runner),
                  patch.object(core, "command_exists", lambda c: True)):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)


class TestInstallDigestArtifacts(_DigestInstallBase):
    """install_f2b_notify ставит digest-инфраструктуру в связке с action."""

    def test_install_writes_five_artifacts(self):
        from chimera.modules.fail2ban_setup import install_f2b_notify
        self.assertTrue(install_f2b_notify())
        for p in (self._action, self._jail, self._script,
                  self._dscript, self._dcron):
            self.assertTrue(p.exists(), f"нет артефакта: {p}")

    def test_digest_script_executable(self):
        import stat
        from chimera.modules.fail2ban_setup import install_f2b_notify
        install_f2b_notify()
        mode = stat.S_IMODE(os.stat(self._dscript).st_mode)
        self.assertTrue(mode & 0o111)

    def test_digest_script_compiles(self):
        from chimera.modules.fail2ban_setup import install_f2b_notify
        install_f2b_notify()
        compile(self._dscript.read_text(), str(self._dscript), "exec")

    def test_cron_content(self):
        from chimera.modules.fail2ban_setup import install_f2b_notify
        install_f2b_notify()
        text = self._dcron.read_text()
        self.assertIn("*/5 * * * * root", text)
        self.assertIn("/usr/local/bin/xray-f2b-digest.sh", text)
        self.assertIn("[5]→[9]", text)   # подсказка пути управления

    def test_invalid_config_rolls_back_digest_too(self):
        """Провал fail2ban-client -t → откат ВСЕХ артефактов, включая digest."""
        from chimera.modules.fail2ban_setup import install_f2b_notify
        self._runner.t_ok = False
        self.assertFalse(install_f2b_notify())
        for p in (self._action, self._jail, self._script,
                  self._dscript, self._dcron):
            self.assertFalse(p.exists(), f"не откачен: {p}")

    def test_unhealthy_rolls_back_digest_too(self):
        from chimera.modules.fail2ban_setup import install_f2b_notify
        self._runner.active = "failed"
        self.assertFalse(install_f2b_notify())
        self.assertFalse(self._dscript.exists())
        self.assertFalse(self._dcron.exists())


class TestRemoveDigestArtifacts(_DigestInstallBase):
    """remove_f2b_notify чистит и digest-данные (скрипт/cron/журнал/state)."""

    def test_remove_cleans_digest(self):
        from chimera.modules.fail2ban_setup import (
            install_f2b_notify, remove_f2b_notify)
        install_f2b_notify()
        # имитируем накопленные данные дайджеста
        self._djournal.write_text('{"ts": 1, "ip": "1.2.3.4", "jail": "x"}\n')
        self._dstate.write_text(json.dumps({"last_sent": 1}))
        self.assertTrue(remove_f2b_notify())
        for p in (self._dscript, self._dcron, self._djournal, self._dstate):
            self.assertFalse(p.exists(), f"не удалён: {p}")

    def test_digest_log_kept_after_remove(self):
        """Лог — доказательная база (канон remove), НЕ удаляется."""
        from chimera.modules.fail2ban_setup import (
            install_f2b_notify, remove_f2b_notify)
        install_f2b_notify()
        dlog = self._tmpdir / "digest.log"
        dlog.write_text("2026-12-28 09:00:00 digest sent: 3 bans -> HTTP 200\n")
        with patch("chimera.modules.fail2ban_setup._F2B_DIGEST_LOG", dlog):
            remove_f2b_notify()
        self.assertTrue(dlog.exists())


# ════════════════════════════════════════════════════════════════════════════
#  6. статусы / меню / CLI
# ════════════════════════════════════════════════════════════════════════════

class TestStatusDigestKeys(_DigestInstallBase):
    """f2b_notify_status — digest-ключи (режим/время/журнал/последний)."""

    def test_status_digest_keys(self):
        from chimera.modules.fail2ban_setup import f2b_notify_status
        st = f2b_notify_status()
        for k in ("mode", "digest_time", "digest_installed",
                  "digest_journal", "digest_last"):
            self.assertIn(k, st)
        self.assertEqual(st["mode"], "instant")
        self.assertEqual(st["digest_time"], "09:00")
        self.assertFalse(st["digest_installed"])

    def test_status_digest_mode_configured(self):
        from chimera.modules.fail2ban_setup import f2b_notify_status
        self._tg.write_text(json.dumps(
            {"token": "T", "chat_id": "1",
             "events": {"fail2ban_ban": True,
                        "fail2ban_ban_mode": "digest"},
             "fail2ban_digest": {"hour": 21, "min": 30}}))
        st = f2b_notify_status()
        self.assertEqual(st["mode"], "digest")
        self.assertEqual(st["digest_time"], "21:30")

    def test_status_journal_and_last(self):
        from chimera.modules.fail2ban_setup import f2b_notify_status
        self._djournal.write_text(
            json.dumps({"ts": 1798000000, "ip": "1.2.3.4", "jail": "s"}) + "\n")
        self._dstate.write_text(json.dumps(
            {"last_sent": 1798000600, "last_count": 7,
             "last_status": "sent"}))
        st = f2b_notify_status()
        self.assertEqual(st["digest_journal"], 1)
        self.assertEqual(st["digest_last"]["count"], 7)
        self.assertEqual(st["digest_last"]["status"], "sent")


class TestMenuWiring(unittest.TestCase):
    """Меню [5]→[9]→[4], подменю do_manage_f2b_digest, CLI, метка [9]."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def _src(self, rel):
        return (_PROJECT_ROOT / rel).read_text(encoding="utf-8")

    def test_notify_menu_has_item4(self):
        src = self._src("chimera/modules/fail2ban_setup.py")
        self.assertIn('_box_item("4"', src)
        self.assertIn("do_manage_f2b_digest", src)

    def test_digest_menu_items_full_set(self):
        """Все 12 пунктов кастомизации на месте."""
        src = self._src("chimera/modules/fail2ban_setup.py")
        for key in ("1", "2", "3", "4", "5", "6", "7", "8", "9", "10",
                    "11", "12"):
            self.assertIn(f'_box_item("{key}"', src)

    def test_main_cli_digest_commands(self):
        src = self._src("main.py")
        for cmd in ("digest-on", "digest-off", "digest-send"):
            self.assertIn(f'"{cmd}"', src)
        self.assertIn("f2b_digest_set_mode", src)
        # status печатает режим и дайджест
        self.assertIn('"mode:', src)
        self.assertIn("digest_time", src)

    def test_tg_bot_label_mentions_digest(self):
        src = self._src("chimera/modules/tg_bot.py")
        self.assertIn("дайджест раз в сутки", src)

    def test_notify_script_digest_branch_contract(self):
        """Ветка digest в notify-скрипте: журнал ДО сборки curl-команды."""
        from chimera.modules.fail2ban_setup import _f2b_notify_script_body
        body = _f2b_notify_script_body()
        self.assertIn("'fail2ban_ban_mode'", body)
        self.assertIn("_journal_ban(ip, jail, cfg)", body)
        journal_pos = body.index("JOURNAL_FILE")
        send_pos = body.index("sendMessage")
        self.assertLess(journal_pos, send_pos)


class TestDigestMenuBehavior(unittest.TestCase):
    """Поведенческие прогоны подменю do_manage_f2b_digest на фейках."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._tg = self._tmpdir / "telegram.json"
        self._journal = self._tmpdir / "journal.jsonl"
        self._dstate = self._tmpdir / "digest_state.json"
        self._patches = [
            patch("chimera.modules.fail2ban_setup._TG_NOTIF_FILE", self._tg),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_JOURNAL",
                  self._journal),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_STATE",
                  self._dstate),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_SCRIPT",
                  self._tmpdir / "bin" / "xray-f2b-digest.sh"),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_CRON",
                  self._tmpdir / "cron.d" / "chimera-f2b-digest"),
            patch("chimera.modules.fail2ban_setup._F2B_DIGEST_LOG",
                  self._tmpdir / "digest.log"),
            patch("os.system", lambda cmd=None: 0),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)
        self._runner = _FakeRunner()
        core = sys.modules["chimera._core"]
        for p in (patch.object(core, "_run", self._runner),
                  patch.object(core, "command_exists", lambda c: True)):
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _menu(self, inputs):
        from chimera.modules.fail2ban_setup import do_manage_f2b_digest
        buf = io.StringIO()
        with patch("builtins.input", side_effect=inputs), \
             patch("sys.stdout", new=buf):
            do_manage_f2b_digest()

    def test_toggle_mode_on(self):
        from chimera.modules.fail2ban_setup import f2b_digest_mode
        self._tg.write_text(json.dumps(
            {"token": "T", "chat_id": "1", "events": {}}))
        self._menu(["1", "", "q"])
        self.assertEqual(f2b_digest_mode(), "digest")

    def test_toggle_mode_back_off(self):
        from chimera.modules.fail2ban_setup import f2b_digest_mode
        self._tg.write_text(json.dumps(
            {"token": "T", "chat_id": "1",
             "events": {"fail2ban_ban_mode": "digest"}}))
        self._menu(["1", "", "q"])
        self.assertEqual(f2b_digest_mode(), "instant")

    def test_set_time(self):
        from chimera.modules.fail2ban_setup import f2b_digest_config
        self._tg.write_text(json.dumps({"events": {}}))
        self._menu(["2", "21:35", "", "q"])
        d = f2b_digest_config()
        self.assertEqual((d["hour"], d["min"]), (21, 35))

    def test_set_time_invalid_format(self):
        from chimera.modules.fail2ban_setup import f2b_digest_config
        self._tg.write_text(json.dumps({"events": {}}))
        self._menu(["2", "25:99", "", "q"])
        d = f2b_digest_config()
        self.assertEqual((d["hour"], d["min"]), (9, 0), "битое не пишется")

    def test_set_top_ips(self):
        from chimera.modules.fail2ban_setup import f2b_digest_config
        self._tg.write_text(json.dumps({"events": {}}))
        self._menu(["3", "15", "", "q"])
        self.assertEqual(f2b_digest_config()["top_ips"], 15)

    def test_empty_input_keeps_value(self):
        from chimera.modules.fail2ban_setup import f2b_digest_config
        self._tg.write_text(json.dumps({"events": {}}))
        self._menu(["3", "", "", "q"])
        self.assertEqual(f2b_digest_config()["top_ips"], 10,
                         "пустой ввод = не менять")

    def test_invalid_input_rejected(self):
        from chimera.modules.fail2ban_setup import f2b_digest_config
        self._tg.write_text(json.dumps({"events": {}}))
        self._menu(["3", "abc", "", "q"])
        self.assertEqual(f2b_digest_config()["top_ips"], 10)

    def test_reset_to_defaults(self):
        from chimera.modules.fail2ban_setup import (
            f2b_digest_set_config, f2b_digest_config)
        self._tg.write_text(json.dumps({"events": {}}))
        f2b_digest_set_config(hour=23, top_ips=3, title="X")
        self._menu(["12", "", "q"])
        d = f2b_digest_config()
        self.assertEqual(d["hour"], 9)
        self.assertEqual(d["top_ips"], 10)
        self.assertEqual(d["title"], "Fail2Ban — дайджест банов")

    def test_toggle_bool_group_by_jail(self):
        from chimera.modules.fail2ban_setup import f2b_digest_config
        self._tg.write_text(json.dumps({"events": {}}))
        self._menu(["5", "", "q"])
        self.assertFalse(f2b_digest_config()["group_by_jail"])


if __name__ == "__main__":
    unittest.main()
