#!/usr/bin/env python3
"""
tests/test_update_scheduler.py
──────────────────────────────────────────────────────────────────────────────
Unit-тесты авто-апдейтера Chimera (chimera/modules/update_scheduler.py) —
кастомное расписание + периодические проверки + TG-предложения.

Покрывает:
  1. sched_settings/save_sched — дефолты при пустом кэше; мерж сохраняет
     чужие ключи кэша (autocheck, pending_restart); битые значения из
     кэша не ломают чтение; save синкронит установленные cron-файлы.
  2. parse_time — «HH:MM» с нормализацией (5:7→05:07), диапазоны, мусор.
  3. parse_days — пресеты (ежедневно/будни/выходные), списки «пн,ср»/
     «1 3 5», диапазоны «пн-ср»/«1-5», 7≡0, мусор → None.
  4. days_human — cron-dow → человекочитаемо (обратно для меню/TG).
  5. apply_cron_expr — настройки → «M H * * DOW»; битые → канон 04:30.
  6. interval_cron_expr — 15→*/15, 60→0 */1, 720→0 */12; 90/5/0 → None
     (cron не умеет «каждые 90 мин» — меню не предлагает).
  7. interval_human — минуты → «каждый час» / «каждые 30 мин».
  8. manage_apply_cron / manage_check_cron — установка (содержимое: root,
     --cron/--check, путь модуля, расписание), снятие, неподдерживаемый
     интервал → дефолт 60; файлы пишутся по патченым путям (tmp).
  9. sync_apply_cron/sync_check_cron — установленный переписывается под
     новые настройки, снятый НЕ ставится.
 10. check_tick — не-git SKIP; ошибка fetch → WARN без уведомлений;
     behind=0 → OK + сброс маркера волны; behind>0 новая волна →
     TG-предложение + маркер saved; та же волна → анти-спам (без
     повторного уведомления); волна сменилась (remote ушёл вперёд) →
     новое предложение; notify_offer выключен → тихо; update_info
     зовётся с refresh=True; last_check_ts/behind пишутся.
 11. build_offer_detail — количество, топ-3 коммитов, экранирование
     HTML (& < >), подсказка «1 → U → 1»; при включённом apply-cron —
     «дождаться HH:MM».
 12. notify_offer / notify_applied — события chimera_update_offer /
     chimera_update_applied; notify_applied выключен настройкой →
     не шлётся; после применения маркер волны сбрасывается.
 13. Интеграция с updater: manage_cron делегирует расписание (05:00
     будни → «0 5 * * 1-5» в файле updater.CRON_FILE); cron_tick после
     успешного pull зовёт update_scheduler.notify_applied (lazy import,
     мок на модуле).
 14. schedule_summary / check_summary — строки для TASKS планировщика.
 15. Порядок пунктов подменю расписания: нумерованные 1..N по возрастанию
     без «прыжков», затем S; 10/11 — после 9 (кейс 05.12.2026 со скрина).
"""
from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import updater
from chimera.modules import update_scheduler as us


def _cp(rc: int, out: str = "", err: str = "") -> subprocess.CompletedProcess:
    """Заготовка результата git-команды."""
    return subprocess.CompletedProcess(["git"], returncode=rc,
                                       stdout=out, stderr=err)


class SchedTempBase(unittest.TestCase):
    """База: кэш/cron/лог апдейтера + check-cron планировщика — в tmp,
    чтобы не трогать /var/lib, /etc и /var/log (канон UpdaterTempBase)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="chimera-sched-")
        tmp = Path(self._tmp.name)
        self.cache_file  = tmp / "update_check.json"
        self.cron_dir    = tmp / "cron.d"
        self.cron_dir.mkdir(parents=True)
        self.cron_file   = self.cron_dir / "chimera-auto-update"
        self.check_cron  = self.cron_dir / "chimera-update-check"
        self.log_file    = tmp / "chimera-update.log"
        self.repo        = tmp / "repo"
        self.repo.mkdir()
        (self.repo / ".git").mkdir()
        self._saved = (updater.CACHE_FILE, updater.CRON_FILE,
                       updater.LOG_FILE, us.CHECK_CRON_FILE)
        updater.CACHE_FILE = self.cache_file
        updater.CRON_FILE  = self.cron_file
        updater.LOG_FILE   = self.log_file
        us.CHECK_CRON_FILE = self.check_cron
        self._saved_head = updater._session_head

    def tearDown(self):
        updater.CACHE_FILE, updater.CRON_FILE, updater.LOG_FILE, \
            us.CHECK_CRON_FILE = self._saved
        updater._session_head = self._saved_head
        self._tmp.cleanup()

    def _log(self) -> str:
        return self.log_file.read_text(encoding="utf-8",
                                       errors="replace") if self.log_file.exists() else ""


# ── 1. Настройки ─────────────────────────────────────────────────────────────
class TestSettings(SchedTempBase):

    def test_defaults_when_cache_empty(self):
        s = us.sched_settings()
        self.assertEqual(s["apply_time"], "04:30")
        self.assertEqual(s["apply_days"], "*")
        self.assertEqual(s["interval_min"], 60)
        self.assertTrue(s["notify_offer"])
        self.assertTrue(s["notify_applied"])
        self.assertEqual(s["last_notified_remote"], "")

    def test_save_preserves_other_cache_keys(self):
        updater._write_cache({"autocheck": False,
                              "pending_restart": True})
        us.save_sched(apply_time="05:00")
        cache = updater._read_cache()
        self.assertEqual(cache["autocheck"], False)
        self.assertTrue(cache["pending_restart"])
        self.assertEqual(cache["schedule"]["apply_time"], "05:00")

    def test_save_merges_fields(self):
        us.save_sched(apply_time="05:00")
        us.save_sched(interval_min=30)
        s = us.sched_settings()
        self.assertEqual(s["apply_time"], "05:00")   # не потерялось
        self.assertEqual(s["interval_min"], 30)
        self.assertEqual(s["apply_days"], "*")       # дефолт дожил

    def test_broken_schedule_dict_ignored(self):
        updater._write_cache({"schedule": "not-a-dict"})
        s = us.sched_settings()
        self.assertEqual(s["apply_time"], "04:30")

    def test_partial_schedule_dict(self):
        updater._write_cache({"schedule": {"apply_time": "02:15",
                                           "junk": "ignored"}})
        s = us.sched_settings()
        self.assertEqual(s["apply_time"], "02:15")
        self.assertEqual(s["interval_min"], 60)
        self.assertNotIn("junk", s)

    def test_save_returns_resulting_settings(self):
        out = us.save_sched(apply_time="06:00")
        self.assertEqual(out["apply_time"], "06:00")
        self.assertEqual(us.sched_settings()["apply_time"], "06:00")


# ── 2. parse_time ────────────────────────────────────────────────────────────
class TestParseTime(unittest.TestCase):

    def test_valid(self):
        self.assertEqual(us.parse_time("05:00"), "05:00")
        self.assertEqual(us.parse_time("00:00"), "00:00")
        self.assertEqual(us.parse_time("23:59"), "23:59")

    def test_normalizes_no_leading_zero(self):
        self.assertEqual(us.parse_time("5:7"), "05:07")
        self.assertEqual(us.parse_time("  9:30 "), "09:30")

    def test_out_of_range(self):
        self.assertIsNone(us.parse_time("24:00"))
        self.assertIsNone(us.parse_time("12:60"))
        self.assertIsNone(us.parse_time("-1:30"))

    def test_garbage(self):
        for bad in ("", None, "abc", "5", "5:5:5", "05:0a", "полпятого"):
            self.assertIsNone(us.parse_time(bad), repr(bad))


# ── 3. parse_days ────────────────────────────────────────────────────────────
class TestParseDays(unittest.TestCase):

    def test_everyday_presets(self):
        for raw in ("", "*", "ежедневно", "каждый день", "Ежедневно"):
            self.assertEqual(us.parse_days(raw), "*", repr(raw))

    def test_weekday_weekend_presets(self):
        self.assertEqual(us.parse_days("будни"), "1-5")
        self.assertEqual(us.parse_days("по будням"), "1-5")
        self.assertEqual(us.parse_days("выходные"), "6,0")

    def test_list_russian_names(self):
        self.assertEqual(us.parse_days("пн,ср,пт"), "1,3,5")
        self.assertEqual(us.parse_days("пн ср пт"), "1,3,5")
        self.assertEqual(us.parse_days("вс"), "0")

    def test_list_numeric(self):
        self.assertEqual(us.parse_days("1,3,5"), "1,3,5")
        self.assertEqual(us.parse_days("2 4"), "2,4")

    def test_sunday_seven_is_zero(self):
        self.assertEqual(us.parse_days("7"), "0")
        self.assertEqual(us.parse_days("1,7"), "1,0")

    def test_range_expands(self):
        self.assertEqual(us.parse_days("пн-ср"), "1,2,3")
        self.assertEqual(us.parse_days("1-3"), "1,2,3")
        self.assertEqual(us.parse_days("пт-вс"), "5,6,0")

    def test_mixed_range_and_list(self):
        self.assertEqual(us.parse_days("пн-вт,пт"), "1,2,5")

    def test_garbage(self):
        for bad in ("фыв", "8", "99", "пн-фыв", "0-9", "1--2"):
            self.assertIsNone(us.parse_days(bad), repr(bad))

    def test_reversed_range_wraps_week(self):
        # перенос через вс: «пт-вс» = пт,сб,вс (5,6,0)
        self.assertEqual(us.parse_days("пт-вс"), "5,6,0")
        # «сб-пн» = сб,вс,пн → нормализовано по возрастанию (вс=0 в конце)
        self.assertEqual(us.parse_days("сб-пн"), "1,6,0")
        self.assertEqual(us.parse_days("пн-ср"), "1,2,3")

    def test_full_week_is_star_not_list(self):
        # пн-вс = все 7 дней → «*» (ежедневно), не «0,1,2,...»
        self.assertEqual(us.parse_days("пн-вс"), "*")
        self.assertEqual(us.parse_days("0,1,2,3,4,5,6"), "*")


# ── 4. days_human ────────────────────────────────────────────────────────────
class TestDaysHuman(unittest.TestCase):

    def test_basic(self):
        self.assertEqual(us.days_human("*"), "ежедневно")
        self.assertEqual(us.days_human("1-5"), "по будням")
        self.assertEqual(us.days_human("6,0"), "по выходным")
        self.assertEqual(us.days_human("0,6"), "по выходным")

    def test_list(self):
        self.assertEqual(us.days_human("1,3,5"), "пн, ср, пт")
        self.assertEqual(us.days_human("0"), "вс")


# ── 5. apply_cron_expr ───────────────────────────────────────────────────────
class TestApplyCronExpr(unittest.TestCase):

    def test_from_settings(self):
        self.assertEqual(
            us.apply_cron_expr({"apply_time": "05:00", "apply_days": "1-5"}),
            "0 5 * * 1-5")
        self.assertEqual(
            us.apply_cron_expr({"apply_time": "00:07", "apply_days": "0,6"}),
            "7 0 * * 6,0")   # канон: сб,вс → «6,0» (вс=0 в конце)

    def test_default_canon(self):
        self.assertEqual(us.apply_cron_expr({}), "30 4 * * *")

    def test_garbage_falls_back_to_canon(self):
        self.assertEqual(
            us.apply_cron_expr({"apply_time": "25:99", "apply_days": "фыв"}),
            "30 4 * * *")

    def test_custom_time_keeps_default_days(self):
        self.assertEqual(
            us.apply_cron_expr({"apply_time": "05:00"}),
            "0 5 * * *")


# ── 6-7. interval_cron_expr / interval_human ────────────────────────────────
class TestIntervalCronExpr(unittest.TestCase):

    def test_subhour_steps(self):
        # смещение с :00 (багрепорт 16.12.2026): 4-59/N
        self.assertEqual(us.interval_cron_expr(15), "4-59/15 * * * *")
        self.assertEqual(us.interval_cron_expr(30), "4-59/30 * * * *")
        self.assertEqual(us.interval_cron_expr(10), "4-59/10 * * * *")
        self.assertEqual(us.interval_cron_expr(20), "4-59/20 * * * *")

    def test_hour_steps(self):
        self.assertEqual(us.interval_cron_expr(60), "4 */1 * * *")
        self.assertEqual(us.interval_cron_expr(120), "4 */2 * * *")
        self.assertEqual(us.interval_cron_expr(720), "4 */12 * * *")

    def test_unsupported(self):
        for bad in (90, 45, 5, 0, -60, 800, None, "час", 59, 61):
            self.assertIsNone(us.interval_cron_expr(bad), repr(bad))


class TestIntervalHuman(unittest.TestCase):

    def test_minutes(self):
        self.assertEqual(us.interval_human(15), "каждые 15 мин")
        self.assertEqual(us.interval_human(30), "каждые 30 мин")

    def test_hours(self):
        self.assertEqual(us.interval_human(60), "каждый час")
        self.assertEqual(us.interval_human(120), "каждые 2 часа")
        self.assertEqual(us.interval_human(180), "каждые 3 часа")
        self.assertEqual(us.interval_human(360), "каждые 6 ч")


# ── 8. cron-файлы ────────────────────────────────────────────────────────────
class TestManageCrons(SchedTempBase):

    def test_apply_cron_install_content(self):
        self.assertTrue(us.manage_apply_cron(True))
        text = self.cron_file.read_text(encoding="utf-8")
        self.assertIn("30 4 * * *", text)      # дефолт без настроек
        self.assertIn("root", text)
        self.assertIn("--cron", text)
        self.assertIn(str(updater.MODULE_PATH), text)
        self.assertTrue(text.endswith(">/dev/null 2>&1\n"))

    def test_apply_cron_respects_schedule(self):
        us.save_sched(apply_time="05:00", apply_days="1-5")
        self.assertTrue(us.manage_apply_cron(True))
        text = self.cron_file.read_text(encoding="utf-8")
        self.assertIn("0 5 * * 1-5", text)

    def test_apply_cron_remove(self):
        us.manage_apply_cron(True)
        self.assertTrue(us.manage_apply_cron(False))
        self.assertFalse(self.cron_file.exists())

    def test_check_cron_install_content(self):
        self.assertTrue(us.manage_check_cron(True))
        text = self.check_cron.read_text(encoding="utf-8")
        self.assertIn("4 */1 * * *", text)     # дефолт 60 мин (смещение :04)
        self.assertIn("root", text)
        self.assertIn("--check", text)
        self.assertIn(str(us.MODULE_PATH), text)

    def test_check_cron_respects_interval(self):
        us.save_sched(interval_min=30)
        self.assertTrue(us.manage_check_cron(True))
        self.assertIn("4-59/30 * * * *",
                      self.check_cron.read_text(encoding="utf-8"))

    def test_check_cron_unsupported_interval_falls_back(self):
        us.save_sched(interval_min=90)         # cron не умеет — дефолт 60
        self.assertTrue(us.manage_check_cron(True))
        self.assertIn("4 */1 * * *",
                      self.check_cron.read_text(encoding="utf-8"))

    def test_check_cron_remove(self):
        us.manage_check_cron(True)
        self.assertTrue(us.manage_check_cron(False))
        self.assertFalse(self.check_cron.exists())

    def test_check_cron_enabled_flag(self):
        self.assertFalse(us.check_cron_enabled())
        us.manage_check_cron(True)
        self.assertTrue(us.check_cron_enabled())


# ── 9. синк cron-файлов под настройки ───────────────────────────────────────
class TestSyncCrons(SchedTempBase):

    def test_installed_apply_cron_rewritten(self):
        us.manage_apply_cron(True)             # 30 4 * * *
        us.save_sched(apply_time="01:15")      # sync внутри save
        self.assertIn("15 1 * * *",
                      self.cron_file.read_text(encoding="utf-8"))

    def test_absent_apply_cron_not_installed_by_sync(self):
        us.save_sched(apply_time="01:15")
        self.assertFalse(self.cron_file.exists())

    def test_installed_check_cron_rewritten(self):
        us.manage_check_cron(True)             # 4 */1
        us.save_sched(interval_min=120)
        self.assertIn("4 */2 * * *",
                      self.check_cron.read_text(encoding="utf-8"))

    def test_absent_check_cron_not_installed_by_sync(self):
        us.save_sched(interval_min=120)
        self.assertFalse(self.check_cron.exists())


# ── 10. check_tick ───────────────────────────────────────────────────────────
class TestCheckTick(SchedTempBase):

    def _info(self, behind=0, ahead=0, remote="r000", error=None,
              commits=None):
        return {"repo": str(self.repo), "branch": "main",
                "remote_branch": "main", "local": "l000",
                "remote": remote, "behind": behind, "ahead": ahead,
                "new_commits": commits or [],
                "fetched_at": int(time.time()), "error": error,
                "fetch_err": "boom" if error == "fetch-failed" else None,
                "cached": False}

    def _run(self, info, repo=None, notify_calls=None):
        """check_tick с подменённым git-слоем и уведомлениями."""
        calls = notify_calls if notify_calls is not None else []
        with patch.object(updater, "find_repo_root", return_value=repo), \
             patch.object(updater, "update_info", return_value=info) as m, \
             patch.object(us, "notify_offer",
                          side_effect=lambda i, s: calls.append((i, s))):
            rc = us.check_tick()
        return rc, m, calls

    def test_not_git_skip(self):
        rc, m, calls = self._run(self._info(), repo=None)
        self.assertEqual(rc, 0)
        self.assertIn("CHECK SKIP", self._log())
        self.assertFalse(m.called)             # сеть не трогаем

    def test_fetch_error_no_notify(self):
        rc, m, calls = self._run(self._info(error="fetch-failed"),
                                 repo=self.repo)
        self.assertEqual(rc, 0)
        self.assertIn("CHECK WARN", self._log())
        self.assertEqual(calls, [])

    def test_no_updates_resets_wave_marker(self):
        us.save_sched(last_notified_remote="abc", last_check_behind=9)
        rc, m, calls = self._run(self._info(behind=0), repo=self.repo)
        self.assertEqual(rc, 0)
        self.assertIn("CHECK OK: обновлений нет", self._log())
        s = us.sched_settings()
        self.assertEqual(s["last_notified_remote"], "")
        self.assertEqual(calls, [])

    def test_new_wave_notifies_once(self):
        info = self._info(behind=7, remote="deadbee",
                          commits=[("abc123", "fix: something")])
        rc, m, calls = self._run(info, repo=self.repo)
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], info)
        self.assertIn("CHECK OK: найдено 7", self._log())
        self.assertEqual(us.sched_settings()["last_notified_remote"],
                         "deadbee")

    def test_same_wave_no_respam(self):
        us.save_sched(last_notified_remote="deadbee")
        info = self._info(behind=7, remote="deadbee")
        rc, m, calls = self._run(info, repo=self.repo)
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [])            # анти-спам
        self.assertIn("уже предложена", self._log())
        self.assertEqual(us.sched_settings()["last_notified_remote"],
                         "deadbee")

    def test_remote_advanced_new_offer(self):
        # волна ушла вперёд (origin получил новые коммиты сверх старых)
        us.save_sched(last_notified_remote="deadbee")
        info = self._info(behind=10, remote="cafe")
        rc, m, calls = self._run(info, repo=self.repo)
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 1)
        self.assertEqual(us.sched_settings()["last_notified_remote"], "cafe")

    def test_notify_disabled_still_marks_wave(self):
        us.save_sched(notify_offer=False)
        info = self._info(behind=5, remote="r55")
        rc, m, calls = self._run(info, repo=self.repo)
        self.assertEqual(rc, 0)
        self.assertEqual(calls, [])
        self.assertIn("выключено", self._log())
        # маркер волны всё равно сохранён — включение уведомлений не
        # вызовет ретроспективный спам по старой волне
        self.assertEqual(us.sched_settings()["last_notified_remote"], "r55")

    def test_update_info_called_with_refresh(self):
        rc, m, calls = self._run(self._info(behind=0), repo=self.repo)
        m.assert_called_once_with(refresh=True)

    def test_check_stats_written(self):
        before = int(time.time())
        rc, m, calls = self._run(self._info(behind=3, remote="xx"),
                                 repo=self.repo)
        s = us.sched_settings()
        self.assertGreaterEqual(s["last_check_ts"], before)
        self.assertEqual(s["last_check_behind"], 3)


# ── 11. build_offer_detail ───────────────────────────────────────────────────
class TestBuildOfferDetail(SchedTempBase):

    def _info(self, commits):
        return {"behind": 3, "new_commits": commits}

    def test_contains_count_and_hint(self):
        d = us.build_offer_detail(
            self._info([("abc123", "fix: a"), ("def456", "feat: b")]),
            {})
        self.assertIn("3 коммит(ов)", d)
        self.assertIn("Раздел 1 → U → 1", d)
        self.assertIn("abc123", d)

    def test_top3_and_more(self):
        commits = [(f"s{i}", f"c{i}") for i in range(6)]
        d = us.build_offer_detail(self._info(commits), {})
        self.assertIn("… и ещё 3", d)
        self.assertNotIn("s5", d)

    def test_html_escaping(self):
        d = us.build_offer_detail(
            self._info([("abc", "fix <b>x</b> & y")]), {})
        self.assertNotIn("<b>x</b>", d)         # тег экранирован
        self.assertIn("&lt;b&gt;x&lt;/b&gt; &amp; y", d)

    def test_wait_hint_when_apply_enabled(self):
        us.manage_apply_cron(True)
        d = us.build_offer_detail(self._info([("a", "b")]), {})
        self.assertIn("дождаться авто-применения в 04:30", d)

    def test_no_wait_hint_when_apply_disabled(self):
        d = us.build_offer_detail(self._info([("a", "b")]), {})
        self.assertNotIn("дождаться", d)

    def test_no_commits_still_count(self):
        d = us.build_offer_detail({"behind": 2, "new_commits": []}, {})
        self.assertIn("2 коммит(ов)", d)


# ── 12. notify_offer / notify_applied ────────────────────────────────────────
class TestNotify(SchedTempBase):

    def _sent_tg(self, sent):
        def _fake(ev, d):
            sent.append((ev, d))
            return True
        return _fake

    def test_notify_offer_event_name(self):
        sent = []
        with patch.object(us, "_tg_event", side_effect=self._sent_tg(sent)):
            ok = us.notify_offer({"behind": 4, "new_commits": []}, {})
        self.assertTrue(ok)
        self.assertEqual(sent[0][0], "chimera_update_offer")
        self.assertIn("4 коммит(ов)", sent[0][1])

    def test_notify_applied_event_and_text(self):
        sent = []
        with patch.object(us, "_tg_event", side_effect=self._sent_tg(sent)):
            ok = us.notify_applied("old1234", "new5678", 12)
        self.assertTrue(ok)
        self.assertEqual(sent[0][0], "chimera_update_applied")
        self.assertIn("old1234"[:8], sent[0][1])
        self.assertIn("new5678"[:8], sent[0][1])
        self.assertIn("+12", sent[0][1])

    def test_notify_applied_resets_wave_marker(self):
        us.save_sched(last_notified_remote="abc")
        with patch.object(us, "_tg_event", side_effect=self._sent_tg([])):
            us.notify_applied("a", "b", 1)
        self.assertEqual(us.sched_settings()["last_notified_remote"], "")

    def test_notify_applied_disabled(self):
        us.save_sched(notify_applied=False)
        sent = []
        with patch.object(us, "_tg_event", side_effect=self._sent_tg(sent)):
            ok = us.notify_applied("a", "b", 1)
        self.assertFalse(ok)
        self.assertEqual(sent, [])


# ── 13. интеграция с updater ─────────────────────────────────────────────────
class TestUpdaterIntegration(SchedTempBase):

    def test_manage_cron_delegates_schedule(self):
        us.save_sched(apply_time="05:00", apply_days="1-5")
        self.assertTrue(updater.manage_cron(True))
        self.assertIn("0 5 * * 1-5",
                      self.cron_file.read_text(encoding="utf-8"))

    def test_manage_cron_default_without_schedule(self):
        self.assertTrue(updater.manage_cron(True))
        self.assertIn("30 4 * * *",
                      self.cron_file.read_text(encoding="utf-8"))

    def test_manage_cron_disable_removes(self):
        updater.manage_cron(True)
        self.assertTrue(updater.manage_cron(False))
        self.assertFalse(self.cron_file.exists())

    def _fake_git(self, behind=1, ahead=0, dirty=False, pull_rc=0,
                  head_seq=None):
        head_seq = head_seq or ["aaa111", "bbb222"]

        def fake_git(args, r, timeout=updater.GIT_TIMEOUT):
            a = list(args)
            if a[0] == "fetch":
                return _cp(0, "", "")
            if a[0] == "rev-parse" and len(a) >= 3 and a[1] == "--abbrev-ref":
                return _cp(0, "main\n")
            if a[0] == "rev-parse":
                return _cp(0, head_seq.pop(0) + "\n") if head_seq else _cp(1)
            if a[0] == "rev-list":
                return _cp(0, f"{behind if 'HEAD..origin' in ' '.join(a) else ahead}\n")
            if a[0] == "status":
                return _cp(0, " M f.py\n" if dirty else "")
            if a[0] == "pull":
                return _cp(pull_rc, "", "" if pull_rc == 0 else "divergent")
            return _cp(0, "")
        return fake_git

    def test_cron_tick_calls_notify_applied(self):
        # 07.12+: cron_tick делегирует updater_heal.heal_and_update (вся
        # git-логика — там, на реальном git в test_updater_heal.py); здесь
        # — контракт: успех обновления → notify_applied(old, new, behind)
        calls = []
        fake_report = {"result": "updated", "ok": True, "error": None,
                       "old_head": "bbb222xxx", "new_head": "ccc333xxx",
                       "behind": 3, "ahead": 0, "actions": []}
        with patch.object(updater, "find_repo_root",
                          return_value=self.repo), \
             patch("chimera.modules.updater_heal.heal_and_update",
                   return_value=fake_report), \
             patch.object(us, "notify_applied",
                          side_effect=lambda o, n, c: calls.append((o, n, c))):
            rc = updater.cron_tick()
        self.assertEqual(rc, 0)
        self.assertEqual(len(calls), 1)
        old, new, cnt = calls[0]
        self.assertEqual(old[:6], "bbb222")   # HEAD до обновления
        self.assertEqual(new[:6], "ccc333")   # HEAD после
        self.assertEqual(cnt, 3)

    def test_cron_tick_pull_fail_no_notify(self):
        calls = []
        fake_report = {"result": "failed", "ok": False, "error": "pull-failed",
                       "old_head": "bbb222xxx", "new_head": "bbb222xxx",
                       "behind": 2, "ahead": 0, "actions": []}
        with patch.object(updater, "find_repo_root",
                          return_value=self.repo), \
             patch("chimera.modules.updater_heal.heal_and_update",
                   return_value=fake_report), \
             patch.object(us, "notify_applied",
                          side_effect=lambda o, n, c: calls.append((o, n, c))):
            rc = updater.cron_tick()
        self.assertEqual(rc, 1)
        self.assertEqual(calls, [])


# ── 14. строки для TASKS ─────────────────────────────────────────────────────
class TestSummaries(SchedTempBase):

    def test_default_summaries(self):
        self.assertEqual(us.schedule_summary(), "04:30 ежедневно (ff-only)")
        self.assertEqual(us.check_summary(), "каждый час")

    def test_custom_summaries(self):
        us.save_sched(apply_time="05:00", apply_days="1-5",
                      interval_min=120)
        self.assertEqual(us.schedule_summary(), "05:00 по будням (ff-only)")
        self.assertEqual(us.check_summary(), "каждые 2 часа")


# ── 15. порядок пунктов подменю расписания ──────────────────────────────────
class TestMenuOrder(unittest.TestCase):
    """Порядок пунктов подменю «РАСПИСАНИЕ ОБНОВЛЕНИЙ» (do_manage_schedule):
    нумерованные — строго по возрастанию 1..N, затем S. Кейс 05.12.2026
    (репорт владельца со скрина): пункты 10/11 (новые TG-тумблеры) воткнули
    после 7 — список читался 1..7,10,11,8,9, числа «прыгали»; место 10/11 —
    после 9."""

    def _menu_keys(self) -> list:
        src = Path(us.__file__).read_text(encoding="utf-8")
        m = re.search(r'^def do_manage_schedule\(\).*?(?=^def |\Z)',
                      src, re.M | re.S)
        self.assertTrue(m, "не найден do_manage_schedule")
        return re.findall(r'_box_item\("([^"]+)"', m.group(0))

    def test_numbered_ascending_then_S(self):
        keys = self._menu_keys()
        self.assertTrue(keys, "в меню нет ни одного пункта")
        numbered = [k for k in keys if k.isdigit()]
        tail = [k for k in keys if not k.isdigit()]
        self.assertEqual(numbered, [str(i) for i in range(1, len(numbered) + 1)],
                         f"нумерованные пункты должны идти 1..N подряд: {keys}")
        self.assertEqual(tail, ["S"], f"хвост меню — только S: {keys}")

    def test_10_11_after_9(self):
        keys = self._menu_keys()
        self.assertGreater(keys.index("10"), keys.index("9"))
        self.assertGreater(keys.index("11"), keys.index("10"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
