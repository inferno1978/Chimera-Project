#!/usr/bin/env python3
"""
tests/test_warp_exit_memory.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/warp_exit_memory.py — анти-флаппер ротаций
WARP-выходов: память отвергнутых IP с TTL, часовые лимиты, backoff-серии,
generation-счётчики.

Изоляция (канон tests/):
  • CHIMERA_TEST_ISOLATE=1 (наследуется от tests/__init__.py) — прод-пути
    невидимы;
  • хранилище подменяется патчем модульной константы EXIT_MEMORY_FILE на
    tmp-файл (паттерн test_warp_scan_pools._TmpPaths);
  • state.json для cfg — через фейк chimera._core в sys.modules с
    STATE_FILE → tmp (паттерн test_warp._setup_core_in_sysmodules, но
    минимальный: достаточно STATE_FILE + log_to_file);
  • время — патч модульной точки _now() (аналог _FakeTime в test_warp).

Покрывает:
  1. remember/is_rejected базово; count-инкремент; новая серия после
     истечения TTL; пустой ввод; memory_enabled=False.
  2. TTL истёк → is_rejected None; ленивая чистка соседей этого IP;
     пустой exit_ip-ключ удаляется целиком.
  3. forget/forget_all счётчики; forget_all НЕ трогает лимиты/бэкофф.
  4. rejected_list: фильтр по service, сортировка (exit_ip, service),
     ttl_left, истёкшие не показываются.
  5. prune: счётчик, пустые ip-ключи удаляются, «нечистить» — 0.
  6. Ротации: окно отбрасывает записи старше часа; rotations_last_hour;
     rotation_allowed — точное сообщение лимита, backoff до HH:MM:SS, ок;
     backoff-экспонента base/2base/4base с капом max;
     health_ok сбрасывает streak, но НЕ окно и НЕ next_at;
     next_rotation_at = min(window)+3600 при исчерпанном лимите и
     свёртка двух ограничений в max.
  7. bump/generation.
  8. reset_if_policy_changed: первичная фиксация fp → True, без смены →
     False, смена cfg (bad_ip_ttl через мок state) → True и память
     очищена; generations переживают сброс.
  9. Хранилище: повреждённый JSON → пустое состояние (WARN) + починка
     следующей записью; формат файла (version/policy_fp/поля записей);
     права 0600 и отсутствие tmp-хвостов; «перезапуск процесса»
     (roundtrip через повторное чтение файла); отсутствующий файл.
 10. CLI --prune: печатает удалённые, код 0.
 11. TUI: рендер-smoke ('0'), кап таблицы «…и ещё N», подменю настроек
     (валидное значение → state.json; мусор → не сохраняется;
     memory_enabled через y/n).
"""
from __future__ import annotations

import io
import json
import shutil
import stat as stat_mod
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import warp_exit_memory as wem


# ═════════════════════════════════════════════════════════════════════════════
#  Фикстуры
# ═════════════════════════════════════════════════════════════════════════════
T0 = 1_700_000_000.0  # фиксированный «сейчас» для всех расчётов

# Выходные IP — только из allowlist leak_guard (Cloudflare 162.159.0.0/16,
# 188.114.0.0/15): это реалистичные WARP-выходы и не «наша» инфраструктура.
IP_A = "162.159.192.7"
IP_B = "162.159.193.7"
IP_C = "188.114.97.5"

SUBJ = "pool-1"


class _Clock:
    """Фейковое время для патча wem._now: фиксация + advance()."""

    def __init__(self, start: float = T0):
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


def _install_fake_core(state_file: Path, log: list) -> types.ModuleType:
    """Минимальный фейк chimera._core (паттерн test_warp): для модуля нужны
    только STATE_FILE (конфиг в state.json) и log_to_file (сбор WARN)."""
    core = types.ModuleType("chimera._core")
    core.STATE_FILE = state_file
    core.log_to_file = lambda level, msg: log.append((level, msg))
    sys.modules["chimera._core"] = core
    return core


class _Env(unittest.TestCase):
    """Общее окружение: tmp-хранилище + tmp state.json (фейк ядра) + часы.

    Подмена хранилища — патчем модульной константы EXIT_MEMORY_FILE
    (паттерн _TmpPaths в test_warp_scan_pools), времени — патчем точки
    _now (аналог _FakeTime в test_warp)."""

    def setUp(self):
        # _MEM — in-memory копия модуля (деградация при IO-ошибке): она
        # глобальна для процесса и ОБЯЗАНА начинаться чистой в каждом
        # тесте, иначе чтения «несуществующего файла» увидят чужие
        # состояния (инцидент: rotation_allowed свежего subject'а вдруг
        # видел backoff до T0+200 из предыдущего теста).
        wem._MEM.clear()
        self.tmp = Path(tempfile.mkdtemp())
        self.store_file = self.tmp / "warp-exit-memory.json"
        self.state_json = self.tmp / "state.json"
        self.log: list = []
        self._prev_core = sys.modules.get("chimera._core")
        _install_fake_core(self.state_json, self.log)
        self.clock = _Clock()
        self.patches = [
            patch.object(wem, "EXIT_MEMORY_FILE", self.store_file),
            patch.object(wem, "_now", self.clock),
            # печать TUI/CLI не должна шуметь в выводе unittest
            patch.object(wem, "_info", lambda m: None),
            patch.object(wem, "_ok", lambda m: None),
            patch.object(wem, "_warn", lambda m: None),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._restore_core = self._prev_core
        self.addCleanup(self._cleanup_core)

    def _cleanup_core(self):
        if self._restore_core is not None:
            sys.modules["chimera._core"] = self._restore_core
        else:
            sys.modules.pop("chimera._core", None)

    # ── вспомогательные ──
    def set_cfg(self, **kv) -> None:
        """Записать переопределения в state.json["warp_exit_memory"]."""
        data = {}
        if self.state_json.exists():
            try:
                data = json.loads(self.state_json.read_text())
            except Exception:
                data = {}
        sect = data.get(wem.EXIT_MEMORY_STATE_KEY) or {}
        sect.update(kv)
        data[wem.EXIT_MEMORY_STATE_KEY] = sect
        self.state_json.write_text(json.dumps(data))

    def store_json(self) -> dict:
        return json.loads(self.store_file.read_text())

    def _warned(self, needle: str) -> bool:
        return any(level == "WARN" and needle in msg
                   for level, msg in self.log)


# ═════════════════════════════════════════════════════════════════════════════
#  1. Память отвергнутых выходов: remember / is_rejected
# ═════════════════════════════════════════════════════════════════════════════
class TestRememberIsRejected(_Env):

    def test_remember_is_rejected_basic(self):
        rec = wem.remember_rejection("gemini", IP_A, "REFUSED")
        self.assertIsNotNone(rec)
        self.assertEqual(rec["count"], 1)
        self.assertEqual(rec["reason"], "REFUSED")
        self.assertEqual(rec["until"], T0 + 3600)  # дефолтный bad_ip_ttl
        # и чтение видит то же
        got = wem.is_rejected("gemini", IP_A)
        self.assertIsNotNone(got)
        self.assertEqual(got["count"], 1)
        self.assertEqual(got["first_at"], T0)

    def test_remember_count_increment_and_until_pushed(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")      # t=T0
        self.clock.advance(10)
        wem.remember_rejection("gemini", IP_A, "REFUSED")      # t=T0+10
        self.clock.advance(10)
        rec = wem.remember_rejection("gemini", IP_A, "CAPTCHA")  # t=T0+20
        self.assertEqual(rec["count"], 3)
        self.assertEqual(rec["until"], T0 + 20 + 3600)  # until продлевается
        st = self.store_json()["rejected"][IP_A]["gemini"]
        self.assertEqual(st["count"], 3)
        self.assertEqual(st["first_at"], T0)      # first_at не врёт о возрасте
        self.assertEqual(st["last_at"], T0 + 20)
        self.assertEqual(st["reason"], "CAPTCHA")  # upsert: причина свежая

    def test_fresh_series_after_ttl_expiry(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")  # until=T0+3600
        self.clock.advance(3601)  # истекла
        self.assertIsNone(wem.is_rejected("gemini", IP_A))
        # новая запись после истечения — count с 1, first_at заново
        rec = wem.remember_rejection("gemini", IP_A, "REFUSED")
        self.assertEqual(rec["count"], 1)
        self.assertEqual(rec["first_at"], T0 + 3601)
        self.assertEqual(rec["until"], T0 + 3601 + 3600)

    def test_empty_inputs_return_none(self):
        self.assertIsNone(wem.remember_rejection("", IP_A, "x"))
        self.assertIsNone(wem.remember_rejection("gemini", "", "x"))
        self.assertIsNone(wem.remember_rejection(None, IP_A, "x"))
        self.assertIsNone(wem.is_rejected("", IP_A))
        self.assertIsNone(wem.is_rejected("gemini", ""))

    def test_memory_disabled_remember_none_no_file(self):
        self.set_cfg(memory_enabled=False)
        self.assertIsNone(wem.remember_rejection("gemini", IP_A, "REFUSED"))
        # «ничего не пишет» — файл вообще не появился
        self.assertFalse(self.store_file.exists())

    def test_memory_disabled_is_rejected_none(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        self.set_cfg(memory_enabled=False)
        # главный выключатель: старой памятью выходы не блокируем
        self.assertIsNone(wem.is_rejected("gemini", IP_A))


# ═════════════════════════════════════════════════════════════════════════════
#  2. Ленивая чистка при is_rejected
# ═════════════════════════════════════════════════════════════════════════════
class TestLazyCleanup(_Env):

    def test_is_rejected_cleans_expired_siblings(self):
        # svc-a истечёт раньше svc-b: чистка должна выкинуть только её
        wem.remember_rejection("svc-a", IP_A, "R1")       # until=T0+3600
        self.clock.advance(500)
        wem.remember_rejection("svc-b", IP_A, "R2")       # until=T0+4100
        self.clock.advance(3301)                          # t=T0+3801
        self.assertIsNone(wem.is_rejected("svc-a", IP_A))
        self.assertIsNotNone(wem.is_rejected("svc-b", IP_A))  # живая на месте
        st = self.store_json()["rejected"][IP_A]
        self.assertIn("svc-b", st)
        self.assertNotIn("svc-a", st)
        self.assertTrue(st)  # ведро не пустое: ключ exit_ip оставлен

    def test_is_rejected_drops_empty_ip_key(self):
        wem.remember_rejection("svc-a", IP_A, "R1")
        self.clock.advance(3601)
        self.assertIsNone(wem.is_rejected("svc-a", IP_A))
        # ключ exit_ip удалён целиком, а не «пустой словарь»
        self.assertEqual(self.store_json()["rejected"], {})

    def test_ttl_expired_is_rejected_none(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        self.clock.advance(3600)  # ровно TTL: until == now → истекла
        self.assertIsNone(wem.is_rejected("gemini", IP_A))


# ═════════════════════════════════════════════════════════════════════════════
#  3. forget / forget_all
# ═════════════════════════════════════════════════════════════════════════════
class TestForget(_Env):

    def test_forget_counts_and_removes_ip(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        wem.remember_rejection("openai", IP_A, "CAPTCHA")
        wem.remember_rejection("gemini", IP_B, "DENIED")
        self.assertEqual(wem.forget(IP_A), 2)
        rejected = self.store_json()["rejected"]
        self.assertEqual(list(rejected), [IP_B])
        self.assertIsNone(wem.is_rejected("gemini", IP_A))
        self.assertIsNotNone(wem.is_rejected("gemini", IP_B))  # сосед цел

    def test_forget_unknown_and_empty(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        self.assertEqual(wem.forget(IP_B), 0)
        self.assertEqual(wem.forget(""), 0)
        self.assertEqual(wem.forget(IP_A), 1)

    def test_forget_all_clears_only_rejected(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        wem.remember_rejection("openai", IP_A, "CAPTCHA")
        wem.remember_rejection("gemini", IP_B, "DENIED")
        wem.record_rotation(SUBJ)
        wem.bump_generation(SUBJ)
        self.assertEqual(wem.forget_all(), 3)
        self.assertEqual(self.store_json()["rejected"], {})
        # лимиты/бэкофф и generations НЕ трогаем
        self.assertEqual(wem.rotations_last_hour(SUBJ), 1)
        self.assertEqual(wem.generation(SUBJ), 1)


# ═════════════════════════════════════════════════════════════════════════════
#  4. rejected_list
# ═════════════════════════════════════════════════════════════════════════════
class TestRejectedList(_Env):

    def _fill(self):
        wem.remember_rejection("gemini", IP_B, "REFUSED")
        wem.remember_rejection("openai", IP_A, "CAPTCHA")
        wem.remember_rejection("gemini", IP_A, "DENIED")

    def test_filter_by_service(self):
        self._fill()
        rows = wem.rejected_list(service="gemini")
        self.assertEqual({(r["exit_ip"], r["service"]) for r in rows},
                         {(IP_A, "gemini"), (IP_B, "gemini")})

    def test_sorted_by_ip_then_service(self):
        self._fill()
        rows = wem.rejected_list()
        pairs = [(r["exit_ip"], r["service"]) for r in rows]
        self.assertEqual(pairs, [(IP_A, "gemini"), (IP_A, "openai"),
                                 (IP_B, "gemini")])

    def test_ttl_left_and_expired_excluded(self):
        self._fill()
        self.clock.advance(1000)  # до истечения дефолтного TTL
        rows = wem.rejected_list()
        for r in rows:
            self.assertEqual(r["ttl_left"], 2600)  # int(until - now)
            for f in ("exit_ip", "service", "reason", "count",
                      "first_at", "last_at", "until", "ttl_left"):
                self.assertIn(f, r)
        # истёкшая выпадает из списка живых
        self.clock.advance(2601)
        self.assertEqual(wem.rejected_list(), [])


# ═════════════════════════════════════════════════════════════════════════════
#  5. prune
# ═════════════════════════════════════════════════════════════════════════════
class TestPrune(_Env):

    def test_prune_counts_and_drops_empty_ip(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")   # until=T0+3600
        self.clock.advance(500)
        wem.remember_rejection("openai", IP_A, "CAPTCHA")   # until=T0+4100
        wem.remember_rejection("gemini", IP_B, "DENIED")    # until=T0+4100
        self.clock.advance(3301)                            # t=T0+3801
        self.assertEqual(wem.prune(), 1)  # gemini@A истекла
        rejected = self.store_json()["rejected"]
        # IP_A остался (openai жива), IP_B жив целиком; пустых ключей нет
        self.assertEqual(sorted(rejected), sorted([IP_A, IP_B]))
        self.assertEqual(sorted(rejected[IP_A]), ["openai"])
        self.assertEqual(sorted(rejected[IP_B]), ["gemini"])

    def test_prune_nothing_expired(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        updated_before = self.store_json()["updated"]
        self.assertEqual(wem.prune(), 0)
        # без изменений файл не перезаписывается (updated не двигается)
        self.assertEqual(self.store_json()["updated"], updated_before)


# ═════════════════════════════════════════════════════════════════════════════
#  6. Лимиты и backoff ротаций
# ═════════════════════════════════════════════════════════════════════════════
class TestRotations(_Env):

    def test_window_drops_older_than_hour(self):
        wem.record_rotation(SUBJ)            # t=T0
        self.clock.advance(60)
        wem.record_rotation(SUBJ)            # t=T0+60 (выпадет)
        self.clock.advance(90)
        wem.record_rotation(SUBJ)            # t=T0+150 (останется)
        self.clock.advance(3550)             # t=T0+3700: cutoff=T0+100
        wem.record_rotation(SUBJ)
        window = self.store_json()["rotations"][SUBJ]["window"]
        self.assertEqual(window, [T0 + 150.0, T0 + 3700.0])
        self.assertEqual(wem.rotations_last_hour(SUBJ), 2)

    def test_rotations_last_hour_within_window(self):
        for _ in range(3):
            wem.record_rotation(SUBJ)
            self.clock.advance(60)
        self.assertEqual(wem.rotations_last_hour(SUBJ), 3)
        self.assertEqual(wem.rotations_last_hour("unknown"), 0)

    def test_rotation_allowed_hour_limit_exact_message(self):
        self.set_cfg(max_rotations_per_hour=3)
        for _ in range(3):
            wem.record_rotation(SUBJ)
            self.clock.advance(60)   # t=T0..T0+120, все в окне
        self.clock.advance(180)      # t=T0+300 — лимит исчерпан
        allowed, reason = wem.rotation_allowed(SUBJ)
        self.assertFalse(allowed)
        self.assertEqual(reason, "часовой лимит: 3 из 3")

    def test_rotation_allowed_backoff_message(self):
        wem.record_rotation(SUBJ)   # next_at = T0+20 (backoff_base)
        allowed, reason = wem.rotation_allowed(SUBJ)
        self.assertFalse(allowed)
        self.assertRegex(reason, r"^backoff до \d{2}:\d{2}:\d{2}$")

    def test_rotation_allowed_ok(self):
        self.assertEqual(wem.rotation_allowed(SUBJ), (True, ""))
        wem.record_rotation(SUBJ)                 # пауза 20 с
        self.clock.advance(20.001)                # пауза истекла
        self.assertEqual(wem.rotation_allowed(SUBJ), (True, ""))

    def test_reset_backoff_full_wipe(self):
        """Ручная смена Endpoint WARP (баг-репорт 26.12.2026, пр. 4):
        пауза/окно назначались СТАРОЙ ноде выхода — reset_backoff вычищает
        ВСЮ запись (в отличие от health_ok, щадящего окно и next_at):
        честная ротация на новом endpoint не ждёт чужого backoff."""
        for _ in range(2):
            wem.record_rotation(SUBJ)
            self.clock.advance(10)
        allowed, _reason = wem.rotation_allowed(SUBJ)
        self.assertFalse(allowed)                 # backoff активен
        self.assertEqual(wem.rotations_last_hour(SUBJ), 2)
        self.assertTrue(wem.reset_backoff(SUBJ))
        self.assertEqual(wem.rotation_allowed(SUBJ), (True, ""))
        self.assertEqual(wem.rotations_last_hour(SUBJ), 0)
        self.assertNotIn(SUBJ, self.store_json()["rotations"])
        # повторный сброс — нечего сбрасывать, False
        self.assertFalse(wem.reset_backoff(SUBJ))
        # пустой subject — False без записи
        self.assertFalse(wem.reset_backoff(""))

    def test_reset_backoff_distinct_from_health_ok(self):
        """health_ok щадит окно и паузу (ротация «заслужена»), reset_backoff
        вычищает всё — смена endpoint обнуляет контекст целиком."""
        for _ in range(2):
            wem.record_rotation(SUBJ)
            self.clock.advance(10)
        wem.health_ok(SUBJ)
        self.assertFalse(wem.rotation_allowed(SUBJ)[0])   # пауза жива
        self.assertEqual(wem.rotations_last_hour(SUBJ), 2)
        wem.reset_backoff(SUBJ)
        self.assertTrue(wem.rotation_allowed(SUBJ)[0])
        self.assertEqual(wem.rotations_last_hour(SUBJ), 0)

    def test_backoff_exponent_default_series(self):
        # дефолты: base=20, cap=900 → паузы 20, 40, 80, 160 по ступеням серии
        wem.record_rotation(SUBJ)                  # t=T0, streak 1
        self.assertEqual(self.store_json()["rotations"][SUBJ]["next_at"],
                         T0 + 20)
        self.clock.advance(1)
        wem.record_rotation(SUBJ)                  # t=T0+1, streak 2
        self.assertEqual(self.store_json()["rotations"][SUBJ]["next_at"],
                         T0 + 1 + 40)
        self.clock.advance(1)
        wem.record_rotation(SUBJ)                  # t=T0+2, streak 3
        self.assertEqual(self.store_json()["rotations"][SUBJ]["next_at"],
                         T0 + 2 + 80)
        self.clock.advance(1)
        wem.record_rotation(SUBJ)                  # t=T0+3, streak 4
        rot = self.store_json()["rotations"][SUBJ]
        self.assertEqual(rot["streak"], 4)
        self.assertEqual(rot["next_at"], T0 + 3 + 160)

    def test_backoff_capped_by_max(self):
        self.set_cfg(backoff_base=20, backoff_max=50)
        wem.record_rotation(SUBJ)                   # пауза 20
        self.clock.advance(1)
        wem.record_rotation(SUBJ)                   # пауза 40
        self.clock.advance(1)
        wem.record_rotation(SUBJ)                   # 80 -> кап 50
        self.clock.advance(1)
        wem.record_rotation(SUBJ)                   # 160 -> кап 50 (t=T0+3)
        rot = self.store_json()["rotations"][SUBJ]
        # паузы по ступеням: 20, 40, 50, 50 (дальше экспоненту держит кап)
        self.assertEqual(rot["streak"], 4)
        self.assertEqual(rot["next_at"], T0 + 3 + 50)

    def test_health_ok_resets_streak_only(self):
        wem.record_rotation(SUBJ)   # streak=1, next_at=T0+20
        self.clock.advance(1)
        wem.record_rotation(SUBJ)   # streak=2, next_at=T0+41
        self.clock.advance(4)       # t=T0+5
        wem.health_ok(SUBJ)
        rot = self.store_json()["rotations"][SUBJ]
        self.assertEqual(rot["streak"], 0)              # серия сброшена
        self.assertEqual(len(rot["window"]), 2)         # окно НЕ тронуто
        self.assertEqual(rot["next_at"], T0 + 41)       # пауза НЕ обнулена
        self.assertEqual(wem.rotations_last_hour(SUBJ), 2)
        # пауза всё ещё действует: next_rotation_at не 0
        self.assertEqual(wem.next_rotation_at(SUBJ), T0 + 41)
        allowed, reason = wem.rotation_allowed(SUBJ)
        self.assertFalse(allowed)
        self.assertRegex(reason, r"^backoff до")
        # после истечения паузы — следующая ротация считается ПЕРВОЙ в серии
        self.clock.advance(37)     # t=T0+42 > next_at
        self.assertEqual(wem.rotation_allowed(SUBJ), (True, ""))
        wem.record_rotation(SUBJ)
        rot = self.store_json()["rotations"][SUBJ]
        self.assertEqual(rot["streak"], 1)
        self.assertEqual(rot["next_at"], T0 + 42 + 20)  # base, не 4*base

    def test_health_ok_unknown_subject_no_entry(self):
        wem.record_rotation(SUBJ)
        wem.health_ok("nobody")
        self.assertNotIn("nobody", self.store_json()["rotations"])

    def test_next_rotation_at_limit_release_time(self):
        self.set_cfg(max_rotations_per_hour=3)
        wem.record_rotation(SUBJ)   # t=T0
        self.clock.advance(60)
        wem.record_rotation(SUBJ)   # t=T0+60
        self.clock.advance(90)
        wem.record_rotation(SUBJ)   # t=T0+150; next_at=T0+230 (streak 3)
        self.clock.advance(150)     # t=T0+300: бэкофф истёк, лимит нет
        # отпустит, когда самая старая ротация окна (T0) вылетит из часа
        self.assertEqual(wem.next_rotation_at(SUBJ), T0 + 3600)
        self.clock.advance(3301)    # t=T0+3601
        self.assertEqual(wem.next_rotation_at(SUBJ), 0.0)
        self.assertEqual(wem.rotation_allowed(SUBJ), (True, ""))

    def test_next_rotation_at_folds_both_gates_into_max(self):
        # лимит отпустит в T0+3600, бэкофф (base=1250: 3-я ступень =
        # 4*1250 = 5000) — в T0+150+5000: раньше их максимума не отпустит
        self.set_cfg(max_rotations_per_hour=3,
                     backoff_base=1250, backoff_max=100000)
        wem.record_rotation(SUBJ)
        self.clock.advance(60)
        wem.record_rotation(SUBJ)
        self.clock.advance(90)
        wem.record_rotation(SUBJ)   # next_at = T0+150+5000
        self.clock.advance(150)     # t=T0+300
        self.assertEqual(wem.next_rotation_at(SUBJ), T0 + 5150)
        allowed, reason = wem.rotation_allowed(SUBJ)
        self.assertFalse(allowed)
        self.assertEqual(reason, "часовой лимит: 3 из 3")  # лимит проверяется первым


# ═════════════════════════════════════════════════════════════════════════════
#  7. Generation-счётчики
# ═════════════════════════════════════════════════════════════════════════════
class TestGenerations(_Env):

    def test_bump_sequence(self):
        self.assertEqual(wem.generation(SUBJ), 0)      # нет — 0
        self.assertEqual(wem.bump_generation(SUBJ), 1)
        self.assertEqual(wem.bump_generation(SUBJ), 2)
        self.assertEqual(wem.generation(SUBJ), 2)
        self.assertEqual(wem.generation("unknown"), 0)
        self.assertEqual(self.store_json()["generations"][SUBJ], 2)

    def test_bump_empty_subject(self):
        self.assertEqual(wem.bump_generation(""), 0)


# ═════════════════════════════════════════════════════════════════════════════
#  8. Сброс при смене политики
# ═════════════════════════════════════════════════════════════════════════════
class TestResetPolicy(_Env):

    def test_first_reset_then_stable(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        wem.record_rotation(SUBJ)
        wem.bump_generation(SUBJ)
        # первый вызов: сохранённого fp ещё нет → сброс (и фиксация fp)
        self.assertTrue(wem.reset_if_policy_changed())
        self.assertIsNone(wem.is_rejected("gemini", IP_A))
        self.assertEqual(wem.rotations_last_hour(SUBJ), 0)
        self.assertEqual(wem.generation(SUBJ), 1)   # generations переживают
        # fp зафиксирован: без смены политики — False
        self.assertFalse(wem.reset_if_policy_changed())
        self.assertEqual(self.store_json()["policy_fp"],
                         wem.policy_fingerprint())

    def test_cfg_change_resets_memory(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        wem.record_rotation(SUBJ)
        wem.reset_if_policy_changed()
        # снова накопили и сменили политику (bad_ip_ttl через мок state)
        wem.remember_rejection("openai", IP_A, "CAPTCHA")
        wem.record_rotation(SUBJ)
        self.set_cfg(bad_ip_ttl=7200)
        self.assertTrue(wem.reset_if_policy_changed())
        self.assertIsNone(wem.is_rejected("openai", IP_A))
        self.assertEqual(wem.rotations_last_hour(SUBJ), 0)
        # новый fp записан, повторный вызов — тихий False
        self.assertFalse(wem.reset_if_policy_changed())

    def test_cfg_change_only_memory_enabled_no_reset(self):
        # memory_enabled НЕ входит в fingerprint: выключатель не стирает
        # накопленную политику — это не «порог», а режим эксплуатации
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        wem.reset_if_policy_changed()
        self.set_cfg(memory_enabled=False)
        self.assertFalse(wem.reset_if_policy_changed())


# ═════════════════════════════════════════════════════════════════════════════
#  9. Хранилище: форматы, повреждения, права, roundtrip
# ═════════════════════════════════════════════════════════════════════════════
class TestStorage(_Env):

    def test_corrupted_json_starts_empty_then_repaired(self):
        self.store_file.parent.mkdir(parents=True, exist_ok=True)
        self.store_file.write_text("{не JSON вообще", encoding="utf-8")
        # мусор → тихо пустое состояние (WARN в лог)
        self.assertIsNone(wem.is_rejected("gemini", IP_A))
        self.assertEqual(wem.rejected_list(), [])
        self.assertTrue(self._warned("повреждено"))
        # следующая запись чинит файл
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        self.assertIsNotNone(wem.is_rejected("gemini", IP_A))
        self.assertEqual(self.store_json()["rejected"][IP_A]["gemini"]["count"], 1)

    def test_store_format(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        wem.record_rotation(SUBJ)
        wem.bump_generation(SUBJ)
        data = self.store_json()
        self.assertEqual(data["version"], 1)
        self.assertIn("policy_fp", data)
        self.assertGreater(data["updated"], 0)
        self.assertEqual(
            set(data["rejected"][IP_A]["gemini"]),
            {"reason", "count", "first_at", "last_at", "until"})
        self.assertEqual(
            set(data["rotations"][SUBJ]),
            {"window", "streak", "last_at", "next_at"})
        self.assertEqual(data["generations"], {SUBJ: 1})

    def test_permissions_0600_and_no_tmp_leftovers(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        self.assertEqual(stat_mod.S_IMODE(self.store_file.stat().st_mode), 0o600)
        # повторная запись сохраняет права и не оставляет tmp-хвостов
        wem.remember_rejection("openai", IP_A, "CAPTCHA")
        self.assertEqual(stat_mod.S_IMODE(self.store_file.stat().st_mode), 0o600)
        self.assertEqual(list(self.tmp.glob("*.tmp*")), [])

    def test_roundtrip_process_restart(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        wem.record_rotation(SUBJ)
        wem.bump_generation(SUBJ)
        # «перезапуск процесса»: чистим in-memory копию — все функции
        # обязаны читать заново из файла
        wem._MEM.clear()
        self.assertIsNotNone(wem.is_rejected("gemini", IP_A))
        self.assertEqual(wem.rotations_last_hour(SUBJ), 1)
        self.assertEqual(wem.generation(SUBJ), 1)
        self.assertEqual(wem.next_rotation_at(SUBJ), T0 + 20)

    def test_missing_file_reads_as_empty(self):
        self.assertIsNone(wem.is_rejected("gemini", IP_A))
        self.assertEqual(wem.rejected_list(), [])
        self.assertEqual(wem.rotations_last_hour(SUBJ), 0)
        self.assertEqual(wem.rotation_allowed(SUBJ), (True, ""))
        # чистые чтения не создают файл
        self.assertFalse(self.store_file.exists())


# ═════════════════════════════════════════════════════════════════════════════
#  10. CLI --prune
# ═════════════════════════════════════════════════════════════════════════════
class TestCLI(_Env):

    def test_cli_prune_prints_removed_exit0(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")   # until=T0+3600
        self.clock.advance(500)
        wem.remember_rejection("openai", IP_A, "CAPTCHA")   # until=T0+4100
        self.clock.advance(3501)                            # t=T0+4001
        out = io.StringIO()
        with redirect_stdout(out):
            rc = wem._cli_prune()
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn(IP_A, text)
        self.assertIn("gemini", text)      # печатает удалённые
        self.assertNotIn("openai", text)   # живая не удалена
        self.assertEqual(self.store_json()["rejected"][IP_A].keys(),
                         {"openai"})

    def test_cli_prune_empty_exit0(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = wem._cli_prune()
        self.assertEqual(rc, 0)  # пустая чистка — не повод для писем cron'у
        self.assertEqual(wem.prune(), 0)


# ═════════════════════════════════════════════════════════════════════════════
#  11. TUI
# ═════════════════════════════════════════════════════════════════════════════
class TestTUI(_Env):

    def _run_menu(self, inputs, action=None):
        out = io.StringIO()
        with patch("builtins.input", side_effect=inputs), \
             patch("os.system", lambda *a, **k: 0), \
             patch.object(wem.time, "sleep", lambda s: None), \
             redirect_stdout(out):
            if action is None:
                wem.do_manage_exit_memory()
            else:
                action()
        return out.getvalue()

    def test_render_smoke_exit0(self):
        text = self._run_menu(["0"])
        self.assertIn("ПАМЯТЬ ВЫХОДОВ", text)
        self.assertIn("← Назад", text)

    def test_render_table_cap_and_more_counter(self):
        # 15 живых записей при капе 12: «…и ещё 3»
        for i in range(1, 16):
            wem.remember_rejection("gemini", f"162.159.7.{i}", "REFUSED")
        wem.record_rotation(SUBJ)
        text = self._run_menu(["0"])
        self.assertIn("…и ещё 3", text)
        self.assertEqual(text.count("· x1 ·"), wem.TUI_MAX_ROWS)
        self.assertIn(SUBJ, text)  # блок лимитов по subject'ам отрисован

    def test_menu_forget_ip_action(self):
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        wem.remember_rejection("openai", IP_A, "CAPTCHA")
        text = self._run_menu(["1", IP_A, "", "0"])
        self.assertEqual(wem.is_rejected("gemini", IP_A), None)
        self.assertEqual(self.store_json()["rejected"], {})

    def test_settings_bad_ip_ttl_saved_to_state_json(self):
        text = self._run_menu(["4", "1", "7200", "", "0", "0"])
        self.assertIn("НАСТРОЙКИ", text)
        sect = json.loads(self.state_json.read_text())[wem.EXIT_MEMORY_STATE_KEY]
        self.assertEqual(sect["bad_ip_ttl"], 7200.0)
        self.assertEqual(wem.exit_memory_cfg()["bad_ip_ttl"], 7200.0)
        # смена политики (TTL) — следующий reset обязан сработать
        wem.remember_rejection("gemini", IP_A, "REFUSED")
        self.assertTrue(wem.reset_if_policy_changed())

    def test_settings_invalid_value_not_saved(self):
        self._run_menu(["4", "1", "abc", "0", "0"])
        self.assertFalse(self.state_json.exists())  # ничего не записано
        self.assertEqual(wem.exit_memory_cfg()["bad_ip_ttl"], 3600)

    def test_settings_memory_toggle(self):
        self._run_menu(["4", "6", "n", "", "0", "0"])
        sect = json.loads(self.state_json.read_text())[wem.EXIT_MEMORY_STATE_KEY]
        self.assertIs(sect["memory_enabled"], False)
        self.assertFalse(wem.exit_memory_cfg()["memory_enabled"])
        self.assertIsNone(wem.remember_rejection("gemini", IP_A, "REFUSED"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
