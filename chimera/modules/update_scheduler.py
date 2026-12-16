"""
chimera/modules/update_scheduler.py
─────────────────────────────────────────────────────────────────────────────
Авто-апдейтер Chimera: кастомное расписание + периодические проверки репо.

Зачем (фичареквест 05.12.2026): обновляться можно было только руками (1→U→1)
или фиксированной ночью 04:30 (updater.cron_tick). Владелец хочет планировать
сам: «например, обновление в 5 утра каждый день» + «в течение дня с
интервалом, скажем в час, проверять апдейты в репо — если появляются,
предлагать скачивать свежий код».

Как устроено — ДВА cron-файла, РАЗНЫЕ роли:
  • /etc/cron.d/chimera-auto-update  — АВТО-ПРИМЕНЕНИЕ (git pull --ff-only)
    в заданное время/дни. Файл — собственность updater.py (manage_cron),
    но расписание (время/дни) теперь читается из настроек этого модуля:
    updater.manage_cron() лениво делегирует сюда manage_apply_cron().
  • /etc/cron.d/chimera-update-check — ПЕРИОДИЧЕСКАЯ ПРОВЕРКА (git fetch,
    БЕЗ pull) с настраиваемым интервалом (15 мин … 12 ч):
      python3 .../update_scheduler.py --check
    check_tick() зовёт updater.update_info(refresh=True) — тот же fetch +
    сравнение + запись кэша, что и пункт 1→U: подсказка «Доступно
    обновление» в главном меню TUI всплывает сама, кэш всегда свежий.

Предложение «скачать свежий код» (check нашёл behind>0):
  • TUI — строка-подсказка в главном меню (update_hint_line, из кэша);
  • Telegram — tg_notify_event("chimera_update_offer"): сколько коммитов,
    топ-3 subject'а, как обновиться (1→U→1 сейчас / дождаться HH:MM).
    Анти-спам: одна волна origin-HEAD = одно уведомление (запоминаем sha
    в schedule.last_notified_remote; behind=0 сбрасывает — новая волна
    позже даст новое предложение).
  Сама проверка НИКОГДА не тянет код: применение — только по расписанию
  (cron_tick, ff-only, чистое дерево) или руками с подтверждением.

Настройки — ключ "schedule" в общем кэше апдейтера
(/var/lib/xray-installer/update_check.json, канон автономности updater.py:
в state.json ядра ничего не пишем). Включённость каждой задачи = наличие
её cron-файла (файл — истина), в настройках — только параметры:
    apply_time      "04:30"     время авто-применения
    apply_days      "*"         дни: "*" / "1-5" / "0,6" / "1,3,5"
    interval_min    60          интервал проверок (мин)
    notify_offer    True        TG «найдено обновление»
    notify_applied  True        TG «обновление применено»
    last_notified_remote ""     anti-spam: sha последней предложенной волны
    last_check_ts   0           ts последней проверки (для меню)
    last_check_behind 0         behind последней проверки

Меню (Раздел 1 → U → S): боксы/рамки, статус, вкл/выкл обеих задач,
пресеты времени/дней/интервала + ручной ввод с валидацией, уведомления,
«проверить сейчас», лог, синк cron-файлов. Все вводы EOF-безопасны
(канон icmp_gate._ig_input — диалоги обязаны выдерживать пайп).

Cron-генерация (тестируемые чистые функции):
  • apply_cron_expr()    "05:00"+"1-5" → "0 5 * * 1-5"
  • interval_cron_expr() 60 → "0 */1 * * *"; 15 → "*/15 * * * *";
    90 → None (cron не умеет «каждые 90 мин» честно — меню не предлагает)

Безопасность (зеркалит политику updater.py):
  • проверка только fetch'ит; применение только ff-only;
  • никогда не reset --hard / force;
  • уведомления — через общий конвейер tg_notify_event (выключаются
    в меню TG: «Chimera: найдено обновление» / «применено (авто/вручную)» /
    «не применено» / «пульс ночи»).
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Optional

# При запуске файла НАПРЯМУЮ (`python3 .../update_scheduler.py --check`
# из cron) sys.path[0] — chimera/modules/, пакет chimera не виден.
# Корень вычисляем от пути файла (паттерн updater.py / warp.py).
if __name__ == "__main__":
    _project_root = Path(__file__).resolve().parent.parent.parent
    if str(_project_root) not in sys.path:
        sys.path.insert(0, str(_project_root))

from chimera.modules import updater
from chimera.modules.box_renderer import (
    _box_top, _box_row, _box_sep, _box_bottom, _box_item, _box_back,
    _box_desc, _box_info, _box_warn, _box_ok, _box_dim,
    RED, GREEN, YELLOW, CYAN, DIM, NC,
)

# ── Константы ────────────────────────────────────────────────────────────────
MODULE_PATH      = Path(__file__).resolve()
CHECK_CRON_FILE  = Path("/etc/cron.d/chimera-update-check")

# Канонический корень установки флота: все системные обвязки (cron,
# wrappers, сервисы) ссылаются на /opt/chimera. Инцидент 13.12.2026:
# sync-запуск модуля из ВРЕМЕННОГО клона репо (санитизация истории)
# прописал в /etc/cron.d/chimera-update-check путь темп-клона — после
# удаления клона почасовая проверка обновлений молча умерла (cron
# запускал несуществующий путь). Cron-файл переживает процесс и
# обязан указывать на долгоживущий экземпляр.
CANONICAL_ROOT   = Path("/opt/chimera")

# Ключ настроек в общем кэше апдейтера (updater.CACHE_FILE)
SCHED_KEY        = "schedule"

# Дефолты настроек (параметры; вкл/выкл = наличие cron-файлов)
DEFAULT_TIME     = "04:30"     # канон updater.CRON_SCHEDULE — «30 4 * * *»
DEFAULT_DAYS     = "*"
DEFAULT_INTERVAL = 60          # мин — «скажем, в час» (фичареквест)

# Пресеты интервала проверок: (минуты, человекочитаемо)
INTERVAL_PRESETS = [
    (15,  "каждые 15 минут"),
    (30,  "каждые 30 минут"),
    (60,  "каждый час"),
    (120, "каждые 2 часа"),
    (180, "каждые 3 часа"),
    (360, "каждые 6 часов"),
    (720, "каждые 12 часов"),
]

# Пресеты времени авто-применения (ночь — окно наименьшей нагрузки).
# 04:30 — канон updater.py; остальное — вокруг него.
TIME_PRESETS = ["00:30", "01:00", "02:00", "03:00",
                "04:00", "04:30", "05:00", "05:30", "06:00", "07:00"]

# Ночное окно чужих автообновлений (для инфо-строки при выборе времени):
# гео 03:00 (вс), H2 03:00, Xray 03:30, WPP 03:30, DNSCrypt 04:10.
NIGHT_WINDOW_INFO = ("03:00–04:30 — окно других автообновлений: GeoIP 03:00, "
                     "Hysteria2 03:00, Xray 03:30, WPP 03:30, DNSCrypt 04:10")

# Дни недели: русские имена → cron-dow (0 и 7 = воскресенье)
_DAY_NAMES = {"пн": 1, "вт": 2, "ср": 3, "чт": 4, "пт": 5,
              "сб": 6, "вс": 0, "mon": 1, "tue": 2, "wed": 3,
              "thu": 4, "fri": 5, "sat": 6, "sun": 0}
_DAY_SHORT = {1: "пн", 2: "вт", 3: "ср", 4: "чт", 5: "пт", 6: "сб", 0: "вс"}

DEFAULT_SCHEDULE = {
    "apply_time":     DEFAULT_TIME,
    "apply_days":     DEFAULT_DAYS,
    "interval_min":   DEFAULT_INTERVAL,
    "notify_offer":   True,
    "notify_applied": True,
    "notify_failure": True,     # сбой/пропуск планового применения (05.12)
    "notify_noop":    False,    # пульс «сработало, обновлений нет»
    "last_notified_remote": "",
    "last_check_ts":  0,
    "last_check_behind": 0,
}


# ── Вспомогательные (в стиле updater.py) ─────────────────────────────────────
def _ok(msg: str)   -> None: print(f"  {GREEN}✓{NC} {msg}")
def _info(msg: str) -> None: print(f"  {CYAN}[i]{NC} {msg}")
def _warn(msg: str) -> None: print(f"  {YELLOW}⚠{NC} {msg}")
def _err(msg: str)  -> None: print(f"  {RED}✗{NC} {msg}")


def _pause() -> None:
    """EOF/Ctrl+C-безопасная пауза (канон updater._pause)."""
    try:
        input(f"{DIM}Enter - назад...{NC}")
    except (EOFError, KeyboardInterrupt):
        pass


def _esc(s: str) -> str:
    """HTML-экранирование для TG-сообщений (subject'ы коммитов — произвольные)."""
    return (str(s or "").replace("&", "&amp;")
                         .replace("<", "&lt;").replace(">", "&gt;"))


def _ago_str(ts: int) -> str:
    """Человекочитаемое «когда было» для строки статуса меню."""
    try:
        ts = int(ts or 0)
    except (TypeError, ValueError):
        return "—"
    if ts <= 0:
        return "никогда"
    d = int(time.time()) - ts
    if d < 60:
        return "только что"
    if d < 3600:
        return f"{d // 60} мин назад"
    if d < 86400:
        return f"{d // 3600} ч назад"
    return time.strftime("%d.%m %H:%M", time.localtime(ts))


# ── Настройки (ключ "schedule" в общем кэше апдейтера) ──────────────────────
def sched_settings() -> dict:
    """Текущие настройки расписания: DEFAULT_SCHEDULE, поверх — ключ
    "schedule" из кэша (только известные поля; битые значения игнорируются
    — дефолт надёжнее падения меню). Диск НЕ пишет."""
    out = dict(DEFAULT_SCHEDULE)
    raw = updater._read_cache().get(SCHED_KEY)
    if isinstance(raw, dict):
        for k in out:
            if k in raw and raw[k] is not None:
                out[k] = raw[k]
    return out


def save_sched(**patch) -> dict:
    """Мержит поля в cache["schedule"] и синкронит cron-файлы.

    Пишет атомарно через updater._write_cache (tmp + rename), сохраняя
    прочие ключи кэша (autocheck, подсказка меню, pending_restart).
    Возвращает итоговые настройки.
    """
    cache = updater._read_cache()
    cur = dict(DEFAULT_SCHEDULE)
    if isinstance(cache.get(SCHED_KEY), dict):
        cur.update({k: v for k, v in cache[SCHED_KEY].items()
                    if k in DEFAULT_SCHEDULE})
    cur.update(patch)
    cache[SCHED_KEY] = cur
    updater._write_cache(cache)
    sync_apply_cron()
    sync_check_cron()
    return cur


# ── Парсеры (чистая логика — тестируемая) ───────────────────────────────────
def parse_time(s: str) -> Optional[str]:
    """«HH:MM» → нормализованный «HH:MM»; мусор/вне диапазона → None.

    Принимает 5:7 → «05:07» (пользователь без ведущего нуля).
    """
    try:
        parts = str(s or "").strip().split(":")
        if len(parts) != 2:
            return None
        hh, mm = int(parts[0]), int(parts[1])
        if not (0 <= hh <= 23 and 0 <= mm <= 59):
            return None
        return f"{hh:02d}:{mm:02d}"
    except (ValueError, AttributeError):
        return None


def parse_days(s: str) -> Optional[str]:
    """Дни недели → cron-dow поле; мусор → None.

    Принимает: "" / "*" / "ежедневно" → "*"; "будни" → "1-5";
    "выходные" → "0,6"; списки «пн,ср,пт» / «1 3 5» (запятая/пробел);
    диапазоны «пн-ср» / «1-5» (раскрываются); 7 ≡ 0 (вс). Нормализация:
    уникальные дни по возрастанию (0 в конец — cron-канон вс=0);
    полный набор 1-5 сжимается в «1-5».
    """
    raw = str(s or "").strip().lower()
    if raw in ("", "*", "ежедневно", "каждый день", "daily"):
        return "*"
    if raw in ("будни", "по будням", "weekdays"):
        return "1-5"
    if raw in ("выходные", "по выходным", "weekend"):
        return "6,0"        # канон: вс (0) — в конце

    days: list = []
    for chunk in raw.replace(",", " ").split():
        if "-" in chunk:
            a, _, b = chunk.partition("-")
            ka, kb = _day_num(a), _day_num(b)
            if ka is None or kb is None:
                return None
            if ka <= kb:
                days.extend(range(ka, kb + 1))
            else:
                # перенос недели: «пт-вс» = 5,6,0; «сб-пт» = 6,0,1,…,5
                days.extend(range(ka, 7))
                days.extend(range(0, kb + 1))
        else:
            d = _day_num(chunk)
            if d is None:
                return None
            days.append(d)
    if not days:
        return None
    uniq = sorted(set(days), key=lambda d: (d == 0, d))  # 0 (вс) — в конец
    if len(uniq) == 7:
        return "*"                     # все 7 дней = ежедневно
    if uniq == [1, 2, 3, 4, 5]:
        return "1-5"
    return ",".join(str(d) for d in uniq)


def _day_num(tok: str) -> Optional[int]:
    if tok in _DAY_NAMES:
        return _DAY_NAMES[tok]
    try:
        n = int(tok)
    except ValueError:
        return None
    if n == 7:
        return 0
    return n if 0 <= n <= 6 else None


def days_human(dow: str) -> str:
    """Cron-dow → человекочитаемо (для меню/TG): «ежедневно», «пн–пт»…"""
    if dow in ("*",):
        return "ежедневно"
    if dow == "1-5":
        return "по будням"
    if dow in ("0,6", "6,0"):
        return "по выходным"
    names = []
    for part in dow.split(","):
        if "-" in part:
            a, _, b = part.partition("-")
            ka, kb = _day_num(a), _day_num(b)
            if ka is not None and kb is not None:
                names.append(f"{_DAY_SHORT.get(ka, a)}–{_DAY_SHORT.get(kb, b)}")
                continue
        d = _day_num(part)
        names.append(_DAY_SHORT.get(d, part) if d is not None else part)
    return ", ".join(names)


def apply_cron_expr(settings: dict) -> str:
    """Настройки → cron-выражение авто-применения: «M H * * DOW».

    Битые значения молча заменяются каноном 04:30 / «*» — cron обязан
    получиться валидным в любом состоянии кэша.
    """
    t = parse_time(str(settings.get("apply_time") or "")) or DEFAULT_TIME
    hh, mm = t.split(":")
    d = settings.get("apply_days")
    d = parse_days(str(d)) if d is not None else None
    dow = d or DEFAULT_DAYS
    return f"{int(mm)} {int(hh)} * * {dow}"


def interval_cron_expr(minutes: int) -> Optional[str]:
    """Интервал (мин) → cron-выражение проверки; None = cron не умеет.

    Поддерживается честно: N<60 из {10,15,20,30} → «4-59/N»;
    60≤N≤720 кратно 60 → «4 */N/60». «Каждые 90 минут» cron'ом
    не выражается без двойного срабатывания — возвращаем None, меню
    предлагает только поддерживаемые значения.

    Смещение с ровного :00 (багрепорт 16.12.2026): проверка апдейтера
    ложилась в ту же секунду с остальными cron-задачами ноды
    (xray-autoban, tg-monitor, steal-sample, traffic-snapshot,
    bandwidth-sample — 6 задач на 1 vCPU) — теперь своя минута (:04).
    """
    try:
        m = int(minutes)
    except (TypeError, ValueError):
        return None
    if m in (10, 15, 20, 30):
        return f"4-59/{m} * * * *"
    if 60 <= m <= 720 and m % 60 == 0:
        return f"4 */{m // 60} * * *"
    return None


def interval_human(minutes: int) -> str:
    """Интервал (мин) → человекочитаемо (для меню)."""
    m = int(minutes or 0)
    if m < 60:
        return f"каждые {m} мин"
    h, rem = divmod(m, 60)
    if rem:
        return f"каждые {m} мин"
    word = {1: "каждый час", 2: "каждые 2 часа", 3: "каждые 3 часа"}.get(h)
    return word or f"каждые {h} ч"


# ── Cron-файлы ───────────────────────────────────────────────────────────────
def _cron_module_path(module_file: Path) -> Optional[Path]:
    """Путь модуля для cron-команды: долгоживущий экземпляр.

    Приоритет: канонический /opt/chimera (если жив) → сам module_file.
    Путь во временном каталоге (/tmp, /var/tmp) без живого канона —
    None: лучше не писать cron, чем написать мёртвый (инцидент
    13.12.2026 — см. CANONICAL_ROOT). В тестах (CHIMERA_TEST_ISOLATE)
    канон невидим → возвращается module_file, как раньше — ассерты
    на MODULE_PATH не меняются.
    """
    try:
        mod = Path(module_file)
        canon = CANONICAL_ROOT / "chimera" / "modules" / mod.name
        if canon.is_file():
            return canon
    except Exception:
        pass
    s = str(module_file)
    if s.startswith("/tmp/") or s.startswith("/var/tmp/"):
        return None
    return Path(module_file)


def _write_cron_file(path: Path, expr: str, flag: str, comment: str) -> bool:
    """Атомарная запись cron-файла (tmp + rename, паттерн _write_cache)."""
    mod = _cron_module_path(MODULE_PATH)
    if mod is None:
        return False
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".cron.tmp")
        tmp.write_text(
            f"# {comment} — Chimera Project\n"
            f"{expr} root {sys.executable} {mod} {flag}"
            f" >/dev/null 2>&1\n",
            encoding="utf-8")
        tmp.replace(path)
        path.chmod(0o644)
        return True
    except Exception:
        return False


def check_cron_enabled() -> bool:
    return CHECK_CRON_FILE.exists()


def manage_check_cron(enable: bool) -> bool:
    """Установка/снятие периодической проверки (паттерн manage_cron).

    Интервал — из настроек; неподдерживаемый интервал → дефолт 60 мин
    (честный фолбэк: файл обязан быть рабочим).
    """
    try:
        if not enable:
            CHECK_CRON_FILE.unlink(missing_ok=True)
            return True
        sched = sched_settings()
        expr = interval_cron_expr(sched.get("interval_min")) \
            or interval_cron_expr(DEFAULT_INTERVAL)
        return _write_cron_file(
            CHECK_CRON_FILE, expr, "--check",
            "Chimera update check: periodic git fetch (update_scheduler.py)")
    except Exception:
        return False


def manage_apply_cron(enable: bool) -> bool:
    """Установка/снятие авто-ПРИМЕНЕНИЯ (файл — updater.CRON_FILE, но
    расписание — из настроек этого модуля; вызывается из
    updater.manage_cron, который остаётся публичным API).
    """
    try:
        path = updater.CRON_FILE          # динамически — патчится в тестах
        if not enable:
            path.unlink(missing_ok=True)
            return True
        expr = apply_cron_expr(sched_settings())
        mod = _cron_module_path(updater.MODULE_PATH)
        if mod is None:
            return False
        content = (f"# Chimera auto-update (git pull --ff-only) — updater.py\n"
                   f"{expr} root {sys.executable} {mod} --cron"
                   f" >/dev/null 2>&1\n")
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".cron.tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(path)
        path.chmod(0o644)
        return True
    except Exception:
        return False


def sync_apply_cron() -> None:
    """Перезаписывает установленный apply-cron под текущие настройки.

    НЕ устанавливает снятый (вкл/выкл — только пользователем);
    изменения времени/дней подхватываются установленным файлом сразу.
    """
    try:
        if updater.CRON_FILE.exists():
            manage_apply_cron(True)
    except Exception:
        pass


def sync_check_cron() -> None:
    """Аналог sync_apply_cron для check-cron (интервал)."""
    try:
        if CHECK_CRON_FILE.exists():
            manage_check_cron(True)
    except Exception:
        pass


def schedule_summary() -> str:
    """Короткая строка расписания для TASKS планировщика (_core.py)."""
    sched = sched_settings()
    expr = apply_cron_expr(sched)
    t = parse_time(str(sched.get("apply_time") or "")) or DEFAULT_TIME
    return f"{t} {days_human(sched.get('apply_days') or '*')} (ff-only)"


def check_summary() -> str:
    """Короткая строка про периодическую проверку (TASKS)."""
    sched = sched_settings()
    return interval_human(int(sched.get("interval_min") or DEFAULT_INTERVAL))


# ── Telegram: предложение «скачать свежий код» ──────────────────────────────
def _tg_event(event: str, detail: str) -> bool:
    """tg_notify_event через ленивый импорт (тяжёлый tg_bot не грузим
    в cron-процессе без надобности; паттерн fw_guard)."""
    try:
        from chimera.modules.tg_bot import tg_notify_event
        tg_notify_event(event, detail)
        return True
    except Exception:
        return False


def build_offer_detail(info: dict, sched: dict) -> str:
    """HTML-текст предложения обновиться (деталь tg_notify_event).

    Чистая функция — тестируемая: количество, топ-3 коммита (с
    экранированием), подсказка «как скачать» с учётом включённого
    авто-применения (ждать HH:MM) или без него (только руками).
    """
    behind = int(info.get("behind", 0) or 0)
    lines = [f"Доступно обновление Chimera: <b>{behind} коммит(ов)</b>"]
    commits = info.get("new_commits") or []
    for sha, subject in commits[:3]:
        subj = str(subject)[:60] + ("…" if len(str(subject)) > 60 else "")
        lines.append(f"  <code>{_esc(str(sha)[:9])}</code> {_esc(subj)}")
    if len(commits) > 3:
        lines.append(f"  … и ещё {len(commits) - 3}")
    how = "TUI → Раздел 1 → U → 1 (подтверждение)"
    if updater.cron_enabled():
        t = parse_time(str(sched.get("apply_time") or "")) or DEFAULT_TIME
        how += f", либо дождаться авто-применения в {t}"
    lines.append(f"Обновиться: {how}")
    return "\n".join(lines)


def notify_offer(info: dict, sched: dict) -> bool:
    """Отправка предложения (событие chimera_update_offer)."""
    return _tg_event("chimera_update_offer", build_offer_detail(info, sched))


def build_applied_detail(old: str, new: str, count: int,
                         source: str = "auto") -> str:
    """HTML-текст отчёта о применённом обновлении (чистая функция).

    source: "auto" — плановое авто-применение (cron; текст прежний
    байт-в-байт — контракт тестов); "manual" — руками через TUI
    (Раздел 1 → U → 1), в т.ч. сразу после TG-предложения дневной
    проверки (кейс 05.12.2026: ручное обновление не сообщалось вовсе).
    """
    head = ("Обновление применено: " if source == "auto"
            else "Обновление применено (вручную, TUI): ")
    return (f"{head}<code>{_esc(str(old)[:9])}</code> → "
            f"<code>{_esc(str(new)[:9])}</code> (+{int(count)} коммит(ов)). "
            f"Перезапустите TUI: Раздел 1 → U → 1")


def notify_applied(old: str, new: str, count: int,
                   source: str = "auto") -> bool:
    """TG-отчёт после успешного применения обновления (событие
    chimera_update_applied).

    Вызывается из updater.cron_tick (авто, ленивый импорт — РОВНО три
    позиционных аргумента, контракт тестовых моков) и из
    updater.do_update_interactive (вручную, source="manual").
    Уведомление выключено настройкой → тихо пропускаем (механика
    events.<event> в telegram.json остаётся сверху — конвейер
    tg_notify_event).
    """
    try:
        if not sched_settings().get("notify_applied", True):
            return False
    except Exception:
        pass
    ok = _tg_event("chimera_update_applied",
                   build_applied_detail(old, new, count, source))
    try:  # волна применена — анти-спам-маркер сбрасываем
        save_sched(last_notified_remote="")
    except Exception:
        pass
    return ok


def build_failure_detail(reason: str) -> str:
    """HTML-текст «плановое обновление НЕ применено» (чистая функция)."""
    return (f"Плановое авто-обновление не применено: "
            f"{_esc(str(reason)[:300])}. "
            f"Разбор: TUI → Раздел 1 → U → 9 (лог {updater.LOG_FILE})")


def notify_failure(reason: str) -> bool:
    """TG-увед «ночное применение НЕ состоялось» (chimera_update_failed).

    Ветки cron_tick: fetch-ошибка / грязное дерево / ahead /
    pull-ошибка — раньше их видел только /var/log/chimera-update.log,
    молчание сломанного cron'а было неотличимо от молчания исправного.
    Выключается настройкой notify_failure (меню 1 → U → S) или
    событием в меню TG.
    """
    try:
        if not sched_settings().get("notify_failure", True):
            return False
    except Exception:
        pass
    return _tg_event("chimera_update_failed", build_failure_detail(reason))


def build_noop_detail(note: str) -> str:
    """HTML-текст пульса «запуск состоялся, применять нечего»."""
    return f"Плановое авто-обновление отработало: {_esc(str(note))}"


def notify_noop(note: str) -> bool:
    """Пульс «cron сработал, обновлений нет» (chimera_update_noop).

    ВЫКЛ по умолчанию (notify_noop): N нод × каждую ночь = шум;
    включается в меню 1 → U → S, кому нужен еженощный heartbeat.
    """
    try:
        if not sched_settings().get("notify_noop", False):
            return False
    except Exception:
        pass
    return _tg_event("chimera_update_noop", build_noop_detail(note))


# ── check_tick: точка входа cron (--check) ──────────────────────────────────
def check_tick() -> int:
    """Периодическая проверка: fetch + свежий кэш + предложение.

    Порядок: не-git → SKIP; update_info(refresh=True) (fetch, сравнение,
    кэш — подсказка главного меню оживает сама); ошибка сети → WARN;
    behind>0 и НОВАЯ волна origin-HEAD → TG-предложение (анти-спам:
    повторную ту же волну не шлём); behind=0 → сброс маркера волны.
    Ничего не пуллит, не перезапускает, rc=0 всегда (cron не должен
    генерить письма об ошибках проверки — это шум, не сбой).
    """
    log = updater._log_cron
    repo = updater.find_repo_root()
    if repo is None:
        log("CHECK SKIP: не git-установка")
        return 0

    info = updater.update_info(refresh=True)
    if info.get("error"):
        log(f"CHECK WARN: fetch не удался ({info.get('error')}): "
            f"{str(info.get('fetch_err') or '')[:120]}")
        return 0

    behind = int(info.get("behind", 0) or 0)
    remote = info.get("remote") or ""
    sched = sched_settings()
    sched["last_check_ts"] = int(time.time())
    sched["last_check_behind"] = behind

    if behind <= 0:
        # обновлений нет (или уже поставили): маркер волны сбрасываем —
        # следующая волна origin снова даст живое предложение
        sched["last_notified_remote"] = ""
        save_sched(**sched)
        log("CHECK OK: обновлений нет")
        return 0

    if remote and remote != str(sched.get("last_notified_remote") or ""):
        sched["last_notified_remote"] = remote
        save_sched(**sched)
        log(f"CHECK OK: найдено {behind} коммит(ов) — предложение")
        if sched.get("notify_offer", True):
            notify_offer(info, sched)
        else:
            log("CHECK INFO: TG-предложение выключено настройкой")
    else:
        save_sched(**sched)
        log(f"CHECK OK: позади {behind} (волна уже предложена)")
    return 0


# ── Меню (Раздел 1 → U → S) ─────────────────────────────────────────────────
def do_manage_schedule() -> None:
    """Подменю расписания обновлений: боксы, кастомизация, статус."""
    while True:
        os.system("clear")
        print()
        repo    = updater.find_repo_root()
        version = updater._current_version()
        cache   = updater._read_cache()
        sched   = sched_settings()
        apply_on  = updater.cron_enabled()
        check_on  = check_cron_enabled()

        _box_top("🗓️  РАСПИСАНИЕ ОБНОВЛЕНИЙ CHIMERA")
        _box_row()
        if repo:
            head = (cache.get("local") or "?")
            _box_row(f"  Установка: {CYAN}{repo}{NC}")
            _box_row(f"  Версия:    {CYAN}v{version}{NC}  "
                     f"{DIM}@ {str(head)[:9]}{NC}")
            behind = int(cache.get("behind", 0) or 0)
            if cache.get("error"):
                _box_row(f"  Проверка:  {YELLOW}последняя попытка не удалась"
                         f" ({cache.get('error')}){NC}")
            else:
                _box_row(f"  Позади origin: {CYAN}{behind} комм.{NC}  "
                         f"{DIM}проверено: "
                         f"{_ago_str(int(cache.get('fetched_at') or 0))}{NC}")
        else:
            _box_row(f"  {YELLOW}Установка без git — автообновление недоступно"
                     f" (bootstrap-архив){NC}")
        _box_row()

        at = parse_time(str(sched.get("apply_time") or "")) or DEFAULT_TIME
        ad = days_human(str(sched.get("apply_days") or "*"))
        iv = interval_human(int(sched.get("interval_min") or DEFAULT_INTERVAL))
        on  = lambda: f"{GREEN}вкл{NC}"    # noqa: E731
        off = lambda: f"{DIM}выкл{NC}"     # noqa: E731

        _box_row(f"  🌙  Авто-применение:     "
                 f"{on() if apply_on else off()}  {at} {ad}"
                 f"  {DIM}git pull --ff-only{NC}")
        _box_row(f"  🔍  Проверка обновлений: "
                 f"{on() if check_on else off()}  {iv}"
                 f"  {DIM}git fetch, без pull{NC}")
        _box_row(f"  📬  TG «найдено»:        "
                 f"{on() if sched.get('notify_offer', True) else off()}"
                 f"  {DIM}предложение скачать{NC}")
        _box_row(f"  ✅  TG «применено»:      "
                 f"{on() if sched.get('notify_applied', True) else off()}"
                 f"  {DIM}отчёт после обновления (авто/вручную){NC}")
        _box_row(f"  ⚠️  TG «не применено»:   "
                 f"{on() if sched.get('notify_failure', True) else off()}"
                 f"  {DIM}сбой/пропуск планового обновления{NC}")
        _box_row(f"  🌙  TG «пульс ночи»:     "
                 f"{on() if sched.get('notify_noop', False) else off()}"
                 f"  {DIM}«сработало, обновлений нет»{NC}")
        _box_row()
        _box_row(f"  {DIM}{updater.CRON_FILE}  "
                 f"[{'установлен' if apply_on else 'нет'}]{NC}")
        _box_row(f"  {DIM}{CHECK_CRON_FILE}  "
                 f"[{'установлен' if check_on else 'нет'}]{NC}")
        _box_sep()
        _box_item("1", "🌙  Авто-применение: "
                       f"{'выключить' if apply_on else 'включить'}")
        _box_item("2", "🕐  Время авто-применения "
                       f"{DIM}(сейчас: {at}){NC}")
        _box_item("3", "📅  Дни авто-применения "
                       f"{DIM}(сейчас: {ad}){NC}")
        _box_item("4", "🔍  Проверка обновлений: "
                       f"{'выключить' if check_on else 'включить'}")
        _box_item("5", "⏱  Интервал проверки "
                       f"{DIM}(сейчас: {iv}){NC}")
        _box_item("6", "📬  TG «найдено обновление»: "
                       f"{'выключить' if sched.get('notify_offer', True) else 'включить'}")
        _box_item("7", "✅  TG «обновление применено»: "
                       f"{'выключить' if sched.get('notify_applied', True) else 'включить'}")
        _box_item("8", "🧪  Проверить сейчас (fetch + предложение, без pull)")
        _box_item("9", "📜  Лог проверок и обновлений")
        _box_item("10", "⚠️  TG «не применено (сбой/пропуск)»: "
                        f"{'выключить' if sched.get('notify_failure', True) else 'включить'}")
        _box_item("11", "🌙  TG «пульс: обновлений нет»: "
                        f"{'включить' if not sched.get('notify_noop', False) else 'выключить'}")
        _box_item("S", "♻️  Синхронизировать cron-файлы с настройками")
        _box_sep()
        _box_back()
        _box_bottom()
        print()

        try:
            ch = input(f"{CYAN}Выбор: {NC}").strip().lower()
        except (EOFError, KeyboardInterrupt):
            break
        if ch in ("q", "", "0", "b"):
            break

        if ch == "1":
            _toggle_apply(apply_on)
        elif ch == "2":
            _menu_apply_time()
        elif ch == "3":
            _menu_apply_days()
        elif ch == "4":
            _toggle_check(check_on)
        elif ch == "5":
            _menu_interval()
        elif ch == "6":
            v = not sched.get("notify_offer", True)
            save_sched(notify_offer=v)
            _ok(f"TG «найдено»: {'вкл' if v else 'выкл'}")
            _pause()
        elif ch == "7":
            v = not sched.get("notify_applied", True)
            save_sched(notify_applied=v)
            _ok(f"TG «применено»: {'вкл' if v else 'выкл'}")
            _pause()
        elif ch == "10":
            v = not sched.get("notify_failure", True)
            save_sched(notify_failure=v)
            _ok(f"TG «не применено»: {'вкл' if v else 'выкл'}")
            _pause()
        elif ch == "11":
            v = not sched.get("notify_noop", False)
            save_sched(notify_noop=v)
            _ok(f"TG «пульс ночи»: {'вкл' if v else 'выкл'}")
            _pause()
        elif ch == "8":
            _check_now()
        elif ch == "9":
            _show_log()
        elif ch == "s":
            sync_apply_cron()
            sync_check_cron()
            _ok("cron-файлы переписаны под текущие настройки "
                "(установленные — на месте, снятые — не ставились)")
            _pause()
        else:
            _warn("Неверный выбор.")
            time.sleep(1)


def _toggle_apply(apply_on: bool) -> None:
    if apply_on:
        try:
            ans = input(f"{RED}Выключить авто-применение обновлений?{NC}"
                        f" [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = "n"
        if ans in ("y", "yes", "д", "да"):
            _ok("выключено") if updater.manage_cron(False) else \
                _err("не удалось снять cron-файл")
    else:
        at = parse_time(str(sched_settings().get("apply_time") or "")) \
            or DEFAULT_TIME
        try:
            ans = input(f"{CYAN}Включить авто-применение в {at} "
                        f"(git pull --ff-only)?{NC} [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = "n"
        if ans in ("y", "yes", "д", "да"):
            _ok(f"включено: {apply_cron_expr(sched_settings())} → "
                f"{updater.LOG_FILE}") if updater.manage_cron(True) else \
                _err("не удалось записать cron-файл")
    _pause()


def _menu_apply_time() -> None:
    """Время авто-применения: пресеты + ручной HH:MM с валидацией."""
    os.system("clear")
    print()
    cur = parse_time(str(sched_settings().get("apply_time") or "")) \
        or DEFAULT_TIME
    _box_top("🕐  ВРЕМЯ АВТО-ПРИМЕНЕНИЯ")
    _box_desc(f"Ежедневный git pull --ff-only в заданное время. "
              f"Сейчас: {cur}.")
    _box_row()
    _box_row(f"  {DIM}{NIGHT_WINDOW_INFO}{NC}")
    _box_row(f"  {DIM}Пересечения безопасны (разные подсистемы), но соседний"
             f" слот — ровнее.{NC}")
    _box_sep()
    for i, t in enumerate(TIME_PRESETS, 1):
        mark = f"  {GREEN}← сейчас{NC}" if t == cur else ""
        _box_item(str(i), f"{t}{mark}")
    _box_item("C", f" своё время HH:MM {DIM}(Enter — отмена){NC}")
    _box_sep()
    _box_back()
    _box_bottom()
    print()

    try:
        ch = input(f"{CYAN}Выбор: {NC}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return
    if ch in ("q", "", "0", "b"):
        return
    if ch == "c":
        try:
            t = input(f"{CYAN}Время HH:MM:{NC} ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        parsed = parse_time(t)
        if not parsed:
            _warn(f"«{t[:20]}» не похоже на HH:MM (00:00–23:59) — отмена")
            _pause()
            return
    elif ch.isdigit() and 1 <= int(ch) <= len(TIME_PRESETS):
        parsed = TIME_PRESETS[int(ch) - 1]
    else:
        _warn("Неверный выбор.")
        time.sleep(1)
        return
    save_sched(apply_time=parsed)
    _ok(f"время авто-применения: {parsed}"
        + (f"  {DIM}(cron уже установлен — переписан){NC}"
           if updater.cron_enabled() else ""))
    _pause()


def _menu_apply_days() -> None:
    """Дни авто-применения: пресеты + ручной список дней."""
    os.system("clear")
    print()
    cur = str(sched_settings().get("apply_days") or "*")
    _box_top("📅  ДНИ АВТО-ПРИМЕНЕНИЯ")
    _box_desc(f"В какие дни срабатывает расписание. Сейчас: "
              f"{days_human(cur)}.")
    _box_sep()
    _box_item("1", "ежедневно")
    _box_item("2", "по будням (пн–пт)")
    _box_item("3", "по выходным (сб, вс)")
    _box_item("4", "пн, ср, пт")
    _box_item("C", f" свой список {DIM}(пн вт ср / 1,3,5 / пн-ср; "
                   f"Enter — отмена){NC}")
    _box_sep()
    _box_back()
    _box_bottom()
    print()

    try:
        ch = input(f"{CYAN}Выбор: {NC}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return
    if ch in ("q", "", "0", "b"):
        return
    presets = {"1": "*", "2": "1-5", "3": "0,6", "4": "1,3,5"}
    if ch in presets:
        parsed = presets[ch]
    elif ch == "c":
        try:
            raw = input(f"{CYAN}Дни:{NC} ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        parsed = parse_days(raw)
        if not parsed:
            _warn(f"«{raw[:24]}» не разобрать (примеры: пн ср пт / "
                  f"1,3,5 / пн-ср / будни) — отмена")
            _pause()
            return
    else:
        _warn("Неверный выбор.")
        time.sleep(1)
        return
    save_sched(apply_days=parsed)
    _ok(f"дни авто-применения: {days_human(parsed)}")
    _pause()


def _menu_interval() -> None:
    """Интервал периодической проверки: пресеты + ручные минуты."""
    os.system("clear")
    print()
    cur = int(sched_settings().get("interval_min") or DEFAULT_INTERVAL)
    _box_top("⏱  ИНТЕРВАЛ ПРОВЕРКИ ОБНОВЛЕНИЙ")
    _box_desc("Как часто cron делает git fetch и обновляет кэш/подсказку "
              "главного меню. Найденное обновление НЕ скачивается само — "
              "приходят подсказка TUI и TG-предложение.")
    _box_sep()
    for i, (m, label) in enumerate(INTERVAL_PRESETS, 1):
        mark = f"  {GREEN}← сейчас{NC}" if m == cur else ""
        _box_item(str(i), f"{label}{mark}")
    _box_item("C", f" своё: минуты {DIM}(10–720; 15/30 или кратно часу; "
                   f"Enter — отмена){NC}")
    _box_sep()
    _box_back()
    _box_bottom()
    print()

    try:
        ch = input(f"{CYAN}Выбор: {NC}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return
    if ch in ("q", "", "0", "b"):
        return
    if ch == "c":
        try:
            raw = input(f"{CYAN}Минуты:{NC} ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        try:
            m = int(raw)
        except ValueError:
            m = 0
        if not interval_cron_expr(m):
            _warn("Поддерживаются: 10/15/20/30 мин или кратно часу "
                  "(1–12 ч) — cron не умеет «каждые 90 мин» без сбоев "
                  "ритма; отмена")
            _pause()
            return
        parsed = m
    elif ch.isdigit() and 1 <= int(ch) <= len(INTERVAL_PRESETS):
        parsed = INTERVAL_PRESETS[int(ch) - 1][0]
    else:
        _warn("Неверный выбор.")
        time.sleep(1)
        return
    save_sched(interval_min=parsed)
    _ok(f"интервал проверки: {interval_human(parsed)}"
        + (f"  {DIM}(cron уже установлен — переписан){NC}"
           if check_cron_enabled() else ""))
    _pause()


def _toggle_check(check_on: bool) -> None:
    if check_on:
        try:
            ans = input(f"{RED}Выключить периодическую проверку?{NC} "
                        f"[y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = "n"
        if ans in ("y", "yes", "д", "да"):
            _ok("выключено") if manage_check_cron(False) else \
                _err("не удалось снять cron-файл")
    else:
        iv = interval_human(int(sched_settings().get("interval_min")
                                or DEFAULT_INTERVAL))
        try:
            ans = input(f"{CYAN}Включить проверку каждые "
                        f"{iv}?{NC} [y/N]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            ans = "n"
        if ans in ("y", "yes", "д", "да"):
            _ok(f"включено: {interval_cron_expr(sched_settings().get('interval_min'))}"
                f" → проверки") if manage_check_cron(True) else \
                _err("не удалось записать cron-файл")
    _pause()


def _check_now() -> None:
    """Ручная проверка: тот же check_tick, но с боксом-результатом."""
    os.system("clear")
    print()
    _box_top("🧪  ПРОВЕРКА СЕЙЧАС")
    _box_row(f"  {DIM}git fetch origin … (без pull){NC}")
    _box_bottom()
    check_tick()
    print()
    info = updater.update_info(refresh=False)
    sched = sched_settings()
    _box_top("🧪  РЕЗУЛЬТАТ ПРОВЕРКИ")
    if info.get("error"):
        _box_warn(f"fetch не удался: {info.get('error')}")
        err = str(info.get("fetch_err") or "").strip()
        if err:
            for line in err.splitlines()[:3]:
                _box_row(f"  {DIM}{line.strip()[:88]}{NC}")
        _box_info("сеть/CF/credentials → повторите позже")
    else:
        behind = int(info.get("behind", 0) or 0)
        if behind <= 0:
            _box_ok(f"У вас последняя версия "
                    f"(v{updater._current_version()}).")
        else:
            _box_ok(f"Доступно обновление: {behind} коммит(ов)")
            _box_row()
            for sha, subject in (info.get("new_commits") or [])[:10]:
                subj = str(subject)[:58] + \
                       ("…" if len(str(subject)) > 58 else "")
                _box_row(f"  {DIM}{str(sha)[:9]:<9}{NC}  {subj}")
            _box_row()
            remote = str(info.get("remote") or "?")[:9]
            if str(info.get("remote") or "") == \
                    str(sched.get("last_notified_remote") or "X"):
                _box_dim("TG-предложение по этой волне уже отправлялось")
            elif sched.get("notify_offer", True):
                _box_dim("TG-предложение отправлено (если TG настроен)")
            else:
                _box_dim("TG-предложение выключено настройкой")
            _box_row()
            _box_info(f"скачать сейчас: Раздел 1 → U → 1 (до {remote})")
    _box_bottom()
    _pause()


def _show_log() -> None:
    """Лог проверок и обновлений (общий с updater — один файл)."""
    print()
    _box_top("📜  ЛОГ ПРОВЕРОК И ОБНОВЛЕНИЙ")
    log = updater.LOG_FILE
    if Path(log).exists():
        _box_row(f"  {DIM}{log} — последние 30 записей —{NC}")
        lines = Path(log).read_text(encoding="utf-8",
                                     errors="replace").splitlines()
        for line in lines[-30:]:
            _box_row(f"  {DIM}{line[:92]}{NC}")
    else:
        _box_info("лог пуст — проверок и обновлений ещё не было")
    _box_bottom()
    _pause()


# ══════════════════════════════════════════════════════════════════════════════
#  АВТОНОМНЫЙ ЗАПУСК (cron --check / диагностика --status / --sync)
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(check_tick())
    if "--sync" in sys.argv:
        sync_apply_cron()
        sync_check_cron()
        print("cron-файлы синхронизированы с настройками")
        sys.exit(0)
    if "--status" in sys.argv:
        print(json.dumps({
            "settings": sched_settings(),
            "apply_cron": {
                "file": str(updater.CRON_FILE),
                "enabled": updater.cron_enabled(),
                "expr": apply_cron_expr(sched_settings()),
            },
            "check_cron": {
                "file": str(CHECK_CRON_FILE),
                "enabled": check_cron_enabled(),
                "expr": interval_cron_expr(
                    sched_settings().get("interval_min")),
            },
        }, ensure_ascii=False, indent=1))
        sys.exit(0)
    # без аргументов — интерактивное меню (для отладки)
    do_manage_schedule()
