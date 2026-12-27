#!/usr/bin/env python3
"""
chimera/modules/warp_exit_memory.py
───────────────────────────────────────────────────────────────────────────────
ПАМЯТЬ ВЫХОДОВ WARP — отвергнутые выходные IP (bad-IP с TTL), лимиты и
backoff ротаций, generation-счётчики гонок. Анти-флаппер пулов/ротаций.

ЗАЧЕМ
─────
Перерегистрация/смена выхода часто даёт ТОТ ЖЕ выходной IP Cloudflare
(Anycast-пул) — без памяти получаем цикл «ротация → тот же IP → снова
отказ → ротация…» с ТГ-штормом владельцу. Модуль помнит:
  • какие выходные IP отвергнуты каким сервисом (Gemini REFUSED/CAPTCHA/
    DENIED, регион GL ≠ целевого и т.п.) — с TTL (по умолчанию 1 ч);
  • сколько ротаций сделано за последний час по каждому subject'у
    (пул/слот) — часовой лимит;
  • backoff-серию подряд идущих ротаций (экспонента base*2^(n-1) с капом)
    — после каждой успешной проверки серия сбрасывается;
  • generation-счётчик: наблюдение, снятое в generation N, аннулируется,
    если пока оно шло, кто-то сделал ротацию (generation стал N+1) —
    защита от устаревших вердиктов при гонках cron/ручных действий.

ИДЕОЛОГИЯ (пере-реализация паттернов, см. докстринг модуля):
одна подтверждённая ротация — не повод для второй; inconclusive — НИКОГДА
не основание для ротации; политика (TTL/лимиты) зашита в fingerprint —
при смене политики память честно сбрасывается, а не живёт со старыми
порогами.

ХРАНИЛИЩЕ
─────────
/var/lib/xray-installer/warp-exit-memory.json (0600, fcntl.flock,
атомарная замена): {version, policy_fp, rejected, rotations, generations,
updated}. Все функции НИКОГДА не бросают — при IO-ошибке деградируют в
памяти процесса с WARN в лог.

КОНФИГУРАЦИЯ (state.json → ключ "warp_exit_memory"; см. DEFAULT_CFG)
──────────────────────────────────────────────────────────────────────
bad_ip_ttl, max_rotations_per_hour, backoff_base, backoff_max,
rejection_threshold, memory_enabled — всё переопределяется без правки кода.

Точки входа:
    from chimera.modules.warp_exit_memory import (
        remember_rejection, is_rejected, forget, forget_all, rejected_list,
        prune, record_rotation, rotations_last_hour, rotation_allowed,
        next_rotation_at, health_ok, bump_generation, generation,
        exit_memory_cfg, do_manage_exit_memory,
    )
    CLI: python3 warp_exit_memory.py --prune   (cron-friendly)
"""
from __future__ import annotations

import fcntl
import hashlib
import itertools
import json
import os
import sys
import time
from pathlib import Path
from typing import Callable, Optional

if __name__ == "__main__":
    _project_root = Path(__file__).resolve().parent.parent.parent
    if str(_project_root) not in sys.path:
        sys.path.insert(0, str(_project_root))

from chimera.modules.box_renderer import (
    _box_top, _box_row, _box_sep, _box_bottom, _box_kv,
    RED, GREEN, BLUE, CYAN, YELLOW, DIM, NC,
)

# ── Хранилище и ключ state.json ───────────────────────────────────────────────
EXIT_MEMORY_FILE = Path("/var/lib/xray-installer/warp-exit-memory.json")
EXIT_MEMORY_STATE_KEY = "warp_exit_memory"
EXIT_MEMORY_VERSION = 1

# ── Дефолты конфигурации (переопределяются state.json["warp_exit_memory"]) ───
DEFAULT_CFG: dict = {
    "bad_ip_ttl": 3600,            # с: сколько выходной IP считается отвергнутым
    "max_rotations_per_hour": 12,  # ротаций в час на subject (жёсткий лимит)
    "backoff_base": 20.0,          # с: первая пауза между ротациями серии
    "backoff_max": 900.0,          # с: кап экспоненциальной паузы
    "rejection_threshold": 2,      # повторных отказов до «подозрительного» статуса в TUI
    "memory_enabled": True,        # главный выключатель памяти
}

# ── Капы высоты блоков TUI (длинные таблицы не должны растягивать экран) ─────
TUI_MAX_ROWS = 12        # строк таблицы отвергнутых выходов
TUI_MAX_SUBJECTS = 8    # строк блока лимитов по subject'ам

# Окно часового лимита: ротации старше WINDOW_SEC из окна выпадают.
WINDOW_SEC = 3600.0

# Уникальные tmp-имена для атомарной замены: pid различает процессы,
# монотонный счётчик — потоки/повторы внутри одного процесса (приём
# awgs_state_save: два одновременных писателя в ОДИН фиксированный tmp
# перемешивают JSON — инцидент «AWG 3.1 пропал после обновления»).
_TMP_SEQ = itertools.count()


# ═════════════════════════════════════════════════════════════════════════════
#  ВРЕМЯ — единая точка зависимости (патчится в тестах)
# ═════════════════════════════════════════════════════════════════════════════
def _now() -> float:
    """Текущее epoch-время. Вынесено в одну функцию, чтобы тесты и
    интеграторы фиксировали время одним патчем точки _now (аналог
    _FakeTime в test_warp.py), а не ловили каждый time.time() по коду."""
    return time.time()


# ═════════════════════════════════════════════════════════════════════════════
#  ЛЕНИВАЯ ПРИВЯЗКА К ЯДРУ + ЛОГ (канон warp.py: без top-level import)
# ═════════════════════════════════════════════════════════════════════════════
def _core_module():
    """Lazy import ядра (канон warp.py)."""
    import chimera._core as core
    return core


def _log(level: str, msg: str) -> None:
    """Только в файл лога; никогда не бросает (контракт модуля)."""
    try:
        _core_module().log_to_file(level, msg)
    except Exception:
        pass


def _info(msg: str) -> None:
    """Инфо в консоль + лог (для TUI/CLI; в не-tty цвета пустые)."""
    print(f"{CYAN}[INFO]{NC}  {msg}")
    _log("INFO", msg)


def _ok(msg: str) -> None:
    print(f"{GREEN}[OK]{NC}    {msg}")
    _log("SUCCESS", msg)


def _warn(msg: str) -> None:
    print(f"{YELLOW}[WARN]{NC}  {msg}")
    _log("WARN", msg)


# ═════════════════════════════════════════════════════════════════════════════
#  КОНФИГУРАЦИЯ (state.json → ключ "warp_exit_memory")
# ═════════════════════════════════════════════════════════════════════════════
def exit_memory_cfg() -> dict:
    """Эффективный конфиг: DEFAULT_CFG + валидные переопределения из
    state.json["warp_exit_memory"]. Невалидные ключи игнорируются с WARN."""
    cfg = dict(DEFAULT_CFG)
    try:
        core = _core_module()
        if core.STATE_FILE.exists():
            saved = json.loads(core.STATE_FILE.read_text()).get(EXIT_MEMORY_STATE_KEY) or {}
            if isinstance(saved, dict):
                for key, value in saved.items():
                    if key in cfg and isinstance(value, (int, float)) \
                            and not isinstance(value, bool) and value > 0:
                        cfg[key] = value
                    elif key == "memory_enabled" and isinstance(value, bool):
                        cfg[key] = value
                    elif key in cfg:
                        _log("WARN", f"warp_exit_memory: ключ {key} игнорирован (невалиден)")
    except Exception:
        pass
    return cfg


def policy_fingerprint() -> str:
    """SHA256 от значимых порогов политики: смена политики → сброс памяти."""
    cfg = exit_memory_cfg()
    payload = json.dumps({k: cfg[k] for k in
                          ("bad_ip_ttl", "max_rotations_per_hour",
                           "backoff_base", "backoff_max", "rejection_threshold")},
                         sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def _cfg_save(key: str, value) -> bool:
    """Записать ОДИН ключ настроек в state.json["warp_exit_memory"].

    Core-канал (как _warp_state_save_autonomously в warp.py): открыть r+
    под fcntl.flock, перечитать файл непосредственно перед записью,
    обновить только свой ключ — не затираем чужие ключи state.json
    (UUID пользователей и пр.), изменённые конкурентно."""
    try:
        core = _core_module()
        sf = core.STATE_FILE
        sf.parent.mkdir(parents=True, exist_ok=True)
        if not sf.exists():
            sf.write_text("{}", encoding="utf-8")
            sf.chmod(0o600)
        with sf.open("r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                content = f.read()
                try:
                    state = json.loads(content) if content.strip() else {}
                except Exception:
                    state = {}
                if not isinstance(state, dict):
                    state = {}
                sect = state.get(EXIT_MEMORY_STATE_KEY)
                if not isinstance(sect, dict):
                    sect = {}
                sect[key] = value
                state[EXIT_MEMORY_STATE_KEY] = sect
                f.seek(0)
                f.truncate()
                f.write(json.dumps(state, indent=2, ensure_ascii=False))
                f.flush()
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        return True
    except Exception as e:
        _log("WARN", f"warp_exit_memory: настройка {key} не сохранена "
                     f"({type(e).__name__}: {e})")
        return False


# ═════════════════════════════════════════════════════════════════════════════
#  ХРАНИЛИЩЕ — ЧТЕНИЕ
# ═════════════════════════════════════════════════════════════════════════════
def _empty_state() -> dict:
    """Пустое состояние канонической формы (см. докстринг модуля)."""
    return {
        "version": EXIT_MEMORY_VERSION,
        "policy_fp": "",
        "rejected": {},
        "rotations": {},
        "generations": {},
        "updated": 0.0,
    }


def _as_int(v) -> int:
    """Число из JSON или 0 (битые значения не должны рушить чтение)."""
    try:
        if isinstance(v, bool):
            return 0
        return int(v)
    except (TypeError, ValueError):
        return 0


def _as_float(v) -> float:
    try:
        if isinstance(v, bool):
            return 0.0
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _normalize(text: str) -> dict:
    """Сырой текст файла → валидное состояние с дефолтами.

    Любой мусор/повреждённый JSON → тихо пустое состояние + WARN (см.
    докстринг модуля): чтение обязано переживать половинную запись
    чужого писателя и ручную правку файла администратором."""
    state = _empty_state()
    if not text or not text.strip():
        return state  # пустой файл == пустое состояние (не «повреждён»)
    try:
        data = json.loads(text)
    except Exception:
        _log("WARN", "warp_exit_memory: хранилище повреждено (не JSON) — "
                     "начинаю с пустого состояния")
        return state
    if not isinstance(data, dict):
        _log("WARN", "warp_exit_memory: хранилище не словарь — "
                     "начинаю с пустого состояния")
        return state

    state["policy_fp"] = str(data.get("policy_fp") or "")

    rejected = data.get("rejected")
    if isinstance(rejected, dict):
        for ip, services in rejected.items():
            if not isinstance(ip, str) or not isinstance(services, dict):
                continue  # мусорную подзапись выкидываем, остальное живёт
            bucket: dict = {}
            for svc, entry in services.items():
                if not isinstance(svc, str) or not isinstance(entry, dict):
                    continue
                bucket[svc] = {
                    "reason": str(entry.get("reason", "") or ""),
                    "count": max(0, _as_int(entry.get("count"))),
                    "first_at": _as_float(entry.get("first_at")),
                    "last_at": _as_float(entry.get("last_at")),
                    "until": _as_float(entry.get("until")),
                }
            if bucket:
                state["rejected"][ip] = bucket

    rotations = data.get("rotations")
    if isinstance(rotations, dict):
        for subj, r in rotations.items():
            if not isinstance(subj, str) or not isinstance(r, dict):
                continue
            window = [float(t) for t in (r.get("window") or [])
                      if isinstance(t, (int, float)) and not isinstance(t, bool)]
            state["rotations"][subj] = {
                "window": window,
                "streak": max(0, _as_int(r.get("streak"))),
                "last_at": _as_float(r.get("last_at")),
                "next_at": _as_float(r.get("next_at")),
            }

    generations = data.get("generations")
    if isinstance(generations, dict):
        for subj, g in generations.items():
            if isinstance(subj, str):
                state["generations"][subj] = max(0, _as_int(g))
    return state


def _read_state() -> dict:
    """Чтение без записи. flock НЕ нужен: писатели меняют файл только
    атомарной заменой (tmp.replace), читатель видит либо старый, либо
    новый ЦЕЛИКОМ — частичного JSON не бывает. Файла нет/битый →
    пустое состояние; IO-ошибка → in-memory копия процесса (WARN)."""
    try:
        if not EXIT_MEMORY_FILE.exists():
            return _mem_state()
        return _normalize(EXIT_MEMORY_FILE.read_text(encoding="utf-8"))
    except Exception as e:
        _log("WARN", f"warp_exit_memory: чтение хранилища не удалось "
                     f"({type(e).__name__}: {e}) — беру память процесса")
        return _mem_state()


# ── In-memory копия: сюда деградируют чтения/правки при недоступном файле ────
_MEM: dict = {}


def _mem_remember(state: dict) -> None:
    """Сохранить копию состояния в памяти процесса (JSON-deepcopy —
    состояния всегда сериализуемы по построению)."""
    global _MEM
    try:
        _MEM = json.loads(json.dumps(state))
    except Exception:
        _MEM = {}


def _mem_state() -> dict:
    """Последнее известное состояние из памяти; пустое, если копии нет."""
    if _MEM:
        return _normalize(json.dumps(_MEM))
    return _empty_state()


# ═════════════════════════════════════════════════════════════════════════════
#  ХРАНИЛИЩЕ — ЗАПИСЬ (flock + атомарная замена tmp.replace + 0600)
# ═════════════════════════════════════════════════════════════════════════════
def _ensure_store_file() -> None:
    """Гарантировать существование файла-хранилища (0600): flock в _mutate
    идёт по открытому дескриптору — файл обязан существовать."""
    if EXIT_MEMORY_FILE.exists():
        return
    EXIT_MEMORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    EXIT_MEMORY_FILE.write_text("{}", encoding="utf-8")
    EXIT_MEMORY_FILE.chmod(0o600)


def _replace_state(state: dict) -> None:
    """Атомарная замена содержимого: уникальный tmp + fsync + replace +
    chmod 0600. Читатель никогда не видит половинную запись; при сбое
    между write и replace оригинал остаётся нетронутым (tmp убираем)."""
    tmp = EXIT_MEMORY_FILE.with_name(
        f"{EXIT_MEMORY_FILE.name}.tmp.{os.getpid()}.{next(_TMP_SEQ)}")
    try:
        data = json.dumps(state, indent=2, ensure_ascii=False)
        with tmp.open("w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(EXIT_MEMORY_FILE)
        EXIT_MEMORY_FILE.chmod(0o600)
    finally:
        tmp.unlink(missing_ok=True)  # после replace tmp уже не существует


def _mutate(mutator: Callable[[dict], object]):
    """Единственный канал правок хранилища. НИКОГДА не бросает.

    Последовательность под flock (как _cache_update в warp_scan_pools,
    но запись — атомарной заменой, как awgs_state_save): открыть →
    LOCK_EX → перечитать → mutator → сравнить «было/стало» → при
    изменении tmp+fsync+replace. Файл монопольно принадлежит модулю
    (никто другой его не пишет), flock закрывает окно между нашим cron
    --prune и ручными действиями в TUI.

    Правки нет (mutator не тронул состояние) — НЕ пишем и не двигаем
    "updated": чистые чтения сквозь _mutate (is_rejected без истёкших
    соседей) не перегревают диск.

    Сбой IO: файл не портится (замена атомарна — половины не бывает),
    mutator отрабатывает по in-memory копии, WARN в лог; результат
    вызова честен для вызывающего."""
    state: dict = {}
    ran = False
    result = None
    try:
        _ensure_store_file()
        with EXIT_MEMORY_FILE.open("r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                state = _normalize(f.read())
                before = json.dumps(state, sort_keys=True, ensure_ascii=False)
                result = mutator(state)
                ran = True
                after = json.dumps(state, sort_keys=True, ensure_ascii=False)
                if after != before:
                    state["updated"] = round(_now(), 3)
                    _replace_state(state)
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        _mem_remember(state)
        return result
    except Exception as e:
        if ran:
            # mutator уже отработал, сломалась запись: результат честен,
            # правка остаётся в памяти процесса, файл не тронут.
            _log("WARN", f"warp_exit_memory: запись не удалась "
                         f"({type(e).__name__}: {e}) — правка осталась в памяти процесса")
            _mem_remember(state)
            return result
        # До mutator не дошли (open/lock/чтение): честная деградация —
        # та же правка над in-memory копией, без записи.
        _log("WARN", f"warp_exit_memory: хранилище недоступно "
                     f"({type(e).__name__}: {e}) — правка деградирует в память процесса")
        state = _mem_state()
        try:
            result = mutator(state)
            _mem_remember(state)
            return result
        except Exception as ee:
            _log("WARN", f"warp_exit_memory: ошибка правки ({type(ee).__name__}: {ee})")
            return None


# ═════════════════════════════════════════════════════════════════════════════
#  ПАМЯТЬ ОТВЕРГНУТЫХ ВЫХОДОВ (bad-IP с TTL)
# ═════════════════════════════════════════════════════════════════════════════
def remember_rejection(service: str, exit_ip: str, reason: str) -> Optional[dict]:
    """Запомнить: сервис service отверг выходной IP exit_ip по причине reason.
    Счётчик count растёт при повторах (тот же IP+сервис). Возвращает запись
    или None (память выключена/плохой ввод)."""
    cfg = exit_memory_cfg()
    # Главный выключатель и плохой ввод отсекаем ДО любого IO: «ничего
    # не пишет» — значит и файл не открываем (канон ленивой экономии).
    if not cfg.get("memory_enabled", True):
        return None
    svc = str(service or "").strip()
    ip = str(exit_ip or "").strip()
    why = str(reason or "").strip()
    if not svc or not ip:
        return None
    ttl = float(cfg.get("bad_ip_ttl", DEFAULT_CFG["bad_ip_ttl"]))

    def _impl(state: dict) -> Optional[dict]:
        now = _now()
        services = state["rejected"].setdefault(ip, {})
        entry = services.get(svc)
        if isinstance(entry, dict) and _as_float(entry.get("until")) > now:
            # живая запись: продолжаем серию отказов, TTL продлеваем
            entry["count"] = max(0, _as_int(entry.get("count"))) + 1
            entry["until"] = now + ttl
            entry["last_at"] = now
            entry["reason"] = why
        else:
            # новой считается и отсутствующая, и истёкшая: серия
            # отказов начинается заново, first_at не врёт о возрасте
            entry = {"reason": why, "count": 1,
                     "first_at": now, "last_at": now, "until": now + ttl}
        services[svc] = entry
        return dict(entry)  # копия: вызывающий не должен мутировать хранилище

    return _mutate(_impl)


def is_rejected(service: str, exit_ip: str) -> Optional[dict]:
    """Запись отвергнутого выхода, если TTL ещё жив; иначе None.
    Лениво подчищает истёкшие записи этого IP."""
    cfg = exit_memory_cfg()
    if not cfg.get("memory_enabled", True):
        return None  # память выключена — не блокируем выходы «старой» памятью
    svc = str(service or "").strip()
    ip = str(exit_ip or "").strip()
    if not svc or not ip:
        return None

    def _impl(state: dict) -> Optional[dict]:
        now = _now()
        services = state["rejected"].get(ip)
        if not isinstance(services, dict):
            return None
        # ленивая чистка: истёкшие подзаписи этого IP уходят сейчас,
        # не дожидаясь cron-prune (запись будет только если есть что чистить)
        expired = [s for s, e in services.items()
                   if not (isinstance(e, dict) and _as_float(e.get("until")) > now)]
        for s in expired:
            services.pop(s, None)
        if not services:
            state["rejected"].pop(ip, None)  # пустой ключ не оставляем
            return None
        entry = services.get(svc)
        if isinstance(entry, dict) and _as_float(entry.get("until")) > now:
            return dict(entry)
        return None

    # быстрый путь без записи: чистое чтение, нет истёкших соседей —
    # файл вообще не открываем на запись (промахи не должны плодить IO)
    state = _read_state()
    services = state["rejected"].get(ip)
    if not isinstance(services, dict):
        return None
    now = _now()
    has_expired = any(not (isinstance(e, dict) and _as_float(e.get("until")) > now)
                      for e in services.values())
    if not has_expired:
        entry = services.get(svc)
        if isinstance(entry, dict) and _as_float(entry.get("until")) > now:
            return dict(entry)
        return None
    return _mutate(_impl)  # есть что чистить — под блокировкой


def forget(exit_ip: str) -> int:
    """Забыть всё про один выходной IP (все сервисы). Возвращает сколько
    записей удалено."""
    ip = str(exit_ip or "").strip()
    if not ip:
        return 0

    def _impl(state: dict) -> int:
        services = state["rejected"].get(ip)
        if not isinstance(services, dict) or not services:
            # пустой/мусорный ключ тоже снесём — файл станет чище
            if ip in state["rejected"]:
                state["rejected"].pop(ip, None)
                return 0
            return 0
        n = len(services)
        state["rejected"].pop(ip, None)
        return n

    return _mutate(_impl)


def forget_all() -> int:
    """Полная очистка памяти отвергнутых выходов (лимиты/бэкофф не трогаем).
    Возвращает сколько записей удалено."""
    def _impl(state: dict) -> int:
        rejected = state["rejected"]
        n = sum(len(v) if isinstance(v, dict) else 0
                for v in rejected.values())
        state["rejected"] = {}
        return n

    return _mutate(_impl)


def rejected_list(service: Optional[str] = None) -> list:
    """Список активных (не истёкших) отвергнутых выходов:
    [{exit_ip, service, reason, count, first_at, last_at, until, ttl_left}].
    Порядок стабильный: по exit_ip, затем service."""
    svc = str(service).strip() if service is not None else None
    now = _now()
    state = _read_state()
    rows: list = []
    for ip, services in state["rejected"].items():
        if not isinstance(services, dict):
            continue
        for s, e in services.items():
            if not isinstance(s, str) or not isinstance(e, dict):
                continue
            until = _as_float(e.get("until"))
            if until <= now:
                continue  # истёкшие не показываем
            if svc is not None and s != svc:
                continue
            rows.append({
                "exit_ip": ip,
                "service": s,
                "reason": str(e.get("reason", "") or ""),
                "count": max(0, _as_int(e.get("count"))),
                "first_at": _as_float(e.get("first_at")),
                "last_at": _as_float(e.get("last_at")),
                "until": until,
                "ttl_left": int(round(until - now)),
            })
    rows.sort(key=lambda r: (r["exit_ip"], r["service"]))
    return rows


def _prune_entries(state: dict, now: float) -> list:
    """Выкинуть все истёкшие (until <= now) записи; вернуть список
    удалённых (exit_ip, service, reason, count) для отчёта prune/CLI.
    Пустой после чистки exit_ip-ключ удаляется целиком."""
    removed: list = []
    for ip in list(state["rejected"].keys()):
        services = state["rejected"].get(ip)
        if not isinstance(services, dict):
            state["rejected"].pop(ip, None)  # мусорный ключ — тоже чистка
            continue
        for s in list(services.keys()):
            e = services.get(s)
            if not isinstance(e, dict) or _as_float(e.get("until")) <= now:
                if isinstance(e, dict):
                    removed.append({
                        "exit_ip": ip, "service": s,
                        "reason": str(e.get("reason", "") or ""),
                        "count": max(0, _as_int(e.get("count"))),
                    })
                services.pop(s, None)
        if not services:
            state["rejected"].pop(ip, None)
    return removed


def prune() -> int:
    """Удалить все истёкшие записи. Возвращает количество удалённых."""
    def _impl(state: dict) -> int:
        return len(_prune_entries(state, _now()))
    return _mutate(_impl)


# ═════════════════════════════════════════════════════════════════════════════
#  ЛИМИТЫ И BACKOFF РОТАЦИЙ
# ═════════════════════════════════════════════════════════════════════════════
def record_rotation(subject: str) -> None:
    """Зафиксировать ротацию по subject'у (окно 1 ч + серия для backoff)."""
    subj = str(subject or "").strip()
    if not subj:
        return None
    cfg = exit_memory_cfg()
    base = float(cfg.get("backoff_base", DEFAULT_CFG["backoff_base"]))
    cap = float(cfg.get("backoff_max", DEFAULT_CFG["backoff_max"]))

    def _impl(state: dict) -> None:
        now = _now()
        r = state["rotations"].get(subj)
        if not isinstance(r, dict):
            r = {}
        # окно: только ротации моложе часа — старые выпадают сами
        window = [float(t) for t in (r.get("window") or [])
                  if isinstance(t, (int, float)) and not isinstance(t, bool)
                  and t > now - WINDOW_SEC]
        streak = max(0, _as_int(r.get("streak"))) + 1
        # пауза следующей ротации: экспонента base*2^(n-1) с капом;
        # streak здесь уже инкрементированный — первая ротация серии
        # ждёт ровно base, вторая 2*base и т.д.
        pause = min(base * (2 ** (streak - 1)), cap)
        r["window"] = window + [now]
        r["streak"] = streak
        r["last_at"] = now
        r["next_at"] = now + max(0.0, pause)
        state["rotations"][subj] = r
        return None

    return _mutate(_impl)


def _window_alive(state: dict, subj: str, now: float) -> list:
    """Живое окно subject'а: ротации моложе часа (для лимитов/расчётов)."""
    r = state["rotations"].get(subj)
    if not isinstance(r, dict):
        return []
    return [float(t) for t in (r.get("window") or [])
            if isinstance(t, (int, float)) and not isinstance(t, bool)
            and t > now - WINDOW_SEC]


def rotations_last_hour(subject: str) -> int:
    """Сколько ротаций у subject'а за последний час."""
    subj = str(subject or "").strip()
    if not subj:
        return 0
    now = _now()
    state = _read_state()
    return len(_window_alive(state, subj, now))


def rotation_allowed(subject: str) -> tuple:
    """(allowed: bool, reason: str). False — только по жёстким причинам:
    часовой лимит исчерпан ИЛИ активна backoff-пауза серии."""
    subj = str(subject or "").strip()
    if not subj:
        return True, ""
    cfg = exit_memory_cfg()
    limit = max(1, _as_int(cfg.get("max_rotations_per_hour")))
    now = _now()
    state = _read_state()
    last_hour = len(_window_alive(state, subj, now))
    if last_hour >= limit:
        return False, f"часовой лимит: {last_hour} из {limit}"
    r = state["rotations"].get(subj)
    next_at = _as_float(r.get("next_at")) if isinstance(r, dict) else 0.0
    if now < next_at:
        return False, f"backoff до {time.strftime('%H:%M:%S', time.localtime(next_at))}"
    return True, ""


def next_rotation_at(subject: str) -> float:
    """Epoch-время, раньше которого ротации запрещены (backoff/лимит); 0 — можно."""
    subj = str(subject or "").strip()
    if not subj:
        return 0.0
    cfg = exit_memory_cfg()
    limit = max(1, _as_int(cfg.get("max_rotations_per_hour")))
    now = _now()
    state = _read_state()
    window = _window_alive(state, subj, now)
    gates: list = []
    r = state["rotations"].get(subj)
    next_at = _as_float(r.get("next_at")) if isinstance(r, dict) else 0.0
    if now < next_at:
        gates.append(next_at)
    if len(window) >= limit and window:
        # лимит исчерпан: отпустит, когда самое старое вращение окна
        # вылетит из часа — тогда в окне останется limit-1 штук
        gates.append(min(window) + WINDOW_SEC)
    # оба ограничения сворачиваем в одно: раньше ИХ МАКСИМУМА не отпустит
    return max(gates) if gates else 0.0


def health_ok(subject: str) -> None:
    """Успешная проверка без ротации: сбросить backoff-СЕРИЮ subject'а
    (часовое окно лимита НЕ сбрасывается — оно честно копит ротации)."""
    subj = str(subject or "").strip()
    if not subj:
        return None

    def _impl(state: dict) -> Optional[bool]:
        r = state["rotations"].get(subj)
        if not isinstance(r, dict):
            return None  # нечего сбрасывать — и записи не будет
        if _as_int(r.get("streak")) == 0:
            return None  # уже сброшено — файл не трогаем
        # окно и next_at НЕ трогаем: пауза, назначенная честной ротацией,
        # остаётся до истечения; обнуляем только streak, чтобы следующая
        # ротация считалась ПЕРВОЙ в новой серии
        r["streak"] = 0
        return True

    _mutate(_impl)
    return None


def reset_backoff(subject: str) -> bool:
    """ПОЛНЫЙ сброс лимитов/backoff ротаций subject'а.

    В отличие от health_ok (обнуляет только streak), вычищает всю запись
    rotations[subject]: окно 1 ч, серию и назначенную паузу. Точка вызова —
    ручная смена Endpoint WARP (баг-репорт 26.12.2026, пр. 4): пауза и окно
    назначались СТАРОЙ ноде выхода, новый endpoint — другой контекст, и
    честная ротация на нём не должна ждать чужого backoff. Окно копит
    ТОЛЬКО ротации — их контекст (какая нода, какой выход) память не
    хранит, поэтому при смене узла счётчик обязан начинаться с нуля.
    Возвращает True, если запись была и сброшена."""
    subj = str(subject or "").strip()
    if not subj:
        return False

    def _impl(state: dict) -> bool:
        existed = state["rotations"].pop(subj, None) is not None
        return existed

    return bool(_mutate(_impl))


# ═════════════════════════════════════════════════════════════════════════════
#  GENERATION-СЧЁТЧИКИ (анти-гонки наблюдений)
# ═════════════════════════════════════════════════════════════════════════════
def bump_generation(subject: str) -> int:
    """Инкремент generation-счётчика subject'а (ротация/переключение).
    Возвращает НОВОЕ значение. Наблюдение, начатое в generation N,
    аннулируется, если текущий generation уже не N."""
    subj = str(subject or "").strip()
    if not subj:
        return 0

    def _impl(state: dict) -> int:
        cur = max(0, _as_int(state["generations"].get(subj))) + 1
        state["generations"][subj] = cur
        return cur

    return _mutate(_impl)


def generation(subject: str) -> int:
    """Текущий generation-счётчик subject'а."""
    subj = str(subject or "").strip()
    if not subj:
        return 0
    state = _read_state()
    return max(0, _as_int(state["generations"].get(subj)))


# ═════════════════════════════════════════════════════════════════════════════
#  СБРОС ПРИ СМЕНЕ ПОЛИТИКИ
# ═════════════════════════════════════════════════════════════════════════════
def reset_if_policy_changed() -> bool:
    """Сверить сохранённый fingerprint с текущим: изменился → очистить
    rejected+rotations (пороги больше не соответствуют накопленному).
    Возвращает True, если был сброс."""
    def _impl(state: dict) -> bool:
        current = policy_fingerprint()
        saved = str(state.get("policy_fp") or "")
        if saved == current:
            return False  # без изменения — файл не перезаписываем
        # политика изменилась: копить отказы с новыми TTL поверх старых
        # записей было бы враньём — честно начинаем с чистого листа.
        # generations НЕ трогаем: гонки наблюдений не зависят от порогов.
        state["policy_fp"] = current
        state["rejected"] = {}
        state["rotations"] = {}
        return True

    return _mutate(_impl)


# ═════════════════════════════════════════════════════════════════════════════
#  TUI (меню WARP → «Память выходов»)
# ═════════════════════════════════════════════════════════════════════════════
def _fmt_left(sec: float) -> str:
    """Секунды → компактный вид (42с / 3м 05с / 1ч 04м) для колонки TTL."""
    sec = max(0, int(round(sec)))
    if sec >= 3600:
        return f"{sec // 3600}ч {(sec % 3600) // 60:02d}м"
    if sec >= 60:
        return f"{sec // 60}м {sec % 60:02d}с"
    return f"{sec}с"


def _fmt_hms(ts: float) -> str:
    """Epoch → HH:MM:SS локального времени («backoff до …»)."""
    try:
        return time.strftime("%H:%M:%S", time.localtime(ts))
    except Exception:
        return "--:--:--"


def do_manage_exit_memory() -> None:
    """TUI-подменю: таблица отвергнутых выходов, лимиты/бэкофф, настройка,
    забыть IP/все, prune."""
    while True:
        os.system("clear")
        cfg = exit_memory_cfg()
        entries = rejected_list()
        rotations = _read_state().get("rotations", {})
        now = _now()

        mem_str = f"{GREEN}вкл{NC}" if cfg["memory_enabled"] else f"{RED}выкл{NC}"
        thr = max(1, _as_int(cfg.get("rejection_threshold")))
        susp = sum(1 for e in entries if e["count"] >= thr)

        _box_top("ПАМЯТЬ ВЫХОДОВ WARP — анти-флаппер ротаций")
        _box_row()
        _box_row(f"  Память: {mem_str}  ·  TTL плохих выходов: {cfg['bad_ip_ttl']:g} с"
                 f"  ·  лимит: {cfg['max_rotations_per_hour']:g} ротаций/час")
        _box_row(f"  Backoff: {cfg['backoff_base']:g} с, кап {cfg['backoff_max']:g} с"
                 f"  ·  порог «подозрительно»: {thr} отказ(ов)")
        susp_note = f"  ·  {YELLOW}подозрительных: {susp}{NC}" if susp else ""
        _box_row(f"  Активных записей: {len(entries)}{susp_note}")
        _box_sep()

        _box_row("  Отвергнутые выходные IP:")
        if not entries:
            _box_row(f"      {DIM}пусто — ни один выход не под подозрением{NC}")
        else:
            for e in entries[:TUI_MAX_ROWS]:
                mark = f"  {YELLOW}[подозрительный]{NC}" if e["count"] >= thr else ""
                _box_row(f"      {e['exit_ip']} · {e['service']} · {e['reason']}"
                         f" · x{e['count']} · осталось {_fmt_left(e['ttl_left'])}{mark}")
            if len(entries) > TUI_MAX_ROWS:
                _box_row(f"      {DIM}…и ещё {len(entries) - TUI_MAX_ROWS}{NC}")
        _box_sep()

        _box_row("  Лимиты ротаций (пул/слот: за час · backoff):")
        if not rotations:
            _box_row(f"      {DIM}ротаций ещё не было{NC}")
        else:
            limit = max(1, _as_int(cfg.get("max_rotations_per_hour")))
            snapshot = _read_state()  # одно чтение на весь блок, не по строке
            for subj in sorted(rotations)[:TUI_MAX_SUBJECTS]:
                last_hour = len(_window_alive(snapshot, subj, now))
                r = rotations.get(subj) or {}
                next_at = _as_float(r.get("next_at"))
                if now < next_at:
                    backoff = f"backoff до {_fmt_hms(next_at)}"
                else:
                    backoff = "без паузы"
                blocked = last_hour >= limit or now < next_at
                color = RED if blocked else GREEN
                _box_row(f"      {subj}: {color}{last_hour} из {limit} за час{NC} · {backoff}")
            if len(rotations) > TUI_MAX_SUBJECTS:
                _box_row(f"      {DIM}…и ещё {len(rotations) - TUI_MAX_SUBJECTS}{NC}")
        _box_sep()

        _box_row(f"  {GREEN}1{NC}  Забыть выходной IP")
        _box_row(f"  {GREEN}2{NC}  Забыть всё (только память выходов)")
        _box_row(f"  {GREEN}3{NC}  Чистка истёкших (prune)")
        _box_row(f"  {GREEN}4{NC}  Настройки")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            break

        if ch in ("0", "", "q", "Q"):
            break

        elif ch == "1":
            ip = input(f"{CYAN}Выходной IP (пусто — отмена):{NC} ").strip()
            if not ip:
                continue
            n = forget(ip)
            if n > 0:
                _ok(f"Забыто записей для {ip}: {n}")
            else:
                _warn(f"{ip} в памяти не найден.")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "2":
            sure = input(f"{YELLOW}Стереть ВСЮ память выходов? [y/N]:{NC} ").strip().lower()
            if sure == "y":
                n = forget_all()
                _ok(f"Память выходов очищена: удалено {n}. "
                    "Лимиты и бэкофф не тронуты.")
            else:
                _info("Отменено.")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "3":
            n = prune()
            if n > 0:
                _ok(f"Истёкших записей удалено: {n}")
            else:
                _info("Истёкших записей нет.")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "4":
            _menu_settings()

        else:
            _warn("Неверный выбор.")
            time.sleep(1)


def _ask_positive(label: str, cur, integer: bool = False):
    """Спросить у оператора число > 0. None — отмена/мусор (валидация
    единая с exit_memory_cfg: только положительные числа)."""
    cur_str = f"{cur:g}" if isinstance(cur, (int, float)) else str(cur)
    try:
        raw = input(f"{CYAN}{label} [{cur_str}]:{NC} ").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    if not raw:
        return None
    raw = raw.replace(",", ".")
    try:
        v = float(raw)
    except ValueError:
        _warn("Неверное число.")
        return None
    if v <= 0:
        _warn("Значение должно быть больше нуля.")
        return None
    if integer:
        if v != int(v):
            _warn("Значение должно быть целым.")
            return None
        return int(v)
    return v


def _menu_settings() -> None:
    """Подменю настроек: по одному ключу, с валидацией, запись в
    state.json["warp_exit_memory"] через core-канал (_cfg_save)."""
    while True:
        os.system("clear")
        cfg = exit_memory_cfg()
        mem = f"{GREEN}вкл{NC}" if cfg["memory_enabled"] else f"{RED}выкл{NC}"
        _box_top("ПАМЯТЬ ВЫХОДОВ — НАСТРОЙКИ")
        _box_row()
        _box_kv("TTL плохих выходов, с", f"{cfg['bad_ip_ttl']:g}")
        _box_kv("Лимит ротаций в час", f"{cfg['max_rotations_per_hour']:g}")
        _box_kv("Backoff: база, с", f"{cfg['backoff_base']:g}")
        _box_kv("Backoff: кап, с", f"{cfg['backoff_max']:g}")
        _box_kv("Порог «подозрительно», отказов", f"{cfg['rejection_threshold']:g}")
        _box_kv("Память (главный выключатель)", mem)
        _box_row()
        _box_row(f"  {DIM}Смена политики (TTL/лимиты/backoff/порог) сбрасывает накопленную{NC}")
        _box_row(f"  {DIM}память при следующей сверке fingerprint — честно, не со старыми порогами.{NC}")
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  TTL плохих выходов (с)")
        _box_row(f"  {GREEN}2{NC}  Лимит ротаций в час")
        _box_row(f"  {GREEN}3{NC}  Backoff: база (с)")
        _box_row(f"  {GREEN}4{NC}  Backoff: кап (с)")
        _box_row(f"  {GREEN}5{NC}  Порог «подозрительно» (отказов)")
        _box_row(f"  {GREEN}6{NC}  Память: вкл/выкл")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            break

        if ch in ("0", "", "q", "Q"):
            break

        elif ch == "1":
            v = _ask_positive("TTL плохих выходов, с", cfg["bad_ip_ttl"])
            if v is not None:
                if _cfg_save("bad_ip_ttl", v):
                    _ok(f"TTL плохих выходов: {v:g} с.")
                input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "2":
            v = _ask_positive("Лимит ротаций в час", cfg["max_rotations_per_hour"],
                              integer=True)
            if v is not None:
                if _cfg_save("max_rotations_per_hour", v):
                    _ok(f"Лимит ротаций: {v} в час.")
                input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "3":
            v = _ask_positive("Backoff: база, с", cfg["backoff_base"])
            if v is not None:
                if _cfg_save("backoff_base", v):
                    _ok(f"Backoff база: {v:g} с.")
                input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "4":
            v = _ask_positive("Backoff: кап, с", cfg["backoff_max"])
            if v is not None:
                if _cfg_save("backoff_max", v):
                    _ok(f"Backoff кап: {v:g} с.")
                input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "5":
            v = _ask_positive("Порог «подозрительно», отказов",
                              cfg["rejection_threshold"], integer=True)
            if v is not None:
                if _cfg_save("rejection_threshold", v):
                    _ok(f"Порог «подозрительно»: {v} отказ(ов).")
                input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "6":
            try:
                ans = input(f"{CYAN}Включить память? [y/n]:{NC} ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                continue
            if ans in ("y", "n"):
                if _cfg_save("memory_enabled", ans == "y"):
                    _ok("Память включена." if ans == "y" else "Память выключена.")
                input(f"{BLUE}Нажмите Enter...{NC}")
            else:
                _warn("Ответ: y или n.")

        else:
            _warn("Неверный выбор.")
            time.sleep(1)


# ═════════════════════════════════════════════════════════════════════════════
#  CLI (cron-friendly)
# ═════════════════════════════════════════════════════════════════════════════
def _cli_prune() -> int:
    """Точка входа cron: python3 warp_exit_memory.py --prune.

    Печатает удалённые записи; код возврата ВСЕГДА 0 — пустая чистка не
    повод для писем cron'у (сбой молча деградирует с WARN в лог)."""
    rows: list = []

    def _impl(state: dict) -> int:
        rows.clear()  # при IO-деградации mutator не должен выполняться дважды
        rows.extend(_prune_entries(state, _now()))
        return len(rows)

    removed = _mutate(_impl)
    if removed:
        _ok(f"prune: истёкших записей удалено: {removed}")
        for r in rows:
            print(f"  - {r['exit_ip']} · {r['service']} · {r['reason']} · x{r['count']}")
    else:
        _info("prune: истёкших записей нет.")
    return 0


if __name__ == "__main__":
    if "--prune" in sys.argv:
        sys.exit(_cli_prune())
    print("использование: python3 warp_exit_memory.py --prune")
    sys.exit(0)
