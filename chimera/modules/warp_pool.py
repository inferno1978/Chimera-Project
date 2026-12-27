#!/usr/bin/env python3
"""
chimera/modules/warp_pool.py
───────────────────────────────────────────────────────────────────────────────
ПУЛ РЕГИСТРАЦИЙ WARP — N независимых wgcf-аккаунтов в хранилище (vault),
сменные/параллельные выходы Cloudflare WARP, автоматический health-check с
ротациями отвергнутых выходов и интеграция с Xray (параллельный режим).

ЗАЧЕМ
─────
Один аккаунт WARP — один выходной IP Anycast-пула Cloudflare. Если целевой
сервис (Gemini/Google) отвергает этот выход, единственный рычаг у warp.py —
перерегистрация, а Cloudflare жёстко лимитирует регистрации с IP (429) и
перерегистрация часто даёт ТОТ ЖЕ выходной IP. Пул решает иначе:
  • vault — заранее зарегистрированные аккаунты (/etc/wireguard/warp-pool);
  • sequential-режим — активный аккаунт на интерфейсе wg-warp, смена «на
    лету» через живой syncconf (без рестарта сервиса и без касания
    маршрутов; бинари — транспорт-aware: awg/awg-quick при активном
    WARP-over-AmneziaWG, AWG-директивы прода при ротации сохраняются);
  • parallel-режим (экспериментальный) — до max_slots независимых туннелей
    wg-warp2..wg-warpN, каждый со своей таблицей маршрутизации, fwmark и
    freedom-outbound'ом в Xray (sockopt.mark → ip rule fwmark → таблица
    слота → свой туннель → свой выход);
  • health-check (cron --health): trace-выход + GL-регион + анонимная проба
    Gemini (ai_probe), отвергнутый выход → ротация на следующий аккаунт
    vault с памятью отвергнутых IP и backoff-лимитами (warp_exit_memory).

ЧТО ЗАИМСТВУЕТСЯ ИЗ warp.py (ленивые импорты — канон циклической
безопасности, см. шапку warp.py: top-level from chimera._core запрещён):
  _wgcf_register (429-ретраи уже внутри), _wgcf_arch, _get_latest_wgcf_url,
  _inject_table_off, _wg_iface_exists, _wg_runtime_endpoint,
  _wg_latest_handshake, _tunnel_handshake_fresh, _warp_service_active,
  _warp_is_installed, _load_original_route, транспорт-хелперы _wg_bin /
  _wg_quick_bin / _warp_service_name / _wg_link_type / _awg_transport_state
  (баг-репорт 27.12.2026: warp_pool был пропущен при транспорт-aware
  фиксе warp.py), константы WG_INTERFACE / WG_CONFIG / WG_SERVICE.
  Легаси-аккаунт хоста (/etc/wireguard/
  wgcf-account.toml) НЕ трогается НИКОГДА — пул живёт в своём каталоге.

ПАРТНЁРЫ (параллельные модули, только ленивые импорты):
  • ai_probe.probe_gemini / probe_google_region — вердикты
    SERVING/REFUSED/CAPTCHA/DENIED/INCONCLUSIVE/ERROR и GL-регион;
  • warp_exit_memory — remember_rejection/is_rejected/record_rotation/
    rotation_allowed/bump_generation/generation/health_ok — анти-флаппер.

ЗАНЯТОСТЬ НОМЕРОВ (проверено grep'ом по репо на момент написания):
  таблицы: 252 (b4-route), 300 (telemt), 301 (youtube_warp_route),
    303 (warp_subnet_table), 1000 (awg), 2000+ (awg-lb слоты),
    2402/2403 (awg-split) → база 4600 СВОБОДНА (слот i → 4600+i);
  fwmark: 300 (telemt), 1000 (awg), 0x2000 (легаси каскада),
    0x8200 (awg-cascade), 0x8402/0x8403 (awg-split), 0x27fff (маска b4)
    → база 0x2600 СВОБОДНА (слот i → 0x2600+i);
  приоритеты ip rule: 49/50 (awg ssh/endpoint), 100 (awg), 140 (wg-scout),
    150 (telemt), 151 (youtube) → база 160 СВОБОДНА (слот i → 160+i-1;
    слоты начинаются с 2, фактически используются 161+, все НИЖЕ (=раньше)
    main-таблицы 32766 и ВЫШЕ (=позже) существующих 150/151 — конфликтов
    нет, при совпадении fwmark наши правила просто не пересекаются).

СОСТОЯНИЕ (state.json → ключ "warp_pool", канон warp.py: flock +
перечитывание перед записью + обновление ТОЛЬКО своего ключа):
  {"enabled", "mode": "sequential"|"parallel", "cfg": {...}, "accounts":
   [{"file", "created_at", "note"}], "active": {"file", "since"}|None,
   "parallel": [{"slot", "file", "iface", "mark", "table", "status",
                 "exit_ip", "gl", "gemini", "last_check"}],
   "groups": {"google_ai": "auto"|"warp-slot-wg-warpN"|None, "youtube": ...,
              "custom": None}, "last_health": {...}, "cron": bool}

Точки входа:
    from chimera.modules.warp_pool import (
        do_manage_warp_pool,     # TUI-подменю (меню WARP → 11)
        health_check_once,       # главная цепочка проверки
        rotate_active,           # ротация активного аккаунта
        vault_list, vault_register, vault_remove,
        parallel_apply, parallel_teardown, parallel_health_once,
        apply_to_xray,
    )
    CLI (cron): python3 warp_pool.py --health
    CLI (руки): python3 warp_pool.py --register N
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

# Канон warp.py: при запуске файла НАПРЯМУЮ из cron sys.path[0] указывает
# на modules/, а не на корень проекта — чиним ДО импортов пакета chimera.
if __name__ == "__main__":
    _project_root = Path(__file__).resolve().parent.parent.parent
    if str(_project_root) not in sys.path:
        sys.path.insert(0, str(_project_root))

from chimera.modules.box_renderer import (
    _box_top, _box_row, _box_sep, _box_bottom,
    RED, GREEN, BLUE, CYAN, YELLOW, DIM, NC,
)


# =============================================================================
#  ЛЕНИВАЯ ПРИВЯЗКА К ЯДРУ (_core.py) — см. архитектурное замечание в warp.py
# =============================================================================
def _core_module():
    """chimera._core лениво (top-level from-import запрещён каноном)."""
    import importlib
    return importlib.import_module("chimera._core")


def info(msg: str) -> None:
    print(f"{CYAN}[INFO]{NC}  {msg}")
    try:
        _core_module().log_to_file("INFO", msg)
    except Exception:
        pass


def success(msg: str) -> None:
    print(f"{GREEN}[OK]{NC}    {msg}")
    try:
        _core_module().log_to_file("SUCCESS", msg)
    except Exception:
        pass


def warn(msg: str) -> None:
    print(f"{YELLOW}[WARN]{NC}  {msg}")
    try:
        _core_module().log_to_file("WARN", msg)
    except Exception:
        pass


def _run(
    cmd: list,
    capture: bool = False,
    check: bool = False,
    quiet: bool = False,
    cwd: Optional[str] = None,
    env: Optional[dict] = None,
) -> subprocess.CompletedProcess:
    """Единая обёртка shell-команд модуля (сигнатура — канон warp._run:
    check=False по умолчанию — идемпотентные ip route/rule здесь норма).
    ЕДИНСТВЕННАЯ точка subprocess — патчится в тестах целиком."""
    kw: dict = {"check": check, "cwd": cwd}
    if env:
        merged = os.environ.copy()
        merged.update(env)
        kw["env"] = merged
    if capture:
        kw.update(capture_output=True, text=True, encoding="utf-8", errors="replace")
    elif quiet:
        kw.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        return subprocess.run(cmd, **kw)
    except FileNotFoundError:
        if check:
            raise
        return subprocess.CompletedProcess(cmd, 127, stdout="",
                                           stderr=f"command not found: {cmd[0]}")


# =============================================================================
#  КОНСТАНТЫ
# =============================================================================
POOL_DIR     = Path("/etc/wireguard/warp-pool")
ACCOUNTS_DIR = POOL_DIR / "accounts"
STATE_KEY    = "warp_pool"
CRON_FILE    = Path("/etc/cron.d/warp-pool")
SUBJECT      = "warp-pool"          # subject warp_exit_memory (sequential)
MODULE_PATH  = Path(__file__).resolve()
CRON_LOG     = "/var/log/chimera-warp-pool.log"

# ── Параллельный режим ────────────────────────────────────────────────────────
# wg-warp (без номера) занят легаси-туннелем warp.py → слоты с 2.
IFACE_PREFIX   = "wg-warp"
TABLE_BASE     = 4600               # слот i → 4600+i  (занятость — см. шапку)
MARK_BASE      = 0x2600             # слот i → 0x2600+i
RULE_PRIO_BASE = 160                # слот i → 160+i-1 (слот 2 → 161)
TAG_PREFIX     = "warp-slot-"       # теги outbound'ов Xray
# Тег sequential-егресса wg-warp (ip_version=6): freedom с корневым
# sendThrough=<warp_v6> + UseIPv6 — для групп маршрутизации в sequential-
# режиме, где Xray работает от пользователя xray без root/SO_MARK
# (баг-репорт 26.12.2026, предложение 1)
SEQ_XRAY_TAG   = TAG_PREFIX + "seq"
SEQ_V6_TABLE   = 309                # таблица policy-routing source-v6
SEQ_V6_PREF    = 135                # pref правила from <warp_v6> lookup 309

# ── Xray ─────────────────────────────────────────────────────────────────────
XRAY_CONFIG     = Path("/etc/xray/config.json")
XRAY_ALT_CONFIG = Path("/usr/local/etc/xray/config.json")
XRAY_BIN        = "/usr/local/bin/xray"
XRAY_UNIT       = "xray"

# ── Прочее ───────────────────────────────────────────────────────────────────
TG_CONFIG = Path("/var/lib/xray-installer/telegram.json")   # канон fw_guard
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
TRACE_TIMEOUT = 10          # сек на curl trace
HANDSHAKE_WAIT_SEC = 25     # окно ожидания свежего handshake после активации
HANDSHAKE_POLL_SEC = 3      # интервал опроса latest-handshakes
BACKUP_KEEP = 5             # хранить последние N бэкапов WG_CONFIG
NOTIFY_COOLDOWN_SEC = 300   # TG не чаще раза в 5 минут (даже тот же класс)
MAX_REGISTER_BATCH = 10     # санитарный предел одной пачки регистраций

GROUPS_ALL = ("google_ai", "youtube", "custom")
MODE_SEQUENTIAL = "sequential"
MODE_PARALLEL   = "parallel"
MODES_ALL = (MODE_SEQUENTIAL, MODE_PARALLEL)

# ── Дефолт-конфиг (state.json["warp_pool"]["cfg"], мержится поверх) ──────────
DEFAULT_CFG: dict = {
    "enabled":           False,
    "mode":              MODE_SEQUENTIAL,
    "max_slots":         4,
    "health_interval_min": 10,
    "auto_rotate":       True,
    "auto_register":     True,
    "gemini_check":      True,
    "region_check":      True,
    "target_region":     "RU",       # целевой GL для youtube-группы
    "notify":            True,
    "xray_apply":        True,       # применять слоты в Xray (parallel)
    "services":          ["gemini"], # сервисы памяти отвергнутых выходов
    "custom_domains":    [],         # группа "custom"
    # Версия IP-егресса пула (баг-репорт 26.12.2026, пр. 1): «4» — как
    # раньше; «6» — проверка/ротация по WARP IPv6 + группы sequential
    # разводятся через freedom sendThrough=<warp_v6> (UseIPv6, таблица 309)
    "ip_version":        "4",
}

# Вердикты ai_probe, являющиеся основанием для отвержения выхода.
VERDICTS_REJECT = ("REFUSED", "CAPTCHA", "DENIED")


# =============================================================================
#  СОСТОЯНИЕ: state.json → ключ "warp_pool" (канон _ext_state_save из warp.py)
# =============================================================================
def _ensure_state_file() -> bool:
    """core.STATE_FILE существует (или создаётся пустым) — см. warp.py:
    молчаливый выход при отсутствии файла отключал бы персистентность."""
    try:
        core = _core_module()
        if core.STATE_FILE.exists():
            return True
        core.STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        core.STATE_FILE.write_text("{}")
        core.STATE_FILE.chmod(0o600)
        return True
    except Exception as e:
        warn(f"warp_pool: не удалось подготовить state.json: {e}")
        return False


def _pool_defaults() -> dict:
    return {
        "enabled": False,
        "mode": MODE_SEQUENTIAL,
        "cfg": dict(DEFAULT_CFG),
        "accounts": [],
        "active": None,
        "parallel": [],
        "groups": {"google_ai": "auto", "youtube": "auto", "custom": None},
        "last_health": {},
        "cron": False,
    }


def _cfg_merge(defaults: dict, saved: Optional[dict]) -> dict:
    """DEFAULT_CFG + валидные переопределения (тип должен совпасть;
    мусор из state.json не протекает в логику)."""
    cfg = dict(defaults)
    if not isinstance(saved, dict):
        return cfg
    for key, value in saved.items():
        if key not in cfg:
            continue
        if isinstance(cfg[key], bool):
            if isinstance(value, bool):
                cfg[key] = value
        elif isinstance(cfg[key], int):
            if isinstance(value, int) and not isinstance(value, bool):
                cfg[key] = value
        elif isinstance(cfg[key], str):
            if isinstance(value, str):
                cfg[key] = value
        elif isinstance(cfg[key], list):
            if isinstance(value, list):
                cfg[key] = [str(x) for x in value]
    if cfg["mode"] not in MODES_ALL:
        cfg["mode"] = MODE_SEQUENTIAL
    if cfg["ip_version"] not in ("4", "6"):
        cfg["ip_version"] = "4"
    return cfg


def pool_state() -> dict:
    """Эффективное состояние пула: дефолты + сохранённый ключ "warp_pool".
    Никогда не бросает — при битом state.json работают дефолты."""
    base = _pool_defaults()
    try:
        core = _core_module()
        if not core.STATE_FILE.exists():
            return base
        saved = json.loads(core.STATE_FILE.read_text()).get(STATE_KEY)
    except Exception:
        return base
    if not isinstance(saved, dict):
        return base
    cfg = _cfg_merge(DEFAULT_CFG, saved.get("cfg"))
    for key in ("accounts", "active", "parallel", "groups", "last_health"):
        if key in saved:
            base[key] = saved[key]
    # top-level enabled/mode авторитетны; при их отсутствии наследуем из cfg
    base["enabled"] = saved.get("enabled", cfg["enabled"])
    base["mode"] = saved.get("mode", cfg["mode"])
    if base["mode"] not in MODES_ALL:
        base["mode"] = MODE_SEQUENTIAL
    base["cron"] = bool(saved.get("cron", False))
    base["cfg"] = cfg
    # cfg держит зеркальные enabled/mode (отображение в TUI)
    cfg["enabled"] = base["enabled"]
    cfg["mode"] = base["mode"]
    return base


def _pool_state_save(pool: dict) -> bool:
    """Атомарно сохраняет ТОЛЬКО ключ "warp_pool" в state.json: flock(LOCK_EX)
    + перечитывание файла непосредственно перед записью (чужие ключи — UUID
    пользователей Xray и т.п. — не затираются). Канон warp.py
    _warp_state_save_autonomously / _ext_state_save."""
    import fcntl
    if not _ensure_state_file():
        return False
    # зеркалим top-level в cfg (TUI читает единый словарь настроек)
    pool.setdefault("cfg", {})
    pool["cfg"]["enabled"] = pool.get("enabled", False)
    pool["cfg"]["mode"] = pool.get("mode", MODE_SEQUENTIAL)
    try:
        core = _core_module()
        with core.STATE_FILE.open("r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                content = f.read()
                state = json.loads(content) if content else {}
                state[STATE_KEY] = pool
                f.seek(0)
                f.truncate()
                f.write(json.dumps(state, indent=2, ensure_ascii=False))
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        return True
    except Exception as e:
        warn(f"warp_pool: не удалось сохранить состояние: {e}")
        return False


def _pool_edit(mutator) -> dict:
    """Read-modify-write всего ключа "warp_pool" (mutator мутирует словарь)."""
    pool = pool_state()
    mutator(pool)
    _pool_state_save(pool)
    return pool


# =============================================================================
#  ХРАНИЛИЩЕ АККАУНТОВ (vault)
# =============================================================================
_ACCOUNT_FILE_RE = re.compile(r"^account-(\d{2,})\.toml$")
_WGCF_TMP_ACCOUNT = Path("/tmp/wgcf-account.toml")   # cwd жёстко зашит в warp._wgcf_register


def _account_numbers(pool: dict) -> set:
    """Занятые номера account-NN (и из state, и по фактическим файлам)."""
    nums: set = set()
    for a in pool.get("accounts") or []:
        if isinstance(a, dict):
            m = _ACCOUNT_FILE_RE.match(str(a.get("file", "")))
            if m:
                nums.add(int(m.group(1)))
    if ACCOUNTS_DIR.exists():
        for f in ACCOUNTS_DIR.iterdir():
            m = _ACCOUNT_FILE_RE.match(f.name)
            if m:
                nums.add(int(m.group(1)))
    return nums


def _next_free_number(pool: dict) -> int:
    used = _account_numbers(pool)
    n = 1
    while n in used:
        n += 1
    return n


def _ensure_wgcf_bin() -> Optional[Path]:
    """wgcf-бинарник пула: POOL_DIR/wgcf. Скачивается ОДИН раз (curl в
    каталог пула, chmod 0755 — паттерн блока скачивания install_warp),
    последующие вызовы переиспользуют файл. None — скачать не удалось."""
    POOL_DIR.mkdir(parents=True, exist_ok=True)
    bin_path = POOL_DIR / "wgcf"
    if bin_path.exists() and bin_path.stat().st_size > 0:
        return bin_path
    from chimera.modules import warp as warp_mod
    url = warp_mod._get_latest_wgcf_url()
    info(f"warp_pool: скачивание wgcf ({url.rsplit('/', 1)[-1]})...")
    r = _run(["curl", "-fsSL", "-o", str(bin_path), url], capture=True, check=False)
    if r.returncode != 0 or not bin_path.exists() or bin_path.stat().st_size == 0:
        warn(f"warp_pool: не удалось скачать wgcf: {(r.stderr or '').strip() or 'файл не получен'}")
        return None
    try:
        bin_path.chmod(0o755)
    except OSError:
        pass
    return bin_path


def vault_list() -> list:
    """Аккаунты vault: [{file, path, created_at, note, size}].
    Файл без меты → показывается с дефолтами, мета чинится в state (и
    наоборот: мета без файла — убирается: vault файлово-ориентирован)."""
    pool = pool_state()
    meta = {a.get("file"): a for a in (pool.get("accounts") or [])
            if isinstance(a, dict) and a.get("file")}
    files = sorted(ACCOUNTS_DIR.glob("account-*.toml")) if ACCOUNTS_DIR.exists() else []
    out: list = []
    repaired = False
    seen: set = set()
    for f in files:
        try:
            st = f.stat()
        except OSError:
            continue
        m = meta.get(f.name)
        if not m:
            m = {"file": f.name, "created_at": st.st_mtime, "note": ""}
            pool.setdefault("accounts", []).append(m)
            repaired = True
        out.append({"file": f.name, "path": str(f),
                    "created_at": m.get("created_at") or st.st_mtime,
                    "note": str(m.get("note") or ""),
                    "size": st.st_size})
        seen.add(f.name)
    if repaired or len(seen) != len(meta):
        pool["accounts"] = [a for a in (pool.get("accounts") or [])
                            if isinstance(a, dict) and a.get("file") in seen]
        _pool_state_save(pool)
    return out


def vault_register(count: int = 1, quiet: bool = False) -> list:
    """Регистрирует count НОВЫХ wgcf-аккаунтов → ACCOUNTS_DIR/account-NN.toml.

    Для каждого: скачать wgcf (_ensure_wgcf_bin, один раз на пачку) →
    warp_mod._wgcf_register (429-ретраи уже внутри; cwd регистрации — /tmp,
    файл подбирается после успеха) → перемещение в vault под следующим
    свободным номером (zero-padded 2). Легаси-аккаунт хоста
    /etc/wireguard/wgcf-account.toml НЕ используется и не трогается.
    Сбои — по-аккаунтно: одна неудачная регистрация не валит пачку.
    Возвращает список созданных Path."""
    from chimera.modules import warp as warp_mod
    try:
        count = int(count)
    except (TypeError, ValueError):
        return []
    if count < 1:
        return []
    count = min(count, MAX_REGISTER_BATCH)
    bin_path = _ensure_wgcf_bin()
    if bin_path is None:
        warn("warp_pool: wgcf-бинарник недоступен — регистрация отменена.")
        return []
    ACCOUNTS_DIR.mkdir(parents=True, exist_ok=True)

    created: list = []
    for i in range(count):
        with tempfile.TemporaryDirectory(prefix="warp-pool-reg-") as td:
            ok, err_text = warp_mod._wgcf_register(bin_path)
            if not ok:
                warn(f"warp_pool: регистрация {i + 1}/{count} не удалась: "
                     f"{(err_text or '')[:200]}")
                continue
            # warp._wgcf_register пишет wgcf-account.toml в ЖЁСТКО зашитый
            # cwd="/tmp"; на случай смены поведения ищем и рядом с CWD тоже.
            src: Optional[Path] = None
            for cand in (Path(td) / "wgcf-account.toml", _WGCF_TMP_ACCOUNT):
                if cand.exists() and cand.stat().st_size > 0:
                    src = cand
                    break
            if src is None:
                warn("warp_pool: wgcf сообщил об успехе, но wgcf-account.toml "
                     "не найден — аккаунт пропущен.")
                continue
            pool = pool_state()
            nn = _next_free_number(pool)
            dst = ACCOUNTS_DIR / f"account-{nn:02d}.toml"
            try:
                shutil.move(str(src), str(dst))
                dst.chmod(0o600)
            except (OSError, shutil.Error) as e:
                warn(f"warp_pool: не удалось сохранить аккаунт в {dst}: {e}")
                continue
            pool.setdefault("accounts", []).append(
                {"file": dst.name, "created_at": time.time(), "note": ""})
            _pool_state_save(pool)          # после каждого аккаунта (crash-safe)
            created.append(dst)
            if not quiet:
                success(f"warp_pool: зарегистрирован аккаунт {dst.name}.")
    return created


def vault_remove(idx: int) -> bool:
    """Удаляет аккаунт vault по 1-based индексу vault_list(). Отказ, если
    файл — активный (sequential) или занят слотом (parallel)."""
    items = vault_list()
    if not isinstance(idx, int) or not (1 <= idx <= len(items)):
        warn("warp_pool: неверный индекс аккаунта.")
        return False
    target = items[idx - 1]["file"]
    pool = pool_state()
    active_file = (pool.get("active") or {}).get("file")
    if pool.get("mode") != MODE_PARALLEL and active_file == target:
        warn(f"warp_pool: {target} — активный аккаунт (sequential); "
             f"сначала активируйте другой.")
        return False
    if any(s.get("file") == target for s in (pool.get("parallel") or [])):
        warn(f"warp_pool: {target} занят параллельным слотом; "
             f"сначала уберите слот.")
        return False
    try:
        (ACCOUNTS_DIR / target).unlink(missing_ok=True)
    except OSError as e:
        warn(f"warp_pool: не удалось удалить {target}: {e}")
        return False
    pool["accounts"] = [a for a in (pool.get("accounts") or [])
                        if not (isinstance(a, dict) and a.get("file") == target)]
    _pool_state_save(pool)
    success(f"warp_pool: аккаунт {target} удалён из vault.")
    return True


def vault_set_note(idx: int, note: str) -> bool:
    """Примечание к аккаунту (TUI-пункт 2)."""
    items = vault_list()
    if not isinstance(idx, int) or not (1 <= idx <= len(items)):
        return False
    target = items[idx - 1]["file"]

    def _mut(pool: dict) -> None:
        for a in pool.get("accounts") or []:
            if isinstance(a, dict) and a.get("file") == target:
                a["note"] = str(note)[:200]
    _pool_edit(_mut)
    return True


# =============================================================================
#  СБОРКА КОНФИГА ИЗ АККАУНТА (wgcf generate в изолированном tmpdir)
# =============================================================================
def _pickup_wgcf_profile(td: Path) -> Optional[Path]:
    for cand in (Path(td) / "wgcf-profile.conf",
                 Path("/tmp/wgcf-profile.conf")):
        if cand.exists() and cand.stat().st_size > 0:
            return cand
    return None


def _build_conf_from_account(account_path, endpoint: Optional[str] = None,
                             wgcf_bin=None) -> tuple:
    """Аккаунт-томл → текст WG-конфига (Table=off уже инжектован).

    В tmpdir: копия аккаунта как wgcf-account.toml + wgcf-бинарник →
    `wgcf generate` → wgcf-profile.conf → warp_mod._inject_table_off(...)
    → (опционально) подмена строки Endpoint=... на endpoint (ротация
    ключей не должна менять узел входа). Возвращает (текст, деталь);
    ошибка wgcf → ("", причина)."""
    from chimera.modules import warp as warp_mod
    account_path = Path(account_path)
    if not account_path.exists():
        return "", f"аккаунт не найден: {account_path}"
    if wgcf_bin is None:
        wgcf_bin = _ensure_wgcf_bin()
    if wgcf_bin is None or not Path(wgcf_bin).exists():
        return "", "wgcf-бинарник недоступен"

    with tempfile.TemporaryDirectory(prefix="warp-pool-gen-") as td:
        tdp = Path(td)
        acc = tdp / "wgcf-account.toml"
        try:
            acc.write_text(account_path.read_text())
            acc.chmod(0o600)
        except OSError as e:
            return "", f"не удалось подготовить аккаунт: {e}"
        r = _run([str(wgcf_bin), "generate"], capture=True, check=False, cwd=str(tdp))
        profile = _pickup_wgcf_profile(tdp)
        if r.returncode != 0 or profile is None:
            return "", (f"wgcf generate: "
                        f"{((r.stderr or r.stdout) or '').strip()[:200] or 'профиль не создан'}")
        try:
            text = profile.read_text()
        except OSError as e:
            return "", f"не удалось прочитать профиль: {e}"
        text = warp_mod._inject_table_off(text)
        # PersistentKeepalive (баг-репорт 26.12.2026, пр. 3): ротация
        # пересобирает конфиг с нуля — без этого keepalive терялся бы на
        # каждом аккаунте (stateful-фаерволы/NAT64 рвут mapping между
        # сессиями). Значение — state WARP_KEEPALIVE (0 = выкл).
        text = warp_mod._ensure_persistent_keepalive(text)
        detail = "профиль сгенерирован, Table = off"
        if endpoint:
            text, replaced = _replace_endpoint(text, endpoint)
            detail += (f", Endpoint заменён на {endpoint}" if replaced
                       else f", Endpoint не найден ({endpoint} не подставлен)")
        return text, detail


def _replace_endpoint(conf_text: str, endpoint: str) -> tuple:
    """Подмена строки Endpoint=... (регистронезависимо) → (текст, заменено)."""
    pattern = re.compile(r"^(\s*Endpoint\s*=\s*)\S+", re.MULTILINE | re.IGNORECASE)
    new_text, n = pattern.subn(lambda m: f"{m.group(1)}{endpoint}", conf_text, count=1)
    return new_text, n > 0


def _conf_endpoint_host(conf_text: str) -> Optional[str]:
    """Хост (без порта) из строки Endpoint=... конфига."""
    m = re.search(r"^Endpoint\s*=\s*(\S+)", conf_text, re.MULTILINE | re.IGNORECASE)
    if not m:
        return None
    host = m.group(1).rsplit(":", 1)[0].strip()
    return host or None


def _conf_addresses(conf_text: str) -> list:
    """Адреса (с префиксом, как в конфиге) из всех строк Address = ...
    (wg-quick допускает несколько строк и запятые — канон _warp_addr_v4_v6)."""
    out: list = []
    for m in re.finditer(r"^Address\s*=\s*(.+)$", conf_text,
                         re.MULTILINE | re.IGNORECASE):
        for part in m.group(1).split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


# =============================================================================
#  SEQUENTIAL-РЕЖИМ: активный аккаунт на wg-warp
# =============================================================================
def _wg_config_path(iface: str) -> Path:
    """Конфиг интерфейса: для wg-warp — канон warp.WG_CONFIG (общий с
    легаси-туннелем), для слотов — /etc/wireguard/<iface>.conf."""
    from chimera.modules import warp as warp_mod
    if iface == warp_mod.WG_INTERFACE:
        return warp_mod.WG_CONFIG
    return warp_mod.WG_CONFIG.parent / f"{iface}.conf"


def _wg_service_name(iface: str) -> str:
    """Юнит интерфейса: для wg-warp — транспорт-aware канон
    warp._warp_service_name() (chimera-warp-awg.service при активном
    WARP-over-AmneziaWG — warp_awg глушит wg-quick@wg-warp и ставит
    отдельный юнит с ЯВНЫМ путём к конфигу; рестарт «не того» юнита
    поднимал бы второй, vanilla-линк поверх живого amneziaawg), для
    слотов — wg-quick@<iface> (слоты — vanilla-wg домен)."""
    from chimera.modules import warp as warp_mod
    if iface == warp_mod.WG_INTERFACE:
        return warp_mod._warp_service_name()
    return f"wg-quick@{iface}"


def _backup_wg_config(conf_path: Path) -> Optional[Path]:
    """Бэкап конфига → <conf>.pool-bak-<ts>; держим последние BACKUP_KEEP,
    старше — удаляем. None — бэкапить нечего (конфига не было)."""
    if not conf_path.exists():
        return None
    ts = int(time.time())
    dst = conf_path.with_name(f"{conf_path.name}.pool-bak-{ts}")
    try:
        shutil.copy2(str(conf_path), str(dst))
    except OSError as e:
        warn(f"warp_pool: не удалось сделать бэкап {conf_path}: {e}")
        return None
    try:
        backups = sorted(conf_path.parent.glob(f"{conf_path.name}.pool-bak-*"))
        for old in backups[:-BACKUP_KEEP]:
            old.unlink(missing_ok=True)
    except OSError:
        pass
    return dst


def _syncconf_cmd(iface: str, conf_path: Path, verb: str = "syncconf") -> list:
    """bash -c '<wg> <verb> <iface> <(<wg-quick> strip <conf>)' — живая смена
    ключей БЕЗ рестарта сервиса и БЕЗ касания маршрутизации.
    Бинари — транспорт-aware (warp._wg_bin / warp._wg_quick_bin, канон
    фикса из баг-репорта 27.12.2026 в warp.py install_warp: при активном
    WARP-over-AmneziaWG нужны awg/awg-quick — vanilla wg не управляет
    amneziaawg-линками, а vanilla wg-quick strip спотыкается о Jc/I1-I5).
    Для параллельных слотов (vanilla-линки) awg тоже годится — это
    superset-бинарь и управляет vanilla-линками (см. _wg_bin).
    verb: syncconf — sequential-активация (бережная, маршруты живы);
    setconf — параллельные слоты (полная замена конфига интерфейса)."""
    from chimera.modules import warp as warp_mod
    q = shlex.quote(str(conf_path))
    return ["bash", "-c",
            f"{warp_mod._wg_bin()} {verb} {shlex.quote(iface)} "
            f"<({warp_mod._wg_quick_bin()} strip {q})"]


def _syncconf_addresses(iface: str, conf_path: Path) -> str:
    """Синхронизировать адреса интерфейса с Address-строками wg-конфига.

    `wg syncconf` переносит только wg-специфику (ключи/пиры/эндпоинт) —
    Address-строки применяет wg-quick при поднятии сервиса. При живой
    ротации (syncconf без рестарта) на интерфейсе остаётся адрес
    ПРЕДЫДУЩЕГО аккаунта: у аккаунтов wgcf одинаковый IPv4 (172.16.0.2/32),
    но УНИКАЛЬНЫЙ IPv6 (/128) — после ротации Cloudflare молча дропает
    IPv6-трафик со старого адреса нового аккаунта (баг-репорт 26.12.2026:
    ротация sequential «убивала» v6-егресс до рестарта сервиса).

    Идемпотентна: сначала добавляются недостающие (ip addr replace),
    затем снимаются осиротевшие (глобальные адреса, которых нет в
    конфиге — ровно то, что сделал бы рестарт wg-quick). Сбой чтения
    текущих адресов → только добавление (безопасная деградация).
    Возвращает человекочитаемую деталь ('' — синхронить нечего).
    """
    try:
        text = conf_path.read_text()
    except OSError:
        return ""
    wanted: list = []
    for line in text.splitlines():
        m = re.match(r"\s*Address\s*=\s*(.+)", line)
        if m:
            wanted += [a.strip() for a in m.group(1).split(",") if a.strip()]
    if not wanted:
        return ""

    have: set = set()
    r = _run(["ip", "-o", "addr", "show", "dev", iface, "scope", "global"],
             capture=True, check=False)
    if r.returncode == 0:
        for ln in (r.stdout or "").splitlines():
            parts = ln.split()
            for i, p in enumerate(parts[:-1]):
                if p in ("inet", "inet6"):
                    have.add(parts[i + 1])          # «адрес/префикс»

    detail: list = []
    for a in sorted(set(wanted) - have):
        r_add = _run(["ip", "addr", "replace", a, "dev", iface],
                     capture=True, check=False)
        if r_add.returncode == 0:
            detail.append(f"+{a}")
        else:
            warn(f"warp_pool: не удалось назначить {a} на {iface}: "
                 f"{(r_add.stderr or '').strip()[:120]}")
    for a in sorted(have - set(wanted)):
        r_del = _run(["ip", "addr", "del", a, "dev", iface],
                     capture=True, check=False)
        if r_del.returncode == 0:
            detail.append(f"-{a}")
        else:
            warn(f"warp_pool: не удалось снять {a} с {iface}: "
                 f"{(r_del.stderr or '').strip()[:120]}")
    return " ".join(detail)


def _wait_fresh_handshake(iface: str, since_ts: float) -> bool:
    """Ждём handshake свежее since_ts (окно HANDSHAKE_WAIT_SEC, опрос каждые
    HANDSHAKE_POLL_SEC). Строгость «>= since_ts», а не просто «> 0»: у всех
    аккаунтов wgcf ОДИН публичный ключ пира Cloudflare — при wg syncconf
    запись latest-handshakes пира СОХРАНЯЕТСЯ от прошлой сессии, и «> 0»
    дал бы ложный успех при мёртвых новых ключах."""
    from chimera.modules import warp as warp_mod
    deadline = time.time() + HANDSHAKE_WAIT_SEC
    while True:
        hs = warp_mod._wg_latest_handshake(iface)
        if hs > 0 and hs >= since_ts - 2:
            return True
        if time.time() >= deadline:
            return False
        time.sleep(HANDSHAKE_POLL_SEC)


def slot_activate(account_file: str, iface: Optional[str] = None) -> dict:
    """Активирует аккаунт vault на интерфейсе (по умолчанию wg-warp).

    Цепочка: сохранить runtime-endpoint (ротация ключей не меняет узел
    входа) → собрать конфиг (_build_conf_from_account с endpoint) → бэкап
    текущего конфига → iface существует ? `wg syncconf` (живая смена) :
    systemctl restart → дождаться свежего handshake (окно ~25 с). Провал
    handshake → восстановление бэкапа (syncconf обратно / рестарт) и
    {ok: False}. Успех → state["active"] = {file, since}."""
    from chimera.modules import warp as warp_mod
    if iface is None:
        iface = warp_mod.WG_INTERFACE
    out = {"ok": False, "detail": "", "handshake": False}
    account_path = ACCOUNTS_DIR / account_file
    if not account_path.exists():
        out["detail"] = f"аккаунт не найден в vault: {account_file}"
        warn(f"warp_pool: {out['detail']}")
        return out

    endpoint = warp_mod._wg_runtime_endpoint(iface)
    conf, detail = _build_conf_from_account(account_path, endpoint=endpoint)
    if not conf:
        out["detail"] = detail
        warn(f"warp_pool: сборка конфига для {account_file} не удалась: {detail}")
        return out

    # Ротация под WARP-over-AmneziaWG (баг-репорт 27.12.2026: warp_pool
    # пропущен при транспорт-aware фиксе warp.py). Прод wg-warp — ТОТ ЖЕ
    # туннель, что маскирует warp_awg, а _build_conf_from_account собирает
    # чистый vanilla-конфиг wgcf. Без реинъекции AWG-директив (Jc/Jmin/Jmax/
    # I1-I5): (а) конфиг на диске терял бы обфускацию навсегда — первый же
    # рестарт юнита поднимал бы vanilla-WG, и в сетях wg_udp_blocked
    # (ради которых транспорт и включали) туннель молча умирал; (б) ground
    # truth _awg_transport_state (сниф конфига) отваливался ещё ДО
    # syncconf, и бинари _syncconf_cmd разрезолвились бы в wg — отказ по
    # amneziaawg-линку. Параметры — из state/текущего конфига ДО
    # перезаписи: отпечаток обфускации не меняется, DPI не видит ротацию.
    if iface == warp_mod.WG_INTERFACE \
            and warp_mod._awg_transport_state() is True:
        from chimera.modules import warp_awg
        params = warp_awg.awg_params_current()
        if not params:
            out["detail"] = ("AWG-параметры не читаются — ротация прервана "
                             "(конфиг лишился бы обфускации Jc/I1-I5)")
            warn(f"warp_pool: {out['detail']}")
            return out
        conf = warp_awg.config_add_awg(conf, params)
        detail += ", AWG-директивы сохранены"

    conf_path = _wg_config_path(iface)
    service = _wg_service_name(iface)
    conf_path.parent.mkdir(parents=True, exist_ok=True)
    backup = _backup_wg_config(conf_path)
    iface_existed = warp_mod._wg_iface_exists(iface)
    t0 = time.time()

    try:
        conf_path.write_text(conf)
        conf_path.chmod(0o600)
    except OSError as e:
        out["detail"] = f"не удалось записать {conf_path}: {e}"
        return out

    if iface_existed:
        r = _run(_syncconf_cmd(iface, conf_path), capture=True, check=False)
        if r.returncode != 0:
            _rollback_conf(conf_path, backup, iface, iface_existed, service)
            out["detail"] = f"syncconf отказ: {(r.stderr or '').strip()[:200]}"
            return out
        # syncconf не переносит Address-строки (территория wg-quick при
        # поднятии сервиса): живая ротация сама синхронизирует адреса —
        # v6 аккаунта уникален, старый Cloudflare дропает
        addr_detail = _syncconf_addresses(iface, conf_path)
    else:
        addr_detail = ""
        _run(["systemctl", "restart", service], capture=True, check=False)

    if not _wait_fresh_handshake(iface, t0):
        _rollback_conf(conf_path, backup, iface, iface_existed, service)
        out["detail"] = (f"свежий handshake не пришёл за {HANDSHAKE_WAIT_SEC} с "
                         f"— конфиг восстановлен из бэкапа")
        warn(f"warp_pool: {out['detail']}")
        return out

    out.update(ok=True, handshake=True,
               detail=f"{account_file} активирован на {iface}"
                      + (f" ({detail})" if detail else "")
                      + (f" [{addr_detail}]" if addr_detail else ""))

    def _mut(pool: dict) -> None:
        pool["active"] = {"file": account_file, "since": time.time()}
    _pool_edit(_mut)

    # seq-v6 (пр. 1 баг-репорта 26.12.2026): ротация сменила warp_v6 —
    # sendThrough в Xray и policy-rule (таблица 309) обязаны ехать за
    # новым адресом автоматически, иначе Xray звонит со старым source и
    # Cloudflare дропает v6-трафик. Идемпотентно; сбой НЕ валит активацию.
    # БЕЗ назначенных групп (и при xray_apply=False) apply_to_xray не
    # зовём — в Xray переприменять нечего, — но policy-rule 309 обязано
    # ехать за новым адресом и так: сами пробы пула (trace/ai_probe при
    # Table=off) ходят по правилу from <warp_v6> → 309 (баг-репорт
    # 27.12.2026, пр. 4.3: раньше правило жило со старым адресом до
    # следующего health-check — до health_interval_min минут ENETUNREACH).
    try:
        pool_now = pool_state()
        if (pool_now.get("mode") == MODE_SEQUENTIAL
                and (pool_now.get("cfg") or {}).get("ip_version") == "6"):
            if ((pool_now.get("cfg") or {}).get("xray_apply", True)
                    and resolve_group_tags(pool_now)):
                res_apply = apply_to_xray()   # внутри — и policy-sync 309
                if res_apply.get("ok"):
                    info(f"warp_pool: seq-v6 переприменён после ротации "
                         f"({res_apply.get('detail')})")
            else:
                v6_new = _seq_warp_v6()
                if v6_new:
                    pol = _seq_v6_policy_sync(v6_new)
                    if pol:
                        info(f"warp_pool: seq-v6 policy после ротации: {pol}")
    except Exception as e:  # noqa: BLE001 — активация важнее переприменения
        warn(f"warp_pool: переприменение Xray после ротации не удалось: {e}")

    success(f"warp_pool: {out['detail']}.")
    return out


def _rollback_conf(conf_path: Path, backup: Optional[Path], iface: str,
                   iface_existed: bool, service: str) -> None:
    """Восстановление бэкапа после неудачной активации: текст бэкапа →
    конфиг → syncconf (iface жил) / systemctl restart (не жил). После
    syncconf адреса интерфейса обязаны соответствовать восстановленному
    конфигу (аккаунт снова сменился — v6 уникален у каждого)."""
    try:
        if backup is not None and backup.exists():
            conf_path.write_text(backup.read_text())
        if iface_existed:
            _run(_syncconf_cmd(iface, conf_path), capture=True, check=False)
            _syncconf_addresses(iface, conf_path)
        else:
            if backup is None:
                conf_path.unlink(missing_ok=True)   # нечего восстанавливать
            else:
                _run(["systemctl", "restart", service], capture=True, check=False)
    except OSError as e:
        warn(f"warp_pool: откат после неудачи не завершён: {e}")


def auto_register_if_needed() -> Optional[str]:
    """Регистрирует один новый аккаунт (если cfg.auto_register). Вызывающий
    решает, «нужен» ли он (vault пуст / все выходы отвергнуты). Возвращает
    имя файла нового аккаунта или None."""
    pool = pool_state()
    if not pool["cfg"].get("auto_register"):
        return None
    created = vault_register(1, quiet=True)
    return created[0].name if created else None


def _rotation_order(vault_files: list, active_file: Optional[str]) -> list:
    """Vault по кругу начиная со следующего после активного."""
    if not vault_files:
        return []
    if active_file in vault_files:
        i = vault_files.index(active_file)
        return vault_files[i + 1:] + vault_files[:i]
    return list(vault_files)


def _ip_rejected_by_any(exit_ip: Optional[str], services: list) -> list:
    """Список сервисов, отвергнувших exit_ip ([] — не отвергнут)."""
    if not exit_ip:
        return []
    from chimera.modules import warp_exit_memory as em
    return [svc for svc in services if em.is_rejected(svc, exit_ip)]


def rotate_active(reason: str, force: bool = False, notify: bool = True) -> dict:
    """Ротация активного аккаунта на следующий пригодный из vault.

    force=False → warp_exit_memory.rotation_allowed(SUBJECT) — лимиты/
    backoff решают; запрет → {rotated: False, причина}. Для каждого
    кандидата ПОСЛЕ разрешения: record_rotation + bump_generation +
    slot_activate; после активации trace_exit_ip() — IP в памяти
    отвергнутых → следующий кандидат (максимум = размер vault). Ни один
    не прошёл → авто-регистрация (cfg.auto_register + rotation_allowed)
    и ещё одна попытка новым аккаунтом. TG — при успехе (cfg.notify);
    notify=False используется health_check_once (у него свои переходные
    уведомления — иначе двойное сообщение)."""
    from chimera.modules import warp_exit_memory as em
    pool = pool_state()
    cfg = pool["cfg"]
    out = {"rotated": False, "detail": ""}

    if not force:
        allowed, why = em.rotation_allowed(SUBJECT)
        if not allowed:
            out["detail"] = f"ротация запрещена памятью выходов: {why}"
            return out

    vault_files = [a["file"] for a in vault_list()]
    active_file = (pool.get("active") or {}).get("file")
    if not vault_files:
        new_file = auto_register_if_needed()
        if not new_file:
            out["detail"] = "vault пуст, регистрация недоступна"
            return out
        vault_files = [new_file]

    order = _rotation_order(vault_files, active_file)
    ipv = "6" if cfg.get("ip_version") == "6" else "4"
    tried = 0
    for cand in order:
        if tried >= len(vault_files):
            break
        tried += 1
        em.record_rotation(SUBJECT)      # ПОСЛЕ разрешения — каждая попытка
        em.bump_generation(SUBJECT)      # активации честно считается ротацией
        res = slot_activate(cand)
        if not res["ok"]:
            continue
        ip = trace_exit_ip(ip_version=ipv)
        if not _ip_rejected_by_any(ip, cfg["services"]):
            out["rotated"] = True
            out["detail"] = (f"ротация {active_file or '—'} → {cand}"
                             + (f", выход {ip}" if ip else "")
                             + f" ({reason})")
            if notify and cfg.get("notify"):
                _tg_notify(f"WARP Pool: {out['detail']}")
            success(f"warp_pool: {out['detail']}.")
            return out

    # Ни один существующий не прошёл — попробовать свежезарегистрированным.
    if cfg.get("auto_register"):
        allowed, why = em.rotation_allowed(SUBJECT)
        if allowed:
            new_file = auto_register_if_needed()
            if new_file:
                em.record_rotation(SUBJECT)
                em.bump_generation(SUBJECT)
                res = slot_activate(new_file)
                if res["ok"]:
                    ip = trace_exit_ip(ip_version=ipv)
                    if not _ip_rejected_by_any(ip, cfg["services"]):
                        out["rotated"] = True
                        out["detail"] = (f"ротация на новый аккаунт {new_file}"
                                         + (f", выход {ip}" if ip else "")
                                         + f" ({reason})")
                        if notify and cfg.get("notify"):
                            _tg_notify(f"WARP Pool: {out['detail']}")
                        return out
    out["detail"] = ("ни один аккаунт vault не дал неотвергнутый выход "
                     f"({tried} попыток, {reason})")
    warn(f"warp_pool: {out['detail']}.")
    return out


# =============================================================================
#  TRACE + TG + HEALTH-CHECK (главная цепочка)
# =============================================================================
def trace_exit_ip(iface: Optional[str] = None,
                  ip_version: str = "4") -> Optional[str]:
    """Выходной IP туннеля: curl -4|-6 --interface <iface> cdn-cgi/trace,
    парсим ip= + требуем warp=on (warp≠on — туннеля нет). None — отказ.
    ip_version=«6» — v6-егресс (баг-репорт 26.12.2026, пр. 1): ротация и
    память выходов честно работают и по v6-адресам."""
    from chimera.modules import warp as warp_mod
    if iface is None:
        iface = warp_mod.WG_INTERFACE
    flag = "-6" if ip_version == "6" else "-4"
    r = _run(["curl", flag, "-sS", "--noproxy", "*",
              "--interface", iface, "--max-time", str(TRACE_TIMEOUT), TRACE_URL],
             capture=True, check=False)
    body = r.stdout or ""
    if r.returncode != 0 or "warp=on" not in body:
        return None
    m = re.search(r"^ip=(\S+)", body, flags=re.MULTILINE)
    return m.group(1) if m else None


def _tg_notify(msg: str) -> None:
    """Лёгкое TG-уведомление (канон fw_guard._notify_tg): telegram.json +
    curl. Нет token/chat_id → молчим. Никогда не бросает."""
    try:
        if not TG_CONFIG.exists():
            return
        c = json.loads(TG_CONFIG.read_text())
        t, ch = c.get("token"), c.get("chat_id")
        if t and ch:
            _run(["curl", "-s", "-o", "/dev/null", "-m", "10",
                  f"https://api.telegram.org/bot{t}/sendMessage",
                  "-d", f"chat_id={ch}", "-d", f"text={msg}"])
    except Exception:
        pass


def _notify_transition(pool: dict, new_class: str, detail: str) -> None:
    """TG ТОЛЬКО на переходах ok↔endpoint_dead↔rotated (прочие классы —
    молча: rejected_cooldown не спамим). Не чаще раза в
    NOTIFY_COOLDOWN_SEC даже при повторе класса. Книга учёта — прямо в
    pool["last_health"] (last_notify_class / last_notify_ts)."""
    if new_class not in ("ok", "endpoint_dead", "rotated"):
        return
    lh = pool.setdefault("last_health", {})
    if not isinstance(lh, dict):
        return
    prev = lh.get("last_notify_class")
    now = time.time()
    cooled = (now - float(lh.get("last_notify_ts") or 0)) >= NOTIFY_COOLDOWN_SEC
    if prev == new_class and not cooled:
        return
    if pool.get("cfg", {}).get("notify", True):
        _tg_notify(f"WARP Pool [{new_class}]: {detail}")
    lh["last_notify_class"] = new_class
    lh["last_notify_ts"] = now


def _finish_report(pool: dict, report: dict) -> None:
    """Сохраняет отчёт в state["last_health"] (перенося книгу уведомлений)
    и персистит ключ warp_pool."""
    lh = pool.get("last_health") or {}
    for key in ("last_notify_class", "last_notify_ts"):
        if key in lh:
            report[key] = lh[key]
    pool["last_health"] = report
    _pool_state_save(pool)


def notify_endpoint_changed(endpoint: str) -> dict:
    """Ручная смена Endpoint WARP (меню WARP → 6) — контекст пула сменился.

    Баг-репорт 26.12.2026, предложение 4: прошлый last_health описывал
    СТАРУЮ ноду выхода (colo/exit_ip/Gemini-вердикт больше не актуальны),
    а backoff/лимит-окно ротаций назначались в контексте старой ноды —
    честная ротация на новом endpoint не должна ждать чужой паузы.
    Сбрасывает: last_health (книга TG-уведомлений сохраняется — cooldown
    не обнуляем), backoff серию+окно (warp_exit_memory.reset_backoff),
    generation (наблюдения над старой нодой аннулируются)."""
    pool = pool_state()
    lh = pool.get("last_health") or {}
    kept = {k: lh.get(k) for k in ("last_notify_class", "last_notify_ts")
            if lh.get(k) is not None}
    pool["last_health"] = {**kept, "endpoint_changed": {
        "ts": time.time(), "endpoint": str(endpoint or ""),
    }}
    _pool_state_save(pool)
    reset_done = False
    try:
        from chimera.modules import warp_exit_memory as em
        reset_done = em.reset_backoff(SUBJECT)
        em.bump_generation(SUBJECT)
    except Exception as e:      # noqa: BLE001 — смена endpoint важнее памяти
        warn(f"warp_pool: сброс backoff при смене endpoint не удался: {e}")
    info(f"warp_pool: endpoint сменился вручную на {endpoint or '?'} — "
         "last_health сброшен"
         + (", backoff/окно ротаций обнулены" if reset_done else ""))
    return pool["last_health"]


def _probe_services(pool: dict, report: dict, ip: str) -> Optional[dict]:
    """Шаги 5–7 цепочки для конкретного IP: память отвергнутых → GL →
    Gemini. Возвращает словарь-исход для раннего выхода (rotated /
    rejected_cooldown) или None — наблюдение чисто, идти к verify-after."""
    from chimera.modules import ai_probe
    from chimera.modules import warp as warp_mod
    from chimera.modules import warp_exit_memory as em
    cfg = pool["cfg"]
    iface = warp_mod.WG_INTERFACE

    em.reset_if_policy_changed()
    rejected_by = _ip_rejected_by_any(ip, cfg["services"])
    if rejected_by:
        report["exit_ip"] = ip
        return _handle_rejection(pool, report, ip,
                                 f"выход отвергнут ({', '.join(rejected_by)})")

    # пробы идут тем же IP-путём, которым работает пул (ip_version=6 —
    # Gemini/GL по WARP IPv6; ai_probe._effective_cfg мержит частичный cfg)
    probe_cfg = {"ip_version": "6" if cfg.get("ip_version") == "6" else "4"}

    if cfg.get("region_check"):
        try:
            res = ai_probe.probe_google_region(iface=iface,
                                               cfg=dict(probe_cfg)) or {}
            report["gl"] = res.get("region")
        except Exception as e:
            warn(f"warp_pool: проба GL не удалась: {e}")

    if cfg.get("gemini_check"):
        try:
            res = ai_probe.probe_gemini(iface=iface,
                                         cfg=dict(probe_cfg)) or {}
        except Exception as e:
            warn(f"warp_pool: проба Gemini не удалась: {e}")
            res = {}
        verdict = res.get("verdict")
        report["gemini"] = verdict
        if verdict in VERDICTS_REJECT:
            em.remember_rejection("gemini", ip, str(verdict))
            report["exit_ip"] = ip
            return _handle_rejection(pool, report, ip,
                                     f"Gemini {verdict} на выходе {ip}")
        if verdict == "SERVING":
            em.health_ok(SUBJECT)
    return None


def _handle_rejection(pool: dict, report: dict, ip: str,
                      why: str) -> dict:
    """Отвергнутый выход: авторотация (если разрешена) или cooldown."""
    from chimera.modules import warp_exit_memory as em
    cfg = pool["cfg"]
    if not cfg.get("auto_rotate"):
        report["class"] = "rejected_cooldown"
        report["detail"] = f"{why}; авторотация выключена"
        return report
    allowed, reason = em.rotation_allowed(SUBJECT)
    if not allowed:
        report["class"] = "rejected_cooldown"
        report["detail"] = f"{why}; ротация запрещена: {reason}"
        return report
    rot = rotate_active(f"health: {why}", notify=False)
    report["actions"].append(f"rotate: {rot['detail']}")
    if rot["rotated"]:
        report["class"] = "rotated"
        report["detail"] = rot["detail"]
        _notify_transition(pool, "rotated", rot["detail"])
    else:
        report["class"] = "rejected_cooldown"
        report["detail"] = f"{why}; ротация не удалась: {rot['detail']}"
    return report


def health_check_once(reason: str = "manual") -> dict:
    """ГЛАВНАЯ ЦЕПОЧКА проверки sequential-режима (отчёт → state
    ["last_health"], ключи ts/reason/class/exit_ip/gl/gemini/actions/detail):

      1. пул выключен / WARP не установлен → class "disabled";
      2. gen = bump_generation(SUBJECT) — поколение наблюдения;
      3. туннель жив (сервис активен + handshake свежий)? нет →
         "endpoint_dead" (+TG на переходе);
      4. ip1 = trace_exit_ip(); None → "endpoint_dead";
      5. память отвергнутых (reset_if_policy_changed + is_rejected по всем
         cfg.services) → отвергнут → авторотация → "rotated" либо
         "rejected_cooldown" (TG молчим);
      6. GL-регион (cfg.region_check → probe_google_region);
      7. Gemini (cfg.gemini_check → probe_gemini): REFUSED/CAPTCHA/DENIED →
         remember_rejection + авторотация; SERVING → health_ok;
      8. verify-after (АНТИ-ГОНКА): ip2 = trace_exit_ip(); ip2 != ip1 →
         повтор всей пробы ОДИН раз; generation != gen → "stale" (чужая
         ротация убила наблюдение); стабильно другой IP → "exit_changed"
         (информативно, не ошибка);
      9. стабильно тот же IP → "ok" + health_ok (если не вызывали)."""
    from chimera.modules import warp as warp_mod
    from chimera.modules import warp_exit_memory as em
    pool = pool_state()
    report = {"ts": time.time(), "reason": reason, "class": "disabled",
              "exit_ip": None, "gl": None, "gemini": None,
              "actions": [], "detail": ""}

    if not pool.get("enabled") or not warp_mod._warp_is_installed():
        report["detail"] = "пул выключен или WARP не установлен"
        _finish_report(pool, report)
        return report

    gen = em.bump_generation(SUBJECT)

    # 3. Туннель жив?
    try:
        alive = warp_mod._warp_service_active() and warp_mod._tunnel_handshake_fresh()
    except Exception as e:
        warn(f"warp_pool: проверка туннеля не удалась: {e}")
        alive = False
    if not alive:
        report["class"] = "endpoint_dead"
        report["detail"] = "туннель неактивен или handshake несвежий"
        _notify_transition(pool, "endpoint_dead", report["detail"])
        _finish_report(pool, report)
        return report

    health_ok_called = False
    first_ip: Optional[str] = None
    # v6-режим: trace по пути пакета пула (ip_version, пр. 1 баг-репорта)
    ipv = "6" if pool["cfg"].get("ip_version") == "6" else "4"
    # Дэдлок после ребута (баг-репорт 27.12.2026): wg-warp.conf — Table=off,
    # таблицу 309/pref 135 поднимает только apply_to_xray(); после рестарта
    # ноды правил нет → шаг 4 (trace_exit_ip «6», curl -6 --interface
    # wg-warp) получает ENETUNREACH и возвращает endpoint_dead, НЕ доезжая
    # до drift-heal на шаге 8 — навсегда. Восстанавливаем policy-routing ДО
    # первой пробы (идемпотентно; правилу from <warp_v6> → 309 нужны и сами
    # пробы пула — даже без назначенных групп Xray).
    if ipv == "6" and pool.get("mode") == MODE_SEQUENTIAL:
        try:
            _v6_boot = _seq_warp_v6()
            if _v6_boot:
                _seq_v6_policy_sync(_v6_boot)
        except Exception as e:      # noqa: BLE001 — health не падает
            warn(f"warp_pool: восстановление policy v6 не удалось: {e}")
    for attempt in (1, 2):
        # 4. Выходной IP.
        ip = trace_exit_ip(ip_version=ipv)
        if ip is None:
            report["class"] = "endpoint_dead"
            report["detail"] = "trace не прошёл (warp!=on или curl отказ)"
            _notify_transition(pool, "endpoint_dead", report["detail"])
            _finish_report(pool, report)
            return report
        if first_ip is None:
            first_ip = ip
        report["exit_ip"] = ip

        # 5–7. Память + GL + Gemini (могут выйти ранним классом).
        early = _probe_services(pool, report, ip)
        if early is not None:
            _finish_report(pool, report)
            return report
        if report.get("gemini") == "SERVING":
            health_ok_called = True

        # 8. verify-after: IP стабилен, пока шла проба?
        ip_after = trace_exit_ip(ip_version=ipv)
        if ip_after == ip:
            if attempt == 1 or ip == first_ip:
                report["class"] = "ok"
            else:
                # Повторная проба прошла по НОВОМУ IP и он держится —
                # информативный класс, а не «ok»: наблюдение началось на
                # другом выходе (ротация кем-то/смена ноды CF на наших глазах).
                report["class"] = "exit_changed"
            report["detail"] = (f"выход {ip}"
                                + (f", GL={report['gl']}" if report.get("gl") else "")
                                + (f", Gemini={report['gemini']}"
                                   if report.get("gemini") else ""))
            if not health_ok_called:
                em.health_ok(SUBJECT)
                health_ok_called = True
            # seq-v6 drift-heal (пр. 1): policy-rules и sendThrough в Xray
            # обязаны соответствовать ЖИВОМУ warp_v6 и после ребута, когда
            # правила потерялись, а конфиг не менялся. Идемпотентно:
            # apply_to_xray при отсутствии дрейфа не пишет/не рестартит.
            try:
                if (pool.get("mode") == MODE_SEQUENTIAL
                        and ipv == "6"
                        and (pool.get("cfg") or {}).get("xray_apply", True)
                        and resolve_group_tags(pool)):
                    apply_to_xray()
            except Exception as e:  # noqa: BLE001 — health не падает
                warn(f"warp_pool: seq-v6 drift-heal не удался: {e}")
            _notify_transition(pool, "ok" if report["class"] == "ok"
                               else report["class"], report["detail"])
            _finish_report(pool, report)
            return report

        # IP сменился посреди наблюдения.
        if em.generation(SUBJECT) != gen:
            report["class"] = "stale"
            report["detail"] = (f"выход сменился {ip}→{ip_after} за время "
                                f"проверки и поколение тоже — чужая ротация, "
                                f"наблюдение аннулировано")
            _finish_report(pool, report)
            return report
        if attempt == 2:
            report["class"] = "exit_changed"
            report["detail"] = (f"выход сменился {ip}→{ip_after} и снова — "
                                f"нестабильное наблюдение (не ошибка)")
            _finish_report(pool, report)
            return report
        # Повтор всей пробы ОДИН раз по новому IP.
        info(f"warp_pool: выход сменился {ip}→{ip_after} во время проверки — "
             f"повтор пробы.")

    # Недостижимо (цикл всегда выходит внутри), но для честности:
    report["class"] = "exit_changed"
    _finish_report(pool, report)
    return report


# =============================================================================
#  ПАРАЛЛЕЛЬНЫЙ РЕЖИМ (экспериментальный): слоты wg-warp2..wg-warpN
# =============================================================================
def slot_iface(slot: int) -> str:
    return f"{IFACE_PREFIX}{slot}"


def slot_table(slot: int) -> int:
    return TABLE_BASE + slot


def slot_mark(slot: int) -> int:
    return MARK_BASE + slot


def slot_prio(slot: int) -> int:
    return RULE_PRIO_BASE + slot - 1


def _slot_subject(iface: str) -> str:
    return f"{SUBJECT}:{iface}"


def parallel_slot_add(account_file: str) -> dict:
    """Добавляет слот для аккаунта (номер — минимальный свободный ≥ 2,
    всего не больше cfg.max_slots). Сам туннель НЕ поднимает —
    parallel_apply()."""
    pool = pool_state()
    parallel = pool.setdefault("parallel", [])
    if any(s.get("file") == account_file for s in parallel):
        return {"ok": False, "detail": f"{account_file} уже в слоте"}
    if len(parallel) >= int(pool["cfg"].get("max_slots", 4)):
        return {"ok": False, "detail": "достигнут лимит слотов (cfg.max_slots)"}
    if not (ACCOUNTS_DIR / account_file).exists():
        return {"ok": False, "detail": f"аккаунт не найден: {account_file}"}
    used = {s.get("slot") for s in parallel}
    slot = 2
    while slot in used:
        slot += 1
    entry = {"slot": slot, "file": account_file, "iface": slot_iface(slot),
             "mark": slot_mark(slot), "table": slot_table(slot),
             "status": "down", "exit_ip": None, "gl": None,
             "gemini": None, "last_check": 0}
    parallel.append(entry)
    _pool_state_save(pool)
    return {"ok": True, "slot": slot, "entry": entry,
            "detail": f"слот {slot} ({entry['iface']}) добавлен"}


def _rule_present(mark: int, table: int) -> bool:
    """Есть ли наше fwmark-правило в `ip rule` (вывод печатает марку
    hex-формой — сверяем обе записи)."""
    out = _run(["ip", "rule", "list"], capture=True, check=False).stdout or ""
    hexmark = f"0x{mark:x}"
    if f"fwmark {hexmark}" not in out and f"fwmark {mark}" not in out:
        return False
    return f"lookup {table}" in out or f"table {table}" in out


def _rule_ensure(mark: int, table: int, prio: int) -> None:
    """Идемпотентное `ip -4 rule add fwmark <mark> lookup <table>
    priority <prio>` (перед add — проверка наличия)."""
    if _rule_present(mark, table):
        return
    _run(["ip", "-4", "rule", "add", "fwmark", f"0x{mark:x}",
          "lookup", str(table), "priority", str(prio)], check=False)


def _endpoint_protective_cmd(host: str, orig) -> list:
    """`ip route replace <host>/32 via <gw> dev <if> metric 5` — защитный
    маршрут до endpoint'а слота мимо всех туннелей (оригинальный маршрут —
    warp_mod._load_original_route(); on-link дефолт без шлюза → без via,
    канон warp._protective_route_cmd)."""
    orig_gw, orig_if = orig
    if orig_gw:
        return ["ip", "route", "replace", f"{host}/32", "via", orig_gw,
                "dev", orig_if, "metric", "5"]
    return ["ip", "route", "replace", f"{host}/32", "dev", orig_if, "metric", "5"]


def parallel_apply() -> dict:
    """Поднимает ВСЕ слоты state["parallel"] (идемпотентно — повторный вызов
    не дублирует правила).

    Для каждого слота: конфиг из аккаунта (endpoint НЕ подменяется — у
    слота свой дефолтный) → защитный маршрут до endpoint'а слота
    (ip route replace <host>/32 via <orig_gw>...; нет оригинального
    маршрута → слот пропускается с warning, остальные живут) → запись
    /etc/wireguard/<iface>.conf → `ip link add <iface> type <link_type>`
    (link_type — транспорт-aware warp._wg_link_type, если линка нет) →
    `wg setconf <iface> <(wg-quick strip ...)` → link up →
    адреса из Address= → `ip route replace default dev <iface> table
    <table>` → fwmark-правило (идемпотентно)."""
    from chimera.modules import warp as warp_mod
    pool = pool_state()
    results = {"applied": [], "skipped": [], "failed": []}
    orig = warp_mod._load_original_route()

    # Архитектурная граница (осознанная): слоты пула — vanilla-wg домен,
    # AWG-обфускация (Jc/I1-I5) есть ТОЛЬКО у прода wg-warp (warp_awg
    # маскирует тот же туннель, а слотам нужны свои параметры/стейт —
    # отдельный проект). В сетях, где DPI режет vanilla-WireGuard UDP
    # (ветка wg_udp_blocked — та, ради которой транспорт и включают),
    # handshake слотов не пройдёт: честно предупреждаем, прод не затронут
    # (seq-ротация wg-warp AWG-директивы сохраняет — см. slot_activate).
    if warp_mod._awg_transport_state() is True:
        warn("warp_pool: активен WARP-over-AmneziaWG — параллельные слоты "
             "остаются vanilla-WG (без Jc-обфускации): в сетях с блокировкой "
             "vanilla-WireGuard UDP handshake слотов не пройдёт "
             "(архитектурное ограничение пула, прод wg-warp не затронут)")

    for entry in pool.get("parallel") or []:
        iface = entry.get("iface") or slot_iface(entry.get("slot", 2))
        account = entry.get("file")
        account_path = ACCOUNTS_DIR / str(account)
        if orig is None:
            warn(f"warp_pool: {iface}: оригинальный маршрут неизвестен "
                 f"(warp.py не захватывал) — защитный маршрут до endpoint "
                 f"не построить, слот пропущен.")
            entry["status"] = "down"
            results["skipped"].append({"iface": iface, "reason": "no_original_route"})
            continue
        if not account_path.exists():
            warn(f"warp_pool: {iface}: аккаунт {account} исчез из vault — "
                 f"слот пропущен.")
            entry["status"] = "down"
            results["skipped"].append({"iface": iface, "reason": "account_missing"})
            continue
        conf, detail = _build_conf_from_account(account_path, endpoint=None)
        if not conf:
            warn(f"warp_pool: {iface}: {detail}")
            entry["status"] = "down"
            results["failed"].append({"iface": iface, "reason": detail})
            continue

        # Защитный маршрут до endpoint'а слота (вне туннелей).
        host = _conf_endpoint_host(conf)
        if host:
            _run(_endpoint_protective_cmd(host, orig), check=False, quiet=True)

        conf_path = _wg_config_path(iface)
        try:
            conf_path.parent.mkdir(parents=True, exist_ok=True)
            conf_path.write_text(conf)
            conf_path.chmod(0o600)
        except OSError as e:
            warn(f"warp_pool: {iface}: не удалось записать {conf_path}: {e}")
            entry["status"] = "down"
            results["failed"].append({"iface": iface, "reason": str(e)})
            continue

        if not warp_mod._wg_iface_exists(iface):
            # Тип линка — транспорт-aware (warp._wg_link_type): при активном
            # WARP-over-AmneziaWG vanilla-модуля wireguard в ядре может не
            # быть — amneziaawg-линк поднимает и vanilla-конфиг слота (без
            # Jc-директив ведёт себя как чистый vanilla-WG). «unknown» —
            # транспорт не определён: канон слотов — wireguard (как было).
            link_type = warp_mod._wg_link_type(iface)
            if link_type == "unknown":
                link_type = "wireguard"
            _run(["ip", "link", "add", iface, "type", link_type], check=False)
        r = _run(_syncconf_cmd(iface, conf_path, verb="setconf"),
                 capture=True, check=False)
        if r.returncode != 0:
            warn(f"warp_pool: {iface}: setconf отказ: "
                 f"{(r.stderr or '').strip()[:200]}")
            entry["status"] = "down"
            results["failed"].append({"iface": iface, "reason": "setconf"})
            continue
        _run(["ip", "link", "set", iface, "up"], check=False)
        for addr in _conf_addresses(conf):
            _run(["ip", "address", "add", addr, "dev", iface],
                 check=False, quiet=True)   # уже есть — норм (идемпотентность)
        _run(["ip", "route", "replace", "default", "dev", iface,
              "table", str(entry["table"])], check=False)
        _rule_ensure(entry["mark"], entry["table"], slot_prio(entry["slot"]))

        entry["status"] = "up"
        results["applied"].append({"iface": iface, "file": account})

    _pool_state_save(pool)
    if results["applied"]:
        success(f"warp_pool: поднято слотов: {len(results['applied'])}"
                + (f", пропущено: {len(results['skipped'])}" if results["skipped"] else "")
                + (f", отказов: {len(results['failed'])}" if results["failed"] else ""))
    return results


def parallel_teardown_slot(entry: dict) -> None:
    """Опускает ОДИН слот: ip rule del + ip link del. Защитные маршруты до
    endpoint'ов СОЗНАТЕЛЬНО остаются — ими владеет warp.py-канон."""
    iface = entry.get("iface") or slot_iface(entry.get("slot", 2))
    _run(["ip", "rule", "del", "fwmark", f"0x{entry['mark']:x}",
          "lookup", str(entry["table"]),
          "priority", str(slot_prio(entry.get("slot", 2)))],
         check=False, quiet=True)
    _run(["ip", "link", "del", iface], check=False, quiet=True)
    entry["status"] = "down"


def parallel_teardown() -> dict:
    """Опускает все параллельные слоты (rule + link у каждого). Слоты
    остаются в state (конфигурация), поднимаются снова parallel_apply()."""
    pool = pool_state()
    down = []
    for entry in pool.get("parallel") or []:
        parallel_teardown_slot(entry)
        down.append(entry.get("iface"))
    _pool_state_save(pool)
    if down:
        success(f"warp_pool: слоты опущены: {', '.join(str(x) for x in down)}")
    return {"down": down}


def parallel_slot_remove(slot: int) -> dict:
    """Убирает слот из конфигурации: teardown + удаление записи из state
    (аккаунт остаётся в vault) + apply_to_xray, чтобы outbound не висел."""
    pool = pool_state()
    entry = next((s for s in pool.get("parallel") or []
                  if s.get("slot") == slot), None)
    if entry is None:
        return {"ok": False, "detail": f"слот {slot} не найден"}
    parallel_teardown_slot(entry)
    pool["parallel"] = [s for s in pool.get("parallel") or []
                        if s.get("slot") != slot]
    _pool_state_save(pool)
    if pool["cfg"].get("xray_apply"):
        apply_to_xray()
    return {"ok": True, "detail": f"слот {slot} ({entry['iface']}) убран"}


def parallel_health_once() -> dict:
    """Health-check всех параллельных слотов (цепочка как sequential, но
    trace/GL/Gemini — по --interface слота). Статусы → state["parallel"]:
    "up" | "down" | "rejected" (отвергнут по памяти или вердикту Gemini);
    exit_ip/gl/gemini сохраняются. После — авточто групп и apply_to_xray
    (drift-heal, cfg.xray_apply)."""
    from chimera.modules import ai_probe
    from chimera.modules import warp_exit_memory as em
    pool = pool_state()
    cfg = pool["cfg"]
    summary = {"slots": []}

    for entry in pool.get("parallel") or []:
        iface = entry.get("iface") or slot_iface(entry.get("slot", 2))
        now = time.time()
        ip = trace_exit_ip(iface)
        gl = gem = None
        if ip is None:
            entry["status"] = "down"
            entry["exit_ip"] = None
        else:
            rejected_by = _ip_rejected_by_any(ip, cfg["services"])
            if cfg.get("region_check"):
                try:
                    gl = (ai_probe.probe_google_region(iface=iface) or {}).get("region")
                except Exception as e:
                    warn(f"warp_pool: {iface}: проба GL не удалась: {e}")
            if cfg.get("gemini_check"):
                try:
                    gem = (ai_probe.probe_gemini(iface=iface) or {}).get("verdict")
                except Exception as e:
                    warn(f"warp_pool: {iface}: проба Gemini не удалась: {e}")
            if rejected_by:
                entry["status"] = "rejected"
            elif gem in VERDICTS_REJECT:
                em.remember_rejection("gemini", ip, str(gem))
                entry["status"] = "rejected"
            else:
                entry["status"] = "up"
                em.health_ok(_slot_subject(iface))
            entry["exit_ip"] = ip
        entry["gl"] = gl
        entry["gemini"] = gem
        entry["last_check"] = now
        summary["slots"].append({"iface": iface, "status": entry["status"],
                                 "exit_ip": ip, "gl": gl, "gemini": gem})

    _pool_state_save(pool)
    summary["groups"] = resolve_group_tags(pool)
    if cfg.get("xray_apply"):
        summary["xray"] = apply_to_xray()
    return summary


# =============================================================================
#  ГРУППЫ МАРШРУТИЗАЦИИ + XRAY
# =============================================================================
def _auto_tag_for_group(group: str, pool: dict) -> Optional[str]:
    """Слот для группы в режиме "auto": google_ai → gemini==SERVING,
    youtube → gl==cfg.target_region (приоритет слотам со статусом up;
    порядок стабильный). custom — только вручную (None)."""
    cfg = pool["cfg"]
    parallel = pool.get("parallel") or []
    if group == "google_ai":
        cands = [s for s in parallel if s.get("gemini") == "SERVING"]
    elif group == "youtube":
        cands = [s for s in parallel if s.get("gl") == cfg.get("target_region")]
    else:
        return None
    cands.sort(key=lambda s: (s.get("status") != "up", s.get("slot", 0)))
    return TAG_PREFIX + cands[0]["iface"] if cands else None


def resolve_group_tags(pool: Optional[dict] = None) -> dict:
    """Эффективные теги групп: значение "auto" → автовыбор слота; тег
    "warp-slot-..." → как есть; None → группа выключена.
    Sequential + ip_version=6: любой назначенной группе соответствует
    ЕДИНЫЙ egress wg-warp (SEQ_XRAY_TAG, см. xray_outbound_entries);
    sequential+IPv4 группы не разводятся (нет безопасного egress без
    SO_MARK — Xray на проде без root). {group: outboundTag}."""
    if pool is None:
        pool = pool_state()
    out: dict = {}
    groups = pool.get("groups") or {}
    seq_v6 = (pool.get("mode") == MODE_SEQUENTIAL
              and (pool.get("cfg") or {}).get("ip_version") == "6")
    for group in GROUPS_ALL:
        val = groups.get(group)
        if not val:
            continue
        if pool.get("mode") == MODE_SEQUENTIAL:
            # sequential: единственный возможный egress — wg-warp через
            # seq-v6 (ip_version=6); IPv4 не разводится (нет SO_MARK),
            # «auto»/осиротевшие слот-теги параллельного режима — выкл
            if seq_v6:
                out[group] = SEQ_XRAY_TAG
            continue
        if val == "auto":
            tag = _auto_tag_for_group(group, pool)
            if tag:
                out[group] = tag
        elif str(val).startswith(TAG_PREFIX):
            out[group] = str(val)
    return out


def _normalize_domain_rule(d: str) -> str:
    """Голый домен → 'domain:...' (субдоменный матч Xray). Уже оформленные
    записи (domain:/full:/regexp:/geosite:) — как есть. Голая строка в
    массиве domain Xray — это PLAIN-подстрока: 'gemini.google' матчит и
    'gemini.google.evil.example' (баг-репорт 27.12.2026, пр. 4.1: курируемый
    список itdoginfo отдаёт голые домены; ветка custom нормализовала, а
    google_ai/youtube — нет)."""
    d = str(d).strip().lower()
    if d and not d.startswith(("domain:", "full:", "regexp:", "geosite:")):
        d = f"domain:{d}"
    return d


def _group_domains(group: str, pool: dict) -> list:
    """Домены группы (все записи нормализованы в domain:-форму — пр. 4.1):
    google_ai — курируемый список из КЭША независимо от флага «включён» в
    SELECTIVE (пр. 3.3: флаг WARP → 7 управляет системными /32-маршрутами,
    а группа пула — ДРУГОЙ потребитель, Xray-правила), youtube — константа
    youtube_warp_route._YOUTUBE_DOMAINS (лениво), custom —
    cfg.custom_domains."""
    if group == "google_ai":
        from chimera.modules import warp_curated_lists as wcl
        try:
            raw = wcl.get_list_domains("google_ai")
        except Exception as e:
            warn(f"warp_pool: список google_ai недоступен: {e}")
            return []
        if not raw:
            warn("warp_pool: кэш списка google_ai пуст — включите Google AI "
                 "в WARP → «Курируемые списки» и синхронизируйте (это ставит "
                 "суточный cron обновления); группа пула от флага SELECTIVE "
                 "не зависит, но кэш должен существовать")
        return [_normalize_domain_rule(d) for d in raw if str(d).strip()]
    if group == "youtube":
        from chimera.modules import youtube_warp_route
        raw = list(getattr(youtube_warp_route, "_YOUTUBE_DOMAINS", []))
        return [_normalize_domain_rule(d) for d in raw if str(d).strip()]
    if group == "custom":
        raw = pool["cfg"].get("custom_domains") or []
        return [_normalize_domain_rule(d) for d in raw if str(d).strip()]
    return []


def _seq_warp_v6() -> Optional[str]:
    """IPv6-адрес туннеля wg-warp из живого конфига (без префикса).
    None — v6 в конфиге нет (аккаунт wgcf без v6 / конфиг недоступен)."""
    from chimera.modules import warp as warp_mod
    try:
        text = warp_mod.WG_CONFIG.read_text()
    except OSError:
        return None
    for a in _conf_addresses(text):
        if ":" in a:
            return a.split("/")[0]
    return None


def _seq_v6_policy_sync(warp_v6: str) -> str:
    """Policy-routing IPv6 для sequential-егресса (архитектура проверена
    в бою, баг-репорт 26.12.2026, ч. 2 — WARP IPv6 + Xray):

        ip -6 route replace default dev wg-warp table 309
        ip -6 rule add from <warp_v6>/128 lookup 309 pref 135

    Пакеты с source=warp_v6 (freedom.sendThrough) уходят в туннель, НЕ
    трогая основную таблицу и IPv4. Идемпотентно: правило от ДРУГОГО
    адреса (ротация сменила аккаунт) снимается, актуальное не
    дублируется. Возвращает человекочитаемую деталь ('' — нечего)."""
    from chimera.modules import warp as warp_mod
    iface = warp_mod.WG_INTERFACE
    r = _run(["ip", "-6", "route", "replace", "default", "dev", iface,
              "table", str(SEQ_V6_TABLE)], capture=True, check=False)
    if r.returncode != 0:
        warn(f"warp_pool: ip -6 route replace default dev {iface} "
             f"table {SEQ_V6_TABLE} отказ: {(r.stderr or '').strip()[:120]}")
        return ""
    detail: list = []
    rules = _run(["ip", "-6", "rule", "show"], capture=True, check=False)
    have_current = False
    if rules.returncode == 0:
        for ln in (rules.stdout or "").splitlines():
            if f"lookup {SEQ_V6_TABLE}" not in ln:
                continue
            # Адрес — ТОКЕН после 'from', не подстрока: 'from ...::1' ложно
            # матчит 'from ...::12' (баг-репорт 27.12.2026, пр. 4.2) →
            # have_current ложно гасил и del старого, и add нового правила.
            # ip -6 rule show печатает host-адрес без /128, но строку с
            # /128 тоже принимаем (устойчивость к формату вывода).
            toks = ln.split()
            from_addr = ""
            for i, t in enumerate(toks):
                if t == "from" and i + 1 < len(toks):
                    from_addr = toks[i + 1]
                    break
            if from_addr in (warp_v6, f"{warp_v6}/128"):
                have_current = True
                continue
            # правило ПРЕДЫДУЩЕГО аккаунта (ротация сменила warp_v6)
            spec = (ln.split(":", 1)[1].strip() if ":" in ln else ln.strip())
            rd = _run(["ip", "-6", "rule", "del"] + spec.split(),
                      capture=True, check=False)
            if rd.returncode == 0:
                detail.append(f"-rule: {spec}")
    if not have_current:
        # «from» и адрес — РАЗНЫЕ токены списка: _run выполняется без shell,
        # склеенный «from <addr>/128» одним элементом ломал утилиту ip и
        # правило pref 135 не вставало (баг-репорт 27.12.2026; юнит-тест
        # проверял " ".join(cmd) и баг не видел — строки совпадают).
        ra = _run(["ip", "-6", "rule", "add", "from", f"{warp_v6}/128",
                   "lookup", str(SEQ_V6_TABLE), "pref", str(SEQ_V6_PREF)],
                  capture=True, check=False)
        if ra.returncode == 0:
            detail.append(f"+rule: from {warp_v6}/128 → таблица {SEQ_V6_TABLE}")
        else:
            warn(f"warp_pool: ip -6 rule add from {warp_v6} отказ: "
                 f"{(ra.stderr or '').strip()[:120]}")
    return " ".join(detail)


def _seq_v6_policy_teardown() -> int:
    """Снять ВСЕ policy-правила таблицы 309 и её default-маршрут (группы
    не разведены / ip_version=4 / режим parallel) — идемпотентно. Возвращает
    число снятых правил."""
    removed = 0
    rules = _run(["ip", "-6", "rule", "show"], capture=True, check=False)
    if rules.returncode == 0:
        for ln in (rules.stdout or "").splitlines():
            if f"lookup {SEQ_V6_TABLE}" not in ln:
                continue
            spec = (ln.split(":", 1)[1].strip() if ":" in ln else ln.strip())
            rd = _run(["ip", "-6", "rule", "del"] + spec.split(),
                      capture=True, check=False)
            if rd.returncode == 0:
                removed += 1
    _run(["ip", "-6", "route", "flush", "table", str(SEQ_V6_TABLE)],
         capture=True, check=False)
    return removed


def xray_outbound_entries(pool: Optional[dict] = None) -> list:
    """Outbound-entries живых слотов (чистая функция): freedom + sockopt.mark
    (SO_MARK — ядро маршрутизирует по fwmark в таблицу слота; sendThrough
    не нужен — источником выступает сама марка).

    Sequential + ip_version=6 (баг-репорт 26.12.2026, пр. 1): при
    назначенных группах добавляется ЕДИНЫЙ egress wg-warp — freedom с
    КОРНЕВЫМ sendThrough=<warp_v6> и дуал-записью domainStrategy=UseIPv6
    (make_freedom_outbound). БЕЗ sockopt.mark: Xray на проде работает от
    пользователя xray без root/CAP_NET_ADMIN — SO_MARK недоступен,
    источником выступает привязка, маршрутизация — policy-rule по
    source-v6 (таблица 309, см. _seq_v6_policy_sync)."""
    if pool is None:
        pool = pool_state()
    out = []
    for s in pool.get("parallel") or []:
        if s.get("status") != "up":
            continue
        out.append({
            "tag": TAG_PREFIX + str(s.get("iface", "")),
            "protocol": "freedom",
            "settings": {},
            "sockopt": {"mark": int(s.get("mark", 0))},
        })
    if (pool.get("mode") == MODE_SEQUENTIAL
            and (pool.get("cfg") or {}).get("ip_version") == "6"
            and resolve_group_tags(pool)):
        v6 = _seq_warp_v6()
        if v6:
            from chimera.modules.domain_strategy import make_freedom_outbound
            out.append(make_freedom_outbound(SEQ_XRAY_TAG, "UseIPv6",
                                             send_through=v6))
        else:
            warn("warp_pool: ip_version=6, но у аккаунта wg-warp нет "
                 "IPv6-адреса — группа не применяется (ротация на v6-"
                 "аккаунт оживит egress)")
    return out


def routing_rule_entries(pool: Optional[dict] = None) -> list:
    """Routing-правила групп (чистая функция): {"type": "field", "domain":
    [...], "outboundTag": tag} для каждой назначенной группы с доменами."""
    if pool is None:
        pool = pool_state()
    rules = []
    for group, tag in resolve_group_tags(pool).items():
        domains = _group_domains(group, pool)
        if domains:
            rules.append({"type": "field", "domain": domains,
                          "outboundTag": tag})
    return rules


def _xray_config_paths() -> list:
    paths = []
    if XRAY_CONFIG.exists():
        paths.append(XRAY_CONFIG)
    if XRAY_ALT_CONFIG.exists():
        paths.append(XRAY_ALT_CONFIG)
    return paths


def _xray_validate(path: Path) -> bool:
    """`xray run -test -config <path>` (команда — как в custom_outbounds).
    True — конфиг валиден."""
    r = _run([XRAY_BIN, "run", "-test", "-config", str(path)],
             capture=True, quiet=True, check=False)
    return r.returncode == 0


def _reload_xray() -> bool:
    """Безопасный рестарт xray (канон: reset-failed → restart → is-active
    с ограниченным ожиданием; при провале — вторая попытка)."""
    _run(["systemctl", "reset-failed", XRAY_UNIT], check=False, quiet=True)
    _run(["systemctl", "restart", XRAY_UNIT], check=False, quiet=True)
    for _ in range(15):
        r = _run(["systemctl", "is-active", XRAY_UNIT], capture=True, check=False)
        if (r.stdout or "").strip() == "active":
            return True
        time.sleep(1)
    _run(["systemctl", "reset-failed", XRAY_UNIT], check=False, quiet=True)
    _run(["systemctl", "restart", XRAY_UNIT], check=False, quiet=True)
    time.sleep(2)
    r = _run(["systemctl", "is-active", XRAY_UNIT], capture=True, check=False)
    if (r.stdout or "").strip() == "active":
        return True
    warn("warp_pool: xray не поднялся после применения слотов — "
         "проверьте journalctl -u xray -n 30")
    return False


def _ensure_quic_dest_override(cfg: dict) -> bool:
    """Докинуть «quic» в sniffing.destOverride VLESS-inbound'ов конфига.

    Активируется при назначении доменных правил групп (apply_to_xray):
    Google AI / YouTube в браузере идут в основном по udp:443 (QUIC) —
    без «quic» в destOverride эти потоки пролетают мимо доменного
    routing-правила напрямую в direct (боевой access.log, баг-репорт
    26.12.2026, пр. 2). True — конфиг изменён."""
    changed = False
    for ib in cfg.get("inbounds", []) or []:
        if not isinstance(ib, dict) or ib.get("protocol") != "vless":
            continue
        sn = ib.get("sniffing")
        if not isinstance(sn, dict) or not sn.get("enabled"):
            continue
        do = sn.get("destOverride")
        if isinstance(do, list) and "quic" not in do:
            sn["destOverride"] = list(do) + ["quic"]
            changed = True
    return changed


_CATCHALL_SELECTORS = ("domain", "ip", "port", "source", "sourcePort",
                       "user", "email", "inboundTag", "protocol", "attrs")


def _is_catchall_rule(rule) -> bool:
    """Правило Xray-routing, перехватывающее ЛЮБОЙ трафик: без селекторов
    (domain/ip/port/source/sourcePort/user/inboundTag/protocol/attrs) и —
    если network задан — покрывающее и tcp, и udp («network: tcp,udp» —
    не сужает). Именно такие правила (напр., «{"network": "tcp,udp",
    "outboundTag": "direct"}» из базового конфига инсталлятора) делают
    недостижимым всё дописанное ПОСЛЕ них: Xray — first-match-wins
    (баг-репорт 27.12.2026, пр. 3.1: живой access.log — 0 попаданий в
    warp-slot-seq, 100% трафика google_ai уходило в direct)."""
    if not isinstance(rule, dict):
        return False
    for key in _CATCHALL_SELECTORS:
        if rule.get(key):
            return False
    net = str(rule.get("network") or "").strip()
    if net:
        protos = {p.strip().lower() for p in net.split(",") if p.strip()}
        if not {"tcp", "udp"} <= protos:
            return False
    return True


def apply_to_xray(restart: bool = True) -> dict:
    """Синхронизирует слоты/группы → /etc/xray/config.json (+alt, если есть).

    Идемпотентно: из outbounds[] удаляются ВСЕ entries с нашим TAG_PREFIX
    (по tag), из routing.rules — с нашим outboundTag, затем добавляются
    текущие; дефолтный (первый) outbound не трогается. Если после пересборки
    текст конфига не изменился — запись/валидация/рестарт пропускаются
    (cron drift-heal не дёргает xray зря). Валидация `xray run -test`
    (бинарь есть) с откатом к исходному тексту при ошибке. Возвращает
    {ok, changed, outbounds, rules, detail}."""
    paths = _xray_config_paths()
    if not paths:
        return {"ok": False, "changed": False, "outbounds": 0, "rules": 0,
                "detail": "конфиг Xray не найден"}

    pool = pool_state()
    outbounds = xray_outbound_entries(pool)
    rules = routing_rule_entries(pool)
    # защита от висячих правил: outboundTag без живого outbound'а (напр.,
    # seq-v6 назначен, но у аккаунта wg-warp нет v6-адреса) — Xray
    # отклонил бы конфиг целиком
    live_tags = {o.get("tag") for o in outbounds}
    rules = [r for r in rules if r.get("outboundTag") in live_tags]

    # policy-routing v6 sequential-егресса: держим синхронным с группами
    # ДОБРОТИВА (сразу и при «изменений нет»: правила могли потеряться
    # после ребута, а конфиг Xray при этом не менялся).
    # Баг-репорт 27.12.2026: ip_version=6 БЕЗ назначенных групп — таблицу
    # 309 НЕ сносим: сами пробы пула (trace/ai_probe по wg-warp при
    # Table=off) ходят по правилу from <warp_v6> → 309, teardown оставлял
    # их без маршрута (ENETUNREACH).
    seq_v6_egress = any(o.get("tag") == SEQ_XRAY_TAG for o in outbounds)
    seq_v6_mode = (pool.get("mode") == MODE_SEQUENTIAL
                   and (pool.get("cfg") or {}).get("ip_version") == "6")
    if seq_v6_egress or seq_v6_mode:
        _v6 = _seq_warp_v6()
        if _v6:
            _seq_v6_policy_sync(_v6)
        elif not seq_v6_egress:
            # probes-режим, но v6 нет в живом конфиге (v4-аккаунт):
            # снимаем хвосты прошлых аккаунтов; egress без v6 не трогаем
            # (warn уже был в xray_outbound_entries, ротация оживит)
            _seq_v6_policy_teardown()
    else:
        _seq_v6_policy_teardown()

    # Доменные правила есть → inbound'ы обязаны перехватывать и QUIC
    # (udp:443), иначе Google AI/YouTube тихо уходят мимо правил в direct
    # (баг-репорт 26.12.2026, пр. 2)
    want_quic = bool(rules)
    snapshots: dict = {}
    changed_any = False

    for path in paths:
        try:
            cfg = json.loads(path.read_text())
        except Exception as e:
            warn(f"warp_pool: {path} не читается: {e}")
            continue
        if not isinstance(cfg.get("outbounds"), list) or not cfg["outbounds"]:
            warn(f"warp_pool: {path}: нет outbounds — файл пропущен "
                 f"(дефолтный outbound обязан существовать)")
            continue
        snapshots[str(path)] = path.read_text()

        obs = [o for o in cfg["outbounds"]
               if not str((o or {}).get("tag", "")).startswith(TAG_PREFIX)]
        obs.extend(json.loads(json.dumps(outbounds)))   # deep copy, канон
        cfg["outbounds"] = obs

        routing = cfg.setdefault("routing", {})
        if not isinstance(routing, dict):
            routing = {}
            cfg["routing"] = routing
        rr = [r for r in (routing.get("rules") or [])
              if not str((r or {}).get("outboundTag", "")).startswith(TAG_PREFIX)]
        # Вставка ПЕРЕД первым catch-all, не в конец (баг-репорт 27.12.2026,
        # пр. 3.1): правила групп дописывались ПОСЛЕ «network tcp,udp →
        # direct» и были недостижимы (first-match-wins; живой access.log:
        # warp-slot-seq — 0 запросов, google_ai — 100% в direct). Все
        # селекторные правила (BLOCK/as_direct/xray-stats-api/localhost/
        # bittorrent) остаются ВЫШЕ наших; catch-all и всё за ним — ниже.
        fresh_rules = json.loads(json.dumps(rules))
        insert_at = next((i for i, r in enumerate(rr)
                          if _is_catchall_rule(r)), len(rr))
        rr[insert_at:insert_at] = fresh_rules
        routing["rules"] = rr

        if want_quic:
            _ensure_quic_dest_override(cfg)

        new_text = json.dumps(cfg, indent=2, ensure_ascii=False)
        if new_text != snapshots[str(path)]:
            try:
                path.write_text(new_text)
                changed_any = True
            except OSError as e:
                warn(f"warp_pool: не удалось записать {path}: {e}")
                return {"ok": False, "changed": False,
                        "outbounds": len(outbounds), "rules": len(rules),
                        "detail": f"ошибка записи {path}: {e}"}

    if not changed_any:
        return {"ok": True, "changed": False, "outbounds": len(outbounds),
                "rules": len(rules), "detail": "изменений нет (drift отсутствует)"}

    # Валидация живым xray (если бинарь есть) с откатом при ошибке.
    if Path(XRAY_BIN).exists():
        for path in paths:
            if str(path) not in snapshots:
                continue
            if _xray_validate(path):
                continue
            for p2, snap in snapshots.items():
                try:
                    Path(p2).write_text(snap)
                except OSError:
                    pass
            return {"ok": False, "changed": False,
                    "outbounds": len(outbounds), "rules": len(rules),
                    "detail": f"xray run -test отклонил {path} — конфиг откачен"}

    detail = (f"outbounds: {len(outbounds)}, routing-правил: {len(rules)}")
    if restart:
        if _reload_xray():
            success(f"warp_pool: применено к Xray ({detail}).")
        else:
            return {"ok": False, "changed": True,
                    "outbounds": len(outbounds), "rules": len(rules),
                    "detail": f"применено ({detail}), но xray не перезапустился"}
    return {"ok": True, "changed": True, "outbounds": len(outbounds),
            "rules": len(rules), "detail": detail}


# =============================================================================
#  CRON
# =============================================================================
def _cron_interval(interval_min: int) -> int:
    """Санитарный кламп интервала для формы */N (1..59)."""
    try:
        n = int(interval_min)
    except (TypeError, ValueError):
        return int(DEFAULT_CFG["health_interval_min"])
    return max(1, min(59, n))


def _manage_cron(enabled: bool, interval_min: int = 10) -> None:
    """Ставит/снимает /etc/cron.d/warp-pool (канон warp_scan_pools):
    */N * * * * root /usr/bin/python3 <модуль> --health >> лог 2>&1
    + @reboot-строка (баг-репорт 27.12.2026, пр. 4.5): wg-warp.conf —
    Table=off, таблицу 309/pref 135 и drift Xray после ребута поднимает
    только health_check_once (pre-sync policy ДО первой пробы); без неё
    восстановление ждёт первого тика */N — до health_interval_min минут
    туннельные пробы ENETUNREACH. sleep 60 — дать wg-quick@wg-warp
    подняться (ip route replace откажет на несуществующем интерфейсе;
    пул выключен → --health тихо выходит, строка безопасна)."""
    CRON_FILE.unlink(missing_ok=True)
    if enabled:
        interval = _cron_interval(interval_min)
        content = (
            f"*/{interval} * * * * root /usr/bin/python3 "
            f"{MODULE_PATH} --health >> {CRON_LOG} 2>&1\n"
            f"@reboot root sleep 60 && /usr/bin/python3 "
            f"{MODULE_PATH} --health >> {CRON_LOG} 2>&1\n"
        )
        try:
            CRON_FILE.parent.mkdir(parents=True, exist_ok=True)
            CRON_FILE.write_text(content)
            CRON_FILE.chmod(0o644)
        except OSError as e:
            warn(f"warp_pool: не удалось записать {CRON_FILE}: {e}")


def cron_installed() -> bool:
    return CRON_FILE.exists()


def set_cron(enabled: bool) -> None:
    """TUI/CLI-обёртка: файл + зеркало состояния в state["cron"] (интервал —
    cfg.health_interval_min)."""
    pool = pool_state()
    interval = pool["cfg"].get("health_interval_min", 10)
    _manage_cron(enabled, interval)
    pool["cron"] = enabled
    _pool_state_save(pool)
    if enabled:
        success(f"warp_pool: cron health-check установлен (каждые "
                f"{_cron_interval(interval)} мин).")
    else:
        success("warp_pool: cron health-check снят.")


# =============================================================================
#  TUI
# =============================================================================
def _fmt_ts(ts) -> str:
    try:
        ts = float(ts)
        if ts <= 0:
            return "—"
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    except (TypeError, ValueError):
        return "—"


def _val_str(v) -> str:
    if v is None:
        return f"{YELLOW}нет{NC}"
    return f"{CYAN}{v}{NC}"


def _menu_register_accounts() -> None:
    _box_top("РЕГИСТРАЦИЯ АККАУНТОВ WARP (vault)")
    _box_row()
    _box_row("  Каждый аккаунт — независимая регистрация wgcf (Cloudflare")
    _box_row("  лимитит их с одного IP: 429 → паузы и ретраи уже внутри).")
    _box_row("  Аккаунты складываются в /etc/wireguard/warp-pool/accounts.")
    _box_bottom()
    try:
        raw = input(f"{CYAN}Сколько аккаунтов зарегистрировать (1-10):{NC} ").strip()
        count = int(raw) if raw.isdigit() else 0
    except (ValueError, KeyboardInterrupt):
        return
    if not (1 <= count <= MAX_REGISTER_BATCH):
        warn("Ожидается число от 1 до 10.")
        return
    created = vault_register(count)
    if created:
        success(f"Зарегистрировано: {len(created)} "
                f"({', '.join(p.name for p in created)}).")
    else:
        warn("Ни одного аккаунта не зарегистрировано (см. сообщения выше).")


def _menu_vault() -> None:
    while True:
        os.system("clear")
        items = vault_list()
        _box_top(f"VAULT АККАУНТОВ ({len(items)})")
        _box_row()
        if not items:
            _box_row(f"  {YELLOW}Пусто — зарегистрируйте аккаунты (пункт 1).{NC}")
        for i, it in enumerate(items, 1):
            note = f" — {it['note']}" if it["note"] else ""
            _box_row(f"  {GREEN}{i}{NC}  {it['file']}  "
                     f"{DIM}{_fmt_ts(it['created_at'])}{note}{NC}")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}n{NC}  Примечание к аккаунту")
        _box_row(f"  {GREEN}d{NC}  Удалить аккаунт")
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "", "q"):
            return
        if ch == "n":
            try:
                idx = int(input("  Номер аккаунта: ").strip())
                note = input("  Примечание: ").strip()
            except (ValueError, KeyboardInterrupt):
                continue
            if vault_set_note(idx, note):
                success("Примечание сохранено.")
        elif ch == "d":
            try:
                idx = int(input("  Номер аккаунта: ").strip())
            except (ValueError, KeyboardInterrupt):
                continue
            vault_remove(idx)
        time.sleep(0.5)


def _menu_activate_picker() -> None:
    items = vault_list()
    if not items:
        warn("Vault пуст — сначала зарегистрируйте аккаунты.")
        time.sleep(1)
        return
    _box_top("АКТИВАЦИЯ АККАУНТА (последовательный режим)")
    _box_row()
    for i, it in enumerate(items, 1):
        _box_row(f"  {GREEN}{i}{NC}  {it['file']}")
    _box_row()
    _box_row(f"  {DIM}Активация меняет ключи wg-warp живым syncconf, точка{NC}")
    _box_row(f"  {DIM}входа (Endpoint) сохраняется, при провале — откат.{NC}")
    _box_row()
    _box_row(f"  {RED}0{NC}  ← Назад")
    _box_bottom()
    try:
        ch = input(f"{CYAN}Выбор:{NC} ").strip()
    except KeyboardInterrupt:
        return
    if not ch.isdigit() or not (1 <= int(ch) <= len(items)):
        return
    res = slot_activate(items[int(ch) - 1]["file"])
    if res["ok"]:
        success(res["detail"])
    else:
        warn(f"Активация не удалась: {res['detail']}")


def _menu_switch_mode() -> None:
    pool = pool_state()
    if pool["mode"] == MODE_SEQUENTIAL:
        print()
        _box_top("ПЕРЕКЛЮЧЕНИЕ В ПАРАЛЛЕЛЬНЫЙ РЕЖИМ")
        _box_row()
        _box_row(f"  {YELLOW}Экспериментальная функция.{NC}")
        _box_row()
        _box_row("  До cfg.max_slots независимых туннелей wg-warp2+ со своими")
        _box_row("  таблицами (4600+) и fwmark (0x2600+). Требования:")
        _box_row("  • Xray должен запускаться от root (SO_MARK для sockopt.mark);")
        _box_row("  • слоты поднимаются вручную (пункт 7) после переключения.")
        _box_bottom()
        try:
            ans = input(f"{YELLOW}Переключить? [y/N]:{NC} ").strip().lower()
        except KeyboardInterrupt:
            return
        if ans != "y":
            return
        _pool_edit(lambda p: p.update(mode=MODE_PARALLEL))
        success("Режим: parallel. Добавьте слоты (пункт 7) и поднимите их.")
    else:
        try:
            ans = input(f"{YELLOW}Вернуться в sequential (слоты будут "
                        f"опущены)? [y/N]:{NC} ").strip().lower()
        except KeyboardInterrupt:
            return
        if ans != "y":
            return
        parallel_teardown()
        _pool_edit(lambda p: p.update(mode=MODE_SEQUENTIAL))
        apply_to_xray()   # убрать наши outbound'ы из конфига Xray
        success("Режим: sequential.")


def _menu_parallel_slots() -> None:
    while True:
        os.system("clear")
        pool = pool_state()
        slots = pool.get("parallel") or []
        vault = vault_list()
        used = {s.get("file") for s in slots}
        free = [v for v in vault if v["file"] not in used]
        _box_top(f"ПАРАЛЛЕЛЬНЫЕ СЛОТЫ ({len(slots)}/{pool['cfg']['max_slots']})")
        _box_row()
        if not slots:
            _box_row(f"  {YELLOW}Слотов нет.{NC}")
        for s in slots:
            mark = f"0x{s['mark']:x}"
            _box_row(f"  {GREEN}{s['slot']}{NC}  {s['iface']:<10} "
                     f"{s['file']:<16} {mark}/t{s['table']} "
                     f"{_val_str(s.get('status'))} {_val_str(s.get('exit_ip'))} "
                     f"GL={_val_str(s.get('gl'))} Gemini={_val_str(s.get('gemini'))}")
        _box_row()
        _box_row(f"  {DIM}Свободных аккаунтов в vault: {len(free)}{NC}")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}a{NC}  Добавить слот (аккаунт из vault)")
        _box_row(f"  {GREEN}r{NC}  Убрать слот")
        _box_row(f"  {GREEN}u{NC}  Поднять все слоты (parallel_apply)")
        _box_row(f"  {GREEN}d{NC}  Опустить все слоты (teardown)")
        _box_row(f"  {GREEN}h{NC}  Проверить все слоты (health)")
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "", "q"):
            return
        if ch == "a":
            if not free:
                warn("Нет свободных аккаунтов в vault.")
                time.sleep(1)
                continue
            for i, v in enumerate(free, 1):
                print(f"  {GREEN}{i}{NC}  {v['file']}")
            try:
                pick = input(f"{CYAN}Номер аккаунта:{NC} ").strip()
            except KeyboardInterrupt:
                continue
            if pick.isdigit() and 1 <= int(pick) <= len(free):
                res = parallel_slot_add(free[int(pick) - 1]["file"])
                (success if res["ok"] else warn)(res["detail"])
        elif ch == "r":
            try:
                slot = int(input("  Номер слота: ").strip())
            except (ValueError, KeyboardInterrupt):
                continue
            res = parallel_slot_remove(slot)
            (success if res["ok"] else warn)(res["detail"])
        elif ch == "u":
            res = parallel_apply()
            info(f"Поднято: {len(res['applied'])}, пропущено: "
                 f"{len(res['skipped'])}, отказов: {len(res['failed'])}.")
        elif ch == "d":
            parallel_teardown()
        elif ch == "h":
            res = parallel_health_once()
            for s in res.get("slots", []):
                info(f"{s['iface']}: {s['status']} exit={s['exit_ip']} "
                     f"GL={s['gl']} Gemini={s['gemini']}")
        time.sleep(0.5)


def _menu_groups() -> None:
    while True:
        os.system("clear")
        pool = pool_state()
        groups = pool.get("groups") or {}
        resolved = resolve_group_tags(pool)
        labels = {"google_ai": "Google AI (курируемый список)",
                  "youtube":   f"YouTube (GL={pool['cfg'].get('target_region')})",
                  "custom":    "Свои домены (cfg.custom_domains)"}
        seq_mode = pool.get("mode") == MODE_SEQUENTIAL
        _box_top("ГРУППЫ МАРШРУТИЗАЦИИ XRAY"
                 + (" (sequential: egress wg-warp)" if seq_mode
                    else " (параллельный режим)"))
        _box_row()
        for i, g in enumerate(GROUPS_ALL, 1):
            val = groups.get(g)
            eff = resolved.get(g)
            if eff and eff == str(val):
                tail = ""                 # назначен и жив — тег уже виден
            elif eff:
                tail = f" {GREEN}→ {eff}{NC}"
            elif val is None:
                tail = ""                 # «выкл» одной строкой (было «выкл выкл»)
            else:
                # авто/слот-тег без живого egress (нет up-слотов, seq+IPv4)
                tail = f" {DIM}(эфф. выкл){NC}"
            val_str = {None: "выкл", "auto": "авто"}.get(val, str(val))
            _box_row(f"  {GREEN}{i}{NC}  {labels[g]}: {CYAN}{val_str}{NC}{tail}")
        _box_row()
        if seq_mode:
            if pool["cfg"].get("ip_version") == "6":
                _box_row(f"  {DIM}sequential+IPv6: группа → freedom"
                         f" sendThrough=<warp_v6>{NC}")
                _box_row(f"  {DIM}(UseIPv6), маршрутизация по source-v6"
                         f" (таблица {SEQ_V6_TABLE});{NC}")
                _box_row(f"  {DIM}ротация обновляет sendThrough и правило"
                         f" сама; QUIC в destOverride — авто.{NC}")
            else:
                _box_row(f"  {DIM}sequential+IPv4: группы в Xray не"
                         f" разводятся (нет egress{NC}")
                _box_row(f"  {DIM}без SO_MARK) — включите ip_version=6 в"
                         f" настройках пула.{NC}")
        else:
            _box_row(f"  {DIM}auto: google_ai → слот с Gemini=SERVING; youtube →{NC}")
            _box_row(f"  {DIM}слот с GL=целевому; назначение применяется в Xray.{NC}")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}x{NC}  Применить к Xray сейчас (apply_to_xray)")
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "", "q"):
            return
        if ch == "x":
            res = apply_to_xray()
            (success if res["ok"] else warn)(res["detail"])
            time.sleep(1)
            continue
        if ch.isdigit() and 1 <= int(ch) <= len(GROUPS_ALL):
            g = GROUPS_ALL[int(ch) - 1]
            slots = [s for s in (pool.get("parallel") or [])
                     if s.get("status") == "up"]
            print("  1  авто   2  выкл" +
                  ("" if not slots else
                   "   " + "   ".join(f"{i + 2}  {s['iface']}"
                                      for i, s in enumerate(slots))))
            try:
                pick = input(f"{CYAN}Выбор для {g}:{NC} ").strip()
            except KeyboardInterrupt:
                continue
            val = None
            if pick == "1":
                val = "auto"
            elif pick == "2":
                val = None
            elif pick.isdigit() and int(pick) >= 3:
                idx = int(pick) - 3
                if 0 <= idx < len(slots):
                    val = TAG_PREFIX + slots[idx]["iface"]
            if val is None and pick != "2":
                warn("Неверный выбор.")
                time.sleep(0.5)
                continue

            def _mut(p: dict, _g=g, _v=val) -> None:
                p.setdefault("groups", {})[_g] = _v
            _pool_edit(_mut)
            if pool["cfg"].get("xray_apply"):
                apply_to_xray()
        time.sleep(0.3)


def _menu_cron() -> None:
    while True:
        os.system("clear")
        pool = pool_state()
        cron_on = cron_installed() or pool.get("cron")
        _box_top("CRON HEALTH-CHECK ПУЛА")
        _box_row()
        _box_row(f"  Cron: {_val_str('стоит' if cron_on else 'нет')}   "
                 f"Интервал: {CYAN}{pool['cfg']['health_interval_min']} мин{NC}")
        _box_row(f"  {DIM}Каждый тик: health_check_once; в parallel — ещё{NC}")
        _box_row(f"  {DIM}проверка слотов и лечение drift'а Xray.{NC}")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  {'Снять' if cron_on else 'Поставить'} cron")
        _box_row(f"  {GREEN}2{NC}  Изменить интервал")
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "", "q"):
            return
        if ch == "1":
            set_cron(not cron_on)
            time.sleep(0.5)
        elif ch == "2":
            try:
                raw = input("  Интервал, минут (1-59): ").strip()
                n = int(raw)
            except (ValueError, KeyboardInterrupt):
                continue
            if not (1 <= n <= 59):
                warn("Ожидается число от 1 до 59.")
                time.sleep(0.5)
                continue

            def _mut(p: dict) -> None:
                p["cfg"]["health_interval_min"] = n
            _pool_edit(_mut)
            if cron_installed():
                set_cron(True)
            success(f"Интервал health-check: {n} мин.")
            time.sleep(0.5)


_CFG_BOOL_KEYS = ("enabled", "auto_rotate", "auto_register", "gemini_check",
                  "region_check", "notify", "xray_apply")


def _menu_settings() -> None:
    while True:
        os.system("clear")
        pool = pool_state()
        cfg = pool["cfg"]
        _box_top("НАСТРОЙКИ ПУЛА WARP")
        _box_row()
        rows = [
            ("1", "enabled", "Пул включён"),
            ("2", "mode", "Режим (sequential/parallel) — см. пункт 6"),
            ("3", "max_slots", "Максимум параллельных слотов"),
            ("4", "health_interval_min", "Интервал cron, мин"),
            ("5", "auto_rotate", "Авторотация при отказе"),
            ("6", "auto_register", "Автодегистрация новых аккаунтов"),
            ("7", "gemini_check", "Проба Gemini в health-check"),
            ("8", "region_check", "Проба GL-региона"),
            ("9", "target_region", "Целевой GL (youtube-группа)"),
            ("10", "notify", "TG-уведомления"),
            ("11", "xray_apply", "Применять слоты в Xray"),
            ("12", "services", "Сервисы памяти выходов (через запятую)"),
            ("13", "custom_domains", "Домены группы custom (через запятую)"),
            ("14", "ip_version", "Версия IP-егресса (4 или 6; 6 — группы"
                                " через sendThrough=warp_v6)"),
        ]
        for num, key, label in rows:
            _box_row(f"  {GREEN}{num}{NC}  {label}: {CYAN}{cfg.get(key)}{NC}")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "", "q"):
            return
        if ch == "2":
            warn("Режим переключается пунктом 6 главного меню "
                 "(там же предупреждения).")
            time.sleep(1)
            continue
        key = next((k for n, k, _ in rows if n == ch), None)
        if key is None:
            warn("Неверный выбор.")
            time.sleep(0.5)
            continue
        if key in _CFG_BOOL_KEYS:
            cur = bool(cfg.get(key))
            new_val = not cur
            label = "включён" if new_val else "выключен"
        elif key in ("max_slots", "health_interval_min"):
            try:
                raw = input(f"  {key} (целое): ").strip()
                new_val = int(raw)
            except (ValueError, KeyboardInterrupt):
                continue
            if new_val < 1:
                warn("Ожидается целое >= 1.")
                time.sleep(0.5)
                continue
            label = str(new_val)
        elif key == "target_region":
            try:
                new_val = input("  Код региона (2 буквы, напр. RU): ").strip().upper()
            except KeyboardInterrupt:
                continue
            if not re.fullmatch(r"[A-Z]{2}", new_val):
                warn("Ожидается 2-буквенный код.")
                time.sleep(0.5)
                continue
            label = new_val
        elif key == "ip_version":
            try:
                raw = input("  Версия IP-егресса (4 или 6): ").strip()
            except KeyboardInterrupt:
                continue
            if raw not in ("4", "6"):
                warn("Ожидается 4 или 6.")
                time.sleep(0.5)
                continue
            new_val = raw
            label = ("IPv6 — группы sequential через freedom "
                     "sendThrough=<warp_v6> (UseIPv6)" if raw == "6"
                     else "IPv4 — как раньше")
        elif key in ("services", "custom_domains"):
            try:
                raw = input("  Значения через запятую: ").strip()
            except KeyboardInterrupt:
                continue
            new_val = [x.strip() for x in raw.split(",") if x.strip()]
            label = ", ".join(new_val) or "(пусто)"
        else:
            continue

        def _mut(p: dict, _k=key, _v=new_val) -> None:
            p["cfg"][_k] = _v
            if _k == "enabled":
                p["enabled"] = _v
        _pool_edit(_mut)
        success(f"{key} = {label}")
        time.sleep(0.3)


def do_manage_warp_pool() -> None:
    """TUI-подменю пула (канон: os.system("clear") + box_renderer + цикл
    input; «0 ← Назад»). Русский язык, без эмодзи."""
    while True:
        os.system("clear")
        pool = pool_state()
        lh = pool.get("last_health") or {}
        active = pool.get("active") or {}
        mode_str = {"sequential": "последовательный",
                    "parallel": "параллельный (экспериментальный)"}.get(
                        pool["mode"], pool["mode"])
        enabled_str = f"{GREEN}вкл{NC}" if pool.get("enabled") else f"{RED}выкл{NC}"

        _box_top("ПУЛ РЕГИСТРАЦИЙ WARP — СМЕННЫЕ/ПАРАЛЛЕЛЬНЫЕ ВЫХОДЫ")
        _box_sep()
        _box_row(f"  Пул: {enabled_str}   Режим: {CYAN}{mode_str}{NC}")
        _box_row(f"  Аккаунтов в vault: {CYAN}{len(vault_list())}{NC}")
        if pool["mode"] == MODE_SEQUENTIAL:
            act = active.get("file") or f"{YELLOW}не задан{NC}"
            _box_row(f"  Активный аккаунт: {act}"
                     + (f"  (с {_fmt_ts(active.get('since'))})"
                        if active.get("since") else ""))
        if lh:
            _box_row(f"  Последняя проверка [{lh.get('class', '—')}]: "
                     f"exit={_val_str(lh.get('exit_ip'))} "
                     f"GL={_val_str(lh.get('gl'))} "
                     f"Gemini={_val_str(lh.get('gemini'))} "
                     f"{DIM}{_fmt_ts(lh.get('ts'))}{NC}")
        seq_v6 = (pool["mode"] == MODE_SEQUENTIAL
                  and (pool.get("cfg") or {}).get("ip_version") == "6")
        if pool["mode"] == MODE_PARALLEL:
            _box_row()
            for s in pool.get("parallel") or []:
                _box_row(f"    {s['iface']:<10} 0x{s['mark']:x}/t{s['table']} "
                         f"{_val_str(s.get('status'))} "
                         f"exit={_val_str(s.get('exit_ip'))} "
                         f"GL={_val_str(s.get('gl'))} "
                         f"Gemini={_val_str(s.get('gemini'))}")
        if pool["mode"] == MODE_PARALLEL or seq_v6:
            # Статус групп: parallel — всегда; sequential — при ip_version=6
            # (баг-репорт 27.12.2026, пр. 3.2: пункт 8 и статус были скрыты
            # условием parallel, хотя _menu_groups давно умеет seq-v6 —
            # включить google_ai из TUI в sequential было невозможно)
            resolved = resolve_group_tags(pool)
            for g in GROUPS_ALL:
                _box_row(f"    группа {g}: {_val_str(resolved.get(g) or 'выкл')}")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  Регистрация аккаунтов (vault)")
        _box_row(f"  {GREEN}2{NC}  Vault: список / удалить / примечание")
        _box_row(f"  {GREEN}3{NC}  Активировать аккаунт (пикер)")
        _box_row(f"  {GREEN}4{NC}  Проверка сейчас (health-check)")
        _box_row(f"  {GREEN}5{NC}  Ротация активного аккаунта")
        _box_row(f"  {GREEN}6{NC}  Режим: sequential / parallel")
        if pool["mode"] == MODE_PARALLEL:
            _box_row(f"  {GREEN}7{NC}  Параллельные слоты: добавить/убрать/"
                     f"поднять/опустить/проверить")
        if pool["mode"] == MODE_PARALLEL or seq_v6:
            # пр. 3.2: группы доступны и в sequential+IPv6 (egress wg-warp)
            _box_row(f"  {GREEN}8{NC}  Группы маршрутизации: google_ai / "
                     f"youtube / custom")
        _box_row(f"  {GREEN}9{NC}  Cron health-check: вкл/выкл/интервал")
        _box_row(f"  {GREEN}10{NC}  Настройки пула")
        _box_row(f"  {GREEN}11{NC}  Память выходов (отвергнутые IP, лимиты)")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "q", "Q", ""):
            return

        if ch == "1":
            _menu_register_accounts()
        elif ch == "2":
            _menu_vault()
        elif ch == "3":
            _menu_activate_picker()
        elif ch == "4":
            report = health_check_once("manual")
            if pool["mode"] == MODE_PARALLEL:
                parallel_health_once()
            info(f"Проверка [{report['class']}]: {report['detail']}")
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "5":
            res = rotate_active("manual")
            (success if res["rotated"] else warn)(res["detail"])
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "6":
            _menu_switch_mode()
        elif ch == "7" and pool["mode"] == MODE_PARALLEL:
            _menu_parallel_slots()
        elif ch == "8" and (pool["mode"] == MODE_PARALLEL or seq_v6):
            # пр. 3.2: группы — не только parallel, но и sequential+IPv6
            _menu_groups()
        elif ch == "9":
            _menu_cron()
        elif ch == "10":
            _menu_settings()
        elif ch == "11":
            try:
                from chimera.modules.warp_exit_memory import do_manage_exit_memory
                do_manage_exit_memory()
            except Exception as e:
                warn(f"Память выходов недоступна: {e}")
        else:
            warn("Неверный выбор.")
            time.sleep(0.5)


# =============================================================================
#  CLI (cron --health, руки --register N)
# =============================================================================
def _cli_health() -> int:
    """Точка входа cron: свежий процесс → состояние перечитывается из
    state.json (pool_state делает это всегда) → health_check_once("cron")
    → в parallel-режиме parallel_health_once + apply_to_xray (drift-heal:
    если generate_* перезаписал config.json, наши outbound'ы вернутся;
    повторный вызов после parallel_health_once дёшев — изменений нет)."""
    pool = pool_state()
    if not pool.get("enabled"):
        return 0
    report = health_check_once("cron")
    info(f"warp_pool health [{report['class']}]: {report['detail']}")
    if pool.get("mode") == MODE_PARALLEL:
        parallel_health_once()
        if pool["cfg"].get("xray_apply"):
            apply_to_xray(restart=True)
    return 0


def _cli_register(argv: list) -> int:
    count = 1
    if "--register" in argv:
        i = argv.index("--register")
        if i + 1 < len(argv) and argv[i + 1].isdigit():
            count = int(argv[i + 1])
    created = vault_register(count)
    info(f"warp_pool: зарегистрировано аккаунтов: {len(created)}")
    return 0


def _cli_main(argv: list) -> int:
    if "--health" in argv:
        return _cli_health()
    if "--register" in argv:
        return _cli_register(argv)
    return 0


if __name__ == "__main__":
    sys.exit(_cli_main(sys.argv[1:]))
