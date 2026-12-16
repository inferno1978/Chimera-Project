"""
chimera/modules/updater_heal.py
─────────────────────────────────────────────────────────────────────────────
Автолечение git-состояния автоапдейтера Chimera (self-healing updater).

Зачем: git pull --ff-only (канон updater.py) честно отказывается на любом
«нестандартном» состоянии репозитория — и это правильно как политика
безопасности, но ровно эти состояния и есть причина, по которой
автообновление молча не работало месяцами: дивергенция веток (живой кейс
07.12.2026: `git pull` на производстве → «You have divergent branches»,
fatal — апдейтер такие установки просто SKIP'ал каждую ночь), грязное
дерево, detached HEAD, зависший merge, устаревший lock, перезаписанная
история origin, битые объекты. Владелец требует: «кожаный не вмешивался
вообще» — значит, апдейтер обязан сам ставить рабочее дерево в
состояние, в котором обновление физически возможно, НИЧЕГО при этом
не теряя безвозвратно.

Как устроено (матрица отказов → уровень лечения):

  САНИТИЗАЦИЯ (L1 — метаданные, деструктива нет):
    A3 устаревший *.lock (index.lock/shallow.lock/config.lock)
       → гвард: /proc-скан живых git-процессов + возраст ≥ stale_lock_age
       → удаление lock-файла
    A4 незавершённый merge      (MERGE_HEAD)   → git merge --abort
    A5 незавершённый rebase     (rebase-*/dir) → git rebase --abort
    A6 незавершённый cherry-pick(CHERRY_PICK…) → git cherry-pick --abort
    A7 незавершённый revert     (REVERT_HEAD)  → git revert --abort
    A8 незабытый bisect         (BISECT_LOG)   → git bisect reset

  ВЫРАВНИВАНИЕ (L2 — рабочее дерево/ветка, деструктив ТОЛЬКО после бэкапа):
    C3 грязное дерево (tracked-правки)
       → stash (default) | quarantine | discard | skip
    C4 untracked-файл, который перезапишет входящий коммит
       → карантин: перенос в quarantine/<ts>/<relpath> (никогда не удаление)
    C1 detached HEAD → ветка-бэкап текущего коммита + checkout -B <ветка>
       origin/<ветка-на-origin>
    C6 не та ветка (конфиг target_branch) → бэкап + checkout -B
    B3 ветка умерла на origin → фолбэк на дефолтную ветку remote +
       retrack upstream (branch.<B>.merge)
    B4 tag clobber при fetch → повтор fetch --force (теги не критичны)

  РАЗРЕШЕНИЕ ДИВЕРГЕНЦИИ (L3 — кейс пользователя «divergent branches»):
    C2 behind>0 и ahead>0 → СТРАТЕГИЯ divergence:
       backup-reset (default): ветка-бэкап chimera-auto/<ts> держит
         локальные коммиты → reset --hard origin/<ветка> → upstream
         выровнен. Локальные коммиты НЕ теряются — живут в бэкап-ветке
         (recoverable: git checkout chimera-auto/<ts>).
       rebase: git pull --rebase (локальные поверх удалённых; конфликт
         → политика conflict: reset/theirs/ours).
       merge: git merge origin/<ветка> (merge-коммит; конфликт → та же
         политика).
       skip: прежнее поведение — отказ + инструкция руками.

  ПЕРЕСБОР (L4 — только при явных признаках поломки .git):
    D1/D2 rev-parse падает / git fsck рапортует error/missing/broken
       → RECLONE: rescue-tar всего каталога → свежий git clone во
       временную папку → подмена ТОЛЬКО каталога .git (untracked-файлы
       и данные переживают, они не в .git) → reset --hard → retrack.
       Старый .git сохраняется рядом (.git.broken-<ts>), прунится.

  НЕЛЕЧИМОЕ (честный отказ с диагнозом, без молчания):
    A1 нет .git (bootstrap-архив)      — bootstrap-переустановка
    A2 git-бинаря нет (rc=127)         — установить git
    B2 auth/permission у origin        — credentials, руками
    B1 сеть упала после всех ретраев   — само поднимется, ждём
    E1 нет места на диске (< min_free_mb) — лог с требуемым объёмом
    E2 живой параллельный git-процесс  — пропускаем такт (не лезем)

Безопасность (четыре уровня бэкапов, ничего не теряется безвозвратно):
  • ветки-бэкапы     chimera-auto/<ts>      — коммиты/дивергенция
  • stash            chimera-auto-<ts>      — правки tracked-файлов
  • карантин         quarantine/<ts>/…      — untracked-блокеры (файлы)
  • rescue-tar       updater-rescue/*.tar.gz — всё, перед reclone
  Всё с настраиваемым удержанием (backups_keep / quarantine_keep_days /
  rescue_keep); прунинг — только старьё за пределами удержания.

Кастомизация: конфиг — ключ "heal" в update_check.json (тот же файл,
что у updater.py; get_config/set_config/settings_menu — TUI Раздел 1 →
U → H). Каждый класс отказов выключается/переключается отдельно; master
-режим mode: off (нет лечения, прежний ff-only) | ask (в TUI спрашивать,
в cron — только недеструктивное) | full (default — совсем без человека).
События лечения пишутся в heal_events (последние 50, тот же кэш-файл),
дублируются в /var/log/chimera-update.log; внешние уведомления —
notify_cmd (shell-строка, получает env CHIMERA_HEAL_SUMMARY и пр.).

Автономность: состояния/бэкапы — /var/lib/xray-installer/{update_check.json,
updater-quarantine/, updater-rescue/}; в state.json ядра ничего не пишем.
Константы патчатся (тесты, не-root): CACHE_FILE читается ЛЕНИВО через
updater.CACHE_FILE (модули импортируют друг друга только внутри функций —
цикла на уровне импорта нет).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Callable, Optional

# Прямой запуск (`python3 .../updater.py --heal` из cron зовёт и heal):
# sys.path[0] — chimera/modules/, корень проекта должен быть в пути.
if __name__ == "__main__":
    _project_root = Path(__file__).resolve().parent.parent.parent
    if str(_project_root) not in sys.path:
        sys.path.insert(0, str(_project_root))

from chimera.modules.box_renderer import (
    _box_top, _box_row, _box_sep, _box_bottom, _box_item, _box_back,
    _box_kv, _box_desc, _box_info, _box_warn, _box_ok, _box_dim, _box_ask,
    RED, GREEN, BLUE, CYAN, YELLOW, BOLD, DIM, NC,
)

# ── Константы ────────────────────────────────────────────────────────────────
MODULE_PATH = Path(__file__).resolve()
STATE_DIR        = Path("/var/lib/xray-installer")
CACHE_FILE       = STATE_DIR / "update_check.json"       # фактический — лениво
HEAL_LOG_FILE    = Path("/var/log/chimera-update.log")   # общий с updater
QUARANTINE_DIR   = STATE_DIR / "updater-quarantine"
RESCUE_DIR       = STATE_DIR / "updater-rescue"
#  Post-update перегенерация автономных cron-артефактов (багрепорт
# 16.12.2026, R2-3): существование cron-файла = фича включена на ноде.
AUTOBAN_CRON_FILE = Path("/etc/cron.d/xray-autoban")

FETCH_TIMEOUT = 90     # сек — сеть
GIT_TIMEOUT   = 60     # сек — локальные git-операции
FSCK_TIMEOUT  = 180    # сек — fsck на больших репо
CLONE_TIMEOUT = 300    # сек — свежий clone при reclone

# Стратегии/режимы по умолчанию — «кожаный не вмешивался вообще»:
# full-лечение, дивергенция через ветку-бэкап+reset (безопаснее rebase
# на unattended), грязное дерево — stash (правки переживают обновление
# и возвращаются), untracked-блокеры — в карантин (никогда не удаление).
HEAL_DEFAULTS = {
    "mode":               "full",           # off | ask | full
    "divergence":         "backup-reset",   # backup-reset | rebase | merge | skip
    "dirty":              "stash",          # stash | quarantine | discard | skip
    "untracked_conflict": "quarantine",     # quarantine | skip
    "conflict":           "reset",          # reset | theirs | ours
    "detached":           "rebranch",       # rebranch | skip
    "target_branch":      "",               # "" = авто (upstream/дефолт remote)
    "stale_lock":         "remove",         # remove | skip
    "stale_lock_age":     30,               # сек: моложе — не трогаем
    "in_progress":        "abort",          # abort | skip
    "dead_upstream":      "retrack",        # retrack | skip
    "tags":               "overwrite",      # overwrite | skip
    "reclone":            "auto",           # auto | off
    # Бэкапы и удержание
    "backup_prefix":      "chimera-auto/",
    "backups_keep":       30,               # веток-бэкапов
    "quarantine_dir":     "",               # "" = QUARANTINE_DIR
    "quarantine_keep_days": 30,
    "rescue_dir":         "",               # "" = RESCUE_DIR
    "rescue_keep":        3,                # tar-архивов + broken-каталогов
    # Окружение
    "min_free_mb":        200,              # свободного места под репо
    "notify_cmd":         "",               # shell-строка уведомления
}

# Разрешённые значения (валидация конфига — мусор игнорируется, дефолт)
_CHOICES = {
    "mode":               {"off", "ask", "full"},
    "divergence":         {"backup-reset", "rebase", "merge", "skip"},
    "dirty":              {"stash", "quarantine", "discard", "skip"},
    "untracked_conflict": {"quarantine", "skip"},
    "conflict":           {"reset", "theirs", "ours"},
    "detached":           {"rebranch", "skip"},
    "stale_lock":         {"remove", "skip"},
    "in_progress":        {"abort", "skip"},
    "dead_upstream":      {"retrack", "skip"},
    "tags":               {"overwrite", "skip"},
    "reclone":            {"auto", "off"},
}

# Маркеры сетевого шума (транзиент: Cloudflare/403/таймауты — повтор поможет)
_NET_NOISE = ("403", "timed out", "timeout", "connection", "reset by peer",
              "temporary failure", "network", "unreachable", "ssl", "eof")

# Маркеры честного auth-отказа (лечению не подлежит — credentials руками)
_AUTH_MARKERS = ("permission denied", "authentication failed",
                 "could not read username", "access denied",
                 "fatal: could not read from remote", "please make sure")

# Маркеры tag-clobber при fetch («would clobber existing tag»)
_CLOBBER_MARKERS = ("clobber", "reject", "fetch first")

HEAL_EVENTS_KEEP = 50   # событий в кэше


# ── git-раннер (env-харднинг для unattended) ─────────────────────────────────
def _run(cmd: list, cwd: Optional[Path] = None, timeout: int = GIT_TIMEOUT,
         capture: bool = True) -> subprocess.CompletedProcess:
    """subprocess.run с timeout и git-окружением для автономной работы.

    env-харднинг (только setdefault — пользовательский конфиг победит):
      • GIT_TERMINAL_PROMPT=0  — НИКОГДА не виснуть на запросе пароля
        (cron без TTY: git с credentials-промптом умирает по таймауту,
        съедая FETCH_TIMEOUT — теперь мгновенный отказ с классификацией);
      • GIT_MERGE_AUTOEDIT=no  — merge-коммиты без открытия $EDITOR
        (стратегия merge: интерактивный редактор в cron = вечный hang);
      • fallback ident — stash/merge/бэкап-ветки создают коммиты: без
        user.name/email git отказывает («Please tell me who you are»),
        а на свежих VPS ident бывает не настроен.
    """
    env = os.environ.copy()
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    env.setdefault("GIT_MERGE_AUTOEDIT", "no")
    env.setdefault("GIT_AUTHOR_NAME", "chimera-updater")
    env.setdefault("GIT_AUTHOR_EMAIL", "updater@chimera.local")
    env.setdefault("GIT_COMMITTER_NAME", "chimera-updater")
    env.setdefault("GIT_COMMITTER_EMAIL", "updater@chimera.local")
    kw: dict = {"cwd": str(cwd) if cwd else None, "timeout": timeout,
                "env": env}
    if capture:
        kw.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                  text=True, encoding="utf-8", errors="replace")
    try:
        return subprocess.run(cmd, **kw)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, returncode=124,
                                           stdout="", stderr="timeout")
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, returncode=127,
                                           stdout="", stderr="not found")


def _git(args: list, repo: Path, timeout: int = GIT_TIMEOUT) -> subprocess.CompletedProcess:
    return _run(["git", "-C", str(repo)] + args, cwd=repo, timeout=timeout)


def _git_retry(args: list, repo: Path, timeout: int = FETCH_TIMEOUT,
               attempts: int = 3, delay: int = 5) -> subprocess.CompletedProcess:
    """Сетевая git-команда с ретраями (транзиентный шум, паттерн updater)."""
    r = _git(args, repo, timeout=timeout)
    for _ in range(attempts - 1):
        if r.returncode == 0:
            return r
        err = (r.stderr or "").lower()
        if not any(m in err for m in _NET_NOISE):
            return r          # не сетевой шум — ретраить бессмысленно
        time.sleep(delay)
        r = _git(args, repo, timeout=timeout)
    return r


# ── Кэш (общий файл с updater.py — лениво берём его константы) ───────────────
def _cache_path() -> Path:
    """Путь кэша = updater.CACHE_FILE (патчится в одном месте — тесты).

    Ленивый импорт: updater тоже импортирует ЭТОТ модуль внутри функций —
    на уровне импорта цикла нет, а константы всегда актуальны.
    """
    try:
        from chimera.modules import updater
        return Path(updater.CACHE_FILE)
    except Exception:
        return CACHE_FILE


def _cache_log_path() -> Path:
    try:
        from chimera.modules import updater
        return Path(updater.LOG_FILE)
    except Exception:
        return HEAL_LOG_FILE


def _read_cache() -> dict:
    try:
        return json.loads(_cache_path().read_text(encoding="utf-8"))
    except Exception:
        return {}


def _write_cache(data: dict) -> None:
    """Атомарная запись (tmp с ОТЛИЧНЫМ суффиксом от updater — race-свободно)."""
    try:
        p = _cache_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".heal.json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1),
                       encoding="utf-8")
        tmp.replace(p)
    except Exception:
        pass


# ── Конфиг лечения ───────────────────────────────────────────────────────────
def get_config() -> dict:
    """Конфиг heal: кэш["heal"] поверх дефолтов, мусор отфильтрован."""
    raw = _read_cache().get("heal") or {}
    if not isinstance(raw, dict):
        raw = {}
    cfg = dict(HEAL_DEFAULTS)
    for k, v in raw.items():
        if k in _CHOICES:
            vv = str(v).strip().lower()
            cfg[k] = vv if vv in _CHOICES[k] else HEAL_DEFAULTS[k]
        elif k in cfg:
            try:
                cfg[k] = type(HEAL_DEFAULTS[k])(v)
            except (TypeError, ValueError):
                pass
        # неизвестные ключи игнорируются (forward-compat)
    # числовые ограничения разумности
    cfg["stale_lock_age"] = max(0, int(cfg["stale_lock_age"]))
    cfg["backups_keep"] = max(0, int(cfg["backups_keep"]))
    cfg["quarantine_keep_days"] = max(0, int(cfg["quarantine_keep_days"]))
    cfg["rescue_keep"] = max(0, int(cfg["rescue_keep"]))
    cfg["min_free_mb"] = max(0, int(cfg["min_free_mb"]))
    cfg["target_branch"] = str(cfg["target_branch"]).strip()
    cfg["backup_prefix"] = str(cfg["backup_prefix"]).strip() or "chimera-auto/"
    cfg["notify_cmd"] = str(cfg["notify_cmd"]).strip()
    return cfg


def set_config(patch: dict) -> None:
    """Слить патч в кэш["heal"] (валидация — при чтении в get_config)."""
    cache = _read_cache()
    cur = cache.get("heal") if isinstance(cache.get("heal"), dict) else {}
    cur.update({k: v for k, v in patch.items()})
    cache["heal"] = cur
    _write_cache(cache)


def reset_config() -> None:
    cache = _read_cache()
    cache.pop("heal", None)
    _write_cache(cache)


# ── События лечения ──────────────────────────────────────────────────────────
def _emit(level: str, code: str, text: str, *, notify_cmd: str = "") -> None:
    """Событие в heal_events (bounded) + лог-файл + внешний notify_cmd."""
    ts = int(time.time())
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    # кэш
    try:
        cache = _read_cache()
        events = cache.get("heal_events")
        if not isinstance(events, list):
            events = []
        events.append({"ts": ts, "level": level, "code": code, "text": text})
        cache["heal_events"] = events[-HEAL_EVENTS_KEEP:]
        cache["heal_status"] = {
            "ok": "healed", "skip": "skipped", "warn": "healed",
            "info": "ok", "fail": "failed",
        }.get(level, "healed")
        cache["heal_status_ts"] = ts
        _write_cache(cache)
    except Exception:
        pass
    # лог-файл
    try:
        with _cache_log_path().open("a", encoding="utf-8") as f:
            f.write(f"{stamp} HEAL {level}:{code}: {text}\n")
    except Exception:
        pass
    # внешний крючок уведомления (warn/fail — только важное)
    if notify_cmd and level in ("warn", "fail"):
        try:
            env = os.environ.copy()
            env["CHIMERA_HEAL_SUMMARY"] = f"[{level}] {code}: {text}"
            env["CHIMERA_HEAL_TS"] = stamp
            subprocess.run(notify_cmd, shell=True, env=env, timeout=30,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass


def events_tail(n: int = 15) -> list:
    ev = _read_cache().get("heal_events")
    if not isinstance(ev, list):
        return []
    return ev[-max(1, min(n, HEAL_EVENTS_KEEP)):]


# ── Репо-хелперы (локальные копии канонов updater.py — без импорта сверху) ───
def _git_dir(repo: Path) -> Optional[Path]:
    """Каталог .git: обычный, файл-указатель worktree (gitdir: …) или None."""
    dot = repo / ".git"
    if dot.is_dir():
        return dot
    if dot.is_file():
        try:
            txt = dot.read_text(encoding="utf-8", errors="replace").strip()
        except Exception:
            return None
        if txt.startswith("gitdir:"):
            p = Path(txt[len("gitdir:"):].strip())
            return p if p.is_absolute() else (repo / p)
    return None


def current_branch(repo: Path) -> Optional[str]:
    r = _git(["rev-parse", "--abbrev-ref", "HEAD"], repo)
    name = (r.stdout or "").strip()
    if r.returncode != 0 or name in ("", "HEAD", "detached"):
        return None
    return name


def _head(repo: Path, ref: str = "HEAD") -> Optional[str]:
    r = _git(["rev-parse", "--verify", ref], repo)
    return (r.stdout or "").strip() if r.returncode == 0 else None


def _count_between(repo: Path, a: str, b: str) -> int:
    r = _git(["rev-list", "--count", f"{a}..{b}"], repo)
    try:
        return int((r.stdout or "0").strip() or 0)
    except ValueError:
        return 0


def upstream_branch(repo: Path, branch: str) -> Optional[str]:
    """Ветка на origin, которую трекает локальная (branch.<B>.merge)."""
    r = _git(["config", "--get", f"branch.{branch}.remote"], repo)
    if r.returncode != 0 or (r.stdout or "").strip() != "origin":
        return None
    r = _git(["config", "--get", f"branch.{branch}.merge"], repo)
    merge = (r.stdout or "").strip()
    if merge.startswith("refs/heads/"):
        merge = merge[len("refs/heads/"):]
    return merge or None


def remote_default_branch(repo: Path) -> Optional[str]:
    """Дефолтная ветка origin (ls-remote --symref)."""
    r = _git(["ls-remote", "--symref", "origin", "HEAD"], repo,
             timeout=FETCH_TIMEOUT)
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "ref:" \
                and parts[1].startswith("refs/heads/"):
            return parts[1][len("refs/heads/"):]
    return None


def origin_url(repo: Path) -> Optional[str]:
    """URL remote origin — читается ДВУМЯ путями.

    Основной: прямой разбор .git/config (reclone-путь: при битом HEAD
    `git config` сам падает с «fatal: not a git repository» — а URL
    нужен именно там, чтобы пересобрать репозиторий). Фолбэк: git-команда
    для честных репозиториев (config может лежать в include-файлах).
    """
    gd = _git_dir(repo)
    if gd is not None:
        try:
            txt = (gd / "config").read_text(encoding="utf-8",
                                             errors="replace")
            m = re.search(r'\[remote "origin"\][^\[]*?url\s*=\s*(\S+)',
                          txt, re.S)
            if m:
                return m.group(1)
        except Exception:
            pass
    r = _git(["config", "--get", "remote.origin.url"], repo)
    if r.returncode == 0:
        return (r.stdout or "").strip() or None
    return None


def _extra_remote_urls(config_path) -> dict:
    """Не-origin ремоуты из файла .git/config — {имя: URL}.

    Прямой разбор файла (стиль origin_url): reclone вызывается ровно тогда,
    когда git-команды по битому .git падают. Смысл: свежий clone знает
    только origin — зеркальные ремоуты (github/gitlab, см.
    docs/MIRROR_SYNC.md) обязаны пережить пересбор .git, иначе синк
    зеркал молча умирает (кейс 28.11.2026: 142 пустых прогона).
    """
    out = {}
    try:
        txt = Path(config_path).read_text(encoding="utf-8",
                                          errors="replace")
    except Exception:
        return out
    for m in re.finditer(r'\[remote "([^"]+)"\]([^\[]*)', txt):
        name, body = m.group(1), m.group(2)
        if name == "origin":
            continue
        um = re.search(r'(?m)^[ \t]*url[ \t]*=[ \t]*(\S+)', body)
        if um:
            out[name] = um.group(1)
    return out


def tree_state(repo: Path) -> dict:
    """git status --porcelain → dirty(tracked) / untracked (канон updater)."""
    r = _git(["status", "--porcelain"], repo)
    entries = [l for l in (r.stdout or "").splitlines() if l.strip()]
    untracked = [l[3:].strip() for l in entries if l.startswith("??")]
    tracked = [l for l in entries if not l.startswith("??")]
    return {"dirty": bool(tracked), "entries": tracked, "untracked": untracked}


def _incoming_files(repo: Path, remote_ref: str) -> list:
    """Файлы, меняющиеся между HEAD и remote_ref (--no-renames)."""
    r = _git(["diff", "--name-only", "--no-renames", "HEAD", remote_ref], repo)
    return [l.strip() for l in (r.stdout or "").splitlines() if l.strip()]


# ── Гварды окружения ─────────────────────────────────────────────────────────
def _git_running(repo: Optional[Path] = None) -> bool:
    """Живой git-процесс (скан /proc): честный гвард для stale-lock.

    Наш собственный subprocess в этот момент не существует — вызов
    синхронный; живой git = чужой (пользователь в другом SSH, cron-пампа).
    """
    try:
        for proc in Path("/proc").iterdir():
            if not proc.name.isdigit():
                continue
            try:
                cmdline = (proc / "cmdline").read_bytes()
            except Exception:
                continue
            if not cmdline:
                continue
            args = [a.decode("utf-8", "replace") for a in cmdline.split(b"\0") if a]
            if not args:
                continue
            exe = Path(args[0]).name
            if exe != "git":
                continue
            if repo is None:
                return True
            if str(repo) in " ".join(args):
                return True
    except Exception:
        pass
    return False


def _lock_files(repo: Path) -> list:
    """Существующие lock-файлы в .git (верхний уровень)."""
    gd = _git_dir(repo)
    if gd is None or not gd.is_dir():
        return []
    out = []
    try:
        for p in sorted(gd.iterdir()):
            if p.name.endswith(".lock") and p.is_file():
                out.append(p)
    except Exception:
        pass
    return out


def _disk_free_mb(path: Path) -> int:
    try:
        st = os.statvfs(str(path))
        return int(st.f_bavail * st.f_frsize / (1024 * 1024))
    except Exception:
        return 1 << 30     # не смогли узнать — считаем что место есть


# ── Диагностика (READ-ONLY: никаких мутаций, сети нет) ───────────────────────
_PROBLEM_LABELS = {
    "not-git":        "не git-установка (нет .git)",
    "git-missing":    "git не установлен / недоступен",
    "broken-head":    "HEAD не читается (битый .git/HEAD или объекты)",
    "stale-lock":     "устаревший lock-файл git",
    "merge-in-progress":  "незавершённый merge",
    "rebase-in-progress": "незавершённый rebase",
    "cherry-in-progress": "незавершённый cherry-pick",
    "revert-in-progress": "незавершённый revert",
    "bisect-in-progress": "незабытый bisect",
    "detached":       "detached HEAD (не на ветке)",
    "dirty":          "незакоммиченные правки tracked-файлов",
    "dead-upstream":  "upstream-ветка отсутствует на origin",
    "divergent":      "дивергенция: локальные и удалённые коммиты",
    "ahead-only":     "локальная ветка опережает origin",
    "fsck-problems":  "git fsck: битые/недостающие объекты",
    "no-origin":      "remote origin не настроен",
}


def diagnose(repo: Path) -> dict:
    """Полная ЛОКАЛЬНАЯ диагностика (для doctor и логов). Сеть не трогаем.

    Возвращает {"problems": [{"code","text"}], "branch", "head",
    "upstream", "disk_free_mb", "locks": [...]}. Сравнение с origin — из
    последнего fetch (refs локальные), без сети: behind/ahead по
    origin/<upstream>, если ref существует.
    """
    problems: list = []
    if _run(["git", "--version"]).returncode == 127:
        problems.append({"code": "git-missing",
                         "text": "git-бинарь не найден (rc=127)"})
        return {"problems": problems, "branch": None, "head": None,
                "upstream": None, "behind": None, "ahead": None,
                "disk_free_mb": _disk_free_mb(repo), "locks": []}
    if _git_dir(repo) is None:
        problems.append({"code": "not-git",
                         "text": f"каталог {repo} не содержит .git"})
        return {"problems": problems, "branch": None, "head": None,
                "upstream": None, "behind": None, "ahead": None,
                "disk_free_mb": _disk_free_mb(repo), "locks": []}

    # broken HEAD / объекты
    head = _head(repo)
    branch = current_branch(repo)
    if head is None:
        problems.append({"code": "broken-head",
                         "text": "git rev-parse --verify HEAD падает"})

    # locks
    locks = _lock_files(repo)
    for lk in locks:
        problems.append({"code": "stale-lock",
                         "text": f"{lk.name} ({'живой git-процесс' if _git_running(repo) else 'процессов нет'})"})

    # in-progress состояния
    gd = _git_dir(repo)
    if gd is not None:
        markers = [("merge-in-progress", gd / "MERGE_HEAD"),
                   ("cherry-in-progress", gd / "CHERRY_PICK_HEAD"),
                   ("revert-in-progress", gd / "REVERT_HEAD"),
                   ("bisect-in-progress", gd / "BISECT_LOG")]
        for code, marker in markers:
            if marker.exists():
                problems.append({"code": code, "text": str(marker)})
        for code, d in (("rebase-in-progress", "rebase-apply"),
                        ("rebase-in-progress", "rebase-merge")):
            if (gd / d).is_dir():
                problems.append({"code": code, "text": str(gd / d)})
                break

    # origin
    if origin_url(repo) is None:
        problems.append({"code": "no-origin",
                         "text": "remote.origin.url не настроен"})

    # дерево/ветка
    upstream = None
    behind = ahead = None
    if branch:
        st = tree_state(repo)
        if st["dirty"]:
            problems.append({"code": "dirty",
                             "text": f"{len(st['entries'])} tracked-файл(ов) с правками"})
        upstream = upstream_branch(repo, branch)
        if upstream and _head(repo, f"origin/{upstream}"):
            behind = _count_between(repo, "HEAD", f"origin/{upstream}")
            ahead = _count_between(repo, f"origin/{upstream}", "HEAD")
            if behind and ahead:
                problems.append({"code": "divergent",
                                 "text": f"behind={behind}, ahead={ahead}"})
            elif ahead and not behind:
                problems.append({"code": "ahead-only",
                                 "text": f"ahead={ahead} (нет новых на origin)"})
        elif upstream is None:
            problems.append({"code": "dead-upstream",
                             "text": "branch.<B>.merge не настроен"})
    elif head is not None:
        problems.append({"code": "detached",
                         "text": "HEAD отвязан от ветки"})

    return {"problems": problems, "branch": branch, "head": head,
            "upstream": upstream, "behind": behind, "ahead": ahead,
            "disk_free_mb": _disk_free_mb(repo), "locks": [str(l) for l in locks]}


def doctor_lines(repo: Path) -> list:
    """Диагностика для TUI/CLI (--doctor): строки проблем + план лечения."""
    d = diagnose(repo)
    cfg = get_config()
    lines = []
    if not d["problems"]:
        lines.append(f"{GREEN}git-состояние здорово — лечить нечего{NC}")
        return lines
    for p in d["problems"]:
        code = p["code"]
        label = _PROBLEM_LABELS.get(code, code)
        treat = _heal_plan_text(code, cfg)
        mark = CYAN if treat else RED
        lines.append(f"{mark}• {label}{NC}  {DIM}{p['text']}{NC}")
        if treat:
            lines.append(f"{DIM}  → план: {treat}{NC}")
        else:
            lines.append(f"{DIM}  → лечения нет (вручную){NC}")
    return lines


def _heal_plan_text(code: str, cfg: dict) -> str:
    """Человекочитаемый план лечения проблемы (без выполнения)."""
    m = cfg["mode"]
    if m == "off":
        return "автолечение выключено (mode=off)"
    plans = {
        "stale-lock":         f"удалить lock (гвард: живой git/возраст {cfg['stale_lock_age']}с)" if cfg["stale_lock"] == "remove" else "skip по конфигу",
        "merge-in-progress":  "git merge --abort" if cfg["in_progress"] == "abort" else "skip",
        "rebase-in-progress": "git rebase --abort" if cfg["in_progress"] == "abort" else "skip",
        "cherry-in-progress": "git cherry-pick --abort" if cfg["in_progress"] == "abort" else "skip",
        "revert-in-progress": "git revert --abort" if cfg["in_progress"] == "abort" else "skip",
        "bisect-in-progress": "git bisect reset" if cfg["in_progress"] == "abort" else "skip",
        "dirty":              {"stash": "git stash push → обновить → stash pop",
                               "quarantine": "изменённые файлы в карантин → checkout",
                               "discard": "git checkout -- . (БЕЗ бэкапа)",
                               "skip": "skip"}[cfg["dirty"]],
        "detached":           f"ветка-бэкап + checkout -B <ветка> origin/<ветка>" if cfg["detached"] == "rebranch" else "skip",
        "dead-upstream":      "фолбэк на дефолтную ветку origin + retrack" if cfg["dead_upstream"] == "retrack" else "skip",
        "divergent":          {"backup-reset": f"ветка-бэкап {cfg['backup_prefix']}<ts> → reset --hard origin/<ветка>",
                               "rebase": "git pull --rebase (конфликт → политика)",
                               "merge":  "git merge origin/<ветка> (конфликт → политика)",
                               "skip":   "отказ, руками"}[cfg["divergence"]],
        "ahead-only":         "бэкап-ветка локальных коммитов (без деструктива)",
        "broken-head":        "fsck; при поломке объектов — reclone (.git подмена, untracked живы)" if cfg["reclone"] == "auto" else "вручную",
        "fsck-problems":      "rescue-tar → свежий clone → подмена .git → reset --hard" if cfg["reclone"] == "auto" else "вручную",
    }
    plan = plans.get(code, "")
    if plan and m == "ask" and code not in ("stale-lock", "merge-in-progress",
                                            "rebase-in-progress",
                                            "cherry-in-progress",
                                            "revert-in-progress",
                                            "bisect-in-progress"):
        plan += " (с подтверждением: mode=ask)"
    return plan


# ── Лечение: L1 санитизация ──────────────────────────────────────────────────
def _sanitize_locks(repo: Path, cfg: dict, act) -> bool:
    """Удаление устаревших lock-файлов (гварды: живой git + возраст)."""
    if cfg["stale_lock"] != "remove":
        for lk in _lock_files(repo):
            act("skip", "stale-lock", f"{lk.name}: lock оставлен (stale_lock=skip)")
        return True
    ok = True
    for lk in _lock_files(repo):
        if _git_running(repo):
            act("skip", "stale-lock", f"{lk.name}: живой git-процесс — lock не трогаем")
            ok = False
            continue
        try:
            age = max(0, int(time.time() - lk.stat().st_mtime))
        except Exception:
            age = 1 << 30
        if age < cfg["stale_lock_age"]:
            act("skip", "stale-lock", f"{lk.name}: слишком свежий ({age}с < {cfg['stale_lock_age']}с)")
            ok = False
            continue
        try:
            lk.unlink()
            act("ok", "stale-lock", f"{lk.name} удалён (возраст {age}с, git-процессов нет)")
        except Exception as e:
            act("fail", "stale-lock", f"{lk.name}: не удалился ({e})")
            ok = False
    return ok


def _abort_in_progress(repo: Path, cfg: dict, act) -> None:
    """Прерывание зависших операций (merge/rebase/cherry/revert/bisect)."""
    if cfg["in_progress"] != "abort":
        return
    gd = _git_dir(repo)
    if gd is None:
        return
    ops = []
    if (gd / "MERGE_HEAD").exists():
        ops.append(("merge", ["merge", "--abort"]))
    if (gd / "CHERRY_PICK_HEAD").exists():
        ops.append(("cherry-pick", ["cherry-pick", "--abort"]))
    if (gd / "REVERT_HEAD").exists():
        ops.append(("revert", ["revert", "--abort"]))
    if (gd / "BISECT_LOG").exists():
        ops.append(("bisect", ["bisect", "reset"]))
    if (gd / "rebase-apply").is_dir() or (gd / "rebase-merge").is_dir():
        ops.append(("rebase", ["rebase", "--abort"]))
    for name, args in ops:
        r = _git(args, repo)
        if r.returncode == 0:
            act("ok", "in-progress", f"прерван незавершённый {name}")
        else:
            # git rebase --abort на «нет rebase» → rc!=0, но rebase-merge
            # исчез — перечитываем маркер: его нет = цель достигнута
            if not _in_progress_markers(repo):
                act("ok", "in-progress", f"{name} завершён (маркеры исчезли)")
            else:
                act("fail", "in-progress",
                    f"git {name} --abort не удался: {(r.stderr or '').strip()[:120]}")


def _in_progress_markers(repo: Path) -> bool:
    gd = _git_dir(repo)
    if gd is None:
        return False
    return any((gd / m).exists() for m in
               ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "BISECT_LOG")) \
        or (gd / "rebase-apply").is_dir() or (gd / "rebase-merge").is_dir()


# ── Лечение: бэкапы ──────────────────────────────────────────────────────────
def _ts() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def _backup_branch(repo: Path, cfg: dict, act) -> Optional[str]:
    """Ветка-бэкап текущего HEAD: chimera-auto/<ts> (коммиты переживают всё)."""
    name = f"{cfg['backup_prefix']}{_ts()}"
    r = _git(["branch", name, "HEAD"], repo)
    if r.returncode == 0:
        act("ok", "backup", f"ветка-бэкап {name} (HEAD сохранён)")
        _prune_backups(repo, cfg, act)
        return name
    act("warn", "backup", f"ветка-бэкап не создалась: {(r.stderr or '').strip()[:120]}")
    return None


def _prune_backups(repo: Path, cfg: dict, act) -> None:
    """Удержание: только backups_keep свежих веток с prefix."""
    r = _git(["for-each-ref", "--sort=-committerdate",
              "--format=%(refname:short)", f"refs/heads/{cfg['backup_prefix']}*"],
             repo)
    refs = [l.strip() for l in (r.stdout or "").splitlines() if l.strip()]
    for old in refs[cfg["backups_keep"]:]:
        rr = _git(["branch", "-D", old], repo)
        if rr.returncode == 0:
            act("info", "backup-prune", f"старая ветка-бэкап {old} удалена (удержание {cfg['backups_keep']})")


def _qdir(cfg: dict) -> Path:
    d = cfg.get("quarantine_dir") or ""
    return Path(d) if d else QUARANTINE_DIR


def _quarantine_files(repo: Path, rel_paths: list, cfg: dict, act) -> list:
    """Перенос untracked-блокеров в карантин (пути сохраняются)."""
    if not rel_paths:
        return []
    moved = []
    dst_root = _qdir(cfg) / _ts()
    for rel in rel_paths:
        src = repo / rel
        dst = dst_root / rel
        try:
            if not src.exists():
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dst))
            moved.append(rel)
            act("ok", "quarantine", f"untracked-блокер {rel} → карантин {dst}")
        except Exception as e:
            act("fail", "quarantine", f"{rel}: в карантин не перенёсся ({e})")
    if moved:
        _prune_quarantine(cfg, act)
    return moved


def _prune_quarantine(cfg: dict, act) -> None:
    """Карантин старше quarantine_keep_days — удаляется (удержание)."""
    root = _qdir(cfg)
    days = cfg["quarantine_keep_days"]
    if not root.is_dir() or days <= 0:
        return
    cutoff = time.time() - days * 86400
    try:
        for d in sorted(root.iterdir()):
            try:
                if d.stat().st_mtime < cutoff:
                    shutil.rmtree(d, ignore_errors=True)
                    act("info", "quarantine-prune", f"карантин {d.name} старше {days} дн. удалён")
            except Exception:
                pass
    except Exception:
        pass


# ── Лечение: дерево ──────────────────────────────────────────────────────────
def _resolve_dirty(repo: Path, cfg: dict, act, ask) -> Optional[str]:
    """Грязное дерево → по стратегии. Возвращает метку stash-а (для pop) или None.

    discard — единственная стратегия БЕЗ бэкапа: в mode=ask требует
    подтверждения (unattended-ask → скип), stash/quarantine сохраняют
    правки по построению — подтверждения не требуют.
    """
    st = tree_state(repo)
    if not st["dirty"]:
        return None
    strategy = cfg["dirty"]
    if strategy == "skip":
        act("skip", "dirty", f"грязное дерево ({len(st['entries'])} файл(ов)) — dirty=skip")
        return None
    if strategy == "discard":
        if ask is not None and not ask("ОТБРОС ПРАВОК",
                f"Правки {len(st['entries'])} tracked-файл(ов) будут отброшены БЕЗ "
                f"бэкапа (dirty=discard). Продолжить?"):
            act("skip", "dirty", "discard без подтверждения — дерево не трогаем")
            return None
        r = _git(["checkout", "--", "."], repo)
        if r.returncode == 0:
            act("warn", "dirty", f"правки {len(st['entries'])} файл(ов) отброшены (dirty=discard, бэкапа нет)")
        else:
            act("fail", "dirty", f"checkout -- . не удался: {(r.stderr or '').strip()[:120]}")
        return None
    if strategy == "quarantine":
        rels = []
        for e in st["entries"]:
            # porcelain XY-статус: ' M file', 'M  file', 'MM file'
            rel = e[3:].strip() if len(e) > 3 else e.strip()
            if rel and (repo / rel).exists():
                rels.append(rel)
        _quarantine_files(repo, rels, cfg, act)
        r = _git(["checkout", "--", "."], repo)
        if r.returncode == 0:
            act("ok", "dirty", f"правки {len(rels)} файл(ов) в карантине, дерево чистое")
        else:
            act("fail", "dirty", f"checkout -- . после карантина не удался: {(r.stderr or '').strip()[:120]}")
        return None
    # stash (default)
    msg = f"chimera-auto-{_ts()}"
    r = _git(["stash", "push", "-m", msg], repo)
    if r.returncode == 0:
        act("ok", "dirty", f"правки {len(st['entries'])} файл(ов) спрятаны в stash ({msg})")
        return msg
    act("fail", "dirty", f"git stash push не удался: {(r.stderr or '').strip()[:120]}")
    return None


def _pop_stash(repo: Path, stash_msg: Optional[str], act) -> None:
    """Возврат stash после успешного обновления (конфликт → stash жив)."""
    if not stash_msg:
        return
    r = _git(["stash", "pop"], repo)
    if r.returncode == 0:
        act("ok", "stash-pop", "правки из stash возвращены на новое дерево")
        return
    out = (r.stdout or "") + (r.stderr or "")
    if "conflict" in out.lower() or "CONFLICT" in out:
        # pop с конфликтом оставляет дерево в merge-состоянии и НЕ дропает
        # stash: откатываем рабочее состояние (код уже новый), stash жив
        _git(["reset", "--hard", "HEAD"], repo)
        act("warn", "stash-pop",
            f"конфликт возврата stash — правки СОХРАНЕНЫ в stash ({stash_msg}), "
            f"дерево возвращено на свежий код")
    else:
        act("warn", "stash-pop",
            f"stash pop не удался: {out.strip()[:120]} — правки в stash ({stash_msg})")


def _resolve_blockers(repo: Path, remote_ref: str, cfg: dict, act) -> None:
    """Untracked-файлы, которые перезапишет входящий коммит → карантин."""
    if cfg["untracked_conflict"] != "quarantine":
        return
    st = tree_state(repo)
    if not st["untracked"]:
        return
    incoming = set(_incoming_files(repo, remote_ref))
    blockers = [u for u in st["untracked"] if u in incoming]
    if blockers:
        _quarantine_files(repo, blockers, cfg, act)


# ── Лечение: ветка/дивергенция ───────────────────────────────────────────────
def _resolve_detached(repo: Path, rb: str, cfg: dict, act, ask) -> Optional[str]:
    """Detached HEAD → бэкап-ветка + checkout -B. Возвращает имя ветки."""
    if cfg["detached"] != "rebranch":
        act("skip", "detached", "detached HEAD — detached=skip")
        return None
    target = cfg["target_branch"] or rb
    _backup_branch(repo, cfg, act)
    r = _git(["checkout", "-q", "-B", target, f"origin/{rb}"], repo)
    if r.returncode == 0:
        _git(["branch", "--set-upstream-to", f"origin/{rb}", target], repo)
        act("ok", "detached", f"HEAD восстановлен на ветку {target} → origin/{rb}")
        return target
    act("fail", "detached",
        f"checkout -B {target} origin/{rb} не удался: {(r.stderr or '').strip()[:120]}")
    return None


def _retrack(repo: Path, branch: str, rb: str, act) -> None:
    r = _git(["branch", "--set-upstream-to", f"origin/{rb}", branch], repo)
    if r.returncode == 0:
        act("ok", "retrack", f"upstream ветки {branch} → origin/{rb}")


def _resolve_divergence(repo: Path, branch: str, rb: str,
                        behind: int, ahead: int, cfg: dict, act, ask) -> str:
    """Дивергенция (behind>0 и ahead>0) — КЕЙС «divergent branches».

    Возвращает: 'reset' (HEAD уже == origin, pull не нужен) | 'merge' |
    'rebase' (история влита) | 'skip' | 'fail'.

    Конфликты merge/rebase — по политике conflict через -X (авторешение
    ханков в пользу стороны без ручного разрешения): theirs/ours не
    требуют интерактива и закрывают дивергенцию; reset (default) —
    честный отказ от ручного разрешения: abort + ветка-бэкап + reset.
    """
    strategy = cfg["divergence"]
    if strategy == "skip":
        act("skip", "divergence",
            f"дивергенция behind={behind}/ahead={ahead} — divergence=skip, руками")
        return "skip"
    if strategy == "backup-reset":
        backup = _backup_branch(repo, cfg, act)
        if backup is None:
            act("fail", "divergence", "без ветки-бэкапа reset не выполняем (безопасность)")
            return "fail"
        r = _git(["reset", "--hard", f"origin/{rb}"], repo)
        if r.returncode == 0:
            _retrack(repo, branch, rb, act)
            act("ok", "divergence",
                f"reset --hard origin/{rb}: код = origin/{rb} "
                f"({behind} новых коммитов), локальные {ahead} коммит(ов) "
                f"живут в {backup}")
            return "reset"
        act("fail", "divergence",
            f"reset --hard origin/{rb} не удался: {(r.stderr or '').strip()[:120]}")
        return "fail"
    xopt = (["-X", cfg["conflict"]]
            if cfg["conflict"] in ("theirs", "ours") else [])
    if strategy == "rebase":
        r = _git(["pull", "--rebase", "--quiet"] + xopt + ["origin", rb], repo,
                 timeout=FETCH_TIMEOUT)
        if r.returncode == 0:
            act("ok", "divergence", f"rebase: локальные {ahead} коммит(ов) поверх "
                 f"origin/{rb}" + (f" (-X {cfg['conflict']})" if xopt else ""))
            return "rebase"
        out = (r.stdout or "") + (r.stderr or "")
        if "conflict" in out.lower() or "CONFLICT" in out:
            act("warn", "divergence", f"rebase конфликт — политика conflict={cfg['conflict']}")
            return _resolve_conflict(repo, rb, "rebase", cfg, act)
        act("fail", "divergence", f"pull --rebase не удался: {out.strip()[:120]}")
        return "fail"
    if strategy == "merge":
        r = _git(["merge", "--no-edit"] + xopt + [f"origin/{rb}"], repo)
        if r.returncode == 0:
            act("ok", "divergence", f"merge origin/{rb}: {behind} новых коммитов влито"
                 + (f" (-X {cfg['conflict']})" if xopt else ""))
            return "merge"
        out = (r.stdout or "") + (r.stderr or "")
        if "conflict" in out.lower() or "CONFLICT" in out:
            act("warn", "divergence", f"merge конфликт — политика conflict={cfg['conflict']}")
            return _resolve_conflict(repo, rb, "merge", cfg, act)
        act("fail", "divergence", f"merge origin/{rb} не удался: {out.strip()[:120]}")
        return "fail"
    return "skip"


def _resolve_conflict(repo: Path, rb: str, kind: str, cfg: dict, act) -> str:
    """Конфликт merge/rebase (политика reset, либо -X не справился).

    abort + фолбэк: backup-reset (origin-приоритет) — «theirs»-семантика
    деструктивным путём с бэкапом; конфликт «ours» честно закрывается
    reset'ом тоже (локальное — в ветке-бэкапе, вернуть — checkout ветки).
    """
    if kind == "rebase":
        _git(["rebase", "--abort"], repo)
    else:
        _git(["merge", "--abort"], repo)
    return _resolve_divergence_simple(repo, rb, cfg, act)


def _resolve_divergence_simple(repo: Path, rb: str, cfg: dict, act) -> str:
    """Бэкап + reset --hard origin/<rb> (фолбэк конфликтов)."""
    backup = _backup_branch(repo, cfg, act)
    if backup is None:
        act("fail", "conflict", "без ветки-бэкапа reset не выполняем")
        return "fail"
    r = _git(["reset", "--hard", f"origin/{rb}"], repo)
    if r.returncode == 0:
        branch = current_branch(repo)
        if branch:
            _retrack(repo, branch, rb, act)
        act("ok", "conflict", f"конфликт снят reset --hard origin/{rb} (локальное в {backup})")
        return "reset"
    act("fail", "conflict", f"reset --hard origin/{rb} не удался: {(r.stderr or '').strip()[:120]}")
    return "fail"


# ── Лечение: L4 reclone ──────────────────────────────────────────────────────
def _fsck_problems(repo: Path) -> list:
    """git fsck: строки error/missing/broken (dangling — НЕ проблема)."""
    r = _git(["fsck", "--no-progress", "--connectivity-only"], repo,
             timeout=FSCK_TIMEOUT)
    out = []
    for line in ((r.stdout or "") + (r.stderr or "")).splitlines():
        l = line.strip().lower()
        if l.startswith(("error", "missing", "broken", "fatal")) \
                and "dangling" not in l:
            out.append(line.strip())
    return out


def _reclone(repo: Path, rb: str, cfg: dict, act, ask) -> bool:
    """Пересбор .git (nuclear): tar-бэкап → clone → подмена .git → reset.

    Подмена ТОЛЬКО каталога .git: untracked-файлы и рабочие данные
    (конфиги/логи/state) не в .git — они переживают пересбор на месте.
    Прежний .git сохраняется в rescue/git-broken-<ts>, rescue-tar — рядом;
    удержание обоих — rescue_keep.
    """
    if not ask("ПЕРЕСБОР .git",
               f"Каталог .git повреждён и будет пересобран из свежего clone "
               f"({origin_url(repo) or 'origin'}). Рабочие файлы не тронуты, "
               f"всё старое — в rescue-бэкапе. Выполнить?", False):
        act("skip", "reclone", "пересбор .git без подтверждения — пропущен")
        return False
    if cfg["reclone"] != "auto":
        act("skip", "reclone", "пересбор .git отключён (reclone=off)")
        return False
    gd = _git_dir(repo)
    url = origin_url(repo)
    if gd is None or not gd.is_dir():
        act("skip", "reclone", ".git — файл-указатель (worktree): пересбор не поддерживается")
        return False
    if not url:
        act("fail", "reclone", "remote.origin.url неизвестен — пересбор невозможен")
        return False

    rescue = Path(cfg.get("rescue_dir") or "") if cfg.get("rescue_dir") else RESCUE_DIR
    rescue.mkdir(parents=True, exist_ok=True)

    # 1. tar-бэкап всего каталога
    tar_path = rescue / f"chimera-repo-{_ts()}.tar.gz"
    try:
        with tarfile.open(tar_path, "w:gz") as tf:
            tf.add(str(repo), arcname=repo.name)
        act("ok", "reclone", f"rescue-бэкап всего каталога: {tar_path}")
    except Exception as e:
        act("fail", "reclone", f"rescue-tar не создался ({e}) — пересбор отменён")
        return False

    # 2. свежий clone в соседний временный каталог
    tmp = repo.parent / f".chimera-reclone-{_ts()}"
    r = _run(["git", "clone", "--quiet", url, str(tmp)],
             cwd=repo.parent, timeout=CLONE_TIMEOUT)
    if r.returncode != 0:
        act("fail", "reclone", f"git clone не удался: {(r.stderr or '').strip()[:150]}")
        shutil.rmtree(tmp, ignore_errors=True)
        return False

    # зеркальные ремоуты старого конфига — вернуть после подмены
    extras = _extra_remote_urls(gd / "config")

    # 3. подмена .git (старый — в rescue/git-broken-<ts>)
    broken = rescue / f"git-broken-{_ts()}"
    try:
        os.rename(gd, broken)
        os.rename(tmp / ".git", repo / ".git")
        shutil.rmtree(tmp, ignore_errors=True)
    except Exception as e:
        act("fail", "reclone", f"подмена .git не удалась ({e}) — откат")
        try:
            if not (repo / ".git").exists() and broken.is_dir():
                os.rename(broken, gd)
            elif broken.is_dir():
                shutil.rmtree(broken, ignore_errors=True)
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)
        return False

    # 3.5. свежий clone знает только origin — зеркальные ремоуты
    # возвращаем, чтобы синк зеркал не умирал молча после пересбора
    for name, rurl in sorted(extras.items()):
        if _git(["remote", "add", name, rurl], repo).returncode == 0:
            act("ok", "reclone",
                f"remote {name} перенесён из старого конфига ({rurl})")
        else:
            act("warn", "reclone",
                f"remote {name} ({rurl}) не восстановлен — синк зеркал "
                f"потребует ручной настройки")

    # 4. выравнивание дерева под свежую историю (untracked не тронуты)
    branch = cfg["target_branch"] or rb or current_branch(repo) or "main"
    if _head(repo, f"origin/{branch}"):
        _git(["checkout", "-q", "-B", branch, f"origin/{branch}"], repo)
    else:
        _git(["reset", "--hard", "HEAD"], repo)
    _retrack(repo, branch, branch, act)
    act("ok", "reclone",
        f".git пересобран из свежего clone (ветка {branch}); untracked-файлы "
        f"на месте; прежний .git → {broken.name}")
    _prune_rescue(rescue, cfg, act)
    return True


def _prune_rescue(rescue: Path, cfg: dict, act) -> None:
    """Удержание rescue-артефактов: свежие rescue_keep tar-архивов И
    rescue_keep broken-каталогов (пара tar+git-broken одного пересбора —
    единый комплект восстановления, выживает целиком)."""
    tars, dirs = [], []
    try:
        for p in rescue.iterdir():
            try:
                item = (p.stat().st_mtime, p)
            except Exception:
                continue
            (dirs if p.is_dir() else tars).append(item)
    except Exception:
        return
    keep = cfg["rescue_keep"]
    tars.sort(reverse=True)
    dirs.sort(reverse=True)
    for p in [x for _, x in tars[keep:]] + [x for _, x in dirs[keep:]]:
        try:
            if p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
            else:
                p.unlink(missing_ok=True)
            act("info", "rescue-prune", f"старый rescue-артефакт {p.name} удалён")
        except Exception:
            pass


# ── Классификация ошибок сети ────────────────────────────────────────────────
def _classify_fetch_err(err: str) -> str:
    e = (err or "").lower()
    if any(m in e for m in _AUTH_MARKERS):
        return "auth"
    if "couldn't find remote ref" in e or "could not find remote branch" in e:
        return "missing-ref"
    if "clobber" in e:
        return "tag-clobber"
    if any(m in e for m in _NET_NOISE) or "fatal: the remote end hung up" in e:
        return "net"
    return "unknown"


# ── ГЛАВНЫЙ ПАЙПЛАЙН ─────────────────────────────────────────────────────────
def _refresh_generated_crons(act) -> None:
    """Post-update: перегенерация автономных cron-артефактов (багрепорт
    16.12.2026): автообновление тянуло код, но не трогало установленные
    ранее ГЕНЕРАТОРЫ — /usr/local/bin/xray-autoban.sh литерально
    интерполирует логику/CDN-списки/пороги при установке, ноды на
    автообновлении месяцами гоняли старый скрипт (коммит 7a432480 на
    диске от 2026-11-28). Правило: cron-файл фичи существует (= фича
    включена) → перегенерировать артефакт текущим кодом с сохранёнными
    в state настройками. Сбой перегенерации НЕ роняет обновление.

    Гард тестовой изоляции: в CI (CHIMERA_TEST_ISOLATE=1) прод-пути
    /etc/cron.d для тестов не изолированы — перегенерация из теста
    была бы записью в прод живой ноды-раннера.
    """
    if os.environ.get("CHIMERA_TEST_ISOLATE") == "1":
        return
    try:
        if not AUTOBAN_CRON_FILE.exists():
            return
        from chimera.modules import autoban as _ab
        _cfg = _ab._autoban_load()
        _ab._autoban_install_cron(
            int(_cfg.get("threshold", _ab._BAN_THRESHOLD_DEFAULT)),
            int(_cfg.get("window_min", _ab._BAN_WINDOW_MINUTES)),
        )
        act("ok", "refresh-autoban-cron",
            "xray-autoban.sh перегенерирован (AutoBan включён, пороги из "
            "autoban.json) — cron-скрипт догнал новый код")
    except Exception as e:  # noqa: BLE001 — перегенерация не роняет обновление
        act("warn", "refresh-autoban-cron",
            f"перегенерация xray-autoban.sh не удалась "
            f"({type(e).__name__}: {e}) — включите AutoBan заново в TUI")


def heal_and_update(repo: Path, *, unattended: bool = True,
                    ask: Optional[Callable[[str, str, bool], bool]] = None,
                    apply: bool = True) -> dict:
    """Диагностика → лечение → обновление. Единая точка входа для
    cron (--cron), TUI (Раздел 1 → U → 1) и CLI (--heal).

    ask(title, question, default_yes) — интерактивный подтверждатель
    (используется ТОЛЬКО при mode=ask; unattended+ask-режим → деструктив
    не выполняется вовсе, честная пометка в отчёте).
    apply=False → «починить git, но НЕ обновляться» (меню R).
    """
    cfg = get_config()
    mode = cfg["mode"]
    R = {"ok": False, "result": "failed", "error": None,
         "repo": str(repo), "branch": None, "remote_branch": None,
         "old_head": None, "new_head": None, "behind": 0, "ahead": 0,
         "actions": [], "backup_branch": None, "quarantined": [],
         "updated": False}

    def act(level: str, code: str, text: str) -> None:
        R["actions"].append({"ts": int(time.time()), "level": level,
                             "code": code, "text": text})
        if level in ("ok", "warn", "fail", "skip"):
            _emit(level, code, text, notify_cmd=cfg["notify_cmd"])

    def confirm(title: str, question: str, default_yes: bool = False) -> bool:
        """Спросить (mode=ask): в unattended — только недеструктивное."""
        if mode == "full":
            return True
        if mode == "ask":
            if unattended or ask is None:
                return False     # спросить некому → НЕ деструктивим
            return bool(ask(title, question, default_yes))
        return False             # mode=off

    # ── 0. preflight ────────────────────────────────────────────────────────
    if _run(["git", "--version"]).returncode == 127:
        act("fail", "git-missing", "git-бинарь не найден")
        R["error"] = "git-missing"
        return R
    if _git_dir(repo) is None:
        act("skip", "not-git", f"{repo} — не git-установка (bootstrap без .git)")
        R["result"] = "skipped"
        R["error"] = "not-git"
        return R
    free = _disk_free_mb(repo)
    if free < cfg["min_free_mb"]:
        act("fail", "disk-full",
            f"свободно {free} МБ < {cfg['min_free_mb']} МБ — обновление не запускаем")
        R["result"] = "failed"
        R["error"] = "disk-full"
        return R

    heal_on = mode in ("full", "ask")

    # «Было» — ДО любых мутаций: reclone/abort-ы/checkouты двигают HEAD,
    # сравнение до/после обязано фиксировать состояние на момент запуска
    R["old_head"] = _head(repo)

    # ── 1. санитизация (L1) ─────────────────────────────────────────────────
    if heal_on:
        _sanitize_locks(repo, cfg, act)
        _abort_in_progress(repo, cfg, act)

    # битый HEAD / объекты → fsck → reclone (L4)
    if _head(repo) is None and heal_on:
        probs = _fsck_problems(repo)
        act("warn", "broken-head",
            f"HEAD не читается; fsck: {'; '.join(probs[:3]) if probs else 'чисто'}")
        rb0 = cfg["target_branch"] or remote_default_branch(repo) or "main"
        if probs and not _reclone(repo, rb0, cfg, act, confirm):
            R["error"] = "repo-corrupt"
            return R
        if _head(repo) is None:
            act("fail", "broken-head", "HEAD не восстановлен — руками")
            R["error"] = "broken-head"
            return R

    # ── 2. fetch (с ретраями, фолбэками, tag-force) ─────────────────────────
    branch = current_branch(repo)
    R["branch"] = branch
    fetch_branch = (cfg["target_branch"]
                    or (upstream_branch(repo, branch) if branch else None)
                    or branch
                    or remote_default_branch(repo))
    if not fetch_branch:
        act("fail", "no-remote", "не удалось определить ветку для fetch")
        R["error"] = "no-remote"
        return R
    fetch = _git_retry(["fetch", "--quiet", "origin", fetch_branch], repo,
                       timeout=FETCH_TIMEOUT)
    if fetch.returncode != 0:
        err = (fetch.stderr or "")
        kind = _classify_fetch_err(err)
        if kind == "missing-ref" and heal_on and cfg["dead_upstream"] == "retrack":
            default_branch = remote_default_branch(repo)
            if default_branch and default_branch != fetch_branch:
                act("info", "dead-upstream",
                    f"ветки {fetch_branch} нет на origin → фолбэк {default_branch}")
                fetch_branch = default_branch
                fetch = _git_retry(["fetch", "--quiet", "origin", fetch_branch],
                                   repo, timeout=FETCH_TIMEOUT)
        if fetch.returncode != 0 and _classify_fetch_err(fetch.stderr or "") == "tag-clobber" \
                and heal_on and cfg["tags"] == "overwrite":
            act("info", "tags", "конфликт тегов при fetch → fetch --force")
            fetch = _git_retry(["fetch", "--quiet", "--force", "origin",
                                fetch_branch], repo, timeout=FETCH_TIMEOUT)
        if fetch.returncode != 0:
            kind = _classify_fetch_err(fetch.stderr or "")
            if kind == "auth":
                act("fail", "fetch-auth",
                    f"origin отказал по credentials: {(fetch.stderr or '').strip()[:150]} — руками (deploy key/token)")
            else:
                act("fail", "fetch-net",
                    f"fetch origin {fetch_branch} не удался: {(fetch.stderr or '').strip()[:150]} — сеть, повторим на следующем такте")
            R["error"] = f"fetch-{kind}"
            return R

    rb = fetch_branch
    R["remote_branch"] = rb
    remote = _head(repo, f"origin/{rb}")
    if not remote:
        act("fail", "no-remote-branch", f"origin/{rb} не читается после fetch")
        R["error"] = "no-remote-branch"
        return R

    # retrack: фетчили не ту ветку, что записана в upstream — чиним
    if heal_on and branch and cfg["dead_upstream"] == "retrack":
        cur_up = upstream_branch(repo, branch)
        if cur_up != rb:
            _retrack(repo, branch, rb, act)

    # ── 3. сравнение ────────────────────────────────────────────────────────
    behind = _count_between(repo, "HEAD", f"origin/{rb}")
    ahead = _count_between(repo, f"origin/{rb}", "HEAD")
    R["behind"], R["ahead"] = behind, ahead

    # ── 4. лечение дерева/ветки (L2) ────────────────────────────────────────
    stash_msg = None
    if heal_on and behind:
        stash_msg = _resolve_dirty(repo, cfg, act, confirm)
        _resolve_blockers(repo, f"origin/{rb}", cfg, act)

    if branch is None and heal_on:
        # detached лечится ВСЕГДА (не только при behind): цель — рабочее
        # состояние репо, а не только обновление; behind==0 → checkout -B
        # создаёт ветку на текущем/origin-коммите, локальное — в бэкапе
        branch = _resolve_detached(repo, rb, cfg, act, confirm)
        R["branch"] = branch
        if branch is None:
            act("fail", "detached", "detached HEAD не вылечен — обновление отменено")
            R["error"] = "detached"
            if stash_msg:
                _pop_stash(repo, stash_msg, act)
            return R
        # ветка создана на origin/<rb>: счётчики пересчитались
        behind = _count_between(repo, "HEAD", f"origin/{rb}")
        ahead = _count_between(repo, f"origin/{rb}", "HEAD")
        R["behind"], R["ahead"] = behind, ahead

    # не та ветка (L2, только по явному конфигу target_branch)
    if heal_on and cfg["target_branch"] and branch \
            and branch != cfg["target_branch"]:
        _backup_branch(repo, cfg, act)
        r = _git(["checkout", "-q", "-B", cfg["target_branch"],
                  f"origin/{cfg['target_branch']}"], repo)
        if r.returncode == 0:
            act("ok", "branch", f"ветка {branch} → {cfg['target_branch']} (target_branch)")
            branch = cfg["target_branch"]
            R["branch"] = branch
            behind = _count_between(repo, "HEAD", f"origin/{rb}")
            ahead = _count_between(repo, f"origin/{rb}", "HEAD")
            R["behind"], R["ahead"] = behind, ahead
        else:
            act("warn", "branch", f"checkout {cfg['target_branch']} не удался — остаёмся на {branch}")

    # ── 5. применение (L3 + ff-pull) ────────────────────────────────────────
    div_res = "none"
    if behind and ahead and heal_on:
        if not confirm("ДИВЕРГЕНЦИЯ",
                       f"Ветки разошлись: {behind} новых на origin, {ahead} локальных. "
                       f"Стратегия «{cfg['divergence']}» — выполнить?"):
            act("skip", "divergence", "дивергенция: подтверждение не получено")
            div_res = "skip"
        else:
            div_res = _resolve_divergence(repo, branch or "HEAD", rb,
                                          behind, ahead, cfg, act, confirm)

    if div_res == "skip" or div_res == "fail":
        if stash_msg:
            _pop_stash(repo, stash_msg, act)
        R["result"] = "skipped" if div_res == "skip" else "failed"
        R["error"] = "divergence" if div_res == "skip" else "divergence-failed"
        return R

    if not apply:
        if stash_msg:
            _pop_stash(repo, stash_msg, act)
        act("info", "apply", "обновление не применяем (--heal-only): git-состояние вылечено")
        R["result"] = "healed-only"
        R["ok"] = True
        R["new_head"] = _head(repo)
        return R

    cur_head = _head(repo)
    # Ничего не двигали лечением и тянуть нечего → честное up-to-date.
    # (detached-heal/reset уже двигали HEAD: cur_head != old_head → не
    # попадаем сюда, обновление фиксируется в пост-проверке ниже.)
    if behind == 0 and div_res == "none" and cur_head == R["old_head"]:
        if ahead:
            act("info", "ahead-only",
                f"локальная ветка опережает origin/{rb} на {ahead} коммит(ов) — обновлений нет")
        R["result"] = "up-to-date"
        R["ok"] = True
        R["new_head"] = cur_head
        return R

    if div_res in ("reset", "merge", "rebase"):
        # reset: HEAD уже == origin/<rb>; merge/rebase: история влита своей
        # командой — дополнительный pull не нужен (и будет отвергнут git)
        pass
    else:
        # ff-pull; при behind==0 (detached-heal уже на origin) — безопасный
        # no-op («Already up to date»), rc=0
        pull = _git_retry(["pull", "--ff-only", "--quiet", "origin", rb], repo,
                          timeout=FETCH_TIMEOUT)
        if pull.returncode != 0:
            out = (pull.stdout or "") + (pull.stderr or "")
            act("fail", "pull", f"git pull --ff-only не удался: {out.strip()[:150]}")
            if stash_msg:
                _pop_stash(repo, stash_msg, act)
            R["error"] = "pull-failed"
            return R

    # stash pop на НОВОЕ дерево (конфликт → stash жив, дерево чистое)
    if stash_msg:
        _pop_stash(repo, stash_msg, act)

    # ── 6. пост-проверка ────────────────────────────────────────────────────
    new_head = _head(repo)
    R["new_head"] = new_head
    remote = _head(repo, f"origin/{rb}")
    updated = bool(remote and new_head)
    if updated and new_head != remote:
        # merge/rebase-стратегии оставляют HEAD ВПЕРЕДИ origin (origin —
        # предок): это валидный исход «история влита»
        updated = (div_res in ("merge", "rebase")
                   and _count_between(repo, "HEAD", f"origin/{rb}") == 0)
    if updated:
        R["result"] = "updated"
        R["ok"] = True
        R["updated"] = True
        # pending_restart в общий кэш: ночное обновление → подсказка
        # «перезапустите TUI» в главном меню (канон старого cron_tick)
        try:
            cache = _read_cache()
            cache.update({"repo": str(repo),
                          "branch": current_branch(repo) or branch,
                          "remote_branch": rb, "local": new_head,
                          "remote": remote, "behind": 0, "ahead": R["ahead"],
                          "fetched_at": int(time.time()),
                          "pending_restart": True})
            _write_cache(cache)
        except Exception:
            pass
        act("ok", "update",
            f"код обновлён: {(R['old_head'] or '?')[:9]} → {new_head[:9]} "
            f"(origin/{rb}, +{behind})" if div_res != "merge" else
            f"код обновлён (merge): origin/{rb} влит, HEAD {new_head[:9]}")
        #  post-update: генераторы cron-артефактов догоняют новый код
        # (багрепорт 16.12.2026 — см. _refresh_generated_crons)
        _refresh_generated_crons(act)
    else:
        act("warn", "verify",
            f"HEAD {new_head[:9] if new_head else '?'} != origin/{rb} — проверьте вручную")
        R["result"] = "failed"
        R["error"] = "verify-mismatch"
    return R


# ── Рендер отчёта (TUI, боксы/рамки) ─────────────────────────────────────────
_LEVEL_MARK = {"ok": f"{GREEN}[OK]{NC}", "warn": f"{YELLOW}[WARN]{NC}",
               "fail": f"{RED}[FAIL]{NC}", "skip": f"{DIM}[SKIP]{NC}",
               "info": f"{CYAN}[i]{NC}"}


def render_report(R: dict) -> None:
    """Отчёт лечения/обновления в фирменных рамках (Раздел 1 → U → 1)."""
    _box_top("🔧  АВТООБНОВЛЕНИЕ + АВТОЛЕЧЕНИЕ GIT")
    if R.get("actions"):
        _box_row()
        _box_row(f"  {DIM}— применённые шаги —{NC}")
        for a in R["actions"][-25:]:
            mark = _LEVEL_MARK.get(a.get("level"), f"{DIM}[?]{NC}")
            _box_row(f"  {mark}  {a.get('text', '')[:86]}")
    _box_sep()
    res = R.get("result", "failed")
    colors = {"updated": GREEN, "up-to-date": GREEN, "healed-only": CYAN,
              "skipped": YELLOW, "failed": RED}
    texts = {"updated": "код обновлён до origin",
             "up-to-date": "обновлений нет",
             "healed-only": "git-состояние вылечено (без обновления)",
             "skipped": "лечение/обновление отложено (см. шаги)",
             "failed": "не удалось (см. шаги)"}
    c = colors.get(res, RED)
    _box_row(f"  {c}{BOLD}Итог: {texts.get(res, res)}{NC}")
    if R.get("error"):
        _box_row(f"  {DIM}error: {R['error']}{NC}")
    if R.get("old_head") and R.get("new_head"):
        _box_row(f"  {DIM}{R['old_head'][:9]} → {R['new_head'][:9]}"
                 f"  (behind {R.get('behind', 0)}, ahead {R.get('ahead', 0)}){NC}")
    _box_bottom()


def render_events(n: int = 15) -> None:
    """Последние события лечения (Раздел 1 → U → H → E)."""
    _box_top("📜  ЖУРНАЛ АВТООЛЕЧЕНИЯ")
    ev = events_tail(n)
    if not ev:
        _box_row(f"  {DIM}событий нет — лечение ещё не срабатывало{NC}")
    for e in ev:
        mark = _LEVEL_MARK.get(e.get("level"), f"{DIM}[?]{NC}")
        stamp = time.strftime("%d.%m %H:%M", time.localtime(e.get("ts", 0)))
        _box_row(f"  {DIM}{stamp}{NC} {mark} {e.get('text', '')[:78]}")
    _box_bottom()


# ── Меню настроек лечения (Раздел 1 → U → H) ─────────────────────────────────
def _kv_on_off(on: bool) -> str:
    return f"{GREEN}вкл{NC}" if on else f"{DIM}выкл{NC}"


_STRATEGY_LABELS = {
    "divergence": {"backup-reset": "ветка-бэкап + reset к origin (безопасно)",
                   "rebase": "rebase локальных поверх origin",
                   "merge": "merge origin в локальную",
                   "skip": "отказ, руками"},
    "dirty": {"stash": "stash → обновить → вернуть (рекомендуется)",
              "quarantine": "изменённые файлы в карантин",
              "discard": "отбросить правки (БЕЗ бэкапа!)",
              "skip": "отказ"},
    "untracked_conflict": {"quarantine": "перенести в карантин (не удалять)",
                           "skip": "отказ"},
    "conflict": {"reset": "бэкап + reset к origin (default)",
                 "theirs": "файлы брать из origin",
                 "ours": "оставить локальные"},
    "detached": {"rebranch": "бэкап + checkout -B на origin",
                 "skip": "отказ"},
    "mode": {"full": "полное, без человека (default)",
             "ask": "спрашивать в TUI, в cron — только безопасное",
             "off": "выключить (прежний ff-only с отказами)"},
    "stale_lock": {"remove": "удалять (гварды: живой git, возраст)",
                   "skip": "не трогать"},
    "in_progress": {"abort": "прерывать (merge/rebase/…)",
                    "skip": "оставлять"},
    "dead_upstream": {"retrack": "фолбэк на дефолтную + retrack",
                      "skip": "оставлять"},
    "tags": {"overwrite": "fetch --force при конфликте тегов",
             "skip": "отказ"},
    "reclone": {"auto": "rescue-tar → clone → подмена .git (nuclear)",
                "off": "выключить"},
}


def _cycle(key: str, order: list) -> None:
    """Циклический выбор стратегии: следующее значение из order."""
    cfg = get_config()
    cur = cfg[key]
    idx = order.index(cur) if cur in order else 0
    nxt = order[(idx + 1) % len(order)]
    set_config({key: nxt})
    label = _STRATEGY_LABELS.get(key, {}).get(nxt, nxt)
    print(f"  {GREEN}✓{NC} {key}: {nxt} — {label}")


def settings_menu() -> None:
    """Подменю настроек автолечения (кастомизация каждого класса отказов)."""
    while True:
        os.system("clear")
        print()
        cfg = get_config()
        _box_top("🔧  АВТООЛЕЧЕНИЕ GIT — НАСТРОЙКИ")
        _box_desc("Апдейтер сам ставит git в состояние, где обновление "
                  "возможно. Каждый класс отказов настраивается отдельно. "
                  "Ничего не теряется: ветки-бэкапы / stash / карантин / rescue-tar.")
        _box_sep()
        _box_kv("Режим", f"{BOLD}{cfg['mode']}{NC} — "
                         f"{_STRATEGY_LABELS['mode'][cfg['mode']]}")
        _box_kv("Дивергенция (кейс pull-fail)", f"{cfg['divergence']} — "
                 f"{_STRATEGY_LABELS['divergence'][cfg['divergence']]}")
        _box_kv("Грязное дерево", f"{cfg['dirty']} — "
                 f"{_STRATEGY_LABELS['dirty'][cfg['dirty']]}")
        _box_kv("Untracked-блокеры", f"{cfg['untracked_conflict']} — "
                 f"{_STRATEGY_LABELS['untracked_conflict'][cfg['untracked_conflict']]}")
        _box_kv("Конфликт (rebase/merge)", f"{cfg['conflict']} — "
                 f"{_STRATEGY_LABELS['conflict'][cfg['conflict']]}")
        _box_kv("Detached HEAD", f"{cfg['detached']} — "
                 f"{_STRATEGY_LABELS['detached'][cfg['detached']]}")
        _box_kv("Целевая ветка", f"{cfg['target_branch'] or 'авто (upstream)'}")
        _box_kv("Устаревшие lock-файлы", f"{cfg['stale_lock']} "
                 f"({DIM}возраст ≥ {cfg['stale_lock_age']}с{NC})")
        _box_kv("Зависшие merge/rebase", f"{cfg['in_progress']} — "
                 f"{_STRATEGY_LABELS['in_progress'][cfg['in_progress']]}")
        _box_kv("Мёртвый upstream", f"{cfg['dead_upstream']} — "
                 f"{_STRATEGY_LABELS['dead_upstream'][cfg['dead_upstream']]}")
        _box_kv("Конфликт тегов", f"{cfg['tags']} — "
                 f"{_STRATEGY_LABELS['tags'][cfg['tags']]}")
        _box_kv("Пересбор .git (nuclear)", f"{cfg['reclone']} — "
                 f"{_STRATEGY_LABELS['reclone'][cfg['reclone']]}")
        _box_kv("Ветки-бэкапы (шт.)", str(cfg["backups_keep"]))
        _box_kv("Карантин (дней)", str(cfg["quarantine_keep_days"]))
        _box_kv("Rescue-копии (шт.)", str(cfg["rescue_keep"]))
        _box_kv("Мин. свободно (МБ)", str(cfg["min_free_mb"]))
        _box_kv("Уведомление (shell)", cfg["notify_cmd"] or f"{DIM}нет{NC}")
        _box_sep()
        _box_item("1", "Режим лечения: off → ask → full")
        _box_item("2", "Стратегия дивергенции (backup-reset/rebase/merge/skip)")
        _box_item("3", "Стратегия грязного дерева (stash/quarantine/discard/skip)")
        _box_item("4", "Untracked-блокеры (quarantine/skip)")
        _box_item("5", "Политика конфликтов (reset/theirs/ours)")
        _box_item("6", "Detached HEAD (rebranch/skip)")
        _box_item("B", "Целевая ветка (пусто = авто)")
        _box_item("7", "Устаревшие lock-файлы: вкл/выкл")
        _box_item("8", "Зависшие merge/rebase: прерывать/оставлять")
        _box_item("9", "Мёртвый upstream: retrack/skip")
        _box_item("T", "Конфликт тегов: overwrite/skip")
        _box_item("R", "Пересбор .git (nuclear): вкл/выкл")
        _box_item("N", "Числовые удержания (бэкапы/карантин/rescue/МБ)")
        _box_item("C", "Команда уведомления (shell)")
        _box_item("0", "Сброс настроек к дефолтам")
        _box_item("E", "📜  Журнал автолечения (последние события)")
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
        elif ch == "1":
            _cycle("mode", ["full", "ask", "off"])
        elif ch == "2":
            _cycle("divergence", ["backup-reset", "rebase", "merge", "skip"])
        elif ch == "3":
            _cycle("dirty", ["stash", "quarantine", "discard", "skip"])
        elif ch == "4":
            _cycle("untracked_conflict", ["quarantine", "skip"])
        elif ch == "5":
            _cycle("conflict", ["reset", "theirs", "ours"])
        elif ch == "6":
            _cycle("detached", ["rebranch", "skip"])
        elif ch == "b":
            val = _box_ask("Целевая ветка (пусто = авто)", cfg["target_branch"])
            set_config({"target_branch": val.strip()})
        elif ch == "7":
            _cycle("stale_lock", ["remove", "skip"])
        elif ch == "8":
            _cycle("in_progress", ["abort", "skip"])
        elif ch == "9":
            _cycle("dead_upstream", ["retrack", "skip"])
        elif ch == "t":
            _cycle("tags", ["overwrite", "skip"])
        elif ch == "r":
            _cycle("reclone", ["auto", "off"])
        elif ch == "n":
            _numbers_menu(cfg)
        elif ch == "c":
            val = _box_ask("Команда уведомления (пусто = выкл)",
                           cfg["notify_cmd"])
            set_config({"notify_cmd": val.strip()})
        elif ch == "e":
            os.system("clear")
            print()
            render_events(20)
            try:
                input(f"{DIM}Enter — назад...{NC}")
            except (EOFError, KeyboardInterrupt):
                pass
        elif ch == "0":
            reset_config()
            print(f"  {GREEN}✓{NC} настройки лечения — дефолты")
        else:
            print(f"  {YELLOW}⚠ Неверный выбор.{NC}")
            time.sleep(1)
        if ch in ("1", "2", "3", "4", "5", "6", "7", "8", "9", "t", "r", "b", "c", "0"):
            time.sleep(1)


def _numbers_menu(cfg: dict) -> None:
    """Числовые удержания: ветки-бэкапы/карантин/rescue/мин-место."""
    _box_bottom()
    print(f"  {DIM}Текущие: ветки-бэкапы {cfg['backups_keep']}, карантин "
          f"{cfg['quarantine_keep_days']} дн., rescue {cfg['rescue_keep']} шт., "
          f"мин. места {cfg['min_free_mb']} МБ{NC}")
    val = _box_ask("Ветки-бэкапы, шт. (Enter — не менять)",
                   str(cfg["backups_keep"]))
    patch = {}
    for field, label, cast in (("backups_keep", "ветки-бэкапы", int),
                               ("quarantine_keep_days", "карантин, дн.", int),
                               ("rescue_keep", "rescue, шт.", int),
                               ("min_free_mb", "мин. свободно, МБ", int)):
        try:
            v = int(str(val).strip())
            patch[field] = max(0, v)
        except ValueError:
            pass
        _box_bottom()
        val = _box_ask(f"{label} (Enter — не менять)", str(cfg[field]))
    if patch:
        set_config(patch)
        print(f"  {GREEN}✓{NC} удержания обновлены: {patch}")


# ═════════════════════════════════════════════════════════════════════════════
#  АВТОНОМНЫЙ ЗАПУСК: python3 updater_heal.py --doctor / --heal
# ═════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    _repo = None
    for _p in [MODULE_PATH, *MODULE_PATH.parents]:
        if (_p / ".git").exists():
            _repo = _p
            break
    if "--doctor" in sys.argv:
        os.system("clear")
        print()
        _box_top("🩺  GIT-ДОКТОР (без изменений)")
        if _repo is None:
            _box_row(f"  {RED}не git-установка (нет .git){NC}")
        else:
            _box_row(f"  Репозиторий: {CYAN}{_repo}{NC}")
            d = diagnose(_repo)
            _box_row(f"  Ветка: {CYAN}{d['branch'] or 'detached'}{NC}"
                     f"  {DIM}@ {(d['head'] or '?')[:9]}{NC}")
            _box_row(f"  Свободно на диске: {d['disk_free_mb']} МБ")
            _box_sep()
            for line in doctor_lines(_repo):
                for sub in line.split("\n"):
                    _box_row(f"  {sub}")
        _box_bottom()
        sys.exit(0)
    if "--heal" in sys.argv:
        if _repo is None:
            print("не git-установка — лечить нечего")
            sys.exit(0)
        R = heal_and_update(_repo, unattended="--ask" not in sys.argv)
        os.system("clear")
        print()
        render_report(R)
        sys.exit(0 if R.get("ok") else 1)
    print(__doc__.splitlines()[1])
