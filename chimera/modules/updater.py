"""
chimera/modules/updater.py
─────────────────────────────────────────────────────────────────────────────
Самообновление проекта Chimera (git pull --ff-only из origin + автолечение).

Зачем: версии выходят регулярно (интеграции, фиксы, новые протоколы), а
обновиться можно было только руками — bootstrap.sh снаружи или
`cd /opt/chimera && git pull` по SSH (INSTALL.md). Теперь то же самое
доступно из TUI: Раздел 1 «Установка и Система» → пункт U.

Как устроено:
  • find_repo_root() — поднимается от этого файла вверх до каталога с .git
    (работает в /opt/chimera, в dev-чекауте и в любом другом пути —
    никаких хардкодов инсталляции, паттерн warp.py).
  • update_info(refresh) — `git fetch origin <ветка-на-origin>` + сравнение
    HEAD ↔ origin/<ветка>. Ветка фетча — upstream локальной ветки из
    конфига (branch.<имя>.merge): установки со старыми именами локальных
    веток (chimera-v5 → origin/main) фетчат main, а не локальное имя —
    иначе «couldn't find remote ref» на каждом пункте меню; если ветки
    с таким именем на origin нет вовсе — фолбэк на дефолтную ветку
    remote (HEAD symref). Результат кэшируется в update_check.json
    (TTL 1 час): главное меню читает ТОЛЬКО кэш и никогда не дёргает
    сеть при перерисовке; сеть трогают либо пункт U, либо фоновый тред.
  • do_update_interactive() — пред-чеки (чистота дерева, ветка, ahead),
    список новых коммитов, подтверждение, `git pull --ff-only`,
    сравнение версий до/после, предложение перезапустить TUI (os.execv);
    после успеха — TG-отчёт (chimera_update_applied, пометка «вручную»).
  • Ночное автообновление: /etc/cron.d/chimera-auto-update —
    `python3 updater.py --cron`: ff-only на чистом пути, а ЛЮБОЕ
    «нестандартное» git-состояние (дивергенция/грязное дерево/detached/
    зависший merge/устаревший lock/битые объекты) СНАЧАЛА автолечится
    модулем updater_heal (матрица отказов — его докстринг), ничего не
    рестартит (работающий TUI доедет на старом коде — это безопасно),
    лог в /var/log/chimera-update.log, в кэш пишется
    pending_restart — главное меню покажет «перезапустите TUI».
    Время/дни — из настроек update_scheduler.py (ключ "schedule"
    в общем кэше; канон 04:30); после успешного применения — TG-отчёт
    (событие chimera_update_applied, если включён в настройках).
    Не смог или пропустил (updater_heal недоступен / skipped / ошибка
    лечения) — chimera_update_failed; «up-to-date / healed-only» —
    chimera_update_noop (выкл по умолчанию; кейс 05.12.2026).
  • Дневные периодические проверки: /etc/cron.d/chimera-update-check —
    `python3 update_scheduler.py --check` (git fetch без pull, свежий
    кэш → подсказка меню + TG-предложение). Всё расписание и кастомизация —
    в update_scheduler.py (Раздел 1 → U → S), тут только делегирование.
  • Стартовая фоновая проверка: main.py вызывает start_background_check()
    — daemon-тред делает один fetch за сессию; строка-подсказка в главном
    меню рисуется из кэша.
  • Кэш-подсказка валидируется локально (живой кейс окт.2026 №14):
    update_check.json живёт в /var/lib/xray-installer и ПЕРЕЖИВАЕТ
    удаление/переустановку /opt/chimera — подсказка показывается только
    при совпадении repo-пути и HEAD на диске и без ошибки последней
    проверки; фантомные данные зачищаются на старте TUI.

Безопасность:
  • Чистый путь — прежняя политика bootstrap.sh: ff-only, без reset.
  • Нестандартные состояния — АВТОЛЕЧЕНИЕ updater_heal.py (Раздел 1 →
    U → H): каждый деструктивный шаг ТОЛЬКО после бэкапа (ветка-бэкап
    / stash / карантин / rescue-tar), лечение отключается (mode=off —
    прежний ff-only с отказами), стратегии и удержания настраиваются.
  • Все git-вызовы с timeout; в фоновых режимах любые ошибки глотаются.

Расписание: время/дни/интервалы проверок и TG-уведомления — настройка
модуля update_scheduler.py (Раздел 1 → U → S; ключ "schedule" в этом же
кэше); updater.py только делегирует (manage_cron → manage_apply_cron,
check_tick → update_scheduler.check_tick).

Автономность: состояние — собственный файл /var/lib/xray-installer/
update_check.json (autocheck on/off, последнее сравнение, pending_restart,
настройки лечения "heal"/события "heal_events" — тоже в нём); в state.json
ядра ничего не пишем. В _core.py — только вызов меню, строка-подсказка и
регистрация в TASKS планировщика.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional

# При запуске файла НАПРЯМУЮ (`python3 .../updater.py --cron` из cron)
# sys.path[0] указывает на chimera/modules/, а не на корень проекта —
# относительный импорт пакета chimera падает раньше точки входа.
# Корень вычисляем от пути файла (паттерн warp.py / telemt_warp_route.py).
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
STATE_DIR   = Path("/var/lib/xray-installer")
CACHE_FILE  = STATE_DIR / "update_check.json"
CRON_FILE   = Path("/etc/cron.d/chimera-auto-update")
LOG_FILE    = Path("/var/log/chimera-update.log")

CACHE_TTL     = 3600   # сек — кэш сравнения для меню/подсказки
FETCH_TIMEOUT = 90     # сек — сеть может быть медленной
GIT_TIMEOUT   = 60     # сек — на локальные git-операции

# HEAD на момент старта TUI: если ночной cron обновил код — главном меню
# покажет «перезапустите TUI», пока код в памяти не совпадёт с диском.
_session_head: Optional[str] = None

# HEAD на диске для подсказки меню: git-подпроцесс в цикле перерисовки
# недопустим, поэтому rev-parse делается один раз за процесс и
# инвалидируется в _remember_session_head(). Отличие от _session_head:
# ночной cron может сдвинуть диск-HEAD мимо живой сессии — подсказка
# «перезапустите TUI» сравнивает именно диск-HEAD с HEAD старта сессии.
_disk_head: Optional[str] = None
_disk_head_known = False


# ── Вспомогательные ──────────────────────────────────────────────────────────
def _run(cmd: list, cwd: Optional[Path] = None, timeout: int = GIT_TIMEOUT,
         capture: bool = True, check: bool = False) -> subprocess.CompletedProcess:
    """subprocess.run с timeout и человеческой обработкой таймаута.

    env-харднинг для unattended-путей (updater_heal._run — тот же канон):
    GIT_TERMINAL_PROMPT=0 (не виснуть на запросе пароля из cron),
    GIT_MERGE_AUTOEDIT=no (merge без $EDITOR), fallback git-ident
    (stash/merge создают коммиты, а user.name бывает не настроен).
    """
    env = os.environ.copy()
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    env.setdefault("GIT_MERGE_AUTOEDIT", "no")
    env.setdefault("GIT_AUTHOR_NAME", "chimera-updater")
    env.setdefault("GIT_AUTHOR_EMAIL", "updater@chimera.local")
    env.setdefault("GIT_COMMITTER_NAME", "chimera-updater")
    env.setdefault("GIT_COMMITTER_EMAIL", "updater@chimera.local")
    kw: dict = {"cwd": str(cwd) if cwd else None, "check": check,
                "timeout": timeout, "env": env}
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
               attempts: int = 3, delay: int = 4) -> subprocess.CompletedProcess:
    """Сетевая git-команда (fetch/pull) с ретраями.

    gitlab.com под Cloudflare периодически отдаёт транзиентные 403/timeout
    на git-транспорт — они проходят повтором через несколько секунд
    (проверено на пушах/фетчах этой же установки). Локальные операции
    (status/log/stash) ретраить не нужно — там ошибок «шума» не бывает.
    """
    r = _git(args, repo, timeout=timeout)
    for _ in range(attempts - 1):
        if r.returncode == 0:
            return r
        err = (r.stderr or "")
        if ("403" not in err and "timed out" not in err
                and "Connection" not in err and "reset by peer" not in err):
            return r          # не сетевой шум — ретраить бессмысленно
        time.sleep(delay)
        r = _git(args, repo, timeout=timeout)
    return r


def find_repo_root(start: Optional[Path] = None) -> Optional[Path]:
    """Поднимается от start (по умолчанию — этот файл) до каталога с .git.
    Возвращает корень git-репозитория или None (не git-установка)."""
    p = (start or MODULE_PATH).resolve()
    for candidate in [p, *p.parents]:
        if (candidate / ".git").exists():
            return candidate
    return None


def _current_version() -> str:
    try:
        from chimera import __version__
        return __version__
    except Exception:
        return "unknown"


def _ok(msg: str)    -> None: print(f"  {GREEN}✓{NC} {msg}")
def _info(msg: str)  -> None: print(f"  {CYAN}[i]{NC} {msg}")
def _warn(msg: str)  -> None: print(f"  {YELLOW}⚠{NC} {msg}")
def _err(msg: str)   -> None: print(f"  {RED}✗{NC} {msg}")


def _pause() -> None:
    """Пауза после действия; EOF/Ctrl+C безопасны (канон icmp_gate._ig_pause).

    Используется вместо голого input(«Нажмите Enter...») — диалоги
    обновления обязаны выдерживать пайп (UI-smoke, cron-отладка).
    """
    try:
        input(f"{DIM}Enter - назад в меню...{NC}")
    except (EOFError, KeyboardInterrupt):
        pass


def _upd_confirm(prompt: str) -> bool:
    """y/N-подтверждение (д/да поддерживаются); EOF/Ctrl+C = НЕТ.

    Обновление/перезапуск TUI — действия с последствиями: под пайпом
    (</dev/null) обязаны отменяться, а не срабатывать по умолчанию.
    """
    try:
        ans = input(f"{CYAN}{prompt}{NC} [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans in ("y", "yes", "д", "да")


# ── Кэш состояния ────────────────────────────────────────────────────────────
def _read_cache() -> dict:
    try:
        return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _write_cache(data: dict) -> None:
    """Атомарная запись (tmp + rename) — фоновый тред и TUI пишут в один файл."""
    try:
        # Родитель выводим из самого CACHE_FILE (а не из STATE_DIR):
        # тогда кэш relocatable — патчится одной константой (тесты,
        # не-root окружения) и не зависит от прав на /var/lib.
        CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = CACHE_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1),
                       encoding="utf-8")
        tmp.replace(CACHE_FILE)
    except Exception:
        pass


def _write_cache_merged(data: dict) -> None:
    """Слияние поверх существующего кэша — НЕ затираем чужие ключи.

    С 12.2026 в update_check.json живут не только поля сравнения, но и
    настройки лечения ("heal"), события ("heal_events") и расписание
    update_scheduler ("schedule" с apply_time/apply_days/interval_min):
    update_info обязан обновлять СВОИ поля, не выпарывая соседние
    (updater_heal._write_cache/update_scheduler пишут тем же
    read-modify-write паттерном).
    """
    merged = _read_cache()
    merged.update(data)
    _write_cache(merged)


def autocheck_enabled() -> bool:
    """Стартовая фоновая проверка обновлений (подсказка в главном меню)."""
    return bool(_read_cache().get("autocheck", True))


def set_autocheck(enabled: bool) -> None:
    cache = _read_cache()
    cache["autocheck"] = bool(enabled)
    _write_cache(cache)



# ── Сравнение с origin ───────────────────────────────────────────────────────
def current_branch(repo: Path) -> Optional[str]:
    r = _git(["rev-parse", "--abbrev-ref", "HEAD"], repo)
    name = (r.stdout or "").strip()
    if r.returncode != 0 or name in ("", "HEAD", "detached"):
        return None
    return name


def _head(repo: Path, ref: str = "HEAD") -> Optional[str]:
    r = _git(["rev-parse", ref], repo)
    return (r.stdout or "").strip() if r.returncode == 0 else None


def _count_between(repo: Path, a: str, b: str) -> int:
    """Сколько коммитов в b нет в a (rev-list --count a..b)."""
    r = _git(["rev-list", "--count", f"{a}..{b}"], repo)
    try:
        return int((r.stdout or "0").strip() or 0)
    except ValueError:
        return 0


def _log_subjects(repo: Path, a: str, b: str, limit: int = 20) -> list:
    """Список (sha, subject) новых коммитов a..b — для показа юзеру."""
    r = _git(["log", "--format=%h%x09%s", f"{a}..{b}"], repo)
    out = []
    for line in (r.stdout or "").splitlines():
        if "\t" in line:
            sha, subject = line.split("\t", 1)
            out.append((sha, subject))
        elif line.strip():
            out.append(("", line.strip()))
    return out[:limit]


def upstream_branch(repo: Path, branch: str) -> Optional[str]:
    """Ветка на origin, которую трекает локальная ветка (branch.<B>.merge),
    либо None. Зачем: установки, развёрнутые со старыми именами веток,
    держат локальную ветку chimera-v5 с upstream origin/main — фетчить
    надо main, а не локальное имя (иначе «couldn't find remote ref»;
    кейс окт.2026 №11: пункт «Обновление Chimera» падал на ровном месте).
    Upstream, смотрящий в другой remote (github/gitlab-зеркала), не
    используется — апдейтер origin-центричен.
    """
    r = _git(["config", "--get", f"branch.{branch}.remote"], repo)
    if r.returncode != 0 or (r.stdout or "").strip() != "origin":
        return None
    r = _git(["config", "--get", f"branch.{branch}.merge"], repo)
    merge = (r.stdout or "").strip()
    if merge.startswith("refs/heads/"):
        merge = merge[len("refs/heads/"):]
    return merge or None


def remote_default_branch(repo: Path) -> Optional[str]:
    """Дефолтная ветка origin (ls-remote --symref: «ref: refs/heads/main»).
    Фолбэк-цель сравнения, когда ни upstream, ни локального имени ветки
    на origin нет. None — remote недоступен или HEAD не указывает на ветку.
    """
    r = _git(["ls-remote", "--symref", "origin", "HEAD"], repo,
             timeout=FETCH_TIMEOUT)
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "ref:" \
                and parts[1].startswith("refs/heads/"):
            return parts[1][len("refs/heads/"):]
    return None


def _fetch_err_is_missing_ref(err: str) -> bool:
    """Fetch упал из-за отсутствия ветки на remote — не сеть/не credentials.
    Именно такой случай заслуживает фолбэка на дефолтную ветку remote."""
    e = (err or "").lower()
    return "couldn't find remote ref" in e or "could not find remote branch" in e


def _fetch_origin_branch(repo: Path, branch: str) -> tuple:
    """Fetch с origin той ветки, которой соответствует локальная ветка.

    Порядок целей: (1) upstream локальной ветки (branch.<B>.merge → main),
    (2) имя локальной ветки, (3) при «ветки нет на origin» — дефолтная
    ветка remote (HEAD symref). Возвращает (CompletedProcess, имя ветки
    на origin); rc != 0 — все цели исчерпаны либо сеть (текст в stderr).
    """
    fetch_branch = upstream_branch(repo, branch) or branch
    r = _git_retry(["fetch", "--quiet", "origin", fetch_branch], repo,
                   timeout=FETCH_TIMEOUT)
    if r.returncode != 0 and _fetch_err_is_missing_ref(r.stderr or ""):
        default_branch = remote_default_branch(repo)
        if default_branch and default_branch != fetch_branch:
            r2 = _git_retry(["fetch", "--quiet", "origin", default_branch],
                            repo, timeout=FETCH_TIMEOUT)
            if r2.returncode == 0:
                return r2, default_branch
    return r, fetch_branch


def update_info(refresh: bool = False) -> dict:
    """Сравнение локальной установки с origin/<ветка-на-origin>.

    refresh=False → вернуть кэш, если он свежее CACHE_TTL (меню/подсказка).
    refresh=True  → сделать git fetch и обновить кэш (пункт U / фоновый тред).

    Возвращает dict:
      repo, branch, remote_branch, local, remote, behind, ahead,
      new_commits, fetched_at, error, fetch_err, cached
    """
    repo = find_repo_root()
    base = {"repo": str(repo) if repo else None, "branch": None,
            "remote_branch": None, "local": None, "remote": None,
            "behind": 0, "ahead": 0, "new_commits": [], "fetched_at": 0,
            "error": None, "fetch_err": None, "cached": True}
    if repo is None:
        base["error"] = "not-git"
        return base

    cache = _read_cache()
    now = int(time.time())
    fresh = (cache.get("repo") == str(repo)
             and now - int(cache.get("fetched_at", 0)) < CACHE_TTL)
    if not refresh and fresh:
        cache["cached"] = True
        return cache

    branch = current_branch(repo)
    base["branch"] = branch
    base["local"] = _head(repo)
    if branch is None:
        base["error"] = "detached-head"
        _write_cache_merged({**base, "fetched_at": now})
        return base

    fetch, fetch_branch = _fetch_origin_branch(repo, branch)
    if fetch.returncode != 0:
        base["error"] = "fetch-failed"
        base["fetch_err"] = ((fetch.stderr or "").strip()[:300] or None)
        _write_cache_merged({**base, "fetched_at": now})
        return base

    base["remote_branch"] = fetch_branch
    base["remote"] = _head(repo, f"origin/{fetch_branch}")
    if not base["remote"]:
        base["error"] = "no-remote-branch"
        _write_cache_merged({**base, "fetched_at": now})
        return base

    base["behind"] = _count_between(repo, "HEAD", f"origin/{fetch_branch}")
    base["ahead"]  = _count_between(repo, f"origin/{fetch_branch}", "HEAD")
    base["new_commits"] = (_log_subjects(repo, "HEAD", f"origin/{fetch_branch}")
                           if base["behind"] else [])
    base["fetched_at"] = now
    base["cached"] = False
    _write_cache_merged(base)
    return base


def _disk_head_cached(repo: Path) -> Optional[str]:
    """HEAD на диске (rev-parse), один subprocess за процесс.

    Главное меню зовёт update_hint_line() при каждой перерисовке — дёргать
    git на каждый кадр нельзя. Кэш инвалидируется в
    _remember_session_head() (старт TUI / завершение обновления).
    """
    global _disk_head, _disk_head_known
    if not _disk_head_known:
        _disk_head = _head(repo)
        _disk_head_known = True
    return _disk_head


def _sanitize_stale_cache(repo: Optional[Path]) -> None:
    """Локальная (без сети) зачистка фантомных данных кэша подсказки.

    Кэш живёт в /var/lib/xray-installer/update_check.json и ПЕРЕЖИВАЕТ
    удаление/переустановку /opt/chimera (живой кейс окт.2026 №14): без
    зачистки главное меню могло вечно показывать «Доступно обновление:
    1425 коммит(ов)» от установки, которой больше нет. Вызывается на старте
    TUI в ветках, где фоновая проверка выполняться не будет (не-git
    установка или выключенная пользователем проверка), — чтобы фантом не
    доживал до первого ручного пункта U. Локально валидно лишь совпадение
    repo+HEAD без ошибки последней проверки; настройку autocheck не трогаем.
    """
    try:
        cache = _read_cache()
    except Exception:
        return
    if not isinstance(cache, dict) or not cache:
        return
    phantom = bool(cache.get("behind") or cache.get("ahead")
                   or cache.get("new_commits") or cache.get("pending_restart"))
    if not phantom:
        return
    locally_valid = (repo is not None
                     and cache.get("repo") == str(repo)
                     and not cache.get("error")
                     and _session_head is not None
                     and cache.get("local") == _session_head)
    if locally_valid:
        return
    cache.update({"repo": str(repo) if repo else None,
                  "branch": None, "remote_branch": None,
                  "local": None, "remote": None,
                  "behind": 0, "ahead": 0, "new_commits": [],
                  "pending_restart": False, "error": None,
                  "fetched_at": 0})
    _write_cache(cache)


def update_hint_line() -> Optional[str]:
    """Одна строка-подсказка для главного меню. ЧИТАЕТ ТОЛЬКО КЭШ —
    никакой сети из отрисовки меню (меню перерисовывается постоянно).

    Кэш проходит локальную валидацию (живой кейс окт.2026 №14): файл живёт
    в /var/lib/xray-installer и переживает удаление/переустановку
    /opt/chimera, а до фикса показывался как есть — свежеустановленный TUI
    рапортовал «Доступно обновление: 1425 коммит(ов)» от прошлой установки.
    Показываем только совпадающее с текущей установкой: путь репо, HEAD на
    диске (один subprocess за процесс) и отсутствие ошибки последней
    проверки; за бортом — не-git установки (подсказка неактуальна вовсе).
    """
    try:
        cache = _read_cache()
    except Exception:
        return None
    if not isinstance(cache, dict):
        return None
    repo = find_repo_root()
    if repo is None:
        return None            # не-git установка (bootstrap-архив без .git)
    if cache.get("repo") != str(repo) or cache.get("error"):
        return None            # кэш другой установки / последняя проверка упала
    disk_head = _disk_head_cached(repo)
    if not disk_head or cache.get("local") != disk_head:
        return None            # HEAD на диске уже другой (переустановились)
    behind = int(cache.get("behind", 0) or 0)
    if behind > 0:
        return (f"{YELLOW}⬆️  Доступно обновление Chimera: {behind} коммит(ов)"
                f"{NC}  {DIM}(Раздел 1 → U){NC}")
    if cache.get("pending_restart") and _session_head \
            and disk_head != _session_head:
        return (f"{YELLOW}🌙  Код обновлён ночью — перезапустите TUI"
                f"{NC}  {DIM}(Раздел 1 → U → 1){NC}")
    # Лечение недавно падало — внимание владельца (диагноз в U → D)
    st = cache.get("heal_status")
    if st == "failed":
        try:
            ts = int(cache.get("heal_status_ts", 0) or 0)
        except (TypeError, ValueError):
            ts = 0
        if ts and int(time.time()) - ts < 24 * 3600:
            return (f"{YELLOW}🔧  git-апдейтер требует внимания — Раздел 1"
                    f" → U → D{NC}")
    return None


def _remember_session_head() -> None:
    global _session_head, _disk_head, _disk_head_known
    repo = find_repo_root()
    if repo:
        _session_head = _head(repo)
        # свежесчитанный HEAD актуален и как диск-HEAD (кэш подсказки)
        _disk_head, _disk_head_known = _session_head, True


def start_background_check() -> None:
    """Стартовая фоновая проверка (вызывается из main.py): daemon-тред
    делает один fetch за сессию. Периодические дневные проверки —
    отдельный cron /etc/cron.d/chimera-update-check (update_scheduler,
    Раздел 1 → U → S: тот же fetch+кэш + TG-предложение), тут только
    стартовый такт сессии. Ошибки глотаются целиком — подсказка
    обновлений никогда не должна мешать запуску TUI.

    Веткам без сети (не-git установка / выключенная пользователем проверка)
    refresh-а ждать неоткуда — чистим фантомные данные кэша локально
    (_sanitize_stale_cache, кейс №14), чтобы подсказка не показывала
    состояние прошлой установки."""
    _remember_session_head()
    repo = find_repo_root()
    if repo is None or not autocheck_enabled():
        _sanitize_stale_cache(repo)
        return

    def _worker() -> None:
        try:
            update_info(refresh=True)
        except Exception:
            pass

    try:
        t = threading.Thread(target=_worker, daemon=True, name="chimera-update-check")
        t.start()
    except Exception:
        pass


# ── Пред-чеки ────────────────────────────────────────────────────────────────
def tree_state(repo: Path) -> dict:
    """Состояние рабочего дерева (git status --porcelain).

    Разделяет правки tracked-файлов и untracked-файлы: untracked НЕ
    блокируют pull --ff-only (git сам откажется, если входящий коммит
    перезаписывает untracked-файл — тогда это станет ошибкой pull с
    понятным сообщением). Поэтому «dirty» = только tracked-правки;
    stash/discard-диалог показываем лишь для них.
    """
    r = _git(["status", "--porcelain"], repo)
    entries = [l for l in (r.stdout or "").splitlines() if l.strip()]
    untracked = [l for l in entries if l.startswith("??")]
    tracked   = [l for l in entries if not l.startswith("??")]
    return {"dirty": bool(tracked), "entries": tracked,
            "untracked": untracked}


def plan_update(info: dict, tree: dict) -> str:
    """Чистая логика: можно ли тянуть. Возвращает вердикт (тестируемый):
    ok / up-to-date / dirty / ahead / detached / no-remote / fetch-failed /
    not-git.
    """
    if info.get("error") == "not-git":
        return "not-git"
    if info.get("error") == "detached-head":
        return "detached"
    if info.get("error"):
        return "no-remote"   # fetch-failed / no-remote-branch / прочее
    behind = int(info.get("behind", 0) or 0)
    ahead = int(info.get("ahead", 0) or 0)
    if ahead > 0:
        return "ahead"
    if behind == 0:
        return "up-to-date"
    if tree.get("dirty"):
        return "dirty"
    return "ok"


# ── Интерактивное обновление ─────────────────────────────────────────────────
def do_update_interactive() -> None:
    """Проверить и обновить сейчас (Раздел 1 → U → 1)."""
    repo = find_repo_root()
    os.system("clear")
    _box_top("⬆️  ОБНОВЛЕНИЕ CHIMERA")
    _box_row()

    if repo is None:
        _box_row(f"  {RED}Установка без git (архив/bootstrap без .git){NC}")
        _box_row(f"  Обновление из TUI недоступно — используйте bootstrap.sh:")
        _box_row(f"  {CYAN}README → «Быстрый старт»: блок безопасной установки{NC}")
        _box_row(f"  {DIM}(проверка подписи Ed25519 перед запуском — docs/faq/BOOTSTRAP_SECURITY.md){NC}")
        _box_bottom()
        _pause()
        return

    _box_row(f"  Установка: {CYAN}{repo}{NC}")
    info = update_info(refresh=True)
    _box_row(f"  Версия:    {CYAN}v{_current_version()}{NC}"
             f"  {DIM}@ {(info.get('local') or '?')[:9]}{NC}")

    if info.get("error") == "detached-head":
        _box_warn("git в состоянии detached HEAD — обновление только вручную.")
        _box_bottom()
        _pause()
        return
    if info.get("error") == "fetch-failed":
        _box_warn("git fetch не удался, текст ошибки git:")
        err_text = (info.get("fetch_err") or "").strip()
        if err_text:
            for line in err_text.splitlines()[:3]:
                _box_row(f"  {DIM}{line.strip()[:90]}{NC}")
        else:
            _box_row(f"  {DIM}(текст ошибки недоступен){NC}")
        _box_warn("сеть/CF/credentials → повторите позже; вручную проверить:")
        _box_row(f"  {CYAN}git -C {repo} fetch origin{NC}")
        _box_bottom()
        _pause()
        return
    if info.get("error"):
        _box_warn(f"Не удалось сравнить с origin: {info.get('error')}")
        _box_bottom()
        _pause()
        return

    branch = info.get("branch")
    remote_branch = info.get("remote_branch") or branch
    behind, ahead = int(info.get("behind", 0)), int(info.get("ahead", 0))
    if remote_branch != branch:
        _box_row(f"  Ветка:     {CYAN}{branch}{NC}  {DIM}→ origin/{remote_branch}{NC}")
    else:
        _box_row(f"  Ветка:     {CYAN}{branch}{NC}  {DIM}(origin){NC}")

    # ── Режим автолечения: нестандартные git-состояния не отказ, а план ──────
    heal_on = False
    try:
        from chimera.modules.updater_heal import (
            get_config as _heal_cfg, heal_and_update as _heal_run,
            render_report as _heal_render,
        )
        heal_on = _heal_cfg().get("mode", "off") != "off"
    except Exception:
        heal_on = False

    if heal_on:
        tree = tree_state(repo)
        odd = (info.get("error") or ahead > 0 or tree["dirty"])
        if odd:
            _box_sep()
            if info.get("error") == "detached-head":
                _box_warn("git в состоянии detached HEAD.")
            elif info.get("error") == "fetch-failed":
                _box_warn("git fetch не удался (сеть/credentials):")
                for line in ((info.get("fetch_err") or "").strip().splitlines())[:2]:
                    _box_row(f"  {DIM}{line.strip()[:90]}{NC}")
            elif info.get("error"):
                _box_warn(f"Не удалось сравнить с origin: {info.get('error')}")
            elif ahead > 0 and behind > 0:
                _box_warn(f"Ветки дивергентны: {behind} новых на origin, "
                          f"{ahead} локальных.")
            elif ahead > 0:
                _box_warn(f"Локальная ветка опережает origin/{remote_branch} "
                          f"на {ahead} коммит(ов).")
            elif tree["dirty"]:
                _box_warn(f"Грязное дерево: {len(tree['entries'])} tracked-файл(ов) с правками.")
            _box_info("Автолечение включено: все шаги — с бэкапами "
                      "(ветка-бэкап / stash / карантин / rescue-tar).")
            if not _upd_confirm("Вылечить git-состояние и обновить автоматически"):
                _box_dim("Отмена — ничего не изменено. Диагноз без лечения: U → D")
                _box_bottom()
                _pause()
                return
        elif behind == 0:
            _box_ok(f"У вас последняя версия (v{_current_version()}, {info.get('local')[:9]}).")
            _box_bottom()
            _pause()
            return
        else:
            # ── Позади origin: показываем что приедет ────────────────────────
            _box_sep()
            _box_row(f"  {GREEN}Доступно обновление: {behind} коммит(ов){NC}")
            _box_row()
            commits = info.get("new_commits") or []
            for sha, subject in commits[:15]:
                subj = subject[:58] + ("…" if len(subject) > 58 else "")
                _box_row(f"  {DIM}{(sha or '')[:9]:<9}{NC}  {subj}")
            if len(commits) > 15:
                _box_row(f"  {DIM}… и ещё {len(commits) - 15}{NC}")
            if not commits:
                _box_row(f"  {DIM}(список недоступен){NC}")
            _box_bottom()
            print()
            remote_short = (info.get("remote") or "?")[:9]
            if not _upd_confirm(f"Обновиться до {remote_short}"):
                return

        old_version = _current_version()
        R = _heal_run(repo, unattended=False, ask=_heal_ask)
        os.system("clear")
        print()
        _heal_render(R)
        new_head = R.get("new_head") or _head(repo) or "?"
        new_version = _current_version()
        if R.get("updated"):
            print()
            _box_top("РЕЗУЛЬТАТ ОБНОВЛЕНИЯ")
            _box_ok(f"Обновлено: {old_version} → {new_version}  @{new_head[:9]}")
            if old_version != new_version:
                _box_info(f"Версия проекта изменилась: v{old_version} → v{new_version}")
            else:
                _box_dim("Версия проекта не изменилась (правки без релиза)")
            _box_bottom()
        _remember_session_head()
        # TG-отчёт и для ручного пути (кейс 05.12.2026: авто сообщало,
        # ручное — молчало; событие то же, пометка источника «вручную»).
        # Ошибки глотаются — TUI важнее уведома.
        if R.get("updated"):
            try:
                from chimera.modules.update_scheduler import notify_applied
                notify_applied(str(R.get("old_head") or "?"),
                               str(R.get("new_head") or "?"),
                               int(R.get("behind", 0) or 0), "manual")
            except Exception:
                pass
        update_info(refresh=True)
        _pause()

        # ── Предложение перезапустить TUI ────────────────────────────────────
        if R.get("updated") and _upd_confirm("Перезапустить TUI сейчас (подхватит новый код)"):
            _restart_tui(repo)
        return

    # ── mode=off: прежний ручной путь (ff-only + отказы) ─────────────────────
    if info.get("error") == "detached-head":
        _box_warn("git в состоянии detached HEAD — обновление только вручную.")
        _box_bottom()
        _pause()
        return
    if info.get("error"):
        _box_warn(f"Не удалось сравнить с origin: {info.get('error')}")
        _box_bottom()
        _pause()
        return

    if ahead > 0:
        _box_warn(f"Локальная ветка опережает origin/{remote_branch} на {ahead} коммит(ов) —")
        _box_warn("автообновление отключено (политика ff-only). Разберитесь")
        _box_warn(f"вручную: git log --oneline origin/{remote_branch}..HEAD")
        if behind > 0:
            _box_warn("Ветка дивергентна (есть и локальные, и новые удалённые")
            _box_warn("коммиты) — обычно это след force-push/перезаписи истории")
            _box_warn("origin. Самое простое — переустановка свежим bootstrap.sh")
            _box_warn("(README → «CHIMERA SECURE INSTALL»); если локальные правки")
            _box_warn(f"не нужны: git reset --hard origin/{remote_branch}")
            _box_info("Или включите автолечение: Раздел 1 → U → H (mode=full)")
        _box_bottom()
        _pause()
        return

    if behind == 0:
        _box_ok(f"У вас последняя версия (v{_current_version()}, {info.get('local')[:9]}).")
        _box_bottom()
        _pause()
        return

    # ── Позади origin: показываем что приедет ────────────────────────────────
    _box_sep()
    _box_row(f"  {GREEN}Доступно обновление: {behind} коммит(ов){NC}")
    _box_row()
    commits = info.get("new_commits") or []
    for sha, subject in commits[:15]:
        subj = subject[:58] + ("…" if len(subject) > 58 else "")
        _box_row(f"  {DIM}{(sha or '')[:9]:<9}{NC}  {subj}")
    if len(commits) > 15:
        _box_row(f"  {DIM}… и ещё {len(commits) - 15}{NC}")
    if not commits:
        _box_row(f"  {DIM}(список недоступен){NC}")
    _box_bottom()
    print()

    remote_short = (info.get("remote") or "?")[:9]
    if not _upd_confirm(f"Обновиться до {remote_short}"):
        return

    # ── Грязное дерево: stash / discard / отмена ─────────────────────────────
    choice = "a"          # тянется в ветку обработки pull-ошибки ниже
    tree = tree_state(repo)
    if tree.get("untracked"):
        _info(f"untracked-файлы не трогаю ({len(tree['untracked'])} шт.) — "
              f"pull либо не заденет их, либо откажется с понятной ошибкой")
    if tree["dirty"]:
        print()
        _box_top("НЕЗАКОММИЧЕННЫЕ ПРАВКИ TRACKED-ФАЙЛОВ")
        _box_desc("git pull --ff-only не пойдёт поверх грязного дерева. "
                  "Спрячьте правки в stash (рекомендуется) или отбросьте их.")
        for e in tree["entries"][:10]:
            _box_row(f"  {YELLOW}{e[:88]}{NC}")
        if len(tree["entries"]) > 10:
            _box_row(f"  {DIM}… и ещё {len(tree['entries']) - 10}{NC}")
        _box_item("S", "спрятать в stash → обновить → вернуть (рекомендуется)")
        _box_item("D", "отбросить правки tracked-файлов и обновить")
        _box_item("A", "отмена (по умолчанию)")
        _box_bottom()
        choice = _box_ask("Выбор [a]").strip().lower() or "a"
        if choice == "s":
            r = _git(["stash", "push", "-m", "chimera-update-auto"], repo)
            if r.returncode != 0:
                _err("git stash не удался — обновление отменено.")
                _pause()
                return
        elif choice == "d":
            r = _git(["checkout", "--", "."], repo)
            if r.returncode != 0:
                _err("git checkout -- . не удался — обновление отменено.")
                _pause()
                return
        else:
            _info("Отмена — ничего не изменено.")
            return

    # ── Тянем ────────────────────────────────────────────────────────────────
    old_version = _current_version()
    print()
    _info(f"git pull --ff-only origin {remote_branch} …")
    pull = _git_retry(["pull", "--ff-only", "--quiet", "origin", remote_branch],
                      repo, timeout=FETCH_TIMEOUT)
    if pull.returncode != 0:
        print()
        _box_top("ОШИБКА ОБНОВЛЕНИЯ")
        _box_warn("git pull --ff-only не удался (divergent?):")
        _box_row(f"  {YELLOW}{(pull.stderr or pull.stdout or '').strip()[:88]}{NC}")
        _box_info("Установка НЕ изменена. Разберитесь вручную:")
        _box_row(f"  {CYAN}git -C {repo} status && git -C {repo} pull --ff-only{NC}")
        _box_info("Или включите автолечение: Раздел 1 → U → H (mode=full)")
        _box_bottom()
        if tree["dirty"] and choice == "s":  # вернуть stash при неудаче
            _git(["stash", "pop"], repo)
        _pause()
        return

    # stash pop после успешного pull
    if tree["dirty"] and choice == "s":
        pop = _git(["stash", "pop"], repo)
        if pop.returncode != 0:
            _warn("git stash pop дал конфликт — правки сохранены в stash:")
            _warn("    git -C %s stash list && git -C %s stash pop" % (repo, repo))
            print()

    new_head = _head(repo) or "?"
    new_version = _current_version()
    update_info(refresh=True)  # обновить кэш: теперь behind=0
    print()
    _box_top("РЕЗУЛЬТАТ ОБНОВЛЕНИЯ")
    _box_ok(f"Обновлено: {old_version} → {new_version}  @{new_head[:9]}")
    if old_version != new_version:
        _box_info(f"Версия проекта изменилась: v{old_version} → v{new_version}")
    else:
        _box_dim("Версия проекта не изменилась (правки без релиза)")
    _box_bottom()
    _remember_session_head()
    # TG-отчёт и для ручного пути (кейс 05.12.2026: авто сообщало,
    # ручное — молчало; событие то же, пометка источника «вручную»).
    # Ошибки глотаются — TUI важнее уведома.
    try:
        from chimera.modules.update_scheduler import notify_applied
        notify_applied(str(info.get("local") or "?"), new_head, behind,
                       "manual")
    except Exception:
        pass
    _pause()

    # ── Предложение перезапустить TUI ────────────────────────────────────────
    if _upd_confirm("Перезапустить TUI сейчас (подхватит новый код)"):
        _restart_tui(repo)


def _heal_ask(title: str, question: str, default_yes: bool = False) -> bool:
    """Подтверждение шага лечения в интерактиве (mode=ask).

    EOF/Ctrl+C = НЕТ (канон _upd_confirm: действия с последствиями под
    пайпом обязаны отменяться, а не срабатывать по умолчанию).
    """
    try:
        ans = input(f"{YELLOW}{title}{NC}\n  {question}\n  {CYAN}[y/N]:{NC} "
                    ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans in ("y", "yes", "д", "да")


def _restart_tui(repo: Path) -> None:
    """Перезапуск текущего процесса на новом коде (os.execv)."""
    entry = repo / "main.py"
    if not entry.exists():
        entry = repo / "chimera" / "main.py"
    if not entry.exists():
        _warn(f"Точка входа не найдена — перезапустите вручную: python3 {repo}/main.py")
        time.sleep(2)
        return
    print(f"  {CYAN}Перезапуск: {sys.executable} {entry}{NC}")
    time.sleep(1)
    os.execv(sys.executable, [sys.executable, str(entry)])


# ── Ночное автообновление (cron) ─────────────────────────────────────────────
CRON_SCHEDULE = "30 4 * * *"   # канон; пользовательское — update_scheduler


def cron_enabled() -> bool:
    return CRON_FILE.exists()


def manage_cron(enable: bool) -> bool:
    """Установка/снятие автообновления (паттерн warp._manage_cron).

    Расписание (время/дни) — из настроек update_scheduler (ключ
    "schedule" общего кэша; кейс «обновление в 5 утра каждый день»,
    фичареквест 05.12.2026): делегируем туда, при недоступности модуля —
    канонический 30 4 * * * (старые установки без расписания).
    """
    try:
        from chimera.modules.update_scheduler import manage_apply_cron
        return manage_apply_cron(enable)
    except ImportError:
        pass
    try:
        if not enable:
            CRON_FILE.unlink(missing_ok=True)
            return True
        content = (f"{CRON_SCHEDULE} root {sys.executable} {MODULE_PATH} --cron"
                   f" >/dev/null 2>&1\n")
        CRON_FILE.write_text(content, encoding="utf-8")
        CRON_FILE.chmod(0o644)
        return True
    except Exception:
        return False


def _log_cron(line: str) -> None:
    try:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(f"{stamp} {line}\n")
    except Exception:
        pass


def _sched_notify(fn_name: str, *args) -> None:
    """Ленивый вызов update_scheduler.<fn_name>(*args) для TG-уведомов
    cron_tick. Ошибки глотаются — отчёт не должен ломать cron (канон
    прежнего блока chimera_update_applied); моки тестов подхватываются
    через getattr на модуле в момент вызова."""
    try:
        from chimera.modules import update_scheduler as _us
        getattr(_us, fn_name)(*args)
    except Exception:
        pass


def cron_tick() -> int:
    """Точка входа --cron: ночное обновление с автолечением.

    Чистый путь — прежние условия (git-установка, не detached, дерево
    чистое, behind>0, ahead=0 → ff-only). Любое «нестандартное»
    состояние (дивергенция/грязное/detached/зависший merge/lock/битые
    объекты) лечится updater_heal.heal_and_update по настроенным
    стратегиям (default: полный автопилот с бэкапами, «кожаный не
    вмешивается»). Ничего не перезапускает — TUI доедет на старом коде
    и покажет подсказку. Возвращает 0 — ок/нечего делать, 1 — не смогли.

    TG-статус каждого запуска (кейс 05.12.2026 «автоапдейтер сработал —
    а уведа нет»): updated → ✅ applied; up-to-date/healed-only → 🌙 noop
    (выкл по умолчанию — N нод × каждую ночь = шум); skipped и любые
    ошибки (включая недоступность updater_heal) → ⚠️ failure — молчание
    ночного cron'а больше не двусмысленно (сломан ≠ нечего применять).
    """
    repo = find_repo_root()
    if repo is None:
        _log_cron("SKIP: не git-установка")
        return 0
    try:
        from chimera.modules.updater_heal import heal_and_update
    except ImportError as e:
        _log_cron(f"ERROR: updater_heal недоступен ({e}) — обновление отменено")
        _sched_notify("notify_failure", f"модуль автолечения недоступен: {e}")
        return 1
    rep = heal_and_update(repo, unattended=True)
    for a in rep.get("actions", []):
        _log_cron(f"{a.get('level', '?')}:{a.get('code', '?')}: "
                  f"{a.get('text', '')[:180]}")
    result = rep.get("result", "failed")
    if result == "updated":
        # TG-отчёт «обновление применено» (событие chimera_update_applied;
        # выключается настройкой update_scheduler.schedule.notify_applied
        # или в меню TG). РОВНО три позиционных аргумента — контракт
        # тестовых моков (source="auto" — дефолт внутри notify_applied).
        _sched_notify("notify_applied",
                      rep.get("old_head") or "?",
                      rep.get("new_head") or "?",
                      int(rep.get("behind", 0) or 0))
        return 0
    if result in ("up-to-date", "healed-only"):
        _log_cron(f"OK: {result}")
        note = ("обновлений нет — код уже свежий" if result == "up-to-date"
                else "git-состояние вылечено, обновлений не было")
        _sched_notify("notify_noop", note)
        return 0
    if result == "skipped":
        _log_cron(f"SKIP: {rep.get('error', 'skipped')}")
        _sched_notify("notify_failure",
                      f"пропущено: {rep.get('error', 'skipped')}")
        return 0
    _log_cron(f"ERROR: {result}: {rep.get('error', '?')}")
    _sched_notify("notify_failure",
                  f"{result}: {rep.get('error', '?')}")
    return 1


def check_tick() -> int:
    """Точка входа --check (периодическая проверка, без применения).

    Делегируется update_scheduler.check_tick (fetch + кэш + TG-предложение
    «скачать свежий код» с анти-спамом волн; расписание и настройки —
    Раздел 1 → U → S): updater.py остаётся единой cron-точкой входа,
    вся логика проверок — в одном модуле.
    """
    try:
        from chimera.modules.update_scheduler import check_tick as _us_check
        return _us_check()
    except ImportError:
        _log_cron("CHECK SKIP: update_scheduler недоступен")
        return 0


# ── Меню (Раздел 1 → U) ──────────────────────────────────────────────────────
def do_manage_update() -> None:
    """Подменю управления обновлением Chimera."""
    while True:
        os.system("clear")
        print()
        cron_on = cron_enabled()
        auto_on = autocheck_enabled()
        repo = find_repo_root()
        # Расписание и статус дневных проверок — из update_scheduler
        # (лениво: меню живёт и без него — старые установки/архив).
        sched_txt, check_on, check_txt = "04:30 ежедневно", False, "—"
        try:
            from chimera.modules import update_scheduler as _us
            sched_txt = _us.schedule_summary().replace(" (ff-only)", "")
            check_on = _us.check_cron_enabled()
            check_txt = _us.check_summary()
        except Exception:
            pass
        # Режим автолечения — из updater_heal (лениво, тот же канон)
        try:
            from chimera.modules.updater_heal import get_config as _hc
            heal_mode = _hc().get("mode", "off")
        except Exception:
            heal_mode = "off"
        _box_top("⬆️  ОБНОВЛЕНИЕ CHIMERA (git)")
        _box_row()
        _box_row(f"  Установка: {CYAN}{repo if repo else 'без git (архив)'}{NC}")
        _box_row(f"  Версия:    {CYAN}v{_current_version()}{NC}")
        _box_row()
        _box_row(f"  🌙 Авто-применение: {sched_txt} — "
                 f"{(GREEN + 'вкл' + NC) if cron_on else (DIM + 'выкл' + NC)}"
                 f"  {DIM}ff-only + автолечение, лог {LOG_FILE}{NC}")
        _box_row(f"  🔍 Дневные проверки ({check_txt}): "
                 f"{(GREEN + 'вкл' + NC) if check_on else (DIM + 'выкл' + NC)}"
                 f"  {DIM}fetch без pull + TG-предложение{NC}")
        _box_row(f"  Фоновая проверка при старте TUI: "
                 f"{(GREEN + 'вкл' + NC) if auto_on else (DIM + 'выкл' + NC)}"
                 f"  {DIM}строка-подсказка в главном меню{NC}")
        _box_row(f"  🔧 Автолечение git: "
                 f"{(GREEN + heal_mode + NC) if heal_mode != 'off' else (DIM + 'выкл' + NC)}"
                 f"  {DIM}дивергенция/дерево/detached/… — сами, с бэкапами{NC}")
        _box_row()
        _box_sep()
        _box_item("1", "🔍  Проверить и обновить сейчас (ff-only + автолечение)")
        _box_item("2", f"🌙  Авто-применение по расписанию: "
                       f"{'выключить' if cron_on else 'включить'}")
        _box_item("3", f"👁  Фоновая проверка при старте: "
                       f"{'выключить' if auto_on else 'включить'}")
        _box_item("S", "🗓️  Расписание: время, дни, интервал проверок, уведомления")
        _box_item("H", "🔧  Автолечение: настройки (стратегии, бэкапы, уведомления)")
        _box_item("D", "🩺  Git-доктор: диагноз без изменений")
        _box_item("R", "🔧  Починить git сейчас (без обновления кода)")
        _box_item("L", "📜  Показать лог автообновлений")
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
            try:
                do_update_interactive()
            except KeyboardInterrupt:
                print()
        elif ch == "2":
            if cron_enabled():
                if _upd_confirm("Выключить авто-применение обновлений"):
                    _ok("выключено") if manage_cron(False) else \
                        _err("не удалось снять cron-файл")
            else:
                if _upd_confirm(f"Включить авто-применение ({sched_txt}, "
                                f"ff-only + автолечение)"):
                    _ok(f"включено: {sched_txt} → {LOG_FILE}") if \
                        manage_cron(True) else _err("не удалось записать cron-файл")
            _pause()
        elif ch == "3":
            set_autocheck(not autocheck_enabled())
            _info(f"фоновая проверка: {'вкл' if autocheck_enabled() else 'выкл'}")
            _pause()
        elif ch == "s":
            try:
                from chimera.modules.update_scheduler import do_manage_schedule
                do_manage_schedule()
            except ImportError:
                _warn("модуль расписания не найден (старая установка?)")
                time.sleep(2)
            except KeyboardInterrupt:
                print()
        elif ch == "h":
            try:
                from chimera.modules.updater_heal import settings_menu
                settings_menu()
            except ImportError as e:
                _err(f"модуль автолечения недоступен: {e}")
                _pause()
        elif ch == "d":
            _do_doctor()
        elif ch == "r":
            _do_heal_only()
        elif ch == "l":
            print()
            _box_top("ЛОГ АВТООБНОВЛЕНИЙ")
            if LOG_FILE.exists():
                _box_row(f"  {DIM}— последние 30 записей —{NC}")
                lines = LOG_FILE.read_text(encoding="utf-8",
                                           errors="replace").splitlines()
                for line in lines[-30:]:
                    _box_row(f"  {DIM}{line[:92]}{NC}")
            else:
                _box_info("лог пуст — автообновления ещё не было")
            _box_bottom()
            _pause()
        else:
            _warn("Неверный выбор.")
            time.sleep(1)


def _do_doctor() -> None:
    """D: git-доктор — диагностика без изменений (канон updater_heal)."""
    repo = find_repo_root()
    os.system("clear")
    print()
    try:
        from chimera.modules.updater_heal import doctor_lines, diagnose
    except ImportError as e:
        _box_top("🩺  GIT-ДОКТОР")
        _box_warn(f"модуль автолечения недоступен: {e}")
        _box_bottom()
        _pause()
        return
    _box_top("🩺  GIT-ДОКТОР (без изменений)")
    if repo is None:
        _box_row(f"  {RED}не git-установка (нет .git){NC}")
    else:
        d = diagnose(repo)
        _box_row(f"  Репозиторий: {CYAN}{repo}{NC}")
        _box_row(f"  Ветка: {CYAN}{d['branch'] or 'detached'}{NC}"
                 f"  {DIM}@ {(d['head'] or '?')[:9]}{NC}"
                 f"  {DIM}upstream: {d['upstream'] or '—'}{NC}")
        _box_row(f"  Свободно на диске: {d['disk_free_mb']} МБ")
        _box_sep()
        lines = doctor_lines(repo)
        if not lines:
            _box_ok("git-состояние здорово — лечить нечего")
        else:
            for line in lines:
                for sub in line.split("\n"):
                    _box_row(f"  {sub}")
    _box_bottom()
    _pause()


def _do_heal_only() -> None:
    """R: починить git без обновления (санитизация + выравнивание)."""
    repo = find_repo_root()
    os.system("clear")
    print()
    try:
        from chimera.modules.updater_heal import heal_and_update, render_report
    except ImportError as e:
        _box_top("🔧  ПОЧИНКА GIT")
        _box_warn(f"модуль автолечения недоступен: {e}")
        _box_bottom()
        _pause()
        return
    if repo is None:
        _box_top("🔧  ПОЧИНКА GIT")
        _box_row(f"  {RED}не git-установка (нет .git){NC}")
        _box_bottom()
        _pause()
        return
    if not _upd_confirm("Починить git-состояние сейчас (без обновления кода)"):
        return
    R = heal_and_update(repo, unattended=False, ask=_heal_ask, apply=False)
    os.system("clear")
    print()
    render_report(R)
    _remember_session_head()
    _pause()


# ═════════════════════════════════════════════════════════════════════════════
#  АВТОНОМНЫЙ ЗАПУСК (cron: --cron/--check; диагностика: --status/--doctor;
#  лечение/обновление руками/скриптами: --heal; без аргументов — меню)
# ═════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    if "--cron" in sys.argv:
        sys.exit(cron_tick())
    if "--check" in sys.argv:
        sys.exit(check_tick())
    if "--doctor" in sys.argv:
        repo = find_repo_root()
        from chimera.modules.updater_heal import doctor_lines, diagnose
        if repo is None:
            print("не git-установка (нет .git)")
            sys.exit(0)
        d = diagnose(repo)
        print(f"repo: {repo}")
        print(f"branch: {d['branch'] or 'detached'} @ {(d['head'] or '?')[:9]}")
        for line in doctor_lines(repo):
            print(line)
        sys.exit(0 if not d["problems"] else 1)
    if "--heal" in sys.argv:
        repo = find_repo_root()
        if repo is None:
            print("не git-установка — лечить нечего")
            sys.exit(0)
        from chimera.modules.updater_heal import heal_and_update, render_report
        R = heal_and_update(repo, unattended="--ask" not in sys.argv)
        render_report(R)
        sys.exit(0 if R.get("ok") else 1)
    if "--status" in sys.argv:
        info = update_info(refresh=False)
        print(json.dumps(info, ensure_ascii=False, indent=1))
        sys.exit(0)
    # без аргументов — интерактивное меню (для отладки)
    do_manage_update()
