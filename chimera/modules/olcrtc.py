"""
chimera/modules/olcrtc.py
───────────────────────────────────────────────────────────────────────────────
olcRTC — туннель TCP-over-WebRTC, маскирующий трафик под видеозвонок
в разрешённых «белым списком» сервисах.

v2.0 — слияние функций трёх репо (Wave 7):

  • CORE — ghostlane-project/olcrtc (ветка proofkit, v0.15.x): тот же
    живой форк, из которого собирает olcRTC-sidecar панель lucx-ui.
    Провайдеры: WB Stream, Jitsi, Телемост, SaluteJazz (Сбер),
    VK Calls, МТС Линк (+ max/none — только CLI, панель их не
    принимает). Wire-формат OLC2 + OLVC v5.
  • ПАНЕЛЬ — AlexeyLCP/lucx-ui (GPL-3.0 + PolyForm-NC поверх;
    см. лицензию перед коммерческим использованием): живой форк
    3x-ui с нативным протоколом-инбаундом «olcrtc». Панель сама
    супервизит olcrtc-сайдкары (бинарник бандлится из того же форка
    в /usr/local/x-ui/bin/olcrtc-linux-<arch>), сама отдаёт
    подписки с olcrtc://-ссылками, квоты и трафик-статистику.
    Заменяет мёртвый BigDaddy3334/olcrtc-manager-panel (заморожен
    14.06.2026) один-к-одному: supervisor + sub-сервер + веб-UI.
  • КОНТРАКТЫ КЛИЕНТОВ — из ghostlane (Kotlin MP клиент) и доков
    форка: URI v1 (olcrtc://<Provider>?<Transport><payload>@<Room>#<Key>$<MIMO>)
    и подписки sub v1 (#name/#update/#refresh + olcrtc:// строки +
    per-server ##used/##available/##ip) — Химера генерирует оба.

Архитектура:
  • Химера = оркестратор: ставит core + панель, управляет туннелями
    (olcrtc-инбаундами) и клиентами через REST API панели
    (Bearer-токен, /panel/api/*).
  • Одна location = один olcrtc-инбаунд = одна комната = один
    сайдкар-процесс olcrtc (менеджер панели сам его гарантирует).

Структура на диске:
  /usr/local/bin/olcrtc                        — core (собран из форка)
  /usr/local/x-ui/                             — панель lucx-ui
  /usr/local/x-ui/bin/olcrtc-linux-<arch>      — sidecar-core панели (из того же форка)
  /etc/x-ui/install-result.env                 — креды/порт/токен установки (mode 600)
  /etc/x-ui/x-ui.db                            — БД панели (sqlite)
  /var/lib/xray-installer/olcrtc.json          — состояние модуля
  /var/lib/olcrtc/sub/<sub_id>.txt             — экспорт подписки sub v1

Легаси (до миграции, живёт пока не мигрировано):
  /etc/olcrtc-manager/                          — старый BigDaddy-manager
  /etc/systemd/system/olcrtc-manager.service

Точка входа из _core.py:
    from chimera.modules.olcrtc import do_olcrtc_menu
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

# ── Цвета/лог/боксы — общие хелперы Химеры ───────────────────────────────────
def _detect_colors() -> dict:
    _light = os.environ.get("VLESS_THEME", "").lower() == "light"
    if sys.stdout.isatty():
        if _light:
            return dict(
                RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[0;33m',
                CYAN='\033[0;34m', BLUE='\033[0;35m', BOLD='\033[1m',
                DIM='\033[2m', WHITE='\033[0;30m', NC='\033[0m',
            )
        return dict(
            RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[1;33m',
            CYAN='\033[0;36m', BLUE='\033[0;34m', BOLD='\033[1m',
            DIM='\033[2m', WHITE='\033[1;37m', NC='\033[0m',
        )
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BLUE', 'BOLD', 'DIM', 'WHITE', 'NC')}


_C = _detect_colors()
RED    = _C['RED']
GREEN  = _C['GREEN']
YELLOW = _C['YELLOW']
CYAN   = _C['CYAN']
BLUE   = _C['BLUE']
BOLD   = _C['BOLD']
DIM    = _C['DIM']
WHITE  = _C['WHITE']
NC     = _C['NC']

# ── Логирование ────────────────────────────────────────────────────────────────
_LOG_FILE = Path("/var/log/chimera.log")


def _log(level: str, msg: str) -> None:
    try:
        _LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with _LOG_FILE.open("a") as f:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            clean = re.sub(r'\033\[[0-9;]*m', '', msg)
            f.write(f"[{ts}] [OLCRTC] [{level}] {clean}\n")
    except Exception:
        pass


def _info(msg: str)    -> None: print(f"{CYAN}[INFO]{NC}  {msg}");  _log("INFO",    msg)
def _success(msg: str) -> None: print(f"{GREEN}[OK]{NC}    {msg}"); _log("SUCCESS", msg)
def _warn(msg: str)    -> None: print(f"{YELLOW}[WARN]{NC}  {msg}"); _log("WARN",    msg)
def _error(msg: str)   -> None: print(f"{RED}[ERROR]{NC} {msg}");   _log("ERROR",   msg)


def _run(cmd: list, capture: bool = False, check: bool = False,
         quiet: bool = False, timeout: int | None = None,
         env: dict | None = None, cwd: str | None = None,
         input_text: str | None = None) -> subprocess.CompletedProcess:
    kw: dict = {"check": check}
    if capture:
        kw.update(capture_output=True, text=True, encoding="utf-8", errors="replace")
    elif quiet:
        kw.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if timeout:
        kw["timeout"] = timeout
    if env:
        kw["env"] = env
    if cwd:
        kw["cwd"] = cwd
    if input_text is not None:
        kw["input"] = input_text
    try:
        return subprocess.run(cmd, **kw)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="timeout")
    except Exception as e:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=str(e))


from chimera.modules.box_renderer import (
    _box_top, _box_bottom, _box_sep, _box_row, _box_item, _box_back,
)

# =============================================================================
#  КОНСТАНТЫ
# =============================================================================
# CORE: живой форк (бывш. апстрим openlibrecommunity/olcrtc архивирован).
OLCRTC_REPO   = "https://github.com/ghostlane-project/olcrtc"
OLCRTC_BRANCH = "proofkit"      # v0.15.x, OLC2/OLVC v5

# ПАНЕЛЬ: lucx-ui (форк 3x-ui, протокол-инбаунд «olcrtc»).
LUCX_REPO      = "AlexeyLCP/lucx-ui"
LUCX_BRANCH    = "main"
_LUCX_SC_DIST  = "https://codeload.sourcecraft.tech/alexeylcp/lucx-ui/tarball/refs/heads/dist"

# install.sh панели: прямой GitHub raw + зеркала (как у geo_mirrors.py).
LUCX_INSTALL_SH_URLS = [
    f"https://raw.githubusercontent.com/{LUCX_REPO}/{LUCX_BRANCH}/install.sh",
    f"https://gh-proxy.com/https://raw.githubusercontent.com/{LUCX_REPO}/{LUCX_BRANCH}/install.sh",
    f"https://gh.llkk.cc/https://raw.githubusercontent.com/{LUCX_REPO}/{LUCX_BRANCH}/install.sh",
    f"https://ghps.cc/https://raw.githubusercontent.com/{LUCX_REPO}/{LUCX_BRANCH}/install.sh",
]

# Бинарники/пути.
OLC_BIN          = Path("/usr/local/bin/olcrtc")          # core (CLI/экспорт/gen)
PANEL_DIR        = Path("/usr/local/x-ui")               # lucx-ui
PANEL_BIN        = PANEL_DIR / "x-ui"
PANEL_RESULT_ENV = Path("/etc/x-ui/install-result.env")   # креды установки
PANEL_SERVICE    = "x-ui"

# Go toolchain.
OLC_GO_DIR = Path("/usr/local/go")

# Легаси BigDaddy-manager (для миграции/чистки).
MGR_ETC_DIR   = Path("/etc/olcrtc-manager")
MGR_CONFIG    = MGR_ETC_DIR / "config.json"
MGR_TLS_CRT   = MGR_ETC_DIR / "tls.crt"
MGR_TLS_KEY   = MGR_ETC_DIR / "tls.key"

# Легаси-юниты (чистятся при установке/миграции).
_OLD_UNIT_FILE         = Path("/etc/systemd/system/olcrtc.service")
_OLD_TEMPLATE_FILE     = Path("/etc/systemd/system/olcrtc@.service")
_OLD_MANAGER_UNIT_FILE = Path("/etc/systemd/system/olcrtc-manager.service")

# Состояние модуля.
OLC_STATE_FILE = Path("/var/lib/xray-installer/olcrtc.json")

# Порт подписочного сервера панели (наследие BigDaddy: sub жил на 8888).
MGR_PORT = 8888
SUB_PATH_DEFAULT = "/sub/"

# Service tags для port_registry.
_OLCRTC_MANAGER_SERVICE_TAG = "olcrtc_manager"   # sub-сервер (легаси-имя)
_OLCRTC_PANEL_SERVICE_TAG   = "olcrtc_panel"    # веб-панель

# ── Парольная защита скрытого меню (через access_control.py) ──────────────────
OLCRTC_HASH_FILE = Path("/var/lib/xray-installer/olcrtc_access.hash")

# Carriers — все, что принимает панель (OlcrtcConfig.Validate) и живой форк.
# Матрица provider×transport — как в lucx-ui (olcrtcTransportOK), она же
# согласована с docs/settings.ru.md форка.
CARRIERS = {
    "1": ("wbstream",  "WB Stream",    "комнату создать на stream.wb.ru; гост-токен не возит datachannel → vp8/sei/video"),
    "2": ("jitsi",     "Jitsi",       "комната генерируется на лету — полная автоматизация; все 4 транспорта"),
    "3": ("telemost",  "Телемост",    "комната на telemost.yandex.ru; стабилен vp8channel"),
    "4": ("salutejazz", "SaluteJazz", "SFU Сбера за TURN; только datachannel; комнату умеет генерить сам olcrtc (mode: gen)"),
    "5": ("vkcalls",   "VK Calls",    "звонок создать в приложении/вебе VK; SFU не мостит data-каналы → vp8/video"),
    "6": ("mtslink",   "МТС Линк",    "постоянная встреча в кабинете MTS Link; SFU пересылает только VP9/H264 → vp8channel"),
}
TRANSPORTS = {
    "1": ("datachannel",  "максимум скорости, минимум маскировки под видео"),
    "2": ("vp8channel",   "маскировка под видео VP8, средняя скорость"),
    "3": ("seichannel",   "маскировка под видео H264/SEI, ниже скорость"),
    "4": ("videochannel", "полноценные видео-кадры (QR), самый медленный, лучшая маскировка"),
}
# Разрешённые транспорты на провайдера — СТРОГАЯ E2E-матрица форка
# (docs/settings.ru.md): она же и то, что реально работает; панель
# (olcrtcTransportOK) местами лаксовее (напр. vkcalls+video) — TUI
# предлагает только проверенное.
SUPPORTED_TRANSPORTS = {
    "wbstream":   {"2", "3", "4"},   # data — только с auth.token, не возим
    "jitsi":      {"1", "2", "3", "4"},
    "telemost":   {"2", "4"},
    "salutejazz": {"1"},             # SFU Сбера: data-каналы комнаты
    "vkcalls":    {"2"},              # SFU VK: единственный публикуемый видеослой
    "mtslink":    {"2"},              # SFU МТС: только VP9/H264 → vp8channel
}
ROOM_CREATE_URL = {
    "telemost":   "https://telemost.yandex.ru/",
    "wbstream":   "https://stream.wb.ru/",
    "salutejazz": "https://salutejazz.ru/",
    "vkcalls":    "https://vk.com/calls (создать звонок) → https://vk.ru/call/join/<id>",
    "mtslink":    "https://my.mts-link.ru/ (кабинет, постоянная встреча)",
}

# Transport payload defaults — по докам uri.ru.md форка (ключи = YAML-поля).
TRANSPORT_PAYLOADS = {
    "datachannel": {},
    "vp8channel":  {"vp8-fps": "30", "vp8-batch": "64"},
    "seichannel":  {"fps": "30", "batch": "64", "frag": "900", "ack-ms": "2000"},
    "videochannel": {"video-w": "1080", "video-h": "1080", "video-fps": "30", "video-codec": "qrcode"},
}
# Пресеты по умолчанию (TUI-выбор, как было для vp8).
TRANSPORT_PAYLOAD_PRESETS = {
    "vp8channel": {
        "1": ("Стандарт", {"vp8-fps": "30", "vp8-batch": "64"},   "30 fps, batch 64 - баланс"),
        "2": ("Быстрый",   {"vp8-fps": "60", "vp8-batch": "128"},  "60 fps, batch 128 - выше скорость, больше CPU"),
        "3": ("Максимум", {"vp8-fps": "60", "vp8-batch": "256"},  "60 fps, batch 256 - макс. скорость, высокий CPU"),
        "4": ("Лёгкий",    {"vp8-fps": "15", "vp8-batch": "32"},   "15 fps, batch 32 - ниже скорость, меньше CPU"),
    },
}

# Подписка sub v1 (контракт ghostlane/доки форка): refresh-интервал.
SUB_REFRESH_DEFAULT = "10m"
# Куда пишем экспорт sub v1.
SUB_EXPORT_DIR = Path("/var/lib/olcrtc/sub")


# =============================================================================
#  СОСТОЯНИЕ
# =============================================================================
def _default_state() -> dict:
    return {
        "installed": False,          # core собран
        "core_commit": "",
        "built_at": "",
        "panel": {                    # lucx-ui
            "installed": False,
            "url": "",
            "port": 0,
            "base_path": "",
            "username": "",
            "password": "",
            "api_token": "",
            "sub": {"enabled": False, "port": MGR_PORT, "path": SUB_PATH_DEFAULT, "tls": False},
        },
        "locations": [],              # кэш olcrtc-инбаундов
        "clients": [],                # кэш клиентов панели
        "migrated_from_manager": False,
    }


def _migrate_old_state(st: dict) -> dict:
    """Старый формат (BigDaddy-manager) → v2.0.

    Старое: {installed, manager_installed, commit, manager_commit,
             built_at, config: {panel_url, admin_user, admin_pass,
             public_ip, locations[]}}
    Новое:  {installed, core_commit, panel{...}, locations[] (кэш)}.
    Локации не переносим в живые инбаунды автоматически — это делает
    _flow_migrate() по команде (мог измениться room/key).
    """
    if isinstance(st.get("panel"), dict):
        return st
    old_cfg = st.pop("config", {}) or {}
    old_locs = old_cfg.get("locations", [])
    new = _default_state()
    new["installed"] = bool(st.get("installed")) and OLC_BIN.exists()
    new["core_commit"] = st.get("commit", "") or ""
    new["built_at"] = st.get("built_at", "") or ""
    if old_locs:
        new["pending_legacy_locations"] = old_locs
    return new


def _load_state() -> dict:
    if OLC_STATE_FILE.exists():
        try:
            st = json.loads(OLC_STATE_FILE.read_text())
            st = _migrate_old_state(st)
            st.setdefault("installed", False)
            st.setdefault("core_commit", "")
            st.setdefault("built_at", "")
            if not isinstance(st.get("panel"), dict):
                st["panel"] = _default_state()["panel"]
            st["panel"].setdefault("installed", False)
            st["panel"].setdefault("url", "")
            st["panel"].setdefault("port", 0)
            st["panel"].setdefault("base_path", "")
            st["panel"].setdefault("username", "")
            st["panel"].setdefault("password", "")
            st["panel"].setdefault("api_token", "")
            st["panel"].setdefault("sub", {"enabled": False, "port": MGR_PORT,
                                           "path": SUB_PATH_DEFAULT, "tls": False})
            st.setdefault("locations", [])
            st.setdefault("clients", [])
            st.setdefault("migrated_from_manager", False)
            return st
        except Exception:
            pass
    return _default_state()


def _save_state(st: dict) -> None:
    OLC_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        OLC_STATE_FILE.write_text(json.dumps(st, ensure_ascii=False, indent=2))
    except Exception as e:
        _warn(f"Не удалось сохранить состояние модуля: {e}")


def _panel_cfg(st: dict | None = None) -> dict:
    st = st if st is not None else _load_state()
    return st.get("panel", _default_state()["panel"])


# =============================================================================
#  ПАРОЛЬНАЯ ЗАЩИТА СКРЫТОГО МЕНЮ (через access_control.py)
# =============================================================================
def unlock_and_open_menu() -> None:
    """Точка входа в скрытое меню olcRTC.

    Использует access_control.unlock_menu() с поддержкой:
      - Master-пароля (админ, не протухает)
      - OTP (одноразовый, протухает после использования, авто-ротация)
    """
    from chimera.modules.access_control import unlock_menu
    if unlock_menu(
        OLCRTC_HASH_FILE,
        "🔒  РЕЗЕРВНЫЙ РАЗДЕЛ — АВТОРИЗАЦИЯ",
        box_top_fn=_box_top,
        box_row_fn=_box_row,
        box_sep_fn=_box_sep,
        box_bottom_fn=_box_bottom,
        box_info_fn=lambda m: _box_row(f"  {DIM}{m}{NC}"),
        box_warn_fn=lambda m: _box_row(f"  {YELLOW}{m}{NC}"),
        cyan=CYAN, nc=NC, yellow=YELLOW, green=GREEN, dim=DIM,
    ):
        do_olcrtc_menu()


# =============================================================================
#  GO TOOLCHAIN
# =============================================================================
def _go_arch() -> str:
    r = _run(["uname", "-m"], capture=True, check=False)
    m = r.stdout.strip() if r.returncode == 0 else ""
    return {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(m, "amd64")


def _ver_tuple(s: str) -> tuple:
    parts = re.findall(r"\d+", s)[:3]
    parts += ["0"] * (3 - len(parts))
    return tuple(int(p) for p in parts)


def _go_installed_version() -> tuple | None:
    gobin = shutil.which("go") or (str(OLC_GO_DIR / "bin" / "go") if (OLC_GO_DIR / "bin" / "go").exists() else None)
    if not gobin:
        return None
    r = _run([gobin, "version"], capture=True, check=False, timeout=10)
    if r.returncode != 0:
        return None
    m = re.search(r"go(\d+\.\d+(?:\.\d+)?)", r.stdout)
    return _ver_tuple(m.group(1)) if m else None


def _go_required_version() -> str:
    """Минимальная версия Go — 1.26 (go.mod форка требует 1.26.3;
    GOTOOLCHAIN=auto при сборке сам доустановит точный тулчейн)."""
    return "1.26.0"


def _go_ok(required: str = "1.26.0") -> bool:
    cur = _go_installed_version()
    return cur is not None and cur >= _ver_tuple(required)


def _http_get_text(url: str, timeout: int = 15) -> str | None:
    """GET-запрос, возвращает текст ответа или None при любой ошибке.

    User-Agent обязателен: api.github.com отклоняет запросы без UA (403).
    """
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception:
        return None


def _install_go(required: str = "1.26.0") -> bool:
    from chimera.modules.download_manager import fetch_package
    from chimera.modules.go_toolchain_packages import GO_TOOLCHAIN_SPEC

    arch = _go_arch()
    version = _http_get_text("https://go.dev/VERSION?m=text")
    if not version or not version.startswith("go"):
        version = f"go{required}"
    else:
        version = version.splitlines()[0].strip()

    _info(f"Скачиваю {version} ({arch}, через download_manager)...")
    ok = fetch_package(GO_TOOLCHAIN_SPEC, version=version, arch=arch,
                       print_hint_on_failure=False)
    if not ok:
        _warn(f"Не удалось скачать Go {version} ({arch})")
        return False
    return _go_ok(required)


def _find_go_binary() -> str | None:
    """Поиск go бинарника (PATH или /usr/local/go/bin/go)."""
    go = shutil.which("go")
    if go:
        return go
    for c in ["/usr/local/go/bin/go", "/usr/lib/go/bin/go", "/snap/bin/go"]:
        if Path(c).exists() and os.access(c, os.X_OK):
            return c
    return None


# =============================================================================
#  СБОРКА CORE (ghostlane-project/olcrtc, proofkit)
# =============================================================================
def _olcrtc_installed() -> bool:
    return OLC_BIN.exists() and os.access(OLC_BIN, os.X_OK)


def _git_clone_or_pull(repo: str, dest: Path, branch: str = "master") -> bool:
    """Клонирует или обновляет репозиторий через git.

    Если прямой git clone не удался (GitHub недоступен из РФ), пробует
    codeload.github.com (HTTP tarball) и GitHub-прокси
    (согласовано с geo_mirrors.py / olcrtc_mirrors.py).
    """
    if dest.exists() and (dest / ".git").exists():
        _info(f"Обновление {dest.name}...")
        r = _run(["git", "pull", "--ff-only", "origin", branch],
                 capture=True, check=False, timeout=60, cwd=str(dest))
        return r.returncode == 0

    _info(f"Клонирование {repo} → {dest}...")
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)

    r = _run(["git", "clone", "--depth", "1", "--branch", branch,
              repo, str(dest)],
             capture=True, check=False, timeout=120)
    if r.returncode == 0:
        return True

    _warn("Прямой clone не удался, пробую зеркала...")

    repo_parts = repo.replace("https://github.com/", "").replace(".git", "").split("/")
    if len(repo_parts) == 2:
        owner, repo_name = repo_parts
        tarball_url = f"https://codeload.github.com/{owner}/{repo_name}/tar.gz/refs/heads/{branch}"
        mirror_prefixes = ["", "https://gh-proxy.com/", "https://gh.llkk.cc/", "https://ghps.cc/"]
        for prefix in mirror_prefixes:
            url = f"{prefix}{tarball_url}" if prefix else tarball_url
            _info(f"  Попытка: {url[:80]}...")
            tmp_tar = Path("/tmp") / f"olcrtc_{repo_name}_{branch}.tar.gz"
            r = _run(["curl", "-fsSL", "-o", str(tmp_tar), url],
                     capture=True, check=False, timeout=60)
            if r.returncode == 0 and tmp_tar.exists() and tmp_tar.stat().st_size > 1000:
                tmp_extract = Path("/tmp") / f"olcrtc_extract_{repo_name}"
                shutil.rmtree(tmp_extract, ignore_errors=True)
                tmp_extract.mkdir(parents=True, exist_ok=True)
                r = _run(["tar", "-xzf", str(tmp_tar), "-C", str(tmp_extract),
                          "--strip-components=1"],
                         capture=True, check=False, timeout=30)
                tmp_tar.unlink(missing_ok=True)
                if r.returncode == 0:
                    shutil.copytree(tmp_extract, dest, dirs_exist_ok=True)
                    shutil.rmtree(tmp_extract, ignore_errors=True)
                    _run(["git", "init"], capture=True, check=False,
                         quiet=True, cwd=str(dest), timeout=10)
                    _run(["git", "add", "-A"], capture=True, check=False,
                         quiet=True, cwd=str(dest), timeout=10)
                    _run(["git", "commit", "-m", "mirror-import", "--allow-empty"],
                         capture=True, check=False, quiet=True, cwd=str(dest), timeout=10)
                    _info(f"  Зеркало сработало (через {prefix or 'codeload'})")
                    return True

    _error(f"Не удалось клонировать {repo} ни напрямую, ни через зеркала")
    return False


def _go_mod_download(src_dir: Path) -> bool:
    """go mod download с фоллбэком через три GOPROXY (proxy.golang.org →
    goproxy.io → direct) — на VPS в РФ proxy.golang.org бывает недоступен.

    GOTOOLCHAIN=auto: go.mod форка требует Go 1.26.3 — при локальном
    go 1.26.x тулчейн нужной версии скачается автоматически.
    """
    go = _find_go_binary()
    if not go:
        return False
    for proxy in ("https://proxy.golang.org,direct",
                  "https://goproxy.io,direct",
                  "direct"):
        _info(f"  go mod download (GOPROXY={proxy[:30]}...)...")
        env = {**os.environ, "GOPROXY": proxy, "GOTOOLCHAIN": "auto"}
        r = subprocess.run([go, "mod", "download"], cwd=str(src_dir),
                           env=env, capture_output=True, text=True,
                           timeout=300)
        if r.returncode == 0:
            return True
        _warn(f"  не удалось: {(r.stderr or '').strip()[:200]}")
    return False


def _go_build(src_dir: Path, output: Path, pkg_path: str = "./cmd/olcrtc") -> bool:
    """Собирает Go бинарник из src_dir, кладёт в output.

    Сначала _go_mod_download() с GOPROXY-фоллбэком, затем go build
    (CGO off, trimpath, GOTOOLCHAIN=auto — см. _go_mod_download).
    """
    go = _find_go_binary()
    if not go:
        _error("Go не найден — установите Go сначала")
        return False

    if not _go_mod_download(src_dir):
        _error("Не удалось скачать Go модули ни через один прокси")
        return False

    env = {**os.environ, "CGO_ENABLED": "0", "GOOS": "linux",
           "GOARCH": _go_arch(), "GOTOOLCHAIN": "auto"}
    _info(f"Сборка {output.name} (это может занять несколько минут)...")
    r = subprocess.run(
        [go, "build", "-trimpath", "-ldflags", "-s -w",
         "-o", str(output), pkg_path],
        cwd=str(src_dir),
        env=env,
        capture_output=True, text=True,
        timeout=900,
    )
    if r.returncode != 0 or not output.exists():
        _error(f"Сборка не удалась: {(r.stderr or '').strip()[:500]}")
        return False
    output.chmod(0o755)
    return True


def _get_commit_sha(src_dir: Path) -> str:
    r = _run(["git", "rev-parse", "--short", "HEAD"],
             capture=True, check=False, timeout=10, cwd=str(src_dir))
    return r.stdout.strip()[:7] if r.returncode == 0 else "?"


def _olcrtc_fetch_commit_sha() -> str:
    """Короткий SHA HEAD ветки proofkit через GitHub API (Variant A:
    при tarball-зеркале .git/ нет, эмуляция git init давала мусорный SHA)."""
    from chimera.modules.olcrtc_mirrors import get_olcrtc_commits_api_url
    text = _http_get_text(get_olcrtc_commits_api_url())
    if not text:
        return "?"
    try:
        data = json.loads(text)
        sha = data.get("sha")
        return sha[:7] if sha else "?"
    except Exception:
        return "?"


def _olcrtc_commit(src_dir: Path | None = None) -> str:
    sha = _olcrtc_fetch_commit_sha()
    if sha == "?" and src_dir is not None:
        return _get_commit_sha(src_dir)
    return sha


# =============================================================================
#  ПАНЕЛЬ lucx-ui: установка / обновление / удаление
# =============================================================================
def _panel_installed() -> bool:
    return PANEL_BIN.exists() and os.access(PANEL_BIN, os.X_OK)


def _panel_service_active() -> bool:
    r = _run(["systemctl", "is-active", PANEL_SERVICE],
             capture=True, check=False, timeout=10)
    return (r.stdout or "").strip() == "active"


def _panel_wait_api(timeout_s: int = 60) -> bool:
    """Ждём, пока панель поднимется и ответит на API."""
    for _ in range(timeout_s // 3):
        if _panel_api("GET", "/panel/api/inbounds/list") is not None:
            return True
        time.sleep(3)
    return False


def _read_install_result_env() -> dict:
    """Парсит /etc/x-ui/install-result.env (shell-quoted значения).

    Возвращает dict с ключами XUI_USERNAME, XUI_PASSWORD, XUI_PANEL_PORT,
    XUI_WEB_BASE_PATH, XUI_ACCESS_URL, XUI_API_TOKEN (или пустыми).
    """
    out = {}
    if not PANEL_RESULT_ENV.exists():
        return out
    try:
        for line in PANEL_RESULT_ENV.read_text().splitlines():
            line = line.strip()
            if not line or "=" not in line:
                continue
            key, _, val = line.partition("=")
            val = val.strip()
            try:
                parsed = shlex.split(val)
                val = parsed[0] if parsed else ""
            except Exception:
                val = val.strip("'\"")
            out[key] = val
    except Exception:
        pass
    return out


def _panel_cli_token() -> str:
    """API-токен через CLI: `x-ui setting -getApiToken`.

    На панели без токенов — создаёт «install»-токен (admin).
    На панели с токенами — РОТИРУЕТ «cli-fallback» (старый невалиден).
    """
    r = _run([str(PANEL_BIN), "setting", "-getApiToken"],
             capture=True, check=False, timeout=30)
    text = (r.stdout or "") + (r.stderr or "")
    m = re.search(r"apiToken:\s*(\S+)", text)
    return m.group(1) if m else ""


def _download_install_sh(dest: Path) -> bool:
    """Скачивает install.sh панели: прямой GitHub raw → gh-прокси."""
    for url in LUCX_INSTALL_SH_URLS:
        _info(f"  Скачиваю install.sh: {url[:70]}...")
        r = _run(["curl", "-fsSL", "--max-time", "30", "-o", str(dest), url],
                 capture=True, check=False, timeout=45)
        if r.returncode == 0 and dest.exists() and dest.stat().st_size > 1000:
            return True
    # Последняя попытка: dist-бандл с SourceCraft (Яндекс) — оттуда же
    # инсталлятор достанет install.sh + сайдкары без GitHub.
    _info("  Пробую dist-бандл с SourceCraft (Яндекс)...")
    dist_dir = Path("/tmp/lucx-dist")
    shutil.rmtree(dist_dir, ignore_errors=True)
    dist_dir.mkdir(parents=True, exist_ok=True)
    tarf = Path("/tmp/lucx-dist.tar.gz")
    r = _run(["curl", "-fsSL", "--retry", "3", "--connect-timeout", "15",
              "--max-time", "600", "-o", str(tarf), _LUCX_SC_DIST],
             capture=True, check=False, timeout=620)
    if r.returncode == 0 and tarf.exists() and tarf.stat().st_size > 1000:
        r = _run(["tar", "-xzf", str(tarf), "-C", str(dist_dir),
                  "--strip-components=1"], capture=True, check=False, timeout=60)
        tarf.unlink(missing_ok=True)
        if r.returncode == 0 and (dist_dir / "install.sh").exists():
            shutil.copy2(dist_dir / "install.sh", dest)
            return True
    return False


def _install_panel() -> bool:
    """Устанавливает/обновляет панель lucx-ui (неинтерактивно).

    Шаги:
      1. Скачиваем install.sh (GitHub raw → gh-прокси → SourceCraft dist).
      2. XUI_NONINTERACTIVE=1 bash install.sh (github-источник);
         при неудаче — LUCX_SOURCE=yandex (SourceCraft, без GitHub).
      3. Парсим /etc/x-ui/install-result.env: порт, base path, креды, токен.
         Если токена нет (панель стояла раньше) — CLI `-getApiToken`.
      4. Регистрируем порт панели в port_registry + UFW.
      5. Ждём API, верифицируем Bearer-токен, сохраняем state.
    """
    if not _panel_installed():
        _info("Устанавливаю панель lucx-ui (AlexeyLCP/lucx-ui)...")
    else:
        _info("Обновляю панель lucx-ui...")

    install_sh = Path("/tmp/lucx-install.sh")
    if not _download_install_sh(install_sh):
        _error("Не удалось скачать install.sh lucx-ui (ни GitHub, ни зеркала, ни SourceCraft)")
        return False

    env = {**os.environ, "XUI_NONINTERACTIVE": "1"}

    def _run_installer(extra: dict | None = None) -> bool:
        e = {**env, **(extra or {})}
        _info("  Запускаю установщик (XUI_NONINTERACTIVE=1)...")
        r = _run(["bash", str(install_sh)], check=False, timeout=900, env=e,
                  cwd="/tmp")
        if r.returncode != 0:
            # Установщик пишет в stdout/stderr; не захватываем —
            # вызываем без capture, чтобы лог шёл в TUI.
            return False
        return True

    # Попытка 1: обычный источник (GitHub).
    ok = _run_installer()
    if not ok or not _panel_installed():
        _warn("Установка из GitHub не удалась (или недоступен) — пробую SourceCraft (Яндекс)...")
        ok = _run_installer({"LUCX_SOURCE": "yandex"})
    if not _panel_installed():
        _error("Панель lucx-ui не установилась — см. вывод установщика выше")
        return False

    # 3. Креды из install-result.env.
    res = _read_install_result_env()
    panel_port = 0
    try:
        panel_port = int(res.get("XUI_PANEL_PORT", "0") or 0)
    except Exception:
        panel_port = 0
    base_path = res.get("XUI_WEB_BASE_PATH", "")
    username = res.get("XUI_USERNAME", "")
    password = res.get("XUI_PASSWORD", "")
    token = res.get("XUI_API_TOKEN", "")

    if not panel_port:
        # Фоллбэк: порт из CLI.
        r = _run([str(PANEL_BIN), "setting", "-show", "true"],
                 capture=True, check=False, timeout=30)
        m = re.search(r"port:\s*(\d+)", r.stdout or "")
        if m:
            panel_port = int(m.group(1))
    if not token:
        _info("Токен в install-result.env отсутствует — получаю через CLI (ротация cli-fallback)...")
        token = _panel_cli_token()

    # 4. Порт панели в port_registry + UFW.
    if panel_port:
        try:
            from chimera.modules.port_registry import (
                ufw_open_port, port_register,
            )
            port_register(_OLCRTC_PANEL_SERVICE_TAG, panel_port, "tcp",
                          comment="lucx-ui panel (olcRTC)", force=True)
            ufw_open_port(panel_port, "tcp", _OLCRTC_PANEL_SERVICE_TAG,
                          comment="lucx-ui panel (olcRTC)")
        except Exception as e:
            _warn(f"UFW: не удалось открыть порт панели {panel_port}: {e}")

    # 5. Сохраняем и проверяем API.
    st = _load_state()
    p = _panel_cfg(st)
    p["installed"] = True
    p["port"] = panel_port
    p["base_path"] = base_path
    p["username"] = username
    p["password"] = password
    p["api_token"] = token
    st["panel"] = p
    _save_state(st)

    _run(["systemctl", "enable", PANEL_SERVICE], check=False, quiet=True, timeout=30)
    if not _panel_service_active():
        _run(["systemctl", "start", PANEL_SERVICE], check=False, quiet=True, timeout=60)

    if token:
        if _panel_wait_api(60):
            _success(f"Панель lucx-ui установлена (порт {panel_port}, API-токен подтверждён)")
            _ensure_sub_server()
            return True
        _warn("Панель поднята, но API не отвечает — проверьте: journalctl -u x-ui -n 30")
        return True
    _warn("Панель установлена, но API-токен не получен — ручное управление через веб-UI")
    return True


def _uninstall_panel() -> bool:
    """Удаляет панель: сервис, бинарники, конфиги, порты."""
    _info("Удаляю панель lucx-ui...")
    _run(["systemctl", "stop", PANEL_SERVICE], check=False, quiet=True, timeout=30)
    _run(["systemctl", "disable", PANEL_SERVICE], check=False, quiet=True, timeout=30)
    for unit in (f"/etc/systemd/system/{PANEL_SERVICE}.service",
                 f"/etc/systemd/system/{PANEL_SERVICE}@.service"):
        Path(unit).unlink(missing_ok=True)
    _run(["systemctl", "daemon-reload"], check=False, quiet=True, timeout=15)

    # Порты: панель + sub.
    try:
        from chimera.modules.port_registry import (
            ufw_close_port, port_unregister,
        )
        st = _load_state()
        p = _panel_cfg(st)
        if p.get("port"):
            ufw_close_port(int(p["port"]), "tcp", _OLCRTC_PANEL_SERVICE_TAG,
                           legacy_comments=["lucx-ui panel (olcRTC)"])
            port_unregister(_OLCRTC_PANEL_SERVICE_TAG, int(p["port"]), "tcp")
        sub = p.get("sub", {})
        if sub.get("enabled"):
            ufw_close_port(MGR_PORT, "tcp", _OLCRTC_MANAGER_SERVICE_TAG,
                           legacy_comments=["olcrtc-manager panel (TLS)"])
            port_unregister(_OLCRTC_MANAGER_SERVICE_TAG, MGR_PORT, "tcp")
    except Exception:
        pass

    shutil.rmtree(PANEL_DIR, ignore_errors=True)
    shutil.rmtree(Path("/etc/x-ui"), ignore_errors=True)
    _success("Панель lucx-ui удалена")
    return True


# =============================================================================
#  PANEL REST API (Bearer)
# =============================================================================
def _panel_base_url() -> str:
    """База API панели: http://127.0.0.1:<port>/<base_path>."""
    st = _load_state()
    p = _panel_cfg(st)
    port = p.get("port") or 0
    bp = (p.get("base_path") or "").strip()
    bp = "/" + bp.strip("/") if bp.strip("/") else "/"
    return f"http://127.0.0.1:{port}{bp}"


def _panel_api(method: str, path: str, body: dict | None = None,
               timeout: int = 60) -> dict | None:
    """Вызов REST API панели с Bearer-токеном.

    Возвращает распарсенный JSON (обычно {success, msg, obj}) или None.
    Работает по 127.0.0.1 — сертификат панели не важен.
    """
    st = _load_state()
    token = _panel_cfg(st).get("api_token") or ""
    if not token:
        return None
    url = f"{_panel_base_url().rstrip('/')}/{path.lstrip('/')}"
    cmd = ["curl", "-s", "--max-time", str(timeout),
           "-X", method,
           "-H", f"Authorization: Bearer {token}",
           "-H", "Accept: application/json",
           url]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json",
                "-d", json.dumps(body)]
    r = _run(cmd, capture=True, check=False, timeout=timeout + 10)
    if r.returncode != 0 or not (r.stdout or "").strip():
        return None
    try:
        return json.loads(r.stdout)
    except Exception:
        return None


def _panel_api_ok(resp: dict | None) -> bool:
    return bool(resp) and resp.get("success") is True


# ── Работа с инбаундами (туннелями) ───────────────────────────────────────────
def _api_list_inbounds() -> list:
    """Список инбаундов панели (все протоколы)."""
    resp = _panel_api("GET", "/panel/api/inbounds/list")
    if _panel_api_ok(resp) and isinstance(resp.get("obj"), list):
        return resp["obj"]
    return []


def _api_olcrtc_inbounds() -> list:
    """Только olcrtc-инбаунды (наши туннели)."""
    return [ib for ib in _api_list_inbounds() if ib.get("protocol") == "olcrtc"]


def _inbound_settings_dict(loc: dict) -> dict:
    """Settings-JSON инбаунда «olcrtc» — по OlcrtcConfig (json-теги lucx-ui).

    Поле payload локации (ключи URI v1) маппится в int-поля схемы панели.
    """
    transport = loc.get("transport", "vp8channel")
    payload = dict(loc.get("payload") or TRANSPORT_PAYLOADS.get(transport, {}))

    def _int(key: str, default: int) -> int:
        try:
            return int(payload.get(key, default))
        except (TypeError, ValueError):
            return default

    return {
        "remark": loc.get("name", ""),
        "enabled": True,
        "provider": loc.get("carrier", "jitsi"),
        "roomId": loc.get("room_id", ""),
        "cryptoKey": loc.get("key", ""),
        "transport": transport,
        "dns": loc.get("dns") or _resolver_for_olcrtc(),
        "vp8Fps": _int("vp8-fps", 30),
        "vp8Batch": _int("vp8-batch", 64),
        "seiFps": _int("fps", 30),
        "seiBatch": _int("batch", 64),
        "seiFrag": _int("frag", 900),
        "seiAck": _int("ack-ms", 2000),
        "videoW": _int("video-w", 1080),
        "videoH": _int("video-h", 1080),
        "videoFps": _int("video-fps", 30),
        "videoCodec": str(payload.get("video-codec", "qrcode")),
        "debug": False,
        "routeThroughXray": False,
        "outboundTag": "",
        "routeXrayPort": 0,
    }


def _inbound_body(loc: dict) -> dict:
    """Тело POST /panel/api/inbounds/add для olcrtc-инбаунда."""
    return {
        "remark": loc.get("name", ""),
        "enable": True,
        "listen": "",
        "port": 0,
        "protocol": "olcrtc",
        "settings": json.dumps(_inbound_settings_dict(loc), ensure_ascii=False),
        "streamSettings": "{}",
        "sniffing": "{}",
        "tag": f"olc-{re.sub(r'[^a-zA-Z0-9_-]', '-', loc.get('name', 'x'))}",
    }


def _api_add_inbound(loc: dict) -> dict | None:
    """Создаёт olcrtc-инбаунд. Возвращает объект инбаунда или None."""
    resp = _panel_api("POST", "/panel/api/inbounds/add", _inbound_body(loc))
    if _panel_api_ok(resp):
        return resp.get("obj")
    _error(f"Панель отклонила инбаунд: {(resp or {}).get('msg', 'нет ответа')}")
    return None


def _api_update_inbound(inbound_id: int, loc: dict) -> bool:
    """Обновляет olcrtc-инбаунд (полное тело + id + enable)."""
    body = _inbound_body(loc)
    body["id"] = inbound_id
    body["enable"] = bool(loc.get("enabled", True))
    resp = _panel_api("POST", f"/panel/api/inbounds/update/{inbound_id}", body)
    return _panel_api_ok(resp)


def _api_del_inbound(inbound_id: int) -> bool:
    resp = _panel_api("POST", f"/panel/api/inbounds/del/{inbound_id}")
    return _panel_api_ok(resp)


def _api_set_inbound_enable(inbound_id: int, enable: bool) -> bool:
    resp = _panel_api("POST", f"/panel/api/inbounds/setEnable/{inbound_id}",
                      {"enable": enable})
    return _panel_api_ok(resp)


# ── Клиенты и подписки ────────────────────────────────────────────────────────
def _api_list_clients() -> list:
    resp = _panel_api("GET", "/panel/api/clients/list")
    if _panel_api_ok(resp) and isinstance(resp.get("obj"), list):
        return resp["obj"]
    return []


def _api_add_client(email: str, sub_id: str, inbound_ids: list,
                    total_gb: int = 0, expiry_days: int = 0) -> bool:
    """Создаёт клиента панели с подпиской на указанные инбаунды.

    total_gb: лимит трафика в ГБ (0 = безлимит); expiry_days: срок жизни
    в днях (0 = бессрочно).
    """
    client = {
        "email": email,
        "enable": True,
        "subId": sub_id,
        "totalGB": total_gb,
        "expiryTime": (int(time.time() * 1000) + expiry_days * 86400 * 1000) if expiry_days else 0,
        "reset": 0,
        "limitIp": 0,
    }
    resp = _panel_api("POST", "/panel/api/clients/add",
                      {"client": client, "inboundIds": inbound_ids})
    if not _panel_api_ok(resp):
        _error(f"Панель отклонила клиента: {(resp or {}).get('msg', 'нет ответа')}")
        return False
    return True


def _api_del_client(email: str) -> bool:
    resp = _panel_api("POST", f"/panel/api/clients/del/{email}")
    return _panel_api_ok(resp)


def _api_get_settings() -> dict | None:
    """Все настройки панели (POST /panel/api/setting/all → {success, obj})."""
    resp = _panel_api("POST", "/panel/api/setting/all")
    if resp and isinstance(resp.get("obj"), dict):
        return resp["obj"]
    return None


def _api_update_settings(settings: dict) -> bool:
    resp = _panel_api("POST", "/panel/api/setting/update", settings)
    return _panel_api_ok(resp)


def _sub_settings_from_panel() -> dict:
    """Текущие настройки sub-сервера из панели (или дефолты)."""
    s = _api_get_settings()
    if not s:
        return {}
    cert = (s.get("subCertFile") or "").strip()
    key = (s.get("subKeyFile") or "").strip()
    return {
        "enabled": bool(s.get("subEnable")),
        "port": int(s.get("subPort") or 0),
        "path": (s.get("subPath") or SUB_PATH_DEFAULT).strip() or SUB_PATH_DEFAULT,
        "domain": (s.get("subDomain") or "").strip(),
        "tls": bool(cert and key),
    }


def _ensure_sub_server() -> bool:
    """Включает sub-сервер панели: subPort=8888 (наследие BigDaddy),
    subPath=/sub/, subEncrypt=False (plain text — как у старого менеджера;
    base64-подписки остаются опцией панели для v2ray-клиентов).
    Идемпотентно."""
    s = _api_get_settings()
    if not s:
        _warn("Не удалось получить настройки панели — sub-сервер не настроен")
        return False
    changed = {}
    if not s.get("subEnable"):
        changed["subEnable"] = True
    if int(s.get("subPort") or 0) != MGR_PORT:
        changed["subPort"] = MGR_PORT
    if (s.get("subPath") or "").strip() != SUB_PATH_DEFAULT:
        changed["subPath"] = SUB_PATH_DEFAULT
    if s.get("subEncrypt"):
        changed["subEncrypt"] = False
    if changed:
        body = dict(s)
        body.update(changed)
        if not _api_update_settings(body):
            _warn("Панель отклонила настройки sub-сервера — включите вручную в веб-UI")
            return False
    # UFW для sub-порта.
    try:
        from chimera.modules.port_registry import (
            ufw_open_port, port_register,
        )
        port_register(_OLCRTC_MANAGER_SERVICE_TAG, MGR_PORT, "tcp",
                      comment="olcRTC sub-сервер панели", force=True)
        ufw_open_port(MGR_PORT, "tcp", _OLCRTC_MANAGER_SERVICE_TAG,
                      comment="olcRTC sub-сервер панели")
    except Exception as e:
        _warn(f"UFW: не удалось открыть порт {MGR_PORT}: {e}")

    st = _load_state()
    p = _panel_cfg(st)
    sub = _sub_settings_from_panel()
    p["sub"] = {
        "enabled": sub.get("enabled", True),
        "port": sub.get("port", MGR_PORT),
        "path": sub.get("path", SUB_PATH_DEFAULT),
        "tls": sub.get("tls", False),
    }
    st["panel"] = p
    _save_state(st)
    if changed:
        _success(f"Sub-сервер панели включён (порт {MGR_PORT}, путь {SUB_PATH_DEFAULT})")
    return True


def _sub_url(sub_id: str) -> str:
    """Подписочный URL клиента (http/https по наличию cert+key в панели)."""
    st = _load_state()
    sub = _panel_cfg(st).get("sub", {})
    enabled = sub.get("enabled")
    port = sub.get("port", MGR_PORT)
    path = (sub.get("path") or SUB_PATH_DEFAULT).strip()
    domain = sub.get("domain") or ""
    tls = sub.get("tls", False)
    if not enabled:
        # Перечитаем из панели — вдруг включили руками.
        sub = _sub_settings_from_panel()
        enabled, port, path, domain, tls = (sub.get("enabled"), sub.get("port", MGR_PORT),
                                            sub.get("path", SUB_PATH_DEFAULT),
                                            sub.get("domain", ""), sub.get("tls", False))
    host = domain or (_get_public_ip() or "SERVER_IP")
    scheme = "https" if tls else "http"
    path = "/" + path.strip("/") + "/"
    if not enabled:
        return ""
    return f"{scheme}://{host}:{port}{path}{sub_id}"


# ── Кэш state ↔ панель ───────────────────────────────────────────────────────
def _inbound_to_location(ib: dict) -> dict:
    """Инбаунд → локация (кэш state + TUI).

    NB: Inbound.MarshalJSON панели отдаёт settings УЖЕ распарсенным
    объектом (не экранированной строкой) — поддерживаем оба формата.
    """
    raw = ib.get("settings")
    if isinstance(raw, dict):
        settings = raw
    else:
        try:
            settings = json.loads(raw or "{}")
        except Exception:
            settings = {}
    transport = settings.get("transport", "vp8channel")
    payload = {}
    if transport == "vp8channel":
        payload = {"vp8-fps": str(settings.get("vp8Fps", 30)),
                   "vp8-batch": str(settings.get("vp8Batch", 64))}
    elif transport == "seichannel":
        payload = {"fps": str(settings.get("seiFps", 30)),
                   "batch": str(settings.get("seiBatch", 64)),
                   "frag": str(settings.get("seiFrag", 900)),
                   "ack-ms": str(settings.get("seiAck", 2000))}
    elif transport == "videochannel":
        payload = {"video-w": str(settings.get("videoW", 1080)),
                   "video-h": str(settings.get("videoH", 1080)),
                   "video-fps": str(settings.get("videoFps", 30)),
                   "video-codec": str(settings.get("videoCodec", "qrcode"))}
    carrier = settings.get("provider", "jitsi")
    room_id = settings.get("roomId", "")
    key = settings.get("cryptoKey", "")
    name = ib.get("remark") or settings.get("remark") or f"inbound-{ib.get('id')}"
    return {
        "id": ib.get("id"),
        "name": name,
        "carrier": carrier,
        "transport": transport,
        "room_id": room_id,
        "key": key,
        "payload": payload,
        "enabled": bool(ib.get("enable", True)),
        "uri": _generate_olcbox_uri(carrier, transport, room_id, key, name, payload),
    }


def _sync_state_from_panel() -> dict:
    """Обновляет кэш state по живым данным панели (инбаунды+клиенты)."""
    st = _load_state()
    inbounds = _api_olcrtc_inbounds()
    clients = _api_list_clients()
    st["locations"] = [_inbound_to_location(ib) for ib in inbounds]
    st["clients"] = [
        {
            "email": c.get("email", ""),
            "sub_id": c.get("subId", ""),
            "enable": c.get("enable", True),
            "total_gb": c.get("totalGB", 0),
            "expiry_time": c.get("expiryTime", 0),
            "up": c.get("up", 0),
            "down": c.get("down", 0),
        }
        for c in clients
    ]
    _save_state(st)
    return st


# =============================================================================
#  URI v1 / SUB v1 (контракты ghostlane + форка)
# =============================================================================
def _uri_payload_str(transport: str, payload: dict | None) -> str:
    """Payload-блок <k=v&...> для URI (ключи — как в uri.ru.md)."""
    payload = payload or TRANSPORT_PAYLOADS.get(transport, {})
    if not payload:
        return ""
    items = sorted(payload.items())
    return "<" + "&".join(f"{k}={v}" for k, v in items) + ">"


def _generate_olcbox_uri(carrier: str, transport: str, room_id: str,
                         key: str, location_name: str,
                         payload: dict | None = None) -> str:
    """olcrtc:// URI v1 (грамматика uri.ru.md — совпадает с ClientURI()
    панели и с OlcBox/ghostlane-клиентами).

    Формат: olcrtc://<Provider>?<Transport><payload>@<RoomID>#<Key>$<MIMO>
    Пример: olcrtc://wbstream?vp8channel<vp8-batch=64&vp8-fps=30>@ROOM#KEY$name
    """
    payload_str = _uri_payload_str(transport, payload)
    return f"olcrtc://{carrier}?{transport}{payload_str}@{room_id}#{key}${location_name}"


def _fmt_size(n: float) -> str:
    """Байты → человекочитаемо (для sub v1: kb/mb/gb/tb)."""
    n = float(n or 0)
    for unit in ("b", "kb", "mb", "gb", "tb"):
        if n < 1024 or unit == "tb":
            return f"{n:.2f}{unit}" if unit != "b" else f"{int(n)}{unit}"
        n /= 1024
    return f"{n:.2f}tb"


def _generate_sub_v1_text(sub_name: str, refresh: str, used_bytes: int,
                          total_bytes: int, entries: list) -> str:
    """Файл подписки sub v1 (контракт sub.ru.md — формат ghostlane/OlcBox).

    entries: [{"uri", "name", "ip", "comment", "used", "available"}].
    Глобальные поля — #; per-server — ##; URI-строки между ними.
    """
    lines = [
        f"#name: {sub_name}",
        f"#update: {int(time.time())}",
        f"#refresh: {refresh}",
    ]
    if total_bytes:
        lines.append(f"#used: {_fmt_size(used_bytes)}/{_fmt_size(total_bytes)}")
        lines.append(f"#available: {_fmt_size(max(total_bytes - used_bytes, 0))}")
    lines.append("")
    for e in entries:
        lines.append(e.get("uri", ""))
        if e.get("name"):
            lines.append(f"##name: {e['name']}")
        if e.get("ip"):
            lines.append(f"##ip: {e['ip']}")
        if e.get("used") is not None and e.get("available"):
            lines.append(f"##used: {e['used']}/{e['available']}")
            lines.append(f"##available: {e['available']}")
        if e.get("comment"):
            lines.append(f"##comment: {e['comment']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# =============================================================================
#  SERVER IP / RESOLVER
# =============================================================================
def _get_public_ip() -> str:
    """Определяет публичный IP сервера (через mtproto-хелпер с NAT-логикой)."""
    try:
        from chimera.modules.mtproto import _get_public_ip as _mtproto_get_public_ip
        ipv4, _ipv6 = _mtproto_get_public_ip()
        return ipv4
    except Exception:
        pass
    r = _run(["curl", "-s", "--max-time", "5", "ifconfig.me"],
             capture=True, check=False, timeout=10)
    ip = r.stdout.strip() if r.returncode == 0 else ""
    if ip and re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip):
        return ip
    return ""


def _resolver_for_olcrtc() -> str:
    """(agh-aware): DNS-резолвер для туннелей.

    Порядок (как у генераторов Xray — см. agh_probe.py):
      1. AdGuardHome 127.0.0.1:53 — живая проба end-to-end;
      2. DNSCrypt-proxy 127.0.0.1:5300;
      3. 8.8.8.8:53 — прежний дефолт.
    """
    try:
        from chimera.modules.agh_probe import agh_dns_available
        agh_ok, _note = agh_dns_available(run=_run, autostart=True)
        if agh_ok:
            return "127.0.0.1:53"
    except Exception:
        pass
    r = _run(["systemctl", "is-active", "dnscrypt-proxy"],
             capture=True, check=False)
    if (getattr(r, "stdout", "") or "").strip() == "active":
        return "127.0.0.1:5300"
    return "8.8.8.8:53"


# =============================================================================
#  УСТАНОВКА / ОБНОВЛЕНИЕ ВСЕГО МОДУЛЯ
# =============================================================================
def _install_or_update() -> bool:
    """Полная установка/обновление: Go → core (форк) → панель lucx-ui.

    Шаги:
      0. Чистка старого голого olcrtc.service (не менеджера!) —
         менеджер-панель BigDaddy не трогаем, её заберёт миграция.
      0b. Runtime-зависимости.
      1. Go 1.26+ (GOTOOLCHAIN=auto дотянет до 1.26.3).
      2. ghostlane-project/olcrtc (proofkit) → /usr/local/bin/olcrtc.
      3. lucx-ui (install.sh, XUI_NONINTERACTIVE=1; GitHub → SourceCraft).
    """
    # 0. Старый «голый» olcrtc.service (до-manager эпоха).
    _run(["systemctl", "disable", "--now", "olcrtc.service"],
         check=False, quiet=True, timeout=15)
    if _OLD_UNIT_FILE.exists():
        _OLD_UNIT_FILE.unlink()
        _run(["systemctl", "daemon-reload"], check=False, quiet=True, timeout=15)
        _info("Удалён старый olcrtc.service")
    if _OLD_TEMPLATE_FILE.exists():
        _OLD_TEMPLATE_FILE.unlink()
        _run(["systemctl", "daemon-reload"], check=False, quiet=True, timeout=15)
        _info("Удалён старый olcrtc@.service template")

    # 0b. Runtime-зависимости.
    _missing_deps = []
    for cmd, pkg in [("curl", "curl"), ("openssl", "openssl"),
                     ("ip", "iproute2"), ("tar", "tar"), ("git", "git")]:
        if not shutil.which(cmd):
            _missing_deps.append(pkg)
    if _missing_deps:
        _info(f"Устанавливаю runtime-зависимости: {', '.join(_missing_deps)}")
        try:
            from chimera.modules.system_deps import _pkg_install
            _pkg_install(*_missing_deps)
        except Exception as e:
            _warn(f"Не удалось установить пакеты ({e}) — продолжаю, могут быть ошибки")

    # 1. Go toolchain.
    required = _go_required_version()
    if not _go_ok(required):
        _info(f"Требуется Go {required}+, устанавливаю...")
        if not _install_go(required):
            _error("Не удалось установить Go")
            return False
    _success(f"Go OK ({_go_installed_version()})")

    # 2-3. Core (форк proofkit).
    tmp_base = Path("/tmp/olcrtc-build")
    tmp_base.mkdir(parents=True, exist_ok=True)
    olcrtc_src = tmp_base / "olcrtc-src"
    core_ok = False
    if not _git_clone_or_pull(OLCRTC_REPO, olcrtc_src, OLCRTC_BRANCH):
        _warn("Не удалось клонировать core-форк — пробую без него (панель бандлит свой бинарь)")
    else:
        core_ok = _go_build(olcrtc_src, OLC_BIN, "./cmd/olcrtc")
        if core_ok:
            olc_commit = _olcrtc_commit(olcrtc_src)
            st = _load_state()
            st["installed"] = True
            st["core_commit"] = olc_commit
            st["built_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            _save_state(st)
            _success(f"olcrtc core собран (коммит {olc_commit})")

    # 4. Панель lucx-ui (sub-сервер включается внутри).
    if not _install_panel():
        if not core_ok:
            _error("Не установился ни core, ни панель")
            return False
        _warn("Панель не установилась, но core собран — можно продолжить позже")

    shutil.rmtree(olcrtc_src, ignore_errors=True)
    _sync_state_from_panel()
    return True


# =============================================================================
#  МИГРАЦИЯ СО СТАРОГО BigDaddy-MANAGER
# =============================================================================
def _old_manager_detected() -> bool:
    return MGR_CONFIG.exists() or Path("/etc/systemd/system/olcrtc-manager.service").exists()


def _old_manager_running() -> bool:
    r = _run(["systemctl", "is-active", "olcrtc-manager"],
             capture=True, check=False, timeout=10)
    return (r.stdout or "").strip() == "active"


def _flow_migrate() -> None:
    """Миграция со старого BigDaddy-manager на lucx-ui.

    Что делает:
      1. Читает /etc/olcrtc-manager/config.json (locations + clients).
      2. Для каждой location создаёт olcrtc-инбаунд в панели
         (провайдер/комната/ключ/транспорт/пресеты сохраняются —
         клиентские URI НЕ меняются).
      3. Для каждого client-id создаёт клиента с subId=client-id
         (старые sub-URL https://IP:8888/sub/<client-id> остаются валидны:
         subPort=8888, subPath=/sub/).
      4. TLS: если у старого менеджера был self-signed сертификат —
         копируем в /etc/x-ui/sub-{tls,tls}.pem и включаем sub-TLS.
      5. Останавливает и снимает старый olcrtc-manager.service,
         закрывает конфликт (порт 8888 переходит панели).
    """
    print()
    _box_top("🚚 Миграция BigDaddy-manager → lucx-ui")
    if not _panel_installed() or not _panel_service_active():
        _box_row(f"  {RED}Сначала установите панель lucx-ui (пункт 1){NC}")
        _box_bottom()
        input(f"{BLUE}  Нажмите Enter...{NC}")
        return
    if not MGR_CONFIG.exists():
        _box_row(f"  {YELLOW}Старый config.json не найден — мигрировать нечего{NC}")
        _box_bottom()
        input(f"{BLUE}  Нажмите Enter...{NC}")
        return
    try:
        mgr_cfg = json.loads(MGR_CONFIG.read_text())
    except Exception as e:
        _box_row(f"  {RED}config.json не читается: {e}{NC}")
        _box_bottom()
        input(f"{BLUE}  Нажмите Enter...{NC}")
        return

    confirm = input(f"  {YELLOW}Мигрировать {len(mgr_cfg.get('clients', []))} client(s) и их locations? [y/N]:{NC} ").strip().lower()
    if confirm not in ("y", "yes", "д", "да"):
        _info("Отменено")
        input(f"{BLUE}  Нажмите Enter...{NC}")
        return

    # 1. Инбаунды из locations всех клиентов (location без client_id → "wb").
    all_locs = []
    for client in mgr_cfg.get("clients", []):
        cid = client.get("client-id", "wb")
        for loc in client.get("locations", []):
            room_id = loc.get("endpoint", {}).get("room_id", "")
            key = loc.get("endpoint", {}).get("key", "")
            carrier = loc.get("carrier", "wbstream")
            transport = loc.get("transport", {}).get("type", "vp8channel")
            payload = loc.get("transport", {}).get("payload", {})
            all_locs.append({
                "name": loc.get("name", f"loc-{len(all_locs) + 1}"),
                "client_id": cid,
                "carrier": carrier,
                "transport": transport,
                "room_id": room_id,
                "key": key,
                "payload": payload,
            })

    created_ids = []
    for loc in all_locs:
        _info(f"Инбаунд: {loc['name']} ({loc['carrier']}/{loc['transport']})...")
        ib = _api_add_inbound(loc)
        if ib:
            created_ids.append(ib.get("id"))
        else:
            _warn(f"  Инбаунд {loc['name']} не создан — проверьте провайдера/комнату")

    # 2. Клиенты: subId = старый client-id (URL подписки сохраняется).
    for client in mgr_cfg.get("clients", []):
        cid = client.get("client-id", "wb")
        email = f"{cid}@olcrtc.local"
        quota = int(client.get("quota", {}).get("used_bytes", 0) or 0)
        _info(f"Клиент: {cid} (subId={cid}, перенесён трафик {_fmt_size(quota)})...")
        if _api_add_client(email, cid, created_ids):
            _success(f"  {cid}: sub-URL сохранён → {_sub_url(cid)}")
        else:
            _warn(f"  Клиент {cid} не создан")

    # 3. Sub-сервер: порт 8888, путь /sub/ (совместимость URL).
    _ensure_sub_server()

    # 4. TLS от старого менеджера (если был) — на sub-сервер панели.
    s = _api_get_settings()
    if s and MGR_TLS_CRT.exists() and MGR_TLS_KEY.exists():
        try:
            sub_crt = Path("/etc/x-ui/sub-tls.crt")
            sub_key = Path("/etc/x-ui/sub-tls.key")
            shutil.copy2(MGR_TLS_CRT, sub_crt)
            shutil.copy2(MGR_TLS_KEY, sub_key)
            body = dict(s)
            body["subCertFile"] = str(sub_crt)
            body["subKeyFile"] = str(sub_key)
            if _api_update_settings(body):
                st = _load_state()
                _panel_cfg(st)["sub"]["tls"] = True
                _save_state(st)
                _info("Self-signed TLS старого менеджера перенесён на sub-сервер (https сохранён)")
        except Exception as e:
            _warn(f"TLS-перенос не удался: {e}")

    # 5. Останавливаем и снимаем старый менеджер (порт 8888 → панели).
    _info("Останавливаю olcrtc-manager.service...")
    _run(["systemctl", "stop", "olcrtc-manager"], check=False, quiet=True, timeout=30)
    _run(["systemctl", "disable", "olcrtc-manager"], check=False, quiet=True, timeout=30)
    _OLD_MANAGER_UNIT_FILE.unlink(missing_ok=True)
    _run(["systemctl", "daemon-reload"], check=False, quiet=True, timeout=15)
    _run(["systemctl", "restart", PANEL_SERVICE], check=False, quiet=True, timeout=60)

    st = _load_state()
    st["migrated_from_manager"] = True
    st.pop("pending_legacy_locations", None)
    _save_state(st)
    _sync_state_from_panel()

    print()
    _box_top("✅ Миграция завершена")
    _box_row(f"  {BOLD}Туннелей создано:{NC} {len(created_ids)}")
    _box_row(f"  {BOLD}Sub-URL клиента wb:{NC} {CYAN}{_sub_url('wb')}{NC}")
    _box_row(f"  {DIM}Старый менеджер остановлен; /etc/olcrtc-manager оставлен как архив.{NC}")
    _box_bottom()
    input(f"{BLUE}  Нажмите Enter...{NC}")


# =============================================================================
#  TUI: КОНФИГУРАЦИЯ ТУННЕЛЕЙ (locations = olcrtc-инбаунды)
# =============================================================================
def _ask_carrier() -> str | None:
    """Спрашивает carrier. Возвращает имя или None."""
    print()
    _box_top("Выберите провайдера (карьер-переносчик)")
    _box_row()
    for k, (_, title, hint) in CARRIERS.items():
        _box_item(k, f"{title}  {DIM}— {hint}{NC}")
    _box_bottom()
    try:
        c_choice = input(f"{CYAN}  Провайдер [1]:{NC} ").strip() or "1"
    except (EOFError, KeyboardInterrupt):
        return None
    if c_choice not in CARRIERS:
        _warn("Неверный выбор")
        return None
    return CARRIERS[c_choice][0]


def _ask_transport(carrier: str) -> str | None:
    """Спрашивает transport для carrier (по матрице совместимости)."""
    carrier_title = next((t for k, (c, t, _) in CARRIERS.items() if c == carrier), carrier)
    allowed = SUPPORTED_TRANSPORTS.get(carrier, {"2"})
    default_t = "2" if "2" in allowed else sorted(allowed, key=int)[0]

    print()
    _box_top("Транспорт (маскировка)")
    for k, (_, hint) in TRANSPORTS.items():
        if k in allowed:
            marker = f" {GREEN}(по умолчанию){NC}" if k == default_t else ""
            _box_item(k, f"{hint}{marker}")
        else:
            _box_row(f"  {DIM}[{k}] {hint} — не поддерживается для {carrier_title}{NC}")
    _box_bottom()

    try:
        t_choice = input(f"{CYAN}  Транспорт [{default_t}]:{NC} ").strip() or default_t
    except (EOFError, KeyboardInterrupt):
        return None
    if t_choice not in allowed:
        _warn(f"Транспорт {t_choice} не поддерживается для {carrier_title}")
        return None
    return TRANSPORTS[t_choice][0]


def _salutejazz_gen_room() -> str | None:
    """Генерирует комнату SaluteJazz через core: `olcrtc` с mode: gen.

    Провайдер умеет создавать комнату анонимным POST и печатает
    <code>:<password> (configuration.ru.md форка).
    """
    if not _olcrtc_installed():
        return None
    gen_yaml = Path("/tmp/olcrtc-gen.yaml")
    try:
        gen_yaml.write_text("mode: gen\nauth:\n  provider: salutejazz\n")
        r = _run([str(OLC_BIN), str(gen_yaml)], capture=True, check=False, timeout=60)
        text = (r.stdout or "") + (r.stderr or "")
        # Печатает комнату вида <code>:<password>.
        m = re.search(r"([A-Za-z0-9_-]{4,}:[A-Za-z0-9_-]{4,})", text)
        if m:
            return m.group(1)
    except Exception:
        pass
    finally:
        gen_yaml.unlink(missing_ok=True)
    return None


def _ask_room_id(carrier: str) -> str | None:
    """Спрашивает room_id по провайдеру (форматы — configuration.ru.md)."""
    carrier_title = next((t for k, (c, t, _) in CARRIERS.items() if c == carrier), carrier)
    print()
    if carrier == "jitsi":
        _box_top("Jitsi — комната")
        _box_row(f"  {DIM}Для Jitsi комната генерируется автоматически.{NC}")
        _box_row(f"  {DIM}Просто нажмите Enter.{NC}")
        _box_bottom()
        # meet.jit.si с 2026 требует auth-токен («token required» на XMPP
        # SASL) — держим meet.jitsi.ru, как в v1 (проверен в бою);
        # self-hosted инстансы — docs/jitsi.instances.yaml форка.
        room_id = f"https://meet.jitsi.ru/{secrets.token_hex(8)}"
        _info(f"Сгенерирована комната: {room_id}")
        return room_id

    if carrier == "salutejazz":
        _box_top("SaluteJazz — комната")
        _box_row(f"  {DIM}olcrtc умеет создавать комнату SaluteJazz сам{NC}")
        _box_row(f"  {DIM}(анонимный POST, формат <code>:<password>).{NC}")
        _box_bottom()
        try:
            ch = input(f"{CYAN}  [1] Сгенерировать автоматически / [2] Вставить вручную [1]:{NC} ").strip() or "1"
        except (EOFError, KeyboardInterrupt):
            return None
        if ch == "1":
            room_id = _salutejazz_gen_room()
            if room_id:
                _success(f"Сгенерирована комната: {room_id}")
                return room_id
            _warn("Автогенерация не удалась (core не собран/сеть) — введите вручную")
        room_id = input(f"{CYAN}  Комната <code>:<password> (или ID):{NC} ").strip()
        if room_id:
            return room_id
        _warn("Комната не указана")
        return None

    # telemost / wbstream / vkcalls / mtslink — ручное создание.
    _box_top(f"Комната {carrier_title}")
    _box_row(f"  {YELLOW}Комнату нужно создать вручную:{NC}")
    _box_row(f"  {CYAN}{ROOM_CREATE_URL.get(carrier, '?')}{NC}")
    _box_row(f"  {DIM}Откройте сервис, начните звонок/встречу{NC}")
    _box_row(f"  {DIM}и скопируйте ID/ссылку комнаты из URL.{NC}")
    _box_sep()
    if carrier == "wbstream":
        _box_row(f"  {DIM}WB Stream: https://stream.wb.ru/room/<ROOM_ID>{NC}")
        _box_row(f"  {DIM}ROOM_ID — последняя часть URL после /room/{NC}")
    elif carrier == "vkcalls":
        _box_row(f"  {DIM}VK Calls: ссылка входа https://vk.ru/call/join/<id>{NC}")
        _box_row(f"  {DIM}— вставляется как есть{NC}")
    elif carrier == "mtslink":
        _box_row(f"  {DIM}МТС Линк: постоянная встреча https://my.mts-link.ru/j/<owner>/<event>{NC}")
        _box_row(f"  {DIM}— вставляется как есть (гость входит без организатора){NC}")
    _box_bottom()
    try:
        room_id = input(f"{CYAN}  Вставьте комнату/ссылку:{NC} ").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    if not room_id:
        _warn("Комната не указана")
        return None
    return room_id


def _ask_location_name(existing_names: list) -> str | None:
    """Имя локации (уникальное, латиница/цифры/дефис)."""
    print()
    _box_top("Имя location")
    _box_row(f"  {DIM}Имя используется в OlcBox URI ($name в конце) и в панели.{NC}")
    _box_row(f"  {DIM}Должно быть уникальным. Допустимы латиница, цифры, дефис.{NC}")
    _box_bottom()
    try:
        name = input(f"{CYAN}  Имя location:{NC} ").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    if not name:
        _warn("Имя не указано")
        return None
    if name in existing_names:
        _warn(f"Имя '{name}' уже существует — выберите другое")
        return None
    if not re.match(r'^[a-zA-Z0-9_-]+$', name):
        _warn("Имя содержит недопустимые символы (только латиница, цифры, дефис, подчёркивание)")
        return None
    return name


def _ask_payload(transport: str) -> dict:
    """Пресеты payload по транспорту (для vp8 — как раньше)."""
    presets = TRANSPORT_PAYLOAD_PRESETS.get(transport)
    payload = dict(TRANSPORT_PAYLOADS.get(transport, {}))
    if not presets:
        return payload
    print()
    _box_top("Пресет производительности")
    for k, (title, _pl, hint) in presets.items():
        _box_item(k, f"{title}  {DIM}— {hint}{NC}")
    _box_bottom()
    try:
        ch = input(f"{CYAN}  Пресет [1]:{NC} ").strip() or "1"
    except (EOFError, KeyboardInterrupt):
        return payload
    if ch in presets:
        payload = dict(presets[ch][1])
    return payload


def _collect_location(existing_names: list) -> dict | None:
    """Интерактивно собирает параметры новой локации.

    Returns: {name, carrier, transport, room_id, key, payload} или None.
    """
    carrier = _ask_carrier()
    if not carrier:
        return None
    transport = _ask_transport(carrier)
    if not transport:
        return None
    room_id = _ask_room_id(carrier)
    if not room_id:
        return None
    name = _ask_location_name(existing_names)
    if not name:
        return None
    payload = _ask_payload(transport)
    key = secrets.token_hex(32)
    return {
        "name": name,
        "carrier": carrier,
        "transport": transport,
        "room_id": room_id,
        "key": key,
        "payload": payload,
    }


def _flow_tunnels() -> None:
    """Управление туннелями (olcrtc-инбаундами) через панель."""
    while True:
        st = _sync_state_from_panel()
        locations = st.get("locations", [])

        print()
        _box_top("⚙️  Туннели olcRTC (инбаунды панели lucx-ui)")
        _box_row()
        _box_row(f"  {BOLD}Текущие туннели ({len(locations)}):{NC}")
        if not locations:
            _box_row(f"  {DIM}  (нет — добавьте первый){NC}")
        else:
            for i, loc in enumerate(locations, 1):
                carrier_title = next((t for k, (c, t, _) in CARRIERS.items() if c == loc.get("carrier", "")), loc.get("carrier", "?"))
                mark = f"{GREEN}●{NC}" if loc.get("enabled", True) else f"{RED}○{NC}"
                _box_row(f"  {GREEN}[{i}]{NC} {mark} {BOLD}{loc.get('name', '?')}{NC}  {DIM}— {carrier_title}/{loc.get('transport', '?')}, room={str(loc.get('room_id', '?'))[:40]}{NC}")
        _box_sep()
        _box_item("1", f"{GREEN}➕  Добавить туннель{NC}")
        if locations:
            _box_item("2", f"{YELLOW}🗑️  Удалить туннель{NC}")
            _box_item("3", "✏️  Изменить туннель")
            _box_item("4", "⏯️  Вкл/выкл туннель")
            _box_item("5", "📄  Показать все OlcBox URI")
        _box_row()
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if ch in ("q", ""):
            return

        if ch == "1":
            existing_names = [loc.get("name", "") for loc in locations]
            new_loc = _collect_location(existing_names)
            if not new_loc:
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            print()
            _info(f"Создаю инбаунд '{new_loc['name']}' ({new_loc['carrier']}/{new_loc['transport']})...")
            ib = _api_add_inbound(new_loc)
            if ib:
                loc_out = dict(new_loc)
                loc_out["id"] = ib.get("id")
                loc_out["uri"] = _generate_olcbox_uri(
                    new_loc["carrier"], new_loc["transport"], new_loc["room_id"],
                    new_loc["key"], new_loc["name"], new_loc.get("payload"))
                _success("Туннель создан, сайдкар olcrtc поднят панелью!")
                print()
                _box_top("✅ Туннель добавлен")
                _box_row(f"  {BOLD}Имя:{NC}        {loc_out['name']}")
                _box_row(f"  {BOLD}Carrier:{NC}    {loc_out['carrier']}")
                _box_row(f"  {BOLD}Transport:{NC}  {loc_out['transport']}")
                _box_row(f"  {BOLD}Room ID:{NC}    {loc_out['room_id']}")
                _box_row(f"  {BOLD}Key:{NC}        {loc_out['key']}")
                _box_sep()
                _box_row(f"  {BOLD}OlcBox URI:{NC}")
                _box_row(f"  {CYAN}{loc_out['uri']}{NC}")
                _box_bottom()
            else:
                _warn("Панель отклонила инбаунд — см. ошибку выше")
            input(f"{BLUE}  Нажмите Enter...{NC}")

        elif ch == "2" and locations:
            print()
            try:
                idx_str = input(f"{CYAN}  Номер туннеля для удаления:{NC} ").strip()
                idx = int(idx_str) - 1
            except (ValueError, EOFError, KeyboardInterrupt):
                _warn("Неверный номер")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            if idx < 0 or idx >= len(locations):
                _warn("Номер вне диапазона")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            loc = locations[idx]
            confirm = input(f"  {RED}Удалить '{loc.get('name', '?')}'? [y/N]:{NC} ").strip().lower()
            if confirm not in ("y", "yes", "д", "да"):
                _info("Отменено")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            if _api_del_inbound(loc.get("id")):
                _success(f"Туннель '{loc.get('name')}' удалён (сайдкар снят панелью)")
            else:
                _warn("Панель отклонила удаление")
            input(f"{BLUE}  Нажмите Enter...{NC}")

        elif ch == "3" and locations:
            print()
            try:
                idx_str = input(f"{CYAN}  Номер туннеля для изменения:{NC} ").strip()
                idx = int(idx_str) - 1
            except (ValueError, EOFError, KeyboardInterrupt):
                _warn("Неверный номер")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            if idx < 0 or idx >= len(locations):
                _warn("Номер вне диапазона")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            old_loc = locations[idx]
            other_names = [loc.get("name", "") for i, loc in enumerate(locations) if i != idx]
            new_loc = _collect_location(other_names)
            if not new_loc:
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            print()
            _info(f"Изменяю туннель '{old_loc.get('name')}' → '{new_loc['name']}'...")
            if _api_update_inbound(old_loc.get("id"), new_loc):
                _success("Туннель изменён (сайдкар перезапущен панелью)")
            else:
                _warn("Панель отклонила изменение")
            input(f"{BLUE}  Нажмите Enter...{NC}")

        elif ch == "4" and locations:
            print()
            try:
                idx_str = input(f"{CYAN}  Номер туннеля для вкл/выкл:{NC} ").strip()
                idx = int(idx_str) - 1
            except (ValueError, EOFError, KeyboardInterrupt):
                continue
            if idx < 0 or idx >= len(locations):
                _warn("Номер вне диапазона")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            loc = locations[idx]
            new_state = not loc.get("enabled", True)
            if _api_set_inbound_enable(loc.get("id"), new_state):
                _success(f"Туннель '{loc.get('name')}': {'включён' if new_state else 'выключен'}")
            else:
                _warn("Панель отклонила переключение")
            input(f"{BLUE}  Нажмите Enter...{NC}")

        elif ch == "5" and locations:
            print()
            _box_top("📄 Все OlcBox URI")
            _box_row()
            for i, loc in enumerate(locations, 1):
                carrier_title = next((t for k, (c, t, _) in CARRIERS.items() if c == loc.get("carrier", "")), loc.get("carrier", "?"))
                _box_row(f"  {GREEN}[{i}]{NC} {BOLD}{loc.get('name', '?')}{NC}  {DIM}({carrier_title}/{loc.get('transport', '?')}){NC}")
                _box_row(f"  {CYAN}{loc.get('uri', '?')}{NC}")
                _box_row()
            _box_sep()
            _box_row(f"  {DIM}Panel: {_panel_url_for_display()}{NC}")
            _box_bottom()
            input(f"{BLUE}  Нажмите Enter...{NC}")


# =============================================================================
#  TUI: КЛИЕНТЫ И ПОДПИСКИ
# =============================================================================
def _panel_url_for_display() -> str:
    st = _load_state()
    p = _panel_cfg(st)
    ip = _get_public_ip() or "SERVER_IP"
    bp = (p.get("base_path") or "").strip("/")
    return f"http://{ip}:{p.get('port', '?')}/{bp}"


def _flow_clients() -> None:
    """Клиенты и подписки (sub-сервер панели)."""
    while True:
        st = _sync_state_from_panel()
        clients = st.get("clients", [])
        locations = st.get("locations", [])

        print()
        _box_top("👥 Клиенты и подписки olcRTC")
        _box_row()
        _box_row(f"  {BOLD}Клиенты ({len(clients)}):{NC}")
        if not clients:
            _box_row(f"  {DIM}  (нет — добавьте первого){NC}")
        else:
            for i, c in enumerate(clients, 1):
                quota = f"{_fmt_size((c.get('up', 0) or 0) + (c.get('down', 0) or 0))}"
                limit = f"/{_fmt_size((c.get('total_gb', 0) or 0) * 1024**3)}" if c.get("total_gb") else " (безлимит)"
                _box_row(f"  {GREEN}[{i}]{NC} {BOLD}{c.get('email', '?')}{NC}  {DIM}subId={c.get('sub_id', '?')}, трафик {quota}{limit}{NC}")
        _box_sep()
        _box_row(f"  {DIM}Подписки: {SUB_REFRESH_DEFAULT} refresh; формат панели + sub v1 (ghostlane){NC}")
        _box_row()
        _box_item("1", f"{GREEN}➕  Добавить клиента{NC}")
        if clients:
            _box_item("2", f"{YELLOW}🗑️  Удалить клиента{NC}")
            _box_item("3", "🔗  Показать sub-URL всех клиентов")
            _box_item("4", "📦  Экспорт sub v1 файла (ghostlane-контракт)")
        _box_row()
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if ch in ("q", ""):
            return

        if ch == "1":
            print()
            try:
                email = input(f"{CYAN}  Имя клиента (email):{NC} ").strip()
            except (EOFError, KeyboardInterrupt):
                continue
            if not email:
                _warn("Имя не указано")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            try:
                sub_id = input(f"{CYAN}  SubId [Enter=авто]:{NC} ").strip() or secrets.token_hex(8)
                gb_str = input(f"{CYAN}  Квота в ГБ [Enter=безлимит]:{NC} ").strip()
                days_str = input(f"{CYAN}  Срок в днях [Enter=бессрочно]:{NC} ").strip()
            except (EOFError, KeyboardInterrupt):
                continue
            try:
                total_gb = int(float(gb_str)) if gb_str else 0
            except ValueError:
                total_gb = 0
            try:
                expiry_days = int(days_str) if days_str else 0
            except ValueError:
                expiry_days = 0
            if not locations:
                _warn("Нет olcrtc-инбаундов — сначала создайте туннель")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            inbound_ids = [loc.get("id") for loc in locations]
            _info(f"Добавляю клиента {email} на {len(inbound_ids)} туннель(ей)...")
            if _api_add_client(email, sub_id, inbound_ids, total_gb, expiry_days):
                _success(f"Клиент создан; sub-URL: {_sub_url(sub_id)}")
            input(f"{BLUE}  Нажмите Enter...{NC}")

        elif ch == "2" and clients:
            print()
            try:
                idx_str = input(f"{CYAN}  Номер клиента для удаления:{NC} ").strip()
                idx = int(idx_str) - 1
            except (ValueError, EOFError, KeyboardInterrupt):
                continue
            if idx < 0 or idx >= len(clients):
                _warn("Номер вне диапазона")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            c = clients[idx]
            confirm = input(f"  {RED}Удалить '{c.get('email')}'? [y/N]:{NC} ").strip().lower()
            if confirm not in ("y", "yes", "д", "да"):
                _info("Отменено")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            if _api_del_client(c.get("email", "")):
                _success(f"Клиент '{c.get('email')}' удалён")
            else:
                _warn("Панель отклонила удаление")
            input(f"{BLUE}  Нажмите Enter...{NC}")

        elif ch == "3" and clients:
            print()
            _box_top("🔗 Sub-URL клиентов")
            _box_row()
            for c in clients:
                _box_row(f"  {BOLD}{c.get('email', '?')}{NC}  {DIM}(subId={c.get('sub_id', '?')}){NC}")
                _box_row(f"  {CYAN}{_sub_url(c.get('sub_id', ''))}{NC}")
                _box_row()
            _box_bottom()
            input(f"{BLUE}  Нажмите Enter...{NC}")

        elif ch == "4" and clients:
            # Экспорт sub v1 (контракт ghostlane/sub.ru.md) для клиента.
            print()
            try:
                idx_str = input(f"{CYAN}  Номер клиента для экспорта sub v1:{NC} ").strip()
                idx = int(idx_str) - 1
            except (ValueError, EOFError, KeyboardInterrupt):
                continue
            if idx < 0 or idx >= len(clients):
                _warn("Номер вне диапазона")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            c = clients[idx]
            st2 = _sync_state_from_panel()
            locations2 = st2.get("locations", [])
            ip = _get_public_ip() or ""
            entries = [{
                "uri": loc.get("uri", ""),
                "name": loc.get("name", ""),
                "ip": ip,
                "comment": f"{loc.get('carrier')}/{loc.get('transport')}",
            } for loc in locations2]
            text = _generate_sub_v1_text(
                sub_name=f"Chimera olcRTC {c.get('sub_id', '')}",
                refresh=SUB_REFRESH_DEFAULT,
                used_bytes=int(c.get("up", 0) or 0) + int(c.get("down", 0) or 0),
                total_bytes=int(c.get("total_gb", 0) or 0) * 1024**3,
                entries=entries,
            )
            SUB_EXPORT_DIR.mkdir(parents=True, exist_ok=True)
            out_file = SUB_EXPORT_DIR / f"{c.get('sub_id', 'client')}.txt"
            out_file.write_text(text)
            print()
            _box_top(f"📦 Sub v1 → {out_file}")
            _box_row()
            for line in text.splitlines()[:14]:
                _box_row(f"  {DIM}{line[:110]}{NC}")
            _box_bottom()
            input(f"{BLUE}  Нажмите Enter...{NC}")


# =============================================================================
#  TUI: СТАТУС / ЛОГИ
# =============================================================================
def _sidecar_process_for(inbound_id: int) -> bool:
    """Жив ли сайдкар olcrtc-{id} (процесс с tunnel/olcrtc-{id}.yaml)."""
    r = _run(["pgrep", "-af", "olcrtc"], capture=True, check=False, timeout=10)
    for line in (r.stdout or "").splitlines():
        if re.search(rf"olcrtc-{int(inbound_id)}\.yaml", line):
            return True
    return False


def _flow_status() -> None:
    print()
    active = _panel_service_active()
    st = _load_state()
    p = _panel_cfg(st)
    _box_top("📊 Статус olcRTC (панель lucx-ui)")
    _box_row(f"  Панель:    {GREEN+'● активна' if active else RED+'○ остановлена'}{NC}"
             f"  {DIM}({PANEL_SERVICE}, порт {p.get('port', '?')}){NC}")
    _box_row(f"  Core:      {GREEN if _olcrtc_installed() else RED}{'● собран' if _olcrtc_installed() else '○ нет'}{NC}"
             f"  {DIM}(коммит {st.get('core_commit', '?')}){NC}")
    sub = p.get("sub", {})
    _box_row(f"  Sub-сервер: {GREEN if sub.get('enabled') else YELLOW}{'● ' + str(sub.get('port', MGR_PORT)) if sub.get('enabled') else '○ выключен'}{NC}")

    if active:
        locations = _api_olcrtc_inbounds()
        clients = _api_list_clients()
        _box_sep()
        _box_row(f"  {BOLD}Туннели ({len(locations)}):{NC}")
        for ib in locations:
            loc = _inbound_to_location(ib)
            side = _sidecar_process_for(ib.get("id", -1))
            mark = f"{GREEN}● туннель/сайдкар жив{NC}" if side and loc.get("enabled") else (
                f"{YELLOW}○ сайдкар не найден{NC}" if loc.get("enabled") else f"{DIM}отключён{NC}")
            _box_row(f"    {loc.get('name')}: {mark}  {DIM}({loc.get('carrier')}/{loc.get('transport')}){NC}")
        _box_row(f"  {BOLD}Клиенты ({len(clients)}):{NC}")
        for c in clients[:8]:
            _box_row(f"    {c.get('email', '?')}  {DIM}subId={c.get('subId', '?')}{NC}")
        if len(clients) > 8:
            _box_row(f"    {DIM}...и ещё {len(clients) - 8}{NC}")
    _box_bottom()
    input(f"{BLUE}  Нажмите Enter...{NC}")


def _flow_logs() -> None:
    """Логи: journalctl панели + сайдкаров olcrtc."""
    print()
    _box_top("📋 Логи olcRTC (journalctl панели)")
    r = _run(["journalctl", "-u", PANEL_SERVICE, "-n", "300", "--no-pager"],
             capture=True, check=False, timeout=30)
    lines = [ln for ln in (r.stdout or "").splitlines()
             if "olcrtc" in ln.lower()][-40:]
    if not lines:
        _box_row(f"  {DIM}(пусто или панель не запущена){NC}")
    else:
        for ln in lines:
            _box_row(f"  {DIM}{ln[:120]}{NC}")
    _box_bottom()
    input(f"{BLUE}  Нажмите Enter...{NC}")


# =============================================================================
#  TUI: ГАЙД
# =============================================================================
def _show_guide() -> None:
    os.system("clear")
    print()
    _box_top("📖 olcRTC — как это работает (v2.0)")
    _box_row(f"  {DIM}TCP-over-WebRTC: маскирует трафик под видеозвонок{NC}")
    _box_row(f"  {DIM}в белосписочных сервисах. Обход блокировок.{NC}")
    _box_sep()
    _box_row(f"  {BOLD}Архитектура:{NC}")
    _box_row(f"  {WHITE}olcrtc core — форк ghostlane-project/olcrtc (proofkit){NC}")
    _box_row(f"  {WHITE}lucx-ui — панель (форк 3x-ui, протокол-инбаунд «olcrtc»){NC}")
    _box_row(f"  {WHITE}Панель сама супервизит olcrtc-сайдкары и отдаёт подписки.{NC}")
    _box_row(f"  {WHITE}Химера управляет туннелями/клиентами через REST API панели.{NC}")
    _box_sep()
    _box_row(f"  {BOLD}Провайдеры (6):{NC}")
    _box_row(f"  {CYAN}WB Stream{NC}   {DIM}— vp8/sei/video (гост-токен без data){NC}")
    _box_row(f"  {CYAN}Jitsi{NC}      {DIM}— все 4 транспорта, комната авто{NC}")
    _box_row(f"  {CYAN}Телемост{NC}   {DIM}— vp8 стабилен{NC}")
    _box_row(f"  {CYAN}SaluteJazz{NC} {DIM}— datachannel, комната авто (mode: gen){NC}")
    _box_row(f"  {CYAN}VK Calls{NC}   {DIM}— vp8/video, ссылка vk.ru/call/join/<id>{NC}")
    _box_row(f"  {CYAN}МТС Линк{NC}  {DIM}— vp8, встреча my.mts-link.ru/j/...{NC}")
    _box_row(f"  {DIM}(max/none — только CLI core, панель их не принимает){NC}")
    _box_sep()
    _box_row(f"  {BOLD}Что получает пользователь:{NC}")
    _box_row(f"  {WHITE}1. Веб-панель lucx-ui (порт/креды — в меню «Показать URI»){NC}")
    _box_row(f"  {WHITE}2. OlcBox URI для клиента: olcrtc://…{NC}")
    _box_row(f"  {WHITE}3. Подписки: sub-сервер панели + экспорт sub v1{NC}")
    _box_sep()
    _box_row(f"  {BOLD}Клиенты:{NC}")
    _box_row(f"  {WHITE}OlcBox / owenclave — вводит URI или URL подписки.{NC}")
    _box_row(f"  {WHITE}ghostlane — KMP-клиент (Android/Desktop/CLI),{NC}")
    _box_row(f"  {WHITE}подписки sub v1 + olcRTC+VLESS/HySteria2 и др.{NC}")
    _box_sep()
    _box_row(f"  {BOLD}Транспорт (скорость по убыванию):{NC}")
    _box_row(f"  {DIM}datachannel > vp8channel > seichannel > videochannel{NC}")
    _box_sep()
    _box_row(f"  {YELLOW}Wire: OLC2 + OLVC v5 — сервер и клиенты комнаты{NC}")
    _box_row(f"  {YELLOW}должны быть на совместимых сборках (v0.15+).{NC}")
    _box_row(f"  {YELLOW}Панель lucx-ui: GPL-3.0 + PolyForm-NC (коммерческое{NC}")
    _box_row(f"  {YELLOW}использование — по письменному разрешению автора).{NC}")
    _box_bottom()
    input(f"{BLUE}  Нажмите Enter...{NC}")


# =============================================================================
#  ГЛАВНОЕ МЕНЮ
# =============================================================================
def do_olcrtc_menu() -> None:
    """Интерактивное управление olcRTC: установка, настройка, статус."""
    while True:
        st = _load_state()
        p = _panel_cfg(st)
        installed = _olcrtc_installed() or p.get("installed")
        locations = st.get("locations", [])
        configured = len(locations) > 0
        active = _panel_service_active() if p.get("installed") else False
        old_manager = _old_manager_detected() and not st.get("migrated_from_manager")

        os.system("clear")
        print()
        _box_top("📹 olcRTC — ТУННЕЛЬ ПОД ВИДЕОЗВОНОК (v2.0)")
        _box_row(f"  {DIM}TCP-over-WebRTC в WB Stream / Jitsi / Телемост /{NC}")
        _box_row(f"  {DIM}SaluteJazz / VK Calls / МТС Линк. Панель lucx-ui.{NC}")
        _box_sep()
        if not installed:
            _box_row(f"  Статус: {RED}не установлен{NC}")
        else:
            _box_row(f"  Core:     {GREEN}● собран{NC}  {DIM}({st.get('core_commit', '?')}){NC}")
            _box_row(f"  Панель:   {GREEN if active else YELLOW}{'● active' if active else '○ stopped'}{NC}"
                     f"  {DIM}({PANEL_SERVICE} :{p.get('port', '?')}){NC}")
            if configured:
                _box_row(f"  Туннели:  {GREEN}{len(locations)}{NC}  {DIM}(см. «Статус»){NC}")
                _box_row(f"  Panel:    {CYAN}{_panel_url_for_display()}{NC}")
                for loc in locations[:3]:
                    carrier_title = next((t for k, (c, t, _) in CARRIERS.items() if c == loc.get("carrier", "")), loc.get("carrier", "?"))
                    _box_row(f"  {DIM}  • {loc.get('name', '?')} — {carrier_title}/{loc.get('transport', '?')}{NC}")
                if len(locations) > 3:
                    _box_row(f"  {DIM}  • ...и ещё {len(locations) - 3}{NC}")
            else:
                _box_row(f"  Туннели:  {DIM}нет (нужно настроить){NC}")
        if old_manager:
            _box_row(f"  {YELLOW}⚠ Обнаружен старый BigDaddy-manager — доступна миграция{NC}")
        _box_sep()

        if not installed:
            _box_item("1", "📥 Установить (core форк + панель lucx-ui)")
        else:
            _box_item("1", "🔄 Обновить (core + панель)")
        _box_item("2", "📖 Гайд — как это работает")
        if installed:
            _box_item("3", "⚙️  Туннели (добавить/удалить/изменить/вкл-выкл)")
        if p.get("installed") and active:
            _box_item("4", "👥 Клиенты и подписки (sub-URL, квоты, sub v1)")
            _box_item("5", "📊 Статус (панель + сайдкары)")
            _box_item("6", "📋 Логи olcRTC")
            _box_item("7", "📄 Показать все OlcBox URI и креды")
        if old_manager:
            _box_item("8", f"{YELLOW}🚚 Мигрировать со старого manager{NC}")
        if p.get("installed"):
            if active:
                _box_item("9", f"{YELLOW}⏸️  Остановить панель{NC}")
            else:
                _box_item("9", f"{GREEN}▶️  Запустить панель{NC}")
            _box_item("0", f"{RED}🗑️  Удалить полностью{NC}")
        _box_row()
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except KeyboardInterrupt:
            break

        if ch in ("q", ""):
            break

        if ch == "1":
            print()
            if _install_or_update():
                _success("olcRTC установлен/обновлён (core форка + панель lucx-ui)")
            else:
                _error("Установка не удалась — см. сообщения выше")
            input(f"{BLUE}  Нажмите Enter...{NC}")

        elif ch == "2":
            _show_guide()

        elif ch == "3" and installed:
            if not (p.get("installed") and active):
                _warn("Панель не активна — запустите её (пункт 9) или установите")
                input(f"{BLUE}  Нажмите Enter...{NC}")
                continue
            _flow_tunnels()

        elif ch == "4" and p.get("installed") and active:
            _flow_clients()

        elif ch == "5" and p.get("installed"):
            _flow_status()

        elif ch == "6" and p.get("installed"):
            _flow_logs()

        elif ch == "7" and configured:
            print()
            _box_top("📄 OlcBox URI и креды")
            _box_row(f"  Panel URL:  {CYAN}{_panel_url_for_display()}{NC}")
            _box_row(f"  User:       {CYAN}{p.get('username', 'admin')}{NC}")
            _box_row(f"  Password:   {YELLOW}{p.get('password', '?')}{NC}")
            _box_row(f"  API Token:  {DIM}{(p.get('api_token', '') or '?')[:24]}…{NC}")
            _box_row(f"  Sub-URL:    {CYAN}{_sub_url('SUB_ID')}{NC}")
            _box_sep()
            _box_row(f"  {BOLD}Туннели ({len(locations)}):{NC}")
            _box_row()
            for i, loc in enumerate(locations, 1):
                carrier_title = next((t for k, (c, t, _) in CARRIERS.items() if c == loc.get("carrier", "")), loc.get("carrier", "?"))
                _box_row(f"  {GREEN}[{i}]{NC} {BOLD}{loc.get('name', '?')}{NC}  {DIM}({carrier_title}/{loc.get('transport', '?')}){NC}")
                _box_row(f"  {CYAN}{loc.get('uri', '?')}{NC}")
                _box_row(f"  {DIM}Room ID: {loc.get('room_id', '?')}{NC}")
                _box_row(f"  {DIM}Key:     {loc.get('key', '?')}{NC}")
                _box_row()
            _box_bottom()
            input(f"{BLUE}  Нажмите Enter...{NC}")

        elif ch == "8" and old_manager:
            _flow_migrate()

        elif ch == "9" and p.get("installed"):
            print()
            if active:
                _info("Останавливаю панель...")
                _run(["systemctl", "stop", PANEL_SERVICE],
                     check=False, quiet=True, timeout=30)
                time.sleep(1)
                _success(f"Панель остановлена (сайдкары olcrtc сняты)")
            else:
                _info("Запускаю панель...")
                _run(["systemctl", "start", PANEL_SERVICE],
                     check=False, quiet=True, timeout=60)
                time.sleep(3)
                if _panel_service_active():
                    _success("Панель запущена (сайдкары восстановятся автоматически)")
                else:
                    _warn("Панель не поднялась — проверьте: journalctl -u x-ui -n 30")
            input(f"{BLUE}  Нажмите Enter...{NC}")

        elif ch == "0" and p.get("installed"):
            print()
            confirm = input(f"  {RED}Полностью удалить olcRTC (core, панель, конфиги)? [y/N]:{NC} ").strip().lower()
            if confirm in ("y", "yes", "д", "да"):
                _uninstall_panel()
                OLC_BIN.unlink(missing_ok=True)
                st2 = _load_state()
                st2["installed"] = False
                st2["core_commit"] = ""
                st2["locations"] = []
                st2["clients"] = []
                st2["panel"] = _default_state()["panel"]
                _save_state(st2)
                shutil.rmtree(SUB_EXPORT_DIR, ignore_errors=True)
                _success("olcRTC полностью удалён")
            else:
                _info("Отменено")
            input(f"{BLUE}  Нажмите Enter...{NC}")

        else:
            _warn("Неверный выбор")
            time.sleep(1)
