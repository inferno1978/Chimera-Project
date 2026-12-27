"""
chimera/modules/vpscp.py
───────────────────────────────────────────────────────────────────────────────
VPS Manager Telegram Bot (tgbotvpscp by jatixs, GPLv3) — полная интеграция
в Химеру: установка/обновление/сервис/nginx-front/TUI-меню.

ЧТО ЭТО: вендоренная копия апстрима лежит в vendor/tgbotvpscp (1.29.0,
upstream-коммит caa2d2b). Модуль разворачивает её на хост в /opt/tg-bot
КАК В ОРИГИНАЛЕ: systemd-режим (venv + 20+ pip-пакетов из requirements.txt
апстрима — ЕДИНСТВЕННОЕ место в Химере с внешними зависимостями; бот живёт
в собственном venv и собственным кодом, Химера его stdlib-ядро не трогает),
юниты tg-bot + tg-watchdog, aerich-миграции, manage-CLI (tgcp-bot),
WebUI/PWA на 127.0.0.1:<web_port> наружу через nginx front (канон B4/WPP/
LibreChat: LE или self-signed TLS). Установка воспроизводит deploy.sh
апстрима шаг-в-шаг (staging-swap с сохранением state-каталогов, .env 600,
Fernet-ключ, installstate, runtime_guard, OnFailure-watchdog, tgcp-bot).

ПАРТНЁРЫ (только ленивые импорты — против циклов):
  • chimera.modules.panel_nginx_front — TLS-фронт для WebUI;
  • chimera.modules.port_registry    — SERVICE_VPSCP_WEB / SERVICE_VPSCP_NGINX
    (+ port_get_conflicts при выборе порта, port_register/port_unregister);
  • chimera._core                    — state.json / цвета (через _core_module()).

UI-КАНОН (требование владельца: «в стиле проекта — рамки, боксы,
оформление»; эталон — triple_panel): весь интерактивный вывод установки/
обновления/удаления — строками бокса box_renderer, вводы — через
_box_ask ВНУТРИ рамки, выбор портов — самостоятельные мини-боксы
(_ask_port: port_registry-валидация с exclude_service, конфликты —
строками бокса, Q — отмена), внутренние хелперы тихие (ок, msg) —
сообщения печатает только флоу-функция. Хелперы модуля (_info/_ok/…)
остаются для пунктов меню без флоу-боксов (ctl/logs).

СОСТОЯНИЕ (state.json → ключ "vpscp", канон warp_pool-неймспейса):
  enabled, mode ("secure"|"root"), web_port, web_enabled, https_port,
  domain, url, version, installed_at.

Публичное API: do_vpscp_menu(), vpscp_install(), vpscp_update(),
vpscp_status(), vpscp_service_ctl(), vpscp_uninstall(), vpscp_installed().
"""
from __future__ import annotations

import base64
import fcntl
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

# ── box_renderer (только каркас рамки; строки-иконки и ввод — локальные,
#    канон triple_panel: ✓/⚠/→/✗ ВНУТРИ рамки, raw-варианты box_renderer
#    рвут колонку открытого бокса) ─────────────────────────────────────────
from chimera.modules.box_renderer import (
    _box_top, _box_sep, _box_bottom, _box_row, _box_item,
    _box_back, _box_desc, _box_kv,
)


# ── Цвета (канон tg_client_bot) ──────────────────────────────────────────────
def _detect_colors() -> dict:
    if sys.stdout.isatty():
        return dict(RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[1;33m',
                    CYAN='\033[0;36m', BLUE='\033[0;34m', BOLD='\033[1m',
                    DIM='\033[2m', WHITE='\033[1;37m', NC='\033[0m')
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BLUE',
                            'BOLD', 'DIM', 'WHITE', 'NC')}


_C = _detect_colors()
RED = _C['RED']; GREEN = _C['GREEN']; YELLOW = _C['YELLOW']; CYAN = _C['CYAN']
BLUE = _C['BLUE']; BOLD = _C['BOLD']; DIM = _C['DIM']; NC = _C['NC']


# ── Константы (все — module-level: тесты патчат целиком) ─────────────────────
STATE_KEY = "vpscp"

INSTALL_ROOT  = Path("/opt/tg-bot")
VENV_PATH     = INSTALL_ROOT / "venv"
ENV_FILE      = INSTALL_ROOT / ".env"
INSTALLSTATE  = INSTALL_ROOT / "installstate"
BOT_UNIT      = Path("/etc/systemd/system/tg-bot.service")
WATCHDOG_UNIT = Path("/etc/systemd/system/tg-watchdog.service")
CLI_WRAPPER   = Path("/usr/local/bin/tgcp-bot")
SERVICE_USER  = "tgbot"
DEPLOY_DIR    = Path("/var/lib/tgbot-deploy")

# Источник кода: вендоренная копия апстрима в репо Химеры.
VENDOR_SRC = Path(__file__).resolve().parents[2] / "vendor" / "tgbotvpscp"

BACKEND_DEFAULT_PORT = 8180   # WebUI backend (loopback; апстримный дефолт 8080
                              # занят под Telemt Panel — берём свободный)
FRONT_DEFAULT_PORT   = 8443   # nginx front (TLS наружу)

NGINX_SITE_NAME   = "tgbot-vpscp-nginx"
NGINX_STATE_FILE  = Path("/var/lib/xray-installer/vpscp_nginx_front.json")

# State-каталоги апстрима, переживают staging-swap (setup_repo_and_dirs).
# venv — НЕТ в списке апстрима (его update идёт git reset --hard на месте),
# но наш update делает staging-swap: venv обязан пережить редеплой (иначе
# aerich/pip пропадают); при свежей установке записи нет — no-op.
PRESERVE_DIRS = (
    "config", "logs", "custom", "modules/custom", "core/web/custom",
    "core/templates/custom", "migrations", "certbot-venv",
    ".backups", ".backup", "core/static/vendor", "venv",
)

# WebUI vendor-ассеты (download_vendor_assets апстрима): локальное имя →
# npm-спека (3 CDN: jsdelivr/fastly/unpkg) либо прямой URL.
WEB_ASSETS: dict = {
    "chart.js": "chart.js@latest/dist/chart.umd.min.js",
    "chartjs-plugin-zoom.min.js": "chartjs-plugin-zoom@latest/dist/chartjs-plugin-zoom.min.js",
    "crypto-js.min.js": "crypto-js@latest/crypto-js.min.js",
    "dompurify.min.js": "dompurify@latest/dist/purify.min.js",
    "sortable.min.js": "sortablejs@latest/Sortable.min.js",
    "telegram-login.js": "https://oauth.telegram.org/js/telegram-login.js",
    "telegram-web-app.js": "https://telegram.org/js/telegram-web-app.js",
    "TwemojiCountryFlags.woff2": "country-flag-emoji-polyfill@latest/dist/TwemojiCountryFlags.woff2",
    "xterm.js": "@xterm/xterm@latest/lib/xterm.js",
    "xterm.css": "@xterm/xterm@latest/css/xterm.css",
    "xterm-addon-fit.js": "@xterm/addon-fit@latest/lib/addon-fit.js",
    "xterm-addon-web-links.js": "@xterm/addon-web-links@latest/lib/addon-web-links.js",
}

ASSET_NPM_CDNS = (
    "https://cdn.jsdelivr.net/npm/{spec}",
    "https://fastly.jsdelivr.net/npm/{spec}",
    "https://unpkg.com/{spec}",
)

_LOG_FILE = Path("/var/log/chimera.log")


# ── Логирование (канон tg_client_bot) ────────────────────────────────────────
def _log(level: str, msg: str) -> None:
    try:
        _LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        clean = re.sub(r'\x1b\[[0-9;]*m', '', msg)
        with _LOG_FILE.open("a") as f:
            f.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [VPSCP] [{level}] {clean}\n")
    except Exception:
        pass


def _info(msg: str):  print(f"{CYAN}[INFO]{NC}  {msg}"); _log("INFO", msg)
def _ok(msg: str):    print(f"{GREEN}[OK]{NC}    {msg}"); _log("SUCCESS", msg)
def _warn(msg: str):  print(f"{YELLOW}[WARN]{NC}  {msg}"); _log("WARN", msg)
def _err(msg: str):   print(f"{RED}[ERR]{NC}   {msg}");   _log("ERROR", msg)


# ── Строки бокса с иконками (канон triple_panel:236-239) ────────────────────
def _box_ok(msg: str)   -> None: _box_row(f"  {GREEN}✓{NC}  {msg}")
def _box_warn(msg: str) -> None: _box_row(f"  {YELLOW}⚠{NC}  {msg}")
def _box_info(msg: str) -> None: _box_row(f"  {CYAN}→{NC}  {msg}")
def _box_err(msg: str)  -> None: _box_row(f"  {RED}✗{NC}  {msg}")


def _ask_box(label: str, default: str = "") -> str:
    """Ввод СТРОКОЙ ВНУТРИ бокса (канон triple_panel._box_ask, компакт-версия).

    TTY: приглашение — левой половиной строки рамки, после Enter печатается
    полная строка бокса со значением. Не-TTY (тесты/pipe): input() с пустым
    приглашением + готовая строка бокса (вывод детерминирован). EOF/Ctrl+C →
    default (диалоги обязаны выдерживать пайп — кейс смок-тестов).
    """
    label = (label or "").rstrip()
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    prompt = f"{CYAN}║{NC}  {CYAN}{label}{NC} " if interactive else ""
    try:
        val = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        val = ""
    shown = val if val else default
    _box_row(f"  {CYAN}{label}{NC} {shown}")
    return val or default


# ── _run: единая обёртка subprocess (канон warp._run) ────────────────────────
def _run(
    cmd: list,
    capture: bool = False,
    check: bool = False,
    quiet: bool = False,
    cwd: Optional[str] = None,
    env: Optional[dict] = None,
) -> subprocess.CompletedProcess:
    """ЕДИНСТВЕННАЯ точка subprocess модуля — патчится в тестах целиком."""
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
        return subprocess.CompletedProcess(cmd, 127, stdout="", stderr="")


# ── Ядро (лениво — против циклических импортов) ──────────────────────────────
def _core_module():
    import importlib
    return importlib.import_module("chimera._core")


# ── Состояние (state.json, ключ-неймспейс vpscp, канон warp_pool) ────────────
def _state_file() -> Path:
    try:
        core = _core_module()
        return Path(core.STATE_FILE)
    except Exception:
        return Path("/var/lib/xray-installer/state.json")


def _ensure_state_file() -> None:
    f = _state_file()
    if not f.exists():
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("{}", encoding="utf-8")
        try:
            os.chmod(f, 0o600)
        except OSError:
            pass


def vpscp_state() -> dict:
    """Читает ключ 'vpscp' из state.json (дефолты при отсутствии)."""
    defaults = {
        "enabled": False, "mode": "secure", "web_port": BACKEND_DEFAULT_PORT,
        "web_enabled": True, "https_port": FRONT_DEFAULT_PORT, "domain": "",
        "url": "", "version": "", "installed_at": "",
    }
    try:
        raw = json.loads(_state_file().read_text(encoding="utf-8"))
        saved = raw.get(STATE_KEY, {})
    except Exception:
        saved = {}
    if isinstance(saved, dict):
        defaults.update({k: v for k, v in saved.items() if k in defaults})
    return defaults


def _vpscp_state_save(cfg: dict) -> None:
    """Пишет ТОЛЬКО ключ 'vpscp' (flock, чужие ключи не трогаем)."""
    _ensure_state_file()
    f = _state_file()
    with f.open("r+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            fh.seek(0)
            raw = fh.read().strip()
            state = json.loads(raw) if raw else {}
            if not isinstance(state, dict):
                state = {}
            state[STATE_KEY] = cfg
            fh.seek(0)
            fh.truncate()
            fh.write(json.dumps(state, indent=2, ensure_ascii=False))
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _vpscp_edit(mutator: Callable[[dict], dict]) -> dict:
    cur = vpscp_state()
    new = mutator(dict(cur))
    _vpscp_state_save(new)
    return new


# ── .env бота (формат write_env_file deploy.sh, systemd-режим) ───────────────
def _env_parse(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k.strip()] = v.strip().strip('"')
    return out


def _env_read() -> dict:
    try:
        return _env_parse(ENV_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _fernet_key() -> str:
    """Fernet-ключ (base64url 32 случайных байт) — эквивалент
    cryptography.fernet.Fernet.generate_key() без импорта cryptography."""
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")


def _gen_password(n: int = 12) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    rng = random.SystemRandom()
    return "".join(rng.choice(alphabet) for _ in range(n))


def _env_write(cfg: dict, web: dict) -> Path:
    """Пишет .env бота — поля 1:1 write_env_file(deploy.sh, systemd).
    cfg: token/admin_id/admin_username/bot_name/client_id/client_secret/
         web_port/sentry_dsn/mode; web: enabled/https_port/domain/url."""
    version = _vendor_version()
    pass_ = web.get("initial_password", "") if web.get("enabled") else ""
    lines = [
        f'TG_BOT_TOKEN="{cfg.get("token", "")}"',
        f'TG_ADMIN_ID="{cfg.get("admin_id", "")}"',
        f'TG_ADMIN_USERNAME="{cfg.get("admin_username", "")}"',
        f'TG_BOT_NAME="{cfg.get("bot_name", "VPS Bot")}"',
        f'TG_CLIENT_ID="{cfg.get("client_id", "")}"',
        f'TG_CLIENT_SECRET="{cfg.get("client_secret", "")}"',
        f'DATA_ENCRYPTION_KEY="{cfg.get("data_key") or _fernet_key()}"',
        'WEB_SERVER_HOST="127.0.0.1"',
        f'WEB_SERVER_PORT="{web.get("web_port", BACKEND_DEFAULT_PORT)}"',
        f'WEB_PUBLIC_URL="{web.get("url", "")}"',
        f'WEB_DOMAIN="{web.get("domain", "")}"',
        f'HTTPS_PORT="{web.get("https_port", 443)}"',
        'HTTPS_EMAIL=""',
        f'WEB_TLS_MODE="{"external" if web.get("enabled") else "disabled"}"',
        'LEGACY_NODE_BRIDGE="false"',
        f'INSTALL_MODE="{cfg.get("mode", "secure")}"',
        'DEPLOY_MODE="systemd"',
        'TG_BOT_CONTAINER_NAME=""',
        f'ENABLE_WEB_UI="{str(bool(web.get("enabled"))).lower()}"',
        f'TG_WEB_INITIAL_PASSWORD="{pass_}"',
        'DEBUG="false"',
        f'SENTRY_DSN="{cfg.get("sentry_dsn", "")}"',
        f'INSTALLED_VERSION="{version}"',
        'COMPOSE_PROFILES=""',
        'DEFAULT_LANGUAGE="ru"',
    ]
    ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        os.chmod(ENV_FILE, 0o600)
    except OSError:
        pass
    # installstate (как в deploy.sh)
    try:
        INSTALLSTATE.write_text(
            f"install_mode={cfg.get('mode', 'secure')}\n"
            f"deploy_mode=systemd\n"
            f"installed_at={datetime.now().isoformat(timespec='seconds')}\n"
            f"version={version}\n"
            f"branch=vendor-chimera\n", encoding="utf-8")
    except OSError:
        pass
    return ENV_FILE


def _vendor_version() -> str:
    """Версия апстрима из бейджа README вендор-копии."""
    try:
        m = re.search(r"version-v(\d+\.\d+\.\d+)",
                      (VENDOR_SRC / "README.md").read_text(encoding="utf-8"))
        return m.group(1) if m else "unknown"
    except Exception:
        return "unknown"


# ── Установленность/статус ────────────────────────────────────────────────────
def vpscp_installed() -> bool:
    """Установка считается валидной при живом коде бота и .env."""
    return (INSTALL_ROOT / "bot.py").is_file() and ENV_FILE.is_file()


def _svc_active(svc: str) -> bool:
    r = _run(["systemctl", "is-active", "--quiet", svc], quiet=True)
    return r.returncode == 0


def _svc_uptime(svc: str) -> str:
    r = _run(["systemctl", "show", svc, "--property=ActiveEnterTimestamp",
              "--value"], capture=True, quiet=True)
    ts = (r.stdout or "").strip()
    return ts if ts else "—"


# ── WebUI vendor-ассеты ──────────────────────────────────────────────────────
def _asset_urls(name: str) -> list:
    """Список URL-кандидатов для ассета (npm-спека → 3 CDN; прямой URL как есть)."""
    spec = WEB_ASSETS[name]
    if spec.startswith("https://"):
        return [spec]
    return [tpl.format(spec=spec) for tpl in ASSET_NPM_CDNS]


def _download_vendor_assets(prev_vendor_dir: Optional[Path] = None) -> "tuple[bool, str]":
    """Скачивает web-vendor-ассеты в core/static/vendor (download_vendor_assets
    deploy.sh): CDN → fallback-CDN → пригодная локальная копия прежней
    установки. Тихая (канон triple_panel: вывод — в рамке флоу-функции);
    (ok, перечень неудавшихся ассетов)."""
    vendor_dir = INSTALL_ROOT / "core" / "static" / "vendor"
    vendor_dir.mkdir(parents=True, exist_ok=True)
    failed: list = []
    for name in WEB_ASSETS:
        dst = vendor_dir / name
        if dst.is_file() and dst.stat().st_size > 0:
            continue
        got = False
        tmp = dst.with_name(dst.name + ".part")
        for url in _asset_urls(name):
            r = _run(["curl", "-fsSL", "--proto", "=https",
                      "--connect-timeout", "5", "--max-time", "30",
                      "-o", str(tmp), url], quiet=True)
            if r.returncode == 0 and tmp.is_file() and tmp.stat().st_size > 0:
                tmp.replace(dst)
                got = True
                break
            tmp.unlink(missing_ok=True)
        if not got and prev_vendor_dir is not None:
            prev = prev_vendor_dir / name
            if prev.is_file() and prev.stat().st_size > 0:
                shutil.copy2(prev, dst)
                got = True
        if not got:
            failed.append(name)
    return (not failed), ", ".join(failed)


# ── Развёртывание кода (setup_repo_and_dirs deploy.sh, staging-swap) ─────────
def _deploy_source() -> "tuple[bool, str]":
    """Копирует вендор-дерево в staging, переносит state-каталоги прежней
    установки, атомарно меняет INSTALL_ROOT. Источник — vendor/tgbotvpscp
    репо Химеры (вместо git clone апстрима). Тихая: (ok, сообщение об ошибке)."""
    if not (VENDOR_SRC / "bot.py").is_file():
        return False, f"вендор-источник не найден: {VENDOR_SRC}"
    staging = Path(f"{INSTALL_ROOT}.staging.{os.getpid()}")
    previous = Path(f"{INSTALL_ROOT}.previous.{os.getpid()}")
    shutil.rmtree(staging, ignore_errors=True)
    shutil.rmtree(previous, ignore_errors=True)
    try:
        shutil.copytree(VENDOR_SRC, staging, symlinks=True,
                        ignore=shutil.ignore_patterns(".git"))
        for d in ("logs/bot", "logs/watchdog", "logs/node", "config"):
            (staging / d).mkdir(parents=True, exist_ok=True)
        # State-каталоги прежней установки переезжают в новую (1:1 deploy.sh)
        for rel in PRESERVE_DIRS:
            src = INSTALL_ROOT / rel
            if src.is_dir():
                shutil.copytree(src, staging / rel, dirs_exist_ok=True)
        if ENV_FILE.is_file():
            shutil.copy2(ENV_FILE, staging / ".env")
        if INSTALL_ROOT.is_dir():
            os.rename(INSTALL_ROOT, previous)
        os.rename(staging, INSTALL_ROOT)
        shutil.rmtree(previous, ignore_errors=True)
        return True, ""
    except OSError as e:
        # откат: вернуть previous на место, если live-каталога нет
        if previous.is_dir() and not INSTALL_ROOT.is_dir():
            try:
                os.rename(previous, INSTALL_ROOT)
            except OSError:
                pass
        shutil.rmtree(staging, ignore_errors=True)
        return False, f"развёртывание не удалось: {e}"


def _ensure_service_user() -> "tuple[bool, str]":
    """ensure_service_user deploy.sh: системный пользователь tgbot. Тихая."""
    if _run(["id", SERVICE_USER], quiet=True).returncode == 0:
        return True, ""
    r = _run(["useradd", "-r", "-U", "-s", "/bin/false",
              "-d", str(INSTALL_ROOT), SERVICE_USER], quiet=True)
    if r.returncode != 0:
        return False, f"useradd {SERVICE_USER} не удался"
    DEPLOY_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DEPLOY_DIR, 0o700)
        (DEPLOY_DIR / "service-uid").write_text(
            str(_run(["id", "-u", SERVICE_USER], capture=True, quiet=True).stdout or "").strip())
    except OSError:
        pass
    return True, ""


# ── venv + зависимости (install_systemd_logic deploy.sh) ─────────────────────
def _python3() -> str:
    return sys.executable or "/usr/bin/python3"


def _make_venv(as_user: bool) -> "tuple[bool, str]":
    """Создаёт venv и ставит requirements.txt апстрима (в venv — ядро Химеры
    не затрагивается). secure-режим: venv принадлежит пользователю tgbot.
    Тихая: (ok, сообщение об ошибке)."""
    if as_user:
        r = _run(["sudo", "-u", SERVICE_USER, _python3(), "-m", "venv",
                  str(VENV_PATH)], quiet=True)
    else:
        r = _run([_python3(), "-m", "venv", str(VENV_PATH)], quiet=True)
    if r.returncode != 0:
        return False, "python3 -m venv не удался (пакет python3-venv установлен?)"
    pip = str(VENV_PATH / "bin" / "pip")
    cmds = [
        [pip, "install", "--upgrade", "pip", "setuptools>=84.1.0", "wheel"],
        [pip, "install", "-r", str(INSTALL_ROOT / "requirements.txt")],
    ]
    for cmd in cmds:
        if as_user:
            rr = _run(["sudo", "-u", SERVICE_USER] + cmd, quiet=True)
        else:
            rr = _run(cmd, quiet=True)
        if rr.returncode != 0:
            return False, "pip install не удался: " + " ".join(cmd[:3]) + "…"
    return True, ""


# ── systemd-юниты (create_and_start_service + configure_watchdog_service) ────
def _bot_unit_text(mode: str) -> str:
    user = SERVICE_USER if mode == "secure" else "root"
    return (
        "[Unit]\n"
        "Description=Telegram Bot\n"
        "After=network.target\n"
        "OnFailure=tg-watchdog.service\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={user}\n"
        f"WorkingDirectory={INSTALL_ROOT}\n"
        f"EnvironmentFile={ENV_FILE}\n"
        "ExecStart=/usr/bin/python3 .runtime_guard.py agent\n"
        "Restart=always\n"
        "SuccessExitStatus=75\n"
        "RestartSec=5\n"
        "TimeoutStopSec=20\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _watchdog_unit_text(mode: str) -> str:
    user = SERVICE_USER if mode == "secure" else "root"
    return (
        "[Unit]\n"
        "Description=Наблюдатель\n"
        "After=network.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"User={user}\n"
        f"WorkingDirectory={INSTALL_ROOT}\n"
        f"EnvironmentFile={ENV_FILE}\n"
        f"ExecStart={VENV_PATH}/bin/python {INSTALL_ROOT}/watchdog.py --crash-alert\n"
        "TimeoutStartSec=30\n"
    )


def _write_units(mode: str, start: bool = True) -> "tuple[bool, str]":
    """Юниты 1:1 deploy.sh + runtime_guard + daemon-reload + enable(+start).
    Тихая: (ok, сообщение об ошибке)."""
    guard = INSTALL_ROOT / "scripts" / "runtime_guard.py"
    if guard.is_file():
        try:
            shutil.copy2(guard, INSTALL_ROOT / ".runtime_guard.py")
            os.chmod(INSTALL_ROOT / ".runtime_guard.py", 0o755)
        except OSError:
            pass
    try:
        BOT_UNIT.write_text(_bot_unit_text(mode), encoding="utf-8")
        WATCHDOG_UNIT.write_text(_watchdog_unit_text(mode), encoding="utf-8")
    except OSError as e:
        return False, f"запись юнитов не удалась: {e}"
    if _run(["systemctl", "daemon-reload"], quiet=True).returncode != 0:
        return False, "systemctl daemon-reload не удался"
    for svc in ("tg-bot", "tg-watchdog"):
        if _run(["systemctl", "enable", svc], quiet=True).returncode != 0:
            return False, f"systemctl enable {svc} не удался"
    if start:
        if _run(["systemctl", "restart", "tg-bot"], quiet=True).returncode != 0:
            return False, "запуск tg-bot не удался"
    return True, ""


# ── Миграции БД (run_db_migrations deploy.sh) ────────────────────────────────
def _aerich_ini_path() -> Path:
    return INSTALL_ROOT / "aerich.ini"


def _run_migrations(mode: str) -> "tuple[bool, str]":
    """aerich init-db/upgrade + migrate.py — точно как deploy.sh (env через
    set -a/source). secure: от пользователя tgbot; .env 600 + chown.
    Тихая: (ok, сообщение об ошибке)."""
    aerich_bin = VENV_PATH / "bin" / "aerich"
    if not aerich_bin.is_file():
        return False, "Aerich CLI не найден в venv — миграции пропущены"
    try:
        _aerich_ini_path().write_text(
            "[tool.aerich]\n"
            "tortoise_orm = \"core.config.TORTOISE_ORM\"\n"
            "location = \"./migrations\"\n"
            "src_folder = \".\"\n", encoding="utf-8")
    except OSError:
        pass
    try:
        os.chmod(ENV_FILE, 0o600)
        if mode == "secure":
            _run(["chown", f"{SERVICE_USER}:{SERVICE_USER}", str(ENV_FILE)], quiet=True)
    except OSError:
        pass
    fresh = not (INSTALL_ROOT / "migrations" / "models").is_dir()
    inner = f"set -a; source '{ENV_FILE}'; set +a; cd '{INSTALL_ROOT}' && "
    if fresh:
        inner += f"'{aerich_bin}' -c '{_aerich_ini_path()}' init-db"
    else:
        inner += (f"'{aerich_bin}' -c '{_aerich_ini_path()}' migrate --name update"
                  f" && '{aerich_bin}' -c '{_aerich_ini_path()}' upgrade")
    inner += f" && '{VENV_PATH}/bin/python' '{INSTALL_ROOT}/migrate.py' --lang ru"
    if mode == "secure":
        cmd = ["sudo", "-u", SERVICE_USER, "bash", "-c", inner]
    else:
        cmd = ["bash", "-c", inner]
    r = _run(cmd, quiet=True)
    if r.returncode != 0:
        return False, "миграции БД не удались (журнал: пункт 7 меню)"
    return True, ""


# ── CLI-обёртка tgcp-bot (install_systemd_logic deploy.sh) ───────────────────
def _write_cli_wrapper() -> "tuple[bool, str]":
    try:
        CLI_WRAPPER.write_text(
            "#!/bin/bash\n"
            f"cd {INSTALL_ROOT}\n"
            f"{VENV_PATH}/bin/python manage.py \"$@\"\n", encoding="utf-8")
        os.chmod(CLI_WRAPPER, 0o755)
        return True, ""
    except OSError as e:
        return False, f"tgcp-bot wrapper не записан: {e}"


# ── ВЫБОР ПОРТА (канон triple_panel._ask_web_port: юзер выбирает порт,
#    конфликты — через port_registry с exclude_service для своей записи) ─────
def _port_conflicts(port: int, exclude_service: str) -> list:
    """Конфликты порта: реестр + слушатели + ufw (port_registry API).
    exclude_service — наш тег: своя прошлая регистрация конфликтом не считается."""
    try:
        from chimera.modules.port_registry import port_get_conflicts
        return port_get_conflicts(port, proto="tcp",
                                   exclude_service=exclude_service)
    except Exception:
        return []


def _validate_port(port: int, exclude_service: str) -> "tuple[bool, list]":
    """(валиден, список конфликтов). 1024-65535, вне занятых реестром/системой."""
    if not isinstance(port, int) or port < 1024 or port > 65535:
        return False, ["порт должен быть 1024-65535"]
    conflicts = _port_conflicts(port, exclude_service)
    return (len(conflicts) == 0), conflicts


def _ask_port(title: str, default: int, exclude_service: str,
              hint: str) -> "Optional[int]":
    """Мини-бокс выбора порта (канон triple_panel._ask_web_port): приглашение
    ВНУТРИ рамки, конфликты — строками бокса, повторный ввод — в том же
    боксе, Q/Enter-Ctrl+C — отмена (None)."""
    _box_top(f"🔌  ВЫБОР ПОРТА  •  {title}")
    _box_row()
    _box_row(f"  {DIM}{hint}{NC}")
    _box_row(f"  {DIM}Enter = {default}. Проверю port_registry и слушателей{NC}")
    _box_row(f"  {DIM}перед регистрацией.{NC}")
    _box_row()
    while True:
        raw = _ask_box("Порт:", default=str(default))
        if raw.lower() == "q":
            _box_row()
            _box_row(f"  {DIM}Отмена.{NC}")
            _box_bottom(); print()
            return None
        try:
            port = int(raw)
        except ValueError:
            _box_warn("Нужно число (или Q для отмены).")
            continue
        ok, conflicts = _validate_port(port, exclude_service)
        if ok:
            _box_row()
            _box_ok(f"Порт {port} свободен.")
            _box_bottom(); print()
            return port
        _box_row()
        _box_warn(f"Порт {port} недоступен:")
        for c in conflicts[:6]:
            detail = c.get("detail", c) if isinstance(c, dict) else c
            _box_row(f"    {RED}•{NC} {detail}")
        _box_row(f"  {DIM}Выберите другой порт (или Q — отмена).{NC}")
        _box_row()


# ── nginx front (канон B4: panel_nginx_front + port_registry) ───────────────
def _nginx_front_install_interactive(web_port: int, front_port: int) -> dict:
    """TLS-фронт для WebUI бота на выбранный при установке порт.
    Возвращает {enabled,url,domain,https_port}."""
    from chimera.modules.panel_nginx_front import panel_nginx_front_install
    from chimera.modules.port_registry import SERVICE_VPSCP_NGINX
    core = _core_module()
    try:
        core._load_state_into_globals()
    except Exception:
        pass
    domain = (getattr(core, "PARAM_DOMAIN", "") or "").strip() or None
    ok, msg = panel_nginx_front_install(
        service_tag=SERVICE_VPSCP_NGINX,
        port=front_port,
        backend_port=web_port,
        site_name=NGINX_SITE_NAME,
        state_file=NGINX_STATE_FILE,
        title="VPS Manager TG Bot",
        domain=domain,
        websocket_origin_rewrite=True,   # SSH-терминал WebUI (aiohttp CheckOrigin)
        long_timeouts=True,              # SSE-потоки (метрики, операции)
    )
    if not ok:
        return {"enabled": False, "url": "", "domain": "",
                "https_port": front_port, "error": msg}
    url, dom, port = "", "", front_port
    try:
        st = json.loads(NGINX_STATE_FILE.read_text(encoding="utf-8"))
        url = st.get("url", "")
        dom = st.get("domain", "") or ""
        port = int(st.get("port", front_port))
    except Exception:
        pass
    return {"enabled": True, "url": url, "domain": dom, "https_port": port}


def _register_backend_port(web_port: int) -> "tuple[bool, str]":
    """Регистрация backend-порта в port_registry (bind 127.0.0.1 — loopback,
    наружу его не видно; ufw не открываем). Канон triple_panel: регистрация
    на установке с выводом результата в рамку."""
    try:
        from chimera.modules.port_registry import port_register, SERVICE_VPSCP_WEB
        ok, msg = port_register(SERVICE_VPSCP_WEB, web_port,
                                comment="VPS Manager TG Bot WebUI backend (loopback)",
                                bind_ip="127.0.0.1")
        return ok, msg
    except Exception as e:
        return False, f"port_registry недоступен: {e}"


# ── Смоук ────────────────────────────────────────────────────────────────────
def _smoke_backend(web_port: int, attempts: int = 20, pause: float = 3.0) -> bool:
    for i in range(attempts):
        r = _run(["curl", "-fsS", "-o", "/dev/null", "-w", "%{http_code}",
                  "--max-time", "5", f"http://127.0.0.1:{web_port}/"],
                 capture=True, quiet=True)
        code = (r.stdout or "").strip()
        if code and code.isdigit() and int(code) < 500:
            return True
        time.sleep(pause)
    return False


def _env_update_field(key: str, value: str) -> None:
    """Хирургическая замена одной строки KEY="value" в .env (не трогаем остальное)."""
    try:
        text = ENV_FILE.read_text(encoding="utf-8")
        new, n = re.subn(rf'^{re.escape(key)}=.*$', f'{key}="{value}"',
                         text, count=1, flags=re.M)
        if n == 0:
            new = text.rstrip("\n") + f'\n{key}="{value}"\n'
        ENV_FILE.write_text(new, encoding="utf-8")
    except OSError:
        pass


# ── Интерактивный сбор конфигурации (ask_env_details deploy.sh) ──────────────
def _ask(prompt: str, default: str = "") -> str:
    try:
        raw = input(f"{CYAN}{prompt}{NC}").strip()
    except EOFError:
        raw = ""
    return raw or default


def _prompt_config() -> Optional[dict]:
    """Конфигурация Telegram-части (канон triple_panel: вводы — строкой
    ВНУТРИ рамки через _ask_box, подсказки — строками бокса, без сырого
    вывода). Порты НЕ здесь — их выбирает _ask_port отдельными мини-боксами.
    None — отмена (5 пустых вводов подряд: EOF/пайп не зацикливают)."""
    _box_top("🔑  КОНФИГУРАЦИЯ  •  VPS MANAGER TG BOT")
    _box_row()
    _box_row(f"  {DIM}Токен бота: @BotFather (/newbot) · свой ID: @userinfobot{NC}")
    _box_row()
    token, tries = "", 0
    while not re.match(r"^\d+:[\w-]{20,}$", token):
        token = _ask_box("Токен бота (обязательно)")
        if not re.match(r"^\d+:[\w-]{20,}$", token):
            tries += 1
            if tries >= 5:
                _box_warn("Слишком много попыток — отмена установки.")
                _box_row(); _box_bottom()
                return None
            _box_warn("Формат токена: <число>:<строка> — как выдаёт @BotFather")
    admin_id, tries = "", 0
    while not (admin_id.isdigit() and admin_id):
        admin_id = _ask_box("ID администратора (обязательно, число)")
        if not (admin_id.isdigit() and admin_id):
            tries += 1
            if tries >= 5:
                _box_warn("Слишком много попыток — отмена установки.")
                _box_row(); _box_bottom()
                return None
            _box_warn("ID — это число (узнать: @userinfobot)")
    admin_username = _ask_box("Имя пользователя администратора (необязательно)")
    bot_name = _ask_box("Имя бота", default="VPS Bot")
    client_id = _ask_box("Telegram Client ID (Login Widget)",
                         default=token.split(":")[0])
    client_secret = _ask_box("Telegram Client Secret (необязательно)")
    sentry_dsn = _ask_box("Sentry DSN (необязательно)")
    mode = ""
    while mode not in ("1", "2"):
        mode = _ask_box("Режим: 1 secure (user tgbot, рекоменд.) / 2 root",
                        default="1")
    mode = "secure" if mode == "1" else "root"
    web = ""
    while web.lower() not in ("y", "n", "д", "н"):
        web = _ask_box("Включить Web-UI c nginx front (TLS)? (y/n)", default="y")
    web_enabled = web.lower() in ("y", "д", "")
    _box_row()
    _box_bottom()
    print()
    return {
        "token": token, "admin_id": admin_id, "admin_username": admin_username,
        "bot_name": bot_name, "client_id": client_id, "client_secret": client_secret,
        "sentry_dsn": sentry_dsn, "mode": mode, "web_enabled": web_enabled,
    }


def _require_root() -> bool:
    if os.geteuid() != 0:
        _err("Требуется root (запустите Химеру с sudo)")
        time.sleep(1.5)
        return False
    return True


def _pause() -> None:
    """Enter — продолжить (канон triple_panel._pause)."""
    try:
        input(f"{CYAN}Enter — продолжить…{NC}")
    except (EOFError, KeyboardInterrupt):
        pass


# ── Установка ────────────────────────────────────────────────────────────────
def vpscp_install() -> bool:
    """Полная установка: вендор-код → /opt/tg-bot, venv, .env, миграции,
    юниты, nginx front, смоук. Воспроизводит deploy.sh (systemd) 1:1.
    Канон triple_panel: интро-бокс → конфиг → выбор портов → прогресс-бокс,
    весь вывод — строками бокса, пароль WebUI показывается ОДИН раз."""
    if not _require_root():
        return False
    if vpscp_installed():
        ans = _ask("Установка уже есть. Переустановить заново? (y/n) [n]: ", "n")
        if ans.lower() not in ("y", "д"):
            return False
    if not (VENDOR_SRC / "bot.py").is_file():
        _err(f"Вендор-источник отсутствует: {VENDOR_SRC}")
        return False

    # Бокс 1: интро
    os.system("clear")
    _box_top("🖥  УСТАНОВКА  •  VPS MANAGER TG BOT")
    _box_row()
    _box_row("  Telegram-бот + WebUI мониторинга серверов (jatixs, GPLv3).")
    _box_row(f"  {DIM}Код апстрима 1:1 из vendor/tgbotvpscp → /opt/tg-bot, свой venv,{NC}")
    _box_row(f"  {DIM}systemd-юниты tg-bot/tg-watchdog, WebUI за nginx front (TLS).{NC}")
    _box_row()
    _box_bottom()
    print()

    # Бокс 2: конфигурация (токен/админ/режим/WebUI)
    cfg = _prompt_config()
    if cfg is None:
        return False
    state = vpscp_state()

    # Бокс 3: порты (backend — всегда при WebUI; front — наружу)
    web_port, front_port = state["web_port"], state["https_port"]
    if cfg["web_enabled"]:
        from chimera.modules.port_registry import SERVICE_VPSCP_NGINX, SERVICE_VPSCP_WEB
        web_port = _ask_port(
            "ВЕБ-ПОРТ БОТА (loopback)", web_port, SERVICE_VPSCP_WEB,
            "Внутренний порт WebUI на 127.0.0.1 (апстримный дефолт 8080 занят"
            " Telemt Panel).")
        if web_port is None:
            return False
        front_port = _ask_port(
            "HTTPS-ПОРТ NGINX FRONT", front_port, SERVICE_VPSCP_NGINX,
            "Внешний порт панели с TLS (Let's Encrypt/self-signed).")
        if front_port is None:
            return False

    # Бокс 4: прогресс — весь вывод строками бокса
    _box_top("🖥  УСТАНОВКА  •  VPS MANAGER TG BOT")
    _box_row()

    # 1. Код: staging-swap с сохранением state-каталогов
    _box_info("Развёртывание кода (vendor → /opt/tg-bot)…")
    ok, msg = _deploy_source()
    if not ok:
        _box_err(msg); _box_row(); _box_bottom(); _pause()
        return False
    _box_ok("Код развёрнут")

    # 2. WebUI vendor-ассеты — провал фатален, как в deploy.sh
    _box_info("Web-ассеты (chart.js, xterm.js, telegram-login.js…)…")
    ok, failed = _download_vendor_assets(
        INSTALL_ROOT / "core" / "static" / "vendor")
    if not ok:
        _box_err(f"Web-ассеты не получены: {failed}")
        _box_row(f"  {DIM}Проверьте сеть (jsdelivr/unpkg) и повторите.{NC}")
        _box_row(); _box_bottom(); _pause()
        return False
    _box_ok("Web-ассеты готовы")

    # 3. Пользователь (secure)
    as_user = cfg["mode"] == "secure"
    if as_user:
        ok, msg = _ensure_service_user()
        if not ok:
            _box_err(msg); _box_row(); _box_bottom(); _pause()
            return False

    # 4. venv + pip-зависимости апстрима
    _box_info("venv + зависимости бота (aiogram, tortoise, aiohttp…) — 1-3 мин…")
    ok, msg = _make_venv(as_user)
    if not ok:
        _box_err(msg); _box_row(); _box_bottom(); _pause()
        return False
    _box_ok("venv и зависимости готовы")

    # 5. nginx front (TLS) — ДО .env: его URL нужен в WEB_PUBLIC_URL
    web = {"enabled": False, "url": "", "domain": "", "https_port": front_port,
           "web_port": web_port}
    if cfg["web_enabled"]:
        _box_info(f"nginx front (TLS), внешний порт {front_port}…")
        front = _nginx_front_install_interactive(web_port, front_port)
        if front["enabled"]:
            web.update(front)
            _box_ok(f"Фронт: {web['url'] or '(URL — в итоговом боксе)'}")
        else:
            _box_warn(f"nginx front не установлен: {front.get('error', '')}")
            _box_warn("WebUI продолжит работать только на loopback (SSH-туннель)")
    web["initial_password"] = _gen_password(12)

    # 6. .env (600) + installstate + регистрация backend-порта
    cfg["data_key"] = _env_read().get("DATA_ENCRYPTION_KEY", "")  # прежний ключ шифрования НЕ теряем
    _env_write(cfg, web)
    if cfg["web_enabled"]:
        ok, msg = _register_backend_port(web_port)
        if not ok:
            _box_warn(f"port_registry: {msg}")

    # 7. Миграции
    _box_info("Миграции БД (aerich + migrate.py)…")
    ok, msg = _run_migrations(cfg["mode"])
    if not ok:
        _box_err(msg); _box_row(); _box_bottom(); _pause()
        return False
    _box_ok("Миграции применены")

    # 8. Юниты + старт
    if as_user:
        _run(["chown", "-R", f"{SERVICE_USER}:{SERVICE_USER}", str(INSTALL_ROOT)], quiet=True)
    _box_info("systemd-юниты (tg-bot + tg-watchdog)…")
    ok, msg = _write_units(cfg["mode"], start=True)
    if not ok:
        _box_err(msg); _box_row(); _box_bottom(); _pause()
        return False
    _box_ok("Юниты tg-bot/tg-watchdog запущены")
    ok, msg = _write_cli_wrapper()
    if ok:
        _box_ok("CLI-обёртка tgcp-bot готова")

    # 9. Смоук + итог
    _box_info("Ожидание запуска бота (WebUI на loopback)…")
    if not _smoke_backend(web_port):
        _box_warn("WebUI не ответил на loopback — журнал: пункт 7 меню")
    _box_row()
    _box_ok(f"Готово. Версия {_vendor_version()}, режим {cfg['mode']}")
    if web["enabled"] and web["url"]:
        _box_kv("Панель", web["url"])
        _box_kv("Пароль Web-панели", web["initial_password"])
        _box_row(f"  {DIM}Пароль показан один раз; логин — ваш Telegram.{NC}")
    _box_kv("Бот в Telegram", "/start — меню администратора")
    _box_row(f"  {DIM}Ноды: TG-меню бота «Ноды → Добавить» — там же установочная{NC}")
    _box_row(f"  {DIM}команда для агентов (deploy.sh --agent {web.get('url') or '<URL>'} --token …){NC}")
    _box_row()
    _box_bottom()
    _pause()
    _vpscp_edit(lambda s: {**s, "enabled": True, "mode": cfg["mode"],
                           "web_port": web_port, "web_enabled": web["enabled"],
                           "https_port": front_port,
                           "domain": web.get("domain", ""), "url": web.get("url", ""),
                           "version": _vendor_version(),
                           "installed_at": datetime.now().isoformat(timespec="seconds")})
    return True


# ── Статус ────────────────────────────────────────────────────────────────────
def vpscp_status(verbose: bool = True) -> dict:
    st = vpscp_state()
    env = _env_read()
    out = {
        "installed": vpscp_installed(),
        "version": env.get("INSTALLED_VERSION", "") or st.get("version", ""),
        "mode": env.get("INSTALL_MODE", st.get("mode", "secure")),
        "bot_active": _svc_active("tg-bot"),
        "watchdog_active": _svc_active("tg-watchdog"),
        "uptime": _svc_uptime("tg-bot") if vpscp_installed() else "—",
        "web_port": env.get("WEB_SERVER_PORT", str(st.get("web_port", ""))),
        "web_enabled": env.get("ENABLE_WEB_UI", "") == "true" and st.get("web_enabled", False),
        "url": st.get("url", ""),
        "backend_ok": False,
    }
    if out["installed"] and out["web_enabled"]:
        out["backend_ok"] = _smoke_backend(int(out["web_port"] or BACKEND_DEFAULT_PORT),
                                            attempts=1, pause=0)
    if verbose:
        print()
        _box_top("🖥  VPS MANAGER TG BOT — СТАТУС")
        _box_row()
        _box_kv("Установлен", f"{GREEN}ДА{NC}" if out["installed"] else f"{YELLOW}НЕТ{NC}")
        if out["installed"]:
            _box_kv("Версия", f"{CYAN}{out['version']}{NC}")
            _box_kv("Режим", out["mode"])
            _box_kv("Сервис tg-bot",
                    f"{GREEN}АКТИВЕН{NC}" if out["bot_active"] else f"{YELLOW}ОСТАНОВЛЕН{NC}")
            _box_kv("Watchdog",
                    f"{GREEN}активен{NC}" if out["watchdog_active"] else f"{DIM}не активен{NC}")
            _box_kv("Uptime", f"{DIM}{out['uptime']}{NC}")
            _box_kv("WebUI backend", f"127.0.0.1:{out['web_port']} — "
                    + (f"{GREEN}отвечает{NC}" if out["backend_ok"] else f"{YELLOW}не отвечает{NC}"))
            _box_kv("Публичный URL",
                    f"{CYAN}{out['url']}{NC}" if out["url"] else f"{DIM}нет nginx front{NC}")
        _box_row()
        _box_bottom()
    return out


# ── Обновление ────────────────────────────────────────────────────────────────
def vpscp_update() -> bool:
    """Обновление = повторное развёртывание vendor-версии с сохранением
    state-каталогов + pip + миграции + рестарт (эквивалент update_bot deploy.sh
    для установки из репо Химеры). Прогресс — строками бокса (канон проекта)."""
    if not _require_root():
        return False
    if not vpscp_installed():
        _err("Бот не установлен")
        return False
    env = _env_read()
    mode = env.get("INSTALL_MODE", "secure")
    as_user = mode == "secure"
    print()
    _box_top("🖥  ОБНОВЛЕНИЕ  •  VPS MANAGER TG BOT")
    _box_row()
    _box_info(f"Обновление до версии {_vendor_version()} (vendor Химеры)…")
    prev_vendor = INSTALL_ROOT / "core" / "static" / "vendor"
    ok, msg = _deploy_source()
    if not ok:
        _box_err(msg); _box_row(); _box_bottom(); _pause()
        return False
    _box_ok("Код обновлён (state-каталоги и venv сохранены)")
    ok, failed = _download_vendor_assets(prev_vendor)
    if not ok:
        _box_err(f"Web-ассеты не получены: {failed}")
        _box_row(); _box_bottom(); _pause()
        return False
    _box_ok("Web-ассеты готовы")
    _box_info("Зависимости (pip)…")
    pip = str(VENV_PATH / "bin" / "pip")
    pip_cmd = (["sudo", "-u", SERVICE_USER] if as_user else []) + \
               [pip, "install", "-r", str(INSTALL_ROOT / "requirements.txt")]
    if _run(pip_cmd, quiet=True).returncode != 0:
        _box_err("pip install не удался — отмена")
        _box_row(); _box_bottom(); _pause()
        return False
    _box_ok("Зависимости обновлены")
    _box_info("Миграции БД…")
    ok, msg = _run_migrations(mode)
    if not ok:
        _box_err(msg); _box_row(); _box_bottom(); _pause()
        return False
    _box_ok("Миграции применены")
    _env_update_field("INSTALLED_VERSION", _vendor_version())
    if as_user:
        _run(["chown", "-R", f"{SERVICE_USER}:{SERVICE_USER}", str(INSTALL_ROOT)], quiet=True)
    _box_info("Юниты + рестарт…")
    ok, msg = _write_units(mode, start=True)
    if not ok:
        _box_err(msg); _box_row(); _box_bottom(); _pause()
        return False
    web_port = int(env.get("WEB_SERVER_PORT", BACKEND_DEFAULT_PORT))
    _box_info("Ожидание запуска (WebUI на loopback)…")
    if not _smoke_backend(web_port):
        _box_warn("WebUI не ответил — журнал: пункт 7 меню")
    _box_row()
    _box_ok(f"Обновлено до {_vendor_version()}")
    _box_row()
    _box_bottom()
    _pause()
    _vpscp_edit(lambda s: {**s, "version": _vendor_version()})
    return True


# ── Управление сервисом ───────────────────────────────────────────────────────
def vpscp_service_ctl(action: str) -> bool:
    """action: start|stop|restart|status — над tg-bot (watchdog — oneshot)."""
    if action in ("start", "stop", "restart") and not _require_root():
        return False
    if action == "status":
        _run(["systemctl", "status", "tg-bot", "--no-pager", "-l"])
        return True
    r = _run(["systemctl", action, "tg-bot"], quiet=True)
    if r.returncode != 0:
        _err(f"systemctl {action} tg-bot не удался")
        return False
    time.sleep(1.5)
    _ok(f"tg-bot: {action} — "
        f"{'АКТИВЕН' if _svc_active('tg-bot') else 'ОСТАНОВЛЕН'}")
    return True


def vpscp_logs() -> None:
    print(f"{DIM}── journalctl -u tg-bot -n 120 ──{NC}")
    _run(["journalctl", "-u", "tg-bot", "-n", "120", "--no-pager", "-l"])
    input(f"\n{CYAN}Enter — назад…{NC}")


def vpscp_webpass() -> bool:
    """Сброс пароля Web-панели (tgcp-bot webpass — печатает новый пароль)."""
    if not _require_root():
        return False
    if not vpscp_installed():
        _err("Бот не установлен")
        return False
    r = _run([str(CLI_WRAPPER), "webpass"], quiet=False)
    if r.returncode != 0:
        _err("tgcp-bot webpass не удался")
        return False
    _env_update_field("TG_WEB_INITIAL_PASSWORD", "")
    return True


def vpscp_stats() -> bool:
    """Статистика БД (tgcp-bot stats)."""
    if not vpscp_installed():
        _err("Бот не установлен")
        return False
    r = _run([str(CLI_WRAPPER), "stats"], quiet=False)
    return r.returncode == 0


# ── Удаление ─────────────────────────────────────────────────────────────────
def vpscp_uninstall() -> bool:
    if not _require_root():
        return False
    if not vpscp_installed():
        _err("Бот не установлен")
        return False
    print()
    _box_top("🖥  УДАЛЕНИЕ  •  VPS MANAGER TG BOT")
    _box_row()
    _box_row(f"  Будут остановлены и удалены сервисы {YELLOW}tg-bot{NC}/{YELLOW}tg-watchdog{NC},")
    _box_row(f"  CLI-обёртка tgcp-bot, nginx front и записи port_registry.")
    _box_row()
    ans = _ask_box("Удалить данные тоже (/opt/tg-bot: БД, бэкапы, конфиги)? (y/n)", default="n")
    wipe = ans.lower() in ("y", "д")
    ans2 = _ask_box(f"{BOLD}Подтвердите удаление (yes){NC}")
    _box_row()
    if ans2.strip().lower() != "yes":
        _box_row(f"  {DIM}Отменено.{NC}")
        _box_row()
        _box_bottom()
        return False
    for svc in ("tg-bot", "tg-watchdog"):
        _run(["systemctl", "stop", svc], quiet=True)
        _run(["systemctl", "disable", svc], quiet=True)
    try:
        BOT_UNIT.unlink(missing_ok=True)
        WATCHDOG_UNIT.unlink(missing_ok=True)
        CLI_WRAPPER.unlink(missing_ok=True)
    except OSError as e:
        _box_warn(f"Удаление файла: {e}")
    _run(["systemctl", "daemon-reload"], quiet=True)
    try:
        from chimera.modules.panel_nginx_front import panel_nginx_front_remove
        from chimera.modules.port_registry import (SERVICE_VPSCP_NGINX,
                                                   SERVICE_VPSCP_WEB,
                                                   port_unregister)
        panel_nginx_front_remove(SERVICE_VPSCP_NGINX, NGINX_SITE_NAME,
                                 NGINX_STATE_FILE, title="VPS Manager TG Bot")
        port_unregister(SERVICE_VPSCP_WEB)
    except Exception as e:
        _box_warn(f"Очистка nginx front/реестра портов: {e}")
    if wipe:
        shutil.rmtree(INSTALL_ROOT, ignore_errors=True)
        _box_ok("/opt/tg-bot удалён вместе с данными")
    else:
        _box_ok("Код и данные оставлены в /opt/tg-bot (сервисы удалены)")
    _box_ok("VPS Manager TG Bot удалён")
    _box_row()
    _box_bottom()
    _pause()
    _vpscp_edit(lambda s: {**s, "enabled": False})
    return True


# ── TUI-меню ─────────────────────────────────────────────────────────────────
def do_vpscp_menu() -> None:
    """Меню модуля (канон: while + clear + box_renderer + input)."""
    while True:
        os.system("clear")
        st = vpscp_state()
        env = _env_read()
        installed = vpscp_installed()
        running = installed and _svc_active("tg-bot")
        ver = env.get("INSTALLED_VERSION", "") or st.get("version", "—")
        url = st.get("url", "")
        web_port = env.get("WEB_SERVER_PORT", st["web_port"])
        print()
        _box_top("🖥  VPS MANAGER — TG-БОТ + WEBUI (tgbotvpscp)")
        _box_desc(
            "Мониторинг и управление серверной инфраструктурой через Telegram и "
            "Web-панель: мульти-нода (агенты), метрики в реальном времени, веб-"
            "SSH-терминал, менеджер сервисов, бэкапы, speedtest, fail2ban, "
            "биллинг нод. Апстрим: jatixs/tgbotvpscp (GPLv3), код вендорен в "
            "vendor/tgbotvpscp, работает как в оригинале (venv, свой код, "
            "юниты tg-bot/tg-watchdog)."
        )
        _box_sep()
        _box_kv("Установлен", f"{GREEN}ДА{NC}" if installed else f"{YELLOW}НЕТ{NC}")
        if installed:
            _box_kv("Версия", f"{CYAN}{ver}{NC} · режим: {env.get('INSTALL_MODE', 'secure')}")
            _box_kv("Сервис tg-bot",
                    f"{GREEN}ЗАПУЩЕН{NC}" if running else f"{YELLOW}ОСТАНОВЛЕН{NC}")
            _box_kv("WebUI backend", f"127.0.0.1:{web_port}"
                    + (f"  ·  front: {DIM}{url}{NC}" if url else f"  ·  {DIM}front: нет{NC}"))
        _box_sep()
        if not installed:
            _box_item("1", "Установить (TG-бот + WebUI + nginx TLS-front)")
        else:
            _box_item("1", "Статус и детали")
            _box_item("2", "Пере-установить nginx front (порт/TLS/домен)")
            _box_item("3", "Обновить (vendor Химеры)")
            _box_item("4", "Перезапустить")
            _box_item("5", "Остановить")
            _box_item("6", "Запустить")
            _box_item("7", "Журнал бота (journalctl)")
            _box_item("8", "Сбросить пароль Web-панели")
            _box_item("9", "Статистика БД (tgcp-bot stats)")
            _box_item("U", "Удалить")
        _box_back()
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор (0 — назад):{NC} ").strip()
        except (KeyboardInterrupt, EOFError):
            ch = "0"
        if ch in ("0", "q", "Q", ""):
            break
        if ch == "1" and not installed:
            vpscp_install()
        elif ch == "1":
            vpscp_status()
            _pause()
        elif ch == "2" and installed:
            if _require_root():
                from chimera.modules.port_registry import SERVICE_VPSCP_NGINX
                front_port = _ask_port(
                    "HTTPS-ПОРТ NGINX FRONT", st["https_port"], SERVICE_VPSCP_NGINX,
                    "Внешний порт панели с TLS (Let's Encrypt/self-signed).")
                if front_port is not None:
                    front = _nginx_front_install_interactive(
                        int(env.get("WEB_SERVER_PORT", st["web_port"])), front_port)
                    if front["enabled"]:
                        _env_update_field("WEB_PUBLIC_URL", front["url"])
                        _env_update_field("WEB_DOMAIN", front["domain"])
                        _env_update_field("HTTPS_PORT", str(front["https_port"]))
                        _env_update_field("ENABLE_WEB_UI", "true")
                        _env_update_field("WEB_TLS_MODE", "external")
                        _vpscp_edit(lambda s: {**s, "web_enabled": True,
                                               "url": front["url"],
                                               "domain": front["domain"],
                                               "https_port": front["https_port"]})
                        print()
                        _box_top("🖥  NGINX FRONT  •  VPS MANAGER")
                        _box_row()
                        _box_kv("Панель", front["url"])
                        _box_row(f"  {DIM}Рестарт tg-bot для применения WEB_PUBLIC_URL…{NC}")
                        _box_row()
                        _box_bottom()
                        vpscp_service_ctl("restart")
                    else:
                        _warn(f"nginx front не установлен: {front.get('error', '')}")
                        time.sleep(1.5)
        elif ch == "3" and installed:
            vpscp_update()
        elif ch == "4" and installed:
            vpscp_service_ctl("restart")
            time.sleep(0.5)
        elif ch == "5" and installed:
            vpscp_service_ctl("stop")
            time.sleep(0.5)
        elif ch == "6" and installed:
            vpscp_service_ctl("start")
            time.sleep(0.5)
        elif ch == "7" and installed:
            vpscp_logs()
        elif ch == "8" and installed:
            vpscp_webpass()
            _pause()
        elif ch == "9" and installed:
            vpscp_stats()
            _pause()
        elif ch.lower() == "u" and installed:
            vpscp_uninstall()

