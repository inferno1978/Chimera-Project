"""
chimera/modules/telemt_dc_watch.py
───────────────────────────────────────────────────────────────────────────────
DC Watchdog Telemt — доступность дата-центров Telegram + авторестарт движка.

Порт из MTProxyL (lib/dc.sh): считается не сеть вокруг сервера, а то, что
видит сам движок — сколько писателей он держит к каждому DC и какая доля
от нужного числа жива (REST API движка /v1/stats/dcs). «Доступность из РФ»
отвечает на другой вопрос — доходят ли до нас пользователи; здесь наоборот:
доходим ли мы до Telegram.

Что делает (одна итерация, systemd-timer, интервал настраивается):
  1. GET /v1/stats/dcs → строки DC (alive/required/coverage/rtt/on_demand);
     общий вердикт: ok / degraded / down / warmup / off.
  2. TG-уведомление при ИЗМЕНЕНИИ вердикта (degraded/down/recovery),
     дубли не шлём — шлём только переходы.
  3. Авторестарт (опция, по умолчанию ВЫКЛ): 2 замера подряд ниже порога
     рестарта → systemctl restart telemt; охлаждение после рестарта
     (по умолчанию 5 мин) — DC поднимаются не сразу; если так и не
     поднялись — пауза до следующего рестарта удваивается, до часа.
  4. State-файл со счётчиками (streak/restarts/last_cov/result) — в тех же
     полях, что dc-watch.state у MTProxyL.

Кастомизация (/var/lib/xray-installer/telemt-dc-watch.json):
       interval_minutes, threshold_pct (0 = без предупреждений),
       restart_enabled, restart_threshold_pct, restart_confirm,
       cooldown_minutes, max_pause_minutes, notify (tg|none).

Точки входа:
    from chimera.modules.telemt_dc_watch import (
        dc_watch_run, dc_watch_install, dc_watch_remove,
        do_manage_dc_watch, dc_watch_status_line,
    )

CLI (systemd-timer, лёгкий wrapper без main.py):
    python3 -c 'from chimera.modules.telemt_dc_watch import dc_watch_run; ...'

Модуль СТОЙК К ИЗОЛЯЦИИ: верхний уровень — только stdlib; зависимости от
chimera (telemt_runtime/api_get) ленивые и с локальным фолбэком.
───────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time as _time_mod
from datetime import datetime
from pathlib import Path

# ── Цвета ─────────────────────────────────────────────────────────────────────
def _detect_colors() -> dict:
    if sys.stdout.isatty():
        return dict(RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[0;33m',
                    CYAN='\033[0;36m', BOLD='\033[1m', DIM='\033[2m', NC='\033[0m')
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BOLD', 'DIM', 'NC')}

_C = _detect_colors()
RED, GREEN, YELLOW, CYAN, BOLD, DIM, NC = (
    _C['RED'], _C['GREEN'], _C['YELLOW'], _C['CYAN'], _C['BOLD'], _C['DIM'], _C['NC'],
)

# ── Пути (патчатся в тестах) ──────────────────────────────────────────────────
_STATE_DIR   = Path("/var/lib/xray-installer")
_WD_CONFIG   = _STATE_DIR / "telemt-dc-watch.json"
_WD_STATE    = _STATE_DIR / "telemt-dc-watch-state.json"
_LOG         = Path("/var/log/telemt-dc-watch.log")
_SCRIPT      = Path("/usr/local/bin/telemt-dc-watch.sh")
_SERVICE     = Path("/etc/systemd/system/telemt-dc-watch.service")
_TIMER       = Path("/etc/systemd/system/telemt-dc-watch.timer")
_UNIT_NAME   = "telemt-dc-watch.timer"
_TELEMT_SVC  = "telemt"
_XRAY_STATE  = _STATE_DIR / "state.json"

TELEMT_CONFIG = Path("/etc/telemt/telemt.toml")

# ── Конфиг по умолчанию ───────────────────────────────────────────────────────
DEFAULTS: dict = {
    "enabled":                True,   # обслуживается таймером (install)
    "interval_minutes":       1,      # как часто сверять
    "threshold_pct":          80,     # порог общего покрытия для предупреждений; 0 = выкл
    "restart_enabled":        False,  # авторестарт движка при просадке
    "restart_threshold_pct":  50,     # покрытие ниже этого — кандидат на рестарт
    "restart_confirm":        2,      # замеров подряд ниже порога до рестарта
    "cooldown_minutes":       5,      # охлаждение после рестарта (DC поднимаются не сразу)
    "max_pause_minutes":      60,     # потолок удваиваемой паузы между рестартами
    "notify":                 "tg",   # tg | none
}

_VERDICT_ORDER = {"off": 0, "warmup": 1, "ok": 2, "degraded": 3, "down": 4}

# ── Швы для тестов ────────────────────────────────────────────────────────────
def _now() -> float:
    return _time_mod.time()


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ok(msg: str) -> None:    print(f'  {GREEN}✓{NC} {msg}')
def _warn(msg: str) -> None: print(f'  {YELLOW}⚠{NC}  {msg}')
def _info(msg: str) -> None: print(f'  {CYAN}•{NC} {msg}')
def _err(msg: str) -> None:  print(f'  {RED}✗{NC} {msg}')


def _sh(cmd: list, timeout: int = 30) -> subprocess.CompletedProcess:
    """Запуск команды (шов для тестов)."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return subprocess.CompletedProcess(args=cmd, returncode=124,
                                           stdout="", stderr=str(e))


def _log(level: str, msg: str) -> None:
    """Лог в файл + stdout. Уровни: INFO, WARN, ERROR, OK, RESTART."""
    line = f"[{_now_iso()}] [{level}] {msg}"
    try:
        _LOG.parent.mkdir(parents=True, exist_ok=True)
        with _LOG.open("a") as f:
            f.write(line + "\n")
    except Exception:
        pass
    prefixes = {"INFO":   f"  {CYAN}[INFO]{NC}",
                "WARN":   f"  {YELLOW}[WARN]{NC}",
                "ERROR":  f"  {RED}[ERROR]{NC}",
                "OK":     f"  {GREEN}[OK]{NC}",
                "RESTART": f"  {BOLD}[RESTART]{NC}"}
    print(f"{prefixes.get(level, '  [*]')} {msg}")


# ── TG-уведомление (как users_watchdog: сначала chimera, потом фолбэк) ───────
def _tg_event(event: str, detail: str = "", cfg: dict | None = None) -> None:
    try:
        if cfg is not None and cfg.get("notify") != "tg":
            return
    except Exception:
        pass
    try:
        import importlib
        core = importlib.import_module("chimera._core")
        core._tg_notify_event(event, detail)
        return
    except Exception:
        pass
    # Автономный fallback (без chimera в импортах)
    try:
        st = json.loads(_XRAY_STATE.read_text())
        bot, cid = st.get("tg_bot_token", ""), st.get("tg_chat_id", "")
        if not bot or not cid:
            return
        px = ""
        tgj = _STATE_DIR / "telegram.json"
        if tgj.exists():
            try:
                px = (json.loads(tgj.read_text()) or {}).get("proxy", "") or ""
            except Exception:
                pass
        try:
            from chimera.modules.node_identity import server_header
            _hdr = str(server_header() or "").strip() or "telemt-dc-watch"
        except Exception:
            _hdr = "telemt-dc-watch"
        cmd = ["curl", "-s", "-X", "POST",
               f"https://api.telegram.org/bot{bot}/sendMessage",
               "--data-urlencode", f"chat_id={cid}",
               "--data-urlencode", f"text=[{_hdr}] {event}: {detail}",
               "--max-time", "10"]
        if px:
            cmd += ["-x", px]
        _sh(cmd, timeout=15)
    except Exception:
        pass


# ── Конфиг watchdog ──────────────────────────────────────────────────────────
def _validate_cfg(cfg: dict) -> dict:
    c = dict(cfg)
    try:
        c["interval_minutes"] = max(1, int(c.get("interval_minutes", 1)))
    except Exception:
        c["interval_minutes"] = 1
    for k in ("threshold_pct", "restart_threshold_pct"):
        try:
            c[k] = min(100, max(0, int(c.get(k, DEFAULTS[k]))))
        except Exception:
            c[k] = DEFAULTS[k]
    try:
        c["restart_confirm"] = min(10, max(1, int(c.get("restart_confirm", 2))))
    except Exception:
        c["restart_confirm"] = 2
    for k in ("cooldown_minutes", "max_pause_minutes"):
        try:
            c[k] = min(1440, max(1, int(c.get(k, DEFAULTS[k]))))
        except Exception:
            c[k] = DEFAULTS[k]
    for k in ("restart_enabled", "enabled"):
        c[k] = bool(c.get(k, DEFAULTS[k]))
    if c.get("notify") not in ("tg", "none"):
        c["notify"] = "tg"
    return c


def _load_wd_config() -> dict:
    cfg = dict(DEFAULTS)
    try:
        raw = json.loads(_WD_CONFIG.read_text())
        if isinstance(raw, dict):
            cfg.update({k: v for k, v in raw.items() if k in DEFAULTS})
    except Exception:
        pass
    return _validate_cfg(cfg)


def _save_wd_config(cfg: dict) -> None:
    _WD_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    _WD_CONFIG.write_text(json.dumps(_validate_cfg(cfg), indent=2, ensure_ascii=False))
    try:
        _WD_CONFIG.chmod(0o640)
    except Exception:
        pass


def _load_wd_state() -> dict:
    try:
        raw = json.loads(_WD_STATE.read_text())
        if isinstance(raw, dict):
            return raw
    except Exception:
        pass
    return {}


def _save_wd_state(st: dict) -> None:
    _WD_STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = _WD_STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2, ensure_ascii=False))
    tmp.chmod(0o600)
    tmp.replace(_WD_STATE)


# ══════════════════════════════════════════════════════════════════════════════
#  ЗАМЕР: DC-СТАТЫ ЧЕРЕЗ ЛЁГКИЙ ПАРСЕР (без зависимости от telemt_runtime)
# ══════════════════════════════════════════════════════════════════════════════
def _api_get_dcs(config_path: Path = None) -> tuple[int, object]:
    """GET /v1/stats/dcs. rc: 0 ок, 2 API выключен, 3 не отвечает."""
    from chimera.modules.telemt_runtime import api_get
    return api_get("/v1/stats/dcs", config_path=config_path)


def _dcs_rows(data: object) -> list[dict]:
    from chimera.modules.telemt_runtime import dcs_rows
    return dcs_rows(data)


def _dcs_summary(rows: list[dict]) -> dict:
    from chimera.modules.telemt_runtime import dcs_summary
    return dcs_summary(rows)


def _verdict(summary: dict, threshold_pct: int, middle_proxy: bool) -> str:
    from chimera.modules.telemt_runtime import dc_verdict
    return dc_verdict(summary, threshold_pct, middle_proxy)


def _me_configured(config_path: Path = None) -> bool:
    """use_middle_proxy=false в конфиге → ME выключен (нет строки = включён)."""
    p = config_path if config_path is not None else TELEMT_CONFIG
    try:
        text = p.read_text()
    except Exception:
        return True
    return not re.search(r"^\s*use_middle_proxy\s*=\s*false", text, re.M)


# ══════════════════════════════════════════════════════════════════════════════
#  ЦИКЛ WATCHDOG
# ══════════════════════════════════════════════════════════════════════════════
def dc_watch_cycle(force: bool = False, config_path: Path = None) -> int:
    """
    Одна итерация watchdog. Возвращает 0 (ok), 1 (просада), 2 (ошибка).
    force=True — первый проход после install (уведы не шлём, фиксируем базу).
    """
    cfg = _load_wd_config()
    st = _load_wd_state()

    rc, data = _api_get_dcs(config_path)
    if rc != 0:
        # API молчит — это не повод рестартить движок (мог быть выключен API)
        _log("WARN", f"API движка недоступен (rc={rc})")
        st["checked"] = int(st.get("checked", 0)) + 1
        st["result"] = "api_unavailable"
        _save_wd_state(st)
        return 2

    rows = _dcs_rows(data)
    middle_proxy = bool(isinstance(data, dict) and data.get("middle_proxy_enabled") is True)
    summary = _dcs_summary(rows)
    verdict = _verdict(summary, cfg["threshold_pct"], middle_proxy)
    cov = int(summary.get("coverage_pct", 0))

    st["checked"] = int(st.get("checked", 0)) + 1
    prev_result = st.get("result", "")
    st["last_cov"] = st.get("cov", "")
    st["cov"] = cov
    st["result"] = verdict

    # ── Уведомление об ИЗМЕНЕНИИ вердикта (не о каждом замере) ───────────────
    if not force and verdict != prev_result and cfg.get("notify") == "tg":
        if verdict in ("degraded", "down"):
            detail = (f"покрытие DC {cov}% (порог {cfg['threshold_pct']}%), "
                      f"в зачёт {summary.get('covered', 0)} из {summary.get('required', 0)}")
            _tg_event("DC просада", detail, cfg)
        elif verdict == "ok" and prev_result in ("degraded", "down"):
            _tg_event("DC восстановление",
                      f"покрытие DC {cov}% — вердикт ok", cfg)

    # ── Авторестарт: лестница с подтверждением и охлаждением ─────────────────
    # force-проход (первый после install) не копит streak — это фиксация базы.
    if cfg.get("restart_enabled") and rows and not force:
        below = cov < int(cfg.get("restart_threshold_pct", 50)) and verdict in ("degraded", "down")
        if below:
            st["streak"] = int(st.get("streak", 0)) + 1
        else:
            st["streak"] = 0

        pause_min = _restart_pause(cfg, st)
        since_restart = _now() - float(st.get("last_restart_ts", 0))

        if (below
                and int(st.get("streak", 0)) >= int(cfg.get("restart_confirm", 2))
                and since_restart >= pause_min * 60):
            st["restarts"] = int(st.get("restarts", 0)) + 1
            st["last_restart_ts"] = _now()
            st["streak"] = 0
            _log("RESTART",
                 f"покрытие {cov}% < {cfg['restart_threshold_pct']}% "
                 f"{cfg['restart_confirm']} замера подряд → перезапуск telemt")
            if not force:
                r = _sh(["systemctl", "restart", _TELEMT_SVC], timeout=90)
                if r.returncode == 0:
                    _tg_event("DC рестарт движка",
                              f"покрытие {cov}% не поднималось — telemt перезапущен", cfg)
                else:
                    _log("ERROR", f"рестарт telemt не удался: {(r.stderr or '')[:120]}")
    else:
        st["streak"] = 0

    _save_wd_state(st)

    if verdict in ("ok", "off", "warmup"):
        return 0
    return 1


def _restart_pause(cfg: dict, st: dict) -> int:
    """Пауза до следующего рестарта: охлаждение, удвоенное за каждый рестарт,
    после которого DC так и не поднялись (как DC_RESTART_MAX_PAUSE у MTProxyL)."""
    cooldown = int(cfg.get("cooldown_minutes", 5))
    restarts = int(st.get("restarts", 0))
    # после последнего рестарта покрытие не восстановилось → пауза растёт
    paused_restarts = max(0, restarts - 1) if st.get("cov") != 100 else 0
    pause = min(cooldown * (2 ** min(paused_restarts, 10)), int(cfg.get("max_pause_minutes", 60)))
    return max(1, pause)


def dc_watch_run() -> int:
    """Точка входа systemd-таймера (лёгкий wrapper)."""
    try:
        return dc_watch_cycle(force=False)
    except Exception as e:
        _log("ERROR", f"внутренняя ошибка цикла: {e}")
        return 2


# ══════════════════════════════════════════════════════════════════════════════
#  УСТАНОВКА / УДАЛЕНИЕ (идиома users_watchdog: wrapper+service+timer)
# ══════════════════════════════════════════════════════════════════════════════
def _installer_path() -> str:
    try:
        return str(Path(__file__).resolve().parents[2])
    except Exception:
        return "/opt/chimera"


def _build_wrapper_script() -> str:
    """Лёгкий запуск БЕЗ main.py/_core: watchdog не зависит от тяжёлого ядра."""
    installer = _installer_path()
    return (
        "#!/bin/bash\n"
        "# telemt-dc-watch.sh — Chimera Project\n"
        "# Автоматически создан. Управляется через меню Telemt → DC-watchdog.\n"
        f"INSTALLER=\"{installer}\"\n"
        "[ -d \"$INSTALLER\" ] || INSTALLER=\"/opt/chimera\"\n"
        "PYTHONPATH=\"$INSTALLER:$PYTHONPATH\" exec /usr/bin/python3 -c '"
        "import sys; "
        "from chimera.modules.telemt_dc_watch import dc_watch_run; "
        "sys.exit(dc_watch_run())'\n"
    )


def _build_service() -> str:
    return (
        "[Unit]\n"
        "Description=Telemt DC Watchdog (Telegram DC availability)\n"
        "After=telemt.service\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={_SCRIPT}\n"
        "StandardOutput=journal\n"
        "StandardError=journal\n"
    )


def _build_timer(interval_minutes: int) -> str:
    return (
        "[Unit]\n"
        "Description=Telemt DC Watchdog Timer\n"
        "\n"
        "[Timer]\n"
        "OnBootSec=90\n"
        f"OnUnitActiveSec={max(1, int(interval_minutes))}min\n"
        "AccuracySec=15\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def _systemctl(*args: str) -> None:
    _sh(["systemctl", *args], timeout=60)


def _unit_active(unit: str) -> bool:
    r = _sh(["systemctl", "is-active", unit], timeout=15)
    return (r.stdout or "").strip() == "active"


def _unit_enabled(unit: str) -> bool:
    r = _sh(["systemctl", "is-enabled", unit], timeout=15)
    return (r.stdout or "").strip() == "enabled"


def dc_watch_install(interval_minutes: int | None = None) -> None:
    """Установить watchdog: сервис + таймер + первый проход (без уведов)."""
    if not TELEMT_CONFIG.exists():
        _err("Telemt не установлен (/etc/telemt/telemt.toml нет).")
        return
    cfg = _load_wd_config()
    if interval_minutes is not None:
        cfg["interval_minutes"] = interval_minutes
    cfg["enabled"] = True
    _save_wd_config(cfg)

    _SERVICE.parent.mkdir(parents=True, exist_ok=True)
    _SCRIPT.write_text(_build_wrapper_script())
    try:
        _SCRIPT.chmod(0o755)
    except Exception:
        pass
    _SERVICE.write_text(_build_service())
    _TIMER.write_text(_build_timer(cfg["interval_minutes"]))
    _systemctl("daemon-reload")
    _systemctl("enable", "--now", _UNIT_NAME)
    _ok(f"telemt-dc-watch установлен (проверка каждые {cfg['interval_minutes']} мин)")
    _info(f"Лог: {_LOG}")
    try:
        dc_watch_cycle(force=True)
    except Exception as e:
        _warn(f"первый проход не удался: {e}")


def dc_watch_remove() -> None:
    """Остановить и удалить watchdog (конфиг/состояние/логи остаются)."""
    _systemctl("disable", "--now", _UNIT_NAME)
    for f in (_TIMER, _SERVICE, _SCRIPT):
        try:
            f.unlink(missing_ok=True)
        except Exception:
            pass
    _systemctl("daemon-reload")
    try:
        cfg = _load_wd_config()
        cfg["enabled"] = False
        _save_wd_config(cfg)
    except Exception:
        pass
    _ok("telemt-dc-watch остановлен и удалён")


# ══════════════════════════════════════════════════════════════════════════════
#  СТАТУС-СТРОКА + TUI-МЕНЮ
# ══════════════════════════════════════════════════════════════════════════════
def dc_watch_status_line() -> str:
    """Строка для шапки mtproto_menu."""
    if not _unit_enabled(_UNIT_NAME) and not _unit_active(_UNIT_NAME):
        return f"{DIM}не установлен{NC}"
    st = _load_wd_state()
    res = st.get("result", "")
    cov = st.get("cov", "")
    if res == "ok":
        return f"{GREEN}watch ✔ (DC {cov}%){NC}"
    if res == "down":
        return f"{RED}watch ✗ (DC {cov}%){NC}"
    if res in ("degraded",):
        return f"{YELLOW}watch ⚠ (DC {cov}%){NC}"
    if res in ("warmup", "off"):
        return f"{DIM}watch: {res}{NC}"
    if res == "api_unavailable":
        return f"{YELLOW}watch: API недоступен{NC}"
    return f"{DIM}установлен{NC}"


def do_manage_dc_watch() -> None:
    """Интерактивное меню: Telemt → DC-watchdog. Рамки — box_renderer."""
    from chimera.modules.box_renderer import (
        _box_top, _box_sep, _box_bottom, _box_row, _box_item, _box_item_exit,
        RED as _RED, GREEN as _GREEN, YELLOW as _YELLOW, CYAN as _CYAN,
        DIM as _DIM, NC as _NC,
    )
    from chimera.modules.proto_common import ProtoCancelled, proto_ask
    _Cancelled = ProtoCancelled

    def _pause():
        try:
            input(f"\n{_CYAN}Enter — продолжить...{_NC}")
        except EOFError:
            print()

    while True:
        os.system("clear")
        cfg = _load_wd_config()
        st = _load_wd_state()
        active = _unit_active(_UNIT_NAME)
        enabled = _unit_enabled(_UNIT_NAME)
        status_str = f'{_GREEN}активен{_NC}' if active else f'{_YELLOW}не активен{_NC}'

        _box_top("DC-WATCHDOG  •  ДОСТУПНОСТЬ ДАТА-ЦЕНТРОВ TELEGRAM")
        _box_row()
        _box_row(f"  {_DIM}Таймер:{_NC}         {status_str}")
        _box_row(f"  {_DIM}Интервал:{_NC}        раз в {cfg['interval_minutes']} мин")
        _box_row(f"  {_DIM}Порог покрытия:{_NC} {cfg['threshold_pct']}%"
                 f"  {_DIM}(0 = без предупреждений){_NC}")
        _box_row(f"  {_DIM}Замеров всего:{_NC}   {st.get('checked', 0)}")
        if st.get("cov") not in (None, ""):
            _box_row(f"  {_DIM}Покрытие сейчас:{_NC} {st.get('cov')}%  "
                     f"{_DIM}(было: {st.get('last_cov', '—')}%){_NC}")
            _box_row(f"  {_DIM}Вердикт:{_NC}         {st.get('result', '—')}")
        restart_str = (f'{_GREEN}вкл{_NC} (порог {cfg["restart_threshold_pct"]}%, '
                       f'подтверждение {cfg["restart_confirm"]} замера)'
                       if cfg["restart_enabled"] else f'{_DIM}выкл{_NC}')
        _box_row(f"  {_DIM}Авторестарт:{_NC}      {restart_str}")
        if st.get("restarts"):
            _box_row(f"  {_DIM}Рестартов:{_NC}      {st.get('restarts', 0)}  "
                     f"{_DIM}охлаждение {cfg['cooldown_minutes']} мин, "
                     f"потолок {cfg['max_pause_minutes']} мин{_NC}")
        _box_row(f"  {_DIM}Уведомления:{_NC}     {cfg['notify']}")
        _box_row()
        _box_row(f"  {_DIM}Лог: {_LOG}   Конфиг: {_WD_CONFIG}{_NC}")
        _box_row()
        _box_sep()
        _box_item("1", "📊  Показать DC-таблицу сейчас")
        _box_item("2", "⚡  Прогнать замер вручную")
        _box_item("3", "⚙️   Настройки (порог / интервал / рестарт / уведы)")
        _box_item("4", "🗑️   Удалить watchdog")
        if not (active or enabled):
            _box_item("5", "🚀  Установить watchdog")
        _box_item_exit("Q", "← Назад в меню Telemt")
        _box_bottom()
        print()
        try:
            ch = proto_ask(f"{_CYAN}Выбор: {_NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "q":
            return
        if ch == "1":
            from chimera.modules.telemt_runtime import runtime_menu
            # сразу DC-таблица: открываем runtime-меню на первом пункте
            try:
                import chimera.modules.telemt_runtime as _rt
                _rt._show_dcs()
            except Exception as e:
                _err(f"не удалось: {e}")
                _pause()
        elif ch == "2":
            rc = dc_watch_cycle(force=False)
            _ok("Замер выполнен." if rc != 2 else "Замер не удался (см. лог).")
            _pause()
        elif ch == "3":
            _menu_settings(cfg)
        elif ch == "4":
            dc_watch_remove()
            _pause()
        elif ch == "5" and not (active or enabled):
            dc_watch_install()
            _pause()


def _menu_settings(cfg: dict) -> None:
    from chimera.modules.box_renderer import (
        _box_top, _box_sep, _box_bottom, _box_row, _box_item_exit,
        CYAN as _CYAN, DIM as _DIM, NC as _NC,
    )
    from chimera.modules.proto_common import ProtoCancelled, proto_ask
    _Cancelled = ProtoCancelled

    def _ask_int(prompt: str, cur, lo, hi) -> int:
        raw = proto_ask(f"{_CYAN}{prompt} [{cur}] (Enter — без изменений): {_NC}", c=True).strip()
        if not raw:
            return cur
        if re.fullmatch(r"\d+", raw) and lo <= int(raw) <= hi:
            return int(raw)
        return cur

    while True:
        os.system("clear")
        _box_top("DC-WATCHDOG  •  НАСТРОЙКИ")
        _box_row()
        _box_row(f"  Порог покрытия:      {cfg['threshold_pct']}%   (0 = выкл предупреждения)")
        _box_row(f"  Интервал замера:     {cfg['interval_minutes']} мин")
        _box_row(f"  Авторестарт:         {'вкл' if cfg['restart_enabled'] else 'выкл'}")
        _box_row(f"  Порог рестарта:      {cfg['restart_threshold_pct']}%")
        _box_row(f"  Подтверждение:       {cfg['restart_confirm']} замера подряд")
        _box_row(f"  Охлаждение:          {cfg['cooldown_minutes']} мин")
        _box_row(f"  Потолок паузы:       {cfg['max_pause_minutes']} мин")
        _box_row(f"  Уведомления:         {cfg['notify']}")
        _box_row()
        _box_sep()
        _box_row("  [1] Порог покрытия    [2] Интервал     [3] Авторестарт вкл/выкл")
        _box_row("  [4] Порог рестарта   [5] Подтверждение  [6] Охлаждение")
        _box_row("  [7] Потолок паузы    [8] Уведы tg/none  [0] Назад")
        _box_item_exit("Q", "← Сохранить и выйти")
        _box_bottom()
        print()
        try:
            ch = proto_ask(f"{_CYAN}Выбор: {_NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch in ("q", "0"):
            _save_wd_config(cfg)
            return
        if ch == "1":
            cfg["threshold_pct"] = _ask_int("Порог 0..100", cfg["threshold_pct"], 0, 100)
        elif ch == "2":
            cfg["interval_minutes"] = _ask_int("Интервал, мин", cfg["interval_minutes"], 1, 1440)
        elif ch == "3":
            cfg["restart_enabled"] = not cfg["restart_enabled"]
        elif ch == "4":
            cfg["restart_threshold_pct"] = _ask_int("Порог 1..100", cfg["restart_threshold_pct"], 1, 100)
        elif ch == "5":
            cfg["restart_confirm"] = _ask_int("Замеров подряд", cfg["restart_confirm"], 1, 10)
        elif ch == "6":
            cfg["cooldown_minutes"] = _ask_int("Охлаждение, мин", cfg["cooldown_minutes"], 1, 1440)
        elif ch == "7":
            cfg["max_pause_minutes"] = _ask_int("Потолок, мин", cfg["max_pause_minutes"], 1, 1440)
        elif ch == "8":
            cfg["notify"] = "none" if cfg["notify"] == "tg" else "tg"
        _save_wd_config(cfg)
        # интервал менялся — переписать таймер, если активен
        if _unit_active(_UNIT_NAME):
            _TIMER.write_text(_build_timer(cfg["interval_minutes"]))
            _systemctl("daemon-reload")
            _systemctl("restart", _UNIT_NAME)
