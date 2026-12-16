#!/usr/bin/env python3
"""
chimera/modules/warp_endpoint_health.py
───────────────────────────────────────────────────────────────────────────────
Движок слоёных вердиктов здоровья WARP-эндпоинтов (L0-L4) + фоновый монитор.

КОРЕНЬ ПРОБЛЕМЫ (живой кейс «везде один и тот же варнинг»): конвейер смены
Endpoint сходился в ОДНУ handshake-пробу с коротким окном — ровно
REKEY_TIMEOUT WireGuard (ретрансмит initiation уходит ПОСЛЕ закрытия окна →
живые эндпоинты на lossy-путях систематически «dead»). Handshake ≠ рабочие
данные («torn down» — подключается, но рвёт данные — выглядел рабочим).
Контрольного замера не было → при мёртвых ключах wgcf / заблокированном
UDP «мёртв» каждый кандидат с одинаковой рекомендацией «возьмите другой
эндпоинт».

СЛОИ (вердикт строится по цепочке, каждый слой закрывает слепоту предыдущего):
  • L0 — baseline ПРОДА wg-warp: сервис активен, runtime-vs-конфиг endpoint,
    возраст handshake, RX/TX, trace (нода/страна/warp=on);
  • L1 — TCP-разведка (порты сети + RTT): НЕ вердикт (WARP — UDP-only),
    только ранжирование и сигнал «хост вообще отвечает»;
  • L2 — НАСТОЯЩИЙ WireGuard-handshake через ВРЕМЕННЫЙ интерфейс wg-probe:
    таблица маршрутизации 304, ip rule priority 139 (не конфликтует с
    wg-scout 303/140 из warp_subnet_table; прод wg-warp не трогается ВООБЩЕ),
    окно из настроек (≥2×REKEY_TIMEOUT), ретраи с пересозданием пира,
    t0-гард от ложного alive (старый latest-handshake не засчитывается);
  • L3 — ДАННЫЕ через туннель кандидата: N ICMP до 1.1.1.1 bind-по-адресу
    (потери%/туннель-RTT) + trace (нода/страна/warp=on) — ловит torn_down;
  • L4 — опциональная скорость (speed.cloudflare.com с Referer — приём
    vernette/warpscout, MIT; ВЫКЛЮЧЕНА по умолчанию, flag-gated).

ВЕРДИКТЫ: working / torn_down / dead / unverified (честная деградация —
«не можем проверить», а не ложное «эндпоинт не отвечает»).

ТЕСТ-ДРАЙВ: кандидат проверяется ПОЛНЫМ конвейером ДО применения — прод
не переключается (поднимается только временный wg-probe, который сносится
в finally даже при исключении). Смена Endpoint в warp.py гоняет эту пробу
первой: dead/torn отклоняются с точной причиной, unverified → честный
fallback на wg-set-пробу.

ДИАГНОСТИКА «ничего не работает» — развилка вместо одинакового варнинга:
prod_alive / endpoint_dead / keys_dead (альт-аккаунт пула хендшейкается →
бан ключей) / wg_udp_blocked (TCP жив, handshake нигде — DPI; рецепт:
AWG-транспорт) / network_down.

ФОНОВЫЙ МОНИТОР: cron --monitor (файл /etc/cron.d/warp-endpoint-health,
см. install-cron) — L0 каждые N минут, деградация → журнал; авто-смена на
лучшего working из отчёта ТОЛЬКО вне FULL и не чаще раза в 30 минут
(анти-флап); остановленный туннель — тишина.

ПЕРСИСТЕНТНОСТЬ (/var/lib/chimera/warp_endpoint_health.json): отчёт
(дедуп по endpoint, keep_endpoints/keep_days), журнал (100 записей:
switch/monitor/transport/probe), настройки (порты/времена/ретраи/пороги
потерь/веса/политика best_by/фильтры colo+страны/скорость/TG).

АРХИТЕКТУРА (канон репо, см. шапку warp.py): модуль НЕ импортирует
chimera.* на верхнем уровне — warp.py (и его транспорт-хелперы _wg_bin /
_warp_service_name / _transport_label / _wg_link_type) разрешаются ЛЕНИВО
в момент вызова через обёртки с getattr-фолбэками: движок импортируется
чисто даже до того, как параллельные правки warp.py легли в репо. Все
внешние команды — через собственную _run() (subprocess-обёртка в стиле
warp.py: capture/quiet/check, utf-8 + errors=replace). Никаких сетевых
обращений и требований root в момент импорта.

Подробности и рецепты — WARP_FAQ.md, разделы «Движок здоровья L0-L4» и
«Монитор/журнал/настройки».

Точка входа CLI (cron / диагностика из шелла):
    python3 -m chimera.modules.warp_endpoint_health --monitor | check | \
        test-drive | diagnose | scan | install-cron | status
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import argparse
import enum
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

# При запуске файла НАПРЯМУЮ (`python3 .../warp_endpoint_health.py --monitor`)
# Python кладёт в sys.path[0] каталог самого файла (.../chimera/modules), а НЕ
# корень проекта — относительный импорт пакета chimera падает с
# ModuleNotFoundError. Канон warp.py: вычисляем корень от пути файла.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

# ── ANSI (локальные, без зависимости от box_renderer: движок должен      ──
# ── подниматься в cron-окружении без TUI-импортов)                        ─
RED    = "\033[31m"
GREEN  = "\033[32m"
YELLOW = "\033[33m"
BLUE   = "\033[34m"
CYAN   = "\033[36m"
DIM    = "\033[2m"
NC     = "\033[0m"

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


# =============================================================================
#  ЛОГИРОВАНИЕ (стиль репо: ingress_geoip/health — самодостаточный _log,
#  пишущий в собственный журнал монитора; ошибки записи молча глотаются)
# =============================================================================
LOG_FILE = Path("/var/log/chimera/warp_endpoint_health.log")


def _log(level: str, msg: str) -> None:
    """Одна строка в журнал монитора (без ANSI, с таймстампом).

    Сбои записи (нет /var/log, нет root при ручном запуске) глотаются:
    журнал — телеметрия, а не критический путь; CLI-вывод идёт в stdout."""
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a") as f:
            ts = time.strftime("%Y-%m-%d %H:%M:%S")
            clean = _ANSI_RE.sub("", str(msg))
            f.write(f"[{ts}] [{level}] {clean}\n")
    except Exception:
        pass


def info(msg: str) -> None:
    print(f"{CYAN}[INFO]{NC}  {msg}")
    _log("INFO", msg)


def success(msg: str) -> None:
    print(f"{GREEN}[OK]{NC}    {msg}")
    _log("SUCCESS", msg)


def warn(msg: str) -> None:
    print(f"{YELLOW}[WARN]{NC}  {msg}")
    _log("WARN", msg)


def err(msg: str) -> None:
    """Ошибка в стиле репо ([ERR], красный) — однострочное сообщение.

    Многострочные stderr перед вызовом сворачиваются _err_tail()."""
    print(f"{RED}[ERR]{NC}   {msg}")
    _log("ERR", msg)


# =============================================================================
#  КОНСТАНТЫ
# =============================================================================
PROBE_IFACE = "wg-probe"

# Таблица/приоритет временного туннеля wg-probe. Занятые значения (см.
# warp_subnet_table.py): 300 = telemt, 301 = youtube, 302 = probe у
# warp_telegram_probe, 303 = wg-scout (приоритет 140). Наша пара 304/139:
# приоритет ВЫШЕ wg-scout (139 < 140 — при параллельной пробе наших
# сокетов правило сработает первым), таблица не пересекается ни с чьей.
# Правило матчит ТОЛЬКО src-адрес wg-probe (bind по адресу — данные L3/L4),
# прод-туннель и чужой трафик не затрагиваются.
PROBE_TABLE = 304
PROBE_RULE_PRIORITY = 139

# Прод-интерфейс и его окружение — читаются ЛЕНИВО из warp.py (обёртки
# ниже); эти значения — только фолбэки на случай, когда warp.py недоступен.
FALLBACK_WG_IFACE = "wg-warp"
FALLBACK_WG_CONFIG = "/etc/wireguard/wg-warp.conf"

# Окно handshake: ≥2×REKEY_TIMEOUT WireGuard (5 с) — живые эндпоинты на
# lossy-путях успевают ответить на ПЕРВЫЙ ретрансмит initiation, который
# уходит ровно через REKEY_TIMEOUT. 12 с покрывает два ретрансмита.
HANDSHAKE_WINDOW_SEC      = 12.0  # сек, bounded-ожидание handshake (L2)
HANDSHAKE_POLL_SEC        = 0.5   # сек, интервал опроса latest-handshakes
HANDSHAKE_RETRIES         = 2     # ретраи с ПЕРЕСОЗДАНИЕМ пира (fresh initiation)
HANDSHAKE_RETRY_PAUSE_SEC = 2.0   # сек, пауза между ретраями

# Возраст handshake прода, при котором туннель считается живым
# (REKEY_AFTER_TIME ~120 с; свежее 180 с → сессия активна).
WG_HANDSHAKE_FRESH_SEC = 180

# L3: данные через туннель кандидата.
ICMP_TARGET    = "1.1.1.1"                      # anycast CF, отвечает ICMP всегда
TRACE_URL      = "https://1.1.1.1/cdn-cgi/trace"
TRACE_TIMEOUT  = 7        # сек на попытку curl (handshake ленивый — 1-я ждёт)
TRACE_RETRIES  = 2
TRACE_PAUSE    = 1.0      # сек между попытками

# L4: скорость (ВЫКЛЮЧЕНА по умолчанию — настройки speed_enabled).
SPEED_URL_BASE  = "https://speed.cloudflare.com"
SPEED_REFERER   = "https://speed.cloudflare.com/"   # приём warpscout (MIT)
SPEED_BYTES     = 25_000_000                        # 25 МБ download-проба

# Порты WARP для TCP-разведки L1 (полный список — warp.WARP_SCAN_PORTS;
# здесь — рабочий минимум по умолчанию, расширяется из настроек).
WARP_PORTS_DEFAULT: tuple[int, ...] = (2408, 500, 1701, 4500)

# Персистентность.
STATE_FILE  = Path("/var/lib/chimera/warp_endpoint_health.json")
JOURNAL_MAX = 100      # записей (switch/monitor/transport/probe)
REPORT_KEEP = 200      # эндпоинтов в отчёте после дедупа
REPORT_KEEP_DAYS = 30  # дней хранения записей отчёта

# Cron фонового монитора. Содержимое ИДЕМПОТЕНТНО: повторная установка не
# переписывает файл без изменений (см. install_cron).
CRON_FILE = Path("/etc/cron.d/warp-endpoint-health")
CRON_LINE = (
    "*/5 * * * * root /usr/bin/env python3 -m chimera.modules.warp_endpoint_health "
    "--monitor >>/var/log/chimera/warp_endpoint_health.log 2>&1"
)

# Коды возврата CLI: 0 ok, 2 degraded, 3 dead, 1 error.
EXIT_OK      = 0
EXIT_ERROR   = 1
EXIT_DEGRADED = 2
EXIT_DEAD    = 3


# =============================================================================
#  ЧАСТНЫЕ ХЕЛПЕРЫ ТЕКСТА
# =============================================================================
def _err_tail(err: str | None, limit: int = 200) -> str:
    """Сворачивает многострочный stderr/stdout в ОДНУ строку для логов.

    Живой кейс: stderr wg/ip/curl — 3-5 строк с табуляцией и пустыми
    строками; в однострочном журнале монитора они либо глотались целиком
    (тихая потеря причины сбоя), либо разрывали журнал на месиво. Здесь:
    split по переводам строки → strip каждой части → склейка через
    ' | ' → внутренние прогоны whitespace (табы, двойные пробелы)
    схлопываются в один пробел → возврат ХВОСТА до `limit` символов
    (префикс '…' при обрезке: причина сбоя почти всегда в конце —
    «command not found», «Operation not permitted» и т.п.).

    None / пустая / полностью-whitespace строка → '' (вызывающий код
    подставляет свой текст «неизвестная ошибка»)."""
    if err is None:
        return ""
    text = str(err)
    if not text.strip():
        return ""
    if limit <= 0:
        return ""
    one_line = " | ".join(
        re.sub(r"\s+", " ", part.strip())
        for part in text.split("\n")
        if part.strip()
    )
    if len(one_line) > limit:
        return "…" + one_line[-limit:]
    return one_line


def _fmt_age(sec: float | None) -> str:
    """Возраст handshake человекочитаемо: 34 с / 5 мин / 2 ч / —."""
    if sec is None:
        return "—"
    sec = int(sec)
    if sec < 0:
        return "—"
    if sec < 90:
        return f"{sec} с"
    if sec < 5400:
        return f"{sec // 60} мин"
    return f"{sec // 3600} ч"


def _fmt_bytes(n: int | None) -> str:
    """RX/TX человекочитаемо: 1.2 GiB / 340 MiB / 12 KiB / —."""
    if not n:
        return "—"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024.0
    return f"{n:.1f} TiB"


def _command_exists(cmd: str) -> bool:
    """Наличие бинаря в PATH (shutil.which — без зависимости от _core)."""
    return shutil.which(cmd) is not None


# =============================================================================
#  ЕДИНАЯ ОБЁРТКА ДЛЯ SHELL-КОМАНД (канон warp.py + timeout)
# =============================================================================
def _run(
    cmd: list[str],
    capture: bool = False,
    check: bool = False,
    quiet: bool = False,
    timeout: float | None = None,
    cwd: str | None = None,
    env: dict | None = None,
) -> subprocess.CompletedProcess:
    """Единственная точка выполнения внешних команд в модуле.

    check=False по умолчанию (канон warp.py): большинство вызовов здесь —
    идемпотентные операции с `ip route`/`ip rule`/systemctl, где ненулевой
    код возврата (маршрут уже существует, юнит уже остановлен) — норма.
    Отличие от warp._run: явный `timeout` — пробы гоняются против чужих
    серверов, зависший curl/ping не должен вешать цикл монитора; по
    таймауту возвращается CompletedProcess(124) с однострочным stderr,
    а не исключение."""
    kw: dict = {"check": check, "cwd": cwd}
    if env:
        merged = os.environ.copy()
        merged.update(env)
        kw["env"] = merged
    if capture:
        kw.update(capture_output=True, text=True, encoding="utf-8", errors="replace")
    elif quiet:
        kw.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if timeout is not None:
        kw["timeout"] = timeout
    try:
        return subprocess.run(cmd, **kw)
    except FileNotFoundError:
        if check:
            raise
        return subprocess.CompletedProcess(cmd, 127, stdout="", stderr=f"command not found: {cmd[0]}")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            cmd, 124, stdout="", stderr=f"timeout after {timeout}s: {' '.join(cmd[:3])}")


def _run_ip_tolerant(args: list[str], tolerate: tuple[str, ...] = ("File exists",)) -> bool:
    """`ip`-команда с нормой на «уже существует»: True, если rc==0 ИЛИ stderr
    содержит ожидаемую строку (идемпотентный повтор установки правила/маршрута
    после нештатного завершения прошлой пробы). Иначе — warn с однострочным
    хвостом stderr (err-tail) и False."""
    r = _run(args, capture=True, check=False)
    ok = r.returncode == 0 or any(t in (r.stderr or "") for t in tolerate)
    if not ok:
        warn(f"команда не принята: {' '.join(args[:6])}…: {_err_tail(r.stderr)}")  # err-tail:
    return ok


# =============================================================================
#  ЛЕНИВЫЙ ДОСТУП К warp.py (канон репо: циклический импорт — см. шапку
#  warp.py; транспорт-хелперы добавляются в warp.py параллельной правкой —
#  getattr-фолбэки держат импорт движка чистым ДО её приземления)
# =============================================================================
def _warp_mod():
    """Ленивый импорт chimera.modules.warp в момент вызова.

    Top-level импорт запрещён каноном: warp.py сам лениво импортирует этот
    движок (пункты меню 9-12 Endpoint Manager), а warp_subnet_table уже
    импортирует warp сверху — прямой import создал бы цикл."""
    from chimera.modules import warp
    return warp


def _warp_iface_name() -> str:
    """Имя прод-интерфейса (warp.WG_INTERFACE; фолбэк wg-warp)."""
    try:
        return str(getattr(_warp_mod(), "WG_INTERFACE", FALLBACK_WG_IFACE))
    except Exception:
        return FALLBACK_WG_IFACE


def _warp_config_path() -> Path:
    """Путь к конфигу прода (warp.WG_CONFIG; фолбэк /etc/wireguard/wg-warp.conf)."""
    try:
        return Path(getattr(_warp_mod(), "WG_CONFIG", FALLBACK_WG_CONFIG))
    except Exception:
        return Path(FALLBACK_WG_CONFIG)


def _wg_bin() -> str:
    """Бинарь WireGuard-утилит (warp._wg_bin: 'wg' или 'awg' при AmneziaWG)."""
    try:
        fn = getattr(_warp_mod(), "_wg_bin", None)
        if callable(fn):
            return str(fn())
    except Exception:
        pass
    return "wg"


def _warp_service_name() -> str:
    """Имя systemd-юнита прода (warp._warp_service_name; фолбэк wg-quick@wg-warp)."""
    try:
        fn = getattr(_warp_mod(), "_warp_service_name", None)
        if callable(fn):
            return str(fn())
    except Exception:
        pass
    return f"wg-quick@{_warp_iface_name()}"


def _transport_label() -> str:
    """Человекочитаемый транспорт (warp._transport_label: 'wg'/'awg')."""
    try:
        fn = getattr(_warp_mod(), "_transport_label", None)
        if callable(fn):
            return str(fn())
    except Exception:
        pass
    return "wg"


def _wg_link_type() -> str:
    """Тип link для `ip link add ... type <X>` (warp._wg_link_type:
    'wireguard' или 'amneziawg' — транспорт WARP-over-AmneziaWG)."""
    try:
        fn = getattr(_warp_mod(), "_wg_link_type", None)
        if callable(fn):
            return str(fn())
    except Exception:
        pass
    return "wireguard"


def _awg_probe_junk_args() -> tuple[str, ...]:
    """Junk-аргументы (Jc/Jmin/Jmax + I1-I5) для `awg set` при AWG-транспорте
    (warp._awg_scout_junk_args; на vanilla-wg — пусто)."""
    try:
        fn = getattr(_warp_mod(), "_awg_scout_junk_args", None)
        if callable(fn):
            out = fn()
            if out:
                return tuple(out)
    except Exception:
        pass
    return ()


def _parse_endpoint_host_port(endpoint: str) -> tuple[str | None, int | None]:
    """endpoint 'ip:port'/'домен:порт' → (host, port). Канон —
    warp._parse_endpoint_host_port; фолбэк — собственный разбор без
    резолва (домен резолвит сам wg set; некорректный порт/хост → None)."""
    try:
        fn = getattr(_warp_mod(), "_parse_endpoint_host_port", None)
        if callable(fn):
            return fn(endpoint)
    except Exception:
        pass
    if not endpoint or ":" not in endpoint:
        return None, None
    host, _, port_s = endpoint.rpartition(":")
    host = host.strip("[]")
    if not host or not port_s.isdigit():
        return None, None
    port = int(port_s)
    if not (1 <= port <= 65535):
        return None, None
    return host, port


def _warp_addr_v4_v6(fields: dict) -> tuple[str | None, str | None]:
    """Адреса туннеля из Address-полей (канон — warp._warp_addr_v4_v6,
    включая comma-списки; фолбэк — тот же разбор локально)."""
    try:
        fn = getattr(_warp_mod(), "_warp_addr_v4_v6", None)
        if callable(fn):
            return fn(fields)
    except Exception:
        pass
    addrs: list[str] = []
    for a in fields.get("address") or []:
        addrs.extend(p.strip() for p in str(a).split(",") if p.strip())
    v4 = next((a.split("/")[0] for a in addrs if ":" not in a), None)
    v6 = next((a.split("/")[0] for a in addrs if ":" in a), None)
    return v4, v6


def _fallback_endpoints() -> list[str]:
    """Fallback-кандидаты (warp.WARP_FALLBACK_ENDPOINTS — фиксированные CF
    + сгенерированные из документированных диапазонов)."""
    try:
        eps = getattr(_warp_mod(), "WARP_FALLBACK_ENDPOINTS", None)
        if eps:
            return [str(e) for e in eps]
    except Exception:
        pass
    return [
        "162.159.192.1:2408", "162.159.193.10:2408", "188.114.96.1:2408",
        "188.114.97.1:2408", "162.159.195.1:2408",
    ]


def _canonical_probe_endpoints(cap: int = 8) -> list[str]:
    """Канонические эндпоинты для посева в глубокий скан на хостингах,
    где CF не отвечает по TCP (багрепорт 16.12.2026: TCP-разведка
    систематически пропускает РАБОЧИЕ UDP-эндпоинты — 162.159.192.1:2408
    и 8.6.112.45:864 двигались в dead, движковый handshake давал working
    с 0% потерь). Источники посева: фиксированный fallback-набор +
    актуальный A/AAAA-резолв engage.cloudflareclient.com (это СЕЙЧАС
    обслуживающие anycast-адреса CF). Текущий runtime-эндпоинт прод-туннеля
    исключается (проба по нему конфликтует роумингом WireGuard-пира с
    живым keepalive прода). v6 — в скобках."""
    out: list[str] = []
    for ep in ("162.159.192.1:2408", "162.159.193.1:500", "162.159.195.1:1701",
               "162.159.204.1:894", "162.159.239.1:4500"):
        if ep not in out:
            out.append(ep)
    # Резолв engage: v4 → ip:2408, v6 → [v6]:2408; по 2 адреса на семью
    # (anycast — больше информации не несёт). Резолв может не ехать (нет
    # DNS в cron-окружении) — тихо пропускаем, фиксы остаются.
    try:
        infos = socket.getaddrinfo("engage.cloudflareclient.com", None)
    except OSError:
        infos = []
    added_v4 = added_v6 = 0
    for fam, _t, _p, _cn, sa in infos or []:
        ep = f"[{sa[0]}]:2408" if fam == socket.AF_INET6 else f"{sa[0]}:2408"
        if ep in out:
            continue
        if fam == socket.AF_INET6:
            if added_v6 >= 2:
                continue
            added_v6 += 1
        else:
            if added_v4 >= 2:
                continue
            added_v4 += 1
        out.append(ep)
    # Текущий runtime-эндпоинт прода исключаем: wg-probe по нему
    # конфликтует роумингом пира с живым keepalive прода (сравнение
    # строковое — "[v6]:порт"/"ip:порт"/"домен:порт" как отдал конфиг).
    try:
        current = _warp_mod()._get_warp_endpoint_full()
    except Exception:
        current = None
    if current:
        out = [ep for ep in out if ep != current]
    return out[:cap]


def _warp_fields() -> dict | None:
    """Поля [Interface]/[Peer] прода (канон — warp._parse_wg_config_fields;
    фолбэк — собственный парсер того же формата). None = ключей нет."""
    try:
        fn = getattr(_warp_mod(), "_parse_wg_config_fields", None)
        if callable(fn):
            return fn()
    except Exception:
        pass
    conf = _warp_config_path()
    try:
        if conf.exists():
            return _parse_wg_conf_text(conf.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        pass
    return None


def _parse_wg_conf_text(text: str) -> dict | None:
    """Минимальный парсер wg-конфига (формат warp._parse_wg_config_fields):
    Address (список), PrivateKey, PublicKey, Endpoint, MTU, keepalive.
    None, если ключей нет. Используется и для альт-аккаунтов пула."""
    fields: dict = {"address": [], "private_key": None, "public_key": None,
                    "endpoint": None, "keepalive": "25", "mtu": None, "dns": None}
    section = ""
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            section = line.lower()
            continue
        if "=" not in line:
            continue
        key, val = (x.strip() for x in line.split("=", 1))
        kl = key.lower()
        if section == "[interface]":
            if kl == "address":
                fields["address"].append(val)
            elif kl == "privatekey":
                fields["private_key"] = val
            elif kl == "dns":
                fields["dns"] = val
            elif kl == "mtu":
                fields["mtu"] = val
        elif section == "[peer]":
            if kl == "publickey":
                fields["public_key"] = val
            elif kl == "endpoint":
                fields["endpoint"] = val
            elif kl == "persistentkeepalive":
                fields["keepalive"] = val
    if not fields["private_key"] or not fields["public_key"]:
        return None
    return fields


def _alt_account_fields() -> dict | None:
    """Ключи АЛЬТ-аккаунта из пула регистраций (warp_pool) —证据 для ветки
    keys_dead: если альт-аккаунт хендшейкается тем же сетевым путём, а свой
    нет — забанены именно ключи основного аккаунта. Пул пуст/модуль
    недоступен → None (ветка не проверяется, развилка честно деградирует)."""
    try:
        from chimera.modules import warp_pool
    except Exception:
        return None
    pool_dir = getattr(warp_pool, "POOL_DIR", None)
    if not pool_dir:
        return None
    pool = Path(pool_dir)
    if not pool.is_dir():
        return None
    # Аккаунты пула: account-NN/warp.conf (или *.conf на верхнем уровне —
    # старая раскладка); берём ПЕРВЫЙ конфиг с полноценной парой ключей.
    confs = sorted(pool.glob("account-*/*.conf")) + sorted(pool.glob("*.conf"))
    for conf in confs:
        try:
            fields = _parse_wg_conf_text(conf.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if fields and fields.get("private_key") and fields.get("public_key"):
            return fields
    return None


def _service_active() -> bool:
    """Активен ли systemd-юнит прод-туннеля (systemctl is-active)."""
    r = _run(["systemctl", "is-active", _warp_service_name()], capture=True, check=False)
    return (r.stdout or "").strip() == "active"


def _current_mode() -> str | None:
    """Текущий режим маршрутизации WARP (full/selective/runet) из
    состояния ядра; None — состояние недоступно (авто-смена монитора
    остаётся разрешённой: условие — «только ВНЕ full»)."""
    try:
        warp = _warp_mod()
        get = getattr(warp, "_state_get", None)
        if callable(get):
            mode = get("WARP_MODE", None)
            return str(mode) if mode else None
    except Exception:
        pass
    return None


def _warp_change_endpoint(endpoint: str, rtt_ms: float | None = None) -> bool:
    """Смена Endpoint прода через warp._change_warp_endpoint (лениво;
    сигнатура параллельной правки допускает interactive=False — терпим
    оба варианта вызова). False, если warp.py недоступен/отказал."""
    try:
        warp = _warp_mod()
        fn = getattr(warp, "_change_warp_endpoint", None)
        if not callable(fn):
            return False
        try:
            return bool(fn(endpoint, rtt_ms=rtt_ms))
        except TypeError:
            return bool(fn(endpoint))
    except Exception:
        return False


# =============================================================================
#  МОДЕЛИ: ВЕРДИКТЫ, ВЕТКИ ДИАГНОСТИКИ, РЕЗУЛЬТАТЫ
# =============================================================================
class Verdict(str, enum.Enum):
    """Слоёный вердикт здоровья эндпоинта.

    working    — handshake прошёл И данные идут (потери ≤ порога);
    torn_down  — handshake прошёл, но данные рвутся/отсутствуют (подключается,
                 но туннель мёртв для трафика — слепота чисто handshake-проб);
    dead       — handshake не прошёл за окно (UDP-путь недоступен/порт закрыт);
    unverified — проверить невозможно (нет wg/ключей/интерфейс не поднимается,
                 endpoint некорректен) — честная деградация, НЕ «dead»."""
    WORKING   = "working"
    TORN_DOWN = "torn_down"
    DEAD      = "dead"
    UNVERIFIED = "unverified"


class DiagnosisBranch(str, enum.Enum):
    """Развилка «ничего не работает» — вместо одинакового варнинга."""
    PROD_ALIVE     = "prod_alive"      # прод жив — проблема не в WARP
    ENDPOINT_DEAD  = "endpoint_dead"   # эндпоинты мертвы/рвут данные, ключи ок
    KEYS_DEAD      = "keys_dead"       # альт-аккаунт хендшейкается → бан ключей
    WG_UDP_BLOCKED = "wg_udp_blocked"  # TCP жив, handshake нигде — DPI → AWG
    NETWORK_DOWN   = "network_down"    # не ходит даже TCP — аплинк/маршрут/DNS


# Коды возврата CLI по вердикту (0 ok / 2 degraded / 3 dead / 1 error).
VERDICT_EXIT_CODES: dict[Verdict, int] = {
    Verdict.WORKING: EXIT_OK,
    Verdict.TORN_DOWN: EXIT_DEGRADED,
    Verdict.UNVERIFIED: EXIT_DEGRADED,
    Verdict.DEAD: EXIT_DEAD,
}

VERDICT_TITLES: dict[Verdict, str] = {
    Verdict.WORKING:    f"{GREEN}РАБОЧИЙ{NC}",
    Verdict.TORN_DOWN:  f"{YELLOW}РВЁТСЯ (torn_down){NC}",
    Verdict.DEAD:       f"{RED}МЁРТВ (dead){NC}",
    Verdict.UNVERIFIED: f"{DIM}НЕ ПРОВЕРЕН (unverified){NC}",
}


@dataclass
class HealthResult:
    """Итог слоёной проверки ОДНОГО эндпоинта (L1-L4)."""
    endpoint: str
    verdict: Verdict = Verdict.UNVERIFIED
    score: float = 0.0                 # 0..100, веса из настроек
    handshake_ok: bool = False
    loss_pct: float | None = None      # потери ICMP через туннель кандидата
    rtt_ms: float | None = None        # туннельный RTT (avg ICMP)
    tcp_rtt_ms: float | None = None    # RTT TCP-разведки (НЕ вердикт)
    colo: str | None = None            # нода выхода (IATA)
    loc: str | None = None             # страна выхода
    warp_on: bool = False              # warp=on в trace через кандидата
    speed_mbps: float | None = None    # L4, только при speed_enabled
    reason: str = ""                   # главная причина вердикта
    recommendation: str = ""           # «применять?» — человекочитаемо
    details: dict = field(default_factory=dict)   # сырые результаты слоёв
    timings: dict = field(default_factory=dict)   # {l1_ms, l2_ms, l3_ms, l4_ms, total_ms}
    ts: int = field(default_factory=lambda: int(time.time()))

    def to_dict(self) -> dict:
        """Сериализация для отчёта/state-файла (Verdict → строка)."""
        return {
            "endpoint": self.endpoint,
            "verdict": self.verdict.value,
            "score": self.score,
            "handshake_ok": self.handshake_ok,
            "loss_pct": self.loss_pct,
            "rtt_ms": self.rtt_ms,
            "tcp_rtt_ms": self.tcp_rtt_ms,
            "colo": self.colo,
            "loc": self.loc,
            "warp_on": self.warp_on,
            "speed_mbps": self.speed_mbps,
            "reason": self.reason,
            "recommendation": self.recommendation,
            "details": self.details,
            "timings": self.timings,
            "ts": self.ts,
        }


@dataclass
class DiagnosisResult:
    """Итог развилки «ничего не работает»."""
    branch: DiagnosisBranch
    title: str
    recommendation: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "branch": self.branch.value,
            "title": self.title,
            "recommendation": self.recommendation,
            "evidence": self.evidence,
            "ts": int(time.time()),
        }


# =============================================================================
#  ПЕРСИСТЕНТНОСТЬ: STATE / НАСТРОЙКИ / ОТЧЁТ / ЖУРНАЛ
# =============================================================================
def _state_fresh() -> dict:
    """Каркас свежего состояния (ничего не пишется на диск до state_save)."""
    return {"settings": {}, "report": [], "journal": [], "monitor": {}, "last_check": {}}


def state_load() -> dict:
    """Читает STATE_FILE; отсутствие/битый файл → свежий каркас (БЕЗ записи).

    Никогда не бросает: битый state.json (например, оборванная запись при
    питании) не должен ронять цикл монитора — работаем с дефолтами."""
    try:
        if STATE_FILE.exists():
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("settings", {})
                data.setdefault("report", [])
                data.setdefault("journal", [])
                data.setdefault("monitor", {})
                data.setdefault("last_check", {})
                return data
    except Exception as e:
        warn(f"state-файл не читается ({STATE_FILE}), работаем с дефолтами: "
             f"{_err_tail(str(e), 120)}")  # err-tail: однострочная причина в лог
    return _state_fresh()


def state_save(state: dict) -> bool:
    """Атомарно пишет STATE_FILE (tmp + os.replace — читатель никогда не
    видит полуфайл). Сбой (нет /var/lib, нет root) → warn + False,
    НЕ исключение: персистентность — телеметрия, не критический путь."""
    try:
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = STATE_FILE.with_name(STATE_FILE.name + ".tmp")
        tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, STATE_FILE)
        return True
    except OSError as e:
        warn(f"не удалось сохранить {STATE_FILE}: {_err_tail(str(e), 120)}")  # err-tail:
        return False


def _settings_defaults() -> dict:
    """Дефолты настроек движка (редактируются из TUI Endpoint Manager)."""
    return {
        # L1: TCP-разведка
        "ports": list(WARP_PORTS_DEFAULT),
        "tcp_timeout_sec": 1.5,
        # L2: handshake
        "handshake_window_sec": HANDSHAKE_WINDOW_SEC,
        "handshake_poll_sec": HANDSHAKE_POLL_SEC,
        "handshake_retries": HANDSHAKE_RETRIES,
        "handshake_retry_pause_sec": HANDSHAKE_RETRY_PAUSE_SEC,
        # L3: данные
        "icmp_count": 5,
        "icmp_timeout_sec": 2,
        "trace_enabled": True,
        "trace_timeout_sec": TRACE_TIMEOUT,
        "trace_retries": TRACE_RETRIES,
        "trace_retry_pause_sec": TRACE_PAUSE,
        # L4: скорость (ВЫКЛ по умолчанию — flag-gated)
        "speed_enabled": False,
        "speed_timeout_sec": 20,
        "speed_bytes": SPEED_BYTES,
        # TG 5 ДЦ в тест-драйве (сетевые пробы Telegram)
        "tg_enabled": False,
        # Пороги и веса
        "loss_ok_pct": 25.0,
        "rtt_warn_ms": 350.0,
        "weights": {"handshake": 40, "data": 40, "tcp": 15, "speed": 5},
        # Политика выбора лучшего + фильтры
        "best_by": "score",           # score | loss | rtt
        "colo_blacklist": [],         # IATA-коды нежелательных нод (ЧС)
        "country_whitelist": [],      # пусто = любая страна
        # Отчёт
        "keep_endpoints": REPORT_KEEP,
        "keep_days": REPORT_KEEP_DAYS,
        # Монитор
        "monitor_interval_min": 5,
        "monitor_auto_switch": True,
        "monitor_switch_cooldown_min": 30,
    }


def settings_load(state: dict | None = None) -> dict:
    """Дефолты, поверх — сохранённые настройки (белый список ключей:
    мусор из битого state.json не протекает в логику; weights мержатся
    поэлементно)."""
    state = state if state is not None else state_load()
    saved = state.get("settings") or {}
    defaults = _settings_defaults()
    merged = dict(defaults)
    for key, val in saved.items():
        if key in defaults:
            merged[key] = val
    if isinstance(saved.get("weights"), dict):
        weights = dict(defaults["weights"])
        weights.update({k: v for k, v in saved["weights"].items() if k in weights})
        merged["weights"] = weights
    return merged


def settings_update(updates: dict, state: dict | None = None) -> dict:
    """Применяет частичные правки настроек (из TUI) и сохраняет state.
    Возвращает новые эффективные настройки. Неизвестные ключи игнорируются
    с warn — опечатка в TUI не должна молча портить конфиг."""
    state = state if state is not None else state_load()
    settings = settings_load(state)
    known = set(_settings_defaults())
    applied: dict = {}
    for key, val in (updates or {}).items():
        if key not in known:
            warn(f"настройка {key!r} неизвестна — игнорируется")
            continue
        applied[key] = val
    state["settings"] = dict(state.get("settings") or {}, **applied)
    state_save(state)
    return settings_load(state)


def _journal_add(state: dict, kind: str, msg: str, cap: int = JOURNAL_MAX) -> dict:
    """Добавляет запись в журнал (switch/monitor/transport/probe), держит
    последние `cap` записей. Сообщение гарантированно ОДНО строкой —
    многострочный текст сворачивается _err_tail (журнал читается в
    статус-экране и логе монитора одной строкой на событие)."""
    journal = state.setdefault("journal", [])
    if not isinstance(journal, list):
        journal = state["journal"] = []
    journal.append({"ts": int(time.time()), "kind": str(kind),
                    "msg": _err_tail(msg, 300) or str(msg)[:300]})  # err-tail: одна строка на событие
    if len(journal) > cap:
        del journal[:len(journal) - cap]
    return state


def _report_add(state: dict, entry: dict, settings: dict | None = None) -> dict:
    """Добавляет/обновляет запись отчёта: ДЕДУП по endpoint (свежая проба
    заменяет старую — эндпоинт в отчёте один, с последними метриками),
    затем чистка по возрасту (keep_days) и по количеству (keep_endpoints)."""
    settings = settings if settings is not None else settings_load(state)
    report = state.setdefault("report", [])
    if not isinstance(report, list):
        report = state["report"] = []
    endpoint = entry.get("endpoint")
    if endpoint:
        report[:] = [r for r in report if r.get("endpoint") != endpoint]
    report.append(entry)
    report.sort(key=lambda r: r.get("ts", 0), reverse=True)
    keep_days = int(settings.get("keep_days", REPORT_KEEP_DAYS) or 1)
    cutoff = int(time.time()) - keep_days * 86400
    report[:] = [r for r in report if int(r.get("ts", 0)) >= cutoff]
    keep_eps = int(settings.get("keep_endpoints", REPORT_KEEP) or 1)
    if len(report) > keep_eps:
        report[:] = report[:keep_eps]
    return state


def _pick_best_from_report(report: list, settings: dict,
                           exclude: str | None = None) -> dict | None:
    """Лучший РАБОЧИЙ кандидат из отчёта для авто-смены/рекомендаций.

    Фильтры: verdict == working, эндпоинт ≠ exclude (текущий), colo не в
    чёрном списке, страна в белом (пустой белый = любая). Политика best_by:
    score (максимальный, дефолт) | loss (минимальные потери) | rtt (минимальный
    RTT). None, если подходящих нет — «авто-подбор консультируется с отчётом»:
    реальных потерь нет → скан, а не слепое переключение."""
    blacklist = {str(c).upper() for c in (settings.get("colo_blacklist") or [])}
    whitelist = {str(c).upper() for c in (settings.get("country_whitelist") or [])}
    cands: list[dict] = []
    for r in report or []:
        if not isinstance(r, dict) or r.get("verdict") != Verdict.WORKING.value:
            continue
        if exclude and r.get("endpoint") == exclude:
            continue
        colo = (r.get("colo") or "").upper()
        if colo and colo in blacklist:
            continue
        loc = (r.get("loc") or "").upper()
        if whitelist and loc not in whitelist:
            continue
        cands.append(r)
    if not cands:
        return None
    best_by = str(settings.get("best_by", "score") or "score")

    def _loss(r: dict) -> float:
        return r["loss_pct"] if isinstance(r.get("loss_pct"), (int, float)) else 0.0

    def _rtt(r: dict) -> float:
        return r["rtt_ms"] if isinstance(r.get("rtt_ms"), (int, float)) else 9999.0

    if best_by == "loss":
        return min(cands, key=_loss)
    if best_by == "rtt":
        return min(cands, key=_rtt)
    return max(cands, key=lambda r: r.get("score") if isinstance(r.get("score"), (int, float)) else 0.0)


def best_from_report(exclude: str | None = None, state: dict | None = None) -> dict | None:
    """Публичный API для warp.py: лучший рабочий кандидат из отчёта
    (авто-подбор Endpoint консультируется с отчётом — реальные потери,
    а не TCP-RTT сканера)."""
    state = state if state is not None else state_load()
    return _pick_best_from_report(state.get("report") or [], settings_load(state), exclude=exclude)


# =============================================================================
#  L0 — BASELINE ПРОД-ЭНДПОИНТА (сервис/конфиг-vs-runtime/возраст
#  handshake/RX-TX/trace). Кандидаты не участвуют.
# =============================================================================
def _wg_show_peer_field(iface: str, field: str) -> str:
    """`wg show <iface> <field>` → последняя непустая строка (однопировый
    wg-warp). Пустая строка при ошибке/отсутствии интерфейса."""
    r = _run([_wg_bin(), "show", iface, field], capture=True, check=False)
    if r.returncode != 0:
        # err-tail: wg show упал (нет интерфейса/прав) — однострочная причина
        warn(f"wg show {iface} {field}: {_err_tail(r.stderr)}")  # err-tail:
        return ""
    return (r.stdout or "").strip()


def _wg_latest_handshake_iface(iface: str) -> int:
    """Максимальный latest-handshake интерфейса (epoch сек; 0 = никогда)."""
    out = _wg_show_peer_field(iface, "latest-handshakes")
    ts = 0
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[-1].isdigit():
            ts = max(ts, int(parts[-1]))
    return ts


def _wg_transfer_iface(iface: str) -> tuple[int, int]:
    """(rx, tx) байт по `wg show <iface> transfer` (однопировый wg-warp)."""
    out = _wg_show_peer_field(iface, "transfer")
    rx = tx = 0
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
            rx += int(parts[1])
            tx += int(parts[2])
    return rx, tx


def _wg_runtime_endpoint_iface(iface: str) -> str | None:
    """Runtime-endpoint пира (`wg show <iface> endpoints` → ip:port)."""
    out = _wg_show_peer_field(iface, "endpoints")
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and ":" in parts[-1]:
            return parts[-1]
    return None


def _iface_exists(iface: str) -> bool:
    """Есть ли ЛИНК интерфейса (`ip link show dev`) — правда о существовании
    интерфейса, В ОТЛИЧИЕ от runtime_endpoint, который может быть (none) у
    ЖИВОГО интерфейса (пир без endpoint: DNS-гонка на буте wg setconf или
    прерванная проба). Инцидент 16.12.2026: L0 выводил «интерфейс: нет»
    при живом линке — интерфейс есть, пир просто без endpoint."""
    r = _run(["ip", "link", "show", "dev", iface],
             capture=True, check=False)
    return r.returncode == 0


def _trace_via_iface(iface: str, timeout: float = TRACE_TIMEOUT,
                     retries: int = 1) -> dict:
    """Trace через ПРОД-интерфейс bind-по-имени (канон rehandshake_prod в
    warp_subnet_table: имя не резолвится нормальным DNS, --noproxy страхует
    от proxy-env). Best-effort: в SELECTIVE маршрут 1.1.1.1 может не лежать
    в туннеле → проба просто не ответит (warp_on=None не рвёт вердикт L0,
    решает свежесть handshake)."""
    if not _command_exists("curl"):
        return {"status": "skipped", "reason": "curl не найден"}
    last_err = ""
    for _attempt in range(max(1, retries)):
        r = _run(["curl", "-sS", "--noproxy", "*", "--interface", iface,
                  "--max-time", str(timeout), TRACE_URL],
                 capture=True, check=False, timeout=timeout + 4)
        if r.returncode == 0 and "colo=" in (r.stdout or ""):
            parsed = _parse_trace_body(r.stdout or "")
            return {"status": "done", **parsed}
        if r.returncode != 0:
            last_err = _err_tail(r.stderr, 120) or f"curl rc={r.returncode}"
        else:
            last_err = "no colo= in trace"
    return {"status": "failed", "err": last_err,
            **_parse_trace_body("")}


def prod_baseline(fields: dict | None = None, with_trace: bool = True) -> dict:
    """L0 — снимок здоровья ПРОДА wg-warp (без кандидатов, ничего не меняет).

    Собирает: активность сервиса, наличие интерфейса, конфиг-vs-runtime
    endpoint (расхождение = смена применена частично/конфиг правили руками),
    возраст latest-handshake (fresh ≤ 180 с), RX/TX, trace (нода/страна/
    warp=on; best-effort). Итоговый status:
      alive    — handshake свежий и trace не опровергает warp;
      degraded — handshake свежий, но данных нет (torn), ЛИБО туннель
                 остановлен (service inactive — намеренная остановка);
      dead     — handshake просрочен/отсутствует при активном сервисе.
    Отдельный ключ stopped=True distinguает намеренно опущенный туннель
    (монитор в этом случае хранит тишину)."""
    now = int(time.time())
    out: dict = {
        "ts": now,
        "iface": _warp_iface_name(),
        "transport": _transport_label(),
        "service_active": False,
        "iface_present": False,
        "stopped": False,
        "config_endpoint": None,
        "runtime_endpoint": None,
        "endpoint_mismatch": False,
        "handshake_ts": 0,
        "handshake_age_sec": None,
        "handshake_fresh": False,
        "rx_bytes": 0,
        "tx_bytes": 0,
        "colo": None, "loc": None, "warp_on": None,
        "trace_err": None,
        "status": "dead",
        "note": "",
    }
    out["service_active"] = _service_active()
    fields = fields if fields is not None else _warp_fields()
    out["config_endpoint"] = (fields or {}).get("endpoint")

    if not _command_exists(_wg_bin()):
        out["note"] = f"утилита {_wg_bin()!r} не найдена — L0 ограничен"
        out["status"] = "stopped" if not out["service_active"] else "dead"
        out["stopped"] = not out["service_active"]
        return out

    out["runtime_endpoint"] = _wg_runtime_endpoint_iface(out["iface"])
    # Инцидент 16.12.2026: iface_present раньше выводился из «есть ли
    # runtime_endpoint» — пир без endpoint (DNS-гонка на буте) делал ЖИВОЙ
    # интерфейс «отсутствующим» в L0. Правда о линке — ip link show.
    out["iface_present"] = _iface_exists(out["iface"])
    if (out["iface_present"] and out["service_active"]
            and not out["runtime_endpoint"]):
        out["note"] = ("пир без endpoint (DNS-гонка на буте wg setconf или "
                       "прерванная проба) — рестарт юнита вернёт endpoint "
                       "из конфига")
    out["handshake_ts"] = _wg_latest_handshake_iface(out["iface"])
    if out["handshake_ts"]:
        out["handshake_age_sec"] = max(0, now - out["handshake_ts"])
        out["handshake_fresh"] = out["handshake_age_sec"] <= WG_HANDSHAKE_FRESH_SEC
    out["rx_bytes"], out["tx_bytes"] = _wg_transfer_iface(out["iface"])
    if out["config_endpoint"] and out["runtime_endpoint"]:
        out["endpoint_mismatch"] = out["config_endpoint"] != out["runtime_endpoint"]

    if with_trace:
        trace = _trace_via_iface(out["iface"])
        if trace.get("status") == "done":
            out["colo"] = trace.get("colo")
            out["loc"] = trace.get("loc")
            out["warp_on"] = bool(trace.get("warp_on"))
        elif trace.get("status") == "failed":
            out["trace_err"] = trace.get("err")

    if not out["service_active"] and not out["iface_present"]:
        out["status"] = "stopped"
        out["stopped"] = True
    elif out["handshake_fresh"] and out["warp_on"] is not False:
        out["status"] = "alive"
    elif out["handshake_fresh"]:
        # handshake есть, но trace warp=off/failed → похоже на torn прода
        out["status"] = "degraded"
    else:
        out["status"] = "dead"
    return out


# =============================================================================
#  L1 — TCP-РАЗВЕДКА (порты сети + RTT; НЕ вердикт — WARP UDP-only,
#  TCP жив/мёртв ничего не доказывает: на части хостов TCP дропается при
#  полностью рабочем UDP, см. докстринг _probe_endpoint_handshake в warp.py)
# =============================================================================
def _tcp_connect_rtt(host: str, port: int, timeout: float) -> float | None:
    """TCP-connect RTT (мс) или None. Socket-level (канон warp._tcp_probe):
    единственная точка реальной сети L1 — в тестах патчится."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return (time.perf_counter() - start) * 1000.0
    except OSError:
        return None


def _tcp_recon(host: str, settings: dict | None = None) -> dict:
    """L1: перебор портов сети, лучший RTT. Возвращает
    {attempted, ok, ok_ports, port, rtt_ms} — только ранжирование/сигнал
    «хост отвечает», вердикт НЕ ставится."""
    settings = settings or {}
    ports = [int(p) for p in (settings.get("ports") or WARP_PORTS_DEFAULT)]
    timeout = float(settings.get("tcp_timeout_sec", 1.5) or 1.5)
    best_port: int | None = None
    best_rtt: float | None = None
    ok_ports: list[int] = []
    for port in ports:
        rtt = _tcp_connect_rtt(host, port, timeout)
        if rtt is not None:
            ok_ports.append(port)
            if best_rtt is None or rtt < best_rtt:
                best_port, best_rtt = port, rtt
    return {
        "attempted": True,
        "ok": bool(ok_ports),
        "ok_ports": ok_ports,
        "port": best_port,
        "rtt_ms": round(best_rtt, 1) if best_rtt is not None else None,
    }


# =============================================================================
#  L2-L4 — ВРЕМЕННЫЙ ИНТЕРФЕЙС wg-probe: НАСТОЯЩИЙ handshake + данные
#  кандидата, прод wg-warp НЕ трогается вообще.
# =============================================================================
def _default_route_args() -> list[str] | None:
    """Аргументы исходного дефолтного маршрута для host-маршрута до
    кандидата: `default via GW dev IF` → ['via', GW, 'dev', IF];
    `default dev IF` (on-link) → ['dev', IF]. None — годного дефолта нет."""
    r = _run(["ip", "route", "show", "default"], capture=True, check=False)
    if r.returncode != 0 or not (r.stdout or "").strip():
        return None
    for line in r.stdout.splitlines():
        if _warp_iface_name() in line:
            continue  # дефолт через прод-туннель (FULL) не годится
        parts = line.split()
        if "dev" not in parts or parts.index("dev") + 1 >= len(parts):
            continue
        dev = parts[parts.index("dev") + 1]
        if "via" in parts and parts.index("via") + 1 < len(parts):
            return ["via", parts[parts.index("via") + 1], "dev", dev]
        return ["dev", dev]
    return None


def _default_route_args_v6() -> list[str] | None:
    """v6-зеркало _default_route_args (багрепорт 16.12.2026): `ip -6 route
    show default` → ['via', GW, 'dev', IF] / ['dev', IF]. None — годного
    v6-дефолта нет (нет транзита — v6-кандидата и не должно быть)."""
    r = _run(["ip", "-6", "route", "show", "default"], capture=True, check=False)
    if r.returncode != 0 or not (r.stdout or "").strip():
        return None
    for line in r.stdout.splitlines():
        if _warp_iface_name() in line:
            continue  # дефолт через прод-туннель (FULL) не годится
        parts = line.split()
        if "dev" not in parts or parts.index("dev") + 1 >= len(parts):
            continue
        dev = parts[parts.index("dev") + 1]
        if "via" in parts and parts.index("via") + 1 < len(parts):
            return ["via", parts[parts.index("via") + 1], "dev", dev]
        return ["dev", dev]
    return None


def _live_tunnel_v4() -> str | None:
    """IPv4 живого прод-интерфейса (конфиг addressless — адрес добавлен
    руками). None, если интерфейса/адреса нет."""
    iface = _warp_iface_name()
    r = _run(["ip", "-4", "addr", "show", iface], capture=True, check=False)
    if r.returncode != 0:
        return None
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", r.stdout or "")
    return m.group(1) if m else None


def _probe_v4_source(fields: dict) -> tuple[str, str]:
    """IPv4-адрес для wg-probe + пояснение (канон _probe_v4_source в
    warp_subnet_table): 1) Address из конфига; 2) адрес живого wg-warp;
    3) стандартный 172.16.0.2 (wgcf-регистрации получают его практически
    всегда) — IPv6-only-конфиг больше не отменяет пробу."""
    v4, _v6 = _warp_addr_v4_v6(fields)
    if v4:
        return v4, ""
    v4 = _live_tunnel_v4()
    if v4:
        return v4, (f"IPv4 в конфиге wg-warp нет — проба с адреса живого "
                    f"интерфейса: {v4}.")
    return "172.16.0.2", (
        "IPv4 в конфиге нет и на интерфейсе нет (IPv6-only — WARP ради v6?); "
        "проба со стандартным IPv4 WARP 172.16.0.2.")


class WGProbeSession:
    """Контекст-менеджер временного туннеля wg-probe (слои L2-L4).

    Поднимает НАСТОЯЩИЙ WireGuard-туннель к КАНДИДАТУ на тех же ключах
    wgcf, что и прод (данные честные именно для этого аккаунта), при этом
    прод wg-warp не трогается ВООБЩЕ — ни wg set, ни systemctl, ни конфиг.

    Маршрутизация (изоляция проб от прода и чужого трафика):
      • `ip rule add from <v4> lookup 304 priority 139` — правило матчит
        ТОЛЬКО src-адрес wg-probe; сокеты L3/L4 биндятся к этому адресу
        (bind по IP-литералу — канон wg-scout: curl --interface <имя>
        ломается на proxy-env/wildcard-DNS);
      • `ip route replace default dev wg-probe table 304` — таблица
        кандидата (304 ≠ 303 wg-scout ≠ 302 tg-probe);
      • `ip route replace 1.1.1.1/32 dev wg-probe` в main — резервный путь
        данных, если from-правило не встало (прежний /32, если был,
        восстанавливается в teardown);
      • host-маршрут до САМОГО кандидата через исходный шлюз — UDP-handshake
        не заворачивается в прод при активном FULL (0.0.0.0/1).

    Гарантии: весь teardown — в finally-пути __exit__ (порядок: правила →
    наши маршруты (в обратном порядке) → восстановление затёртых → link del
    → явная чистка таблицы 304 → удаление ключ-файла), выполняется при ЛЮБОМ
    исходе, включая исключения в слоях и Ctrl+C. Команды teardown идут через
    _run(check=False, quiet) — не бросают."""

    def __init__(self, endpoint: str, fields: dict | None = None,
                 settings: dict | None = None):
        self.endpoint = str(endpoint or "")
        self.fields = fields if fields is not None else _warp_fields()
        self.settings = settings if settings is not None else settings_load()
        self.setup_ok = False
        self.setup_error = ""
        self.handshake_ok = False
        self.handshake_ts = 0
        self.handshake_reason = ""
        self.peer_recreations = 0
        self.attempts = 0
        self.candidate: str | None = None
        self.host: str | None = None
        self.port: int | None = None
        self.src_v4: str | None = None
        self.src_note = ""
        self.pub = (self.fields or {}).get("public_key") or ""
        self.keyfile: str | None = None
        self._link_added = False
        self._del_rules: list[list[str]] = []
        self._del_routes: list[list[str]] = []
        self._restore_routes: list[list[str]] = []

    # ── жизненный цикл ────────────────────────────────────────────────────
    def __enter__(self) -> "WGProbeSession":
        try:
            self._setup()
        except Exception as e:  # noqa: BLE001 — сбой сетапа не должен течь
            # Частично поднятая сессия немедленно разбирается (см. _teardown).
            self.setup_error = self.setup_error or f"сбой сетапа wg-probe: {type(e).__name__}: {_err_tail(str(e), 120)}"
            try:
                self._teardown()
            except Exception:  # noqa: BLE001
                pass
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        # Возврат None → исключение (если было) продолжает распространяться;
        # teardown выполняется ВСЕГДА — это единственная гарантия чистоты.
        self._teardown()

    # ── сетап ─────────────────────────────────────────────────────────────
    def _setup(self) -> None:
        """Поднятие wg-probe (порядок команд — часть контракта, тесты
        проверяют его явно). Любой сбой → setup_ok=False + причина."""
        if not self.fields or not self.fields.get("private_key") or not self.pub:
            self.setup_error = "нет ключей WireGuard (конфиг wg-warp не читается или без ключей)"
            return
        host, port = _parse_endpoint_host_port(self.endpoint)
        if not host or not port:
            self.setup_error = f"некорректный endpoint {self.endpoint!r}"
            return
        self.host, self.port = host, port
        # wg set требует скобки для v6-эндпоинта ([2606:...]:2408);
        # host без скобок живёт отдельно — для маршрутов/сокетов.
        self.candidate = (f"[{host}]:{port}" if ":" in host else f"{host}:{port}")
        if not _command_exists("ip") or not _command_exists(_wg_bin()):
            self.setup_error = f"нет утилит ip/{_wg_bin()} — проба невозможна"
            return
        self.src_v4, self.src_note = _probe_v4_source(self.fields)
        if self.src_note:
            info(f"wg-probe: {self.src_note}")

        # AppArmor (Ubuntu, профиль wg в enforce): /tmp-ключ-файлы запрещены
        # → «wg set ... fopen: Permission denied» и вечный unverified у всех
        # тест-драйвов (инциденты 15.12/16.12.2026). Лечение — штатная точка
        # расширения local/wg; идемпотентно и дёшево (2 проверки файла).
        _warp_mod().ensure_wg_apparmor_tmp_keys()

        # 1. временный ключ-файл (wg set принимает только путь)
        fd, keyfile = tempfile.mkstemp(prefix="wgprobe-", suffix=".key")
        self.keyfile = keyfile
        with os.fdopen(fd, "w") as f:
            f.write(self.fields["private_key"] or "")
        os.chmod(keyfile, 0o600)

        # 2. интерфейс (тип — транспорт-aware: wireguard/amneziawg)
        link_type = _wg_link_type()
        r_link = _run(["ip", "link", "add", PROBE_IFACE, "type", link_type],
                      capture=True, check=False)
        if r_link.returncode != 0:
            # err-tail: многострочный stderr ip link add → одна строка в лог
            err(f"Не удалось создать {PROBE_IFACE} (type {link_type}): "
                f"{_err_tail(r_link.stderr) or 'неизвестная ошибка'}")  # err-tail:
            self.setup_error = (f"ip link add {PROBE_IFACE} type {link_type} "
                                f"отклонён: {_err_tail(r_link.stderr, 120) or 'rc=' + str(r_link.returncode)}")
            self._teardown()
            return
        self._link_added = True

        # 3. ключи + пир-кандидат (allowed-ips 0.0.0.0/0,::/0 — v4 и v6:
        #    маршрутизацию делаем сами; keepalive=1 форсирует initiation
        #    в пределах секунды)
        set_args = [_wg_bin(), "set", PROBE_IFACE,
                    "listen-port", "0",
                    "private-key", keyfile,
                    "peer", self.pub,
                    "endpoint", self.candidate,
                    "allowed-ips", "0.0.0.0/0,::/0",
                    "persistent-keepalive", "1"]
        set_args.extend(_awg_probe_junk_args())
        r_set = _run(set_args, capture=True, check=False)
        if r_set.returncode != 0:
            # err-tail: wg set отказал (bad key/endpoint) — однострочная причина
            err(f"{_wg_bin()} set {PROBE_IFACE} отклонил кандидата "
                f"{self.candidate}: {_err_tail(r_set.stderr) or 'неизвестная ошибка'}")  # err-tail:
            self.setup_error = (f"wg set отклонил endpoint {self.candidate}: "
                                f"{_err_tail(r_set.stderr, 120) or 'неизвестная ошибка'}")
            self._teardown()
            return

        # 4-6. адрес (v4 + v6, если он есть в конфиге туннеля) / MTU / up
        _run_ip_tolerant(["ip", "addr", "add", f"{self.src_v4}/32", "dev", PROBE_IFACE])
        _v6_tun = _warp_addr_v4_v6(self.fields)[1]
        if _v6_tun:
            # v6-адрес туннеля: у v6-кандидата handshake идёт с v6-адреса
            _run_ip_tolerant(["ip", "-6", "addr", "add", f"{_v6_tun}/128",
                              "dev", PROBE_IFACE])
        mtu = str((self.fields or {}).get("mtu") or "").strip()
        if mtu.isdigit():
            _run_ip_tolerant(["ip", "link", "set", PROBE_IFACE, "mtu", mtu])
        _run_ip_tolerant(["ip", "link", "set", PROBE_IFACE, "up"])

        # 7. host-маршрут до кандидата через исходный шлюз (семейно-осознанно:
        #    v6 — `ip -6 ... /128`) — только если FULL сейчас заворачивает
        #    его split-маршрутом в прод-туннель
        if ":" in (self.host or ""):
            r_get = _run(["ip", "-6", "route", "get", self.host],
                         capture=True, check=False)
            if r_get.returncode == 0 and _warp_iface_name() in (r_get.stdout or ""):
                gw = _default_route_args_v6()
                if gw:
                    if _run_ip_tolerant(
                            ["ip", "-6", "route", "add", f"{self.host}/128"] + gw):
                        self._del_routes.append(
                            ["ip", "-6", "route", "del", f"{self.host}/128"])
                else:
                    info("Исходный v6-шлюз не определён — handshake wg-probe может "
                         "уйти через прод-туннель (FULL v6).")
        else:
            r_get = _run(["ip", "route", "get", self.host],
                         capture=True, check=False)
            if r_get.returncode == 0 and _warp_iface_name() in (r_get.stdout or ""):
                gw = _default_route_args()
                if gw:
                    if _run_ip_tolerant(["ip", "route", "add", f"{self.host}/32"] + gw):
                        self._del_routes.append(
                            ["ip", "route", "del", f"{self.host}/32"])
                else:
                    info("Исходный шлюз не определён — handshake wg-probe может "
                         "уйти через прод-туннель (FULL).")

        # 8. резервный маршрут данных 1.1.1.1/32 через wg-probe (replace;
        #    прежний /32, если был, восстанавливается в teardown)
        r_prev = _run(["ip", "route", "show", "1.1.1.1/32"], capture=True, check=False)
        prev_lines = [ln.strip() for ln in (r_prev.stdout or "").splitlines() if ln.strip()]
        prev_line = prev_lines[0] if prev_lines else ""
        _run_ip_tolerant(["ip", "route", "replace", "1.1.1.1/32", "dev", PROBE_IFACE])
        self._del_routes.append(
            ["ip", "route", "del", "1.1.1.1/32", "dev", PROBE_IFACE])
        if prev_line and PROBE_IFACE not in prev_line:
            self._restore_routes.append(["ip", "route", "add"] + prev_line.split())

        # 9. таблица кандидата + from-правило (единый путь данных L3/L4)
        _run_ip_tolerant(["ip", "route", "replace", "default", "dev", PROBE_IFACE,
                          "table", str(PROBE_TABLE)])
        if _run_ip_tolerant(
                ["ip", "rule", "add", "from", self.src_v4,
                 "lookup", str(PROBE_TABLE), "priority", str(PROBE_RULE_PRIORITY)]):
            self._del_rules.append(
                ["ip", "rule", "del", "from", self.src_v4,
                 "lookup", str(PROBE_TABLE), "priority", str(PROBE_RULE_PRIORITY)])
        else:
            warn("from-правило wg-probe не встало — данные пойдут по "
                 "резервному маршруту 1.1.1.1/32")

        self.setup_ok = True

    # ── teardown (гарантированный, в обратном порядке) ────────────────────
    def _teardown(self) -> None:
        """Снос временного туннеля. Вызывается из __exit__ ВСЕГДА (включая
        исключения в слоях) и из _setup при частичном поднятии. Порядок:
        from-правила (матчат src, независимы от интерфейса) → наши маршруты
        в обратном порядке добавления → восстановление затёртых → удаление
        интерфейса (снимает остатки, включая default в 304) → явная чистка
        таблицы 304 → ключ-файл. Ошибки глотаются (best-effort GC)."""
        try:
            for args in self._del_rules:
                _run(args, capture=True, quiet=True, check=False)
            for args in reversed(self._del_routes):
                _run(args, capture=True, quiet=True, check=False)
            for args in self._restore_routes:
                _run(args, capture=True, quiet=True, check=False)
            # ip link del — безусловно (idempotent): даже если link add не
            # завершался, повторный del безвреден и подчищает хвосты.
            _run(["ip", "link", "del", PROBE_IFACE], capture=True, quiet=True, check=False)
            self._link_added = False
            _run(["ip", "route", "del", "default", "dev", PROBE_IFACE,
                  "table", str(PROBE_TABLE)], capture=True, quiet=True, check=False)
        except Exception as e:  # noqa: BLE001 — teardown не должен падать
            warn(f"wg-probe: сбой teardown: {type(e).__name__}: {_err_tail(str(e), 120)}")
        finally:
            if self.keyfile:
                try:
                    os.unlink(self.keyfile)
                except OSError:
                    pass

    # ── L2: handshake ─────────────────────────────────────────────────────
    def _latest_handshake(self) -> int:
        """latest-handshake wg-probe (epoch сек, 0 = ещё не было)."""
        r = _run([_wg_bin(), "show", PROBE_IFACE, "latest-handshakes"],
                 capture=True, check=False)
        ts = 0
        for line in (r.stdout or "").splitlines():
            parts = line.split()
            if parts and parts[-1].isdigit():
                ts = max(ts, int(parts[-1]))
        return ts

    def _recreate_peer(self) -> None:
        """Пересоздание пира: у живой сессии WireGuard НЕ переустанавливает
        handshake при смене endpoint (роуминг), rekey — только через
        REKEY_AFTER_TIME. remove+re-add сбрасывает сессию, keepalive=1
        форсирует initiation в пределах секунды (канон
        _probe_endpoint_handshake в warp.py)."""
        wg = _wg_bin()
        _run([wg, "set", PROBE_IFACE, "peer", self.pub, "remove"],
             capture=True, quiet=True, check=False)
        args = [wg, "set", PROBE_IFACE, "peer", self.pub,
                "endpoint", self.candidate or "",
                "allowed-ips", "0.0.0.0/0,::/0",
                "persistent-keepalive", "1"]
        args.extend(_awg_probe_junk_args())
        _run(args, capture=True, quiet=True, check=False)
        self.peer_recreations += 1

    def ensure_handshake(self) -> dict:
        """L2: bounded-ожидание НАСТОЯЩЕГО handshake с кандидатом.

        Окно из настроек (дефолт 12 с ≥ 2×REKEY_TIMEOUT — ретрансмит
        initiation уходит на 5-й секунде и ДОЛЖЕН попасть в окно, иначе
        живые эндпоинты на lossy-путях систематически «dead» — корень
        живого кейса). Ретраи — с пересозданием пира (fresh initiation).
        t0-гард: засчитывается ТОЛЬКО handshake новее t0 (ts >= int(t0)-1,
        допуск на секундное округление ядра) — старый latest-handshake не
        даёт ложного alive.

        Возвращает {status: ok|no_handshake|unverified, attempts,
        handshake_ts, elapsed_sec, reason}."""
        if not self.setup_ok:
            return {"status": "unverified",
                    "reason": self.setup_error or "сессия wg-probe не поднята",
                    "attempts": 0}
        window = float(self.settings.get("handshake_window_sec", HANDSHAKE_WINDOW_SEC) or HANDSHAKE_WINDOW_SEC)
        retries = max(0, int(self.settings.get("handshake_retries", HANDSHAKE_RETRIES) or 0))
        pause = float(self.settings.get("handshake_retry_pause_sec", HANDSHAKE_RETRY_PAUSE_SEC) or 0.0)
        poll = max(0.02, float(self.settings.get("handshake_poll_sec", HANDSHAKE_POLL_SEC) or HANDSHAKE_POLL_SEC))
        reason = ""
        for attempt in range(retries + 1):
            self.attempts = attempt + 1
            if attempt:
                self._recreate_peer()
                if pause > 0:
                    time.sleep(pause)
            t0 = time.time()
            deadline = t0 + window
            while time.time() < deadline:
                ts = self._latest_handshake()
                # t0-гард от ложного alive: только СВЕЖИЙ handshake
                if ts > 0 and ts >= int(t0) - 1:
                    self.handshake_ok = True
                    self.handshake_ts = ts
                    return {"status": "ok", "attempts": self.attempts,
                            "handshake_ts": ts,
                            "elapsed_sec": round(time.time() - t0, 2),
                            "reason": f"handshake с {self.candidate} подтверждён"}
                time.sleep(poll)
            reason = (f"handshake с {self.candidate} не прошёл за "
                      f"{window:.0f} с (попытка {attempt + 1}/{retries + 1})")
        self.handshake_reason = reason
        return {"status": "no_handshake", "attempts": self.attempts,
                "handshake_ts": 0, "elapsed_sec": round(window * (retries + 1), 1),
                "reason": reason}

    # ── L3: данные через туннель кандидата ────────────────────────────────
    def icmp_data_probe(self) -> dict:
        """N ICMP до 1.1.1.1, bind по АДРЕСУ wg-probe (from-правило 139 →
        таблица 304 → кандидат): потери% + туннельный RTT. Утилиты ping
        нет → unavailable=True (слой честно деградирует, решает trace)."""
        if not self.setup_ok:
            return {"unavailable": True, "reason": "сессия wg-probe не поднята"}
        if not _command_exists("ping"):
            return {"unavailable": True, "reason": "утилита ping не найдена"}
        count = max(1, int(self.settings.get("icmp_count", 5) or 5))
        per = max(1, int(round(float(self.settings.get("icmp_timeout_sec", 2) or 2))))
        timeout = per * count + 6
        r = _run(["ping", "-n", "-c", str(count), "-W", str(per),
                  "-I", self.src_v4 or "", ICMP_TARGET],
                 capture=True, check=False, timeout=timeout)
        loss, rtt = _parse_ping_output(r.stdout or "")
        return {"unavailable": False, "loss_pct": loss, "rtt_ms": rtt,
                "rc": r.returncode}

    def trace_probe(self) -> dict:
        """trace через туннель кандидата (bind по адресу; --noproxy —
        канон wg-scout: proxy-env ломает --interface). Первая попытка
        лениво ждёт handshake — потому ретраи с паузой."""
        if not self.setup_ok:
            return {"status": "skipped", "reason": "сессия wg-probe не поднята"}
        if not _command_exists("curl"):
            return {"status": "skipped", "reason": "утилита curl не найдена"}
        timeout = float(self.settings.get("trace_timeout_sec", TRACE_TIMEOUT) or TRACE_TIMEOUT)
        retries = max(1, int(self.settings.get("trace_retries", TRACE_RETRIES) or 1))
        pause = float(self.settings.get("trace_retry_pause_sec", TRACE_PAUSE) or 0.0)
        last_err = ""
        for attempt in range(retries):
            r = _run(["curl", "-sS", "--noproxy", "*",
                      "--interface", self.src_v4 or "",
                      "--max-time", str(timeout), TRACE_URL],
                     capture=True, check=False, timeout=timeout + 4)
            body = (r.stdout or "") if r.returncode == 0 else ""
            if "colo=" in body:
                parsed = _parse_trace_body(body)
                return {"status": "done", **parsed}
            if r.returncode != 0:
                last_err = _err_tail(r.stderr, 120) or f"curl rc={r.returncode}"
            else:
                last_err = "no colo= in trace"
            if attempt < retries - 1 and pause > 0:
                time.sleep(pause)
        return {"status": "failed", "err": last_err,
                **_parse_trace_body("")}

    def data_probe(self) -> dict:
        """L3 целиком: ICMP (потери/RTT) + trace (нода/страна/warp=on) →
        агрегированный статус {_l3_status} + сырые результаты в деталях."""
        icmp = self.icmp_data_probe()
        if self.settings.get("trace_enabled", True):
            trace = self.trace_probe()
        else:
            trace = {"status": "skipped", "reason": "trace выключен настройками"}
        out = _l3_status(icmp, trace)
        out["icmp"] = icmp
        out["trace"] = trace
        return out

    # ── L4: скорость (опционально, ВЫКЛ по умолчанию) ─────────────────────
    def speed_test(self) -> dict:
        """Скорость через туннель кандидата: download speed.cloudflare.com
        с Referer (приём warpscout — без Referer CF отдаёт заглушку).
        НЕ входит в вердикт — только метрика для человека/отчёта."""
        if not self.setup_ok:
            return {"status": "skipped", "reason": "сессия wg-probe не поднята"}
        if not _command_exists("curl"):
            return {"status": "skipped", "reason": "утилита curl не найдена"}
        nbytes = int(self.settings.get("speed_bytes", SPEED_BYTES) or SPEED_BYTES)
        timeout = float(self.settings.get("speed_timeout_sec", 20) or 20)
        r = _run(["curl", "-sS", "--noproxy", "*",
                  "--interface", self.src_v4 or "",
                  "-H", f"Referer: {SPEED_REFERER}",
                  "-o", "/dev/null", "-w", "%{speed_download}",
                  "--max-time", str(timeout),
                  f"{SPEED_URL_BASE}/__down?bytes={nbytes}"],
                 capture=True, check=False, timeout=timeout + 5)
        if r.returncode != 0:
            # err-tail: stderr curl однострочно в метрику скорости
            return {"status": "failed",
                    "err": _err_tail(r.stderr, 120) or f"curl rc={r.returncode}"}  # err-tail:
        try:
            mbps = float((r.stdout or "").strip()) * 8 / 1_000_000.0
        except ValueError:
            return {"status": "failed", "err": f"не разобран ответ curl: {_err_tail(r.stdout, 60)}"}
        if mbps <= 0:
            return {"status": "failed", "err": "нулевая скорость"}
        return {"status": "done", "mbps_down": round(mbps, 2)}

    # ── TG 5 ДЦ через туннель кандидата (тест-драйв, off по умолчанию) ────
    def tg_probe(self) -> dict:
        """5 ДЦ Telegram параллельно, сокеты биндятся к адресу wg-probe
        (from-правило 139 → таблица 304 → тот же путь, что у trace;
        канон _tg_probe_via в warp_subnet_table)."""
        try:
            from chimera.modules.warp_telegram_probe import (
                TELEGRAM_DCS, TG_DC_PORT, probe_dc,
            )
        except Exception as e:
            return {"unavailable": True,
                    "reason": f"warp_telegram_probe недоступен: {_err_tail(str(e), 120)}"}
        timeout = 6.0
        result: dict = {"ok": False, "reached_mask": 0, "reached_names": [],
                        "missing_names": [n for n, _ in TELEGRAM_DCS],
                        "worst_rtt_ms": None}
        with ThreadPoolExecutor(max_workers=len(TELEGRAM_DCS)) as pool:
            futures = {
                pool.submit(probe_dc, ip, TG_DC_PORT, timeout, self.src_v4):
                    (i, name)
                for i, (name, ip) in enumerate(TELEGRAM_DCS)
            }
            for fut, (i, name) in futures.items():
                try:
                    answered, rtt = fut.result()
                except Exception:
                    answered, rtt = False, None
                if answered:
                    result["reached_mask"] |= 1 << i
                    if rtt is not None and (
                            result["worst_rtt_ms"] is None or rtt > result["worst_rtt_ms"]):
                        result["worst_rtt_ms"] = rtt
        result["reached_names"] = [
            n for i, (n, _ip) in enumerate(TELEGRAM_DCS)
            if result["reached_mask"] >> i & 1]
        result["missing_names"] = [
            n for i, (n, _ip) in enumerate(TELEGRAM_DCS)
            if not (result["reached_mask"] >> i & 1)]
        result["ok"] = result["reached_mask"] == (1 << len(TELEGRAM_DCS)) - 1
        if result["worst_rtt_ms"] is not None:
            result["worst_rtt_ms"] = round(result["worst_rtt_ms"], 1)
        return result


# =============================================================================
#  L3: ПАРСЕРЫ (чистые функции — прямое покрытие тестами)
# =============================================================================
_PING_LOSS_RE = re.compile(r"(\d+(?:\.\d+)?)% packet loss")
_PING_RTT_RE = re.compile(
    r"rtt min/avg/max/(?:mdev|ewma) = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)")


def _parse_ping_output(text: str) -> tuple[float | None, float | None]:
    """stdout Linux ping → (loss_pct, avg_rtt_ms).

    5 packets transmitted, 4 received, 20% packet loss, time 4004ms
    rtt min/avg/max/mdev = 10.123/12.456/15.789/2.111 ms
          → (20.0, 12.456)

    100% потерь (строки rtt нет) → (100.0, None). Нераспознанный вывод
    (curl-мусор, локаль, пусто) → (None, None) — вызывающий код трактует
    как «не измерено», а не как нулевые потери."""
    if not text:
        return None, None
    m_loss = _PING_LOSS_RE.search(text)
    if not m_loss:
        return None, None
    loss = float(m_loss.group(1))
    m_rtt = _PING_RTT_RE.search(text)
    rtt = float(m_rtt.group(2)) if m_rtt else None
    return loss, rtt


def _parse_trace_body(body: str) -> dict:
    """Тело cdn-cgi/trace → {colo, loc, warp_on, ok}. ok=True, только если
    trace реально дошёл (есть colo=) — пустое тело/HTML-заглушка не
    считаются ответом."""
    m_colo = re.search(r"^colo=(\S+)", body or "", flags=re.MULTILINE)
    m_loc = re.search(r"^loc=(\S+)", body or "", flags=re.MULTILINE)
    colo = m_colo.group(1) if m_colo else None
    return {
        "colo": colo,
        "loc": m_loc.group(1) if m_loc else None,
        "warp_on": "warp=on" in (body or ""),
        "ok": colo is not None,
    }


def _l3_status(icmp: dict | None, trace: dict | None) -> dict:
    """Агрегирует ICMP + trace в статус слоя данных (чистая функция).

      ok         — данные ИДУТ: trace дошёл (нода/warp=on) ИЛИ ICMP-потери
                   < 100%. Потери берутся из ICMP; 100% при живом trace —
                   ICMP фильтруется по пути (частая история CF) → loss=None,
                   недостоверные потери не рвут вердикт;
      torn       — инструменты были, данных НЕТ (100% потерь и trace мёртв)
                   → torn_down: handshake есть, data-plane рвётся;
      unverified — ни одного инструмента (нет ping и curl/trace выключен).

    Ловля torn_down — главная задача слоя: чисто handshake-пробы считали
    такие эндпоинты «рабочими», пользователь получал рвущийся туннель."""
    icmp = icmp or {}
    trace = trace or {}
    icmp_avail = bool(icmp) and not icmp.get("unavailable")
    trace_attempted = trace.get("status") in ("done", "failed")
    trace_ok = trace.get("status") == "done" and (
        bool(trace.get("colo")) or bool(trace.get("warp_on")))
    loss = icmp.get("loss_pct") if icmp_avail else None
    rtt = icmp.get("rtt_ms") if icmp_avail else None
    icmp_ok = icmp_avail and loss is not None and loss < 100.0
    base = {"loss_pct": None, "rtt_ms": rtt, "trace_ok": bool(trace_ok),
            "icmp_ok": bool(icmp_ok), "colo": trace.get("colo"),
            "loc": trace.get("loc"), "warp_on": bool(trace.get("warp_on")),
            "trace_err": trace.get("err")}
    if trace_ok or icmp_ok:
        if trace_ok and loss == 100.0:
            # ICMP фильтруется при живом HTTPS — потери недостоверны
            loss = None
        out = dict(base)
        out["loss_pct"] = loss
        out["status"] = "ok"
        return out
    if not icmp_avail and not trace_attempted:
        out = dict(base)
        out["status"] = "unverified"
        out["reason"] = (icmp.get("reason") or "") or "нет инструментов данных (ping/trace)"
        return out
    out = dict(base)
    out["loss_pct"] = loss
    out["status"] = "torn"
    out["reason"] = "данных через туннель нет (ICMP 100% потерь, trace мёртв)"
    return out


# =============================================================================
#  ВЕРДИКТ + СКОРИНГ (чистые функции над результатами слоёв)
# =============================================================================
def _decide_verdict(l2: dict, l3: dict | None = None,
                    loss_ok_pct: float = 25.0) -> Verdict:
    """Слоёное решение по L2 (handshake) и L3 (данные).

      L2 unverified (нет wg/ключей/интерфейс не встал)  → unverified
      L2 no_handshake (окно закрыто, ретраи исчерпаны)  → dead
      L2 ok + L3 unverified/skipped (нет инструментов)  → unverified
      L2 ok + L3 torn (данных нет)                       → torn_down
      L2 ok + L3 ok + потери > порога                    → torn_down
      L2 ok + L3 ok + потери ≤ порога (или не измерены
        достоверно, но trace жив)                         → working

    Чистая функция — тестируется напрямую, без сети и моков."""
    l2 = l2 or {}
    l3 = l3 or {}
    if l2.get("status") == "unverified":
        return Verdict.UNVERIFIED
    if not (l2.get("status") == "ok" or l2.get("handshake_ok")):
        return Verdict.DEAD
    status = l3.get("status")
    if status in ("unverified", "skipped"):
        return Verdict.UNVERIFIED
    if status == "ok":
        loss = l3.get("loss_pct")
        if loss is not None and float(loss) > float(loss_ok_pct):
            return Verdict.TORN_DOWN
        return Verdict.WORKING
    # torn: handshake прошёл, данных нет
    return Verdict.TORN_DOWN


def _score_result(tcp: dict | None, l2: dict | None, l3: dict | None,
                  speed: dict | None, settings: dict | None = None) -> float:
    """Взвешенный score 0..100. Веса — из настроек (handshake/data/tcp/
    speed); нормировка по слоям, которые РЕАЛЬНО выполнялись (скорость
    выключена → её вес не занижает итог). Данные штрафуются потерями:
    score_data = w * (1 - loss/100)."""
    settings = settings or {}
    weights = dict(_settings_defaults()["weights"])
    saved_w = settings.get("weights")
    if isinstance(saved_w, dict):
        weights.update({k: v for k, v in saved_w.items() if k in weights})
    tcp = tcp or {}
    l2 = l2 or {}
    l3 = l3 or {}
    speed = speed or {}
    earned = 0.0
    possible = 0.0
    if tcp.get("attempted"):
        possible += float(weights["tcp"])
        if tcp.get("ok"):
            earned += float(weights["tcp"])
    if l2:
        possible += float(weights["handshake"])
        if l2.get("status") == "ok" or l2.get("handshake_ok"):
            earned += float(weights["handshake"])
    if l3.get("status") in ("ok", "torn"):
        possible += float(weights["data"])
        if l3.get("status") == "ok":
            loss = l3.get("loss_pct")
            loss = float(loss) if isinstance(loss, (int, float)) else 0.0
            earned += float(weights["data"]) * max(0.0, 1.0 - loss / 100.0)
    if speed.get("status") == "done":
        possible += float(weights["speed"])
        if (speed.get("mbps_down") or 0) > 0:
            earned += float(weights["speed"])
    if possible <= 0:
        return 0.0
    return round(100.0 * earned / possible, 1)


def _recommendation(res: HealthResult) -> str:
    """«Применять?» — человекочитаемая рекомендация по вердикту."""
    if res.verdict == Verdict.WORKING:
        parts = [f"применим: score {res.score:.0f}"]
        if res.loss_pct is not None:
            parts.append(f"потери {res.loss_pct:.0f}%")
        if res.rtt_ms is not None:
            parts.append(f"RTT {res.rtt_ms:.0f} мс")
        if res.colo:
            parts.append(f"нода {res.colo}" + (f" ({res.loc})" if res.loc else ""))
        return ", ".join(parts) + "."
    if res.verdict == Verdict.TORN_DOWN:
        return ("отклонить: подключается, но рвёт данные (torn_down) — "
                "возьмите другой эндпоинт/порт (глубокий скан).")
    if res.verdict == Verdict.DEAD:
        return ("отклонить: handshake не проходит — UDP-путь недоступен "
                "(другой эндпоинт/порт; если так везде — diagnose).")
    return (f"проверить невозможно ({res.reason or 'нет wg/ключей'}) — "
            "при применении честный fallback на wg-set-пробу.")


# =============================================================================
#  ПОЛНЫЙ КОНВЕЙЕР ОДНОГО КАНДИДАТА + ТЕСТ-ДРАЙВ
# =============================================================================
def evaluate_endpoint(endpoint: str, settings: dict | None = None,
                      with_speed: bool | None = None,
                      with_tg: bool | None = None,
                      fields: dict | None = None,
                      persist: bool = True) -> HealthResult:
    """Полный слоёный конвейер L1→L4 ОДНОГО кандидата.

    Прод wg-warp не трогается: L2-L4 идут через временный wg-probe
    (таблица 304 / правило 139), поднимаемый и сносимый внутри
    WGProbeSession (гарантированный teardown — try/finally в __exit__).
    Результат пишется в отчёт (дедуп по endpoint) + журнал ('probe').

    Endpoint нормализуется в каноническую форму (warp._normalize_endpoint_str:
    v6 — в скобках '[v6]:порт'); кривой формат — сразу unverified, без
    поднятия wg-probe."""
    t_total = time.perf_counter()
    settings = settings if settings is not None else settings_load()
    if with_speed is None:
        with_speed = bool(settings.get("speed_enabled"))
    if with_tg is None:
        with_tg = bool(settings.get("tg_enabled"))
    res = HealthResult(endpoint=str(endpoint))
    fields = fields if fields is not None else _warp_fields()

    # Каноническая форма (багрепорт 16.12.2026): v6 — только в скобках;
    # отчёт/журнал/список выбора оперируют единым видом строки.
    norm = None
    try:
        norm = _warp_mod()._normalize_endpoint_str(str(endpoint))
    except Exception:  # noqa: BLE001 — warp.py старой версии без хелпера
        norm = None
    if norm is None:
        res.reason = (f"некорректный endpoint {endpoint!r} "
                      "(ожидается ip:port / [ipv6]:port / домен:порт)")
        res.recommendation = _recommendation(res)
        res.details["l2"] = {"status": "unverified", "reason": res.reason}
        if persist:
            _persist_result(res)
        return res
    endpoint = norm
    res.endpoint = norm

    if not _command_exists("ip") or not _command_exists(_wg_bin()):
        res.reason = f"нет утилит ip/{_wg_bin()} — проверка невозможна"
        res.recommendation = _recommendation(res)
        res.details["l2"] = {"status": "unverified", "reason": res.reason}
        if persist:
            _persist_result(res)
        return res
    host, port = _parse_endpoint_host_port(endpoint)
    if not host or not port:
        res.reason = (f"некорректный endpoint {endpoint!r} "
                      "(ожидается ip:port или домен:порт)")
        res.recommendation = _recommendation(res)
        res.details["l2"] = {"status": "unverified", "reason": res.reason}
        if persist:
            _persist_result(res)
        return res

    # L1 — TCP-разведка (НЕ вердикт)
    t0 = time.perf_counter()
    tcp = _tcp_recon(host, settings)
    res.tcp_rtt_ms = tcp.get("rtt_ms")
    res.details["l1"] = tcp
    l1_ms = (time.perf_counter() - t0) * 1000.0

    # L2-L4 — через временный wg-probe (прод не трогается). Все тайминги —
    # по perf_counter внутри одного with-блока: teardown в timings НЕ входит.
    l2: dict = {"status": "unverified", "reason": "проба не выполнялась"}
    l3: dict | None = None
    l4: dict | None = None
    l3_ms = 0.0
    l4_ms = 0.0
    t_l2 = time.perf_counter()
    with WGProbeSession(endpoint, fields=fields, settings=settings) as sess:
        if not sess.setup_ok:
            l2 = {"status": "unverified", "reason": sess.setup_error}
            res.reason = sess.setup_error
        else:
            res.details["src_v4"] = sess.src_v4
            res.details["src_note"] = sess.src_note
            l2 = sess.ensure_handshake()
            res.handshake_ok = sess.handshake_ok
            if sess.handshake_ok:
                t_l3 = time.perf_counter()
                l3 = sess.data_probe()
                l3_ms = (time.perf_counter() - t_l3) * 1000.0
                if with_tg:
                    res.details["tg"] = sess.tg_probe()
                if with_speed:
                    t_l4 = time.perf_counter()
                    l4 = sess.speed_test()
                    l4_ms = (time.perf_counter() - t_l4) * 1000.0
            else:
                res.reason = l2.get("reason", "")
                l3 = {"status": "skipped",
                      "reason": "handshake не прошёл — данные не проверяются"}
    l2_ms = (time.perf_counter() - t_l2) * 1000.0 - l3_ms - l4_ms
    res.details["l2"] = l2
    if l3 is not None:
        res.details["l3"] = l3
    if l4 is not None:
        res.details["l4"] = l4

    # Вердикт + score
    res.verdict = _decide_verdict(
        l2, l3, float(settings.get("loss_ok_pct", 25.0) or 25.0))
    if l3:
        res.loss_pct = l3.get("loss_pct")
        res.rtt_ms = l3.get("rtt_ms")
        res.colo = l3.get("colo")
        res.loc = l3.get("loc")
        res.warp_on = bool(l3.get("warp_on"))
        if not res.reason and l3.get("status") == "torn":
            res.reason = l3.get("reason", "")
    if l4 and l4.get("status") == "done":
        res.speed_mbps = l4.get("mbps_down")
    res.score = _score_result(tcp, l2, l3, l4, settings)
    res.recommendation = _recommendation(res)
    res.timings = {
        "l1_ms": round(l1_ms, 1),
        "l2_ms": round(l2_ms, 1),
        "l3_ms": round(l3_ms, 1),
        "l4_ms": round(l4_ms, 1),
        "total_ms": round((time.perf_counter() - t_total) * 1000.0, 1),
    }
    if persist:
        _persist_result(res)
    return res


def _persist_result(res: HealthResult) -> None:
    """Отчёт (дедуп) + журнал ('probe') + сохранение state. Сбои записи
    глотаются (state_save сам warns) — телеметрия не рвёт пробу."""
    state = state_load()
    _report_add(state, res.to_dict(), settings_load(state))
    _journal_add(state, "probe",
                 f"{res.endpoint}: {res.verdict.value} (score {res.score:.0f}"
                 + (f", потери {res.loss_pct:.0f}%" if res.loss_pct is not None else "")
                 + ")")
    state_save(state)


def test_drive(endpoint: str, with_speed: bool | None = None,
               with_tg: bool | None = None, settings: dict | None = None,
               fields: dict | None = None) -> HealthResult:
    """Тест-драйв кандидата ДО применения (п. меню Endpoint Manager 10).

    Полный конвейер L1-L4 через ВРЕМЕННЫЙ wg-probe: handshake + потери +
    нода/страна/warp=on [+ TG 5 ДЦ] [+ скорость] → вердикт и рекомендация
    «применять?». Прод wg-warp НЕ переключается и вообще не трогается
    (ни wg set, ни systemctl): решение об автосмене Endpoint в warp.py
    само гоняет эту пробу первой (dead/torn — отказ с точной причиной,
    unverified — честный fallback на wg-set-пробу)."""
    settings = settings if settings is not None else settings_load()
    info(f"Тест-драйв {endpoint} (прод не трогается; wg-probe: "
         f"таблица {PROBE_TABLE}, приоритет {PROBE_RULE_PRIORITY})...")
    res = evaluate_endpoint(endpoint, settings=settings,
                            with_speed=with_speed, with_tg=with_tg,
                            fields=fields, persist=True)
    print("\n".join(render_result(res, verbose=True)))
    return res


def render_result(res: HealthResult, verbose: bool = False) -> list[str]:
    """CLI-рендер результата одного эндпоинта (вне рамок — паттерн
    «широкий контент» из mieru v87)."""
    lines = [
        f"  Эндпоинт: {res.endpoint}  →  {VERDICT_TITLES.get(res.verdict, res.verdict.value)}"
        + f"  (score {res.score:.0f})",
    ]
    if res.reason:
        lines.append(f"    причина: {res.reason}")
    hs = f"{GREEN}✓ handshake{NC} ({res.details.get('l2', {}).get('attempts', '?')} попыт.)" \
        if res.handshake_ok else f"{RED}✗ handshake{NC}"
    tcp_s = (f"TCP {res.tcp_rtt_ms:.0f} мс" if res.tcp_rtt_ms is not None
             else "TCP —")
    lines.append(f"    {hs} · {tcp_s}")
    data_bits: list[str] = []
    if res.loss_pct is not None:
        data_bits.append(f"потери {res.loss_pct:.0f}%")
    if res.rtt_ms is not None:
        data_bits.append(f"туннель-RTT {res.rtt_ms:.1f} мс")
    if res.colo:
        data_bits.append(f"нода {res.colo}" + (f" ({res.loc})" if res.loc else ""))
    if res.warp_on:
        data_bits.append("warp=on")
    if data_bits:
        lines.append(f"    данные: {', '.join(data_bits)}")
    if res.speed_mbps is not None:
        lines.append(f"    скорость: {res.speed_mbps:.1f} Мбит/с (download)")
    tg = (res.details or {}).get("tg")
    if isinstance(tg, dict) and not tg.get("unavailable"):
        lines.append(f"    Telegram: {len(tg.get('reached_names') or [])}/5 ДЦ"
                     + (f", худший RTT {tg['worst_rtt_ms']:.0f} мс"
                        if tg.get("worst_rtt_ms") is not None else ""))
    lines.append(f"    рекомендация: {res.recommendation}")
    if verbose and res.timings:
        t = res.timings
        lines.append(
            f"    {DIM}тайминги: L1 {t.get('l1_ms', 0):.0f} мс · "
            f"L2 {t.get('l2_ms', 0):.0f} мс · всего {t.get('total_ms', 0):.0f} мс{NC}")
    return lines


# =============================================================================
#  ДИАГНОСТИКА «НИЧЕГО НЕ РАБОТАЕТ» — развилка из 5 веток
# =============================================================================
def classify_failure(prod_fresh: bool, tcp_any: bool, own_hs_any: bool,
                     own_data_any: bool,
                     alt_hs: bool | None) -> DiagnosisResult:
    """Дерево решений над исходами проб (чистая функция).

    Порядок вопросов (каждый следующий — только если предыдущий не решил):
      1. Прод жив? (свежий handshake wg-warp) → prod_alive: «ничего не
         работает» — не про туннель, ищите проблему в целевом сервисе.
      2. TCP до CF ходит? Нет → network_down (аплинк/маршрут/DNS).
      3. Свой ключ хендшейкается хоть где-то?
         • да + данные идут → endpoint_dead: текущие эндпоинты плохи,
           но полностью рабочий кандидат НАЙДЕН — примените его;
         • да + данных нигде → endpoint_dead (torn): handshake прошёл →
           UDP-путь до CF жив, это НЕ DPI — data-plane рвётся на всех
           эндпоинтах, берите другие (глубокий скан).
      4. Свой ключ не хендшейкается нигде:
         • альт-аккаунт пула хендшейкается → keys_dead: бан ключей
           основного wgcf-аккаунта (та же сеть, тот же путь — другие
           ключи проходят);
         • TCP жив, handshake нигде (ни свой, ни альт) → wg_udp_blocked:
           DPI режет WireGuard-UDP; рецепт — транспорт WARP-over-AmneziaWG;
         • иначе → network_down.

    `alt_hs=None` (пул пуст) — ветка keys_dead недостижима честно:
    развилка не выдумывает бан ключей без доказательства."""
    evidence = {"prod_fresh": bool(prod_fresh), "tcp_any": bool(tcp_any),
                "own_hs_any": bool(own_hs_any), "own_data_any": bool(own_data_any),
                "alt_hs": alt_hs}
    if prod_fresh:
        return DiagnosisResult(
            DiagnosisBranch.PROD_ALIVE,
            "Прод-туннель WARP жив",
            "Handshake wg-warp свежий — «ничего не работает» не про туннель: "
            "проверьте целевой сервис (антифрод/гео выхода — диагностика "
            "SELECTIVE в меню WARP), DNS и правила режима.",
            evidence)
    if not tcp_any:
        return DiagnosisResult(
            DiagnosisBranch.NETWORK_DOWN,
            "Сеть недоступна",
            "Даже TCP до эндпоинтов Cloudflare не проходит — проверьте "
            "аплинк/DNS/маршрут по умолчанию (ip route show default); "
            "WARP тут ни при чём.",
            evidence)
    if own_hs_any and own_data_any:
        return DiagnosisResult(
            DiagnosisBranch.ENDPOINT_DEAD,
            "Текущие эндпоинты мертвы, рабочий найден",
            "Ключи и сеть живы: кандидат из пробы прошёл handshake И данные. "
            "Примените рабочего кандидата (тест-драйв/отчёт/глубокий скан), "
            "текущие эндпоинты отбракуйте.",
            evidence)
    if own_hs_any:
        return DiagnosisResult(
            DiagnosisBranch.ENDPOINT_DEAD,
            "Эндпоинты подключаются, но рвут данные (torn_down)",
            "Handshake проходит → UDP-путь до CF жив (это НЕ DPI-блок), но "
            "data-plane рвётся на всех проверенных эндпоинтах — берите "
            "другие эндпоинты/порты (глубокий скан, отчёт-таблица).",
            evidence)
    if alt_hs:
        return DiagnosisResult(
            DiagnosisBranch.KEYS_DEAD,
            "Ключи аккаунта в бане",
            "Свой аккаунт не хендшейкается нигде, альт-аккаунт пула — "
            "хендшейкается тем же сетевым путём: забанены ключи основного "
            "wgcf-аккаунта. Рецепт: перерегистрация WARP (wgcf) или аккаунт "
            "из пула регистраций.",
            evidence)
    if tcp_any:
        return DiagnosisResult(
            DiagnosisBranch.WG_UDP_BLOCKED,
            "WireGuard-UDP режется (DPI)",
            "TCP до CF жив, но UDP-handshake не проходит нигде — ни своим, "
            "ни альт-аккаунтом: похоже на DPI-фильтрацию WireGuard. Рецепт: "
            "транспорт WARP-over-AmneziaWG (меню WARP → Транспорт).",
            evidence)
    return DiagnosisResult(
        DiagnosisBranch.NETWORK_DOWN,
        "Сеть недоступна",
        "TCP-разведка молчит и handshake нигде — похоже на лежащий аплинк "
        "или локальный файрвол (проверьте ip route/ufw/iptables).",
        evidence)


def _diagnose_default_endpoints() -> list[str]:
    """Кандидаты для диагностики по умолчанию: runtime-эндпоинт, эндпоинт
    из конфига, затем fallback-эндпоинты (не более 4, дедуп, порядок
    сохранён — «свои» приоритетнее)."""
    eps: list[str] = []
    try:
        rt = _wg_runtime_endpoint_iface(_warp_iface_name())
        if rt:
            eps.append(rt)
    except Exception:
        pass
    fields = _warp_fields()
    cfg_ep = (fields or {}).get("endpoint")
    if cfg_ep:
        eps.append(cfg_ep)
    for ep in _fallback_endpoints():
        if len(eps) >= 4:
            break
        if ep not in eps:
            eps.append(ep)
    seen: set[str] = set()
    out: list[str] = []
    for ep in eps:
        if ep and ep not in seen:
            seen.add(ep)
            out.append(ep)
    return out[:4]


def diagnose(endpoints: list[str] | None = None, alt_check: bool = True,
             settings: dict | None = None) -> DiagnosisResult:
    """Оркестратор развилки «ничего не работает» (п. меню 11).

    Собирает входы дерева: L0 прода (prod_fresh), TCP-разведка по
    кандидатам (tcp_any), полный L2+L3 своим ключом по каждому (own_hs_any/
    own_data_any — данные достаточно получить один раз), handshake
    альт-аккаунтом пула (alt_hs; пул пуст → None). Итог — в журнал
    ('probe') и на экран."""
    settings = settings if settings is not None else settings_load()
    endpoints = list(endpoints) if endpoints else _diagnose_default_endpoints()
    info("Диагностика «ничего не работает»: L0 прод → TCP-разведка → "
         "handshake своим ключом → альт-аккаунт пула...")

    l0 = prod_baseline(with_trace=True)
    prod_fresh = bool(l0.get("handshake_fresh"))

    tcp_any = False
    for ep in endpoints:
        host, _port = _parse_endpoint_host_port(ep)
        if host and _tcp_recon(host, settings).get("ok"):
            tcp_any = True
            break

    own_hs_any = False
    own_data_any = False
    fields = _warp_fields()
    if fields:
        for ep in endpoints:
            res = evaluate_endpoint(ep, settings=settings, fields=fields,
                                    with_speed=False, with_tg=False,
                                    persist=False)
            own_hs_any = own_hs_any or res.handshake_ok
            own_data_any = own_data_any or (res.verdict == Verdict.WORKING)
            if own_hs_any and own_data_any:
                break  # для дерева достаточно одного полного успеха

    alt_hs: bool | None = None
    if alt_check and endpoints:
        alt_fields = _alt_account_fields()
        if alt_fields:
            info("Проба альт-аккаунта пула (различаем бан ключей и DPI)...")
            with WGProbeSession(endpoints[0], fields=alt_fields,
                                settings=settings) as sess:
                alt_hs = bool(sess.setup_ok and
                              sess.ensure_handshake().get("status") == "ok")

    result = classify_failure(prod_fresh, tcp_any, own_hs_any, own_data_any, alt_hs)
    print(f"\n  {_section_title('Вердикт диагностики')}: {result.title}")
    print(f"  ветка: {result.branch.value}")
    print(f"  рекомендация: {result.recommendation}")
    state = state_load()
    _journal_add(state, "probe",
                 f"диагностика: {result.branch.value} — {result.recommendation}")
    state["last_diagnosis"] = result.to_dict()
    state_save(state)
    return result


def _section_title(title: str) -> str:
    """Малый хелпер заголовка (выделение цветом без зависимости от
    box_renderer — движок поднимается и в cron-окружении)."""
    return f"{CYAN}{title}{NC}"


# =============================================================================
#  ГЛУБОКИЙ СКАН: TCP (свои порты/early-stop) → топ-N подсетей →
#  полный L2+L3 → отчёт-таблица (ENDPOINT/TCP/HS/LOSS/ТРАССА/НОДА/ВЫХОД/
#  Мбит-с/ВЕРДИКТ)
# =============================================================================
def _scan_candidate_hosts(limit: int = 220) -> list[str]:
    """Хосты для TCP-разведки: live-пулы warp_scan_pools (автообновляемые,
    идея warpscout) → статический базис warp.WARP_SCAN_RANGES → fallback.
    Из каждой /24 — 3-6 случайных хоста (Anycast: весь /24 — одна
    логическая точка входа CF; канон _select_scan_targets в warp.py —
    диапазон warp.WARP_HOSTS_PER_SUBNET, не локальный хардкод).

    v6 (багрепорт 16.12.2026): при наличии v6-транзита на сервере
    (warp._server_has_ipv6) — по 3-6 случайных адресов из каждого пула
    /48 (warp_scan_pools.get_scan_ranges_v6: блок poolsV6 warpscout +
    статика CF; /48 нельзя .hosts() — 2^80 адресов, случайный сэмплинг
    как у warpscout; диапазон — warp.WARP_V6_HOSTS_PER_POOL), в конец
    списка; v4 НЕ вытесняет v6: v4-цикл ограничен бюджетом limit-12
    (резерв под v6-хвост: 2 пула × до 6 адресов), общий лимит держит
    финальный срез [:limit]."""
    ranges: tuple | list = ()
    try:
        from chimera.modules import warp_scan_pools
        ranges = tuple(warp_scan_pools.get_scan_ranges() or ())
    except Exception:
        pass
    if not ranges:
        try:
            ranges = tuple(getattr(_warp_mod(), "WARP_SCAN_RANGES", ()) or ())
        except Exception:
            ranges = ()
    hosts: list[str] = []
    # Диапазон «хостов на /24» — константа warp-модуля (канон
    # _select_scan_targets; после её смены в warp.py — без правок здесь).
    try:
        v4_lo, v4_hi = getattr(_warp_mod(), "WARP_HOSTS_PER_SUBNET", (3, 6))
    except Exception:
        v4_lo, v4_hi = 3, 6
    # Бюджет v4: limit − 12 (резерв под v6-хвост: 2 пула × до 6 адресов) —
    # иначе заполненный v4-кэш пулов вытеснял бы v6 из глубокого скана.
    v4_budget = max(1, limit - 12)
    for cidr in ranges:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        pool = list(net.hosts())
        if not pool:
            continue
        k = min(len(pool), random.randint(v4_lo, v4_hi))
        hosts.extend(str(h) for h in random.sample(pool, k))
        if len(hosts) >= v4_budget:
            break
    # v6-хвост: гейт — реальный v6-транзит сервера (без него сканить v6
    # бессмысленно: зонды уйдут в чёрную дыру без маршрута)
    try:
        warp = _warp_mod()
        if warp._server_has_ipv6():
            from chimera.modules import warp_scan_pools
            for cidr in warp_scan_pools.get_scan_ranges_v6() or ():
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                host_bits = net.max_prefixlen - net.prefixlen
                if host_bits <= 0:
                    continue
                for _ in range(random.randint(*warp.WARP_V6_HOSTS_PER_POOL)):
                    offset = random.getrandbits(host_bits)
                    hosts.append(
                        str(ipaddress.ip_address(int(net.network_address) + offset)))
    except Exception:  # noqa: BLE001 — v6 — лучший-эффорт, не рвёт v4-разведку
        pass
    if not hosts:
        for ep in _fallback_endpoints():
            host, _p = _parse_endpoint_host_port(ep)
            if host and host not in hosts:
                hosts.append(host)
    return hosts[:limit]


def _aggregate_best_per_subnet(rows: list[dict]) -> list[dict]:
    """Лучший (минимальный RTT) эндпоинт на каждую /24, сортировка по RTT
    (канон aggregate_best_per_subnet в warp_subnet_table). v6-хосты
    (багрепорт 16.12.2026) группируются по /48 своего пула: случайные
    адреса внутри одного anycast-/48 по /24-ключу разлетелись бы по
    «разным подсетям»."""
    best: dict[str, dict] = {}
    for r in rows or []:
        host = r.get("host") or ""
        if not host:
            continue
        try:
            if ":" in host:
                key = str(ipaddress.ip_network(f"{host}/48", strict=False))
            else:
                key = str(ipaddress.ip_network(f"{host}/24", strict=False))
        except ValueError:
            continue
        cur = best.get(key)
        rtt, cur_rtt = r.get("rtt_ms"), (cur or {}).get("rtt_ms")
        if cur is None or (rtt is not None and (cur_rtt is None or rtt < cur_rtt)):
            best[key] = dict(r, subnet=key)
    out = list(best.values())
    out.sort(key=lambda r: (r.get("rtt_ms") is None, r.get("rtt_ms") or 0.0))
    return out


def deep_scan(ports: list[int] | None = None, early_stop_after: int | None = 60,
              top_n: int = 10, with_speed: bool = False,
              settings: dict | None = None) -> list[HealthResult]:
    """Глубокий скан (п. меню 12): дешёвая TCP-разведка своих портов с
    early-stop после N успехов (идея soroushse7o/warp-endpoint-scanner —
    не сканировать всё, когда топ уже набран) → топ-N подсетей на полный
    L2+L3 → отчёт-таблица. Результаты — в отчёт (персистентность).

    Посев канонических эндпоинтов (багрепорт 16.12.2026, TCP-слепые
    хостинги): на серверах, где CF не отвечает по TCP на WARP-портах,
    TCP-разведка систематически пропускает РАБОЧИЕ UDP-эндпоинты
    (162.159.192.1:2408 → движковый handshake working, 0% потерь, при
    мёртвом TCP). Поэтому канонические адреса CF
    (_canonical_probe_endpoints: фиксы + резолв engage) сеются в
    верификацию ВСЕГДА — с резервом слотов в топ-N: без резерва десятки
    TCP-находок вытесняли бы посев из среза, и на TCP-слепом хостинге
    скан снова возвращал бы пустоту."""
    settings = settings if settings is not None else settings_load()
    ports = [int(p) for p in (ports or settings.get("ports") or WARP_PORTS_DEFAULT)]
    timeout = float(settings.get("tcp_timeout_sec", 1.5) or 1.5)
    hosts = _scan_candidate_hosts()
    info(f"Глубокий скан: TCP-разведка {len(hosts)} хостов × {len(ports)} портов"
         + (f" (early-stop после {early_stop_after})" if early_stop_after else "")
         + "...")
    ok_rows: list[dict] = []
    pairs = [(h, p) for h in hosts for p in ports]
    with ThreadPoolExecutor(max_workers=32) as pool:
        futures = {pool.submit(_tcp_connect_rtt, h, p, timeout): (h, p)
                   for h, p in pairs}
        for fut in as_completed(futures):
            h, p = futures[fut]
            try:
                rtt = fut.result()
            except Exception:  # noqa: BLE001 — одиночный таймаут не роняет скан
                rtt = None
            if rtt is not None:
                ok_rows.append({"host": h, "endpoint": f"{h}:{p}",
                                "rtt_ms": round(rtt, 1)})
                if early_stop_after and len(ok_rows) >= early_stop_after:
                    for other in futures:
                        other.cancel()
                    break
    # Посев канонических эндпоинтов (багрепорт 16.12.2026, TCP-слепые
    # хостинги): CF может не отвечать по TCP на WARP-портах при живом
    # UDP — канонические адреса сеются в верификацию ВСЕГДА (rtt_ms=None:
    # TCP-RTT у них нет и не будет). v6-host — скобки срезаем: ключ
    # группировки _aggregate_best_per_subnet ждёт голый адрес.
    seeded = 0
    for ep in _canonical_probe_endpoints():
        if ep not in {r["endpoint"] for r in ok_rows}:
            ok_rows.append({"host": ep.rsplit(":", 1)[0].strip("[]"),
                            "endpoint": ep, "rtt_ms": None})
            seeded += 1
    if not ok_rows:
        warn("TCP-разведка не нашла отвечающих хостов — запустите diagnose.")
        return []
    rows = _aggregate_best_per_subnet(ok_rows)
    # Резерв слотов для посева: rtt=None сортируется последним и без
    # резерва вытеснялся бы TCP-находками из среза топ-N. Сеем до 4
    # строк, суммарно — не больше бюджета топ-N.
    budget = max(1, top_n)
    seeded_rows = [r for r in rows if r.get("rtt_ms") is None][:min(4, budget)]
    tcp_rows = [r for r in rows if r.get("rtt_ms") is not None]
    rows = (tcp_rows[:max(0, budget - len(seeded_rows))] + seeded_rows)[:budget]
    if seeded:
        info(f"Посеяно {seeded} канонических эндпоинтов CF "
             f"(резерв слотов: {len(seeded_rows)} из топ-{budget}) — "
             f"TCP-слепые хостинги: UDP-only кандидатов проверяет движок.")
    info(f"Топ-{min(top_n, len(rows))} подсетей → полный L2+L3 "
         f"(handshake + данные через wg-probe)...")
    results: list[HealthResult] = []
    for row in rows[:max(1, top_n)]:
        res = evaluate_endpoint(row["endpoint"], settings=settings,
                                with_speed=with_speed, with_tg=False,
                                persist=True)
        results.append(res)
        print("\n".join(render_result(res)))
    print("\n".join(render_report_table(results)))
    return results


def render_report_table(results: list[HealthResult]) -> list[str]:
    """Отчёт-таблица скана: ENDPOINT/TCP/HS/LOSS/ТРАССА/НОДА/ВЫХОД/Мбит-с/
    ВЕРДИКТ (выравнивание по len(), печать вне рамок)."""
    headers = ["ENDPOINT", "TCP", "HS", "LOSS", "ТРАССА", "НОДА",
               "ВЫХОД", "Мбит/с", "ВЕРДИКТ"]
    table: list[list[str]] = []
    for r in results:
        tcp = f"{r.tcp_rtt_ms:.0f}мс" if r.tcp_rtt_ms is not None else "—"
        hs = f"{GREEN}✓{NC}" if r.handshake_ok else f"{RED}✗{NC}"
        loss = f"{r.loss_pct:.0f}%" if r.loss_pct is not None else "—"
        trassa = "ок" if (r.colo or r.warp_on) else "нет"
        nodo = r.colo or "—"
        vyhod = (r.loc or "—") + ("·warp=on" if r.warp_on else "")
        mbps = f"{r.speed_mbps:.1f}" if r.speed_mbps is not None else "—"
        table.append([r.endpoint, tcp, hs, loss, trassa, nodo, vyhod, mbps,
                      r.verdict.value])
    widths = [len(_plain(h)) for h in headers]
    for row in table:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(_plain(cell)))
    lines = ["  " + "  ".join(h.ljust(w) for h, w in zip(headers, widths))]
    for row in table:
        lines.append("  " + "  ".join(c.ljust(w) for c, w in zip(row, widths)))
    return lines


def _plain(s: str) -> str:
    return _ANSI_RE.sub("", s)


# =============================================================================
#  ФОНОВЫЙ МОНИТОР (cron --monitor): L0 каждый N мин, деградация → журнал,
#  авто-смена на лучшего working из отчёта ТОЛЬКО вне FULL и не чаще
#  раза в 30 мин (анти-флап); остановленный туннель — тишина.
# =============================================================================
def _monitor_degradation_msg(l0: dict) -> str:
    """Однострочное сообщение о деградации для журнала."""
    parts = [f"L0 деградация: {l0.get('status', '?')}"]
    if l0.get("endpoint_mismatch"):
        parts.append(f"runtime≠конфиг ({l0.get('runtime_endpoint')} ≠ "
                     f"{l0.get('config_endpoint')})")
    age = l0.get("handshake_age_sec")
    if age is not None:
        parts.append(f"handshake {_fmt_age(age)} назад")
    if l0.get("trace_err"):
        # err-tail: причина trace-сбоя одной строкой в журнале
        parts.append(f"trace: {_err_tail(l0['trace_err'], 100)}")  # err-tail:
    return ", ".join(parts)


def _maybe_auto_switch(state: dict, settings: dict, l0: dict) -> None:
    """Авто-смена на лучшего working из отчёта. Условия (все обязательны):
      • monitor_auto_switch включён (настройки TUI);
      • режим ≠ full (в FULL смена endpoint на лету опасна для SSH-маршрутов
        — прод там переворачивается через _change_warp_endpoint с полной
        переприкладкой, монитор не имеет права делать это сам);
      • с последней авто-смены прошло ≥ cooldown (30 мин, анти-флап:
        эндпоинт, «мигающий» живость, не должен дёргать прод каждые 5 минут);
      • в отчёте есть рабочий кандидат (реальные потери, не TCP-RTT)."""
    if not settings.get("monitor_auto_switch", True):
        return
    mode = _current_mode()
    if mode == "full":
        _journal_add(state, "monitor",
                     "авто-смена отказала: режим FULL (смена Endpoint — только вручную)")
        return
    now = time.time()
    cooldown = float(settings.get("monitor_switch_cooldown_min", 30) or 30) * 60.0
    mon = state.setdefault("monitor", {})
    last = mon.get("last_switch_ts")
    if last and now - float(last) < cooldown:
        _journal_add(state, "monitor",
                     f"авто-смена подавлена: анти-флап (последняя смена "
                     f"{_fmt_age(now - float(last))} назад < "
                     f"{cooldown / 60:.0f} мин)")
        return
    best = _pick_best_from_report(state.get("report") or [], settings,
                                  exclude=l0.get("runtime_endpoint"))
    if not best:
        _journal_add(state, "monitor",
                     "рабочих кандидатов в отчёте нет — запустите глубокий скан "
                     "(scan / пункт меню 12)")
        return
    endpoint = best.get("endpoint", "")
    if _warp_change_endpoint(endpoint, rtt_ms=best.get("rtt_ms")):
        mon["last_switch_ts"] = int(now)
        _journal_add(state, "switch",
                     f"авто-смена на лучшего из отчёта: {endpoint} "
                     f"(score {best.get('score', '?')}, потери {best.get('loss_pct', '?')}%)")
        success(f"Монитор: авто-смена Endpoint → {endpoint} (лучший из отчёта)")
    else:
        _journal_add(state, "switch",
                     f"авто-смена на {endpoint} не удалась (см. журнал warp)")


def monitor_once() -> int:
    """ОДИН цикл фонового мониторинга (cron дёргает каждые 5 мин — цикл
    «без демона»: никакой внутренний sleep-loop не нужен).

    Порядок: остановленный туннель → тишина (пользователь выключил WARP
    сам — никакого шума в журнале и никаких смен); иначе L0 → healthy:
    молча (журнал — только события); деградация → журнал + попытка
    авто-смены по правилам анти-флапа. Исключение любого происхождения
    ловится: err с однострочным описанием + rc=1 (cron пишет stderr в лог)."""
    state = state_load()
    try:
        settings = settings_load(state)
        if not _service_active():
            # Остановленный туннель — тишина: ни журнала, ни авто-смен
            # (живой кейс: пользователь выключил WARP на ночь — монитор не
            # должен поднимать его обратно и заспамить 100 записей журнала).
            return EXIT_OK
        l0 = prod_baseline(with_trace=True)
        state["last_check"] = {
            "ts": int(time.time()),
            "status": l0.get("status"),
            "runtime_endpoint": l0.get("runtime_endpoint"),
            "config_endpoint": l0.get("config_endpoint"),
            "endpoint_mismatch": l0.get("endpoint_mismatch"),
            "handshake_age_sec": l0.get("handshake_age_sec"),
            "rx_bytes": l0.get("rx_bytes"),
            "tx_bytes": l0.get("tx_bytes"),
            "colo": l0.get("colo"),
            "loc": l0.get("loc"),
            "warp_on": l0.get("warp_on"),
        }
        if l0.get("status") != "alive":
            _journal_add(state, "monitor", _monitor_degradation_msg(l0))
            _maybe_auto_switch(state, settings, l0)
        state_save(state)
        return EXIT_OK
    except Exception as e:  # noqa: BLE001 — монитор в cron не должен падать
        # err-tail: однострочный stderr исключения в лог-строке монитора
        err(f"[monitor] сбой цикла мониторинга: {type(e).__name__}: "
            f"{_err_tail(str(e))}")  # err-tail:
        try:
            state_save(state)
        except Exception:  # noqa: BLE001
            pass
        return EXIT_ERROR


# =============================================================================
#  CRON: установка/удаление фонового монитора
# =============================================================================
def cron_content() -> str:
    """Идемпотентное содержимое /etc/cron.d/warp-endpoint-health."""
    return (
        "# Chimera — движок здоровья WARP-эндпоинтов (warp_endpoint_health)\n"
        "# L0-монитор каждые 5 минут: деградация → журнал, авто-смена на\n"
        "# лучшего working из отчёта только вне FULL и не чаще раза в 30 мин.\n"
        f"{CRON_LINE}\n"
    )


def install_cron() -> bool:
    """Пишет /etc/cron.d/warp-endpoint-health (идемпотентно: при том же
    содержимом файл НЕ переписывается — mtime/иноды не дёргаются)."""
    content = cron_content()
    try:
        if CRON_FILE.exists():
            try:
                if CRON_FILE.read_text(encoding="utf-8") == content:
                    success(f"Cron монитора уже установлен: {CRON_FILE} (без изменений)")
                    return True
            except OSError:
                pass  # не читается — перепишем
        CRON_FILE.parent.mkdir(parents=True, exist_ok=True)
        CRON_FILE.write_text(content, encoding="utf-8")
        CRON_FILE.chmod(0o644)
        success(f"Установлен cron фонового монитора: {CRON_FILE} (каждые 5 мин)")
        return True
    except OSError as e:
        err(f"Не удалось написать {CRON_FILE}: {_err_tail(str(e))} "
            "(нужен root?)")  # err-tail:
        return False


def uninstall_cron() -> bool:
    """Удаляет cron-файл монитора (отсутствующий файл — тоже успех)."""
    try:
        if CRON_FILE.exists():
            CRON_FILE.unlink()
            success(f"Cron монитора удалён: {CRON_FILE}")
        else:
            info(f"Cron монитора не установлен ({CRON_FILE}) — нечего удалять")
        return True
    except OSError as e:
        err(f"Не удалось удалить {CRON_FILE}: {_err_tail(str(e))}")  # err-tail:
        return False


# =============================================================================
#  СТАТУС: экран здоровья из state-файла (без живых проб — cron-safe)
# =============================================================================
def render_status(state: dict | None = None) -> list[str]:
    """Экран здоровья (п. меню 9): runtime-vs-конфиг endpoint, возраст
    handshake, RX/TX, нода+страна, лучший из отчёта, хвост журнала.
    Читает ТОЛЬКО последний state-файл — никаких живых проб."""
    state = state if state is not None else state_load()
    settings = settings_load(state)
    lc = state.get("last_check") or {}
    lines: list[str] = []
    lines.append(f"{CYAN}Экран здоровья WARP-эндпоинтов{NC} "
                 f"(транспорт: {_transport_label()}, "
                 f"таблица wg-probe: {PROBE_TABLE}/{PROBE_RULE_PRIORITY})")
    if not lc:
        lines.append("  данных ещё нет — запустите check/--monitor "
                     "(или установите cron: install-cron)")
        return lines
    ts = lc.get("ts")
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "?"
    status = lc.get("status", "?")
    color = {"alive": GREEN, "degraded": YELLOW, "dead": RED}.get(status, DIM)
    lines.append(f"  Последняя проверка: {when} — {color}{status}{NC}")
    rt, cfg = lc.get("runtime_endpoint"), lc.get("config_endpoint")
    if rt and cfg and rt != cfg:
        lines.append(f"  Endpoint: runtime {YELLOW}{rt}{NC} ≠ конфиг {cfg} "
                     "(смена применена частично/конфиг правили руками)")
    elif rt or cfg:
        lines.append(f"  Endpoint: {rt or cfg or '—'}")
    age = lc.get("handshake_age_sec")
    if age is not None:
        fresh = "свежий" if age <= WG_HANDSHAKE_FRESH_SEC else "ПРОСРОЧЕН"
        mark = GREEN if age <= WG_HANDSHAKE_FRESH_SEC else RED
        lines.append(f"  Handshake: {_fmt_age(age)} назад ({mark}{fresh}{NC})")
    rx, tx = lc.get("rx_bytes"), lc.get("tx_bytes")
    if rx or tx:
        lines.append(f"  Трафик: RX {_fmt_bytes(rx)} / TX {_fmt_bytes(tx)}")
    if lc.get("colo"):
        lines.append(f"  Нода: {lc['colo']}"
                     + (f" ({lc['loc']})" if lc.get("loc") else "")
                     + (" · warp=on" if lc.get("warp_on") else " · warp=off"))
    best = _pick_best_from_report(state.get("report") or [], settings,
                                  exclude=rt)
    if best:
        lines.append(f"  Лучший из отчёта: {GREEN}{best.get('endpoint')}{NC} "
                     f"(score {best.get('score', '?')}"
                     + (f", потери {best['loss_pct']:.0f}%"
                        if isinstance(best.get("loss_pct"), (int, float)) else "")
                     + (f", нода {best['colo']}" if best.get("colo") else "")
                     + ")")
    else:
        lines.append("  Лучший из отчёта: — (нет рабочих кандидатов; скан?)")
    journal = state.get("journal") or []
    if journal:
        lines.append(f"  {DIM}Журнал (последние 5):{NC}")
        for rec in journal[-5:]:
            when_j = time.strftime("%m-%d %H:%M", time.localtime(rec.get("ts")))
            lines.append(f"    {DIM}[{when_j}] [{rec.get('kind', '?')}] "
                         f"{rec.get('msg', '')}{NC}")
    return lines


# =============================================================================
#  CLI
# =============================================================================
def _build_parser() -> argparse.ArgumentParser:
    """argparse: субкоманды check/test-drive/diagnose/scan/install-cron/
    uninstall-cron/status + глобальный флаг --monitor (один цикл для cron)."""
    parser = argparse.ArgumentParser(
        prog="warp_endpoint_health",
        description=("Движок слоёных вердиктов здоровья WARP-эндпоинтов "
                     "L0-L4 (подробности — WARP_FAQ.md). Коды возврата: "
                     "0 ok, 2 degraded, 3 dead, 1 error."),
    )
    parser.add_argument("--monitor", action="store_true",
                        help="один цикл фонового мониторинга (вызов cron'ом "
                             "каждые 5 минут; без демона)")
    parser.add_argument("--json", action="store_true",
                        help="машиночитаемый вывод (JSON) для check/test-drive")
    sub = parser.add_subparsers(dest="cmd")

    p_check = sub.add_parser(
        "check", help="L0 прод-туннеля; с аргументами — полный конвейер "
                      "L1-L4 для каждого эндпоинта")
    p_check.add_argument("endpoints", nargs="*", default=[],
                         help="эндпоинты ip:port (без аргументов — только L0 прода)")
    p_check.add_argument("--speed", action="store_true",
                         help="включить L4-скорость для кандидатов (off по умолчанию)")
    p_check.add_argument("--no-trace", action="store_true",
                         help="выключить L3-trace (только ICMP)")

    p_td = sub.add_parser(
        "test-drive", help="тест-драйв кандидата БЕЗ применения (прод не трогается)")
    p_td.add_argument("endpoint", help="кандидат ip:port")
    p_td.add_argument("--speed", action="store_true", help="L4-скорость")
    p_td.add_argument("--tg", action="store_true", help="проба 5 ДЦ Telegram")

    sub.add_parser("diagnose",
                   help="развилка «ничего не работает» (5 веток)")
    sub.add_parser("install-cron",
                   help="установить /etc/cron.d/warp-endpoint-health (идемпотентно)")
    sub.add_parser("uninstall-cron", help="удалить cron монитора")
    sub.add_parser("status", help="последний экран здоровья из state-файла")

    p_scan = sub.add_parser(
        "scan", help="глубокий скан: TCP (early-stop) → топ-N подсетей → "
                     "полный L2+L3 → отчёт-таблица")
    p_scan.add_argument("--ports", type=str, default="",
                        help="свои порты через запятую (default: 2408,500,1701,4500)")
    p_scan.add_argument("--top", type=int, default=10,
                        help="топ-N подсетей на полный L2+L3 (default: 10)")
    p_scan.add_argument("--early-stop", type=int, default=60,
                        help="остановить TCP-разведку после N успехов (0 = выкл)")
    p_scan.add_argument("--speed", action="store_true", help="L4-скорость")
    return parser


def _cmd_check(args: argparse.Namespace) -> int:
    """check [endpoint...]: L0 прода (без аргументов) или полный конвейер
    для каждого кандидата. Код возврата — худший из результатов."""
    settings = settings_load()
    if not getattr(args, "endpoints", None):
        l0 = prod_baseline()
        print("\n".join(_render_l0(l0)))
        state = state_load()
        state["last_check"] = {
            "ts": l0.get("ts"), "status": l0.get("status"),
            "runtime_endpoint": l0.get("runtime_endpoint"),
            "config_endpoint": l0.get("config_endpoint"),
            "endpoint_mismatch": l0.get("endpoint_mismatch"),
            "handshake_age_sec": l0.get("handshake_age_sec"),
            "rx_bytes": l0.get("rx_bytes"), "tx_bytes": l0.get("tx_bytes"),
            "colo": l0.get("colo"), "loc": l0.get("loc"),
            "warp_on": l0.get("warp_on"),
        }
        state_save(state)
        return {"alive": EXIT_OK, "degraded": EXIT_DEGRADED,
                "stopped": EXIT_DEGRADED, "dead": EXIT_DEAD}.get(
                    l0.get("status"), EXIT_ERROR)
    if getattr(args, "no_trace", False):
        settings = dict(settings, trace_enabled=False)
    results: list[HealthResult] = []
    for ep in args.endpoints:
        res = evaluate_endpoint(ep, settings=settings,
                                with_speed=bool(getattr(args, "speed", False)),
                                with_tg=False, persist=True)
        print("\n".join(render_result(res, verbose=True)))
        if getattr(args, "json", False):
            print(json.dumps(res.to_dict(), ensure_ascii=False))
        results.append(res)
    if not results:
        return EXIT_ERROR
    return max(VERDICT_EXIT_CODES[r.verdict] for r in results)


def _render_l0(l0: dict) -> list[str]:
    """CLI-рендер L0 baseline прода."""
    color = {"alive": GREEN, "degraded": YELLOW, "dead": RED,
             "stopped": DIM}.get(l0.get("status", ""), NC)
    lines = [
        f"  L0 прод wg-warp ({l0.get('iface')}): {color}{l0.get('status')}{NC}"
        + (f" · транспорт {l0.get('transport')}" if l0.get("transport") else ""),
        f"    сервис: {'активен' if l0.get('service_active') else 'остановлен'}"
        f" · интерфейс: {'есть' if l0.get('iface_present') else 'нет'}",
    ]
    rt, cfg = l0.get("runtime_endpoint"), l0.get("config_endpoint")
    if rt and cfg and rt != cfg:
        lines.append(f"    endpoint: runtime {YELLOW}{rt}{NC} ≠ конфиг {cfg}")
    elif rt:
        lines.append(f"    endpoint: {rt}")
    else:
        # Инцидент 16.12.2026: пир без endpoint — раньше сюда молча
        # подставлялся КОНФИГ-эндпоинт (выглядело как «активен»), хотя
        # туннель был мёртв с рождения.
        lines.append(f"    endpoint: {RED}у пира не установлен{NC}"
                     + (f" (конфиг: {cfg})" if cfg else ""))
    if l0.get("handshake_age_sec") is not None:
        lines.append(f"    handshake: {_fmt_age(l0['handshake_age_sec'])} назад"
                     + (" (свежий)" if l0.get("handshake_fresh") else " (ПРОСРОЧЕН)"))
    if l0.get("rx_bytes") or l0.get("tx_bytes"):
        lines.append(f"    трафик: RX {_fmt_bytes(l0.get('rx_bytes'))} / "
                     f"TX {_fmt_bytes(l0.get('tx_bytes'))}")
    if l0.get("colo"):
        lines.append(f"    нода: {l0['colo']}"
                     + (f" ({l0['loc']})" if l0.get("loc") else "")
                     + (" · warp=on" if l0.get("warp_on") else " · warp=off"))
    if l0.get("note"):
        lines.append(f"    {DIM}{l0['note']}{NC}")
    return lines


def _cmd_test_drive(args: argparse.Namespace) -> int:
    res = test_drive(args.endpoint,
                     with_speed=bool(getattr(args, "speed", False)),
                     with_tg=bool(getattr(args, "tg", False)))
    if getattr(args, "json", False):
        print(json.dumps(res.to_dict(), ensure_ascii=False))
    return VERDICT_EXIT_CODES[res.verdict]


def _cmd_diagnose(args: argparse.Namespace) -> int:
    result = diagnose()
    if getattr(args, "json", False):
        print(json.dumps(result.to_dict(), ensure_ascii=False))
    return EXIT_OK


def _cmd_scan(args: argparse.Namespace) -> int:
    ports: list[int] | None = None
    if getattr(args, "ports", ""):
        try:
            ports = [int(p) for p in str(args.ports).split(",") if p.strip()]
        except ValueError:
            err("--ports: ожидается список портов через запятую (2408,500)")
            return EXIT_ERROR
    early = int(getattr(args, "early_stop", 60) or 0) or None
    results = deep_scan(ports=ports, early_stop_after=early,
                        top_n=int(getattr(args, "top", 10) or 10),
                        with_speed=bool(getattr(args, "speed", False)))
    if not results:
        return EXIT_ERROR
    if all(r.verdict == Verdict.DEAD for r in results):
        return EXIT_DEAD
    if any(r.verdict != Verdict.WORKING for r in results):
        return EXIT_DEGRADED
    return EXIT_OK


def _cmd_status(args: argparse.Namespace) -> int:
    print("\n".join(render_status()))
    if getattr(args, "json", False):
        print(json.dumps(state_load(), ensure_ascii=False))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """Точка входа CLI. Возврат: 0 ok / 2 degraded / 3 dead / 1 error."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if getattr(args, "monitor", False):
            return monitor_once()
        cmd = getattr(args, "cmd", None) or "check"
        if cmd == "check":
            return _cmd_check(args)
        if cmd == "test-drive":
            return _cmd_test_drive(args)
        if cmd == "diagnose":
            return _cmd_diagnose(args)
        if cmd == "scan":
            return _cmd_scan(args)
        if cmd == "install-cron":
            return EXIT_OK if install_cron() else EXIT_ERROR
        if cmd == "uninstall-cron":
            return EXIT_OK if uninstall_cron() else EXIT_ERROR
        if cmd == "status":
            return _cmd_status(args)
        parser.error(f"неизвестная команда: {cmd!r}")
        return EXIT_ERROR
    except SystemExit:
        raise
    except KeyboardInterrupt:
        warn("прервано пользователем (Ctrl+C) — временные wg-probe снесены "
             "контекст-менеджером")
        return EXIT_ERROR
    except Exception as e:  # noqa: BLE001 — CLI не должен падать трейсбеком
        # err-tail: любая неожиданная ошибка — однострочно в лог
        err(f"сбой: {type(e).__name__}: {_err_tail(str(e))}")  # err-tail:
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
