"""
chimera/modules/telemt_runtime.py
───────────────────────────────────────────────────────────────────────────────
Runtime-обзор Telemt по REST API движка (порт обзора MTProxyL).

Что даёт
────────
Движок telemt с включённым [server.api] отдаёт REST-эндпоинты
(порт 9091 по умолчанию — тот же, которым пользуется Telemt Panel):

  /v1/stats/dcs               — писатели к DC: alive/required/coverage/rtt
  /v1/stats/me                 — состояние Middle-End
  /v1/runtime/gates            — гейты runtime
  /v1/runtime/connections/summary — сводка соединений
  /v1/stats/summary            — общая статистика
  /v1/status                   — самочувствие движка

Модуль читает [server.api] из telemt.toml (listen + auth_header + whitelist
не нужен — ходим с localhost), дёргает эндпоинты curl'ом (stdlib-подход
проекта: без requests) и рисует таблицы в рамочных боксах TUI.

Порт из MTProxyL: логика dc-таблицы (lib/dc.sh) — покрытие DC =
min(alive, required)/required, DC on_demand (CDN 203) в покрытие не
идёт, общий вердикт ok / degraded / down / warmup / off.

Модуль СТОЙК К ИЗОЛЯЦИИ: верхний уровень — только stdlib; пути
патчатся параметром config_path в каждой функции (тесты гоняют на
tmp-файлах без /etc/telemt).

Интеграция с mtproto.py
───────────────────────
    from chimera.modules.telemt_runtime import (
        runtime_menu, runtime_status_line, api_get, dcs_rows,
        dcs_summary, dc_verdict, api_config,
    )
    Меню: пункт [R] в mtproto_menu(); таблица DC — основа telemt_dc_watch.
───────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

# ── Цвета (self-contained) ────────────────────────────────────────────────────
def _colors() -> dict:
    if sys.stdout.isatty():
        return dict(
            RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[0;33m',
            CYAN='\033[0;36m', BOLD='\033[1m', DIM='\033[2m', WHITE='\033[1;37m', NC='\033[0m',
        )
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BOLD', 'DIM', 'WHITE', 'NC')}

_C = _colors()
RED, GREEN, YELLOW, CYAN, BOLD, DIM, WHITE, NC = (
    _C['RED'], _C['GREEN'], _C['YELLOW'], _C['CYAN'],
    _C['BOLD'], _C['DIM'], _C['WHITE'], _C['NC'],
)

# ── Пути (патчатся в тестах) ──────────────────────────────────────────────────
TELEMT_CONFIG = Path("/etc/telemt/telemt.toml")
TELEMT_SERVICE = "telemt"

DEFAULT_API_LISTEN = "0.0.0.0:9091"

# ══════════════════════════════════════════════════════════════════════════════
#  ЛЁГКИЙ ПАРСЕР [server.api] ИЗ TELEMT.TOML
# ══════════════════════════════════════════════════════════════════════════════
def _toml_section_text(text: str, section: str) -> Optional[str]:
    """Текст строго внутри [section] (до следующего заголовка). None если нет."""
    found = False
    out: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            if found:
                break  # секция закончилась — дальше чужие ключи
            cur = s[2:-2] if s.startswith("[[") else s[1:-1]
            found = (cur == section)
            continue
        if found:
            out.append(line)
    return "\n".join(out) if found else None


def api_config(config_path: Optional[Path] = None) -> Optional[dict]:
    """
    Прочитать [server.api] из telemt.toml →
    {enabled, host, port, auth}. None = API не включён/файла нет.
    """
    p = Path(config_path) if config_path is not None else TELEMT_CONFIG
    try:
        text = p.read_text()
    except Exception:
        return None
    sec = _toml_section_text(text, "server.api")
    if sec is None:
        return None
    enabled = True
    listen = DEFAULT_API_LISTEN
    auth = ""
    for line in sec.splitlines():
        m = re.match(r"^\s*(\w+)\s*=\s*(.*)$", line)
        if not m:
            continue
        k, v = m.group(1), m.group(2).strip().strip('"')
        if k == "enabled":
            enabled = v.lower() == "true"
        elif k == "listen":
            listen = v
        elif k == "auth_header":
            auth = v
    if not enabled:
        return None
    host, _, port = listen.rpartition(":")
    if not host or not re.fullmatch(r"\d+", port or ""):
        return None
    return {"enabled": True, "host": host, "port": int(port), "auth": auth or ""}


# ══════════════════════════════════════════════════════════════════════════════
#  GET к API движка (порт _engine_api_get из MTProxyL lib/dc.sh)
# ══════════════════════════════════════════════════════════════════════════════
#  rc: 0 — успех (data возвращён), 2 — API выключен, 3 — не отвечает/ошибка,
#      401/403 — отклонил авторизацию, 5 — кривой конверт
def api_get(path: str, config_path: Optional[Path] = None,
            timeout: int = 4) -> tuple[int, Optional[object]]:
    ac = api_config(config_path)
    if ac is None:
        return 2, None
    cmd = ["curl", "-s", "--max-time", str(timeout), "--connect-timeout", "2"]
    if ac["auth"]:
        cmd += ["-H", f"Authorization: {ac['auth']}"]
    cmd += [f"http://{ac['host']}:{ac['port']}{path}"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2)
    except Exception:
        return 3, None
    body = (r.stdout or "").strip()
    if not body:
        return 3, None
    try:
        env = json.loads(body)
    except Exception:
        return 3, None
    if env.get("ok") is not True:
        return 3, None
    return 0, env.get("data")


# ══════════════════════════════════════════════════════════════════════════════
#  DC-ТАБЛИЦА (порт _dc_rows/_dc_summary/_dc_show из MTProxyL lib/dc.sh)
# ══════════════════════════════════════════════════════════════════════════════
def dcs_rows(data: object) -> list[dict]:
    """Строки DC из ответа /v1/stats/dcs: dc, rtt_ms, alive, required,
    coverage_pct, available_pct, on_demand."""
    if not isinstance(data, dict):
        return []
    raw = data.get("dcs")
    if not isinstance(raw, list):
        return []
    rows: list[dict] = []
    for d in raw:
        if not isinstance(d, dict):
            continue
        dc = d.get("dc")
        if dc is None:
            continue
        alive = int(d.get("alive_writers") or 0)
        required = int(d.get("required_writers") or 0)
        coverage = int(round(100 * min(alive, required) / required)) if required > 0 else 0
        rows.append({
            "dc": str(dc),
            "rtt_ms": d.get("rtt_ms"),
            "alive": alive,
            "required": required,
            "coverage_pct": coverage,
            "available_pct": d.get("available_pct"),
            "on_demand": bool(d.get("on_demand")),
        })
    return rows


def dcs_summary(rows: list[dict]) -> dict:
    """Общее покрытие: доля живых писателей от нужного по всем DC разом
    (on_demand-DC не в зачёте — движок поднимает их только под клиента)."""
    alive = required = covered = n = 0
    for r in rows:
        if r.get("on_demand"):
            continue
        a, rq = int(r.get("alive", 0)), int(r.get("required", 0))
        alive += a
        required += rq
        covered += min(a, rq)
        n += 1
    pct = int(round(covered * 100 / required)) if required > 0 else 0
    return {"n": n, "coverage_pct": min(100, pct), "alive": alive,
            "required": required, "covered": covered}


def dc_verdict(summary: dict, threshold_pct: int,
               middle_proxy: bool = True) -> str:
    """
    Вердикт: ok | degraded | down | warmup | off.
    threshold 0 — предупреждений нет, приговор не выносим (только down).
    """
    if summary.get("n", 0) == 0 and summary.get("required", 0) == 0:
        # нет ни одного DC: различаем warmup (ME поднимается) и off (ME выключен)
        return "warmup" if middle_proxy else "off"
    thr = int(threshold_pct)
    if thr <= 0:
        if summary.get("coverage_pct", 0) == 0:
            return "down"
        return "ok"
    cov = int(summary.get("coverage_pct", 0))
    if cov == 0:
        return "down"
    if cov < thr:
        return "degraded"
    return "ok"


# ══════════════════════════════════════════════════════════════════════════════
#  РАМКИ
# ══════════════════════════════════════════════════════════════════════════════
_BOX_W = 66


def _wlen_top(s: str) -> int:
    from chimera.modules.text_width import wlen
    return wlen(s)


def _box_top(title: str = "") -> None:
    print(f"{CYAN}╔{'═' * _BOX_W}╗{NC}")
    if title:
        pad = _BOX_W - _wlen_top(title)
        lpad = pad // 2
        rpad = pad - lpad
        print(f"{CYAN}║{NC}{' ' * lpad}{BOLD}{WHITE}{title}{NC}{' ' * rpad}{CYAN}║{NC}")
        print(f"{CYAN}╠{'═' * _BOX_W}║{NC}")


def _box_sep() -> None:
    print(f"{CYAN}╠{'═' * _BOX_W}║{NC}")


def _box_bot() -> None:
    print(f"{CYAN}╚{'═' * _BOX_W}╝{NC}")


def _box_row(text: str = "") -> None:
    """Строка в рамке (width 66). Длинные — ANSI-безопасный word-wrap
    (box_renderer._box_row_fit) — инцидент 02.12.2026: прежняя срезка
    str(text)[:_BOX_W-1] резала ANSI-коды посередине."""
    from chimera.modules.box_renderer import _box_row_fit
    from chimera.modules.text_width import wlen as _wlen2
    for ln in _box_row_fit(text, _BOX_W):
        pad = max(0, _BOX_W - _wlen2(ln))
        print(f"{CYAN}║{NC}{ln}{chr(32) * pad}{CYAN}║{NC}")


def _box_info(msg: str) -> None:
    _box_row(f"  {CYAN}→{NC}  {msg}")


def _box_ok(msg: str) -> None:
    _box_row(f"  {GREEN}✓{NC}  {msg}")


def _box_warn(msg: str) -> None:
    _box_row(f"  {YELLOW}⚠{NC}  {msg}")


def _box_err(msg: str) -> None:
    _box_row(f"  {RED}✗{NC}  {msg}")


def _box_item(key: str, label: str) -> None:
    kc = RED + BOLD if key == "0" else WHITE + BOLD
    _box_row(f"  {DIM}[{NC}{kc}{key}{NC}{DIM}]{NC}  {label}")


def _pause() -> None:
    try:
        input(f"\n{CYAN}Enter — продолжить...{NC}")
    except EOFError:
        print()


# ══════════════════════════════════════════════════════════════════════════════
#  ГЕНЕРАТОР Таблиц (универсальный рендер JSON в рамке)
# ══════════════════════════════════════════════════════════════════════════════
def _flatten(obj: object, prefix: str = "", depth: int = 0,
             max_depth: int = 3) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        if depth >= max_depth:
            out.append((prefix or "…", json.dumps(obj)[:48]))
            return out
        for k, v in obj.items():
            kk = f"{prefix}.{k}" if prefix else str(k)
            out += _flatten(v, kk, depth + 1, max_depth)
    elif isinstance(obj, list):
        if depth >= max_depth:
            out.append((prefix, f"[{len(obj)} шт.]"))
            return out
        for i, v in enumerate(obj[:16]):
            kk = f"{prefix}[{i}]"
            out += _flatten(v, kk, depth + 1, max_depth)
        if len(obj) > 16:
            out.append((prefix, f"… ещё {len(obj) - 16}"))
    else:
        s = str(obj)
        out.append((prefix, s if len(s) <= 34 else s[:31] + "…"))
    return out


def _show_generic(title: str, path: str) -> None:
    import os as _os
    from chimera.modules.box_renderer import paginate
    _os.system("clear")
    rc, data = api_get(path)
    if rc == 2:
        _box_top(title)
        _box_row()
        _box_warn("REST API движка выключен ([server.api] enabled = false).")
        _box_info("Включить: меню Telemt → Panel включает API (порт 9091),")
        _box_info("или Эксперт-каталог → server.api → enabled = true.")
        _box_row()
        _box_bot()
        _pause()
        return
    if rc == 3:
        _box_top(title)
        _box_row()
        _box_err("Движок не отвечает или отдал ошибку.")
        _box_row()
        _box_bot()
        _pause()
        return
    rows = _flatten(data)
    if not rows:
        _box_top(title)
        _box_row()
        _box_info("Пусто.")
        _box_row()
        _box_bot()
        _pause()
        return
    per_page = 28
    page = 0
    while True:
        _os.system("clear")
        start, end, total_pages = paginate(len(rows), page, per_page)
        page = start // per_page
        _box_top(title)
        _box_row()
        for k, v in rows[start:end]:
            _box_row(f"  {DIM}{k[:40]:<40}{NC} {BOLD}{v}{NC}")
        rest = len(rows) - end
        if rest > 0:
            _box_row(f"  {DIM}… и ещё {rest} полей (страница "
                     f"{page + 1}/{total_pages}){NC}")
        _box_row()
        _box_bot()
        if page + 1 >= total_pages:
            _pause()
            return
        try:
            ans = input(f"{CYAN}Enter — страница {page + 2}/{total_pages} / "
                        f"Q — выход: {NC}").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if ans == "q":
            return
        page += 1


def _show_dcs() -> None:
    import os as _os
    _os.system("clear")
    rc, data = api_get("/v1/stats/dcs")
    _box_top("ДОСТУПНОСТЬ ДАТА-ЦЕНТРОВ TELEGRAM")
    _box_row()
    if rc == 2:
        _box_warn("REST API движка выключен.")
        _box_row(); _box_bot(); _pause(); return
    if rc == 3:
        _box_err("Данных нет: движок не отвечает или не отдал DC.")
        _box_row(); _box_bot(); _pause(); return
    rows = dcs_rows(data)
    if not rows:
        me_on = isinstance(data, dict) and data.get("middle_proxy_enabled") is True
        if me_on:
            _box_info("Middle proxy ещё поднимается — пул писателей инициализируется.")
            _box_info("После старта движка это занимает до минуты. Повторите проверку.")
        else:
            _box_info("Middle proxy выключен — движок ходит в Telegram напрямую.")
            _box_info("Писателей к DC в этом режиме нет, проверять нечего.")
        _box_row(); _box_bot(); _pause(); return
    _box_row(f"  {DIM}{'DC':<6} {'RTT':>7}  {'Писатели':>11}  {'Покрытие':>8}{NC}")
    _box_row(f"  {DIM}{'─' * 44}{NC}")
    for r in rows:
        if r["on_demand"]:
            _box_row(f"  💤    DC {r['dc']:<4} {'—':>7}  {'—':>11}  {'по треб.':>8}")
            continue
        mark = GREEN + "✅" if r["coverage_pct"] >= 80 else YELLOW + "⚠️"
        rtt = f"{(r['rtt_ms'] or 0):.0f} мс"
        _box_row(f"  {mark}{NC} DC {r['dc']:<4} {rtt:>7}  {r['alive']:>4} / {r['required']:<4}"
                 f" {r['coverage_pct']:>7}%")
    s = dcs_summary(rows)
    _box_row()
    note = f"в зачёт {s['covered']} из {s['required']}, живых всего {s['alive']}"
    v = dc_verdict(s, 80)
    if v == "ok":
        _box_row(f"  {GREEN}Общее покрытие: {s['coverage_pct']}%{NC}  {DIM}({note}){NC}")
    else:
        _box_row(f"  {YELLOW}Общее покрытие: {s['coverage_pct']}%{NC}  {DIM}({note}){NC}")
    _box_row()
    _box_bot()
    _pause()


# ══════════════════════════════════════════════════════════════════════════════
#  ПУБЛИЧНЫЙ API
# ══════════════════════════════════════════════════════════════════════════════
def runtime_status_line() -> str:
    """Строка для шапки mtproto_menu: вердикт по DC одним взглядом."""
    rc, data = api_get("/v1/stats/dcs")
    if rc == 2:
        return f"{DIM}API движка выключен{NC}"
    if rc == 3:
        return f"{YELLOW}движок не отвечает{NC}"
    rows = dcs_rows(data)
    if not rows:
        me_on = isinstance(data, dict) and data.get("middle_proxy_enabled") is True
        return f"{YELLOW}ME warmup{NC}" if me_on else f"{DIM}ME выключен (direct){NC}"
    s = dcs_summary(rows)
    v = dc_verdict(s, 80)
    if v == "ok":
        return f"{GREEN}DC {s['coverage_pct']}% ✔{NC}"
    if v == "down":
        return f"{RED}DC {s['coverage_pct']}% ✗{NC}"
    return f"{YELLOW}DC {s['coverage_pct']}% ⚠{NC}"


def runtime_menu() -> None:
    """Точка входа [R] из mtproto_menu: обзор runtime-API движка."""
    from chimera.modules.proto_common import ProtoCancelled, proto_ask
    _Cancelled = ProtoCancelled
    while True:
        import os as _os
        _os.system("clear")
        ac = api_config()
        api_str = (f"{GREEN}вкл{NC}  {ac['host']}:{ac['port']}"
                   if ac else f"{YELLOW}выключен{NC}")
        _box_top("RUNTIME  •  TELEMT")
        _box_row()
        _box_kv = lambda k, v: _box_row(f"  {DIM}{k:<16}{NC} {v}")
        _box_kv("REST API:", api_str)
        _box_kv("Вердикт DC:", runtime_status_line())
        _box_row()
        _box_info("Данные — живые ответы движка; панели здесь не нужно.")
        _box_row()
        _box_sep()
        _box_item("1", "📊  DC-таблица (писатели, RTT, покрытие)")
        _box_item("2", "🚪  Runtime gates")
        _box_item("3", "🔗  Connections summary")
        _box_item("4", "📈  Stats summary")
        _box_item("5", "🩺  /v1/status движка")
        _box_item("6", "🧠  Stats ME (Middle-End)")
        _box_item("0", "← Назад в меню Telemt")
        _box_bot(); print()
        try:
            ch = proto_ask(f"{CYAN}Выбор: {NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "0":
            return
        if ch == "1":
            _show_dcs()
        elif ch == "2":
            _show_generic("RUNTIME GATES", "/v1/runtime/gates")
        elif ch == "3":
            _show_generic("CONNECTIONS SUMMARY", "/v1/runtime/connections/summary")
        elif ch == "4":
            _show_generic("STATS SUMMARY", "/v1/stats/summary")
        elif ch == "5":
            _show_generic("STATUS ДВИЖКА", "/v1/status")
        elif ch == "6":
            _show_generic("STATS ME (MIDDLE-END)", "/v1/stats/me")
