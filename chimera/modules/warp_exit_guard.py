#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
chimera/modules/warp_exit_guard.py
───────────────────────────────────────────────────────────────────────────────
Exit-WARP Guard — автопилот туннеля «Exit за Cloudflare WARP» на Exit-нодах
(Настройки сети → G). Запрос владельца (23.12.2026, инцидент 2.26.х):
«нужно, чтобы при смерти туннеля ничего не умирало, а переходило в обычный
режим, и трафик продолжал бегать обычным путём. При восстановлении
работоспособности туннеля … самовосстанавливался режим exit за WARP».

ИНЦИДЕНТ-МОТИВАТОР (2.26.х / play2go, 23.12.2026, 07:22-09:36 UTC):
  Ребут ноды → wg-quick@wg-warp поднялся сам (enabled), PostUp поставил
  split-default 0.0.0.0/1 + 128.0.0.0/1 — но handshake до CF не состоялся
  (бут-гонка DNS оставила пир без endpoint — та же механика, что лечит
  chimera-wg-endpoint-dns-wait; либо хостинг резал UDP — DE-кейс fdcfc496).
  Итог: 2 ч 14 м «чёрной дыры» — входящие принимались (from-rule 30000),
  исходящие умирали в туннеле, dial-ошибки xray 10-17 тыс/час, DNS
  таймаутил. Хуже простого Off: нода ЖИВА, но слепа. Снял вручную.

ЧТО ДЕЛАЕТ МОДУЛЬ (автономный сторож, cron + один цикл = одно решение):
  • АРМИРОВАН (armed)    — FULL-сплиты стоят, хендшейк свежий: ничего не
                           делать, только считать (дёшево, раз в N мин).
  • ЧЁРНАЯ ДЫРА           — FULL стоит + сервис активен + хендшейк мёртв
                           N проверок подряд → FALLBACK: снять split-дефолты
                           v4+v6 (трафик мгновенно уходит через провайдера),
                           транзит AWG-каскада переключить wg-warp → WAN
                           (иначе каскад ноды умирал ВМЕСТЕ с фичей —
                           инцидент 18.12.2026 наоборот), таблицу 1000 и
                           rule 30000 НЕ трогаем (защита SSH жива и без
                           сплитов). Туннель остаётся поднятым — восстановление
                           детектится свежим хендшейком на живом интерфейсе.
  • ДЕГРАД (degraded)    — fallback сделан: трафик идёт напрямую, guard
                           ждёт оживания туннеля (хендшейк свежий M проверок
                           подряд → RESTORE: идемпотентные postup-сегменты
                           FULL v2 из warp_remote + commit-confirm верификация
                           trace warp=on; провал → мгновенный повторный
                           fallback). Ремайндер в TG каждые N мин (опция).
  • СТОП-РЕЖИМЫ           — fallback_action=stop/stop_disable: guard сам
                           останавливает сервис (чистый egress), восстановление
                           детектится SCOUT-пробой — временный интерфейс
                           wg-guard-probe из того же конфига (ключи те же,
                           Table=off, БЕЗ PostUp/PostDown, конфиг в
                           /etc/wireguard — AppArmor-профиль wg читает
                           ТОЛЬКО туда, инцидент 15-16.12.2026 «fopen:
                           Permission denied»).

БЕЗОПАСНОСТЬ (дизайн-инварианты, наследие warp/warp_remote):
  • Guard НИКОГДА не поднимает и не опускает WARP сам по своей инициативе —
    он управляет ТОЛЬКО маршрутизацией вокруг уже поднятого туннеля
    (сплиты/транзит) и останавливает сервис только в режиме stop* и только
    после подтверждённой чёрной дыры (N подряд мёртвых проверок + cooldown).
  • Пороги с гистерезисом: fail_threshold мёртвых → fallback,
    recover_threshold живых → restore, cooldown_sec между переходами —
    анти-флаппер (сеть мигает → guard не пилит маршруты туда-сюда).
  • Commit-confirm на restore: trace warp=on обязателен (если включён) —
    провал = мгновенный повторный fallback + событие verify_failed.
    «Ещё одна чёрная дыра» хуже, чем «подождал ещё цикл».
  • Основной default-маршрут не трогается ВООБЩЕ (нигде и никогда) —
    снятие сплитов = возврат к прямой маршрутизации провайдера.
  • Паролей/секретов guard не знает и не хранит; конфиг без секретов.
  • dry_run: полный цикл диагностики с логом действий БЕЗ выполнения.

КАСТОМИЗАЦИЯ (всё — в TUI «Настройки сети → G → 3», персист в
  /var/lib/xray-installer/warp-exit-guard.json, cron переустанавливается
  при смене интервала): интервал проверок, пороги мёртвого/свежего хендшейка,
  пороги fallback/restore, cooldown, действие при смерти (routes/stop/
  stop_disable), действие при восстановлении (full/full_restart),
  верификация trace после restore + URL, транзит AWG-каскада, dry-run,
  уведомления TG (fallback/restore/ремайндеры + тест), лимит журнала.

CLI (диагностика оператором):
  python3 warp_exit_guard.py --status     # статус-бокс + последние события
  python3 warp_exit_guard.py --check      # один цикл (то же, что cron)
  python3 warp_exit_guard.py --install    # cron + wrapper (+enable)
  python3 warp_exit_guard.py --uninstall  # снять cron (конфиг сохранён)
  python3 warp_exit_guard.py --enable | --disable
  python3 warp_exit_guard.py --selftest   # smoke чистых функций

TUI: Настройки сети → G — do_manage_warp_guard()
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

# ── Стандартная библиотека ───────────────────────────────────────────────────
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

# Standalone-запуск (python warp_exit_guard.py) — паттерн warp_exit_toggle:
# корень проекта в sys.path ДО локальных импортов.
if __name__ == "__main__":
    _project_root = Path(__file__).resolve().parent.parent.parent
    if str(_project_root) not in sys.path:
        sys.path.insert(0, str(_project_root))

# ── Локальные импорты (вывод в стиле проекта: рамки, боксы) ───────────────────
from chimera.modules.box_renderer import (
    _box_top, _box_row, _box_sep, _box_bottom,
    _box_item, _box_desc, _box_back, _box_kv, _box_wrap_msg,
    RED, GREEN, YELLOW, CYAN, BLUE, BOLD, DIM, WHITE, NC,
)


# =============================================================================
#  ЛЕНИВЫЕ ПРИВЯЗКИ (паттерн warp.py — никакого chimera._core на верхнем уровне)
# =============================================================================
def _core_module():
    import importlib
    return importlib.import_module("chimera._core")


def _warp_remote_module():
    """warp_remote.py — postup-сегменты FULL v2 + транзит AWG-каскада."""
    import importlib
    return importlib.import_module("chimera.modules.warp_remote")


def _tg_bot_module():
    """tg_bot.py — tg_send (конфиг telegram.json: token/chat_id/proxy)."""
    import importlib
    return importlib.import_module("chimera.modules.tg_bot")


def _info(msg: str) -> None:
    print(f"{CYAN}[INFO]{NC}  {msg}")


def _success(msg: str) -> None:
    print(f"{GREEN}[OK]{NC}    {msg}")


def _warn(msg: str) -> None:
    print(f"{YELLOW}[WARN]{NC}  {msg}")


# =============================================================================
#  КОНСТАНТЫ
# =============================================================================
# Свой файл состояния (02.01.2027): раньше был /var/lib/xray-installer/
# warp-guard.json — ТОТ ЖЕ путь, что и конфиг стража туннеля (warp_guard.py
# WARP_GUARD_CONFIG_FILE). Оба cron-стража на одной ноде читали/писали один
# файл РАЗНЫМИ схемами (плоский конфиг+runtime здесь; DEFAULT_CFG там):
# save_runtime() после каждого цикла перезатирал настройки стража туннеля,
# save_cfg() из его TUI — стираял состояние/события/пороги exit-гарда.
# Лок/крон/обёртки всегда были разные, тесты патчат пути в разные tmp —
# потому не ловилось. Совместимость со старыми установками: migrate_legacy_
# state_file() (вызов из run_check_cycle/install_guard) переносит старый
# файл ТОЛЬКО по exit-подписи; конфиг стража туннеля не трогается вовсе.
CONFIG_FILE         = Path("/var/lib/xray-installer/warp-exit-guard.json")
LEGACY_CONFIG_FILE  = Path("/var/lib/xray-installer/warp-guard.json")
# Крон стража туннеля (warp_guard.py) — для ко-экзистенс-заметки в install:
# после разъезда state-файлов оба стража легитимно сосуществуют (туннельный
# ротирует endpoint при деградации, exit-гард снимает сплиты при чёрной дыре).
TUNNEL_GUARD_CRON_FILE = Path("/etc/cron.d/chimera-warp-guard")
LOG_FILE     = Path("/var/log/warp-guard.log")
CRON_FILE    = Path("/etc/cron.d/warp-guard")
WRAPPER      = Path("/usr/local/bin/warp-guard-check.sh")
LOCK_FILE    = "/var/lock/chimera-warp-guard.lock"
WG_CONF      = Path("/etc/wireguard/wg-warp.conf")
PROBE_CONF   = Path("/etc/wireguard/wg-guard-probe.conf")   # AppArmor: wg читает ТОЛЬКО /etc/wireguard/**
PROBE_IFACE  = "wg-guard-probe"
WG_SERVICE   = "wg-quick@wg-warp"
AWG_WARP_SERVICE = "chimera-warp-awg"      # WARP-over-AmneziaWG (warp.py)
EVENTS_LIMIT_DEFAULT = 100

# Состояния сторожа
ST_ARMED    = "armed"      # FULL стоит, туннель жив — штатный режим
ST_DEGRADED = "degraded"   # guard снял сплиты, трафик напрямую, ждём туннель
ST_IDLE     = "idle"       # не при делах (WARP выключен/не FULL/не установлен)

# Действия цикла
ACT_NONE     = "none"
ACT_FALLBACK = "fallback"
ACT_RESTORE  = "restore"
ACT_REMIND   = "remind"

# ── Дефолты конфига (все переопределяются в TUI → 3) ─────────────────────────
DEFAULT_CONFIG: dict = {
    # мастер-выключатель: False → cron-цикл выходит сразу (cron остаётся,
    # чтобы включение из TUI поднимало сторож без переустановки)
    "enabled": False,
    # частота cron-проверок (мин); смена → переустановка cron-файла
    "check_interval_min": 2,
    # хендшейк старше → туннель считается мёртвым (сплиты при этом стоят
    # = чёрная дыра; 180 с = HS_DEAD_SEC warp_exit_toggle + запас)
    "handshake_dead_sec": 180,
    # хендшейк свежее → туннель считается живым для восстановления
    "handshake_fresh_sec": 150,
    # N подряд мёртвых проверок → fallback (2 × 2 мин = реакция ~4 мин)
    "fail_threshold": 2,
    # M подряд живых проверок → restore (анти-мигание: вспышка UDP ≠ канал)
    "recover_threshold": 2,
    # минимальная пауза между ЛЮБЫМИ переходами состояний (анти-флаппер)
    "cooldown_sec": 300,
    # что делать при подтверждённой смерти туннеля:
    #   "routes"       — снять сплиты+транзит, туннель оставить поднятым
    #                    (восстановление = свежий хендшейк, мгновенный детект);
    #   "stop"         — + systemctl stop (чистый egress; восстановление —
    #                    scout-пробой wg-guard-probe);
    #   "stop_disable" — + systemctl disable (не вернётся после ребута ноды;
    #                    для консервативных нод, где оператор хочет ручной пуск)
    "fallback_action": "routes",
    # как восстанавливать:
    #   "full"         — идемпотентные postup-сегменты FULL v2 (без рестарта,
    #                    живые UDP-сессии не рвутся);
    #   "full_restart" — systemctl restart (PostUp применит всё сам; надёжно
    #                    на конфигах без персистентности, но рвёт туннель)
    "restore_action": "full",
    # commit-confirm на restore: trace warp=on обязателен, провал →
    # мгновенный повторный fallback (событие verify_failed)
    "verify_after_restore": True,
    "verify_timeout_sec": 25,
    # дополнительная проба egress (curl trace) — используется в верификации
    # restore; 1.1.1.1-first без DNS-зависимости (прод-паттерн warp_remote)
    "trace_url": "https://1.1.1.1/cdn-cgi/trace",
    # управлять транзитом AWG-каскада при переходах (переключение
    # wg-warp ↔ WAN: без этого fallback ронял бы каскад ноды целиком —
    # зеркальный инцидент 18.12.2026)
    "awg_transit": True,
    # ожидание handshake scout-пробы (сек; ≥ 2×REKEY-ретрансмит 5 с —
    # паттерн ENDPOINT_HANDSHAKE_WAIT_SEC warp.py)
    "scout_wait_sec": 12,
    # уведомления TG (через tg_bot.tg_send — telegram.json ноды)
    "notify_fallback": True,
    "notify_restore": True,
    "notify_reminder_min": 0,       # 0 = выкл; N = ремайндер каждые N мин в degraded
    # полный цикл диагностики с логом «что бы сделал» — без действий
    "dry_run": False,
    # сколько событий хранить в журнале (runtime.events)
    "history_limit": EVENTS_LIMIT_DEFAULT,
}

FALLBACK_ACTIONS = ("routes", "stop", "stop_disable")
RESTORE_ACTIONS = ("full", "full_restart")

# ── Дефолты runtime (живое состояние цикла; персистится рядом с конфигом) ────
DEFAULT_RUNTIME: dict = {
    "state": ST_IDLE,
    "fail_count": 0,
    "recover_count": 0,
    "last_check_ts": 0,
    "last_transition_ts": 0,
    "last_fallback_ts": 0,
    "last_restore_ts": 0,
    "last_handshake_age": None,
    "last_facts": {},
    "fallback_stopped": False,      # guard сам остановил сервис (stop/stop_disable)
    "fallback_disabled": False,     # guard сам сделал disable (stop_disable)
    "last_notify_ts": 0,
    "events": [],
}


# =============================================================================
#  ЧИСТЫЕ ФУНКЦИИ (тестируемые без файловой системы / сети / TUI)
# =============================================================================
def sanitize_config(cfg: dict) -> dict:
    """Валидация+кламп конфига: неизвестные ключи игнорируются, значения
    приводятся к допустимым диапазонам (TUI-редактор и ручная правка JSON
    не должны ронять цикл). Возвращает НОВЫЙ dict (дефолты ⊕ cfg)."""
    out = dict(DEFAULT_CONFIG)
    for k, v in (cfg or {}).items():
        if k not in out:
            continue
        cur = out[k]
        if isinstance(cur, bool):
            out[k] = bool(v)
        elif isinstance(cur, int) and not isinstance(cur, bool):
            try:
                out[k] = int(v)
            except (TypeError, ValueError):
                pass
        else:
            out[k] = str(v)
    # ── диапазоны (осознанные границы: см. докстринги DEFAULT_CONFIG) ──
    out["check_interval_min"]  = max(1, min(60, out["check_interval_min"]))
    out["handshake_dead_sec"]  = max(60, min(3600, out["handshake_dead_sec"]))
    out["handshake_fresh_sec"] = max(30, min(out["handshake_dead_sec"],
                                             out["handshake_fresh_sec"]))
    out["fail_threshold"]    = max(1, min(10, out["fail_threshold"]))
    out["recover_threshold"] = max(1, min(10, out["recover_threshold"]))
    out["cooldown_sec"]      = max(0, min(86400, out["cooldown_sec"]))
    out["verify_timeout_sec"] = max(5, min(120, out["verify_timeout_sec"]))
    out["scout_wait_sec"]     = max(5, min(60, out["scout_wait_sec"]))
    out["notify_reminder_min"] = max(0, min(1440, out["notify_reminder_min"]))
    out["history_limit"]      = max(10, min(1000, out["history_limit"]))
    if out["fallback_action"] not in FALLBACK_ACTIONS:
        out["fallback_action"] = "routes"
    if out["restore_action"] not in RESTORE_ACTIONS:
        out["restore_action"] = "full"
    out["trace_url"] = (out["trace_url"] or DEFAULT_CONFIG["trace_url"]).strip()
    return out


def sanitize_runtime(rt: dict) -> dict:
    """Дефолты runtime поверх сохранённого (битый/частичный JSON после
    ручной правки не должен валить цикл). Строгая типизация каждого поля:
    state — только известные значения; счётчики/таймстампы — int;
    last_handshake_age — int|None; флаги — bool; last_facts — dict;
    events — list[dict] (мусор выбрасывается)."""
    out = dict(DEFAULT_RUNTIME)
    src = rt or {}
    if src.get("state") in (ST_ARMED, ST_DEGRADED, ST_IDLE):
        out["state"] = src["state"]
    for k in ("fail_count", "recover_count", "last_check_ts",
              "last_transition_ts", "last_fallback_ts", "last_restore_ts",
              "last_notify_ts"):
        try:
            out[k] = int(src.get(k) or 0)
        except (TypeError, ValueError):
            pass
    hsa = src.get("last_handshake_age")
    if hsa is None:
        out["last_handshake_age"] = None
    else:
        try:
            out["last_handshake_age"] = int(hsa)
        except (TypeError, ValueError):
            out["last_handshake_age"] = None
    out["fallback_stopped"] = bool(src.get("fallback_stopped", False))
    out["fallback_disabled"] = bool(src.get("fallback_disabled", False))
    lf = src.get("last_facts")
    out["last_facts"] = lf if isinstance(lf, dict) else {}
    ev = src.get("events")
    out["events"] = ([e for e in ev if isinstance(e, dict)]
                     if isinstance(ev, list) else [])
    return out


def decide_cycle(facts: dict, runtime: dict, cfg: dict, now: int,
                 scout_alive: Optional[bool] = None) -> tuple:
    """МОЗГ сторожа: один цикл = одно решение (чистая функция).

    facts — объективная реальность ноды (collect_local_facts):
      conf(bool) svc(0/1/2) full(bool) full6(bool) routes(int)
      awgc(bool) rule(bool) hs(int, сек; 999999 = хендшейка нет)
    runtime — живое состояние (счётчики/таймстампы/state).
    scout_alive — результат scout-пробы (bool | None): передаётся ТОЛЬКО
      для состояния degraded+fallback_stopped (сервис остановлен самим
      guard'ом, хендшейк основного интерфейса не существует).

    Возвращает (action, reason, runtime_new):
      action ∈ {ACT_NONE, ACT_FALLBACK, ACT_RESTORE, ACT_REMIND}.

    Инварианты:
      • fallback возможен ТОЛЬКО при живом полном наборе: конфиг есть +
        сервис активен + FULL-сплиты стоят + хендшейк мёртв N раз подряд
        (это и есть сигнатура чёрной дыры; во всех остальных состояниях
        снимать нечего — guard не вмешивается);
      • restore возможен ТОЛЬКО из degraded (сплиты снимал guard —
        только он их и возвращает; чужой FULL = resync в armed);
      • все переходы уважают cooldown_sec (анти-флаппер);
      • сервис остановлен ИЗВНЕ (юзером) → idle без действий: ручные
        решения оператора всегда приоритетнее автопилота.
    """
    rt = sanitize_runtime(runtime)
    st = rt["state"]
    dead_sec  = cfg["handshake_dead_sec"]
    fresh_sec = cfg["handshake_fresh_sec"]
    cooldown_ok = (now - rt["last_transition_ts"]) >= cfg["cooldown_sec"]

    def _resync(new_state: str, reason: str) -> tuple:
        rt["state"] = new_state
        rt["fail_count"] = 0
        rt["recover_count"] = 0
        if new_state == ST_DEGRADED:
            rt["last_transition_ts"] = now
        return (ACT_NONE, reason, rt)

    # ── WARP не установлен: сторожу нечего сторожить ──────────────────────
    if not facts.get("conf"):
        if st != ST_IDLE:
            return _resync(ST_IDLE, "not_installed")
        return (ACT_NONE, "not_installed", rt)

    # ── Сервис остановлен ─────────────────────────────────────────────────
    if not facts.get("svc"):
        if st == ST_DEGRADED and rt.get("fallback_stopped"):
            # Остановил САМ guard (fallback_action=stop/stop_disable):
            # восстановление детектим scout-пробой — живой handshake
            # временного интерфейса = UDP-путь до CF ожил.
            if scout_alive is True:
                rt["recover_count"] += 1
                if (rt["recover_count"] >= cfg["recover_threshold"]
                        and cooldown_ok):
                    return (ACT_RESTORE, "scout_handshake_alive", rt)
                return (ACT_NONE, f"scout_alive_x{rt['recover_count']}", rt)
            rt["recover_count"] = 0
            if scout_alive is None:
                return (ACT_NONE, "scout_unavailable", rt)
            return _remind_or_none(rt, cfg, now, "scout_dead")
        # Остановлен ИЗВНЕ (юзером/установкой) — не наше дело.
        if st != ST_IDLE:
            return _resync(ST_IDLE, "service_inactive")
        return (ACT_NONE, "service_inactive", rt)

    # ── Сервис активен ────────────────────────────────────────────────────
    if facts.get("full"):
        # FULL-сплиты стоят + хендшейк МЁРТВ (старше dead_sec) — сигнатура
        # чёрной дыры: пакеты уходят в туннель и погибают.
        if facts["hs"] > dead_sec:
            if st == ST_DEGRADED:
                # FULL вернулся БЕЗ нас (оператор переустановил/reenable):
                # признаём реальность, считаем себя в строю.
                return _resync(ST_ARMED, "external_full_detected")
            rt["fail_count"] += 1
            if (rt["fail_count"] >= cfg["fail_threshold"] and cooldown_ok):
                return (ACT_FALLBACK,
                        f"blackhole: hs={facts['hs']}s x{rt['fail_count']}", rt)
            return (ACT_NONE, f"dead_x{rt['fail_count']}", rt)
        # FULL стоит, туннель жив
        rt["fail_count"] = 0
        if st == ST_DEGRADED:
            return _resync(ST_ARMED, "external_full_healthy")
        if st == ST_IDLE:
            return _resync(ST_ARMED, "sync_armed")
        return (ACT_NONE, "armed_healthy", rt)

    # FULL-сплитов нет
    if st == ST_DEGRADED:
        # Наш fallback-режим: туннель поднят (или guard его не останавливал),
        # ждём свежего хендшейка — потом вернём сплиты.
        if facts["hs"] <= fresh_sec:
            rt["recover_count"] += 1
            if (rt["recover_count"] >= cfg["recover_threshold"]
                    and cooldown_ok):
                return (ACT_RESTORE, "handshake_recovered", rt)
            return (ACT_NONE, f"recover_x{rt['recover_count']}", rt)
        rt["recover_count"] = 0
        return _remind_or_none(rt, cfg, now, "still_degraded")

    if st != ST_IDLE:
        return _resync(ST_IDLE, "no_full")
    return (ACT_NONE, "idle", rt)


def _remind_or_none(rt: dict, cfg: dict, now: int, reason: str) -> tuple:
    """Ремайндер о деграде: раз в notify_reminder_min (0 = выкл).
    Гейт enabled НЕ здесь: цикл-раннер сам выходит при выключенном
    guard ДО решения (decide_cycle вообще не знает про enabled —
    чистая функция состояний)."""
    if (cfg.get("notify_reminder_min", 0) > 0
            and now - rt.get("last_notify_ts", 0)
                >= cfg["notify_reminder_min"] * 60):
        return (ACT_REMIND, reason, rt)
    return (ACT_NONE, reason, rt)


def local_facts_cmd() -> str:
    """ОДНА команда → все факты о WARP на этой ноде (маркеры WGF_*).
    Паттерн WEX_* (warp_exit_toggle): один roundtrip, парсинг по маркерам,
    systemctl-шум в stdout игнорируется парсером.

    WGF_SVC: 0 = остановлен, 1 = wg-quick@wg-warp, 2 = chimera-warp-awg
    (WARP-over-AmneziaWG — транспорт-aware, как warp._warp_service_name).
    WGF_HS считается wg, при пустоте — awg (транспорт прозрачен для
    latest-handshakes, канон warp._wg_latest_handshake)."""
    return (
        "if [ -f /etc/wireguard/wg-warp.conf ]; then echo WGF_CONF=1; "
        "else echo WGF_CONF=0; fi; "
        "SVC=0; if systemctl is-active --quiet " + AWG_WARP_SERVICE +
        " 2>/dev/null; then SVC=2; "
        "elif systemctl is-active --quiet " + WG_SERVICE + " 2>/dev/null; "
        "then SVC=1; fi; echo WGF_SVC=$SVC; "
        "if [ -n \"$(ip route show 0.0.0.0/1 dev wg-warp 2>/dev/null)\" ] && "
        "[ -n \"$(ip route show 128.0.0.0/1 dev wg-warp 2>/dev/null)\" ]; "
        "then echo WGF_FULL=1; else echo WGF_FULL=0; fi; "
        "if [ -n \"$(ip -6 route show ::/1 dev wg-warp 2>/dev/null)\" ] && "
        "[ -n \"$(ip -6 route show 8000::/1 dev wg-warp 2>/dev/null)\" ]; "
        "then echo WGF_FULL6=1; else echo WGF_FULL6=0; fi; "
        "echo WGF_ROUTES=$(ip route show 2>/dev/null | grep -c wg-warp); "
        "if ip link show awg0 >/dev/null 2>&1; then echo WGF_AWGC=1; "
        "else echo WGF_AWGC=0; fi; "
        "if ip rule show 2>/dev/null | grep -q 'pref 30000'; "
        "then echo WGF_RULE=1; else echo WGF_RULE=0; fi; "
        "H=$(wg show wg-warp latest-handshakes 2>/dev/null | "
        "awk '{print $2}'); "
        "[ -n \"$H\" ] || H=$(awg show wg-warp latest-handshakes "
        "2>/dev/null | awk '{print $2}'); "
        "NOW=$(date +%s); "
        "if [ -n \"$H\" ] && [ \"$H\" -gt 0 ] 2>/dev/null; "
        "then echo WGF_HS=$((NOW-H)); else echo WGF_HS=999999; fi"
    )


def parse_local_facts(out: str) -> dict:
    """Парсер вывода local_facts_cmd(): маркеры WGF_KEY=value → факты.
    Неизвестные строки игнорируются (systemctl и пр. пишут в stdout)."""
    vals = {"WGF_CONF": 0, "WGF_SVC": 0, "WGF_FULL": 0, "WGF_FULL6": 0,
            "WGF_ROUTES": 0, "WGF_AWGC": 0, "WGF_RULE": 0, "WGF_HS": 999999}
    for line in (out or "").splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        if key in vals:
            try:
                vals[key] = int(val.strip())
            except ValueError:
                pass
    return {
        "conf":  bool(vals["WGF_CONF"]),
        "svc":   vals["WGF_SVC"],            # 0/1/2
        "full":  bool(vals["WGF_FULL"]),
        "full6": bool(vals["WGF_FULL6"]),
        "routes": vals["WGF_ROUTES"],
        "awgc":  bool(vals["WGF_AWGC"]),
        "rule":  bool(vals["WGF_RULE"]),
        "hs":    vals["WGF_HS"],
    }


def fallback_cmd(v4nets=None, v6nets=None) -> str:
    """Снятие FULL-сплитов + возврат транзита AWG-каскада на WAN.

    ЧТО УДАЛЯЕТ: split-default v4 (0.0.0.0/1 + 128.0.0.0/1) и v6
    (::/1 + 8000::/1) — мгновенный возврат egress к провайдеру.
    ЧТО НЕ ТРОГАЕТ (осознанно): таблица 1000 и rule 30000 — защита
    ответов SSH/каскада жива и без сплитов (from-rule → table 1000 →
    default через физический шлюз; хост-маршруты эндпоинтов CF тоже
    остаются — они нужны живому туннелю и безвредны мёртвому).

    Транзит AWG-каскада: точные cleanup-сегменты warp_remote (по живым
    подсетям awg0) + генерическая зачистка по паттерну wg-warp
    (iptables-save: правила старых установок с другими подсетями) +
    переключение на WAN (transit_wan_cmd) — БЕЗ этого каскад ноды умирал
    бы вместе с фичей (зеркальный инцидент 18.12.2026: транзит был
    привязан к одному egress-интерфейсу)."""
    segs = [
        "ip route del 0.0.0.0/1 dev wg-warp 2>/dev/null || true",
        "ip route del 128.0.0.0/1 dev wg-warp 2>/dev/null || true",
        "ip -6 route del ::/1 dev wg-warp 2>/dev/null || true",
        "ip -6 route del 8000::/1 dev wg-warp 2>/dev/null || true",
    ]
    try:
        segs.extend(_warp_remote_module().awg_cascade_transit_cleanup_segments(
            v4nets, v6nets))
    except Exception:
        pass  # старая установка без модуля — генерическая зачистка ниже
    # генерическая зачистка: любые FORWARD/POSTROUTING-правила с wg-warp
    # (iptables-save → sed -A→-D; word-splitting безопасен: в правилах
    # этого класса нет пробельных токенов)
    segs.append(
        "iptables-save 2>/dev/null | grep -E '^-A FORWARD .*wg-warp' | "
        "sed 's/^-A/-D/' | while IFS= read -r r; do "
        "iptables $r 2>/dev/null || true; done")
    segs.append(
        "iptables-save 2>/dev/null | grep -E '^-A POSTROUTING .*wg-warp' | "
        "sed 's/^-A/-D/' | while IFS= read -r r; do "
        "iptables -t nat $r 2>/dev/null || true; done")
    segs.append(
        "ip6tables-save 2>/dev/null | grep -E '^-A (FORWARD|POSTROUTING) "
        ".*wg-warp' | sed 's/^-A/-D/' | while IFS= read -r r; do "
        "case \"$r\" in FORWARD*) ip6tables $r 2>/dev/null || true;; "
        "*) ip6tables -t nat $r 2>/dev/null || true;; esac; done")
    return "; ".join(segs)


def transit_wan_cmd(v4nets=None, v6nets=None, wan_iface: str = "",
                    v6wan_iface: str = "") -> str:
    """Транзит AWG-каскада через ФИЗИЧЕСКИЙ WAN (после снятия сплитов):
    зеркально awg_cascade_transit_segments, но -o wg-warp → -o <WAN>.
    Вставка -I FORWARD 1/2 — до ufw-цепочек (паттерн warp_remote).
    WAN-правила НЕ удаляются при restore (дизъюнктны по -o: пока сплиты
    стоят, матчится только wg-warp-ветка; после следующего fallback
    WAN-ветка снова жива мгновенно — без окна чёрной дыры каскада)."""
    ifc = wan_iface or "ens3"
    v6if = v6wan_iface or ifc
    segs = []
    v4 = [n for n in (v4nets or []) if n]
    v6 = [n for n in (v6nets or []) if n]
    if v4:
        segs.append(
            "iptables -C FORWARD -i awg0 -o " + ifc + " -j ACCEPT "
            "2>/dev/null || iptables -I FORWARD 1 -i awg0 -o " + ifc +
            " -j ACCEPT || true")
        segs.append(
            "iptables -C FORWARD -i " + ifc + " -o awg0 -m conntrack "
            "--ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || "
            "iptables -I FORWARD 2 -i " + ifc + " -o awg0 -m conntrack "
            "--ctstate RELATED,ESTABLISHED -j ACCEPT || true")
        for net in v4:
            segs.append(
                "iptables -t nat -C POSTROUTING -s " + net + " -o " + ifc +
                " -j MASQUERADE 2>/dev/null || iptables -t nat -A "
                "POSTROUTING -s " + net + " -o " + ifc +
                " -j MASQUERADE || true")
    if v6 and v6wan_iface:
        segs.append(
            "ip6tables -C FORWARD -i awg0 -o " + v6if + " -j ACCEPT "
            "2>/dev/null || ip6tables -I FORWARD 1 -i awg0 -o " + v6if +
            " -j ACCEPT || true")
        segs.append(
            "ip6tables -C FORWARD -i " + v6if + " -o awg0 -m conntrack "
            "--ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || "
            "ip6tables -I FORWARD 2 -i " + v6if + " -o awg0 -m conntrack "
            "--ctstate RELATED,ESTABLISHED -j ACCEPT || true")
        for net in v6:
            segs.append(
                "ip6tables -t nat -C POSTROUTING -s " + net + " -o " + v6if +
                " -j MASQUERADE 2>/dev/null || ip6tables -t nat -A "
                "POSTROUTING -s " + net + " -o " + v6if +
                " -j MASQUERADE || true")
    return "; ".join(segs)


def scout_conf_cmd() -> str:
    """Сборка scout-конфига из прод-конфига (для fallback_action=stop):
    те же ключи/пир/эндпоинт, НО Table=off (иначе AllowedIPs 0.0.0.0/0
    утащил бы дефолт!) и БЕЗ PostUp/PostDown (никаких маршрутных
    побочных эффектов). Файл — в /etc/wireguard: AppArmor-профиль wg
    (Ubuntu ≥ 26.04) разрешает читать ТОЛЬКО туда (инцидент 15-16.12
    2026, ensure_wg_apparmor_tmp_keys)."""
    return (
        f"grep -vE '^(PostUp|PostDown)' {WG_CONF} > {PROBE_CONF} 2>/dev/null && "
        f"grep -q '^Table' {PROBE_CONF} || "
        f"sed -i '/^\\[Interface\\]$/a Table = off' {PROBE_CONF}; "
        f"wg-quick strip {PROBE_IFACE} >/dev/null 2>&1 && echo WGP_CONF_OK"
    )


def scout_probe_cmd(wait_sec: int) -> str:
    """Scout-проба живости UDP-пути до CF при остановленном сервисе:
    wg-quick up временного интерфейса → ждём handshake → teardown + rm.
    Возвращает WGP_HS=<возраст сек|999999>. Идемпотентен: мусор от
    прошлой пробы (интерфейс/конфиг) вычищается до старта."""
    return (
        f"ip link del {PROBE_IFACE} 2>/dev/null; rm -f {PROBE_CONF}; "
        f"{scout_conf_cmd()}; "
        f"wg-quick up {PROBE_IFACE} >/dev/null 2>&1; "
        f"sleep {max(5, int(wait_sec))}; "
        f"H=$(wg show {PROBE_IFACE} latest-handshakes 2>/dev/null | "
        "awk '{print $2}'); "
        f"wg-quick down {PROBE_IFACE} >/dev/null 2>&1; "
        f"ip link del {PROBE_IFACE} 2>/dev/null; rm -f {PROBE_CONF}; "
        "NOW=$(date +%s); "
        "if [ -n \"$H\" ] && [ \"$H\" -gt 0 ] 2>/dev/null; "
        "then echo WGP_HS=$((NOW-H)); else echo WGP_HS=999999; fi"
    )


def parse_scout_probe(out: str) -> Optional[bool]:
    """Вердикт scout-пробы: True (handshake свежий — путь жив),
    False (мёртв), None (проба не удалась — честное «не знаю»)."""
    for line in (out or "").splitlines():
        line = line.strip()
        if line.startswith("WGP_HS="):
            try:
                age = int(line.split("=", 1)[1])
            except ValueError:
                return None
            return age <= 60
    return None


def awg_subnets_cmd() -> str:
    """Живые подсети AWG-каскада с awg0 (локальный аналог
    awg_cascade_probe_cmd warp_remote): WGS_V4=|WGS_V6= с '|'-разделителем
    (подсетей может быть несколько). 172.16/12 — chimera-диапазон v4,
    fd66::/8 — ULA AWG."""
    return (
        "V4=$(ip -4 route show dev awg0 2>/dev/null | "
        "awk '$1 ~ /^172[.]16[.]/ {printf \"%s|\", $1}' | sed 's/|$//'); "
        "V6=$(ip -6 route show dev awg0 2>/dev/null | "
        "awk '$1 ~ /^fd66:/ {printf \"%s|\", $1}' | sed 's/|$//'); "
        "echo WGS_V4=$V4; echo WGS_V6=$V6"
    )


def parse_awg_subnets(out: str) -> tuple:
    """(v4nets, v6nets) из вывода awg_subnets_cmd()."""
    v4: list = []
    v6: list = []
    for line in (out or "").splitlines():
        line = line.strip()
        if line.startswith("WGS_V4=") and line != "WGS_V4=":
            v4 = [s for s in line.split("=", 1)[1].split("|") if s]
        elif line.startswith("WGS_V6=") and line != "WGS_V6=":
            v6 = [s for s in line.split("=", 1)[1].split("|") if s]
    return (v4, v6)


def wan_route_cmd() -> str:
    """Факты физического тракта: WGR_GW/WGR_IF (v4 default), WGR_V6
    (глобальный v6 адрес ноды), WGR_V6GW/WGR_V6IF (v6 default — v6-транзит
    каскада при fallback имеет смысл только при живом v6-WAN)."""
    return (
        "D=$(ip route show default 2>/dev/null | head -1); "
        "echo WGR_GW=$(echo \"$D\" | awk '{for(i=1;i<=NF;i++) "
        "if($i==\"via\") print $(i+1)}'); "
        "echo WGR_IF=$(echo \"$D\" | awk '{for(i=1;i<=NF;i++) "
        "if($i==\"dev\") print $(i+1)}'); "
        "echo WGR_V6=$(ip -6 addr show scope global 2>/dev/null | "
        "grep -oE 'inet6 [0-9a-f:]+' | awk '{print $2}' | "
        "grep -v '^fd66' | head -1); "
        "D6=$(ip -6 route show default 2>/dev/null | head -1); "
        "echo WGR_V6GW=$(echo \"$D6\" | awk '{for(i=1;i<=NF;i++) "
        "if($i==\"via\") print $(i+1)}'); "
        "echo WGR_V6IF=$(echo \"$D6\" | awk '{for(i=1;i<=NF;i++) "
        "if($i==\"dev\") print $(i+1)}')"
    )


def parse_wan_route(out: str) -> dict:
    """{'gw','iface','v6','v6gw','v6iface'} из wan_route_cmd()."""
    vals = {"WGR_GW": "", "WGR_IF": "", "WGR_V6": "",
            "WGR_V6GW": "", "WGR_V6IF": ""}
    for line in (out or "").splitlines():
        line = line.strip()
        if "=" in line:
            k, _, v = line.partition("=")
            if k in vals:
                vals[k] = v.strip()
    return {"gw": vals["WGR_GW"] or None,
            "iface": vals["WGR_IF"] or None,
            "v6": vals["WGR_V6"] or None,
            "v6gw": vals["WGR_V6GW"] or None,
            "v6iface": vals["WGR_V6IF"] or None}


def restore_cmd(gw=None, iface: str = "", node_ip: str = "",
                v6: str = "", v6gw: str = "",
                v4nets=None, v6nets=None) -> str:
    """Возврат FULL после оживания туннеля: ИДЕМПОТЕНТНЫЕ postup-сегменты
    FULL v2 из warp_remote (host-маршруты эндпоинтов CF → table 1000 →
    rules 30000 → транзит каскада → сплиты; «|| true» на каждом —
    двойное применение с персистентностью безопасно). Возвращает сплиты
    БЕЗ рестарта сервиса — живые UDP-сессии туннеля не рвутся."""
    postup = _warp_remote_module().postup_cmd(
        None, gw, iface, node_ip, v6=v6, v6gw=v6gw,
        awg_v4nets=v4nets, awg_v6nets=v6nets)
    return postup


def node_ip_cmd(iface: str = "") -> str:
    """Свой IPv4 (для from-rule 30000 при restore): из существующего rule
    (канон) → иначе первый глобальный адрес на WAN-интерфейсе."""
    dev = f" dev {iface}" if iface else ""
    return (
        "IP=$(ip rule show 2>/dev/null | grep 'pref 30000' | "
        "grep -oE 'from [0-9.]+' | awk '{print $2}' | head -1); "
        f"[ -n \"$IP\" ] || IP=$(ip -4 addr show{dev} 2>/dev/null | "
        "grep -oE 'inet [0-9.]+' | awk '{print $2}' | "
        "grep -v '^127\\.' | grep -v '^172\\.1[6-9]\\.' | "
        "grep -v '^172\\.2[0-9]\\.' | grep -v '^172\\.3[01]\\.' | "
        "grep -v '^10\\.' | grep -v '^192\\.168\\.' | head -1); "
        "echo WGN_IP=$IP"
    )


def parse_node_ip(out: str) -> str:
    for line in (out or "").splitlines():
        line = line.strip()
        if line.startswith("WGN_IP=") and line != "WGN_IP=":
            return line.split("=", 1)[1].strip()
    return ""


def cron_expr(interval_min: int) -> str:
    """cron-выражение интервала (минуты, 1-60): */N либо сдвинутое с :00
    (багрепорт 16.12.2026 — самоколлизии cron-задач на :00; паттерн
    bandwidth_monitor: разнос минут)."""
    n = max(1, min(60, int(interval_min)))
    if n in (60,):
        return "3 * * * *"
    if 60 % n == 0 and n < 60:
        start = 1 if n == 1 else (2 if n <= 30 else 3)
        return f"{start}-59/{n}"
    return f"*/{n}"


def append_event(runtime: dict, event: str, detail: str = "",
                 now: Optional[int] = None, limit: int = 100) -> dict:
    """Журнал событий (в runtime.events, свежие сверху, лимит)."""
    ev = {"ts": int(now if now is not None else time.time()),
          "event": event, "detail": detail or ""}
    events = [e for e in (runtime.get("events") or []) if isinstance(e, dict)]
    events.insert(0, ev)
    runtime["events"] = events[:max(10, int(limit))]
    return runtime


def state_label(state: str) -> tuple:
    """(метка, цвет) состояния для TUI/статус-панели."""
    return {
        ST_ARMED:    ("Armed — FULL активен, автопилот на страже", GREEN),
        ST_DEGRADED: ("Degraded — direct-fallback, ждём туннель", YELLOW),
        ST_IDLE:     ("Idle — вне FULL (ручной режим/выключено)", DIM),
    }.get(state, ("?", YELLOW))


# =============================================================================
#  ПЕРСИСТ КОНФИГА (config + runtime в одном JSON, атомарно, паттерн warp.py)
# =============================================================================
def load_raw() -> dict:
    """Сырой JSON файла (config ⊕ runtime на верхнем уровне)."""
    try:
        if CONFIG_FILE.exists():
            return json.loads(CONFIG_FILE.read_text())
    except Exception:
        pass
    return {}


# ── Миграция со старого пути (warp-guard.json → warp-exit-guard.json) ────────
# Подписи схем: пересечение DEFAULT_CONFIG стража туннеля (warp_guard.py) и
# конфига exit-гарда — только булевы enabled/dry_run (разные по смыслу, но
# безвредные при санитизации), остальные ключи дизъюнктны.
LEGACY_EXIT_KEYS = (          # подпись ЭТОГО модуля (плоский config+runtime)
    "check_interval_min", "fail_threshold", "fallback_action",
    "restore_action", "handshake_dead_sec", "recover_threshold",
)
LEGACY_TUNNEL_KEYS = (        # подпись стража туннеля (warp_guard.DEFAULT_CFG)
    "auto_heal", "probe_ip", "flap_handshake_age", "window_minutes",
    "fail_ticks", "max_rebuilds_per_hour",
)


def migrate_legacy_state_file() -> str:
    """One-shot перенос состояния со старого пути warp-guard.json (до
    разъезда файлов 02.01.2027). Идемпотентен: срабатывает только когда
    нового файла НЕТ, а старый есть и опознан как exit-guard (подпись
    его схемы). Конфиг стража туннеля (своя подпись) не трогается ВООБЩЕ;
    смешанный файл (крайне маловероятный живой кейс двух стражей на
    старом коде) — из него ЗАБИРАЮТСЯ только exit-ключи, файл остаётся
    стражу туннеля. Возвращает человекочитаемый вердикт для лога."""
    try:
        if CONFIG_FILE.exists():
            return "skip: новый файл уже есть"
        if not LEGACY_CONFIG_FILE.exists():
            return "skip: legacy-файла нет"
        try:
            raw = json.loads(LEGACY_CONFIG_FILE.read_text())
        except Exception as e:
            return f"skip: legacy нечитаем ({e}) — оставлен на месте"
        if not isinstance(raw, dict):
            return "skip: legacy не dict — оставлен на месте"
        has_exit = any(k in raw for k in LEGACY_EXIT_KEYS)
        has_tunnel = any(k in raw for k in LEGACY_TUNNEL_KEYS)
        if not has_exit:
            # конфиг стража туннеля (или чужой файл) — НЕ НАШИ данные
            return "skip: legacy без exit-подписи (конфиг стража туннеля?) — не тронут"
        if not has_tunnel:
            # чистое exit-состояние: переносим файл целиком, старый убираем
            CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
            tmp = CONFIG_FILE.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(raw, indent=2, ensure_ascii=False))
            tmp.replace(CONFIG_FILE)
            try:
                CONFIG_FILE.chmod(0o600)
            except Exception:
                pass
            LEGACY_CONFIG_FILE.unlink(missing_ok=True)
            log_line(f"миграция legacy-состояния: {LEGACY_CONFIG_FILE} → "
                     f"{CONFIG_FILE} (чистое exit-состояние)")
            return "migrated: чистое legacy-состояние перенесено"
        # смешанный: забираем ТОЛЬКО свои ключи, legacy остаётся стражу туннеля
        data = {k: v for k, v in raw.items() if k in DEFAULT_CONFIG
                or k in DEFAULT_RUNTIME}
        CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False))
        tmp.replace(CONFIG_FILE)
        try:
            CONFIG_FILE.chmod(0o600)
        except Exception:
            pass
        log_line(f"миграция legacy-состояния: из смешанного {LEGACY_CONFIG_FILE} "
                 f"забраны exit-ключи → {CONFIG_FILE} (legacy оставлен стражу туннеля)")
        return "migrated: exit-ключи извлечены из смешанного файла"
    except Exception as e:
        return f"skip: ошибка миграции ({e}) — продолжаем без неё"


def load_config() -> dict:
    return sanitize_config(load_raw())


def load_runtime() -> dict:
    return sanitize_runtime(load_raw())


def save_config(cfg: dict, runtime: Optional[dict] = None) -> None:
    """Атомарная запись: tmp → rename; чужие верхнеуровневые ключи (если
    когда-нибудь появятся) сохраняются. runtime=None → не трогаем."""
    try:
        CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        data = load_raw()
        data.update(sanitize_config(cfg))
        if runtime is not None:
            rt = sanitize_runtime(runtime)
            data.update(rt)
        tmp = CONFIG_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False))
        tmp.replace(CONFIG_FILE)
        CONFIG_FILE.chmod(0o600)
    except Exception as e:
        _warn(f"Не удалось сохранить конфиг guard: {e}")


def save_runtime(runtime: dict) -> None:
    save_config(load_config(), runtime)


# =============================================================================
#  ЛОГ + УВЕДОМЛЕНИЯ
# =============================================================================
def log_line(msg: str, level: str = "INFO") -> None:
    """Одна строка в лог-файл (создаётся при первой записи)."""
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(f"[{ts}] [{level}] {msg}\n")
    except Exception:
        pass  # лог не должен валить цикл


def _server_header() -> str:
    """Заголовок сервера для увед (node_identity → фолбэк hostname)."""
    try:
        from chimera.modules.node_identity import server_header
        return server_header() or ""
    except Exception:
        try:
            return subprocess.run(["hostname", "-s"], capture_output=True,
                                  text=True, timeout=5).stdout.strip()
        except Exception:
            return ""


def notify(text: str, cfg: Optional[dict] = None, force: bool = False) -> bool:
    """TG-уведомление через tg_bot.tg_send (token/chat_id/proxy — из
    telegram.json ноды, общий для всех модулей). force=True — тест-кнопка
    TUI (шлёт даже при выключенных событиях). Сбой отправки — WARN в лог,
    НЕ исключение: цикл не должен падать из-за TG."""
    cfg = cfg or load_config()
    try:
        send = _tg_bot_module().tg_send
    except Exception as e:
        log_line(f"TG-модуль недоступен: {e}", "WARN")
        return False
    header = _server_header()
    msg = f"☁️ <b>Exit-WARP Guard</b> · {header}\n{text}" if header \
        else f"☁️ <b>Exit-WARP Guard</b>\n{text}"
    try:
        ok = bool(send(msg))
        if not ok:
            log_line("TG-отправка не удалась (нет конфига/сети)", "WARN")
        return ok
    except Exception as e:
        log_line(f"TG-отправка упала: {e}", "WARN")
        return False


# =============================================================================
#  СБОР ФАКТОВ (одна команда = один subprocess — паттерн WEX_*)
# =============================================================================
def _run(cmd: str, timeout: int = 40) -> subprocess.CompletedProcess:
    """bash -c выполнение (сегменты с пайплайнами/while — не shlex)."""
    return subprocess.run(["bash", "-c", cmd], capture_output=True,
                          text=True, timeout=timeout, check=False)


def collect_local_facts() -> dict:
    """Факты ноды (WGF_*) + мягкая деградация при сбое команды."""
    try:
        r = _run(local_facts_cmd(), timeout=30)
        return parse_local_facts(r.stdout or "")
    except Exception as e:
        log_line(f"facts failed: {e}", "WARN")
        return {"conf": False, "svc": 0, "full": False, "full6": False,
                "routes": 0, "awgc": False, "rule": False, "hs": 999999}


def probe_awg_subnets() -> tuple:
    try:
        r = _run(awg_subnets_cmd(), timeout=20)
        return parse_awg_subnets(r.stdout or "")
    except Exception:
        return ([], [])


def probe_wan_route() -> dict:
    try:
        r = _run(wan_route_cmd(), timeout=20)
        return parse_wan_route(r.stdout or "")
    except Exception:
        return {"gw": None, "iface": None, "v6": None,
                "v6gw": None, "v6iface": None}


def probe_node_ip(iface: str = "") -> str:
    try:
        r = _run(node_ip_cmd(iface), timeout=20)
        return parse_node_ip(r.stdout or "")
    except Exception:
        return ""


def run_scout_probe(cfg: dict) -> Optional[bool]:
    """Scout-проба (только для degraded+fallback_stopped): True/False/None."""
    try:
        r = _run(scout_probe_cmd(cfg.get("scout_wait_sec", 12)),
                 timeout=cfg.get("scout_wait_sec", 12) + 45)
        return parse_scout_probe(r.stdout or "")
    except Exception as e:
        log_line(f"scout failed: {e}", "WARN")
        return None


def trace_check(url: str = "", timeout: int = 15) -> Optional[bool]:
    """Проба egress warp=on (1.1.1.1-first — без DNS-зависимости, прод).
    True = warp=on, False = получили ответ без warp=on (туннель не
    работает), None = curl не смог (сеть/DNS — честное «не знаю»)."""
    url = url or DEFAULT_CONFIG["trace_url"]
    try:
        r = subprocess.run(
            ["curl", "-s", "--max-time", str(max(5, int(timeout))), url],
            capture_output=True, text=True, timeout=max(5, int(timeout)) + 10,
            check=False)
        out = r.stdout or ""
        if "warp=" not in out:
            return None
        for line in out.splitlines():
            if line.strip().startswith("warp="):
                return line.strip().split("=", 1)[1].strip() == "on"
        return None
    except Exception:
        return None


# =============================================================================
#  ДЕЙСТВИЯ: FALLBACK (чёрная дыра → direct) и RESTORE (туннель ожил → FULL)
# =============================================================================
def do_fallback(cfg: dict, facts: dict, reason: str) -> bool:
    """Снятие сплитов + транзит на WAN (+stop по fallback_action).
    Возвращает True, если после всех шагов FULL-сплитов нет (успех) —
    иначе эскалация stop (связь дороже фичи: PostDown-хуки дочистят)."""
    if cfg.get("dry_run"):
        log_line(f"[DRY-RUN] fallback: {reason} (сплиты бы снялись, "
                 f"транзит → WAN, action={cfg['fallback_action']})", "WARN")
        return True
    v4nets, v6nets = probe_awg_subnets() if cfg.get("awg_transit") else ([], [])
    wan = probe_wan_route()
    # 1) транзит каскада на WAN ДО снятия сплитов (окно чёрной дыры
    #    каскада = 0: пока сплиты стоят, WAN-правила не матчатся)
    if cfg.get("awg_transit") and facts.get("awgc") and (v4nets or v6nets):
        r = _run(transit_wan_cmd(v4nets, v6nets, wan.get("iface") or "",
                                 wan.get("v6iface") or ""), timeout=40)
        if r.returncode != 0:
            log_line(f"transit→WAN rc={r.returncode}: {(r.stderr or '')[:160]}",
                     "WARN")
    # 2) снятие сплитов + очистка wg-warp-транзита
    r = _run(fallback_cmd(v4nets, v6nets), timeout=60)
    # 3) stop-режимы
    stopped = False
    if cfg.get("fallback_action") in ("stop", "stop_disable"):
        _run(f"systemctl stop {WG_SERVICE} 2>/dev/null; "
             f"systemctl stop {AWG_WARP_SERVICE} 2>/dev/null; true",
             timeout=40)
        stopped = True
        if cfg.get("fallback_action") == "stop_disable":
            _run(f"systemctl disable {WG_SERVICE} 2>/dev/null; true",
                 timeout=40)
    # 4) верификация: сплитов быть НЕ должно
    f2 = collect_local_facts()
    if f2.get("full"):
        log_line("fallback: сплиты выжили — эскалация systemctl stop "
                 "(связь дороже фичи)", "WARN")
        _run(f"systemctl stop {WG_SERVICE} 2>/dev/null; "
             f"systemctl stop {AWG_WARP_SERVICE} 2>/dev/null; true",
             timeout=40)
        stopped = True
        f3 = collect_local_facts()
        if f3.get("full"):
            log_line("ЭСКАЛАЦИЯ ПРОВАЛЕНА: FULL стоит при мёртвом туннеле — "
                     "требуется ручное вмешательство!", "ERROR")
            return False
    log_line(f"fallback выполнен ({reason}) stop={stopped}", "WARN")
    return True


def do_restore(cfg: dict, facts: dict) -> tuple:
    """Возврат FULL (+commit-confirm trace). Возвращает (ok, detail)."""
    if cfg.get("dry_run"):
        log_line("[DRY-RUN] restore: вернул бы сплиты FULL v2 + транзит "
                 f"wg-warp + верификацию trace ({cfg['restore_action']})",
                 "WARN")
        return (True, "dry-run")
    rt = load_runtime()
    v4nets, v6nets = probe_awg_subnets() if cfg.get("awg_transit") else ([], [])
    wan = probe_wan_route()
    node_ip = probe_node_ip(wan.get("iface") or "")
    detail = ""
    if rt.get("fallback_stopped"):
        # сервис остановлен самим guard'ом → PostUp применит всё штатно
        r = _run(f"systemctl enable {WG_SERVICE} >/dev/null 2>&1; "
                 f"systemctl start {WG_SERVICE}; true", timeout=60)
        detail = "service_start"
    elif cfg.get("restore_action") == "full_restart":
        _run(f"systemctl restart {WG_SERVICE} 2>/dev/null; true", timeout=60)
        detail = "service_restart"
    else:
        v6 = wan.get("v6") or ""
        v6gw = wan.get("v6gw") or ""
        cmd = restore_cmd(gw=wan.get("gw"), iface=wan.get("iface") or "",
                          node_ip=node_ip, v6=v6, v6gw=v6gw,
                          v4nets=v4nets, v6nets=v6nets)
        r = _run(cmd, timeout=60)
        if r.returncode != 0:
            log_line(f"restore rc={r.returncode}: {(r.stderr or '')[:160]}",
                     "WARN")
        detail = "postup_segments"
    # commit-confirm: trace warp=on
    if cfg.get("verify_after_restore"):
        deadline = time.time() + max(5, int(cfg.get("verify_timeout_sec", 25)))
        verdict = None
        while time.time() < deadline:
            verdict = trace_check(cfg.get("trace_url", ""),
                                  timeout=max(5, int(deadline - time.time())))
            if verdict is True:
                break
            time.sleep(4)
        if verdict is not True:
            log_line(f"restore verify FAILED (trace={verdict}) — повторный "
                     "fallback", "ERROR")
            f2 = collect_local_facts()
            do_fallback(cfg, f2, "verify_failed")
            return (False, f"verify_failed({detail})")
    log_line(f"restore выполнен ({detail})", "INFO")
    return (True, detail)


# =============================================================================
#  ГЛАВНЫЙ ЦИКЛ (вызывается cron'ом / «Проверить сейчас» / --check)
# =============================================================================
def run_check_cycle(verbose: bool = False) -> dict:
    """Один цикл: факты → scout (если нужен) → решение → действие → персист.
    Выключенный guard выходит ДО любых проб (цикл бесплатный — cron
    остаётся установленным, включение из TUI поднимает сторож сразу).
    Возвращает {'action','reason','state'} для TUI/CLI."""
    migrate_legacy_state_file()   # one-shot: старые установки до 02.01.2027
    cfg = load_config()
    if not cfg.get("enabled"):
        log_line("цикл пропущен: guard выключен", "INFO")
        return {"action": "disabled", "reason": "guard_disabled",
                "state": ST_IDLE}
    runtime = load_runtime()
    now = int(time.time())
    facts = collect_local_facts()
    runtime["last_check_ts"] = now
    runtime["last_handshake_age"] = facts.get("hs")
    runtime["last_facts"] = facts

    # scout нужен только когда guard сам остановил сервис (stop-режимы)
    scout_alive = None
    if (runtime.get("state") == ST_DEGRADED
            and runtime.get("fallback_stopped") and not facts.get("svc")):
        scout_alive = run_scout_probe(cfg)
        log_line(f"scout: alive={scout_alive}", "INFO")

    action, reason, runtime = decide_cycle(facts, runtime, cfg, now,
                                           scout_alive=scout_alive)
    runtime["last_check_ts"] = now

    if action == ACT_FALLBACK:
        ok = do_fallback(cfg, facts, reason)
        runtime["state"] = ST_DEGRADED if ok else ST_IDLE
        runtime["fail_count"] = 0
        runtime["recover_count"] = 0
        runtime["last_transition_ts"] = now
        runtime["last_fallback_ts"] = now
        runtime["fallback_stopped"] = bool(
            ok and cfg.get("fallback_action") in ("stop", "stop_disable"))
        runtime["fallback_disabled"] = bool(
            ok and cfg.get("fallback_action") == "stop_disable")
        append_event(runtime, "fallback",
                     f"{reason} · ok={ok} · action={cfg['fallback_action']}",
                     now=now, limit=cfg.get("history_limit", 100))
        if cfg.get("notify_fallback") and ok:
            notify("🔴 <b>Чёрная дыра WARP → direct-fallback</b>\n"
                   f"Причина: {reason}\n"
                   "Трафик ноды идёт напрямую через провайдера.\n"
                   "Guard ждёт оживания туннеля и вернёт FULL сам.", cfg)
            runtime["last_notify_ts"] = now
        if not ok:
            notify("🔴 <b>Guard: fallback ПРОВАЛЕН</b> — FULL стоит при "
                   "мёртвом туннеле, требуется ручное вмешательство "
                   "(Сеть → G)!", cfg, force=True)
        log_line(f"CYCLE fallback: {reason} ok={ok}", "WARN")

    elif action == ACT_RESTORE:
        ok, detail = do_restore(cfg, facts)
        if ok:
            runtime["state"] = ST_ARMED
            runtime["fail_count"] = 0
            runtime["recover_count"] = 0
            runtime["last_transition_ts"] = now
            runtime["last_restore_ts"] = now
            runtime["fallback_stopped"] = False
            runtime["fallback_disabled"] = False
            append_event(runtime, "restore",
                         f"{reason} · {detail}", now=now,
                         limit=cfg.get("history_limit", 100))
            if cfg.get("notify_restore"):
                notify("🟢 <b>Туннель WARP ожил → FULL восстановлен</b>\n"
                       f"Причина: {reason} · {detail}\n"
                       "Egress снова за Cloudflare.", cfg)
                runtime["last_notify_ts"] = now
            log_line(f"CYCLE restore: {reason} {detail}", "INFO")
        else:
            runtime["state"] = ST_DEGRADED
            runtime["recover_count"] = 0
            runtime["last_transition_ts"] = now
            runtime["fallback_stopped"] = bool(
                cfg.get("fallback_action") in ("stop", "stop_disable"))
            append_event(runtime, "restore_failed", detail, now=now,
                         limit=cfg.get("history_limit", 100))
            notify("🟡 <b>Guard: restore не подтвердился</b> "
                   f"({detail}) — нода осталась в direct-fallback, "
                   "продолжаю ждать туннель.", cfg)
            runtime["last_notify_ts"] = now
            log_line(f"CYCLE restore_failed: {detail}", "WARN")

    elif action == ACT_REMIND:
        append_event(runtime, "reminder", reason, now=now,
                     limit=cfg.get("history_limit", 100))
        notify("🟡 <b>Guard: нода в direct-fallback</b> (напоминание)\n"
               f"Туннель всё ещё мёртв: {reason}. Трафик идёт напрямую.",
               cfg)
        runtime["last_notify_ts"] = now

    elif reason in ("external_full_detected", "external_full_healthy",
                    "sync_armed", "resync"):
        append_event(runtime, "resync", reason, now=now,
                     limit=cfg.get("history_limit", 100))

    save_runtime(runtime)
    if verbose:
        _info(f"цикл: action={action} reason={reason} state={runtime['state']}")
    return {"action": action, "reason": reason, "state": runtime["state"]}


# =============================================================================
#  УСТАНОВКА / УДАЛЕНИЕ CRON (паттерн bandwidth_monitor: cron.d + wrapper)
# =============================================================================
def _find_installer_path() -> str:
    """Путь к корню chimera (для PYTHONPATH cron-wrapper'а)."""
    try:
        import importlib.util
        spec = importlib.util.find_spec("chimera")
        if spec and spec.submodule_search_locations:
            return str(Path(list(spec.submodule_search_locations)[0]).parent)
    except Exception:
        pass
    for p in ("/opt/chimera", "/usr/local/lib/chimera"):
        if Path(p).is_dir():
            return p
    return "/opt/chimera"


def is_guard_installed() -> bool:
    """cron + wrapper на месте."""
    return CRON_FILE.exists() and WRAPPER.exists()


def install_guard(cfg: Optional[dict] = None, enable: bool = True) -> tuple:
    """Установить cron + wrapper (+ включить guard). Идемпотентно:
    повторная установка обновляет интервал."""
    try:
        migrate_legacy_state_file()   # до первого чтения конфига
        cfg = sanitize_config(cfg or load_config())
        if enable:
            cfg["enabled"] = True
        else:
            # «просто переустановить cron»: включённость НЕ трогаем —
            # берём из сохранённого конфига (TUI-пункт 5 после смены
            # интервала не должен молча включать/выключать сторож)
            prev = load_config().get("enabled")
            if prev is not None:
                cfg["enabled"] = bool(prev)
        root = _find_installer_path()
        WRAPPER.parent.mkdir(parents=True, exist_ok=True)
        interval = cfg["check_interval_min"]
        WRAPPER.write_text(f"""#!/bin/bash
# warp-guard-check.sh — один цикл Exit-WARP Guard (Chimera)
# flock -n: прошлый цикл ещё жив (медленный scout) → этот пропускается
export PYTHONPATH="{root}:$PYTHONPATH"
flock -n {LOCK_FILE} /usr/bin/python3 -c "
import sys
sys.path.insert(0, '{root}')
from chimera.modules.warp_exit_guard import run_check_cycle
run_check_cycle()
" 2>>{LOG_FILE}
""", encoding="utf-8")
        WRAPPER.chmod(0o755)
        CRON_FILE.parent.mkdir(parents=True, exist_ok=True)
        CRON_FILE.write_text(
            f"# warp-guard — Chimera Exit-WARP Guard (автопилот туннеля)\n"
            f"# Управление: Настройки сети → G · Конфиг: {CONFIG_FILE}\n"
            f"{cron_expr(interval)} * * * * root {WRAPPER} >/dev/null 2>&1\n",
            encoding="utf-8")
        CRON_FILE.chmod(0o644)
        save_config(cfg)
        log_line(f"установлен: cron {cron_expr(interval)} + wrapper "
                 f"(enabled={cfg['enabled']}, dry_run={cfg['dry_run']})")
        # Ко-экзистенс: страж туннеля (warp_guard.py) на этой же ноде —
        # после разъезда state-файлов (02.01.2027) оба легитимно работают
        # вместе: его cron chimera-warp-guard, его конфиг warp-guard.json.
        coexist = ("\n  • страж туннеля (WARP → 16) тоже установлен:"
                   "\n    state-файлы разъехались, сосуществование безопасно"
                   if TUNNEL_GUARD_CRON_FILE.exists() else "")
        return True, (f"Guard установлен:\n"
                      f"  • cron: каждые {interval} мин ({cron_expr(interval)})\n"
                      f"  • guard: {'ВКЛЮЧЁН' if cfg['enabled'] else 'выключен'}\n"
                      f"  • dry-run: {'ДА (только лог)' if cfg['dry_run'] else 'нет'}"
                      f"{coexist}")
    except Exception as e:
        return False, f"Ошибка установки: {e}"


def uninstall_guard(keep_config: bool = True) -> tuple:
    """Снять cron + wrapper. Конфиг/журнал сохраняются (keep_config=True)
    — повторная установка мгновенна; keep_config=False — удалить всё."""
    try:
        for p in (CRON_FILE, WRAPPER, Path(str(PROBE_CONF))):
            try:
                p.unlink(missing_ok=True)
            except Exception:
                pass
        if not keep_config:
            try:
                CONFIG_FILE.unlink(missing_ok=True)
            except Exception:
                pass
        log_line("удалён (cron + wrapper"
                 + ("; конфиг сохранён)" if keep_config else " + конфиг)"))
        return True, ("Guard удалён (cron + wrapper)"
                      + ("; конфиг и журнал сохранены" if keep_config
                         else " — полностью"))
    except Exception as e:
        return False, f"Ошибка удаления: {e}"


# =============================================================================
#  СТАТУС ДЛЯ ПАНЕЛИ / TUI (дёшево: только чтение конфига, без subprocess)
# =============================================================================
def header_payload() -> dict:
    """Строка статуса для шапки статус-панели: {'text','color','state'}.
    Читает ТОЛЬКО конфиг-файл (никаких subprocess — 20-сек кэш панели
    не должен блокироваться). Пустой text = строку не рисовать."""
    raw = load_raw()
    if not raw and not CONFIG_FILE.exists():
        return {"text": "", "color": DIM, "state": ""}
    cfg = sanitize_config(raw)
    rt = sanitize_runtime(raw)
    if not is_guard_installed():
        return {"text": "", "color": DIM, "state": ""}
    if not cfg.get("enabled"):
        return {"text": "выкл", "color": DIM, "state": "off"}
    label, color = state_label(rt.get("state", ST_IDLE))
    short = {"armed": "Armed", "degraded": "Degraded (direct)",
             "idle": "Idle"}.get(rt.get("state"), "?")
    age = int(time.time()) - int(rt.get("last_check_ts") or 0)
    ago = "только что" if age < 90 else f"{age // 60} мин назад"
    return {"text": f"{short} · {ago}", "color": color,
            "state": rt.get("state", "")}


# =============================================================================
#  SELFTEST (smoke чистых функций — без файловой системы/сети)
# =============================================================================
def selftest() -> bool:
    """Быстрый smoke: решатель, парсеры, санитайзеры, cron-выражения."""
    ok = True

    def _chk(name: str, cond: bool):
        nonlocal ok
        print(f"  {'OK ' if cond else 'FAIL'}  {name}")
        ok = ok and cond

    cfg = sanitize_config({})
    # чёрная дыра: armed + FULL + мёртвый хендшейк × threshold → fallback
    f = {"conf": True, "svc": 1, "full": True, "full6": True, "routes": 2,
         "awgc": False, "rule": True, "hs": 999999}
    rt = dict(DEFAULT_RUNTIME, state=ST_ARMED, last_transition_ts=0)
    a, r, rt2 = decide_cycle(f, rt, cfg, now=1000)
    _chk("blackhole first dead → none(счёт)", a == ACT_NONE and rt2["fail_count"] == 1)
    a, r, rt3 = decide_cycle(f, rt2, cfg, now=1001)
    _chk("blackhole second dead → fallback", a == ACT_FALLBACK)
    # cooldown: свежий переход → второй fallback сразу невозможен
    rt4 = dict(DEFAULT_RUNTIME, state=ST_DEGRADED, last_transition_ts=995)
    f_full_dead = dict(f)
    a, r, _ = decide_cycle(f_full_dead, rt4, cfg, now=1000)
    _chk("cooldown блокирует пилот", a == ACT_NONE)
    # degraded + живой хендшейк × threshold → restore
    f_deg = dict(f, full=False, routes=0, hs=42)
    rt5 = dict(DEFAULT_RUNTIME, state=ST_DEGRADED, last_transition_ts=0)
    a, r, rt6 = decide_cycle(f_deg, rt5, cfg, now=1000)
    a, r, rt7 = decide_cycle(f_deg, rt6, cfg, now=1001)
    _chk("recovered → restore", a == ACT_RESTORE)
    # внешний FULL при живом туннеле из degraded → resync armed
    rt8 = dict(DEFAULT_RUNTIME, state=ST_DEGRADED, last_transition_ts=0)
    a, r, rt9 = decide_cycle(dict(f, hs=30), rt8, cfg, now=1000)
    _chk("external full+alive → armed", rt9["state"] == ST_ARMED)
    # сервис остановлен юзером → idle без действий
    rt10 = dict(DEFAULT_RUNTIME, state=ST_ARMED)
    a, r, rt11 = decide_cycle(dict(f, svc=0, full=False), rt10, cfg, now=1000)
    _chk("user stop → idle", a == ACT_NONE and rt11["state"] == ST_IDLE)
    # scout: degraded+stopped, scout живой × threshold → restore
    rt12 = dict(DEFAULT_RUNTIME, state=ST_DEGRADED, fallback_stopped=True,
                last_transition_ts=0)
    f_stop = dict(f, svc=0, full=False, routes=0)
    a, r, rt13 = decide_cycle(f_stop, rt12, cfg, now=1000, scout_alive=True)
    a, r, rt14 = decide_cycle(f_stop, rt13, cfg, now=1001, scout_alive=True)
    _chk("scout alive → restore", a == ACT_RESTORE)
    a, r, _ = decide_cycle(f_stop, rt12, cfg, now=1000, scout_alive=False)
    _chk("scout dead → остаёмся", a == ACT_NONE)
    # парсеры
    facts = parse_local_facts(
        "WGF_CONF=1\nWGF_SVC=1\nWGF_FULL=1\nWGF_FULL6=0\nWGF_ROUTES=2\n"
        "WGF_AWGC=1\nWGF_RULE=1\nWGF_HS=42\nnoise from systemctl\n")
    _chk("parse facts", facts["conf"] and facts["full"] and facts["hs"] == 42
         and facts["awgc"] and facts["svc"] == 1)
    v4, v6 = parse_awg_subnets("WGS_V4=172.16.80.0/24|172.16.90.0/24\n"
                               "WGS_V6=fd66:66:88::/64\n")
    _chk("parse awg subnets", len(v4) == 2 and len(v6) == 1)
    _chk("parse scout", parse_scout_probe("WGP_HS=12") is True
         and parse_scout_probe("WGP_HS=999999") is False
         and parse_scout_probe("junk") is None)
    w = parse_wan_route("WGR_GW=10.0.0.1\nWGR_IF=ens3\nWGR_V6=\n"
                        "WGR_V6GW=\nWGR_V6IF=\n")
    _chk("parse wan", w["gw"] == "10.0.0.1" and w["iface"] == "ens3"
         and w["v6"] is None)
    _chk("parse node ip", parse_node_ip("WGN_IP=192.0.2.10") == "192.0.2.10")
    # санитайзер
    bad = sanitize_config({"check_interval_min": 0, "fail_threshold": 99,
                           "fallback_action": "rm -rf", "enabled": "yes"})
    _chk("sanitize clamps", bad["check_interval_min"] == 1
         and bad["fail_threshold"] == 10
         and bad["fallback_action"] == "routes" and bad["enabled"] is True)
    _chk("fresh <= dead enforced",
         sanitize_config({"handshake_fresh_sec": 999,
                          "handshake_dead_sec": 200})["handshake_fresh_sec"] == 200)
    # cron-выражения
    _chk("cron expr", cron_expr(2) == "2-59/2" and cron_expr(60) == "3 * * * *"
         and cron_expr(1) == "1-59/1")
    # fallback/restore команды содержат ключевые сегменты
    fb = fallback_cmd(["172.16.80.0/24"], [])
    _chk("fallback cmd", "0.0.0.0/1 dev wg-warp" in fb
         and "8000::/1" in fb and "iptables-save" in fb)
    rstr = restore_cmd("10.0.0.1", "ens3", "192.0.2.10", "", "",
                       ["172.16.80.0/24"], [])
    _chk("restore cmd", "ip route add 0.0.0.0/1 dev wg-warp" in rstr
         and "pref 30000" in rstr)
    print(f"  selftest: {'OK' if ok else 'FAIL'}")
    return ok


# =============================================================================
#  TUI: ВСПОМОГАТЕЛЬНЫЕ ВВОДЫ
# =============================================================================
def _prompt_int(prompt: str, current: int, lo: int, hi: int) -> Optional[int]:
    """Ввод целого с клампом; Enter = оставить как есть; None = отмена."""
    try:
        v = input(f"{CYAN}{prompt}{NC} [{BOLD}{current}{NC}, "
                  f"{lo}-{hi}, Enter=как есть]: ").strip()
    except (KeyboardInterrupt, EOFError):
        print()
        return None
    if not v:
        return current
    try:
        n = int(v)
    except ValueError:
        _warn(f"Нужно целое {lo}-{hi}")
        time.sleep(1)
        return None
    return max(lo, min(hi, n))


def _prompt_choice(prompt: str, current: str, options: tuple,
                   labels: dict) -> Optional[str]:
    """Выбор из фиксированного набора (подсказки-буквы); None = отмена."""
    hint = " / ".join(f"{k}={labels[k]}" for k in options)
    try:
        v = input(f"{CYAN}{prompt}{NC} [{hint}; сейчас: {BOLD}{current}{NC}, "
                  f"Enter=как есть]: ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        print()
        return None
    if not v:
        return current
    if v not in options:
        _warn(f"Нужно одно из: {', '.join(options)}")
        time.sleep(1)
        return None
    return v


def _prompt_yes_no(prompt: str, default: str = "n") -> bool:
    try:
        v = input(f"{YELLOW}{prompt}{NC} [y/N]: ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        print()
        return False
    return v in ("y", "yes", "да", "д") if v else default in ("y", "yes")


# =============================================================================
#  TUI: ЖУРНАЛ СОБЫТИЙ
# =============================================================================
def _menu_events() -> None:
    """Журнал событий (runtime.events, свежие сверху)."""
    while True:
        os.system("clear")
        print()
        rt = load_runtime()
        events = rt.get("events") or []
        _box_top("📜  EXIT-WARP GUARD — ЖУРНАЛ СОБЫТИЙ")
        _box_row()
        if not events:
            _box_row(f"  {DIM}Событий пока нет — guard в покое (это хорошо){NC}")
        else:
            _box_row(f"  {DIM}Всего в журнале: {len(events)} "
                     f"(лимит {load_config()['history_limit']}){NC}")
            _box_row()
            icons = {"fallback": "🔴", "restore": "🟢",
                     "restore_failed": "🟡", "reminder": "🟡",
                     "resync": "🔵"}
            for e in events[:25]:
                ts = time.strftime("%d.%m %H:%M:%S",
                                   time.localtime(e.get("ts", 0)))
                icon = icons.get(e.get("event", ""), "·")
                _box_row(f"  {icon} {ts}  {BOLD}{e.get('event', '?'):<15}{NC} "
                         f"{e.get('detail', '')[:58]}")
            if len(events) > 25:
                _box_row(f"  {DIM}… и ещё {len(events) - 25} "
                         f"(хвост: {LOG_FILE}){NC}")
        _box_row()
        _box_sep()
        _box_item("C", "🧹 Очистить журнал")
        _box_back()
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break
        if ch in ("0", "q", "Q", ""):
            break
        if ch.lower() == "c":
            rt["events"] = []
            save_runtime(rt)
            _success("Журнал очищен")
            time.sleep(1)


# =============================================================================
#  TUI: НАСТРОЙКИ (максимум кастомизации — каждый параметр редактируется)
# =============================================================================
def _menu_settings() -> None:
    """Редактор всех параметров guard. Смена интервала переустанавливает
    cron на выходе (если guard установлен)."""
    dirty_cron = False
    while True:
        os.system("clear")
        print()
        cfg = load_config()
        _box_top("⚙️  EXIT-WARP GUARD — НАСТРОЙКИ")
        _box_row()
        _box_row(f"  {CYAN}{BOLD}Реакция на смерть туннеля{NC}")
        _box_kv("Хендшейк мёртв", f"> {cfg['handshake_dead_sec']} сек")
        _box_kv("Хендшейк свежий", f"≤ {cfg['handshake_fresh_sec']} сек")
        _box_kv("Порог fallback", f"{cfg['fail_threshold']} подряд мёртвых")
        _box_kv("Порог restore", f"{cfg['recover_threshold']} подряд живых")
        _box_kv("Пауза переходов", f"{cfg['cooldown_sec']} сек")
        _box_kv("Действие при смерти",
                {"routes": "снять маршруты (туннель жив для детекта)",
                 "stop": "+ остановить сервис (scout-проба)",
                 "stop_disable": "+ stop + disable (ручной пуск)"}[
                    cfg["fallback_action"]])
        _box_row()
        _box_row(f"  {CYAN}{BOLD}Восстановление FULL{NC}")
        _box_kv("Действие",
                {"full": "наложить маршруты (без рестарта)",
                 "full_restart": "рестарт сервиса (PostUp сам)"}[
                    cfg["restore_action"]])
        _box_kv("Верификация trace",
                f"{'вкл' if cfg['verify_after_restore'] else 'выкл'}"
                f" · {cfg['verify_timeout_sec']} сек")
        _box_kv("Trace URL", cfg["trace_url"])
        _box_kv("Scout-ожидание", f"{cfg['scout_wait_sec']} сек")
        _box_row()
        _box_row(f"  {CYAN}{BOLD}Цикл{NC}")
        _box_kv("Интервал проверки", f"{cfg['check_interval_min']} мин "
                f"({cron_expr(cfg['check_interval_min'])})")
        _box_kv("Транзит AWG-каскада",
                "управлять (wg-warp ↔ WAN)" if cfg["awg_transit"]
                else "не трогать")
        _box_kv("Dry-run", "ДА — только лог, без действий" if cfg["dry_run"]
                else "нет")
        _box_kv("Журнал событий", f"{cfg['history_limit']} записей")
        _box_row()
        _box_sep()
        _box_item("1", "Реакция на смерть (пороги/действие)")
        _box_item("2", "Восстановление FULL (действие/верификация)")
        _box_item("3", "Цикл (интервал/транзит/dry-run/журнал)")
        _box_item("R", "♻  Сбросить всё к дефолтам")
        _box_back()
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break
        if ch in ("0", "q", "Q", ""):
            break
        try:
            if ch == "1":
                v = _prompt_int("Хендшейк мёртв, сек",
                                cfg["handshake_dead_sec"], 60, 3600)
                if v is not None:
                    cfg["handshake_dead_sec"] = v
                v = _prompt_int("Хендшейк свежий, сек",
                                cfg["handshake_fresh_sec"], 30,
                                cfg["handshake_dead_sec"])
                if v is not None:
                    cfg["handshake_fresh_sec"] = v
                v = _prompt_int("Порог fallback (подряд мёртвых)",
                                cfg["fail_threshold"], 1, 10)
                if v is not None:
                    cfg["fail_threshold"] = v
                v = _prompt_int("Порог restore (подряд живых)",
                                cfg["recover_threshold"], 1, 10)
                if v is not None:
                    cfg["recover_threshold"] = v
                v = _prompt_int("Пауза между переходами, сек",
                                cfg["cooldown_sec"], 0, 86400)
                if v is not None:
                    cfg["cooldown_sec"] = v
                a = _prompt_choice(
                    "Действие при смерти", cfg["fallback_action"],
                    FALLBACK_ACTIONS,
                    {"routes": "маршруты", "stop": "stop",
                     "stop_disable": "stop+disable"})
                if a is not None:
                    cfg["fallback_action"] = a
                save_config(cfg)
            elif ch == "2":
                a = _prompt_choice(
                    "Действие при восстановлении", cfg["restore_action"],
                    RESTORE_ACTIONS,
                    {"full": "маршруты", "full_restart": "рестарт"})
                if a is not None:
                    cfg["restore_action"] = a
                v = _prompt_int("Таймаут верификации trace, сек",
                                cfg["verify_timeout_sec"], 5, 120)
                if v is not None:
                    cfg["verify_timeout_sec"] = v
                try:
                    u = input(f"{CYAN}Trace URL{NC} [{cfg['trace_url']}, "
                              f"Enter=как есть]: ").strip()
                except (KeyboardInterrupt, EOFError):
                    print()
                    u = ""
                if u:
                    cfg["trace_url"] = u
                v = _prompt_int("Scout-ожидание handshake, сек",
                                cfg["scout_wait_sec"], 5, 60)
                if v is not None:
                    cfg["scout_wait_sec"] = v
                cfg["verify_after_restore"] = _prompt_yes_no(
                    "Верифицировать trace warp=on после restore? "
                    "(провал → повторный fallback)")
                save_config(cfg)
            elif ch == "3":
                v = _prompt_int("Интервал проверки, мин",
                                cfg["check_interval_min"], 1, 60)
                if v is not None and v != cfg["check_interval_min"]:
                    cfg["check_interval_min"] = v
                    dirty_cron = True
                cfg["awg_transit"] = _prompt_yes_no(
                    "Управлять транзитом AWG-каскада при переходах? "
                    "(переключение wg-warp ↔ WAN; выкл — только если нода "
                    "не каскадная)")
                cfg["dry_run"] = _prompt_yes_no(
                    "Dry-run режим (только лог, без действий)?")
                v = _prompt_int("Лимит журнала событий",
                                cfg["history_limit"], 10, 1000)
                if v is not None:
                    cfg["history_limit"] = v
                save_config(cfg)
            elif ch.lower() == "r":
                if _prompt_yes_no(f"{RED}Сбросить ВСЕ настройки к дефолтам?{NC}"):
                    save_config(sanitize_config({}))
                    _success("Настройки сброшены к дефолтам")
                    time.sleep(1)
            else:
                _warn("Неверный выбор.")
                time.sleep(1)
        except Exception as e:  # noqa: BLE001 — меню обязано жить
            _warn(f"Ошибка: {type(e).__name__}: {e}")
            time.sleep(1)
    # смена интервала → переустановить cron (если guard стоит)
    if dirty_cron and is_guard_installed():
        ok, msg = install_guard(load_config(), enable=False)
        _info(f"cron переустановлен: {cron_expr(load_config()['check_interval_min'])}"
              if ok else f"cron: {msg}")


# =============================================================================
#  TUI: УВЕДОМЛЕНИЯ
# =============================================================================
def _menu_notify() -> None:
    """События TG + напоминания + тест-отправка."""
    while True:
        os.system("clear")
        print()
        cfg = load_config()
        _box_top("🔔  EXIT-WARP GUARD — УВЕДОМЛЕНИЯ TG")
        _box_row()
        _box_kv("Fallback (чёрная дыра)",
                "вкл" if cfg["notify_fallback"] else "выкл")
        _box_kv("Restore (FULL вернулся)",
                "вкл" if cfg["notify_restore"] else "выкл")
        _box_kv("Напоминания в degraded",
                f"каждые {cfg['notify_reminder_min']} мин"
                if cfg["notify_reminder_min"] else "выкл")
        _box_row()
        _box_desc("Уведомления идут ботом ноды (telegram.json — как у")
        _box_desc("остальных модулей: меню 9 → Telegram-бот).")
        _box_row()
        _box_sep()
        _box_item("1", f"{'Выключить' if cfg['notify_fallback'] else 'Включить'} уведомления fallback")
        _box_item("2", f"{'Выключить' if cfg['notify_restore'] else 'Включить'} уведомления restore")
        _box_item("3", "Напоминания в degraded (мин; 0 = выкл)")
        _box_item("T", "📨 Отправить тестовое уведомление")
        _box_back()
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break
        if ch in ("0", "q", "Q", ""):
            break
        try:
            if ch == "1":
                cfg["notify_fallback"] = not cfg["notify_fallback"]
                save_config(cfg)
            elif ch == "2":
                cfg["notify_restore"] = not cfg["notify_restore"]
                save_config(cfg)
            elif ch == "3":
                v = _prompt_int("Напоминать каждые N мин (0 = выкл)",
                                cfg["notify_reminder_min"], 0, 1440)
                if v is not None:
                    cfg["notify_reminder_min"] = v
                    save_config(cfg)
            elif ch.lower() == "t":
                _info("Отправка тестового уведомления…")
                if notify("🧪 <b>Тест Exit-WARP Guard</b> — канал связи "
                          "в порядке.", cfg, force=True):
                    _success("Отправлено (проверьте Telegram)")
                else:
                    _warn("Не отправлено: настройте бота — меню 9 → "
                          "Telegram-бот (telegram.json)")
                try:
                    input(f"{BLUE}Нажмите Enter...{NC}")
                except (KeyboardInterrupt, EOFError):
                    print()
            else:
                _warn("Неверный выбор.")
                time.sleep(1)
        except Exception as e:  # noqa: BLE001
            _warn(f"Ошибка: {type(e).__name__}: {e}")
            time.sleep(1)


# =============================================================================
#  TUI: ГЛАВНЫЙ ЭКРАН (Настройки сети → G)
# =============================================================================
def do_manage_warp_guard() -> None:
    """Главный экран Exit-WARP Guard. Шапка — живое состояние (факты
    читаются при каждой отрисовке — дёшево, одна команда WGF); действия —
    вкл/выкл, немедленная проверка, настройка, журнал, уведомления,
    установка/переустановка cron, удаление."""
    while True:
        os.system("clear")
        print()
        cfg = load_config()
        rt = load_runtime()
        facts = collect_local_facts()
        installed = is_guard_installed()
        enabled = cfg.get("enabled", False)

        _box_top("🛡️  EXIT-WARP GUARD — АВТОПИЛОТ ТУННЕЛЯ")
        _box_row()
        # ── шапка состояния ──
        if not installed:
            _box_row(f"  {DIM}Guard не установлен — cron-цикля нет. "
                     f"Установка: пункт [5].{NC}")
        else:
            label, color = state_label(rt.get("state", ST_IDLE))
            badge = (f"{GREEN}{BOLD}ВКЛ{NC}" if enabled
                     else f"{DIM}выключен{NC}")
            _box_row(f"  {BOLD}Guard:{NC}              {badge}  ·  "
                     f"{color}{label}{NC}")
            cron_line = cron_expr(cfg["check_interval_min"])
            _box_row(f"  {DIM}Цикл:{NC}              cron {cron_line} + flock "
                     f"({cfg['check_interval_min']} мин)")
            dry = (f"{YELLOW}DRY-RUN{NC}  " if cfg.get("dry_run") else "")
            _box_row(f"  {DIM}Режим:{NC}             {dry}"
                     f"смерть → {BOLD}{cfg['fallback_action']}{NC} · "
                     f"восстановление → {BOLD}{cfg['restore_action']}{NC}")
            if rt.get("last_check_ts"):
                age = int(time.time()) - int(rt["last_check_ts"])
                ago = ("только что" if age < 90
                       else f"{age // 60} мин назад")
                hs = rt.get("last_handshake_age")
                hs_s = (f"{GREEN}{hs} сек{NC}"
                        if isinstance(hs, int) and hs <= cfg["handshake_dead_sec"]
                        else f"{RED}мёртв{NC}")
                _box_row(f"  {DIM}Последняя проверка:{NC} {ago} · "
                         f"хендшейк {hs_s}")
            n_fb = sum(1 for e in (rt.get("events") or [])
                       if e.get("event") == "fallback")
            n_rs = sum(1 for e in (rt.get("events") or [])
                       if e.get("event") == "restore")
            if n_fb or n_rs:
                _box_row(f"  {DIM}Событий (журнал):{NC}  fallback {n_fb} · "
                         f"restore {n_rs}")
        _box_row()
        # ── живые факты WARP (одна команда WGF_*) ──
        svc_map = {0: f"{DIM}остановлен{NC}", 1: "wg-quick@wg-warp",
                   2: "chimera-warp-awg (AWG-транспорт)"}
        full_s = (f"{GREEN}стоит{NC}" if facts["full"]
                  else f"{RED}нет{NC}")
        _box_row(f"  {DIM}WARP-факты:{NC}         сервис: "
                 f"{svc_map.get(facts['svc'], '?')} · FULL: {full_s}"
                 f"{' · v6' if facts['full6'] else ''}")
        if facts.get("awgc"):
            _box_row(f"  {DIM}Каскад:{NC}           awg0 найден — транзит "
                     f"{'под контролем guard' if cfg['awg_transit'] else 'НЕ управляется (настройки → 3)'}")
        _box_row()
        _box_desc("Автопилот: чёрная дыра (FULL + мёртвый хендшейк) →")
        _box_desc("мгновенный direct-fallback; туннель ожил → FULL назад")
        _box_desc("с commit-confirm верификацией. Связь дороже фичи.")
        _box_row()
        _box_sep()
        if not installed:
            _box_item("5", f"🟢 Установить guard {GREEN}(cron + включить){NC}")
        else:
            _box_item("1", f"{'⏹  Выключить' if enabled else '🟢 Включить'} "
                           f"guard {DIM}(cron остаётся){NC}")
            _box_item("2", "♻  Проверить сейчас (один цикл, как из cron)")
            _box_item("3", "⚙  Настройки (пороги, действия, цикл — всё)")
            _box_item("4", "📜 Журнал событий")
            _box_item("N", "🔔 Уведомления TG (события/напоминания/тест)")
            _box_item("5", "🔄 Переустановить cron (после смены интервала)")
            _box_item("6", f"🧪 Dry-run: {'ВЫКЛЮЧИТЬ' if cfg['dry_run'] else 'включить (только лог)'}")
            _box_item("7", f"🗑  Удалить guard {DIM}(cron+wrapper; конфиг сохранён){NC}")
        _box_row()
        _box_item("S", "☁  Статус фичи Exit за WARP (экран W)")
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break
        if ch in ("0", "q", "Q", ""):
            break
        try:
            if ch == "1" and installed:
                cfg["enabled"] = not cfg["enabled"]
                save_config(cfg)
                state = "включён" if cfg["enabled"] else "выключен"
                _success(f"Guard {state}")
                time.sleep(1)
            elif ch == "2" and installed:
                _info("Выполняю один цикл (факты → решение → действие)…")
                res = run_check_cycle(verbose=True)
                _info(f"Результат: action={res['action']} "
                      f"reason={res['reason']} state={res['state']}")
                try:
                    input(f"{BLUE}Нажмите Enter...{NC}")
                except (KeyboardInterrupt, EOFError):
                    print()
            elif ch == "3" and installed:
                _menu_settings()
            elif ch == "4" and installed:
                _menu_events()
            elif ch.lower() == "n" and installed:
                _menu_notify()
            elif ch == "5":
                ok, msg = install_guard(enable=True)
                (_success if ok else _warn)(msg)
                try:
                    input(f"{BLUE}Нажмите Enter...{NC}")
                except (KeyboardInterrupt, EOFError):
                    print()
            elif ch == "6" and installed:
                cfg["dry_run"] = not cfg["dry_run"]
                save_config(cfg)
                _warn(f"Dry-run {'ВКЛЮЧЁН — действия только логируются' if cfg['dry_run'] else 'выключен'}")
                time.sleep(1)
            elif ch == "7" and installed:
                if _prompt_yes_no(f"{RED}Удалить guard? [cron + wrapper, "
                                  f"конфиг сохранить]{NC}"):
                    ok, msg = uninstall_guard(keep_config=True)
                    (_success if ok else _warn)(msg)
                    time.sleep(1)
            elif ch.lower() == "s":
                try:
                    from chimera.modules.warp_exit_toggle import (
                        do_manage_warp_exit)
                    do_manage_warp_exit()
                except ImportError as e:
                    _warn(f"Модуль warp_exit_toggle не найден: {e}")
                    time.sleep(2)
            else:
                _warn("Неверный выбор.")
                time.sleep(1)
        except Exception as e:  # noqa: BLE001 — меню обязано жить
            _warn(f"Ошибка: {type(e).__name__}: {e}")
            try:
                input(f"{BLUE}Нажмите Enter...{NC}")
            except (KeyboardInterrupt, EOFError):
                print()


# =============================================================================
#  CLI
# =============================================================================
def main(argv: Optional[list] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--selftest" in argv:
        print("warp_exit_guard selftest:")
        return 0 if selftest() else 1
    if "--status" in argv:
        os.system("clear" if os.environ.get("TERM") else "true")
        print()
        cfg = load_config()
        rt = load_runtime()
        facts = collect_local_facts()
        installed = is_guard_installed()
        _box_top("🛡️  EXIT-WARP GUARD — СТАТУС")
        _box_row()
        _box_kv("Установлен", "да (cron + wrapper)" if installed else "нет")
        _box_kv("Включён", "да" if cfg["enabled"] else "нет")
        label, color = state_label(rt.get("state", ST_IDLE))
        _box_kv("Состояние", f"{label}")
        _box_kv("Интервал", f"{cfg['check_interval_min']} мин "
                f"({cron_expr(cfg['check_interval_min'])})")
        _box_kv("Действие при смерти", cfg["fallback_action"])
        _box_kv("Восстановление", cfg["restore_action"]
                + (" + trace-верификация" if cfg["verify_after_restore"] else ""))
        _box_kv("Dry-run", "да" if cfg["dry_run"] else "нет")
        _box_kv("FULL-сплиты", "стоят" if facts["full"] else "нет")
        _box_kv("Сервис", {0: "остановлен", 1: WG_SERVICE,
                           2: AWG_WARP_SERVICE}.get(facts["svc"], "?"))
        _box_kv("Хендшейк", f"{facts['hs']} сек назад" if facts["hs"] != 999999
                else "нет")
        _box_row()
        events = rt.get("events") or []
        if events:
            _box_row(f"  {BOLD}Последние события:{NC}")
            for e in events[:8]:
                ts = time.strftime("%d.%m %H:%M:%S",
                                   time.localtime(e.get("ts", 0)))
                _box_row(f"   · {ts}  {e.get('event', '?')}: "
                         f"{e.get('detail', '')[:52]}")
        _box_row()
        _box_bottom()
        return 0
    if "--check" in argv:
        res = run_check_cycle(verbose=True)
        return 0 if res.get("action") != "error" else 1
    if "--install" in argv:
        ok, msg = install_guard(enable=True)
        print(msg)
        return 0 if ok else 1
    if "--uninstall" in argv:
        ok, msg = uninstall_guard(keep_config=True)
        print(msg)
        return 0 if ok else 1
    if "--enable" in argv:
        cfg = load_config()
        cfg["enabled"] = True
        save_config(cfg)
        if not is_guard_installed():
            install_guard(cfg, enable=True)
        print("Guard включён")
        return 0
    if "--disable" in argv:
        cfg = load_config()
        cfg["enabled"] = False
        save_config(cfg)
        print("Guard выключен (cron остаётся, циклы выходят сразу)")
        return 0
    print(__doc__.split("CLI (диагностика")[0][:400]
          if __doc__ else "warp_exit_guard")
    print("CLI: --status | --check | --install | --uninstall | "
          "--enable | --disable | --selftest")
    return 2


if __name__ == "__main__":
    sys.exit(main())
