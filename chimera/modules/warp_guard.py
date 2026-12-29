#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
chimera/modules/warp_guard.py — WARP Tunnel Guard.

Страж туннеля WARP (wg-warp) в стиле geo_guard: мониторинг качества через
туннель, накопление «критической массы» деградации (флапы handshake,
потери, латентность), затем — полная гигиена и перезапуск туннеля на
НОВОМ endpoint'е, автоматически и неинтерактивно.

ПРЕЦЕДЕНТ ПРОБЛЕМЫ (декабрь 2026, exit-нода): Cloudflare-эдж, на который
лег anycast-маршрут, начал флапать — туннель рвался, монитор ноды видел
недоступность. Смена endpoint руками лечила, но требовала человека.
Страж замыкает этот цикл сам: увидел деградацию → собрал кандидатов →
сменил endpoint → проверил → доложил в TG (именно админский бот Химеры,
штатный _tg_notify_event — НЕ внешний монитор).

ЧТО ПЕРЕИСПОЛЬЗУЕТСЯ (дублирования нет, всё из warp.py / warp_scan_pools):
  - каноническая безопасная смена endpoint _change_warp_endpoint():
    probe → backup конфига → рестарт wg-quick → верификация handshake →
    автогкат (синхронный + commit-confirm watchdog) → чек colo-чёрного
    списка → MTProto-проба Telegram. Страж зовёт её в НЕинтерактивном
    режиме (interactive=False, см. докстринг warp.py) — подтверждения
    человеком заменяет commit-confirm watchdog + машина-проверка SSH.
  - источники кандидатов: скан get_scan_ranges() (пулы warpscout + статика),
    кэш/история Endpoint Manager'а, fallback-список.
  - чёрный список нод выхода (colo) — пост-чек в _change_warp_endpoint уже
    откатывает плохую ноду выхода, стражу остаётся вести свой список.
  - переприменение режима маршрутизации _apply_mode() и SSH-защита
    (host-маршруты мимо туннеля) — внутри канонической смены.

ЧТО ДОБАВЛЯЕТ МОДУЛЬ:
  - скользящее окно проб качества (TTFB через туннель, handshake-возраст,
    DNS, опционально MTProto 5 ДЦ) + решающее правило с гистерезисом
    (пороги тиков/флапов, кулдаун, лимит пересборок в час — против
    пинг-понга);
  - гигиена маршрутов: снятие снапшота → смена endpoint штатным путём →
    подчистка СТАРЫХ маршрутов через wg-warp, которых режим заново не
    внёс (хвосты после падений/смен режимов), включая v6-маршруты при
    мёртвой v6-подложке (детект по прецеденту v6_adaptive — «не верим
    полуживому v6»: глобальный адрес + реальный TCP-egress :443);
  - режим-осведомлённость проб: в FULL зонд идёт на Cloudflare (trace
    warp=on обязателен), в SELECTIVE/RUNET — на IP из активных маршрутов
    (иначе проба уйдёт мимо туннеля и даст ложную деградацию);
  - cron/TUI/CLI/конфиг в стиле geo_guard, dry-run, журнал, TG-сводки
    «старый endpoint/IP/colo → новый».

Кастомизация: /var/lib/xray-installer/warp-guard.json — все пороги,
источники кандидатов, лимиты и тумблеры (см. DEFAULT_CFG).
"""
from __future__ import annotations

import fcntl
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

# ══════════════════════════════════════════════════════════════════════════════
#  Пути (паттерн geo_guard)
# ══════════════════════════════════════════════════════════════════════════════
WARP_GUARD_DIR           = Path("/var/lib/xray-installer")
WARP_GUARD_CONFIG_FILE   = WARP_GUARD_DIR / "warp-guard.json"          # конфиг
WARP_GUARD_STATE_FILE    = WARP_GUARD_DIR / "warp-guard-state.json"    # окно/события
WARP_GUARD_LAST_FILE     = WARP_GUARD_DIR / "warp-guard-last.json"     # последний отчёт
WARP_GUARD_LOCK_FILE     = WARP_GUARD_DIR / "warp-guard.lock"
WARP_GUARD_SNAPSHOT_DIR  = WARP_GUARD_DIR / "warp-guard-snapshots"
WARP_GUARD_LOG_FILE      = Path("/var/log/chimera-warp-guard.log")
WARP_GUARD_CRON_FILE     = Path("/etc/cron.d/chimera-warp-guard")
WARP_GUARD_CRON_SCRIPT   = Path("/usr/local/bin/chimera-warp-guard.sh")
# Живой wgcf-профиль (источник ключей для самолечения конфа; создаётся
# wgcf generate при установке, аккаунт хранится рядом — per-нода).
WARP_GUARD_WGCF_PROFILE  = Path("/etc/wireguard/wgcf-profile.conf")

# ══════════════════════════════════════════════════════════════════════════════
#  Конфиг по умолчанию (каждый тумблер — кастомизируем)
# ══════════════════════════════════════════════════════════════════════════════
DEFAULT_CFG = {
    # Мастер-выключатель: False → тик бежит, но пересборка всегда no-op.
    "enabled": True,
    # Чинить автоматически (False = только оповещение о деградации).
    "auto_heal": True,
    # Сухой режим: все действия только планируются в отчёте (глобально).
    "dry_run": False,
    # Интервал cron-прохода, минут (1..1440).
    "interval_minutes": 5,
    # ── Пробы качества ──
    # HTTP/TCP-проб через туннель за один тик (1..10).
    "probe_count": 3,
    # Таймаут одной пробы, сек (2..30).
    "probe_timeout": 8,
    # IP Cloudflare для зонда в FULL (trace warp=on обязателен; без DNS).
    "probe_ip": "1.1.1.1",
    # TCP-порт зонда для не-CF целей (SELECTIVE/RUNET).
    "probe_port": 443,
    # DNS-проба узлового резолвера (кейс 12.2026: медленный DNS = деградация).
    "dns_probe": True,
    # Таймаут DNS-пробы, сек (1..15).
    "dns_probe_timeout": 5,
    # MTProto-проба 5 ДЦ Telegram (warp_telegram_probe) — честная, но дорогая.
    "tg_dc_probe": False,
    # ── Окно и пороги («критическая масса») ──
    # Скользящее окно анализа, минут (5..720).
    "window_minutes": 30,
    # Провальных тиков в окне для вердикта DEGRADED (1..20). Тик провален:
    # сервис лежит / handshake мёртв / warp≠on (FULL) / все пробы мимо.
    "fail_ticks": 3,
    # Медленных тиков в окне (проба > latency_ms или DNS-фейл) (1..30).
    "slow_ticks": 4,
    # Порог медленной пробы, мс (100..60000).
    "latency_ms": 3000,
    # Handshake старше этого (сек) = мёртвый (30..3600). КАЛИБРОВКА 29.12.2026
    # (живой прецедент PL): WG переkeyится САМ каждые ~120 с (REKEY_AFTER_TIME),
    # жёсткий лимит сессии REJECT_AFTER_TIME = 180 с; при cron */5 возраст
    # handshake на тике равномерно гуляет 0..~125 с — порог ниже 150 рождает
    # ~25% ложных провалов у ЗДОРОВЫХ тиков (http 3/3, warp=on) → вечный
    # DEGRADED. 180 = сессия точно просрочена.
    "flap_handshake_age": 180,
    # Пере-handshake'ей (мёртв→жив) в окне для вердикта DEGRADED (1..20).
    "flap_max": 3,
    # ── Пересборка ──
    # Минимум между пересборками, минут (0..1440) — против пинг-понга.
    "cooldown_minutes": 20,
    # Лимит пересборок в час (1..12) — против шторма.
    "max_rebuilds_per_hour": 3,
    # Максимум кандидатов endpoint'ов на одну пересборку (1..10).
    "candidates_max": 4,
    # Контрольных тиков после смены endpoint (1..5): все зелёные → успех.
    "verify_ticks": 2,
    # ── Кандидаты endpoint'ов ──
    # Скан перед выбором (иначе только кэш/история/fallback).
    "scan_on_heal": True,
    # Топ скана из _scan_warp_endpoints (1..30).
    "scan_top": 8,
    # Сколько последних проваленных endpoint'ов исключать из кандидатов (1..20).
    "recent_fail_keep": 6,
    # ── IPv6 ──
    # Детект живости v6-подложки; мёртвая v6 → подчистка v6-маршрутов
    # через wg-warp при гигиене (чёрный ход трафика в /0 через мёртвый v6).
    "ipv6_check": True,
    # ── Уведомления и журнал ──
    # Уведомления в Telegram (штатный _tg_notify_event → админский бот Химеры).
    "notify_tg": True,
    # False = слать и «нормализовался» после деградации (рекомендуется).
    "notify_recovery": True,
    # Тихий cron: не писать в лог «OK»-проходы (только события).
    "quiet_when_ok": True,
    # Хранить последние N строк журнала (ротация при каждом проходе).
    "log_retention_lines": 3000,
}

# Окно проб/событий в state (жёсткие потолки диска, независимо от конфига).
TICKS_KEEP_MAX = 128
EVENTS_KEEP_MAX = 60
SNAPSHOTS_KEEP_MAX = 10
HEAL_HISTORY_KEEP_MAX = 30

_BOOL_KEYS = ("enabled", "auto_heal", "dry_run", "dns_probe", "tg_dc_probe",
              "scan_on_heal", "ipv6_check", "notify_tg", "notify_recovery",
              "quiet_when_ok")
_INT_KEYS = {
    "interval_minutes": (1, 1440),
    "probe_count": (1, 10),
    "probe_timeout": (2, 30),
    "probe_port": (1, 65535),
    "dns_probe_timeout": (1, 15),
    "window_minutes": (5, 720),
    "fail_ticks": (1, 20),
    "slow_ticks": (1, 30),
    "latency_ms": (100, 60000),
    "flap_handshake_age": (30, 3600),
    "flap_max": (1, 20),
    "cooldown_minutes": (0, 1440),
    "max_rebuilds_per_hour": (1, 12),
    "candidates_max": (1, 10),
    "verify_ticks": (1, 5),
    "scan_top": (1, 30),
    "recent_fail_keep": (1, 20),
    "log_retention_lines": (100, 100000),
}


# ══════════════════════════════════════════════════════════════════════════════
#  Логирование / ядро / TG (паттерн geo_guard)
# ══════════════════════════════════════════════════════════════════════════════
def _log(level: str, msg: str) -> None:
    try:
        WARP_GUARD_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with WARP_GUARD_LOG_FILE.open("a") as f:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            clean = re.sub(r"\x1b\[[0-9;]*m", "", str(msg))
            f.write(f"[{ts}] [{level}] {clean}\n")
    except Exception:
        pass


def _rotate_log(retention_lines: int) -> None:
    try:
        if not WARP_GUARD_LOG_FILE.exists():
            return
        lines = WARP_GUARD_LOG_FILE.read_text(errors="replace").splitlines()
        if len(lines) > retention_lines:
            WARP_GUARD_LOG_FILE.write_text("\n".join(lines[-retention_lines:]) + "\n")
    except Exception:
        pass


def _core_module():
    """Ленивый доступ к chimera._core (cron-запуск: полный importlib)."""
    import importlib
    return importlib.import_module("chimera._core")


def _warp():
    """Ленивый импорт warp.py — top-level у него безопасный (ядро он сам
    тянет лениво через _core_module), cron-процесс ничего не ломает."""
    from chimera.modules import warp as W
    return W


def _tg_notify(event: str, detail: str = "") -> None:
    """TG-уведомление через штатный _tg_notify_event (админский бот Химеры,
    НЕ внешний монитор). Никогда не бросает."""
    try:
        core = _core_module()
        core._tg_notify_event(event, detail)
    except Exception:
        pass


def _run(cmd: list, timeout: int = 60, capture: bool = True):
    try:
        return subprocess.run(
            cmd, capture_output=capture, text=True,
            encoding="utf-8", errors="replace", timeout=timeout)
    except Exception as e:
        class _R:
            returncode = 124
            stdout = ""
            stderr = str(e)
        return _R()


def socket_hostname() -> str:
    try:
        return os.uname().nodename
    except Exception:
        return "node"


# ══════════════════════════════════════════════════════════════════════════════
#  Конфиг (слияние с санитизацией типов — паттерн geo_guard)
# ══════════════════════════════════════════════════════════════════════════════
def load_cfg() -> dict:
    """Конфиг слиянием с DEFAULT_CFG: булевы — к bool, инты — в границы,
    чужие/битые значения — дефолты. Никогда не бросает."""
    cfg = dict(DEFAULT_CFG)
    try:
        if WARP_GUARD_CONFIG_FILE.exists():
            data = json.loads(WARP_GUARD_CONFIG_FILE.read_text())
            if isinstance(data, dict):
                cfg.update({k: v for k, v in data.items() if k in DEFAULT_CFG})
    except Exception as e:
        _log("WARN", f"битый конфиг {WARP_GUARD_CONFIG_FILE}: {e} — использую дефолты")
    for k in _BOOL_KEYS:
        cfg[k] = bool(cfg.get(k, DEFAULT_CFG[k]))
    for k, (lo, hi) in _INT_KEYS.items():
        try:
            cfg[k] = int(cfg.get(k, DEFAULT_CFG[k]))
        except (TypeError, ValueError):
            cfg[k] = DEFAULT_CFG[k]
        cfg[k] = max(lo, min(hi, cfg[k]))
    ip = str(cfg.get("probe_ip", DEFAULT_CFG["probe_ip"])).strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        ip = DEFAULT_CFG["probe_ip"]
    cfg["probe_ip"] = ip
    return cfg


def save_cfg(cfg: dict) -> None:
    try:
        WARP_GUARD_DIR.mkdir(parents=True, exist_ok=True)
        data = {k: cfg[k] for k in DEFAULT_CFG if k in cfg}
        tmp = WARP_GUARD_CONFIG_FILE.parent / (WARP_GUARD_CONFIG_FILE.name + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False))
        tmp.replace(WARP_GUARD_CONFIG_FILE)
    except Exception as e:
        _log("ERROR", f"save_cfg: {e}")


# ══════════════════════════════════════════════════════════════════════════════
#  State (окно проб/события/история пересборок)
# ══════════════════════════════════════════════════════════════════════════════
def _state_load() -> dict:
    st = {
        "ticks": [], "events": [], "heal_history": [], "recent_fail": [],
        "state": "healthy", "last_check_ts": None, "last_heal_ts": None,
        "hour_bucket": "", "hour_rebuilds": 0,
    }
    try:
        if WARP_GUARD_STATE_FILE.exists():
            data = json.loads(WARP_GUARD_STATE_FILE.read_text())
            if isinstance(data, dict):
                st.update({k: v for k, v in data.items() if k in st})
    except Exception as e:
        _log("WARN", f"битый state {WARP_GUARD_STATE_FILE}: {e} — начинаю с чистого")
    for k in ("ticks", "events", "heal_history", "recent_fail"):
        if not isinstance(st.get(k), list):
            st[k] = []
    return st


def _state_save(st: dict) -> None:
    try:
        WARP_GUARD_DIR.mkdir(parents=True, exist_ok=True)
        tmp = WARP_GUARD_STATE_FILE.parent / (WARP_GUARD_STATE_FILE.name + ".tmp")
        tmp.write_text(json.dumps(st, indent=2, ensure_ascii=False))
        tmp.replace(WARP_GUARD_STATE_FILE)
    except Exception as e:
        _log("ERROR", f"state_save: {e}")


def _add_tick(st: dict, tick: dict, cfg: dict) -> None:
    """Тик в окно: резать по window_minutes и жёсткому потолку диска."""
    st["ticks"].append(tick)
    cutoff = time.time() - int(cfg.get("window_minutes", 30)) * 60
    st["ticks"] = [t for t in st["ticks"]
                   if isinstance(t, dict) and t.get("ts", 0) >= cutoff][-TICKS_KEEP_MAX:]


def _add_event(st: dict, event: str, detail: str = "") -> None:
    st["events"].append({"ts": time.time(), "event": event, "detail": str(detail)[:300]})
    st["events"] = st["events"][-EVENTS_KEEP_MAX:]


# ══════════════════════════════════════════════════════════════════════════════
#  Пробы качества (один тик)
# ══════════════════════════════════════════════════════════════════════════════
def _handshake_age() -> Optional[int]:
    """Возраст последнего WireGuard-handshake через wg show, сек.
    None — интерфейса/ответа нет. Свежесть = туннель реально дышит."""
    W = _warp()
    try:
        r = W._run(["wg", "show", W.WG_INTERFACE, "latest-handshakes"],
                   capture=True, quiet=True, check=False)
    except Exception:
        return None
    out = (r.stdout or "").strip()
    if r.returncode != 0 or not out:
        return None
    try:
        latest = int(out.split()[-1])
    except (ValueError, IndexError):
        return None
    if latest <= 0:
        return None
    return max(0, int(time.time()) - latest)


def _trace_via_tunnel(timeout: int, target_ip: str) -> dict:
    """Cloudflare trace через интерфейс wg-warp (прямой IP, без DNS —
    ТСПУ-безопасно, тот же приём что _fetch_trace_meta в warp.py).
    Плюс к colo/loc/warp парсим ip= — выходной IP туннеля для TG-сводок."""
    W = _warp()
    try:
        r = W._run(["curl", "-sS", "--noproxy", "*",
                    "--interface", W.WG_INTERFACE,
                    "--max-time", str(timeout),
                    f"https://{target_ip}/cdn-cgi/trace"],
                   capture=True, check=False)
    except Exception:
        return {}
    body = r.stdout or ""

    def _f(key: str) -> Optional[str]:
        m = re.search(rf"^{key}=(.*)$", body, flags=re.MULTILINE)
        return m.group(1).strip() if m else None

    return {
        "ok": r.returncode == 0 and "colo=" in body,
        "ip": _f("ip"),
        "colo": _f("colo"),
        "loc": _f("loc"),
        "warp": _f("warp"),
    }


def _http_probe_once(timeout: int, target_ip: str) -> Optional[float]:
    """TTFB (time_starttransfer) https-зонды через туннель на Cloudflare —
    медленный ответ = деградация даже при живом handshake (кейс 12.2026).
    мс или None."""
    W = _warp()
    try:
        r = W._run(["curl", "-sS", "--noproxy", "*", "-o", "/dev/null",
                    "--interface", W.WG_INTERFACE,
                    "-w", "%{time_starttransfer}",
                    "--max-time", str(timeout),
                    f"https://{target_ip}/cdn-cgi/trace"],
                   capture=True, check=False)
    except Exception:
        return None
    if r.returncode != 0:
        return None
    try:
        return round(float((r.stdout or "").strip()) * 1000, 1)
    except (TypeError, ValueError):
        return None


def _tcp_probe_ms(ip: str, port: int, timeout: int) -> Optional[float]:
    """TCP-connect пробы для не-CF целей (SELECTIVE/RUNET): https-зонд на
    произвольный IP сертификат не пройдёт, а коннект по :443 честно меряет
    путь через туннель. мс или None."""
    t0 = time.monotonic()
    try:
        s = socket.create_connection((ip, int(port)), timeout=timeout)
        s.close()
        return round((time.monotonic() - t0) * 1000, 1)
    except OSError:
        return None


def _dns_probe(domain: str, timeout: int) -> bool:
    """Резолв узловым резолвером с таймаутом: в FULL DNS-трафик идёт через
    туннель, поэтому секундный DNS = деградация туннеля (кейс 12.2026:
    6 дней «UP» при 6.5-секундных резолвах)."""
    r = _run(["getent", "ahostsv4", domain], timeout=timeout)
    return r.returncode == 0 and bool((r.stdout or "").strip())


def _v6_underlay_alive(timeout: int = 3) -> bool:
    """Жив ли IPv6 на физической подложке (прецедент v6_adaptive: ICMP/адрес
    сам по себе — слабый сигнал). Гейт: глобальный v6-адрес на физическом
    (не туннельном) интерфейсе + реальный TCP-egress :443 по v6.
    2606:4700:4700::1111 — публичный v6 Cloudflare DNS (публичная инфра)."""
    W = _warp()
    try:
        r = W._run(["ip", "route", "show", "default"], capture=True, check=False)
        m = re.search(r"dev\s+(\S+)", r.stdout or "")
        dev = m.group(1) if m else None
        if not dev:
            return False
        if dev == W.WG_INTERFACE:
            # дефолт ушёл в туннель (FULL) — ищем физический по глобальным v6
            r2 = W._run(["ip", "-o", "-6", "addr", "show", "scope", "global"],
                        capture=True, check=False)
            devs = [ln.split()[2] for ln in (r2.stdout or "").splitlines()
                    if len(ln.split()) > 2 and ln.split()[2] != W.WG_INTERFACE]
            if not devs:
                return False
            dev = devs[0]
        r3 = W._run(["ip", "-6", "addr", "show", "dev", dev, "scope", "global"],
                    capture=True, check=False)
        if not (r3.stdout or "").strip():
            return False
        with socket.create_connection(("2606:4700:4700::1111", 443), timeout=timeout):
            return True
    except Exception:
        return False


def _active_routes() -> list:
    """Активные маршруты туннеля из state.json (warp_active_routes) —
    читаются напрямую под flock-семантикой _ext_state_load, cron-безопасно."""
    try:
        W = _warp()
        return list(W._ext_state_load().get("warp_active_routes") or [])
    except Exception:
        return []


def _pick_probe_target(cfg: dict) -> tuple[str, bool]:
    """(ip_зонда, full_mode). В FULL (сплит 0/1+128/1 или /0 в маршрутах)
    зонд — Cloudflare probe_ip: trace обязан показать warp=on. В
    SELECTIVE/RUNET цель берём ИЗ активных маршрутов (самый узкий CIDR,
    /32 приоритетно), иначе проба уйдёт мимо туннеля и «warp≠on» даст
    ложную деградацию."""
    routes = _active_routes()
    full = bool(routes) and ("0.0.0.0/1" in routes or "128.0.0.0/1" in routes
                             or "0.0.0.0/0" in routes)
    if full:
        return cfg["probe_ip"], True
    for cidr in routes:
        if str(cidr).endswith("/32"):
            return str(cidr).split("/")[0], False
    nets = []
    for cidr in routes:
        try:
            net = ipaddress.ip_network(str(cidr), strict=False)
            if net.version == 4 and net.prefixlen < 32:
                nets.append(net)
        except ValueError:
            continue
    if nets:
        nets.sort(key=lambda n: (-n.prefixlen, int(n.network_address)))
        return str(nets[0].network_address + 1), False
    return cfg["probe_ip"], False


def probe_tick(cfg: dict) -> dict:
    """Один тик пробы: сервис → handshake → зонды через туннель → DNS →
    (опц.) MTProto 5 ДЦ. Производные: tick_ok / slow."""
    W = _warp()
    t = {
        "ts": time.time(), "alive": False, "hs_age": None,
        "http_n": 0, "http_ok": 0, "http_ms": None,
        "dns_ok": None, "tg_ok": None,
        "warp_ok": False, "ip": None, "colo": None, "loc": None,
        "endpoint": None, "probe_target": None, "full_mode": None,
        "tick_ok": False, "slow": False,
    }
    try:
        t["endpoint"] = W._get_warp_endpoint_full()
    except Exception:
        pass
    if not W._warp_service_active():
        return t
    t["alive"] = True
    t["hs_age"] = _handshake_age()

    target, full = _pick_probe_target(cfg)
    t["probe_target"], t["full_mode"] = target, full
    if full:
        trace = _trace_via_tunnel(int(cfg["probe_timeout"]), target)
        t["warp_ok"] = (trace.get("warp") == "on")
        t["ip"], t["colo"], t["loc"] = trace.get("ip"), trace.get("colo"), trace.get("loc")
        for _ in range(int(cfg["probe_count"])):
            t["http_n"] += 1
            ms = _http_probe_once(int(cfg["probe_timeout"]), target)
            if ms is not None:
                t["http_ok"] += 1
                t["http_ms"] = ms if t["http_ms"] is None else round((t["http_ms"] + ms) / 2, 1)
    else:
        # SELECTIVE/RUNET: критерий «туннель несёт трафик» — коннект через
        # wg-warp к адресату из его активных маршрутов.
        trace = {}
        for _ in range(int(cfg["probe_count"])):
            t["http_n"] += 1
            ms = _tcp_probe_ms(target, int(cfg["probe_port"]), int(cfg["probe_timeout"]))
            if ms is not None:
                t["http_ok"] += 1
                t["http_ms"] = ms if t["http_ms"] is None else round((t["http_ms"] + ms) / 2, 1)
        t["warp_ok"] = t["http_ok"] >= 1

    if cfg.get("dns_probe", True):
        t["dns_ok"] = _dns_probe("cloudflare.com", int(cfg.get("dns_probe_timeout", 5)))
    if cfg.get("tg_dc_probe", False):
        try:
            from chimera.modules.warp_telegram_probe import probe_all_dcs
            t["tg_ok"] = bool(probe_all_dcs().get("ok"))
        except Exception:
            t["tg_ok"] = False

    hs_ok = (t["hs_age"] is not None and t["hs_age"] <= int(cfg["flap_handshake_age"]))
    t["tick_ok"] = bool(t["alive"] and t["warp_ok"] and t["http_ok"] >= 1 and hs_ok)
    t["slow"] = bool(t["tick_ok"] and (
        (t["http_ms"] is not None and t["http_ms"] > int(cfg["latency_ms"]))
        or t["dns_ok"] is False))
    return t


# ══════════════════════════════════════════════════════════════════════════════
#  Решающее правило («критическая масса», чистая функция)
# ══════════════════════════════════════════════════════════════════════════════
def count_flaps(ticks: list, cfg: dict) -> int:
    """Пере-handshake'ей мёртв→жив в окне (флапы): предыдущий тик с мёртвым
    handshake (нет/старше flap_handshake_age/сервис лежит), текущий — живой.
    Порог калиброван под WG rekey ~120 с (см. DEFAULT_CFG): обычный rekey
    (hs 90..125 c на тике) флапом НЕ считается."""
    age_max = int(cfg.get("flap_handshake_age", 180))
    flaps = 0
    prev_alive = None
    for t in ticks:
        if not isinstance(t, dict):
            continue
        alive_now = bool(t.get("alive")) and t.get("hs_age") is not None \
            and t["hs_age"] <= age_max
        if prev_alive is False and alive_now:
            flaps += 1
        prev_alive = alive_now
    return flaps


def evaluate_window(ticks: list, cfg: dict) -> dict:
    """Вердикт по окну проб. ЧИСТАЯ функция (юнит-тесты): пороги из конфига,
    гистерезис обеспечивается самим окном + кулдауном пересборки."""
    valid = [t for t in ticks if isinstance(t, dict)]
    fails = [t for t in valid if not t.get("tick_ok", False)]
    slows = [t for t in valid if t.get("tick_ok", False) and t.get("slow", False)]
    flaps = count_flaps(valid, cfg)
    reasons = []
    if len(fails) >= int(cfg.get("fail_ticks", 3)):
        reasons.append(
            f"провальных тиков {len(fails)} из {len(valid)} в окне "
            f"(порог {cfg.get('fail_ticks')})")
    if len(slows) >= int(cfg.get("slow_ticks", 4)):
        reasons.append(
            f"медленных тиков {len(slows)} из {len(valid)} в окне "
            f"(порог {cfg.get('slow_ticks')}): латентность/DNS")
    if flaps >= int(cfg.get("flap_max", 3)):
        reasons.append(
            f"флапов handshake {flaps} в окне (порог {cfg.get('flap_max')})")
    verdict = "DEGRADED" if reasons else ("OK" if valid else "NO_DATA")
    return {"verdict": verdict, "reasons": reasons,
            "fails": len(fails), "slows": len(slows), "flaps": flaps,
            "ticks": len(valid)}


# ══════════════════════════════════════════════════════════════════════════════
#  Кандидаты endpoint'ов («все по максимуму»: скан + кэш + история + fallback)
# ══════════════════════════════════════════════════════════════════════════════
def _collect_candidates(cfg: dict) -> list:
    """Пул кандидатов на пересборку: результат скана (если включён), кэш,
    история Endpoint Manager'а, ОТЧЁТ движка здоровья (UDP-handshake-
    верифицированные строки — TCP-слепые хостинги/пулы 8.x warpscout видит
    только движок: TCP-разведка их не находит, инцидент 29.12: все классические
    CF-диапазоны UDP-мертвы при живом TCP, а рабочие 8.34/8.6.x — TCP-слепы),
    fallback-список. Скан/кэш/история/fallback — проверены TCP-зондом;
    строки отчёта движка идут МИМО TCP-гейта (у них вердикт по настоящему
    handshake). Исключены текущий endpoint и недавние проваленные. Сорт по RTT."""
    from concurrent.futures import ThreadPoolExecutor

    W = _warp()
    current = None
    try:
        current = W._get_warp_endpoint_full()
    except Exception:
        pass
    st = _state_load()
    recent_fail = [str(x) for x in (st.get("recent_fail") or [])][-int(cfg["recent_fail_keep"]):]
    exclude = {current, ""} | set(recent_fail)

    pool: dict = {}

    def _put(ep: str, src: str, rtt: Optional[float] = None, tcp_ok: Optional[bool] = None,
             engine: bool = False):
        ep = str(ep or "").strip()
        if not ep or ep in exclude or ep in pool:
            return
        pool[ep] = {"endpoint": ep, "src": src, "rtt_ms": rtt, "tcp_ok": tcp_ok,
                    "engine": engine}

    if cfg.get("scan_on_heal", True):
        try:
            for r in W._scan_warp_endpoints(top=int(cfg["scan_top"])):
                _put(r.get("endpoint"), "scan", r.get("rtt_ms") or r.get("tcp_rtt_ms"), True)
        except Exception as e:
            _log("WARN", f"скан кандидатов упал ({e}) — фолбэк на кэш/историю")

    try:
        cache = W._endpoint_cache_load() or {}
        for e in cache.get("endpoints") or []:
            if isinstance(e, dict) and e.get("endpoint"):
                _put(e["endpoint"], "cache")
    except Exception:
        pass
    try:
        for h in W._endpoint_history_load() or []:
            if isinstance(h, dict) and h.get("endpoint"):
                _put(h["endpoint"], "history")
    except Exception:
        pass
    # Отчёт движка здоровья (handshake-верифицированные): TCP-слепые рабочие
    # endpoints попадают только сюда — движок проверял их настоящим handshake
    # и tуннельными пробами, TCP-зонд им не нужен (и вреден: отсеял бы).
    try:
        from chimera.modules import warp_endpoint_health as _eng
        _eng_state = _eng.state_load()
        for row in _eng_state.get("report") or []:
            if not isinstance(row, dict) or not row.get("endpoint"):
                continue
            verdict = str(row.get("verdict") or "")
            if verdict not in (_eng.Verdict.WORKING.value, _eng.Verdict.UNVERIFIED.value):
                continue
            _put(row["endpoint"], "engine", row.get("rtt_ms"), None, engine=True)
    except Exception:
        pass  # движка может не быть (старые установки) — остальные источники живы
    for fb in W.WARP_FALLBACK_ENDPOINTS:
        _put(fb, "fallback")

    # Непроверенные (кроме engine-строк) — быстрым TCP-зондом параллельно
    # (тот же _probe_single_endpoint).
    unprobed = [v["endpoint"] for v in pool.values()
                if v["tcp_ok"] is None and not v.get("engine")]
    if unprobed:
        with ThreadPoolExecutor(max_workers=min(24, max(1, len(unprobed)))) as ex:
            futs = {ex.submit(W._probe_single_endpoint, ep): ep for ep in unprobed}
            for fut, ep in futs.items():
                try:
                    res = fut.result(timeout=int(cfg["probe_timeout"]) + 5)
                except Exception:
                    res = None
                if res and res.get("tcp_ok"):
                    v = pool[ep]
                    v["tcp_ok"] = True
                    v["rtt_ms"] = res.get("rtt_ms")
                else:
                    pool.pop(ep, None)

    for ep in list(pool.keys()):
        v = pool[ep]
        if not v.get("engine") and not v.get("tcp_ok"):
            pool.pop(ep, None)

    cands = list(pool.values())
    cands.sort(key=lambda v: (v["rtt_ms"] is None,
                              v["rtt_ms"] if v["rtt_ms"] is not None else 10**9))
    return cands[:int(cfg["candidates_max"])]


# ══════════════════════════════════════════════════════════════════════════════
#  Гигиена: снапшот + подчистка хвостов маршрутов
# ══════════════════════════════════════════════════════════════════════════════
def _conf_keys_valid() -> tuple[bool, str]:
    """Пред-полётная валидация ключей прод-конфа (base64, 32 байта на ключ).

    False = конф повреждён (фикстурный мусор/обрезка/чужая запись). Любые
    деструктивные действия стража (down/рестарт/переприменение маршрутов)
    при битом конфе ЗАПРЕЩЕНЫ: туннель, чья сессия ещё держится в ядре,
    нельзя ронять ради конфа, который не поднимется (инцидент 29.12.2026:
    смена endpoint поверх конфа с фикстурными ключами уронила живой
    туннель без шанса на автоподъём — тесты без изоляции /etc/wireguard
    записали мусор в прод-конф)."""
    import base64
    W = _warp()
    try:
        fields = W._parse_wg_config_fields()
    except Exception as e:
        return False, f"конф не читается: {type(e).__name__}: {e}"
    if not fields or not fields.get("private_key") or not fields.get("public_key"):
        return False, "в конфе нет ключей Interface/Peer"
    for name in ("private_key", "public_key"):
        raw = str(fields[name]).strip()
        try:
            if len(base64.b64decode(raw, validate=True)) != 32:
                return False, f"{name}: не base64-ключ 32 байт"
        except Exception:
            return False, f"{name}: не base64"
    return True, ""


def _rebuild_conf_from_profile() -> tuple[bool, str]:
    """Самолечение конфа: каноническая пересборка wg-warp.conf из живого
    wgcf-профиля (ровно конвейер install_warp: _inject_table_off +
    _ensure_persistent_keepalive) — БЕЗ перерегистрации wgcf (решение
    владельца: 429 при повторных регистрациях). Endpoint переносится из
    текущего конфа; ключи валидируются ДО записи; запись 0600. Секреты
    не логируются."""
    W = _warp()
    try:
        if not WARP_GUARD_WGCF_PROFILE.exists():
            return False, f"профиль {WARP_GUARD_WGCF_PROFILE} не найден"
        profile = WARP_GUARD_WGCF_PROFILE.read_text(errors="replace")
        conf = W._ensure_persistent_keepalive(W._inject_table_off(profile))
        # Endpoint: переносим из текущего конфа (постоянный), если читается
        try:
            cur = W._parse_wg_config_fields()
            ep = (cur or {}).get("endpoint")
            if ep:
                import re as _re
                conf = _re.sub(r"^Endpoint\s*=\s*\S+", f"Endpoint = {ep}",
                               conf, flags=_re.MULTILINE)
        except Exception:
            pass  # endpoint профиля (engage…) — тоже честный кандидат
        ok, why = _conf_keys_valid_text(conf)
        if not ok:
            return False, f"пересобранный конф не проходит валидацию ({why})"
        W.WG_CONFIG.write_text(conf)
        W.WG_CONFIG.chmod(0o600)
        return True, "конф пересобран из wgcf-профиля (без перерегистрации)"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


def _conf_keys_valid_text(conf_text: str) -> tuple[bool, str]:
    """Валидация ключей ТЕКСТА конфа (для самолечения: проверяем ДО записи).
    Тот же контракт, что _conf_keys_valid, но без чтения прод-файла."""
    import base64
    import re as _re
    priv = _re.search(r"^PrivateKey\s*=\s*(\S+)", conf_text, _re.MULTILINE)
    pub = _re.search(r"^PublicKey\s*=\s*(\S+)", conf_text, _re.MULTILINE)
    if not (priv and pub):
        return False, "нет строк PrivateKey/PublicKey"
    for label, m in (("PrivateKey", priv), ("PublicKey", pub)):
        try:
            if len(base64.b64decode(m.group(1), validate=True)) != 32:
                return False, f"{label}: не base64-ключ 32 байт"
        except Exception:
            return False, f"{label}: не base64"
    return True, ""


def _snapshot(cfg: dict) -> Optional[Path]:
    """Снапшот до пересборки (БЕЗ секретов: endpoint-строка, маршруты,
    resolv.conf, orig-маршрут; приватный ключ wg НЕ читаем — SECURITY.md)."""
    W = _warp()
    try:
        WARP_GUARD_SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
        routes = []
        try:
            r = W._run(["ip", "route", "show", "dev", W.WG_INTERFACE],
                       capture=True, check=False)
            routes = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()]
        except Exception:
            pass
        snap = {
            "ts": time.time(),
            "endpoint": W._get_warp_endpoint_full(),
            "active_routes_state": _active_routes(),
            "routes_via_wg_now": routes,
            "v6_alive": _v6_underlay_alive() if cfg.get("ipv6_check", True) else None,
            "service_active": W._warp_service_active(),
        }
        try:
            resolv = Path("/etc/resolv.conf")
            snap["resolv_conf"] = resolv.read_text(errors="replace")[:2000] if resolv.exists() else ""
        except Exception:
            snap["resolv_conf"] = ""
        try:
            orig = W.ORIG_ROUTE_FILE
            snap["orig_route_file"] = orig.read_text(errors="replace")[:500] if orig.exists() else ""
        except Exception:
            snap["orig_route_file"] = ""
        p = WARP_GUARD_SNAPSHOT_DIR / f"{int(time.time())}.json"
        p.write_text(json.dumps(snap, indent=2, ensure_ascii=False))
        # потолок снапшотов
        snaps = sorted(WARP_GUARD_SNAPSHOT_DIR.glob("*.json"))
        for old in snaps[:-SNAPSHOTS_KEEP_MAX]:
            old.unlink(missing_ok=True)
        return p
    except Exception as e:
        _log("WARN", f"снапшот не удался: {e}")
        return None


def _hygiene_sweep_routes(desired: list, cfg: dict) -> int:
    """Подчистка СТАРЫХ маршрутов через wg-warp, которых новый (перепримененный
    режимом) набор не содержит — хвосты после падений/смен режимов. Вызывается
    ПОСЛЕ успешной смены endpoint'а (desired = перепримененные маршруты), так
    что удаляет только лишнее. v6-маршруты через wg-warp чистятся при
    мёртвой v6-подложке (чёрный ход в мёртвый /0); при живой — не трогаем
    (могут быть осознанными). Возвращает число удалённых."""
    W = _warp()
    removed = 0
    want = {str(c).strip() for c in (desired or [])}
    try:
        r = W._run(["ip", "route", "show", "dev", W.WG_INTERFACE],
                   capture=True, check=False)
        for line in (r.stdout or "").splitlines():
            dest = line.strip().split()[0] if line.strip() else ""
            if not dest or dest in want:
                continue
            W._run(["ip", "route", "del", dest, "dev", W.WG_INTERFACE],
                   capture=True, quiet=True, check=False)
            removed += 1
            _log("INFO", f"гигиена: снят висячий v4-маршрут {dest}")
    except Exception as e:
        _log("WARN", f"v4-зачистка: {e}")
    if cfg.get("ipv6_check", True) and _v6_underlay_alive() is False:
        try:
            r = W._run(["ip", "-6", "route", "show", "dev", W.WG_INTERFACE],
                       capture=True, check=False)
            for line in (r.stdout or "").splitlines():
                dest = line.strip().split()[0] if line.strip() else ""
                if not dest:
                    continue
                W._run(["ip", "-6", "route", "del", dest, "dev", W.WG_INTERFACE],
                       capture=True, quiet=True, check=False)
                removed += 1
                _log("INFO", f"гигиена: снят v6-маршрут через wg-warp при мёртвой v6 ({dest})")
        except Exception as e:
            _log("WARN", f"v6-зачистка: {e}")
    return removed


# ══════════════════════════════════════════════════════════════════════════════
#  Пересборка (полная гигиена) — неинтерактивная, стадийная
# ══════════════════════════════════════════════════════════════════════════════
def _heal_gate(st: dict, cfg: dict, force: bool = False) -> dict:
    """Гейт пинг-понга: кулдаун + лимит пересборок в час."""
    now = time.time()
    bucket = time.strftime("%Y-%m-%d %H")
    if st.get("hour_bucket") != bucket:
        st["hour_bucket"] = bucket
        st["hour_rebuilds"] = 0
    if not force and st.get("last_heal_ts"):
        left = int(cfg["cooldown_minutes"]) * 60 - (now - st["last_heal_ts"])
        if left > 0:
            return {"ok": False, "reason": f"кулдаун: ещё {int(left // 60)} мин "
                    f"(лимит {cfg['cooldown_minutes']} мин между пересборками)"}
    if st.get("hour_rebuilds", 0) >= int(cfg["max_rebuilds_per_hour"]):
        return {"ok": False, "reason": f"лимит {cfg['max_rebuilds_per_hour']} "
                "пересборок/час исчерпан — продолжу в следующем часе"}
    return {"ok": True}


def _tg_text_heal(rep: dict) -> str:
    lines = ["<b>WARP Guard — туннель пересобран</b>", ""]
    old, new = rep.get("old_endpoint") or "?", rep.get("new_endpoint") or "?"
    lines.append(f"Endpoint: <code>{old}</code> → <code>{new}</code>")
    old_c, new_c = rep.get("old_colo"), rep.get("new_colo")
    if old_c or new_c:
        lines.append(f"Colo выхода: {old_c or '?'} → {new_c or '?'}")
    old_i, new_i = rep.get("old_ip"), rep.get("new_ip")
    if old_i or new_i:
        lines.append(f"IP выхода: <code>{old_i or '?'}</code> → <code>{new_i or '?'}</code>")
    if rep.get("swept"):
        lines.append(f"Гигиена маршрутов: снято хвостов — {rep['swept']}")
    lines.append(f"Кандидатов проверено: {rep.get('tried', 0)}")
    lines.append(f"<i>{socket_hostname()} · {rep.get('reason', '')}</i>")
    return "\n".join(lines)


def _heal(cfg: dict, st: dict, dry_run: bool, reason: str) -> dict:
    """Стадийная пересборка: снапшот → кандидаты → смена endpoint (штатный
    неинтерактивный путь с commit-confirm) → подчистка хвостов → контрольные
    тики. Кандидат не подтвердился — в recent_fail и следующий; все мимо —
    честный отказ без шторма."""
    W = _warp()
    rep = {"healed": False, "old_endpoint": None, "new_endpoint": None,
           "old_colo": None, "new_colo": None, "old_ip": None, "new_ip": None,
           "tried": 0, "candidates": [], "swept": 0, "errors": [], "reason": reason}

    old_ep = None
    try:
        old_ep = W._get_warp_endpoint_full()
    except Exception:
        pass
    rep["old_endpoint"] = old_ep
    last_tick = st["ticks"][-1] if st.get("ticks") else {}
    rep["old_colo"], rep["old_ip"] = last_tick.get("colo"), last_tick.get("ip")

    if dry_run:
        # сухой прогон: только констатируем состояние конфа (чтение, без записей)
        ok_keys, why_bad = _conf_keys_valid()
        rep["conf_preflight"] = "ok" if ok_keys else f"invalid: {why_bad}"
        cands = _collect_candidates(cfg)
        rep["candidates"] = [c["endpoint"] for c in cands]
        rep["plan_only"] = True
        _log("INFO", f"[{reason}] DRY-RUN пересборки: кандидаты {rep['candidates']} "
                     f"(conf: {rep['conf_preflight']})")
        return rep

    snap = _snapshot(cfg)
    if snap:
        rep["snapshot"] = str(snap)

    lock = None
    try:
        WARP_GUARD_DIR.mkdir(parents=True, exist_ok=True)
        lock = WARP_GUARD_LOCK_FILE.open("w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock.close()
            rep["errors"].append("пересборка уже идёт (lock) — пропуск")
            return rep
    except Exception as e:
        rep["errors"].append(f"lock не взят: {e}")
        return rep

    try:
        # ── ПРЕД-ПОЛЁТ: валидация ключей конфа ДО любых деструктивных действий ──
        # Битый конф + смена endpoint = туннель роняется без шанса на подъём
        # (инцидент 29.12.2026: фикстурные ключи в прод-конфе — тесты без
        # изоляции /etc/wireguard). Самолечение: каноническая пересборка из
        # wgcf-профиля (без перерегистрации); не вышло — честный отказ БЕЗ
        # сноса туннеля (ядро ещё держит живую сессию).
        ok_keys, why_bad = _conf_keys_valid()
        if not ok_keys:
            fixed, fix_msg = _rebuild_conf_from_profile()
            if fixed:
                rep["conf_preflight"] = f"rebuilt: {fix_msg} (причина: {why_bad})"
                _log("WARN", f"[{reason}] конф повреждён ({why_bad}) — {fix_msg}")
            else:
                rep["conf_preflight"] = f"unrepairable: {fix_msg} (причина: {why_bad})"
                rep["errors"].append(f"конф повреждён ({why_bad}), пересборка из "
                                     f"профиля не удалась ({fix_msg}) — лечение "
                                     "отменено, туннель не тронут")
                _log("ERROR", f"[{reason}] {rep['errors'][-1]}")
                return rep

        st["state"] = "healing"
        _state_save(st)
        cands = _collect_candidates(cfg)
        rep["candidates"] = [c["endpoint"] for c in cands]
        if not cands:
            rep["errors"].append("кандидатов нет (скан/кэш/fallback пусты после исключений)")
            return rep

        for cand in cands:
            rep["tried"] += 1
            ep = cand["endpoint"]
            _log("INFO", f"[{reason}] кандидат {ep} (src={cand['src']}, "
                         f"rtt={cand.get('rtt_ms')}) — смена endpoint...")
            try:
                ok = W._change_warp_endpoint(ep, interactive=False)
            except Exception as e:
                ok = False
                rep["errors"].append(f"смена на {ep}: {e}")
            if not ok:
                rep["recent_fail_new"] = ep
                continue
            # контрольные тики нового endpoint'а
            good = True
            for i in range(int(cfg["verify_ticks"])):
                tick = probe_tick(cfg)
                if not tick.get("tick_ok"):
                    good = False
                    rep["errors"].append(
                        f"кандидат {ep}: контрольный тик {i + 1}/{cfg['verify_ticks']} "
                        f"провален (alive={tick.get('alive')}, warp_ok={tick.get('warp_ok')}, "
                        f"http={tick.get('http_ok')}/{tick.get('http_n')}, hs_age={tick.get('hs_age')})")
                    break
                time.sleep(2)
            if good:
                rep["healed"] = True
                rep["new_endpoint"] = ep
                rep["new_colo"] = tick.get("colo")
                rep["new_ip"] = tick.get("ip")
                # последняя зелёная контрольная проба — семя чистого окна
                # (см. reset окна в run_once: свидетельства старого endpoint'а
                # и рестарта гигиены не должны судить новый endpoint)
                rep["verify_tick"] = tick
                # гигиена: хвосты маршрутов, которых новый режим не внёс
                desired = _active_routes()
                rep["swept"] = _hygiene_sweep_routes(desired, cfg)
                return rep
            # кандидат хуже — вернуть прежний endpoint (best effort) и дальше
            rep["recent_fail_new"] = ep
            if old_ep and old_ep != ep:
                try:
                    W._change_warp_endpoint(old_ep, interactive=False)
                except Exception as e:
                    rep["errors"].append(f"возврат на {old_ep}: {e}")
        return rep
    finally:
        try:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()
        except Exception:
            pass


# ══════════════════════════════════════════════════════════════════════════════
#  Один проход стража (cron/CLI)
# ══════════════════════════════════════════════════════════════════════════════
def status_report() -> dict:
    """Сводка из state/конфига БЕЗ проб и записей (CLI --status, TUI)."""
    cfg = load_cfg()
    st = _state_load()
    W = _warp()
    rep = {
        "cfg_enabled": cfg["enabled"], "auto_heal": cfg["auto_heal"],
        "dry_run": cfg["dry_run"], "interval_minutes": cfg["interval_minutes"],
        "cron_installed": WARP_GUARD_CRON_FILE.exists(),
        "state": st.get("state"), "last_check_ts": st.get("last_check_ts"),
        "last_heal_ts": st.get("last_heal_ts"),
        "hour_rebuilds": st.get("hour_rebuilds", 0),
        "ticks_in_window": len(st.get("ticks") or []),
        "recent_fail": list(st.get("recent_fail") or []),
        "last_heal": (st.get("heal_history") or [{}])[-1] if st.get("heal_history") else None,
        "v6_alive": (_v6_underlay_alive() if cfg.get("ipv6_check", True) else None),
        "warp_installed": False, "endpoint": None,
    }
    try:
        rep["warp_installed"] = bool(W._warp_is_installed())
        rep["endpoint"] = W._get_warp_endpoint_full()
    except Exception:
        pass
    ev = evaluate_window(st.get("ticks") or [], cfg)
    rep["verdict"] = ev["verdict"]
    rep["reasons"] = ev["reasons"]
    return rep


def run_once(mode: str = "auto", dry_run: Optional[bool] = None,
             reason: str = "cron", force_heal: bool = False) -> dict:
    """Один проход стража. mode='auto' — проба + оценка + (по конфигу) гигиена;
    mode='check' — проба и оценка без действий; mode='heal' — как auto, но
    кулдаун обходится (ручная команда владельца), лимит/час соблюдается.
    Отчёт — warp-guard-last.json, журнал — chimera-warp-guard.log."""
    W = _warp()
    cfg = load_cfg()
    dry = cfg["dry_run"] if dry_run is None else bool(dry_run)
    _rotate_log(int(cfg["log_retention_lines"]))

    rep = {"ts": time.time(), "mode": mode, "reason": reason, "dry_run": dry}

    if not W._warp_is_installed():
        rep["verdict"] = "SKIP"
        rep["note"] = "WARP не установлен — стражу нечего сторожить"
        try:
            WARP_GUARD_DIR.mkdir(parents=True, exist_ok=True)
            WARP_GUARD_LAST_FILE.write_text(json.dumps(rep, indent=2, ensure_ascii=False))
        except Exception:
            pass
        _log("INFO", f"[{reason}] SKIP: WARP не установлен")
        return rep

    st = _state_load()
    prev_state = st.get("state", "healthy")
    tick = probe_tick(cfg)
    _add_tick(st, tick, cfg)
    ev = evaluate_window(st["ticks"], cfg)
    rep["tick"] = {k: tick.get(k) for k in
                   ("alive", "hs_age", "http_n", "http_ok", "http_ms", "dns_ok",
                    "tg_ok", "warp_ok", "ip", "colo", "endpoint",
                    "probe_target", "full_mode", "tick_ok", "slow")}
    rep["verdict"] = ev["verdict"]
    rep["reasons"] = ev["reasons"]
    rep["window"] = {k: ev[k] for k in ("fails", "slows", "flaps", "ticks")}
    st["last_check_ts"] = tick["ts"]

    heal_info = None
    if mode in ("auto", "heal") and ev["verdict"] == "DEGRADED" \
            and (cfg["enabled"] or mode == "heal"):
        if not cfg["auto_heal"] and mode != "heal":
            rep["note"] = "auto_heal выключен — только оповещение"
            _log("WARN", f"[{reason}] DEGRADED, но auto_heal выключен")
        else:
            gate = _heal_gate(st, cfg, force=(mode == "heal"))
            if gate["ok"]:
                heal_info = _heal(cfg, st, dry_run=dry, reason=reason)
                rep["heal"] = {k: heal_info.get(k) for k in
                               ("healed", "old_endpoint", "new_endpoint", "old_colo",
                                "new_colo", "old_ip", "new_ip", "tried",
                                "candidates", "swept", "errors", "plan_only")}
            else:
                rep["note"] = f"пересборка отложена: {gate['reason']}"
                _log("INFO", f"[{reason}] {rep['note']}")

    # ── события/история/state ──
    now = time.time()
    if heal_info:
        if heal_info.get("healed"):
            st["state"] = "healthy"
            st["last_heal_ts"] = now
            st["hour_rebuilds"] = st.get("hour_rebuilds", 0) + 1
            hist = {"ts": now, "old": heal_info.get("old_endpoint"),
                    "new": heal_info.get("new_endpoint"),
                    "old_colo": heal_info.get("old_colo"),
                    "new_colo": heal_info.get("new_colo"),
                    "old_ip": heal_info.get("old_ip"),
                    "new_ip": heal_info.get("new_ip"),
                    "swept": heal_info.get("swept", 0), "reason": reason}
            st.setdefault("heal_history", []).append(hist)
            st["heal_history"] = st["heal_history"][-HEAL_HISTORY_KEEP_MAX:]
            _add_event(st, "heal_ok",
                       f"{hist['old']} → {hist['new']} (colo {hist['old_colo']}→{hist['new_colo']})")
            # Сброс окна проб при УСПЕШНОЙ пересборке. Окно — свидетельства
            # СТАРОГО endpoint'а и самого рестарта гигиены (провальные тики
            # до смены + флапы handshake при рестарте сервиса): судить по ним
            # НОВЫЙ endpoint — класс ложного «degraded сразу после heal»
            # (PL/NL 29.12.2026: heal_ok → healthy→degraded через 2.5 мин,
            # ложный TG-алерт «деградация», окно старело бы ещё ~30 мин).
            # Новый endpoint уже прошёл verify_ticks зелёных контрольных проб
            # внутри _heal — окно стартует с последней зелёной пробы; если
            # новый endpoint тоже плох, следующие cron-тики честно наберут
            # деградацию заново (reset не маскирует реальные проблемы).
            st["ticks"] = []
            vt = heal_info.get("verify_tick")
            if isinstance(vt, dict) and vt.get("tick_ok"):
                _add_tick(st, vt, cfg)
        elif heal_info.get("plan_only"):
            st["state"] = prev_state  # dry-run ничего не решает
        elif heal_info.get("tried", 0) > 0:
            st["state"] = "degraded"
            st["hour_rebuilds"] = st.get("hour_rebuilds", 0) + 1
            _add_event(st, "heal_fail", "; ".join(heal_info.get("errors") or ["кандидаты исчерпаны"]))
        else:
            st["state"] = "degraded"
            _add_event(st, "heal_blocked", "; ".join(heal_info.get("errors") or ["пересборка не начиналась"]))
    elif ev["verdict"] == "DEGRADED":
        st["state"] = "degraded"
    elif ev["verdict"] == "OK":
        st["state"] = "healthy"

    # проваленные кандидаты — в recent_fail (дедуп, потолок из конфига)
    if heal_info and heal_info.get("recent_fail_new"):
        rf = [x for x in st.get("recent_fail", []) if x != heal_info["recent_fail_new"]]
        rf.append(heal_info["recent_fail_new"])
        st["recent_fail"] = rf[-int(cfg["recent_fail_keep"]):]

    if st["state"] != prev_state:
        _add_event(st, f"state_{prev_state}→{st['state']}",
                   f"verdict={ev['verdict']}; " + "; ".join(ev["reasons"] or []))
    _state_save(st)

    # ── журнал ──
    if ev["verdict"] == "OK" and st["state"] == "healthy" and not heal_info:
        if (not cfg["quiet_when_ok"]) or reason != "cron" or dry:
            _log("INFO", f"[{reason}] OK: туннель здоров "
                         f"(endpoint={tick.get('endpoint')}, hs_age={tick.get('hs_age')}с, "
                         f"http={tick.get('http_ok')}/{tick.get('http_n')} за "
                         f"{tick.get('http_ms')}мс, dns={tick.get('dns_ok')})")
    else:
        if ev["verdict"] == "DEGRADED":
            _log("WARN", f"[{reason}] DEGRADED: " + "; ".join(ev["reasons"]))
        for e in (heal_info or {}).get("errors") or []:
            _log("ERROR", f"[{reason}] {e}")
        if heal_info and heal_info.get("healed"):
            _log("INFO", f"[{reason}] HEALED: {heal_info.get('old_endpoint')} → "
                         f"{heal_info.get('new_endpoint')} (проверено кандидатов: "
                         f"{heal_info.get('tried')}, хвостов снято: {heal_info.get('swept')})")
        elif heal_info and not heal_info.get("healed") and not heal_info.get("plan_only"):
            _log("ERROR", f"[{reason}] пересборка НЕ удалась "
                          f"(кандидатов проверено: {heal_info.get('tried')})")

    # ── Telegram (штатный админский бот Химеры) ──
    if cfg["notify_tg"] and not dry:
        if ev["verdict"] == "DEGRADED" and prev_state != "degraded":
            lines = ["<b>WARP Guard — деградация туннеля</b>", ""]
            lines += [f"• {r}" for r in ev["reasons"]]
            lines.append(f"Endpoint: <code>{tick.get('endpoint') or '?'}</code>")
            if tick.get("colo"):
                lines.append(f"Colo выхода: {tick['colo']}" +
                             (f" ({tick['loc']})" if tick.get("loc") else ""))
            if tick.get("ip"):
                lines.append(f"IP выхода: <code>{tick['ip']}</code>")
            lines.append(f"Handshake: {tick.get('hs_age')} сек · "
                         f"пробы: {tick.get('http_ok')}/{tick.get('http_n')} "
                         f"за {tick.get('http_ms')} мс · DNS: {tick.get('dns_ok')}")
            if rep.get("note"):
                lines.append(rep["note"])
            elif heal_info:
                lines.append("Авто-гигиена запущена — отчёт следом.")
            lines.append(f"<i>{socket_hostname()} · {reason}</i>")
            _tg_notify("warp_guard", "\n".join(lines))
        elif ev["verdict"] == "DEGRADED" and prev_state == "degraded":
            pass  # уже сигнализировали — не спамим каждый тик
        if heal_info and heal_info.get("healed"):
            _tg_notify("warp_guard", _tg_text_heal(heal_info))
        elif heal_info and not heal_info.get("healed") and not heal_info.get("plan_only"):
            lines = ["<b>WARP Guard — пересборка НЕ удалась</b>", ""]
            lines.append(f"Endpoint остался: <code>{tick.get('endpoint') or '?'}</code>")
            lines += [f"• {e}" for e in (heal_info.get("errors") or [])[:5]]
            lines.append("Дальше: cooldown/лимиты держат паузу; проверьте пул кандидатов "
                         "(WARP → Endpoint Manager → скан).")
            lines.append(f"<i>{socket_hostname()} · {reason}</i>")
            _tg_notify("warp_guard", "\n".join(lines))
        if (cfg["notify_recovery"] and ev["verdict"] == "OK"
                and prev_state == "degraded" and not heal_info):
            lines = ["<b>WARP Guard — туннель нормализовался</b>", ""]
            lines.append(f"Endpoint: <code>{tick.get('endpoint') or '?'}</code> · "
                         f"hs_age={tick.get('hs_age')}с · "
                         f"пробы {tick.get('http_ok')}/{tick.get('http_n')} "
                         f"за {tick.get('http_ms')} мс")
            lines.append(f"<i>{socket_hostname()} · {reason}</i>")
            _tg_notify("warp_guard", "\n".join(lines))

    # ── отчёт на диск ──
    try:
        WARP_GUARD_DIR.mkdir(parents=True, exist_ok=True)
        WARP_GUARD_LAST_FILE.write_text(json.dumps(rep, indent=2, ensure_ascii=False))
    except Exception:
        pass

    return rep


# ══════════════════════════════════════════════════════════════════════════════
#  Расписание (cron.d + обёртка — паттерн geo_guard)
# ══════════════════════════════════════════════════════════════════════════════
def is_installed() -> bool:
    return WARP_GUARD_CRON_FILE.exists()


def _installer_root() -> Path:
    p = Path(__file__).resolve()
    for parent in p.parents:
        if (parent / "main.py").exists():
            return parent
    return Path("/opt/chimera")


def _find_python() -> str:
    return sys.executable or "/usr/bin/python3"


def install(cfg: dict | None = None) -> tuple:
    """Ставит cron-расписание по interval_minutes (режим auto: проба+гигиена
    по тумблерам конфига). Идемпотентно: повторная установка перезаписывает."""
    try:
        cfg = cfg or load_cfg()
        interval = int(cfg.get("interval_minutes", 5))
        root = _installer_root()
        python = _find_python()

        WARP_GUARD_CRON_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
        WARP_GUARD_CRON_SCRIPT.write_text(f"""#!/bin/bash
# chimera-warp-guard.sh — страж туннеля WARP (Chimera warp_guard)
export PYTHONPATH="{root}:$PYTHONPATH"
{python} -c "
import sys
sys.path.insert(0, '{root}')
from chimera.modules.warp_guard import run_once
run_once(mode='auto', reason='cron')
" 2>>/var/log/chimera-warp-guard.log
""", encoding="utf-8")
        WARP_GUARD_CRON_SCRIPT.chmod(0o750)

        WARP_GUARD_CRON_FILE.parent.mkdir(parents=True, exist_ok=True)
        if interval <= 59:
            sched = f"*/{interval}"
        else:
            hours = max(1, 1440 // interval)
            sched = f"0 0/{hours}"
        WARP_GUARD_CRON_FILE.write_text(
            "# chimera-warp-guard — страж туннеля WARP (Chimera)\n"
            f"{sched} * * * * root {WARP_GUARD_CRON_SCRIPT} "
            ">>/var/log/chimera-warp-guard.log 2>&1\n",
            encoding="utf-8")
        WARP_GUARD_CRON_FILE.chmod(0o644)
        _log("INFO", f"установлен: cron каждые {interval} мин (mode=auto)")
        return True, (f"WARP Guard установлен: каждые {interval} мин "
                      f"(enabled={cfg.get('enabled')}, auto_heal={cfg.get('auto_heal')}, "
                      f"dry_run={cfg.get('dry_run')})")
    except Exception as e:
        return False, f"Ошибка установки: {e}"


def uninstall() -> tuple:
    """Снимает расписание (конфиг/state/отчёты/журнал остаются)."""
    try:
        for p in (WARP_GUARD_CRON_FILE, WARP_GUARD_CRON_SCRIPT):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        _log("INFO", "удалён (cron + обёртка; конфиг/state/отчёты сохранены)")
        return True, "WARP Guard удалён (конфиг и state сохранены)"
    except Exception as e:
        return False, f"Ошибка удаления: {e}"


# ══════════════════════════════════════════════════════════════════════════════
#  TUI (рамки/боксы box_renderer — стиль проекта)
# ══════════════════════════════════════════════════════════════════════════════
def _box():
    """Импорт боксов (лениво — cron вообще не тянет рендерер)."""
    from chimera.modules.box_renderer import (
        _box_top, _box_row, _box_sep, _box_bottom,
    )
    return _box_top, _box_row, _box_sep, _box_bottom


def _state_label(state: str) -> str:
    return {
        "healthy": "ЗДОРОВ",
        "degraded": "ДЕГРАДАЦИЯ",
        "healing": "ПЕРЕСОБОРКА",
    }.get(state, state or "?")


def do_warp_guard_menu() -> None:
    """TUI-меню стража (WARP → Страж туннеля WARP)."""
    top, row, sep, bottom = _box()
    while True:
        cfg = load_cfg()
        rep = status_report()
        ticks = _state_load().get("ticks") or []
        last_tick = ticks[-1] if ticks else {}

        top("СТРАЖ ТУННЕЛЯ WARP (warp_guard)")
        row()
        row(f"  Состояние: {_state_label(rep.get('state'))}"
            f"   Вердикт окна: {rep.get('verdict')}")
        row(f"  Endpoint:  {rep.get('endpoint') or '?'}")
        if last_tick.get("colo"):
            row(f"  Colo/IP:   {last_tick.get('colo')} / {last_tick.get('ip') or '?'}")
        if last_tick.get("hs_age") is not None:
            row(f"  Handshake: {last_tick.get('hs_age')} сек · "
                f"пробы {last_tick.get('http_ok')}/{last_tick.get('http_n')}"
                + (f" за {last_tick.get('http_ms')} мс" if last_tick.get("http_ms") else ""))
        row(f"  IPv6 подложка: {rep.get('v6_alive') and 'жива' or 'нет/не проверяется'}")
        row(f"  Cron: {'установлен' if rep.get('cron_installed') else 'НЕТ'} · "
            f"каждые {cfg['interval_minutes']} мин · "
            f"auto_heal {'ВКЛ' if cfg['auto_heal'] else 'ВЫКЛ'}"
            + (" · DRY-RUN" if cfg["dry_run"] else ""))
        if rep.get("last_heal"):
            lh = rep["last_heal"]
            row(f"  Последняя пересборка: {lh.get('old')} → {lh.get('new')}")
        if rep.get("reasons"):
            for r in rep["reasons"][:3]:
                row(f"  ⚠ {r}")
        row()
        sep()
        row("  1   Тик сейчас (пробы + оценка)")
        row("  2   Пересборка туннеля сейчас (гигиена + новый endpoint)")
        row("  3   Настройки (тумблеры/пороги)")
        row("  4   Журнал стража")
        row()
        row("  0   ← Назад")
        bottom()
        try:
            ch = input("Выбор: ").strip()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "q", "Q", ""):
            return
        if ch == "1":
            rep = run_once(mode="check", reason="manual")
            print(f"\nВердикт: {rep.get('verdict')}"
                  + (f" — {'; '.join(rep.get('reasons') or [])}" if rep.get("reasons") else ""))
            input("\nНажмите Enter...")
        elif ch == "2":
            ans = input("  Провести пересборку (гигиена + смена endpoint)? [y/N]: ").strip().lower()
            if ans == "y":
                rep = run_once(mode="heal", reason="manual", force_heal=True)
                h = rep.get("heal") or {}
                if h.get("healed"):
                    print(f"\nПересборка успешна: {h.get('old_endpoint')} → {h.get('new_endpoint')}")
                elif h.get("plan_only"):
                    print(f"\nDRY-RUN план: кандидаты {h.get('candidates')}")
                else:
                    print(f"\nПересборка НЕ удалась: {'; '.join(h.get('errors') or [])}")
                input("\nНажмите Enter...")
        elif ch == "3":
            _settings_menu()
        elif ch == "4":
            _show_log()
        else:
            print("Неверный выбор.")
            time.sleep(1)


def _settings_menu() -> None:
    """Тумблеры/пороги стража (паттерн _settings_menu geo_guard)."""
    top, row, sep, bottom = _box()
    TOGGLES = [
        ("enabled", "мастер-выключатель стража"),
        ("auto_heal", "авто-гигиена при деградации"),
        ("dry_run", "сухой режим (только план)"),
        ("scan_on_heal", "скан кандидатов перед пересборкой"),
        ("dns_probe", "DNS-проба"),
        ("tg_dc_probe", "MTProto-проба 5 ДЦ Telegram"),
        ("ipv6_check", "детект v6-подложки + v6-гигиена"),
        ("notify_tg", "уведомления в TG (админский бот Химеры)"),
        ("notify_recovery", "слать «нормализовался»"),
        ("quiet_when_ok", "тихий cron (без OK-строк в журнале)"),
    ]
    INTS = [
        ("interval_minutes", "интервал cron, мин", 1, 1440),
        ("window_minutes", "окно анализа, мин", 5, 720),
        ("fail_ticks", "провальных тиков до деградации", 1, 20),
        ("slow_ticks", "медленных тиков до деградации", 1, 30),
        ("latency_ms", "порог медленной пробы, мс", 100, 60000),
        ("flap_handshake_age", "мёртвый handshake старше, сек (WG rekey 120с — при cron */5 держи ≥150)", 30, 3600),
        ("flap_max", "флапов handshake до деградации", 1, 20),
        ("cooldown_minutes", "кулдаун между пересборками, мин", 0, 1440),
        ("max_rebuilds_per_hour", "лимит пересборок/час", 1, 12),
        ("candidates_max", "кандидатов на пересборку", 1, 10),
        ("verify_ticks", "контрольных тиков после смены", 1, 5),
        ("scan_top", "топ скана", 1, 30),
    ]
    while True:
        cfg = load_cfg()
        top("СТРАЖ WARP — НАСТРОЙКИ")
        row()
        for i, (k, label) in enumerate(TOGGLES, 1):
            val = "ВКЛ" if cfg.get(k) else "ВЫКЛ"
            row(f"  {i:>2}  {label}: {val}")
        base = len(TOGGLES)
        for i, (k, label, lo, hi) in enumerate(INTS, base + 1):
            row(f"  {i:>2}  {label}: {cfg.get(k)}  ({lo}..{hi})")
        row()
        row("  0   ← Назад (конфиг: " + str(WARP_GUARD_CONFIG_FILE) + ")")
        bottom()
        try:
            ch = input("Номер тумблера/порога (0 — назад): ").strip()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "q", "Q", ""):
            return
        try:
            n = int(ch)
        except ValueError:
            continue
        if 1 <= n <= len(TOGGLES):
            k = TOGGLES[n - 1][0]
            cfg[k] = not bool(cfg.get(k))
            save_cfg(cfg)
            print(f"  {TOGGLES[n-1][1]}: {'ВКЛ' if cfg[k] else 'ВЫКЛ'}")
        elif len(TOGGLES) + 1 <= n <= len(TOGGLES) + len(INTS):
            k, label, lo, hi = INTS[n - len(TOGGLES) - 1]
            raw = input(f"  {label} [{lo}..{hi}] (тек. {cfg.get(k)}): ").strip()
            try:
                v = int(raw)
                if lo <= v <= hi:
                    cfg[k] = v
                    save_cfg(cfg)
                    print(f"  {label}: {v}")
                else:
                    print(f"  Вне диапазона {lo}..{hi} — не сохранено.")
            except ValueError:
                print("  Не число — не сохранено.")
        # иначе — тихо к перерисовке


def _show_log() -> None:
    """Хвост журнала стража."""
    top, row, sep, bottom = _box()
    top("ЖУРНАЛ СТРАЖА WARP (последние 40)")
    row()
    try:
        lines = WARP_GUARD_LOG_FILE.read_text(errors="replace").splitlines()[-40:]
    except Exception:
        lines = ["(журнала ещё нет)"]
    for ln in lines:
        row("  " + ln)
    row()
    bottom()
    input("\nНажмите Enter...")


# ══════════════════════════════════════════════════════════════════════════════
#  CLI (main.py --warp-guard*)
# ══════════════════════════════════════════════════════════════════════════════
def _cli_report(rep: dict) -> str:
    lines = [f"WARP Guard — вердикт: {rep.get('verdict', '?')}"]
    if rep.get("reasons"):
        lines += [f"  • {r}" for r in rep["reasons"]]
    tick = rep.get("tick") or {}
    if tick:
        lines.append(
            f"  тик: alive={tick.get('alive')} hs_age={tick.get('hs_age')}с "
            f"http={tick.get('http_ok')}/{tick.get('http_n')}"
            + (f" {tick.get('http_ms')}мс" if tick.get("http_ms") else "")
            + f" dns={tick.get('dns_ok')} warp={tick.get('warp_ok')}")
    if rep.get("note"):
        lines.append(f"  note: {rep['note']}")
    h = rep.get("heal") or {}
    if h:
        if h.get("healed"):
            lines.append(f"  пересборка: {h.get('old_endpoint')} → {h.get('new_endpoint')}"
                         + (f" (colo {h.get('old_colo')}→{h.get('new_colo')})"
                            if h.get("old_colo") or h.get("new_colo") else "")
                         + (f" (IP {h.get('old_ip')}→{h.get('new_ip')})"
                            if h.get("old_ip") or h.get("new_ip") else "")
                         + f", хвостов снято: {h.get('swept')}")
        elif h.get("plan_only"):
            lines.append(f"  DRY-RUN план: {h.get('candidates')}")
        elif h.get("errors"):
            lines += [f"  ошибка пересборки: {e}" for e in h["errors"][:5]]
    return "\n".join(lines)


def _exit_code(rep: dict) -> int:
    if (rep.get("verdict") in ("OK", "NO_DATA", "SKIP")
            or (rep.get("heal") or {}).get("healed")
            or (rep.get("heal") or {}).get("plan_only")):
        return 0
    if rep.get("verdict") == "DEGRADED":
        return 1
    return 2


def cli_main(argv: list) -> int:
    """Точка входа main.py --warp-guard*.

    main.py роутит сюда ЛЮБОЙ аргумент с префиксом --warp-guard (элемент
    списка целиком, напр. '--warp-guard-install'), поэтому внутри ищем
    ПОЛНЫЕ флаги в объединённой строке (интересуют подстроки, а не точные
    элементы); короткие формы '--status/--install/...' поддержаны для
    прямого вызова cli_main из тестов/скриптов."""
    flags = " ".join(argv)
    if "--warp-guard-status" in flags or "--status" in argv:
        print(_cli_report(status_report()))
        return 0
    if "--warp-guard-uninstall" in flags or "--uninstall" in argv:
        ok, msg = uninstall()
        print(msg)
        return 0 if ok else 2
    if "--warp-guard-install" in flags or "--install" in argv:
        ok, msg = install()
        print(msg)
        return 0 if ok else 2
    dry = "--dry-run" in flags
    if "--warp-guard-heal" in flags or "--heal" in argv:
        rep = run_once(mode="heal", dry_run=dry, reason="manual", force_heal=True)
    else:  # --warp-guard-check / --warp-guard
        rep = run_once(mode="check", dry_run=dry, reason="manual")
    print(_cli_report(rep))
    return _exit_code(rep)
