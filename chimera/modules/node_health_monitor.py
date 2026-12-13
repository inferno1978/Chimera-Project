"""
node_health_monitor.py — периодический health check exit-нод с уведомлением в Telegram.

Проверяет TCP-доступность каждой exit-ноды каждые N минут.
При падении ноды — отправляет уведомление в Telegram (если настроен).
При восстановлении — отправляет уведомление о восстановлении.
Состояние нод хранится в /var/lib/xray-installer/node-health-state.json,
чтобы не спамить повторными уведомлениями.

Публичный API:
    check_nodes_once()              → list[dict]   — разовая проверка всех нод
    probe_node(nd)                  → dict         — полный зонд ОДНОЙ ноды (волна-5)
    hm_check_cli(target)            → int          — CLI-мост --hm-check (failover-watchdog)
    install_health_monitor(interval)→ (bool, str)  — установить cron
    uninstall_health_monitor()      → (bool, str)  — удалить cron
    is_monitor_installed()          → bool
    do_health_monitor_menu()        → None         — интерактивное меню
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

# ── Константы ─────────────────────────────────────────────────────────────────
STATE_FILE       = Path("/var/lib/xray-installer/state.json")
HEALTH_STATE     = Path("/var/lib/xray-installer/node-health-state.json")
HEALTH_LOG       = Path("/var/log/xray-node-health.log")
CRON_FILE        = Path("/etc/cron.d/xray-node-health")
CHECK_SCRIPT     = Path("/usr/local/bin/xray-node-health-check.sh")
DEFAULT_INTERVAL = 5   # минут
TCP_TIMEOUT      = 5   # секунд
SLOW_MS          = 2000.0  # мс: full-path зонд выше — slow-DNS-сигнал (норма ≈ 3-4×RTT)

# ── Цвета ─────────────────────────────────────────────────────────────────────
GREEN  = "\033[32m"
YELLOW = "\033[33m"
RED    = "\033[31m"
CYAN   = "\033[36m"
DIM    = "\033[2m"
BOLD   = "\033[1m"
NC     = "\033[0m"


# ── Вспомогательные ───────────────────────────────────────────────────────────

def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def _load_nodes() -> list[dict]:
    """Читает список exit-нод из state.json."""
    try:
        if not STATE_FILE.exists():
            return []
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        nodes = state.get("chain_nodes", [])
        if not nodes:
            # legacy формат
            host = state.get("CHAIN_EXIT_HOST", "")
            port = state.get("CHAIN_EXIT_PORT", 443)
            if host:
                nodes = [{"host": host, "port": port, "sni": host}]
        return nodes
    except Exception:
        return []


def _load_health_state() -> dict:
    """Загружает сохранённое состояние нод (up/down, время последнего изменения)."""
    try:
        if HEALTH_STATE.exists():
            return json.loads(HEALTH_STATE.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def _save_health_state(state: dict) -> None:
    HEALTH_STATE.parent.mkdir(parents=True, exist_ok=True)
    HEALTH_STATE.write_text(json.dumps(state, indent=2, ensure_ascii=False),
                            encoding="utf-8")


def _log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} {msg}\n"
    try:
        HEALTH_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(HEALTH_LOG, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass


def _tcp_ping(host: str, port: int, timeout: int = TCP_TIMEOUT) -> tuple[bool, float]:
    """
    TCP-пинг к хосту. Возвращает (доступен, время_мс).
    Резолв домена — через _resolve_host_fresh (DoH + fallback), чтобы
    не ловить устаревший IP из локального DNS-кэша (баг с node-b.example).
    """
    try:
        # DoH-резолв минует локальный кэш (/etc/hosts, systemd-resolved, nscd).
        try:
            from chimera.modules.chain_nodes import _resolve_host_fresh
            ip = _resolve_host_fresh(host)
        except Exception:
            ip = None
        if not ip:
            ip = socket.gethostbyname(host)
        start = time.time()
        s = socket.create_connection((ip, port), timeout=timeout)
        s.close()
        ms = (time.time() - start) * 1000
        return True, ms
    except Exception:
        return False, 0.0


def _tg_send(msg: str) -> bool:
    """Отправляет сообщение в Telegram через сохранённый конфиг."""
    TG_CONFIG = Path("/var/lib/xray-installer/telegram.json")
    try:
        if not TG_CONFIG.exists():
            return False
        cfg = json.loads(TG_CONFIG.read_text(encoding="utf-8"))
        token   = cfg.get("token", "")
        chat_id = cfg.get("chat_id", "")
        if not token or not chat_id:
            return False

        # Проверяем включено ли событие node_down
        events = cfg.get("events", {})
        if not events.get("node_down", True):
            return False

        _cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                "-m", "10"]
        _px = str(cfg.get("proxy") or "").strip()
        if _px:
            _cmd += ["-x", _px]
        _cmd += [
            f"https://api.telegram.org/bot{token}/sendMessage",
            "-d", f"chat_id={chat_id}",
            "-d", f"text={msg}",
            "-d", "parse_mode=HTML",
        ]
        r = _run(_cmd)
        return r.stdout.strip() == "200"
    except Exception:
        return False


def _is_degraded_reason(reason: str) -> bool:
    """Причина отказа — «нода жива, домены не ходят» (кейс №9).

    Зеркалит chain_relay.is_exit_degraded с локальным фолбэком (модуль
    может быть недоступен в изолированных окружениях)."""
    try:
        from chimera.modules.chain_relay import is_exit_degraded
        return is_exit_degraded(reason)
    except Exception:
        return str(reason or "").strip() in ("DNS на exit", "v6-egress на exit")


def _hostname() -> str:
    try:
        return _run(["hostname", "-s"], check=False).stdout.strip()
    except Exception:
        return "server"


def _node_label(key: str) -> str:
    """Человекочитаемая метка ноды по ключу host:port — «NL ·
    node-nl.example.com [203.0.113.40]» (node_identity: алиас из
    наблюдателя трафика + DNS-резолв с кэшем). Фолбэк — сам ключ."""
    try:
        from chimera.modules.node_identity import key_label
        return key_label(key)
    except Exception:
        return key


def _server_header(tg_cfg: dict | None = None) -> str:
    """Заголовок сервера «каскад-1 · домен · IP» (node_identity; фолбэк —
    короткое имя хоста). tg_cfg — уже загруженный telegram.json."""
    try:
        from chimera.modules.node_identity import server_header
        return server_header(tg_cfg, hostname=_hostname())
    except Exception:
        return _hostname()


# ── Публичный API ─────────────────────────────────────────────────────────────

def probe_node(nd: dict, curl_timeout: int = 8) -> dict:
    """Полный зонд ОДНОЙ exit-ноды — вердикт без записи состояния/уведомлений.

    Выбор зонда зеркалит ветвление check_nodes_once (держать синхронно!):
    via-нода с активным хопом → check_via_node_full_path (цепочка
    hop→exit); сбой МЕХАНИЗМА зонда (infra=True) и ноды без клиентских
    REALITY-ключей → честная TCP-проба (_tcp_ping). Голый TCP к
    REALITY-порту — бан-фуд fail2ban xray-reality + DPI-detector на
    ноде-цели (живой кейс окт.2026 №3), поэтому TCP — только fallback.

    В отличие от check_nodes_once: НЕ пишет node-health-state.json, НЕ
    шлёт TG и НЕ пишет в xray-node-health.log — вызывающий код (мост
    hm_check_cli → failover-watchdog со своим логом/дедупом) сам решает,
    что делать с вердиктом.

    curl_timeout=8 (меньше HM-дефолта 20): мост зовётся поминутно из
    bash-генерата под `timeout 60` — лестница проб обязана укладываться
    в бюджет раунда.

    Возвращает {"up": bool, "ms": float, "reason": str, "method": str};
    method: "via-full-path" | "direct-full-path" | "tcp" | "none".
    Деградированный отказ (DNS/v6-egress на exit — «туннель жив, домены
    не ходят», кейс №9) — up=False с reason: для клиентского трафика
    такая нода не годится (семантика check_nodes_once).
    """
    host = str((nd or {}).get("host") or "").strip()
    try:
        port = int((nd or {}).get("port") or 443)
    except (TypeError, ValueError):
        port = 443
    if not host:
        return {"up": False, "ms": 0.0, "reason": "нет host", "method": "none"}

    via = str((nd or {}).get("via") or "").strip()
    if via:
        # via-нода: активный хоп → full-path по цепочке; выключен/удалён —
        # нода ходит напрямую, прямая ветка ниже (зеркалит check_nodes_once)
        try:
            from chimera.modules.chain_relay import (
                check_via_node_full_path, load_relay_hops, hop_via_tag_for)
            hops = load_relay_hops()
            if hop_via_tag_for(nd, hops):
                r = check_via_node_full_path(nd, hops, deep_diag=False,
                                             curl_timeout=curl_timeout)
                if not r.get("infra"):
                    ok = bool(r.get("ok"))
                    return {"up": ok,
                            "ms": float(r.get("ms", 0.0) or 0.0),
                            "reason": "" if ok else str(r.get("reason") or "").strip(),
                            "method": "via-full-path"}
                # сбой МЕХАНИЗМА зонда о ноде ничего не говорит — честный
                # TCP (зеркалит check_nodes_once: via-infra → сразу TCP)
                up, ms = _tcp_ping(host, port)
                return {"up": up, "ms": ms,
                        "reason": "" if up else "TCP-проба не прошла",
                        "method": "tcp"}
        except Exception:
            up, ms = _tcp_ping(host, port)
            return {"up": up, "ms": ms,
                    "reason": "" if up else "TCP-проба не прошла",
                    "method": "tcp"}

    # Прямая нода (без via ИЛИ via-нода с выключенным хопом): с клиентскими
    # REALITY-ключами — полный зонд; infra/без ключей — TCP
    try:
        from chimera.modules.chain_relay import (
            check_node_full_path, node_has_reality_creds)
        if node_has_reality_creds(nd):
            r = check_node_full_path(nd, curl_timeout=curl_timeout,
                                     deep_diag=False)
            if not r.get("infra"):
                ok = bool(r.get("ok"))
                return {"up": ok,
                        "ms": float(r.get("ms", 0.0) or 0.0),
                        "reason": "" if ok else str(r.get("reason") or "").strip(),
                        "method": "direct-full-path"}
    except Exception:
        pass
    up, ms = _tcp_ping(host, port)
    return {"up": up, "ms": ms,
            "reason": "" if up else "TCP-проба не прошла",
            "method": "tcp"}


def hm_check_cli(target: str) -> int:
    """CLI-мост --hm-check: полный зонд ОДНОЙ ноды (failover-watchdog).

    main.py: `python3 main.py --hm-check <host[:port]>`. stdout — ровно
    одно слово "up"/"down" (bash-генерат парсит слово; ПУСТОЙ stdout =
    мост не дал вердикта → генерат фолбэкнется на свой TCP-рубеж),
    причина отказа — на stderr. Exit-коды: 0 = up, 1 = down, 2 = usage.

    Нода ищется в chain_nodes (state.json) по host[:port]: полному зонду
    нужны клиентские REALITY-ключи ноды. Ноды нет в chain_nodes (убрана
    из цепочки, но watchdog её ещё проверяет) — честная TCP-проба.

    SIGTERM (bash `timeout`) → SystemExit: контекст-менеджер зонда
    успевает убить временный xray и снести temp-файлы (relaycheck_*),
    иначе таймаут сиротит xray-процесс.
    """
    try:
        signal.signal(
            signal.SIGTERM,
            lambda signum, _frame: sys.exit(128 + signum))
    except (ValueError, OSError):
        pass  # не главный поток — работаем без гарда

    tgt = str(target or "").strip()
    if not tgt:
        print("ERROR: укажите host[:port]", file=sys.stderr)
        return 2

    host, port = tgt, None
    if ":" in tgt:
        _h, _, _p = tgt.rpartition(":")
        try:
            port = int(_p)
            host = _h
        except ValueError:
            pass  # не порт — считаем целиком host

    nd = None
    for cand in _load_nodes() or []:
        _h = str((cand or {}).get("host") or "").strip()
        try:
            _p = int((cand or {}).get("port") or 443)
        except (TypeError, ValueError):
            _p = 443
        if _h == host and (port is None or _p == port):
            nd = cand
            break

    if nd is not None:
        r = probe_node(nd)
    else:
        up, ms = _tcp_ping(host, port if port is not None else 443)
        r = {"up": up, "ms": ms,
             "reason": "" if up else "TCP-проба не прошла (нода не в chain_nodes)",
             "method": "tcp"}

    if r.get("up"):
        print("up")
        return 0
    print("down")
    _reason = str(r.get("reason") or "").strip() or "?"
    print(f"hm-check: DOWN — {_reason} ({r.get('method')})", file=sys.stderr)
    return 1


def check_nodes_once() -> list[dict]:
    """
    Разовая проверка всех exit-нод.
    Отправляет Telegram-уведомления при изменении статуса.
    Возвращает список результатов:
      [{'host': str, 'port': int, 'up': bool, 'ms': float, 'changed': bool}, ...]
    """
    nodes = _load_nodes()
    if not nodes:
        return []

    prev_state = _load_health_state()
    new_state  = {}
    results    = []
    ts         = time.strftime("%d.%m.%Y %H:%M")

    # Ветвление зонда зеркалится в probe_node (волна-5, мост --hm-check) — держать синхронно.
    for nd in nodes:
        host = nd.get("host", "")
        port = int(nd.get("port", 443))
        sni  = nd.get("sni", host)
        if not host:
            continue

        # Chain Relay (via): прямой TCP к такой ноде может быть перерезан
        # ТСПУ на транзитном пути — это НЕ признак отказа. Проверяем
        # full-path: временный xray-клиент через цепочку hop→exit
        # (dialerProxy) + HTTP-проба. Fallback на TCP при сбое механизма.
        via = nd.get("via", "") or ""
        _via_verdict = False      # True = вердикт уже вынесен выше
        down_reason = ""          # причина отказа full-path (для UI/TG)
        if via:
            try:
                from chimera.modules.chain_relay import (
                    check_via_node_full_path, load_relay_hops,
                    hop_via_tag_for)
                _hops = load_relay_hops()
                if hop_via_tag_for(nd, _hops):
                    # deep_diag=False: HM работает по cron, его интересует
                    # ok/не-ok; развёрнутую диагностику ног дают меню [T]/шаг 11
                    _r = check_via_node_full_path(nd, _hops, deep_diag=False)
                    if _r.get("infra"):
                        # сбой МЕХАНИЗМА зонда (нет xray-бинарня, битая
                        # via и т.п.) — о ноде ничего не говорит: честный
                        # TCP-fallback (зеркалит прямую ветку ниже)
                        _log(f"[{host}:{port}] full-path зонд недоступен "
                             f"({_r.get('reason', '')}) — TCP-fallback")
                        up, ms = _tcp_ping(host, port)
                    else:
                        up, ms = bool(_r.get("ok")), float(_r.get("ms", 0.0) or 0.0)
                        if not up:
                            down_reason = str(_r.get("reason") or "").strip()
                        _log(f"[{host}:{port}] via:{via} full-path "
                             f"{'up' if up else 'DOWN'}"
                             f"{' ' + _r.get('detail', '')[:120] if _r.get('detail') else ''}")
                    _via_verdict = True
                else:
                    # Хоп выключен/удалён: генератор прод-конфига в этом
                    # случае НЕ ставит dialerProxy — нода ходит НАПРЯМУЮ.
                    # Проверяем как прямую — но НЕ голым TCP: REALITY-нода
                    # с ключами зондируется полным зондом (голый TCP на
                    # REALITY-порт chimera-ноды — бан-фуд, живой кейс
                    # окт.2026 №3), прямая ветка ниже сама выберет зонд
                    # (зеркалит fallback генератора chain_nodes:
                    # test_disabled_hop_falls_back_direct).
                    _log(f"[{host}:{port}] via:{via} неактивен "
                         f"(хоп выключен/удалён) — проверена как прямая")
            except Exception:
                up, ms = _tcp_ping(host, port)
                _via_verdict = True
        if not _via_verdict:
            # Прямая нода (без via ИЛИ via-нода с выключенным хопом —
            # в проде обе ходят напрямую). Голый TCP-ping к REALITY-порту
            # пишется на ноде-цели в error.log как «REALITY: processed
            # invalid connection ... failed to read client hello» →
            # fail2ban-джейл xray-reality и DPI-detector ЦЕЛИ банят
            # мониторящий IP: HM собственной рукой роняет ноду в DOWN
            # при живом трафике (живой кейс окт. 2026 №3: u1nl забанила
            # entry-ноду за зонды HM/балансера/диагностики). Нода с
            # клиентскими REALITY-ключами (state.json chain_nodes)
            # проверяется ПОЛНЫМ зондом — валидный REALITY-хендшейк
            # легитимен, invalid-логов не пишет и проверяет реальную
            # работоспособность, а не только TCP-порт. TCP-ping —
            # fallback для нод без ключей и при сбое механизма зонда.
            up = None
            try:
                from chimera.modules.chain_relay import (
                    check_node_full_path, node_has_reality_creds)
                if node_has_reality_creds(nd):
                    _r = check_node_full_path(nd, deep_diag=False)
                    if _r.get("infra"):
                        # сбой МЕХАНИЗМА зонда (нет xray-бинарня и т.п.) —
                        # о ноде ничего не говорит: честный TCP-fallback
                        _log(f"[{host}:{port}] full-path зонд недоступен "
                             f"({_r.get('reason', '')}) — TCP-fallback")
                    else:
                        up, ms = bool(_r.get("ok")), float(_r.get("ms", 0.0) or 0.0)
                        if not up:
                            down_reason = str(_r.get("reason") or "").strip()
                        _log(f"[{host}:{port}] full-path(прямой) "
                             f"{'up' if up else 'DOWN'}"
                             f"{' ' + _r.get('detail', '')[:120] if _r.get('detail') else ''}")
            except Exception:
                up = None
            if up is None:
                up, ms = _tcp_ping(host, port)
        # RTT (ICMP): инфо-контекст к full-path, НЕ вердикт — фильтруемый
        # ICMP (rtt=None → «—») не меняет статус ноды: DOWN решает только
        # full-path зонд (кейс №3: голый TCP банится; ICMP — не бан-фуд).
        # Контекст (кейс №6): full-path ≈ 3-4×RTT — норма; DOWN при живом
        # RTT — «сеть жива, туннель/REALITY не строится».
        rtt = None
        try:
            from chimera.modules.chain_relay import icmp_rtt
            _icmp = icmp_rtt(host)
            if _icmp.get("ok"):
                rtt = round(float(_icmp.get("avg", 0.0)), 1)
        except Exception:
            rtt = None

        key    = f"{host}:{port}"

        # slow-DNS-детектор (живой кейс 13.12.2026, выходная нода vds9903):
        # full-path зонд = туннель + DNS-резолв домена на exit; норма ≈
        # 3-4×RTT. Нода UP с зондом в секунды (мёртвый dns-server в
        # dns.servers xray с 4-с таймаутами, aaaa_disabled + UseIPv6v4 и
        # т.п.) = домены через exit резолвятся секунды: клиентский DNS
        # деградирован, входной роутер с коротким check_timeout валит
        # цепь, а UP/DOWN-статус этого НЕ видит (6 дней тихой деградации).
        slow_dns = bool(up) and ms > SLOW_MS and (
            rtt is None or ms > 8.0 * rtt)

        prev_up      = prev_state.get(key, {}).get("up", None)
        changed      = (prev_up is not None) and (prev_up != up)
        first_seen   = (prev_up is None)
        prev_slow    = prev_state.get(key, {}).get("slow", False)
        slow_changed = (prev_up is not None) and (prev_slow != slow_dns)

        new_state[key] = {
            "up":          up,
            "last_check":  time.time(),
            "last_change": time.time() if (changed or first_seen) else prev_state.get(key, {}).get("last_change", time.time()),
            "ms":          round(ms, 1),
            "rtt":         rtt,
            "reason":      down_reason,
            "slow":        slow_dns,
            "host":        host,
            "port":        port,
        }

        results.append({
            "host": host, "port": port, "sni": sni,
            "up": up, "ms": ms, "rtt": rtt, "changed": changed,
            "slow": slow_dns,
            "reason": down_reason,
        })

        rtt_str = f"{rtt:.0f}ms" if rtt else "-"
        status_str = f"up ({ms:.0f}ms / RTT {rtt_str})" if up else f"DOWN (RTT {rtt_str})"
        if not up and down_reason:
            # причина рядом с вердиктом: DOWN без объяснения выглядит
            # ложью при живом ICMP (кейс №9: узел пинговался руками)
            status_str += f" - {down_reason}"
        _log(f"[{key}] {status_str}" + (" [SLOW-DNS]" if slow_dns else "")
             + (" [CHANGED]" if changed else ""))

        # TG-сигнал о slow-DNS — независимо от UP/DOWN: нода жива, но
        # домены через неё ходят секундами (кейс выходной ноды 07-13.12.2026: 6 дней
        # тихой деградации, входной роутер ушёл в таймаут-фейловер-шторм,
        # статус ноды при этом честно «up»). Сигналим по смене slow-флага,
        # не по статусу — чтобы не дублировать UP/DOWN-уведомления.
        if slow_changed and up:
            node_lbl = _node_label(key)
            _rtt_t = f" / RTT {rtt:.0f} мс" if rtt else ""
            if slow_dns:
                msg = (f"📡 <b>[{_server_header()}]</b> Exit-нода деградирована — медленный DNS\n"
                       f"🟡 <code>{node_lbl}</code> — зонд {ms:.0f} мс{_rtt_t}\n"
                       f"Жива, но домены через неё резолвятся секундами. Проверьте "
                       f"dns.servers xray на exit (мёртвый порт / aaaa_disabled).\n"
                       f"<i>{ts}</i>")
                _log(f"TG: slow-DNS начался {key} ({ms:.0f}мс)")
            else:
                msg = (f"📡 <b>[{_server_header()}]</b> Медленный DNS на exit нормализовался\n"
                       f"🟢 <code>{node_lbl}</code> — зонд {ms:.0f} мс\n"
                       f"<i>{ts}</i>")
                _log(f"TG: slow-DNS нормализовался {key} ({ms:.0f}мс)")
            _tg_send(msg)

        # Telegram уведомление только при изменении статуса (не при первой проверке)
        if changed and not first_seen:
            node_lbl = _node_label(key)
            if not up:
                # Формулировка по причине (кейс №9): деградированные
                # вердикты (DNS/v6-egress на exit) — нода ЖИВА (ICMP/
                # туннель/REALITY), «недоступна» было бы ложью; честно —
                # жёлтое «деградировала» с причиной. Жёсткий отказ —
                # прежний красный текст.
                if _is_degraded_reason(down_reason):
                    msg = (f"📡 <b>[{_server_header()}]</b> Exit-нода деградирована\n"
                           f"🟠 <code>{node_lbl}</code> — туннель жив, "
                           f"домены не ходят ({down_reason})\n"
                           f"<i>{ts}</i>")
                else:
                    msg = (f"📡 <b>[{_server_header()}]</b> Exit-нода недоступна\n"
                           f"🔴 <code>{node_lbl}</code>\n"
                           f"<i>{ts}</i>")
                _tg_send(msg)
                _log(f"TG: уведомление об отказе ноды {key}")
            else:
                _rtt_t = f", RTT {rtt:.0f} мс" if rtt else ""
                msg = (f"📡 <b>[{_server_header()}]</b> Exit-нода восстановлена\n"
                       f"🟢 <code>{node_lbl}</code> — {ms:.0f} мс (full-path){_rtt_t}\n"
                       f"<i>{ts}</i>")
                _tg_send(msg)
                _log(f"TG: уведомление о восстановлении ноды {key}")

    _save_health_state(new_state)
    return results


def is_monitor_installed() -> bool:
    return CRON_FILE.exists() and CHECK_SCRIPT.exists()


def _get_installed_interval() -> int:
    """Читает интервал из cron-файла."""
    try:
        if CRON_FILE.exists():
            content = CRON_FILE.read_text()
            for line in content.splitlines():
                if line.startswith("*/"):
                    return int(line.split()[0].replace("*/", ""))
    except Exception:
        pass
    return DEFAULT_INTERVAL


def _find_python() -> str:
    """Находит python3."""
    for p in ["/usr/bin/python3", "/usr/local/bin/python3", "python3"]:
        if Path(p).exists():
            return p
    return "python3"


def install_health_monitor(interval: int = DEFAULT_INTERVAL) -> tuple[bool, str]:
    """
    Устанавливает cron-задачу для периодической проверки нод.
    interval — интервал в минутах (1-60).
    """
    try:
        # Находим путь установки
        import importlib.util
        # find_spec кидает ValueError, если пакет уже в sys.modules с
        # __spec__=None (тест-хелперы регистрируют фейковый chimera-пакет;
        # паттерн b4_monitor._find_installer_path) — фолбэк /opt/chimera
        try:
            spec = importlib.util.find_spec("chimera")
        except (ValueError, ModuleNotFoundError):
            spec = None
        if spec and spec.submodule_search_locations:
            installer_path = str(Path(list(spec.submodule_search_locations)[0]).parent)
        else:
            installer_path = "/opt/chimera"

        python = _find_python()

        # Пишем скрипт проверки
        script_content = f"""#!/bin/bash
# xray-node-health-check.sh — периодическая проверка exit-нод
export PYTHONPATH="{installer_path}:$PYTHONPATH"
{python} -c "
import sys
sys.path.insert(0, '{installer_path}')
from chimera.modules.node_health_monitor import check_nodes_once
check_nodes_once()
" 2>>/var/log/xray-node-health.log
"""
        CHECK_SCRIPT.write_text(script_content, encoding="utf-8")
        CHECK_SCRIPT.chmod(0o755)

        # Пишем cron
        cron_content = f"""# xray-node-health — проверка exit-нод каждые {interval} мин
*/{interval} * * * * root {CHECK_SCRIPT} >/dev/null 2>&1
"""
        CRON_FILE.write_text(cron_content, encoding="utf-8")
        CRON_FILE.chmod(0o644)

        return True, f"Health monitor установлен (интервал: {interval} мин)"
    except Exception as e:
        return False, f"Ошибка установки: {e}"


def uninstall_health_monitor() -> tuple[bool, str]:
    """Удаляет cron-задачу и скрипт проверки."""
    try:
        CRON_FILE.unlink(missing_ok=True)
        CHECK_SCRIPT.unlink(missing_ok=True)
        return True, "Health monitor удалён"
    except Exception as e:
        return False, f"Ошибка удаления: {e}"


# ── Интерактивное меню ────────────────────────────────────────────────────────

def do_health_monitor_menu() -> None:
    """Интерактивное меню управления health monitor."""
    from chimera._core import (
        _box_top, _box_row, _box_sep, _box_bottom, _box_item, _box_back,
        _box_ok, _box_warn,
    )

    while True:
        os.system("clear")
        installed = is_monitor_installed()
        interval  = _get_installed_interval() if installed else DEFAULT_INTERVAL
        nodes     = _load_nodes()
        health    = _load_health_state()
        status    = f"{GREEN}активен{NC}" if installed else f"{YELLOW}не активен{NC}"

        _box_top("📡  HEALTH MONITOR EXIT-НОД")
        _box_row("  Периодическая проверка доступности exit-нод.")
        _box_row("  При падении/восстановлении ноды - уведомление в Telegram.")
        _box_sep()
        _box_row(f"  Статус:    {status}")
        if installed:
            _box_row(f"  Интервал:  {BOLD}{interval} мин{NC}")
        _box_sep()

        if nodes:
            # Таблица: колонки с паддингом по ГОЛОМУ тексту (ANSI-коды не
            # считаются → ровные колонки, правая граница не съезжает).
            # «Full-path» — латентность полного зонда (TCP+REALITY+DNS+
            # HTTP, для via-нод — через хоп-цепочку); «RTT» — прямой
            # сетевой ICMP до хоста (инфо-контекст, не вердикт: кейс №6,
            # full-path ~ 3-4 x RTT - норма, DOWN при живом RTT - "сеть
            # есть, туннеля нет"). Плейсхолдеры «-» (ASCII, не «—»):
            # em-dash — ambiguous-ширина → лесенка рамки (кейс №7).
            from chimera.modules.box_renderer import _box_narrow
            _box_row(f"  {'Нода':<26} {'Статус':<7} {'Full-path':>9} {'RTT':>8}  Проверка")
            _box_sep()
            for nd in nodes:
                host = nd.get("host", "")
                port = int(nd.get("port", 443))
                key  = f"{host}:{port}"
                h    = health.get(key, {})
                if h:
                    up      = h.get("up", None)
                    ms      = h.get("ms", 0)
                    rtt     = h.get("rtt")
                    reason  = str(h.get("reason") or "").strip()
                    lc      = h.get("last_check", 0)
                    lc_str  = time.strftime("%d.%m %H:%M", time.localtime(lc)) if lc else "-"
                    if up is True:
                        st, stc = "UP", GREEN
                    elif up is False:
                        # Деградированный DOWN (кейс №9: DNS/v6-egress на
                        # exit — туннель жив): жёлтый, не красный — сразу
                        # виден класс «нода жива, домены не ходят».
                        if _is_degraded_reason(reason):
                            st, stc = "DEGR", YELLOW
                        else:
                            st, stc = "DOWN", RED
                    else:
                        st, stc = "-", DIM
                    ms_str  = f"{ms:.0f} мс" if up else "-"
                    rtt_str = f"{rtt:.0f} мс" if rtt else "-"
                else:
                    st, stc   = "-", DIM
                    ms_str    = "-"
                    rtt_str   = "-"
                    lc_str    = "-"
                    reason    = ""
                    # Гард (инцидент 21.11, скрин [CRITICAL]): у ноды нет
                    # записи в health-стейте → up сбрасывается здесь же —
                    # строка причины ниже (кейс №9) читает его безусловно;
                    # без сброса на первой прочерк-ноде UnboundLocalError,
                    # у последующих — stale-up из прошлой итерации.
                    up        = None
                _box_row(_box_narrow(
                    f"  {host:<26} {stc}{st:<7}{NC} {ms_str:>9} {rtt_str:>8}  {lc_str}"))
                # Подстрока причины для DOWN/DEGR (кейс №9): вердикт без
                # объяснения на живом ICMP выглядит ложью — причина
                # обязана быть видна прямо в панели. ASCII-пунктуация.
                if up is False and reason:
                    _box_row(_box_narrow(
                        f"      {DIM}{reason}: туннель жив, домены не ходят{NC}"))
        else:
            _box_row(f"  {DIM}Exit-ноды не настроены (только Режим B){NC}")

        _box_sep()
        _box_item("C", "Проверить сейчас")
        if not installed:
            _box_item("I", f"Установить (интервал {DEFAULT_INTERVAL} мин)")
            _box_item("I5",  "Установить - каждые 5 мин")
            _box_item("I10", "Установить - каждые 10 мин")
            _box_item("I30", "Установить - каждые 30 мин")
        else:
            _box_item("U", "Удалить")
        _box_back()
        _box_bottom()

        ch = input(f"{CYAN}Выбор: {NC}").strip().upper()

        if ch in ("0", "Q", ""):
            break

        elif ch == "C":
            _box_row(f"  {DIM}Проверяю ноды...{NC}")
            results = check_nodes_once()
            if not results:
                _box_warn("Нет exit-нод для проверки")
            else:
                for r in results:
                    icon = f"{GREEN}✓{NC}" if r["up"] else f"{RED}✗{NC}"
                    if r["up"]:
                        ms_s = f"{r['ms']:.0f} мс (full-path)"
                    elif _is_degraded_reason(r.get("reason")):
                        # кейс №9: нода жива (ICMP/туннель), «недоступна» —
                        # ложь; честно — жёлтая «деградация (причина)»
                        icon = f"{YELLOW}!{NC}"
                        ms_s = f"деградация ({r.get('reason')})"
                    else:
                        ms_s = "недоступна"
                    rt_s = f"{r['rtt']:.0f} мс" if r.get("rtt") else "-"
                    # «-»/«|» (ASCII): em-dash/middot — ambiguous-ширина,
                    # лесенит правую границу рамки (кейс №7)
                    _box_row(_box_narrow(
                        f"  {icon} {r['host']}:{r['port']} - {ms_s}  |  RTT {rt_s}"))
            input(f"{CYAN}Нажмите Enter...{NC}")

        elif ch in ("I", "I5"):
            ok, msg = install_health_monitor(5)
            _box_ok(msg) if ok else _box_warn(msg)
            input(f"{CYAN}Нажмите Enter...{NC}")

        elif ch == "I10":
            ok, msg = install_health_monitor(10)
            _box_ok(msg) if ok else _box_warn(msg)
            input(f"{CYAN}Нажмите Enter...{NC}")

        elif ch == "I30":
            ok, msg = install_health_monitor(30)
            _box_ok(msg) if ok else _box_warn(msg)
            input(f"{CYAN}Нажмите Enter...{NC}")

        elif ch == "U" and installed:
            ok, msg = uninstall_health_monitor()
            _box_ok(msg) if ok else _box_warn(msg)
            input(f"{CYAN}Нажмите Enter...{NC}")
