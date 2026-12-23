"""
chimera/modules/chain_relay.py
───────────────────────────────────────────────────────────────────────────────
Chain Relay (релейные хопы / многохоповый каскад) — расширение Режима B.

ПРОБЛЕМА
────────
Exit-нода может быть недостижима с entry напрямую: ТСПУ дропает TCP к её
IP на транзитном пути entry (при этом сама нода жива и доступна с других
хостов). Живой кейс (окт. 2026, прод-каскад, обезличено): exit-нода —
с двух других entry VLESS работает, с третьего TCP к её IP дропается
ЦЕЛИКОМ (tcpdump: 0 SYN ни на один порт при живом ICMP). Смена порта
бесполезна.

РЕШЕНИЕ
───────
Xray-core имеет нативный механизм sockopt.dialerProxy: исходящее
соединение к exit устанавливается ЧЕРЕЗ другой outbound («хоп»).
Для хопа entry — обычный VLESS-клиент: на хопе ничего ставить не нужно,
используется его существующий инбаунд (zero-touch).

Схема: клиент → entry → [hop-1 → … → hop-N →] exit → интернет
        (цепочки произвольной глубины: хоп может иметь свой via)

STATE (state.json)
──────────────────
  relay_hops: [
    {
      "tag":     "hop-a",                # уникальный тег = tag outbound-а
      "host":    "hop1.example.com",
      "port":    443,
      "uuid":    "…",                     # клиентский UUID на хопе
      "pubkey":  "…",                     # REALITY public key хопа
      "shortid": "…",
      "sni":     "hop1.example.com",
      "fp":      "firefox",
      "flow":    "xtls-rprx-vision",
      "proto":   "reality",               # reality | xhttp | xhttp_reality
      "path":    "/",                     # для xhttp-протоколов
      "xhttp_mode": "stream-up",
      "via":     "",                      # свой хоп (N-hop, рекурсия)
      "comment": "вход через посредника FI",
      "enabled": True,
    }, …
  ]
  chain_nodes[i].via = "hop-a"           # exit через какой хоп ("" = напрямую)

ИНТЕГРАЦИЯ
──────────
  • chain_nodes.generate_xray_config_chain_entry_multi():
      - exit-нода с via → streamSettings.sockopt.dialerProxy = <tag хопа>
      - перед exit-outbound-ами добавляются hop-outbound-ы
      - без хопов конфиг БАЙТ-В-БАЙТ как раньше (обратная совместимость)
  • chain_nodes.do_manage_nodes(): пункт [H] — это меню
  • node_health_monitor.check_nodes_once(): для нод с via — full-path
    проверка (прямой TCP к такой ноде перерезан — это НЕ признак отказа)
  • diagnostics._diag_check_routing_live(): via-ноды проверяются full-path

Публичный API:
    load_relay_hops() -> list[dict]           — хопи из state.json
    save_relay_hops(hops) -> bool             — записать хопи в state.json
    validate_hops(hops) -> list[str]          — ошибки (дубли/циклы/ссылки)
    hop_via_tag_for(nd, hops) -> str | None   — тег хопа для exit-ноды
    hop_chain(tag, hops) -> list[dict]        — цепочка хопов (внешний→внутренний)
    collect_hop_outbounds(nodes, hops)        — hop-outbound-ы для конфига
    build_hop_outbound(hop) -> dict           — один hop-outbound (3 протокола)
    check_hop_tcp(hop) -> tuple[bool, float]  — TCP-проверка хопа
    check_via_node_full_path(nd, hops) -> dict— full-path проверка цепочки
        (probe-ladder http→https→IP + deep-диагностика ног; поля ответа:
         ok/ms/exit_ip/speed_mbps/detail/reason/legs/xray_tail)
    do_chain_relay_menu()                     — интерактивное меню (E → H)

Живой PoC (окт. 2026, прод-ноды, обезличено): entry → hop-a → exit и
entry → hop-b → exit — оба PASS, exit-IP подтверждён, тёплые 0.4–0.6 с.
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Optional

# Ключ в state.json со списком хопов
HOPS_STATE_KEY = "relay_hops"

# Теги, которые хоп занимать не может (заняты ядром каскада/Химеры)
RESERVED_TAGS = {
    "direct", "direct-local", "BLOCK", "chain-balancer",
    "proxy", "dns-out", "socks-in", "socks-check", "exit-check",
}

# Допустимый charset тега хопа
_TAG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}$")


# =============================================================================
#  ОТЛОЖЕННАЯ ПРИВЯЗКА К ЯДРУ (_core.py)
# =============================================================================
def _core_module():
    """Ленивый import chimera._core (как в chain_nodes.py)."""
    import importlib
    return importlib.import_module("chimera._core")


# =============================================================================
#  STATE: загрузка / сохранение хопов
# =============================================================================
def load_relay_hops() -> list[dict]:
    """Читает relay_hops из state.json. Пустой список при отсутствии."""
    core = _core_module()
    state_file = getattr(core, "STATE_FILE", None)
    if not state_file or not Path(state_file).exists():
        return []
    try:
        state = json.loads(Path(state_file).read_text(encoding="utf-8"))
    except Exception:
        return []
    hops = state.get(HOPS_STATE_KEY, [])
    if not isinstance(hops, list):
        return []
    return [h for h in hops if isinstance(h, dict)]


def save_relay_hops(hops: list[dict]) -> bool:
    """Записывает relay_hops в state.json, не трогая остальные поля.

    Возвращает True при успехе. state.json должен существовать
    (создаётся установкой) — иначе False.
    """
    core = _core_module()
    warn = core.warn
    state_file = getattr(core, "STATE_FILE", None)
    if not state_file or not Path(state_file).exists():
        warn("state.json не найден — сначала выполните установку (пункт 1).")
        return False
    try:
        state = json.loads(Path(state_file).read_text(encoding="utf-8"))
    except Exception:
        state = {}
    state[HOPS_STATE_KEY] = hops
    try:
        Path(state_file).write_text(
            json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
        return True
    except Exception as e:
        warn(f"Не удалось записать state.json: {e}")
        return False


def _chain_nodes_from_state() -> list[dict]:
    """chain_nodes из state.json (прямо, без core-глобалей)."""
    core = _core_module()
    state_file = getattr(core, "STATE_FILE", None)
    if not state_file or not Path(state_file).exists():
        return []
    try:
        state = json.loads(Path(state_file).read_text(encoding="utf-8"))
    except Exception:
        return []
    nodes = state.get("chain_nodes", [])
    return [n for n in nodes if isinstance(n, dict)] if isinstance(nodes, list) else []


def _save_chain_nodes_via(nodes: list[dict]) -> bool:
    """Сохраняет обновлённый chain_nodes в state.json + синхронизирует core."""
    core = _core_module()
    warn = core.warn
    state_file = getattr(core, "STATE_FILE", None)
    if not state_file or not Path(state_file).exists():
        warn("state.json не найден — сначала выполните установку (пункт 1).")
        return False
    try:
        state = json.loads(Path(state_file).read_text(encoding="utf-8"))
    except Exception:
        state = {}
    state["chain_nodes"] = nodes
    try:
        Path(state_file).write_text(
            json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
        setattr(core, "CHAIN_NODES", nodes)
        return True
    except Exception as e:
        warn(f"Не удалось записать state.json: {e}")
        return False


# =============================================================================
#  Валидация
# =============================================================================
def validate_hops(hops: list[dict]) -> list[str]:
    """Проверяет набор хопов. Возвращает список ошибок (пустой = ОК).

    Проверки: уникальность/charset тега, reserved-теги, обязательные поля,
    корректность proto, ссылки via (на существующий тег), циклы и self-via.
    """
    errors: list[str] = []
    tags = [h.get("tag", "") for h in hops]

    for i, h in enumerate(hops):
        n = i + 1
        tag = h.get("tag", "")
        if not tag:
            errors.append(f"Хоп #{n}: пустой tag")
        elif not _TAG_RE.match(tag):
            errors.append(f"Хоп «{tag}»: недопустимый tag (нужен [a-zA-Z0-9_-], ≤32)")
        elif tag in RESERVED_TAGS:
            errors.append(f"Хоп «{tag}»: tag зарезервирован ядром")
        elif tags.count(tag) > 1:
            errors.append(f"Хоп «{tag}»: дублирующийся tag")

        host = h.get("host", "")
        if not host:
            errors.append(f"Хоп «{tag or f'#{n}'}»: пустой host")
        try:
            port = int(h.get("port", 0))
            if not (1 <= port <= 65535):
                raise ValueError
        except (TypeError, ValueError):
            errors.append(f"Хоп «{tag or f'#{n}'}»: некорректный port")

        uuid_ = h.get("uuid", "")
        if not re.match(
            r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
            str(uuid_)):
            errors.append(f"Хоп «{tag or f'#{n}'}»: некорректный UUID")

        proto = h.get("proto", "reality")
        if proto not in ("reality", "xhttp", "xhttp_reality"):
            errors.append(f"Хоп «{tag or f'#{n}'}»: неизвестный proto «{proto}»")

        if proto in ("reality", "xhttp_reality"):
            for fld, lbl in (("pubkey", "REALITY public key (pbk)"),
                             ("shortid", "REALITY shortId (sid)"),
                             ("sni", "SNI/serverName")):
                if not h.get(fld, ""):
                    errors.append(f"Хоп «{tag or f'#{n}'}» ({proto}): пустой {lbl}")

    # via: ссылки и циклы
    tag_set = {t for t in tags if t}
    for h in hops:
        tag = h.get("tag", "")
        via = h.get("via", "") or ""
        if not via:
            continue
        if via not in tag_set:
            errors.append(f"Хоп «{tag}»: via «{via}» не существует")
        elif via == tag:
            errors.append(f"Хоп «{tag}»: via указывает на себя (цикл)")
        else:
            # обход цепочки — цикл длины >1
            seen = {tag}
            cur = via
            while cur:
                if cur in seen:
                    errors.append(f"Хоп «{tag}»: цикл в цепочке via (…→ {cur})")
                    break
                seen.add(cur)
                nxt = next((x for x in hops if x.get("tag") == cur), None)
                cur = (nxt.get("via", "") or "") if nxt else ""
    return errors


def validate_via_for_nodes(nodes: list[dict], hops: list[dict]) -> list[str]:
    """Проверяет via у chain_nodes (ссылки на существующие хопи)."""
    tag_set = {h.get("tag", "") for h in hops}
    errors = []
    for i, nd in enumerate(nodes):
        via = nd.get("via", "") or ""
        if via and via not in tag_set:
            errors.append(
                f"Exit-нода #{i+1} ({nd.get('host', '?')}): "
                f"via «{via}» не существует в relay_hops")
    return errors


# =============================================================================
#  Разрешение via → цепочка хопов
# =============================================================================
def hop_via_tag_for(nd: dict, hops: list[dict]) -> Optional[str]:
    """Тег активного хопа для exit-ноды (None = напрямую/хоп недоступен)."""
    via = (nd or {}).get("via", "") or ""
    if not via:
        return None
    hop = next((h for h in hops if h.get("tag") == via), None)
    if not hop or not hop.get("enabled", True):
        return None
    return via


def hop_chain(tag: str, hops: list[dict]) -> list[dict]:
    """Цепочка хопов от tag вниз по via (внешний → внутренний).

    Возвращает [] если tag не найден или обнаружен цикл.
    """
    by_tag = {h.get("tag", ""): h for h in hops}
    chain: list[dict] = []
    seen = set()
    cur = tag
    while cur:
        if cur in seen:
            return []          # цикл — цепочка невалидна
        seen.add(cur)
        h = by_tag.get(cur)
        if not h:
            return []          # битая ссылка
        if not h.get("enabled", True):
            return []          # выключенный хоп разрывает цепочку
        chain.append(h)
        cur = h.get("via", "") or ""
    return chain


def _slug_tag(host: str, hops: list[dict]) -> str:
    """Генерирует уникальный tag «hop-<slug(host)>» (+ суффикс при коллизии)."""
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", host or "hop").strip("-").lower()[:20]
    base = f"hop-{slug}" if slug else "hop"
    tag, i = base, 1
    existing = {h.get("tag", "") for h in hops}
    while tag in existing or tag in RESERVED_TAGS:
        i += 1
        tag = f"{base}-{i}"
    return tag


# =============================================================================
#  Построение hop-outbound (совместим с exit-outbound каскада)
# =============================================================================
def build_hop_outbound(hop: dict) -> dict:
    """Xray-outbound для хопа. Формы зеркалят exit-outbound-ы каскада
    (chain_nodes.generate_xray_config_chain_entry_multi): reality/tcp,
    xhttp/tls, xhttp_reality. Тот же билдер используется full-path
    чекером — конфиг проверки = конфиг прод-каскада.

    Хоп с собственным via получает sockopt.dialerProxy (N-hop рекурсия).
    Без нативного v6 на ЭТОЙ ноде (кейс №10) домен хопа дополнительно
    получает sockopt.domainStrategy=UseIPv4 — SNI остаётся доменом.
    """
    core = _core_module()
    _build_sockopt = core._build_sockopt
    _build_exit_xhttp_outbound_settings = core._build_exit_xhttp_outbound_settings
    from chimera.modules.tfo_settings import tfo_sockopt

    AWG_EXIT_ENABLED = getattr(core, "AWG_EXIT_ENABLED", False)
    AWG_FWMARK = getattr(core, "AWG_FWMARK", 1000)
    XHTTP_TCP_NO_DELAY = getattr(core, "XHTTP_TCP_NO_DELAY", False)

    tag = hop.get("tag", "hop")
    proto = hop.get("proto", "reality")
    # Хоп с flow=xTLS Vision: default как у exit-нод каскада
    flow = hop.get("flow", "") or ""
    if proto == "reality" and not flow:
        flow = "xtls-rprx-vision"

    user = {"id": hop.get("uuid", ""), "encryption": "none"}
    if proto == "reality":
        user["flow"] = flow          # vision; xhttp-формы — без flow

    # flat-формат (xray ≥ v26.12.22): user-поля на уровне settings
    settings = {
        "address":    hop.get("host", ""),
        "port":       int(hop.get("port", 443)),
        "id":         user["id"],
        "encryption": "none",
    }
    if user.get("flow"):
        settings["flow"] = user["flow"]

    out = {
        "tag": tag,
        "protocol": "vless",
        "settings": settings,
    }

    if proto == "reality":
        # REALITY TCP (стандарт) — как reality-ветка exit-outbound
        out["streamSettings"] = {
            "network": "tcp",
            "security": "reality",
            "sockopt": {**_build_sockopt(),
                        **({"mark": AWG_FWMARK} if AWG_EXIT_ENABLED else {})},
            "realitySettings": {
                "show": False,
                "fingerprint": hop.get("fp", "chrome"),
                "serverName": hop.get("sni", ""),
                "publicKey": hop.get("pubkey", ""),
                "shortId": hop.get("shortid", ""),
                "spiderX": "/",
            },
        }
    elif proto == "xhttp":
        # xHTTP + TLS (LE-сертификат) — как xhttp-ветка exit-outbound
        out["streamSettings"] = {
            "network": "xhttp",
            "security": "tls",
            "sockopt": {**tfo_sockopt(),
                        "tcpKeepAliveInterval": 15,
                        "tcpKeepAliveIdle": 60,
                        "tcpUserTimeout": 30000,
                        "tcpCongestion": "bbr",
                        **({"tcpNoDelay": True} if XHTTP_TCP_NO_DELAY else {})},
            "tlsSettings": {
                "serverName": hop.get("sni", hop.get("host", "")),
                "fingerprint": hop.get("fp", "chrome"),
                "alpn": ["h2", "http/1.1"],
            },
            "xhttpSettings": _build_exit_xhttp_outbound_settings(hop),
        }
    else:
        # xHTTP + REALITY — как xhttp_reality-ветка exit-outbound
        out["streamSettings"] = {
            "network": "xhttp",
            "security": "reality",
            "sockopt": {**tfo_sockopt(),
                        "tcpKeepAliveInterval": 15,
                        "tcpKeepAliveIdle": 60,
                        "tcpUserTimeout": 30000,
                        "tcpCongestion": "bbr",
                        **({"tcpNoDelay": True} if XHTTP_TCP_NO_DELAY else {}),
                        **({"mark": AWG_FWMARK} if AWG_EXIT_ENABLED else {})},
            "xhttpSettings": _build_exit_xhttp_outbound_settings(hop),
            "realitySettings": {
                "show": False,
                "fingerprint": hop.get("fp", "chrome"),
                "serverName": hop.get("sni", ""),
                "publicKey": hop.get("pubkey", ""),
                "shortId": hop.get("shortid", ""),
                "spiderX": "/",
            },
        }

    # N-hop: хоп сам ходит через другой хоп
    via = hop.get("via", "") or ""
    if via:
        out["streamSettings"].setdefault("sockopt", {})["dialerProxy"] = via

    # v4-пин диала хопа — зеркально chain-exit (кейс №10): без НАТИВНОГО
    # v6 на этой ноде домен хопа резолвится AAAA-first и уводит диал в
    # туннельный (WARP) egress, банящийся далее по цепочке. IP-литералы
    # (пин зонда _pin_exit_v4) не трогаем — domainStrategy на литерале
    # инертна; натив-v6 ноды не меняются вовсе (живой 2a12↔2a12).
    try:
        from chimera.modules.domain_strategy import (
            is_domain_address, node_has_native_ipv6)
        if not node_has_native_ipv6() and is_domain_address(hop.get("host", "")):
            out["streamSettings"].setdefault("sockopt", {})["domainStrategy"] = "UseIPv4"
    except Exception:
        pass
    return out


def collect_hop_outbounds(nodes: list[dict], hops: list[dict]) -> list[dict]:
    """Hop-outbound-ы, нужные данному набору exit-нод (с рекурсией via).

    Только активные (enabled) хопи; порядок стабильный: по порядку
    первого упоминания exit-нодами. Пустой список, если via не используется.
    """
    out: list[dict] = []
    seen: set[str] = set()
    for nd in nodes or []:
        via = hop_via_tag_for(nd, hops)
        if not via:
            continue
        for h in hop_chain(via, hops):
            t = h.get("tag", "")
            if t and t not in seen:
                seen.add(t)
                out.append(build_hop_outbound(h))
    return out


# =============================================================================
#  ЧЕКЕР: TCP хопа + full-path проверка цепочки
# =============================================================================
def _find_xray_bin() -> Optional[str]:
    """Поиск бинаря xray (для full-path чекера и cron HM)."""
    core = _core_module()
    candidates = [
        getattr(core, "XRAY_BIN", "") or "",
        "/usr/local/bin/xray",
        "/usr/bin/xray",
        "/opt/xray/xray",
    ]
    for c in candidates:
        if c and Path(c).exists():
            return c
    return shutil.which("xray")


def check_hop_tcp(hop: dict, timeout: int = 5) -> tuple[bool, float]:
    """TCP-пинг до хоста хопа (DoH-резолв + connect, как HM).

    Возвращает (доступен, время_мс).
    """
    host = hop.get("host", "")
    port = int(hop.get("port", 443))
    if not host:
        return False, 0.0
    try:
        ip = None
        try:
            from chimera.modules.chain_nodes import _resolve_host_fresh
            ip = _resolve_host_fresh(host)
        except Exception:
            ip = None
        if not ip:
            ip = socket.gethostbyname(host)
        t0 = time.time()
        s = socket.create_connection((ip, port), timeout=timeout)
        s.close()
        return True, (time.time() - t0) * 1000
    except Exception:
        return False, 0.0


def _pin_exit_v4(nd: dict, ob: dict) -> dict:
    """Пин диала exit во ВРЕМЕННЫХ конфигах зондов на свежий v4-IP.

    Живой кейс (30.11.2026, №10): домен в vnext → xray резолвит AAAA-first
    (на ноде-мониторе есть глобальный v6-источник — WARP) → весь v6-егресс
    едет через Cloudflare WARP → SHARED egress-адреса 2a09:bac* забанены на
    выходах (fail2ban/DPI-detector банит сканеров, приходящих с тех же
    WARP egress) → TCP-хендшейк проходит, data-фаза молча умирает →
    HM-вердикт «нода не отвечает» при полностью живой ноде (туннель жив,
    домены не ходят). Диалим свежий v4-IP (как _tcp_ping через
    _resolve_host_fresh), SNI остаётся доменом — REALITY матчит
    serverName, а не адрес диала.
    """
    try:
        from chimera.modules.chain_nodes import _resolve_host_fresh
        ip = _resolve_host_fresh(nd.get("host", ""))
        if ip and ":" not in ip:
            # Оба формата (flat xray ≥ v26.12.22 / легаси vnext):
            from chimera.modules.xray_flat import set_outbound_peer_address
            set_outbound_peer_address(ob, ip)
    except Exception:
        pass
    return ob


def build_check_client_config(nd: dict, hops: list[dict],
                              socks_port: int) -> Optional[dict]:
    """Конфиг временного xray-клиента для full-path проверки цепочки.

    Форма outbound-ов = прод-конфиг каскада (те же билдеры):
        socks-in (127.0.0.1:socks_port)
        → hop-outbound-ы (цепочка via nd['via'], рекурсивно)
        → exit-outbound «exit-check» с sockopt.dialerProxy = <via>
        → routing: socks-in → exit-check
    Возвращает None, если via не разрешается (хоп нет/выключен/цикл).
    """
    via = hop_via_tag_for(nd, hops)
    if not via:
        return None
    chain = hop_chain(via, hops)
    if not chain:
        return None

    hop_outbounds = [build_hop_outbound(h) for h in chain]
    # exit-outbound строится тем же билдером (поля ноды совместимы)
    exit_ob = build_hop_outbound({**nd, "tag": "exit-check"})
    exit_ob = _pin_exit_v4(nd, exit_ob)
    exit_ob["streamSettings"].setdefault("sockopt", {})["dialerProxy"] = via

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-check",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": hop_outbounds + [exit_ob],
        "routing": {"rules": [
            {"type": "field",
             "inboundTag": ["socks-check"],
             "outboundTag": "exit-check"},
        ]},
    }


def _free_local_port() -> int:
    """Свободный loopback-порт для socks-инбаунда чекера."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ─────────────────────────────────────────────────────────────────────────────
#  full-path чекер v2: probe-ladder + диагностика ног
#
#  Живой кейс (окт. 2026, прод-юзер): единственная HTTP-проба
#  http://cp.cloudflare.com/generate_204 через цепочку отдавала 000 → «цепочка
#  отвечает некорректно (HTTP 000)» FAIL, при том что канал работал: exit-нода
#  (сеть с ограниченным egress) резала исходящий порт 80. Лестница проб различает
#  «цепь мертва» и «цепь жива, но endpoint/порт/DNS недоступны», а при полном
#  отказе диагностирует, КАКАЯ нога сломана (entry→хоп / хоп→нода / нода).
#
#  Второй живой кейс (окт. 2026, тот же юзер, вечер): [T] FAIL «нода не
#  отвечает» при живой цепи (шаг 5: full-path 425 мс; шаг 12: 2.1 Мбит/с;
#  ICMP exit↔хоп ок). Медленная цепь RU→хоп→exit (~400 мс RTT) не укладывалась
#  в одиночную 6-с https-пробу, а IP-фолбэки 1.1.1.1/8.8.8.8 — DoH-эндпоинты,
#  фильтруемые сетью exit. Итог: P2 с ретраем, P2b через
#  --resolve (DNS на exit не участвует) и честный вердикт ног (см.
#  _diagnose_dead_chain: «напрямую недоступна» для via-ноды — норма, ТСПУ).
# ─────────────────────────────────────────────────────────────────────────────
_PROBE_HOST      = "cp.cloudflare.com"                       # probe-домен (P1/P2/P2b)
_PROBE_HTTP_204  = f"http://{_PROBE_HOST}/generate_204"      # домен + порт 80
_PROBE_HTTPS_204 = f"https://{_PROBE_HOST}/generate_204"     # домен + порт 443
_PROBE_IP_CF     = "https://1.1.1.1/"                        # IP, без DNS (Cloudflare)
_PROBE_IP_GG     = "https://8.8.8.8/"                        # IP, без DNS (Google)

# P5-дискриминатор «мёртвый v6-egress exit-а» vs «сломанный DNS на exit»
# (живой кейс окт.2026 №9): домены с AAAA умирают на exit с дохлым IPv6,
# IP-пробы и v4-домены при этом живы. Кандидаты — хосты с A и БЕЗ AAAA
# (проверяется DoH на ENTRY при каждом незакэшированном lookup-е).
_V4ONLY_PROBE_CANDIDATES = ["ipv4.icanhazip.com", "v4.ident.me",
                            "api-ipv4.ip.sb"]
_v4only_host_cache: dict = {}   # {"host": ...} — кэш только УСПЕШНОГО результата


def _doh_has_records(host: str, rtype: str, timeout: int = 3) -> Optional[bool]:
    """DoH-запрос type=A/AAAA → True/False (есть/нет записей), None = упал.

    Сначала Cloudflare (JSON /dns-query), затем Google (/resolve) — тот же
    паттерн, что _resolve_host_fresh в chain_nodes. None = ни один не
    ответил: вызывающий код обязан трактовать это как «не знаю», а не
    «нет записей» (консервативно)."""
    rtype_num = 1 if rtype == "A" else 28
    for base, header in (("https://1.1.1.1/dns-query", True),
                         ("https://8.8.8.8/resolve", False)):
        try:
            cmd = ["curl", "-s", "--max-time", str(timeout),
                   f"{base}?name={host}&type={rtype}"]
            if header:
                cmd += ["-H", "Accept: application/dns-json"]
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout + 5)
            if r.returncode != 0 or not (r.stdout or "").strip():
                continue
            data = json.loads(r.stdout)
            if data.get("Status", 0) != 0:
                continue
            return any(a.get("type") == rtype_num
                       for a in data.get("Answer", []))
        except Exception:
            continue
    return None


def _lookup_v4only_probe_host() -> Optional[str]:
    """Хост с A-записью и БЕЗ AAAA для P5 (v4-only probe-домен).

    Кандидаты из _V4ONLY_PROBE_CANDIDATES проверяются DoH: нужен
    A=True (обязательно есть v4) и AAAA=False (обязательно нет v6 —
    иначе дискриминатор соврёт). AAAA=None (DoH не ответил) → кандидат
    пропускается: консервативность важнее скорости. Ничего не нашлось
    (или DoH недоступен на ENTRY) → None → P5 пропускается, вердикт
    остаётся прежним «DNS на exit» (как до кейса №9).

    Успешный результат кэшируется на процесс (cron-HM = новый процесс
    каждый тик; интерактивное меню = один процесс на сессию)."""
    cached = _v4only_host_cache.get("host")
    if cached:
        return cached
    for cand in _V4ONLY_PROBE_CANDIDATES:
        if _doh_has_records(cand, "A") is not True:
            continue
        if _doh_has_records(cand, "AAAA") is not False:
            continue
        _v4only_host_cache["host"] = cand
        return cand
    return None


def _probe_v4only_domain(socks_port: int, timeout: int) -> bool:
    """P5: домен БЕЗ AAAA через цепочку/ноду (socks5h → DNS на exit).

    Вызывается ТОЛЬКО когда лестница уже решила «delivered, но не
    domain_ok» (IP-проба прошла, доменные — нет). Возвращает True, если
    v4-only домен ДОШЁЛ: DNS на exit жив, доменные пробы P1/P2 умирали
    на наборе AAAA → мёртвый v6-egress exit-а (живой кейс окт.2026 №9:
    мониторинг показывал DOWN/«недоступна» при живом v4-туннеле).
    False = v4-домен тоже не дошёл (или lookup не нашёл хост/DoH
    недоступен) → честный старый вердикт «DNS на exit».

    https затем http: часть v4-only хостов редиректит 80→443 или
    наоборот — любой HTTP-код ≠ 000 означает «дошёл»."""
    host = _lookup_v4only_probe_host()
    if not host:
        return False
    for url in (f"https://{host}/", f"http://{host}/"):
        rc, code, ms = _curl_socks(socks_port, url, timeout)
        if code and code != "000":
            return True
    return False


def _socks_check_inbound(socks_port: int) -> dict:
    """Socks-инбаунд временного xray-клиента чекера."""
    return {
        "tag": "socks-check",
        "listen": "127.0.0.1",
        "port": socks_port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": False},
    }


def _curl_socks(socks_port: int, url: str, timeout: int,
                insecure: bool = False,
                resolve: Optional[str] = None) -> tuple[int, str, Optional[float]]:
    """curl через socks5h → (rc, http_code, ms). '000'/'' — HTTP-ответа нет.

    rc=7 — не поднялся сам socks (xray ещё стартует); 28 — таймаут на цепи.
    resolve — «host:port:ip» для curl --resolve: endpoint тот же (SNI/Host
    честные), но DNS на exit не участвует — IP резолвится на entry (P2b).
    """
    cmd = ["curl", "-s", "-o", "/dev/null",
           "-w", "%{http_code} %{time_total}",
           "-m", str(timeout),
           "-x", f"socks5h://127.0.0.1:{socks_port}"]
    if insecure:
        cmd.append("-k")
    if resolve:
        cmd += ["--resolve", resolve]
    cmd.append(url)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout + 10)
    except subprocess.TimeoutExpired:
        return 28, "000", None
    parts = (r.stdout or "").split()
    code = parts[0] if parts else ""
    ms: Optional[float] = None
    if len(parts) > 1:
        try:
            ms = float(parts[1]) * 1000
        except ValueError:
            pass
    return r.returncode, code, ms


class _TempXrayClient:
    """Временный xray-клиент (контекст-менеджер).

    Отличия от старого инлайн-запуска в check_via_node_full_path:
      • stderr пишется в ФАЙЛ, а не в PIPE — пайп без дренажа мог
        переполниться (64 КБ) и заблокировать xray посреди проверки;
        заодно хвост ошибок доступен для диагностики (err_tail);
      • готовность определяется ретраями curl по rc=7 (см. _probe_ladder),
        а не сном time.sleep(1.5): на медленном VPS xray мог не успеть
        подняться за 1.5 с → ложный «HTTP 000».
    """

    def __init__(self, cfg: dict, xbin: str):
        self.cfg = cfg
        self.xbin = xbin
        self.proc = None
        self.cfg_path: Optional[str] = None
        self.err_path: Optional[str] = None
        self.start_error = ""

    def __enter__(self) -> "_TempXrayClient":
        import os as _os
        fd, self.cfg_path = tempfile.mkstemp(prefix="relaycheck_", suffix=".json")
        _os.write(fd, json.dumps(self.cfg, indent=2,
                                 ensure_ascii=False).encode("utf-8"))
        _os.close(fd)
        self.err_path = self.cfg_path + ".err"
        err_fh = open(self.err_path, "w+b")
        try:
            self.proc = subprocess.Popen(
                [self.xbin, "run", "-c", self.cfg_path],
                stdout=subprocess.DEVNULL, stderr=err_fh)
        except Exception as e:
            self.start_error = f"xray не стартовал: {e}"
        finally:
            err_fh.close()
        return self

    def alive(self) -> bool:
        """xray жив (не упал на старте)."""
        return self.proc is not None and self.proc.poll() is None

    def err_tail(self, limit: int = 240) -> str:
        """Хвост stderr xray (последние строки) — для диагностики отказа."""
        try:
            txt = Path(self.err_path).read_text(encoding="utf-8",
                                                errors="replace")
        except Exception:
            return ""
        lines = [ln.strip() for ln in txt.strip().splitlines() if ln.strip()]
        return (" | ".join(lines[-2:]))[-limit:] if lines else ""

    def __exit__(self, *exc) -> bool:
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        for p in (self.cfg_path, self.err_path):
            if p:
                try:
                    Path(p).unlink(missing_ok=True)
                except Exception:
                    pass
        return False


def _resolve_probe_host_ipv4(host: str = _PROBE_HOST) -> Optional[str]:
    """IPv4 probe-хоста, резолв НА СТОРОНЕ ENTRY (не через цепочку).

    Для P2b: endpoint тот же, что у P2, но DNS на exit не участвует
    (--resolve). Покрывает медленный/сломанный DNS на exit и сети, где
    DoH-IP (1.1.1.1/8.8.8.8) фильтруются (живой кейс окт. 2026:
    сеть с ограниченным egress). Вызывается ТОЛЬКО после неудачи P1+P2,
    на живом пути не тратит ни одного запроса. Любая ошибка → None
    (шаг P2b просто пропускается).
    """
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET,
                                   socket.SOCK_STREAM)
        return infos[0][4][0] if infos else None
    except Exception:
        return None


def _probe_ladder(socks_port: int, t_domain: int, t_fast: int = 8,
                  t_ip: int = 6, retry_startup: float = 8.0) -> dict:
    """Лестница HTTP-проб через socks-цепочку (различает отказы).

    P1  http  generate_204 — порт 80 + DNS на exit (с ретраями rc=7,
          пока xray не поднялся — вместо слепого sleep); таймаут капится
          8-ю сек — медленный DNS на exit не съедает бюджет раунда;
    P2  https generate_204 — порт 443 + DNS (exit может резать 80-й);
          ДВЕ попытки (вторая щедрее по таймауту): медленная цепь
          (живой кейс окт. 2026: ~400 мс RTT) не должна
          валиться одиночной пробой;
    P2b https generate_204 c --resolve на IP, резолвленный на ENTRY:
          DNS на exit не участвует, SNI честный — покрывает медленный/
          сломанный DNS на exit и фильтрацию DoH-IP на сети exit;
    P3/P4 https IP-literal — 443 без DNS (1.1.1.1 / 8.8.8.8).

    Любой HTTP-код ≠ 000 = цепь ДОСТАВЛЯЕТ трафик. Возвращает:
      delivered      — есть хоть какой-то HTTP-ответ
      domain_ok      — ответила доменная проба (P1/P2) → цепь + DNS живы
      code / ms      — код и латентность успешной пробы
      port80_blocked — P1 молчит, P2 отвечает (80-й режется на exit)
      ip_only        — доменные пробы молчат, IP-проба отвечает (DNS на exit)
    """
    res = {"delivered": False, "domain_ok": False, "code": "", "ms": None,
           "port80_blocked": False, "ip_only": False}

    # P1: http 204 (порт 80 + DNS), с ожиданием старта socks. t_domain
    # капится 8-ю секундами: доменная проба дольше 8с — патология (медленный/
    # мёртвый DNS на exit; живой кейс 13.12.2026, выходная нода: каждый зонд
    # 6.5-7.5с при RTT 28мс, 6 дней), её итог всё равно даст P2 (та же
    # доменная цепь, 443, две попытки), а 20-секундный P1 съедал весь
    # бюджет раунда watchdog.
    t_d = min(t_domain, 8)
    deadline = time.time() + retry_startup
    while True:
        rc, code, ms = _curl_socks(socks_port, _PROBE_HTTP_204, t_d)
        if code and code != "000":
            res.update(delivered=True, domain_ok=True, code=code, ms=ms)
            return res
        if rc == 7 and time.time() < deadline:
            time.sleep(0.4)          # socks ещё не поднялся — xray стартует
            continue
        break

    # P2: https 204 (порт 443 + DNS), 2 попытки — джиттер/медленная цепь
    # не должны валить основную доменную пробу (вторая попытка щедрее)
    for _t in (t_fast, max(t_fast, 10)):
        rc, code, ms = _curl_socks(socks_port, _PROBE_HTTPS_204, _t)
        if code and code != "000":
            res.update(delivered=True, domain_ok=True, code=code, ms=ms,
                       port80_blocked=True)
            return res

    # P2b: тот же endpoint, но IP резолвим на ENTRY (--resolve): DNS на
    # exit не участвует. Живой кейс окт. 2026: exit-сеть с ограниченным egress
    # фильтрует DoH-IP (1.1.1.1/8.8.8.8) — P3/P4 молчат при живой цепи.
    _cf_ip = _resolve_probe_host_ipv4()
    if _cf_ip:
        rc, code, ms = _curl_socks(socks_port, _PROBE_HTTPS_204, t_ip,
                                    resolve=f"{_PROBE_HOST}:443:{_cf_ip}")
        if code and code != "000":
            res.update(delivered=True, code=code, ms=ms, ip_only=True)
            return res

    # P3/P4: https на IP-literal (-k): без DNS, не только Cloudflare
    for url in (_PROBE_IP_CF, _PROBE_IP_GG):
        rc, code, ms = _curl_socks(socks_port, url, t_ip, insecure=True)
        if code and code != "000":
            res.update(delivered=True, code=code, ms=ms, ip_only=True)
            return res
    return res


def _diagnose_dead_chain(nd: dict, chain: list[dict], xbin: str,
                         curl_timeout: int) -> dict:
    """Все пробы молчат → определяем, КАКАЯ нога цепочки сломана.

    Поднимает два коротких временных xray-клиента:
      1) только хопы (entry → hop-1 → … → интернет) — жива ли нога до хопа
         (REALITY-хендшейк с хопом, а не только TCP-пинг);
      2) только нода БЕЗ dialerProxy (entry → exit напрямую).
    По сочетанию результатов — диагноз и подсказка, что проверять.
    """
    legs = {"hop": "skip", "direct": "skip"}
    hop = chain[0]
    fast = max(4, min(8, curl_timeout))

    # 1) нога entry → хоп(ы) → интернет
    socks1 = _free_local_port()
    cfg1 = {
        "log": {"loglevel": "warning"},
        "inbounds": [_socks_check_inbound(socks1)],
        "outbounds": [build_hop_outbound(h) for h in chain],
        "routing": {"rules": [{
            "type": "field", "inboundTag": ["socks-check"],
            "outboundTag": hop.get("tag", "hop"),
        }]},
    }
    with _TempXrayClient(cfg1, xbin) as c1:
        if c1.start_error or not c1.alive():
            legs["hop"] = "fail"
        else:
            p1 = _probe_ladder(socks1, fast, t_fast=fast, t_ip=fast,
                               retry_startup=4.0)
            legs["hop"] = "ok" if p1["delivered"] else "fail"

    # 2) нода напрямую (без хопа)
    socks2 = _free_local_port()
    exit_ob = build_hop_outbound({**nd, "tag": "exit-check", "via": ""})
    cfg2 = {
        "log": {"loglevel": "warning"},
        "inbounds": [_socks_check_inbound(socks2)],
        "outbounds": [exit_ob],
        "routing": {"rules": [{
            "type": "field", "inboundTag": ["socks-check"],
            "outboundTag": "exit-check",
        }]},
    }
    with _TempXrayClient(cfg2, xbin) as c2:
        if c2.start_error or not c2.alive():
            legs["direct"] = "fail"
        else:
            p2 = _probe_ladder(socks2, fast, t_fast=fast, t_ip=fast,
                               retry_startup=4.0)
            legs["direct"] = "ok" if p2["delivered"] else "fail"

    hp = f"{hop.get('host', '?')}:{hop.get('port', '?')}"
    xp = f"{nd.get('host', '?')}:{nd.get('port', '?')}"
    hop_tag = hop.get("tag", "hop")
    if legs["hop"] == "fail" and legs["direct"] == "ok":
        reason = "хоп не отвечает"
        detail = (f"хоп «{hop_tag}» ({hp}): TCP до него есть, но VLESS через "
                  f"него не устанавливается — проверьте uuid/pbk/sid/sni/flow "
                  f"хопа (или хоп-сервер жив?)")
    elif legs["hop"] == "ok" and legs["direct"] == "ok":
        reason = "хоп->нода недостижима"
        detail = (f"хоп «{hop_tag}» жив, нода {xp} напрямую жива, но с хопа до "
                  f"ноды не достучаться — проверьте на ноде файервол/порт и "
                  f"доступность {xp} с хопа")
    elif legs["hop"] == "ok" and legs["direct"] == "fail":
        # Живой кейс (окт. 2026, вечер): вердикт «нода не отвечает»
        # противоречил ICMP exit↔хоп и полному тесту (шаг 5/12 ОК).
        # Прямая недоступность для via-ноды — НОРМА (ТСПУ, ради этого
        # хоп и поставлен), а «через хоп не идёт» мерялось одиночными
        # короткими пробами на медленной цепи. Говорим честно: не
        # отвечает именно нога хоп→нода (или цепь была перегружена).
        reason = "хоп->нода не доставляет"
        detail = (f"нога хоп→нода: ни одна проба не прошла (хоп жив; напрямую "
                  f"нода недоступна — норма для via-ноды, путь режет ТСПУ, это "
                  f"не признак смерти ноды). Если полный тест (шаг 5/12) "
                  f"проходит — цепочка была медленной/перегруженной в момент "
                  f"пробы, повторите [T]; иначе проверьте с хопа nc -zv "
                  f"{nd.get('host', '?')} {nd.get('port', '?')}, ключи ноды "
                  f"(uuid/pbk/sid/sni) и xray на ней")
    else:
        reason = "хоп и нода не отвечают"
        detail = (f"не отвечают ни хоп «{hop_tag}» ({hp}), ни нода {xp} по "
                  f"VLESS — проверьте ключи/серверы обоих")
    return {"legs": legs, "reason": reason, "detail": detail}


def socks_cf_download_mbps(socks_port: int, want_mb: int,
                           cf_ip: Optional[str] = None) -> float:
    """Скачивание want_mb МБ с Cloudflare SpeedTest ЧЕРЕЗ SOCKS5-прокси
    127.0.0.1:socks_port (временный xray-клиент: entry → хопы → exit).
    Возвращает Мбит/с или 0.0, если ничего не скачалось (<1 МБ).

    Кейс №15 (окт.2026, живой баг): замер скорости через цепочку вечно
    давал «Download (через цепочку): не измерен» — want_speed_mb до 100 МБ
    запрашивался ОДНИМ запросом __down, а при bytes≥100_000_000 endpoint
    отвечает HTTP 403 с телом 1 байт (curl без --fail → rc=0), проверка
    «≥100 КБ скачано» не проходила никогда. Теперь объём выше потолка
    качается последовательными запросами по ≤90 МиБ (CF_DOWN_CHUNK_BYTES,
    константа в chain_nodes — общий канон с _core._speed_test_download),
    скорость = сумма байт / сумма времени всех чанков. При обрыве в
    середине возвращается частичный результат (если ≥1 МБ уже скачано).
    """
    from chimera.modules.chain_nodes import CF_DOWN_CHUNK_BYTES

    remaining = max(1, int(want_mb)) * 1024 * 1024
    max_requests = remaining // CF_DOWN_CHUNK_BYTES + 3
    total_b, total_t = 0, 0.0
    for _ in range(max_requests):
        if remaining <= 0:
            break
        chunk = min(remaining, CF_DOWN_CHUNK_BYTES)
        chunk_mb = max(1, chunk // (1024 * 1024))
        tmo = max(60, chunk_mb * 8)
        cmd = ["curl", "-s", "-o", "/dev/null", "-m", str(tmo),
               "-w", "%{size_download} %{time_total} %{speed_download} %{http_code}",
               "-x", f"socks5h://127.0.0.1:{socks_port}"]
        if cf_ip:
            cmd += ["--resolve", f"speed.cloudflare.com:443:{cf_ip}"]
        cmd.append(f"https://speed.cloudflare.com/__down?bytes={chunk}")
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=tmo + 15)
        except Exception:
            break
        p = (r.stdout or "").split()
        if r.returncode != 0 or len(p) < 3:
            break
        try:
            size_b, t_s = int(p[0]), float(p[1])
        except ValueError:
            break
        if size_b < 1024 * 100:      # <100 КБ — чанк не пришёл (403/обрыв)
            break
        total_b += size_b
        total_t += t_s
        remaining -= size_b
    if total_b < 1024 * 1024 or total_t <= 0:
        return 0.0
    return total_b * 8 / total_t / 1_000_000


def check_via_node_full_path(nd: dict, hops: list[dict],
                             want_ip: bool = False,
                             curl_timeout: int = 20,
                             want_speed_mb: int = 0,
                             deep_diag: bool = True) -> dict:
    """Full-path проверка exit-ноды с via: временный xray-клиент + curl.

    Поднимается отдельный xray (socks 127.0.0.1:<free port>) с цепочкой
    hop-1 → … → hop-N → exit (dialerProxy), через него гоняется ЛЕСТНИЦА
    проб (_probe_ladder): http 204 → https 204 → https на IP-literal.
    Это проверяет РЕАЛЬНУЮ работоспособность цепочки (REALITY-хендшейки
    обеих ног + маршрутизацию), а не только TCP-доступность — прямой TCP
    к via-ноде может быть перерезан ТСПУ и не является признаком отказа.

    Лестница различает отказы (живой кейс окт. 2026 №1: exit резал порт 80 →
    старая одиночная http-проба вечно FAIL при живой цепи; кейс №2: медленная
    цепь с ~400 мс RTT — одиночная 6-с https-проба таймаутила, а DoH-IP
    1.1.1.1/8.8.8.8 фильтровались сетью exit → ложный «нода не отвечает»
    при живой цепи; теперь P2 с ретраем + P2b через --resolve):
      • http 204 → цепь жива;
      • https 204 (http молчит; 2 попытки) → цепь жива, exit режет порт 80;
      • только IP-проба (P2b/P3/P4) проходит → цепь доходит, но DNS/domains
        на exit сломаны → ok=False с диагнозом;
      • всё молчит → ok=False; при deep_diag=True дополнительно
        поднимаются два мини-клиента (только хоп / только нода напрямую)
        и определяется, КАКАЯ нога сломана (см. _diagnose_dead_chain).

    want_speed_mb > 0 — дополнительно качает want_speed_mb МБ с Cloudflare
    SpeedTest ЧЕРЕЗ цепочку и возвращает поле speed_mbps (реальная скорость
    полного пути, а не прямого канала entry-сервера).

    deep_diag=False — не запускать диагностику ног при отказе (для частых
    фоновых вызовов HM/балансера: их интересует только ok/не-ok).

    Возвращает dict:
        ok          — цепочка жива (доменная проба доставила ответ)
        ms          — латентность полного пути (time_total curl)
        exit_ip     — внешний IP (только при want_ip=True и ok)
        speed_mbps  — Мбит/с через цепочку (только при want_speed_mb>0 и ok)
        detail      — человекочитаемое описание (для HM-лога/меню)
        reason      — короткая причина отказа (для однострочного вывода)
        infra       — True = сбой МЕХАНИЗМА зонда (нет xray-бинарня, битая
                      via, не стартовал чекер): результат ничего не
                      говорит о ноде — вызывающий код обязан фолбэкнуться
                      на TCP-пробу. False = честный вердикт по цепочке
                      (зеркалит семантику check_node_full_path)
        legs        — {'hop': ok|fail|skip, 'direct': ok|fail|skip}
                      (диагностика ног, только при deep_diag и отказе)
        xray_tail   — хвост stderr xray-чекера (при отказе)
    """
    res = {"ok": False, "ms": 0.0, "exit_ip": "", "speed_mbps": 0.0,
           "detail": "", "reason": "", "legs": {}, "xray_tail": "",
           "infra": False}
    via = hop_via_tag_for(nd, hops)
    if not via:
        res["detail"] = (f"via «{(nd or {}).get('via', '')}» не найден/выключен"
                         if (nd or {}).get("via") else "via не задан")
        res["reason"] = "via не задан"
        res["infra"] = True   # механизм неприменим к такой ноде — не вердикт
        return res
    chain = hop_chain(via, hops)
    if not chain:
        res["detail"] = f"цепочка via «{via}» битая (цикл/битая ссылка)"
        res["reason"] = "битая via"
        res["infra"] = True   # битое состояние хопов — не вердикт ноде
        return res

    xbin = _find_xray_bin()
    if not xbin:
        res["detail"] = "xray-бинарь не найден для full-path проверки"
        res["reason"] = "нет xray"
        res["infra"] = True
        return res

    socks_port = _free_local_port()
    cfg = build_check_client_config(nd, hops, socks_port)
    if cfg is None:
        res["detail"] = "не удалось собрать конфиг проверки"
        res["reason"] = "конфиг не собрался"
        res["infra"] = True
        return res

    try:
        with _TempXrayClient(cfg, xbin) as client:
            if client.start_error:
                res["detail"] = client.start_error
                res["reason"] = "xray не стартовал"
                res["infra"] = True
                return res
            if not client.alive():
                err = client.err_tail(200)
                res["detail"] = f"xray чекера упал: {err or '?'}"
                res["reason"] = "xray упал"
                res["infra"] = True
                return res

            # 1) liveness: лестница проб через цепочку
            pr = _probe_ladder(socks_port, curl_timeout)
            hops_lbl = " → ".join([h.get("tag", "?") for h in chain])
            if pr["domain_ok"]:
                res["ok"] = True
                res["ms"] = pr["ms"] or 0.0
                res["reason"] = "цепь жива"
                note = ""
                if pr["port80_blocked"]:
                    note = " — порт 80 с exit режется, 443 ок"
                elif pr["code"] != "204":
                    note = f" — проба отдала HTTP {pr['code']}, не 204"
                res["detail"] = f"цепочка жива ({hops_lbl} → exit){note}"
            elif pr["delivered"]:
                # IP-проба проходит, доменные — нет: цепь доходит, но
                # DNS/домены на exit-ноде не работают → реальный трафик
                # (клиенты шлют домены) через такую ноду не пойдёт.
                # P5 (кейс №9): v4-only домен через exit ходит, а AAAA-
                # домены (P1/P2) умирают → DNS жив, сломан v6-egress.
                if _probe_v4only_domain(socks_port, curl_timeout):
                    res["reason"] = "v6-egress на exit"
                    res["detail"] = ("цепь и REALITY живы, IP-проба и v4-домен "
                                     "через exit ходят, но домены с AAAA не "
                                     "доходят — на exit-ноде мёртвый IPv6-egress "
                                     "(резолв в AAAA → набор мёртвого v6). Лечится "
                                     "на exit-ноде: xray dns queryStrategy="
                                     "UseIPv4 или починить v6")
                else:
                    res["reason"] = "DNS на exit"
                    res["detail"] = ("цепь доходит (IP-проба проходит), но домены "
                                     "с ноды не резолвятся — проверьте DNS/порт 53 "
                                     "на exit-ноде")
            else:
                # полный отказ: все пробы без ответа
                res["xray_tail"] = client.err_tail()
                if deep_diag:
                    _d = _diagnose_dead_chain(nd, chain, xbin, curl_timeout)
                    res["legs"] = _d["legs"]
                    res["reason"] = _d["reason"]
                    res["detail"] = _d["detail"]
                else:
                    res["reason"] = "цепь не отвечает"
                    res["detail"] = "цепочка не отвечает (все HTTP-пробы 000)"
                if res["xray_tail"]:
                    res["detail"] += f"  |  xray: {res['xray_tail'][-120:]}"
            if not res["ok"]:
                return res

            # 2) exit-IP (опционально, для меню)
            if want_ip:
                r2 = subprocess.run(
                    ["curl", "-s", "-m", str(curl_timeout),
                     "-x", f"socks5h://127.0.0.1:{socks_port}",
                     "https://api.ipify.org"],
                    capture_output=True, text=True, timeout=curl_timeout + 10)
                ip = (r2.stdout or "").strip()
                if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', ip):
                    res["exit_ip"] = ip

            # 3) скорость через цепочку (опционально, для speed-test).
            # Чанками ≤90 МиБ: у __down потолок ~100 МБ на запрос (кейс №15).
            if want_speed_mb > 0:
                try:
                    from chimera.modules.chain_nodes import _resolve_host_fresh
                    _cf_ip = _resolve_host_fresh("speed.cloudflare.com")
                except Exception:
                    _cf_ip = None
                res["speed_mbps"] = socks_cf_download_mbps(
                    socks_port, want_speed_mb, cf_ip=_cf_ip)

            return res

    except Exception as e:
        res["detail"] = f"ошибка full-path проверки: {type(e).__name__}: {e}"
        res["reason"] = "ошибка проверки"
        return res


# =============================================================================
#  FULL-PATH ПРОВЕРКА ПРЯМОЙ (без via) НОДЫ
# =============================================================================
def node_has_reality_creds(nd: dict) -> bool:
    """Есть ли у ноды клиентские REALITY-ключи для полного зонда.

    Форма nd — state.json chain_nodes / relay_hops / парсер vless-ссылки:
    host, port, uuid, pubkey, shortid, sni, fp, flow, proto.
    Нодам без ключей (чужие host:port, tcp/xhttp без REALITY) полный
    зонд неприменим — вызывающий код честно падает на TCP-пробу.
    """
    if not nd:
        return False
    if str(nd.get("proto", "reality") or "reality") != "reality":
        return False
    return bool(nd.get("host") and nd.get("uuid") and nd.get("pubkey"))


def icmp_rtt(host: str, count: int = 4, per_packet_wait: int = 2,
             interval: float = 0.3) -> dict:
    """Прямой сетевой RTT до хоста (ICMP echo) — вторая колонка в [T]/HM.

    Контекст (живой кейс окт.2026 №6): после перевода мониторинга на
    полные REALITY-зонды (кейс №3, 7b66f6a) цифры [T]/HM выросли в ~3
    раза и выглядели как «пинг увеличился». На деле full-path зонд — это
    TCP + REALITY-хендшейк + DNS на exit + HTTP-проба через туннель
    (3-4 RTT + обработка), а не деградация сети. Колонка RTT рядом даёт
    эталон чистой сети: full-path ≈ 3-4×RTT — норма; DOWN при живом RTT
    — «сеть жива, туннель/REALITY не строится» (сразу виден класс отказа).

    Почему ICMP, а не голый TCP-connect: TCP к REALITY-порту — бан-фуд
    (кейс №3: «REALITY: processed invalid connection» в error.log цели
    кормит fail2ban xray-reality + DPI-detector → цель банит мониторящий
    IP → ложные DOWN при живом трафике). ICMP echo не трогает REALITY-
    порт и в xray-логах цели не пишется — баном не считается.

    ИНФОРМАЦИОННАЯ, не вердиктоносная: ICMP может фильтроваться на пути
    или отключаться на хосте (ok=False) — это НЕ говорит о ноде ничего:
    туннель может быть жив. Вызывающий код показывает «—» и НЕ меняет
    статус ноды (DOWN решает только full-path зонд).

    Возвращает {"ok": bool, "avg": float, "min": float, "max": float,
    "loss": int (0-100), "err": str, "target": str, "family": "4"|"6"}.
    ok=True — есть хотя бы один ответивший пакет и строка rtt min/avg/max
    (iputils/round-trip). family — по какому семейству прошли пробы
    (только для IP-literal таргета; hostname-фолбэк — без family).

    Дуал-стек v4-first (живой кейс окт.2026 №9): ICMP по hostname на
    дуал-стек ENTRY берёт AAAA первым (getaddrinfo, RFC 6724) → мёртвый
    v6 exit-а съедал все пакеты → «-» в колонке RTT [T]/HM при живом
    IPv4 (руками ping по IP — 60 мс, мониторинг «врёт»). Явный резолв
    с v4-first это чинит; v6 остаётся запасным (v6-only хосты не
    ломаются), hostname-фолбэк — при полном нерезолве (ping сам
    попробует оба семейства).
    """
    if not host:
        return {"ok": False, "avg": 0.0, "min": 0.0, "max": 0.0,
                "loss": 100, "err": "нет host", "target": ""}
    last = {"ok": False, "avg": 0.0, "min": 0.0, "max": 0.0,
            "loss": 100, "err": "", "target": host}
    for target in _icmp_ping_targets(host):
        r = _icmp_ping_once(target, count, per_packet_wait, interval)
        if r.get("ok"):
            try:
                socket.inet_pton(socket.AF_INET6, target)
                r["family"] = "6"
            except OSError:
                try:
                    socket.inet_pton(socket.AF_INET, target)
                    r["family"] = "4"
                except OSError:
                    pass    # hostname-фолбэк: семейство неизвестно
            return r
        last = r
    return last


def _icmp_ping_targets(host: str) -> list:
    """Адреса ICMP-проб хоста: v4-адрес первым, затем v6, затем сам host.

    v4-first — осознанный выбор (флот v4-first, туннели ходят по v4,
    AAAA у exit-нод бывают дохлыми — кейс №9); v6 в списке — чтобы
    v6-only хосты не потеряли RTT. Нерезолв обоих семейств → [host]
    (ping сам разберётся). fe80::/::1 не таргетируем (бесполезно для
    внешних нод)."""
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return [host]      # уже IP-literal — пингуем как есть
        except OSError:
            pass
    cands: list = []
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            infos = socket.getaddrinfo(host, None, fam)
        except Exception:
            continue
        for info in infos or []:
            try:
                addr = info[4][0]
            except (IndexError, TypeError):
                continue
            if not addr or addr == "::1" or addr.startswith("fe80"):
                continue
            if addr not in cands:
                cands.append(addr)
    return cands or [host]


def _icmp_ping_once(target: str, count: int, per_packet_wait: int,
                    interval: float) -> dict:
    """Один ICMP-замер по конкретному адресу (тело бывой icmp_rtt)."""
    res = {"ok": False, "avg": 0.0, "min": 0.0, "max": 0.0,
           "loss": 100, "err": "", "target": target}
    try:
        out = subprocess.run(
            ["ping", "-c", str(int(count)), "-i", str(interval),
             "-W", str(int(per_packet_wait)), str(target)],
            capture_output=True, text=True,
            timeout=int(count * interval) + int(per_packet_wait) + 3,
        ).stdout or ""
    except FileNotFoundError:
        res["err"] = "ping не установлен"
        return res
    except Exception as e:
        res["err"] = f"{type(e).__name__}: {e}"
        return res
    m = re.search(r"(\d+) packets transmitted, (\d+) received", out)
    if not m:
        # busybox/иные формулировки: «4 sent, 4 received»
        m = re.search(r"(\d+) sent, (\d+) received", out)
    sent = int(m.group(1)) if m else 0
    got = int(m.group(2)) if m else 0
    res["loss"] = round((sent - got) * 100 / sent) if sent else 100
    if got <= 0:
        res["err"] = "ICMP не отвечает/фильтруется"
        return res
    r = re.search(r"(?:rtt|round-trip)[^=]*=\s*"
                  r"([\d.]+)/([\d.]+)/([\d.]+)/", out)
    if not r:
        res["err"] = "rtt-строка не найдена"
        return res
    try:
        res["min"] = float(r.group(1))
        res["avg"] = float(r.group(2))
        res["max"] = float(r.group(3))
    except ValueError:
        res["err"] = "rtt не спарсился"
        return res
    res["ok"] = True
    return res


def fmt_icmp_rtt(r: dict) -> str:
    """'43 мс' | '-' для UI-колонки RTT (ICMP фильтруется — не вердикт).

    '-' (ASCII), НЕ '—': em-dash — ambiguous-ширина, часть терминалов
    рендерит в 2 клетки → лесенка правой границы рамки (кейс №7)."""
    if r and r.get("ok"):
        return f"{r.get('avg', 0.0):.0f} мс"
    return "-"


# ── Деградированные вердикты (живой кейс окт.2026 №9) ────────────────────────
# ok=False с такой причиной = нода/туннель/REALITY ЖИВЫ, но доменный
# трафик через exit не ходит (мёртвый v6-egress или сломанный DNS).
# Ротация/UP-DOWN семантику НЕ меняем (ок=False остаётся ок=False —
# клиенты шлют домены, такая нода их не доставит), но UI/TG обязаны
# говорить «деградация», а не «недоступна»: владелец руками пинговал
# узел по IP (жив, 60 мс) и ловил мониторинг на лжи сразу в трёх
# местах (HM-панель DOWN, Тест 5 ERR, [T] «недоступна | RTT -»).
EXIT_DEGRADED_REASONS = frozenset({"DNS на exit", "v6-egress на exit"})


def is_exit_degraded(reason: str) -> bool:
    """Причина отказа full-path-зонда — «нода жива, домены не ходят».

    Для таких причин вызывающий код ([T]/HM/TG) обязан использовать
    честное слово «деградация»/«деградировала» вместо «недоступна»:
    ICMP/туннель/REALITY живы, недоступности нет."""
    return str(reason or "").strip() in EXIT_DEGRADED_REASONS


def check_node_full_path(nd: dict,
                         curl_timeout: int = 20,
                         want_ip: bool = False,
                         deep_diag: bool = False) -> dict:
    """Full-path проверка ПРЯМОЙ (без via) exit-ноды: временный xray-клиент + curl.

    want_ip=True — после успешной лестницы проб дополнительно спрашивает
    внешний IP (https://api.ipify.org через тот же временный socks) и
    кладёт его в res["exit_ip"] (зеркалит check_via_node_full_path;
    нужно exit_switch_watcher для детекта смены exit-IP).

    Поднимается отдельный xray (socks 127.0.0.1:<free port>) с ЕДИНСТВЕННЫМ
    REALITY-outbound ноды (ключи из state.json), через него гоняется лестница
    проб (_probe_ladder): http 204 → https 204 → https на IP-literal.

    ЗАЧЕМ (живой кейс окт. 2026 №3): голый TCP connect+close к REALITY-порту
    пишется на ноде-цели в error.log как «REALITY: processed invalid
    connection ... failed to read client hello». На chimera-нодах эта строка
    кормит ДВЕ защиты цели: fail2ban-джейл xray-reality (maxretry=5/10 мин)
    и DPI-detector (вес 3 за пробу, порог 6 → бан уже за 2 пробы). Мониторящие
    зонды Health Monitor / «Пинг Exit Node» / диагностики / SmartBalancer
    входной ноды ЗАБАНИВАЮТСЯ на собственной exit-ноде: все проверки падают
    в RST «Connection refused» при полностью живом трафике (u1nl банит
    entry: один раунд балансера = 3 коннекта = score 9 → DPI-бан).

    Валидный REALITY-хендшейк с ключами легитимен: invalid-логов не пишет,
    банами не считается и заодно проверяет РЕАЛЬНУЮ работоспособность
    (хендшейк + маршрутизация пробы), а не только TCP-доступность порта.

    deep_diag — зарезервирован (ног у прямой ноды нет: либо работает, либо
    нет); параметр сохранён для симметрии с check_via_node_full_path.

    Возвращает dict как check_via_node_full_path:
        ok      — нода жива (доменная проба доставила ответ)
        ms      — латентность полного пути (time_total curl)
        detail  — человекочитаемое описание (для HM-лога/меню)
        reason  — короткая причина отказа
        infra   — True = сбой МЕХАНИЗМА зонда (нет xray-бинарня, не
                  стартовал чекер, ...): такой результат НЕ говорит о
                  ноде ничего — вызывающий код обязан фолбэкнуться на
                  TCP-пробу. False = честный вердикт по ноде.
        xray_tail — хвост stderr xray-чекера (при отказе)
    """
    res = {"ok": False, "ms": 0.0, "exit_ip": "", "speed_mbps": 0.0,
           "detail": "", "reason": "", "legs": {}, "xray_tail": "",
           "infra": False}
    if not (nd or {}).get("host"):
        res["detail"] = "нода без host"
        res["reason"] = "нет host"
        res["infra"] = True
        return res

    xbin = _find_xray_bin()
    if not xbin:
        res["detail"] = "xray-бинарь не найден для full-path проверки"
        res["reason"] = "нет xray"
        res["infra"] = True
        return res

    socks_port = _free_local_port()
    # Конфиг проверки = прод-форма outbound-а (тот же билдер, что у
    # каскада), без dialerProxy: socks-in → exit-check напрямую. Поле
    # via вырезаем ЯВНО: это зонд ПРЯМОЙ ноды, во временном конфиге нет
    # хоп-outbound — dialerProxy указывал бы в никуда (живой кейс
    # окт.2026 №4: via-нода ee в [T]-пинге вечно «нода не отвечает» при
    # живой цепочке: build_hop_outbound честно ставит sockopt.
    # dialerProxy=via, xray не может набрать несуществующий прокси →
    # все HTTP-пробы 000). Выбор зонда — обязанность вызывающего кода:
    # via-нода с активным хопом → check_via_node_full_path (цепочка),
    # хоп выключен/удалён → сюда (генератор подключает ноду напрямую).
    exit_ob = build_hop_outbound({**nd, "via": "", "tag": "exit-check"})
    exit_ob = _pin_exit_v4(nd, exit_ob)
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-check",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": [exit_ob],
        "routing": {"rules": [
            {"type": "field",
             "inboundTag": ["socks-check"],
             "outboundTag": "exit-check"},
        ]},
    }

    try:
        with _TempXrayClient(cfg, xbin) as client:
            if client.start_error:
                res["detail"] = client.start_error
                res["reason"] = "xray не стартовал"
                res["infra"] = True
                return res
            if not client.alive():
                err = client.err_tail(200)
                res["detail"] = f"xray чекера упал: {err or '?'}"
                res["reason"] = "xray упал"
                res["infra"] = True
                return res

            pr = _probe_ladder(socks_port, curl_timeout)
            if pr["domain_ok"]:
                res["ok"] = True
                res["ms"] = pr["ms"] or 0.0
                res["reason"] = "нода жива"
                note = ""
                if pr["port80_blocked"]:
                    note = " — порт 80 с exit режется, 443 ок"
                elif pr["code"] != "204":
                    note = f" — проба отдала HTTP {pr['code']}, не 204"
                res["detail"] = f"нода жива (прямой REALITY-зонд){note}"
            elif pr["delivered"]:
                # IP-проба проходит, доменные — нет: нода доходит, но DNS/
                # домены на ней не работают → реальный клиентский трафик
                # (домены) через такую ноду не пойдёт.
                # P5 (кейс №9): v4-only домен через ноду ходит, а AAAA-
                # домены (P1/P2) умирают → DNS жив, сломан v6-egress.
                if _probe_v4only_domain(socks_port, curl_timeout):
                    res["reason"] = "v6-egress на exit"
                    res["detail"] = ("нода и REALITY живы, IP-проба и v4-домен "
                                     "через ноду ходят, но домены с AAAA не "
                                     "доходят — на exit-ноде мёртвый IPv6-egress "
                                     "(резолв в AAAA → набор мёртвого v6). Лечится "
                                     "на ноде: xray dns queryStrategy=UseIPv4 "
                                     "или починить v6")
                else:
                    res["reason"] = "DNS на exit"
                    res["detail"] = ("нода доходит (IP-проба проходит), но домены "
                                     "с ноды не резолвятся — проверьте DNS/порт 53 "
                                     "на exit-ноде")
            else:
                res["xray_tail"] = client.err_tail()
                res["reason"] = "нода не отвечает"
                res["detail"] = ("нода не отвечает (все HTTP-пробы 000): TCP "
                                 "может принимать, но REALITY/маршрут не "
                                 "работает")
                if res["xray_tail"]:
                    res["detail"] += f"  |  xray: {res['xray_tail'][-120:]}"

            # exit-IP (опционально; зеркалит check_via_node_full_path —
            # живой кейс окт.2026 №8: exit_switch_watcher следит за сменой
            # внешнего IP прямых нод, раньше параметр был только у via-зонда)
            if res["ok"] and want_ip:
                r2 = subprocess.run(
                    ["curl", "-s", "-m", str(curl_timeout),
                     "-x", f"socks5h://127.0.0.1:{socks_port}",
                     "https://api.ipify.org"],
                    capture_output=True, text=True,
                    timeout=curl_timeout + 10)
                ip = (r2.stdout or "").strip()
                if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', ip):
                    res["exit_ip"] = ip
            return res

    except Exception as e:
        res["detail"] = f"ошибка full-path проверки: {type(e).__name__}: {e}"
        res["reason"] = "ошибка проверки"
        res["infra"] = True
        return res


# =============================================================================
#  ИНТЕРАКТИВНОЕ МЕНЮ (Режим B → E → H)
# =============================================================================
def _pause() -> None:
    """Пауза после действия; EOF/Ctrl+C безопасны (канон icmp_gate._ig_pause)."""
    core = _core_module()
    DIM   = core.DIM
    NC    = core.NC
    try:
        input(f"{DIM}Enter - назад в меню...{NC}")
    except (EOFError, KeyboardInterrupt):
        pass


def _offer_rebuild() -> None:
    """Предложить пересборку конфига Xray после изменения хопов/via."""
    core = _core_module()
    _rebuild = getattr(core, "_rebuild_and_restart_xray", None)
    if not callable(_rebuild):
        return
    ans = core._box_ask("Пересобрать конфиг Xray и перезапустить сейчас? [y/N]").lower()
    if ans in ("y", "yes", "д", "да"):
        _rebuild("Xray активен - relay-хопы применены")


def _hop_from_link() -> Optional[dict]:
    """Новый хоп из vless:// ссылки (парсер ядра parse_vless_link)."""
    core = _core_module()
    DIM      = core.DIM
    NC       = core.NC
    _box_ask = core._box_ask
    _box_bottom = core._box_bottom
    _box_row = core._box_row
    _box_top = core._box_top
    _box_warn = core._box_warn

    _box_top("⛓  ДОБАВЛЕНИЕ ХОПА: ИЗ VLESS-ССЫЛКИ")
    _box_row()
    _box_row(f"  {DIM}Вставьте vless:// ссылку хопа (entry-подключение к посреднику).{NC}")
    _box_row(f"  {DIM}Все поля (host/port/uuid/pbk/sid/sni/fp/flow) подставятся сами.{NC}")
    _box_bottom()
    link = _box_ask("Вставьте VLESS-ссылку")
    if not link:
        return None
    parsed = core.parse_vless_link(link)
    if not parsed:
        _box_top("⛓  ДОБАВЛЕНИЕ ХОПА: ИЗ VLESS-ССЫЛКИ")
        _box_row()
        _box_warn("Не удалось распарсить ссылку.")
        _box_bottom()
        return None
    return {
        "tag": "", "host": parsed["host"], "port": parsed["port"],
        "uuid": parsed["uuid"], "pubkey": parsed.get("pubkey", ""),
        "shortid": parsed.get("shortid", ""), "sni": parsed.get("sni", ""),
        "fp": parsed.get("fp", "chrome"), "flow": parsed.get("flow", ""),
        "proto": parsed.get("proto", "reality"),
        "path": parsed.get("path", "/"),
        "xhttp_mode": parsed.get("xhttp_mode", "stream-up"),
        "via": "", "comment": "", "enabled": True,
    }


def _hop_from_chain_node() -> Optional[dict]:
    """Новый хоп из существующей exit-ноды каскада (копия клиентских полей)."""
    core = _core_module()
    DIM       = core.DIM
    NC        = core.NC
    _box_ask  = core._box_ask
    _box_bottom = core._box_bottom
    _box_item = core._box_item
    _box_row  = core._box_row
    _box_sep  = core._box_sep
    _box_top  = core._box_top

    nodes = _chain_nodes_from_state()
    if not nodes:
        _box_top("⛓  ДОБАВЛЕНИЕ ХОПА: ИЗ EXIT-НОДЫ")
        _box_row()
        _box_warn("В каскаде нет exit-нод (state.json: chain_nodes пуст).")
        _box_bottom()
        return None
    _box_top("⛓  ДОБАВЛЕНИЕ ХОПА: ИЗ EXIT-НОДЫ")
    _box_row()
    _box_row(f"  {DIM}Хоп получит копию клиентских полей выбранной ноды.{NC}")
    _box_row()
    for i, nd in enumerate(nodes, 1):
        _box_item(str(i), f"{nd.get('host', '?')}:{nd.get('port', 443)}  "
                          f"{DIM}proto={nd.get('proto', 'reality')}{NC}")
    _box_sep()
    _box_item("Q", f"{DIM}Отмена (Enter){NC}")
    _box_bottom()
    ch = _box_ask("Номер ноды")
    if not ch or not ch.isdigit() or not (1 <= int(ch) <= len(nodes)):
        return None
    nd = nodes[int(ch) - 1]
    return {
        "tag": "", "host": nd.get("host", ""), "port": nd.get("port", 443),
        "uuid": nd.get("uuid", ""), "pubkey": nd.get("pubkey", ""),
        "shortid": nd.get("shortid", ""), "sni": nd.get("sni", ""),
        "fp": nd.get("fp", "chrome"), "flow": nd.get("flow", ""),
        "proto": nd.get("proto", "reality"),
        "path": nd.get("path", "/"),
        "xhttp_mode": nd.get("xhttp_mode", "stream-up"),
        "via": "", "comment": "", "enabled": True,
    }


_HOP_FIELDS = [
    # (ключ, метка, подсказка-пример)
    ("host",        "Host",                  "hop.example.net"),
    ("port",        "Port",                  "443"),
    ("uuid",        "UUID (клиентский)",     "d34df00d-1111-…"),
    ("pubkey",      "REALITY pbk",           "RkFLRS1yZWFsaXR5LXB1YmxpYy1rZXkt…"),
    ("shortid",     "REALITY sid",           "0f1e2d3c4b5a6978"),
    ("sni",         "SNI (serverName)",      "hop.example.net"),
    ("fp",          "Fingerprint",           "firefox"),
    ("flow",        "Flow",                  "xtls-rprx-vision"),
    ("proto",       "Proto (reality/xhttp/xhttp_reality)", "reality"),
    ("path",        "Path (xhttp)",          "/"),
    ("xhttp_mode",  "xhttp mode",            "stream-up"),
    ("via",         "Via (свой хоп, N-hop)", "hop-… / пусто"),
    ("comment",     "Комментарий",           "вход через посредника FI"),
]


def _hop_manual(hop: Optional[dict] = None) -> Optional[dict]:
    """Ручной ввод/редактирование полей хопа (по одному, Enter = сохранить).
    Канон экспертного диалога Task 11: легенда-рамка с подсказками полей,
    затем EOF-безопасные промпты _box_ask между рамками."""
    core = _core_module()
    DIM          = core.DIM
    NC           = core.NC
    _box_ask     = core._box_ask
    _box_bottom  = core._box_bottom
    _box_kv      = core._box_kv
    _box_row     = core._box_row
    _box_top     = core._box_top

    h = dict(hop) if hop else {}
    _box_top("⛓  ПОЛЯ ХОПА  (ENTER = ОСТАВИТЬ ТЕКУЩЕЕ)")
    _box_row()
    for _key, _label, example in _HOP_FIELDS:
        _box_kv(_label, example)
    _box_row()
    _box_row(f"  {DIM}Введите значения по очереди; пустой Enter - оставить как есть.{NC}")
    _box_bottom()
    for key, label, example in _HOP_FIELDS:
        cur = h.get(key, "")
        if key == "port":
            cur = str(cur or 443)
        v = _box_ask(f"{label} [{cur or example}]")
        if v:
            h[key] = v
        elif key not in h:
            h[key] = cur
    if h.get("proto") == "reality" and not h.get("flow"):
        h["flow"] = "xtls-rprx-vision"
    try:
        h["port"] = int(h.get("port", 443))
    except (TypeError, ValueError):
        h["port"] = 443
    h.setdefault("enabled", True)
    return h


def do_chain_relay_menu() -> None:
    """Интерактивное меню управления релейными хопами (E → H)."""
    core = _core_module()
    _box_top = core._box_top
    _box_row = core._box_row
    _box_bottom = core._box_bottom
    _box_item = core._box_item
    _box_item_exit = core._box_item_exit
    _box_sep = core._box_sep
    _box_info = core._box_info
    _box_warn = core._box_warn
    _box_ok = core._box_ok
    _box_kv = core._box_kv
    _box_ask = core._box_ask
    info = core.info
    warn = core.warn
    success = core.success
    BOLD, CYAN, YELLOW, GREEN, RED, DIM, BLUE, NC = (
        core.BOLD, core.CYAN, core.YELLOW, core.GREEN, core.RED,
        core.DIM, core.BLUE, core.NC)

    import os as _os

    while True:
        _os.system("clear")
        hops = load_relay_hops()
        nodes = _chain_nodes_from_state()

        _box_top("⛓  CHAIN RELAY — РЕЛЕЙНЫЕ ХОПЫ (многохоповый каскад)")
        _box_row(f"  {DIM}Хоп = посредник: если exit недостижим напрямую (ТСПУ дроп по IP),{NC}")
        _box_row(f"  {DIM}соединение к exit устанавливается ЧЕРЕЗ хоп (Xray sockopt.dialerProxy).{NC}")
        _box_row(f"  {DIM}На самом хопе ничего ставить не нужно — entry для него обычный клиент.{NC}")
        _box_sep()

        if hops:
            _box_row(f"  {BOLD}Хопи ({len(hops)}):{NC}")
            for h in hops:
                en = (f"{GREEN}вкл{NC}" if h.get("enabled", True)
                      else f"{RED}выкл{NC}")
                via = (f"  {DIM}via:{h.get('via')}{NC}" if h.get("via") else "")
                cmt = (f"  {DIM}# {h.get('comment')}{NC}" if h.get("comment") else "")
                _box_row(f"    {CYAN}{h.get('tag', '?')}{NC}  "
                         f"{h.get('host', '?')}:{h.get('port', 443)}  "
                         f"{h.get('proto', 'reality')}  [{en}]{via}{cmt}")
        else:
            _box_row(f"  {DIM}Хопов нет.{NC}")
        _box_sep()

        if nodes:
            _box_row(f"  {BOLD}Exit-ноды → via:{NC}")
            for i, nd in enumerate(nodes):
                via = nd.get("via", "") or ""
                via_s = (f"{CYAN}{via}{NC}" if via else f"{DIM}напрямую{NC}")
                _box_row(f"    [{i+1}] {nd.get('host', '?')}:{nd.get('port', 443)}"
                         f"  →  {via_s}")
        _box_sep()

        _box_item("A", "Добавить хоп (vless-ссылка / из exit-ноды / вручную)")
        if hops:
            _box_item("E", "Изменить хоп (поля / вкл-выкл)")
            _box_item("D", "Удалить хоп")
        if nodes:
            _box_item("V", "Назначить exit-ноде хоп (via) / убрать")
        _box_item("T", "Проверить цепочки сейчас (full-path: exit-IP + латентность)")
        _box_item_exit("0", "Назад")
        _box_bottom()

        ch = _box_ask("Выбор").strip().lower()
        if ch in ("0", "q", ""):
            break

        # ── [A] Добавить хоп ─────────────────────────────────────────────
        elif ch == "a":
            _box_top("⛓  ДОБАВЛЕНИЕ ХОПА")
            _box_row()
            _box_item("1", "Из VLESS-ссылки")
            _box_item("2", "Из exit-ноды каскада (копия полей)")
            _box_item("3", "Вручную по полям")
            _box_sep()
            _box_item("Q", f"{DIM}Отмена (Enter){NC}")
            _box_bottom()
            src = _box_ask("Источник [1/2/3]")
            hop = None
            if src == "1":
                hop = _hop_from_link()
            elif src == "2":
                hop = _hop_from_chain_node()
            elif src == "3":
                hop = _hop_manual()
            else:
                continue
            if not hop:
                continue
            # tag + comment
            default_tag = _slug_tag(hop.get("host", ""), hops)
            hop["tag"] = _box_ask("Tag хопа", default_tag)
            c = _box_ask("Комментарий")
            if c:
                hop["comment"] = c
            errs = validate_hops(hops + [hop])
            if errs:
                _box_top("⛓  ДОБАВЛЕНИЕ ХОПА")
                _box_row()
                for e in errs:
                    _box_warn(f"{e}")
                _box_bottom()
                _pause()
                continue
            hops.append(hop)
            if save_relay_hops(hops):
                _box_top("⛓  ДОБАВЛЕНИЕ ХОПА")
                _box_row()
                _box_ok(f"Хоп «{hop['tag']}» добавлен")
                _box_bottom()
                _offer_rebuild()
            _pause()

        # ── [E] Изменить хоп ─────────────────────────────────────────────
        elif ch == "e" and hops:
            _box_top("⛓  ИЗМЕНЕНИЕ ХОПА")
            _box_row()
            for i, h in enumerate(hops, 1):
                en = (f"{GREEN}вкл{NC}" if h.get("enabled", True)
                      else f"{RED}выкл{NC}")
                _box_item(str(i), f"{h.get('tag', '?')}  {h.get('host', '?')}:"
                                  f"{h.get('port', 443)}  [{en}]")
            _box_sep()
            _box_item("Q", f"{DIM}Отмена (Enter){NC}")
            _box_bottom()
            n = _box_ask("Номер хопа")
            if not n.isdigit() or not (1 <= int(n) <= len(hops)):
                continue
            idx = int(n) - 1
            hop = hops[idx]
            _cur = "вкл" if hop.get("enabled", True) else "выкл"
            _box_top(f"⛓  ХОП «{hop.get('tag', '?')}»")
            _box_row()
            _box_kv("Адрес", f"{hop.get('host', '?')}:{hop.get('port', 443)}")
            _box_kv("Состояние", _cur)
            _box_row()
            _box_item("P", "Изменить поля")
            _box_item("T", "Вкл/выкл хоп")
            _box_sep()
            _box_item("Q", f"{DIM}Отмена (Enter){NC}")
            _box_bottom()
            mode = _box_ask("[P] поля / [T] вкл-выкл").lower()
            if mode == "t":
                hop["enabled"] = not hop.get("enabled", True)
                if save_relay_hops(hops):
                    _st = "включён" if hop["enabled"] else "выключен"
                    _box_top("⛓  ИЗМЕНЕНИЕ ХОПА")
                    _box_row()
                    _box_ok(f"Хоп «{hop.get('tag')}» {_st}")
                    _box_bottom()
                    _offer_rebuild()
                _pause()
                continue
            if mode != "p":
                continue
            hop2 = _hop_manual(hop)
            if hop2 is None:
                continue
            hop2["tag"] = hop.get("tag")       # tag не меняем здесь
            errs = validate_hops(hops[:idx] + [hop2] + hops[idx+1:])
            if errs:
                _box_top("⛓  ИЗМЕНЕНИЕ ХОПА")
                _box_row()
                for e in errs:
                    _box_warn(f"{e}")
                _box_bottom()
                _pause()
                continue
            hops[idx] = hop2
            if save_relay_hops(hops):
                _box_top("⛓  ИЗМЕНЕНИЕ ХОПА")
                _box_row()
                _box_ok(f"Хоп «{hop2['tag']}» обновлён")
                _box_bottom()
                _offer_rebuild()
            _pause()

        # ── [D] Удалить хоп ──────────────────────────────────────────────
        elif ch == "d" and hops:
            _box_top("⛓  УДАЛЕНИЕ ХОПА")
            _box_row()
            for i, h in enumerate(hops, 1):
                _box_item(str(i), f"{h.get('tag', '?')}  {h.get('host', '?')}:"
                                  f"{h.get('port', 443)}")
            _box_sep()
            _box_item("Q", f"{DIM}Отмена (Enter){NC}")
            _box_bottom()
            n = _box_ask("Номер хопа")
            if not n.isdigit() or not (1 <= int(n) <= len(hops)):
                continue
            idx = int(n) - 1
            tag = hops[idx].get("tag", "")
            # кто использует?
            used_by = [nd.get("host", "?") for nd in nodes if nd.get("via") == tag]
            used_by_hops = [h.get("tag", "?") for h in hops
                            if h.get("via") == tag and h.get("tag") != tag]
            if used_by or used_by_hops:
                _box_top("⛓  УДАЛЕНИЕ ХОПА")
                _box_row()
                _box_warn(f"Хоп «{tag}» используется: exit-ноды: "
                          f"{', '.join(used_by) or '-'}; хопи: "
                          f"{', '.join(used_by_hops) or '-'}")
                _box_row()
                _box_row(f"  {YELLOW}Сначала снимите зависимости (V / E).{NC}")
                _box_bottom()
                _pause()
                continue
            _box_top("⛓  УДАЛЕНИЕ ХОПА")
            _box_row()
            _box_kv("Хоп", f"{tag}  ({hops[idx].get('host', '?')}:{hops[idx].get('port', 443)})")
            _box_row()
            _box_row(f"  {YELLOW}Хоп будет убран из конфига Xray и relay_hops.json.{NC}")
            _box_bottom()
            ok = _box_ask(f"Удалить хоп «{tag}»? [y/N]").lower() in ("y", "yes", "д", "да")
            if ok:
                hops.pop(idx)
                if save_relay_hops(hops):
                    _box_top("⛓  УДАЛЕНИЕ ХОПА")
                    _box_row()
                    _box_ok(f"Хоп «{tag}» удалён")
                    _box_bottom()
                    _offer_rebuild()
            _pause()

        # ── [V] Назначить via ────────────────────────────────────────────
        elif ch == "v" and nodes:
            _box_top("⛓  VIA: ВЫБОР EXIT-НОДЫ")
            _box_row()
            for i, nd in enumerate(nodes, 1):
                via = nd.get("via", "") or ""
                via_s = (f"{CYAN}{via}{NC}" if via else f"{DIM}напрямую{NC}")
                _box_item(str(i), f"{nd.get('host', '?')}:{nd.get('port', 443)}"
                                  f"  ->  {via_s}")
            _box_sep()
            _box_item("Q", f"{DIM}Отмена (Enter){NC}")
            _box_bottom()
            n = _box_ask("Номер exit-ноды")
            if not n.isdigit() or not (1 <= int(n) <= len(nodes)):
                continue
            idx = int(n) - 1
            nd = nodes[idx]
            if not hops:
                _box_top(f"⛓  VIA ДЛЯ {nd.get('host', '?')}")
                _box_row()
                _box_warn("Хопов нет - сначала добавьте хоп (A).")
                _box_bottom()
                _pause()
                continue
            _box_top(f"⛓  VIA ДЛЯ EXIT-НОДЫ: {nd.get('host')}:{nd.get('port')}")
            _box_row()
            for j, h in enumerate(hops, 1):
                en = "" if h.get("enabled", True) else f"  {RED}[выкл]{NC}"
                _box_item(str(j), f"{h.get('tag')}  {h.get('host')}:{h.get('port')}{en}")
            _box_sep()
            _box_item("0", f"{DIM}Без хопа (напрямую){NC}")
            _box_item("Q", f"{DIM}Отмена (Enter){NC}")
            _box_bottom()
            v = _box_ask("Через какой хоп [номер/0]")
            if v == "":
                continue
            if v == "0":
                nd["via"] = ""
            elif v.isdigit() and 1 <= int(v) <= len(hops):
                nd["via"] = hops[int(v) - 1].get("tag", "")
            else:
                _box_top(f"⛓  VIA ДЛЯ {nd.get('host', '?')}")
                _box_row()
                _box_warn("Некорректный выбор.")
                _box_bottom()
                _pause()
                continue
            if _save_chain_nodes_via(nodes):
                via_lbl = nd.get("via") or "напрямую"
                _box_top("⛓  VIA НАЗНАЧЕНО")
                _box_row()
                _box_ok(f"{nd.get('host')}: via = {via_lbl}")
                _box_bottom()
                _offer_rebuild()
            _pause()

        # ── [T] Проверить цепочки ────────────────────────────────────────
        elif ch == "t":
            print()
            _box_top("⛓  ПРОВЕРКА ЦЕПОЧЕК")
            _box_row(f"  {DIM}Хопи — TCP-пинг; exit-ноды с via — full-path{NC}")
            _box_row(f"  {DIM}(временный xray-клиент через цепочку + HTTP-проба).{NC}")
            _box_sep()
            if not hops:
                _box_warn("Хопов нет — проверять нечего")
                _box_bottom()
                _pause()
                continue
            for h in hops:
                ok, ms = check_hop_tcp(h)
                st = (f"{GREEN}OK {ms:.0f} мс{NC}" if ok else f"{RED}DOWN{NC}")
                _box_row(f"  hop {h.get('tag')}:  {h.get('host')}:{h.get('port')}  →  {st}")
            _box_sep()
            for nd in nodes:
                via = nd.get("via", "") or ""
                if not via:
                    ok, ms = check_hop_tcp(nd)
                    st = (f"{GREEN}OK {ms:.0f} мс{NC}" if ok else f"{RED}DOWN{NC}")
                    _box_row(f"  exit {nd.get('host')}:  (напрямую)  →  {st}")
                elif not hop_via_tag_for(nd, hops):
                    # Хоп выключен/удалён: генератор прод-конфига в этом
                    # случае подключает ноду НАПРЯМУЮ (без dialerProxy) —
                    # FAIL «via не найден» был бы ложным. Проверяем TCP,
                    # как генератор (зеркалит test_disabled_hop_falls_
                    # back_direct).
                    ok, ms = check_hop_tcp(nd)
                    st = (f"{GREEN}OK {ms:.0f} мс{NC}" if ok else f"{RED}DOWN{NC}")
                    _box_row(f"  exit {nd.get('host')}:  "
                             f"(via {via} {RED}выкл{NC} → напрямую)  →  {st}")
                else:
                    r = check_via_node_full_path(nd, hops, want_ip=True)
                    if r["ok"]:
                        st = (f"{GREEN}OK {r['ms']:.0f} мс{NC}  "
                              f"exit-IP: {BOLD}{r['exit_ip'] or '?'}{NC}")
                        _box_row(f"  exit {nd.get('host')}:  (via {via})  →  {st}")
                        # некритичные заметки (порт 80 режется и т.п.)
                        _note = r.get("detail", "")
                        if " — " in _note:
                            _box_row(f"    {DIM}↳ "
                                     f"{_note.split(' — ', 1)[1][:90]}{NC}")
                    else:
                        _box_row(f"  exit {nd.get('host')}:  (via {via})  →  "
                                 f"{RED}FAIL{NC}  {DIM}{r.get('reason', '')}{NC}")
                        if r.get("detail"):
                            _box_row(f"    {DIM}↳ {r['detail'][:120]}{NC}")
            _box_bottom()
            _pause()
