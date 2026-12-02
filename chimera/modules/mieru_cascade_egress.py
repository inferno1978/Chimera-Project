"""
chimera/modules/mieru_cascade_egress.py
───────────────────────────────────────────────────────────────────────────────
Mieru Cascade — УСИЛЕННЫЙ режим (L7): штатный egress mita → SOCKS5 → Xray.

Клиент ──mTLS──► mita Entry (RU, server.json + egress)
                   │  egress.rules: PROXY * → socks5://127.0.0.1:PORT
                   ▼
                 Xray-инстанс (mieru-cascade-xray.service, свой конфиг)
                   │  inbound: socks (127.0.0.1, udp=true, noauth)
                   │  outbound: ┌ VLESS Reality → зарубежная нода (по ссылке)
                   │            │ или
                   │            └ freedom + sockopt.mark → awg1 (AWG-каскад)
                   ▼
                 зарубежная нода ──► Интернет (exit-IP = зарубежная нода)

ДЛЯ ЧЕГО: тяжёлые случаи — провайдер/ТСПУ режет сам протокол Mieru на
трансграничном стыке. Транспорт через границу — Xray (VLESS Reality,
маскировка под TLS к легитимному сайту) или существующий AWG-туннель
awg-каскада (fwmark → policy routing → awg1). Своего ядра НЕ тянем:
переиспользуется уже установленный /usr/local/bin/xray (ядро проекта),
поднимается ОТДЕЛЬНЫМ инстансом с собственным конфигом — основной
xray.service и /etc/xray/config.json не трогаем.

МЕХАНИКА:
  • mita (Entry) обязан быть установлен (standalone-Mieru): egress
    дописывается в server.json через mieru._build_server_config(egress=...)
    (формат сверен с hybrid_addon.build_mita_config), apply с бэкапом
    server.json.pre-egress и автооткатом, если mita не поднялся;
  • Xray-конфиг /etc/mieru-cascade/xray-egress.json: socks-in 127.0.0.1
    c udp=true (SOCKS5-ассоциации разрешены; факт UDP-проброса зависит
    от поддержки egress в upstream mita — TCP-цели идут стабильно,
    UDP-тяжёлые сценарии → realm-режим) + единственный egress-outbound;
  • юнит mieru-cascade-xray.service (User=xray + CAP_NET_ADMIN —
    SO_MARK для AWG-ветки; Restart=on-failure);
  • VLESS-ветка: зарубежная нода — любая Chimera в Режиме A (или
    exit-конфиг chain-каскада): вставляем vless://-ссылку, парсим
    (REALITY / xHTTP / xHTTP+REALITY), строим outbound;
  • AWG-ветка: НЕТ хардкода метки — fwmark читается из ЖИВЫХ ip rule
    (правило fwmark → table, в таблице default via … dev awg1) и
    сверяется с константой awg_cascade.AWGS_CASCADE_FWMARK; несовпадение
    или отсутствие правила → блокирующая ошибка ДО применения (иначе
    трафик уйдёт мимо туннеля напрямую с основного интерфейса RU!);
  • selftest: SOCKS5-хендшейк + CONNECT до 1.1.1.1:80 ЧЕРЕЗ туннель —
    доказывает весь путь Entry→exit до применения egress в mita;
  • переключение режимов транзакционно: сервисы прежнего режима гасятся
    ДО старта (systemctl disable --now), mita продолжается здесь.

NTP (критично): mita Entry терминирует mTLS клиентов → перед apply
жёсткий гейт: offset > 120 сек (2 минуты — требование задачи) = блок;
> 30 сек = предупреждение (документированный допуск mieru ±30 сек).
Часы чинятся установкой chrony (mieru._ensure_time_sync).

ОБФУСКАЦИЯ: клиентская сторона — пресеты standalone-Mieru Entry
(меню Mieru → [6], traffic-pattern blob в ссылках как обычно);
транспортная нога через границу — маскировка самого Xray (Reality),
trafficPattern mieru на неё не влияет.

Точка входа: mieru_cascade.do_mieru_cascade_menu() → mode == "egress" →
    do_egress_menu() → возвращает True (смена режима [M]) / False (Q).
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import re
import socket
import time
from pathlib import Path
from typing import Optional

from chimera.modules.proto_common import (
    ProtoCancelled,
    proto_ask,
)
from chimera.modules.port_registry import (
    port_register, port_unregister, ufw_close_port,
    SERVICE_MIERU_CASCADE,
)
from chimera.modules.mieru_cascade import (
    state_load, state_save, _run, _mieru,
    _TCP_PROBE_TIMEOUT,
)

# ══════════════════════════════════════════════════════════════════════════════
#  КОНСТАНТЫ
# ══════════════════════════════════════════════════════════════════════════════

_XRAY_BIN  = Path("/usr/local/bin/xray")
_EGRESS_CONF = Path("/etc/mieru-cascade/xray-egress.json")
_EGRESS_UNIT = Path("/etc/systemd/system/mieru-cascade-xray.service")
_UNIT_NAME = "mieru-cascade-xray"

_SOCKS_TAG_IN  = "socks-mieru-egress"
_SOCKS_TAG_OUT = "egress-out"

_MITA_CFG     = Path("/etc/mita/server.json")
_MITA_CFG_BAK = Path("/etc/mita/server.json.pre-egress")

_AWG_IFACE = "awg1"

# loopback-окно egress-socks: сразу за socks-окном hop-режима (24081-24130)
_SOCKS_BASE, _SOCKS_MAX = 24131, 24180

# NTP-гейт (требование задачи: mieru критичен, не более 2 минут;
# в проекте документирован более жёсткий допуск ±30 сек)
NTP_BLOCK_MS = 120_000
NTP_WARN_MS  = 30_000

_RE_UUID = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_SELFTEST_TIMEOUT = 4


# ══════════════════════════════════════════════════════════════════════════════
#  STATE
# ══════════════════════════════════════════════════════════════════════════════

def _egress_defaults() -> dict:
    return {
        "transport": "",          # "" | "vless" | "awg"
        "socks_port": 0,          # loopback-порт socks-инбаунда Xray
        "vless_link": "",         # исходная vless://-ссылка (для re-apply)
        "vless": {},              # распарсенные поля ноды
        "awg": {"mark": None, "table": None},   # живой fwmark из ip rule
        "applied": False,
    }


def _egress(st: dict) -> dict:
    """Под-стейт egress (мутабельный, st['egress'])."""
    if not isinstance(st.get("egress"), dict):
        st["egress"] = {}
    data = st["egress"]
    for k, v in _egress_defaults().items():
        data.setdefault(k, v)
    return data


# ══════════════════════════════════════════════════════════════════════════════
#  ГЕНЕРАТОРЫ КОНФИГОВ (чистые функции — тестируются юнит-тестами)
# ══════════════════════════════════════════════════════════════════════════════

def mita_egress_json(socks_port: int) -> dict:
    """Блок egress для server.json mita — формат дословно как в
    hybrid_addon.build_mita_config (проверен в проде гибрида):
    весь исходящий трафик mita → локальный SOCKS5 Xray."""
    return {
        "proxies": [
            {
                "name": "xray-egress",
                "protocol": "SOCKS5_PROXY_PROTOCOL",
                "host": "127.0.0.1",
                "port": int(socks_port),
            }
        ],
        "rules": [
            {
                "ipRanges": ["*"],
                "domainNames": ["*"],
                "action": "PROXY",
                "proxyNames": ["xray-egress"],
            }
        ],
    }


def _vless_outbound(node: dict, tag: str = _SOCKS_TAG_OUT) -> dict:
    """VLESS-клиент outbound из полей parse_vless_link-формата.
    Три формы (как chain_relay.build_hop_outbound): reality (tcp),
    xhttp (tls), xhttp_reality. Без dialerProxy — прямая нога до exit."""
    proto = node.get("proto") or "reality"
    flow = (node.get("flow") or "xtls-rprx-vision") if proto == "reality" else ""
    user = {"id": node.get("uuid", ""), "encryption": "none"}
    if flow:
        user["flow"] = flow
    out = {
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": node.get("host", ""),
            "port": int(node.get("port") or 443),
            "users": [user],
        }]},
    }
    reality = {
        "show": False,
        "fingerprint": node.get("fp") or "chrome",
        "serverName": node.get("sni") or "",
        "publicKey": node.get("pubkey") or "",
        "shortId": node.get("shortid") or "",
        "spiderX": "/",
    }
    if proto == "reality":
        out["streamSettings"] = {
            "network": "tcp",
            "security": "reality",
            "realitySettings": reality,
        }
        return out
    # xhttp / xhttp_reality
    ss = {
        "network": "xhttp",
        "xhttpSettings": {
            "path": node.get("path") or "/",
            "mode": node.get("xhttp_mode") or "stream-up",
        },
    }
    if proto == "xhttp_reality":
        ss["security"] = "reality"
        ss["realitySettings"] = reality
    else:
        ss["security"] = "tls"
        ss["tlsSettings"] = {
            "serverName": node.get("sni") or "",
            "fingerprint": node.get("fp") or "chrome",
            "allowInsecure": False,
        }
    out["streamSettings"] = ss
    return out


def xray_egress_config(transport: str, socks_port: int,
                       vless_node: Optional[dict] = None,
                       mark: Optional[int] = None) -> dict:
    """Конфиг ОТДЕЛЬНОГО инстанса Xray (socks-in на loopback → egress-out).

    socks-in: auth noauth (слушает только 127.0.0.1) + udp=true —
    SOCKS5 UDP-ассоциации разрешены (нюанс: mita egress в основном
    гоняет TCP; UDP через egress зависит от upstream).

    AWG-ветка: freedom-outbound + streamSettings.sockopt.mark — метка
    ОБЯЗАНА совпадать с fwmark в ip rule для awg1 (см. awg_preflight):
    иначе трафик уйдёт мимо туннеля с основного интерфейса."""
    if transport == "awg":
        outbound = {
            "tag": _SOCKS_TAG_OUT,
            "protocol": "freedom",
            "settings": {"domainStrategy": "UseIPv4"},
        }
        if mark is not None:
            outbound["streamSettings"] = {"sockopt": {"mark": int(mark)}}
    else:
        outbound = _vless_outbound(vless_node or {})
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": _SOCKS_TAG_IN,
            "listen": "127.0.0.1",
            "port": int(socks_port),
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        }],
        "outbounds": [
            outbound,
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"rules": [{
            "type": "field",
            "inboundTag": [_SOCKS_TAG_IN],
            "outboundTag": _SOCKS_TAG_OUT,
        }]},
    }


def xray_unit_text() -> str:
    """Юнит отдельного Xray-инстанса egress (по образцу xray.service:
    User=xray + CAP_NET_ADMIN для SO_MARK AWG-ветки; NoNewPrivileges)."""
    return (
        "[Unit]\n"
        "Description=Mieru cascade egress Xray (SOCKS5 → exit tunnel)\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "User=xray\n"
        "Group=xray\n"
        "Type=simple\n"
        f"ExecStart={_XRAY_BIN} run -c {_EGRESS_CONF}\n"
        "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n"
        "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE\n"
        "NoNewPrivileges=true\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


# ══════════════════════════════════════════════════════════════════════════════
#  ПАРСЕР VLESS-ССЫЛКИ (формат сверен с _core.parse_vless_link — локальная
#  копия, чтобы не тянуть монолит _core в изолированные тесты/каскад)
# ══════════════════════════════════════════════════════════════════════════════

def parse_vless_link(link: str) -> Optional[dict]:
    """vless://UUID@host:port?params#name → поля ноды (как
    _core.parse_vless_link). None при ошибке парсинга."""
    import urllib.parse
    link = (link or "").strip()
    if not link.startswith("vless://"):
        return None
    try:
        rest = link[len("vless://"):]
        if "#" in rest:
            rest, _frag = rest.rsplit("#", 1)
        at_pos = rest.find("@")
        if at_pos < 0:
            return None
        uid = rest[:at_pos]
        if not _RE_UUID.match(uid):
            return None     # как _core.parse_vless_link: невалидный UUID → None
        rest = rest[at_pos + 1:]
        if "?" in rest:
            hostport, qs = rest.split("?", 1)
        else:
            hostport, qs = rest, ""
        if hostport.startswith("["):
            br = hostport.find("]")
            host = hostport[1:br]
            port_part = hostport[br + 1:]
            port = int(port_part.lstrip(":")) if port_part.lstrip(":") else 443
        else:
            parts = hostport.rsplit(":", 1)
            host = parts[0]
            port = int(parts[1]) if len(parts) > 1 else 443
        params = dict(urllib.parse.parse_qsl(qs))

        security = params.get("security", "")
        net_type = params.get("type", "tcp")

        if security == "reality" and (net_type in ("xhttp", "http")
                                      or "mode" in params):
            proto = "xhttp_reality"
        elif security == "reality":
            proto = "reality"
        elif security in ("tls", "") and net_type in ("xhttp", "http"):
            proto = "xhttp"
        elif security == "tls":
            proto = "xhttp"
        else:
            proto = "reality"

        return {
            "host": host,
            "port": port,
            "uuid": uid,
            "pubkey": params.get("pbk", ""),
            "shortid": params.get("sid", ""),
            "sni": params.get("sni", host),
            "fp": params.get("fp", "chrome"),
            "flow": params.get("flow", ""),
            "proto": proto,
            "path": params.get("path", "/"),
            "xhttp_mode": params.get("mode", "stream-up"),
        }
    except (ValueError, IndexError):
        return None


def _vless_link_valid(node: Optional[dict]) -> bool:
    return bool(node and _RE_UUID.match(node.get("uuid", ""))
                and node.get("host"))


# ══════════════════════════════════════════════════════════════════════════════
#  AWG-ПРЕФЛАЙТ: живой fwmark из ip rule (нюанс 2 — никакого хардкода)
# ══════════════════════════════════════════════════════════════════════════════

def _awg_fwmark_constant() -> Optional[int]:
    """Константа fwmark awg-каскада (лениво; None — модуль недоступен)."""
    try:
        from chimera.modules.awg_cascade import AWGS_CASCADE_FWMARK
        return int(AWGS_CASCADE_FWMARK)
    except Exception:
        return None


def _parse_ip_rules(text: str) -> list:
    """`ip rule show` → [(mark, table)]. Формат: 'N: from all fwmark
    0x8200 lookup 2000' (hex и десятичная метка)."""
    out = []
    for line in (text or "").splitlines():
        m = re.search(r"fwmark\s+(0x[0-9a-fA-F]+|\d+)\s+lookup\s+(\d+)",
                      line)
        if m:
            mark = int(m.group(1), 0)
            table = int(m.group(2))
            out.append((mark, table))
    return out


def awg_preflight() -> tuple:
    """Проверка AWG-ветки ДО применения. Возвращает (ok, info):
    info = {"mark": int, "table": int, "warn": str, "err": str}.

    Цепочка: интерфейс awg1 поднят → в ip rule есть fwmark-правило →
    таблица этого правила содержит default via … dev awg1. Метка
    сверяется с константой awg-каскада: расхождение — warn (берём
    живую: правило в ядре главнее константы), отсутствие правил — err."""
    m = _mieru()
    info = {"mark": None, "table": None, "warn": "", "err": ""}
    r = _run(["ip", "link", "show", _AWG_IFACE], capture=True)
    if r.returncode != 0:
        info["err"] = (f"интерфейс {_AWG_IFACE} не поднят — настройте "
                       f"AWG-каскад (меню AWG → каскад) или выберите "
                       f"VLESS-транспорт")
        return False, info
    rr = _run(["ip", "rule", "show"], capture=True)
    if rr.returncode != 0:
        info["err"] = "ip rule show не ответил"
        return False, info
    candidates = _parse_ip_rules(rr.stdout or "")
    if not candidates:
        info["err"] = ("в ip rule нет fwmark-правил — AWG-каскад не "
                       "настроен (рулсет не применён)")
        return False, info
    constant = _awg_fwmark_constant()
    chosen = None
    for mark, table in candidates:
        rt = _run(["ip", "route", "show", "table", str(table)], capture=True)
        if rt.returncode == 0 and f"dev {_AWG_IFACE}" in (rt.stdout or "") \
                and "default" in (rt.stdout or ""):
            if constant is not None and mark == constant:
                chosen = (mark, table)
                break
            if chosen is None:
                chosen = (mark, table)
    if chosen is None:
        info["err"] = ("ни одна fwmark-таблица не содержит default via "
                       f"dev {_AWG_IFACE} — маршрут туннеля не поднят")
        return False, info
    mark, table = chosen
    info["mark"] = mark
    info["table"] = table
    if constant is not None and mark != constant:
        info["warn"] = (f"живая метка 0x{mark:x} ≠ константе awg-каскада "
                        f"0x{constant:x} — использую живую (правило в ядре "
                        f"главнее)")
    return True, info


# ══════════════════════════════════════════════════════════════════════════════
#  NTP-ГЕЙТ (требование задачи: не более 2 минут; допуск mieru ±30 сек)
# ══════════════════════════════════════════════════════════════════════════════

def _ntp_offset_ms() -> tuple:
    """(is_synced, description, offset_ms) — переиспользует парсер
    chronyc из mieru_stats (лениво)."""
    try:
        from chimera.modules.mieru_stats import _ntp_status
        return _ntp_status()
    except Exception:
        return True, "статус неизвестен", 0.0


def _ntp_gate() -> tuple:
    """(ok, line). ok=False — рассинхрон > 2 минут: БЛОК apply (mita
    будет отбрасывать клиентов). 30–120 сек — предупреждение."""
    m = _mieru()
    synced, desc, offset_ms = _ntp_offset_ms()
    if not synced:
        # нет NTP вообще → ставим chrony (как в mieru._ensure_time_sync)
        m._ensure_time_sync()
        synced, desc, offset_ms = _ntp_offset_ms()
    offset = abs(float(offset_ms or 0.0))
    if offset > NTP_BLOCK_MS:
        line = (f"КРИТИЧНО: расхождение часов {offset / 1000:.0f} сек "
                f"(> 2 мин) — mita будет отбрасывать клиентов. "
                f"Чинить: apt-get install -y chrony && "
                f"systemctl enable --now chrony")
        return False, line
    if offset > NTP_WARN_MS:
        return True, (f"⚠ {desc} — отклонение {offset / 1000:.0f} сек "
                      f"(допуск mieru ±30 сек)")
    return True, f"{desc}"


# ══════════════════════════════════════════════════════════════════════════════
#  SELFTEST SOCKS5 (порт hybrid_addon.selftest_socks5: greeting + CONNECT)
# ══════════════════════════════════════════════════════════════════════════════

def _selftest_socks5(port: int, timeout: float = _SELFTEST_TIMEOUT) -> bool:
    """SOCKS5-хендшейк + CONNECT 1.1.1.1:80 ЧЕРЕЗ туннель: доказывает
    весь путь socks-in → egress-out → зарубежная нода → интернет."""
    try:
        with socket.create_connection(("127.0.0.1", int(port)),
                                      timeout=timeout) as s:
            s.sendall(b"\x05\x01\x00")          # v5, 1 метод, no-auth
            resp = s.recv(2)
            if resp != b"\x05\x00":
                return False
            req = (b"\x05\x01\x00\x01" + socket.inet_aton("1.1.1.1")
                   + (80).to_bytes(2, "big"))
            s.sendall(req)
            resp = s.recv(10)
            return len(resp) >= 2 and resp[1] == 0x00
    except OSError:
        return False


# ══════════════════════════════════════════════════════════════════════════════
#  ПРИМЕНИТЬ / ОСТАНОВИТЬ
# ══════════════════════════════════════════════════════════════════════════════

def _xray_available() -> bool:
    return _XRAY_BIN.exists()


def _validate_xray_conf(conf_path: Path) -> bool:
    r = _run([str(_XRAY_BIN), "run", "-test", "-c", str(conf_path)],
             capture=True)
    return r.returncode == 0


def _alloc_socks_port() -> Optional[int]:
    for p in range(_SOCKS_BASE, _SOCKS_MAX + 1):
        ok, _msg = port_register(
            SERVICE_MIERU_CASCADE, p, "tcp",
            comment="mieru-cascade egress socks (loopback)")
        if ok:
            return p
    return None


def _mita_pattern_cfg(mst: dict) -> Optional[dict]:
    """Текущий trafficPattern mita Entry (custom → пресет → None)."""
    m = _mieru()
    if mst.get("traffic_pattern_custom"):
        return mst["traffic_pattern_custom"]
    name = mst.get("traffic_preset") or "basic"
    if name and name != "disabled":
        return m._MIERU_TRAFFIC_PRESETS.get(name, {}).get("config")
    return None


def _rebuild_mita_config(st: dict, mst: dict,
                         with_egress: Optional[dict] = None) -> bool:
    """Перегенерировать server.json mita (с egress-блоком или без),
    apply + restart. Возврат — поднялся ли mita."""
    m = _mieru()
    cfg = m._build_server_config(
        mst.get("users", []),
        mst.get("port_start", m._DEFAULT_PORT_START),
        mst.get("port_end", m._DEFAULT_PORT_END),
        mst.get("protocol", m._DEFAULT_PROTOCOL),
        traffic_pattern=_mita_pattern_cfg(mst),
        egress=with_egress,
    )
    err = m._apply_server_config(cfg)
    if err:
        print(f"  {m.RED}✗{m.NC} mita apply config: {err[:200]}")
        return False
    _run(["systemctl", "restart", m._SERVICE_NAME])
    time.sleep(3)
    r = _run(["systemctl", "is-active", m._SERVICE_NAME], capture=True)
    return (r.stdout or "").strip() == "active"


def _rollback_mita_cfg(st: dict, mst: dict) -> bool:
    """Откат server.json после неудачного рестарта: приоритет — бэкап
    .pre-egress (байт-в-байт прежний конфиг), иначе перегенерация без
    egress. mita обязан подняться — иначе повторный рестарт+ждать."""
    m = _mieru()
    if _MITA_CFG_BAK.exists() and _MITA_CFG.exists():
        try:
            _MITA_CFG.write_text(_MITA_CFG_BAK.read_text(encoding="utf-8"),
                                 encoding="utf-8")
            r = _run([str(m._MITA_BIN), "apply", "config", str(_MITA_CFG)],
                     capture=True)
            if r.returncode == 0:
                _run(["systemctl", "restart", m._SERVICE_NAME])
                time.sleep(3)
                rr = _run(["systemctl", "is-active", m._SERVICE_NAME],
                          capture=True)
                if (rr.stdout or "").strip() == "active":
                    return True
        except OSError:
            pass
    return _rebuild_mita_config(st, mst, with_egress=None)


def apply_egress(st: dict) -> bool:
    """Полный apply УСИЛЕННОГО режима: NTP-гейт → транспорт → xray-инстанс
    → selftest → mita-egress (с бэкапом и откатом)."""
    m = _mieru()
    e = _egress(st)

    if not m._MITA_BIN.exists() or not m._is_installed():
        print(f"  {m.RED}✗{m.NC} standalone-Mieru не установлен — mita "
              f"(Entry) обязателен для egress-режима (меню Mieru → [1])")
        return False

    ok, line = _ntp_gate()
    if not ok:
        m._box_top("⏰  NTP: ЧАСЫ РАСШИНХРОНИЗИРОВАНЫ")
        m._box_row()
        m._box_err(line)
        m._box_row()
        m._box_info("Mieru критичен к времени (не более 2 минут; допуск "
                    "±30 сек).")
        m._box_info("Установите chrony и повторите применение.")
        m._box_bot()
        return False
    if line.startswith("⚠"):
        print(f"  {m.YELLOW}{line}{m.NC}")

    transport = e.get("transport") or ""
    mark = None
    if transport == "vless":
        node = parse_vless_link(e.get("vless_link") or "")
        if not _vless_link_valid(node):
            print(f"  {m.RED}✗{m.NC} VLESS-ссылка не задана/не парсится — "
                  f"задайте транспорт [1]")
            return False
        lat = _probe_tcp(node.get("host", ""), int(node.get("port") or 443))
        if lat is None:
            print(f"  {m.YELLOW}⚠{m.NC} зарубежная нода {node['host']}:"
                  f"{node['port']} не отвечает TCP с этой ноды — "
                  f"продолжаю (проверит selftest)")
        else:
            print(f"  {m.GREEN}✓{m.NC} нода {node['host']}:{node['port']} "
                  f"доступна ({lat}мс)")
    elif transport == "awg":
        ok, info = awg_preflight()
        if not ok:
            m._box_top("🪝  AWG-ПРЕФЛАЙТ ПРОВАЛЕН")
            m._box_row()
            m._box_err(info.get("err") or "неизвестная ошибка")
            m._box_row()
            m._box_info("Без fwmark-правила трафик уйдёт мимо туннеля "
                        "напрямую с RU-интерфейса — применение остановлено.")
            m._box_bot()
            return False
        mark = int(info["mark"])
        if info.get("warn"):
            print(f"  {m.YELLOW}{info['warn']}{m.NC}")
        print(f"  {m.GREEN}✓{m.NC} awg1: fwmark 0x{mark:x} → "
              f"table {info['table']} (default via awg1)")
    else:
        print(f"  {m.RED}✗{m.NC} транспорт не задан — [1] (VLESS-ссылка "
              f"или AWG-туннель)")
        return False

    if not _xray_available():
        print(f"  {m.RED}✗{m.NC} Xray не установлен (/usr/local/bin/xray) — "
              f"ядро проекта ставится меню VLESS → [1]. Новое ядро не "
              f"тянется: egress переиспользует существующее.")
        return False

    if not e.get("socks_port"):
        p = _alloc_socks_port()
        if not p:
            print(f"  {m.RED}✗{m.NC} не нашлось свободного loopback-порта "
                  f"в окне {_SOCKS_BASE}-{_SOCKS_MAX}")
            return False
        e["socks_port"] = p

    # нюанс-3: прежний режим (realm/hop) гасится ДО старта xray+mita-egress
    from chimera.modules import mieru_cascade
    mieru_cascade._teardown_other_modes(st, keep="egress")

    socks_port = int(e["socks_port"])
    node = parse_vless_link(e.get("vless_link") or "") if transport == "vless" else None
    conf = xray_egress_config(transport, socks_port,
                              vless_node=node, mark=mark)
    _EGRESS_CONF.parent.mkdir(parents=True, exist_ok=True)
    _EGRESS_CONF.write_text(json.dumps(conf, indent=2, ensure_ascii=False))
    if not _validate_xray_conf(_EGRESS_CONF):
        print(f"  {m.RED}✗{m.NC} xray отклонил конфиг (run -test) — "
              f"проверьте параметры ноды")
        jr = _run([str(_XRAY_BIN), "run", "-test", "-c", str(_EGRESS_CONF)],
                  capture=True)
        for line in ((jr.stdout or "") + (jr.stderr or "")).splitlines()[:6]:
            print(f"     {m.DIM}{line[:160]}{m.NC}")
        return False

    _EGRESS_UNIT.write_text(xray_unit_text())
    _run(["systemctl", "daemon-reload"])
    _run(["systemctl", "enable", _UNIT_NAME])
    _run(["systemctl", "restart", _UNIT_NAME])
    time.sleep(1.0)

    selftest_ok = False
    for attempt in range(3):
        if _selftest_socks5(socks_port):
            selftest_ok = True
            break
        _run(["systemctl", "restart", _UNIT_NAME], capture=True)
        time.sleep(1.5)
    if not selftest_ok:
        print(f"  {m.RED}✗{m.NC} selftest SOCKS5 через туннель не прошёл "
              f"(3 попытки) — egress НЕ применён к mita")
        _run(["systemctl", "disable", "--now", _UNIT_NAME], capture=True)
        jr = _run(["journalctl", "-u", _UNIT_NAME, "-n", "8",
                   "--no-pager"], capture=True)
        for line in (jr.stdout or "").splitlines()[-8:]:
            print(f"     {m.DIM}{line[:160]}{m.NC}")
        return False
    print(f"  {m.GREEN}✓{m.NC} selftest: SOCKS5 → туннель → интернет OK "
          f"(127.0.0.1:{socks_port})")

    # mita egress: бэкап только при первом apply (иначе в бэкапе окажется
    # конфиг уже с egress); рестарт с автооткатом при падении
    mst = m.proto_load_state(m._MODULE_STATE)
    if not e.get("applied"):
        try:
            if _MITA_CFG.exists():
                _MITA_CFG_BAK.write_text(
                    _MITA_CFG.read_text(encoding="utf-8"), encoding="utf-8")
        except OSError:
            pass
    if not _rebuild_mita_config(st, mst,
                                with_egress=mita_egress_json(socks_port)):
        print(f"  {m.RED}✗{m.NC} mita не поднялся с egress — откатываю "
              f"конфиг")
        if _rollback_mita_cfg(st, mst):
            print(f"  {m.GREEN}✓{m.NC} server.json восстановлен, mita "
                  f"работает без egress")
        else:
            print(f"  {m.RED}✗{m.NC} откат не удался — проверьте "
                  f"journalctl -u mita вручную!")
        return False

    e["awg"] = {"mark": mark, "table": None}
    e["applied"] = True
    st["role"] = "entry"
    state_save(st)

    m._box_top("✅  EGRESS-КАСКАД ПРИМЕНЁН")
    m._box_row()
    m._box_kv("mita (Entry):", f"{m.YELLOW}server.json + egress → "
              f"127.0.0.1:{socks_port}{m.NC}")
    m._box_kv("Xray-инстанс:", f"{m.YELLOW}{_UNIT_NAME}{m.NC}")
    if transport == "vless":
        n = node or {}
        m._box_kv("Транспорт:", f"VLESS {n.get('proto')} → "
                  f"{n.get('host')}:{n.get('port')}")
    else:
        m._box_kv("Транспорт:", f"AWG freedom+mark 0x{mark:x} → awg1")
    m._box_row()
    m._box_info("Клиенты подключаются к mita Entry как обычно (меню "
                "Mieru); исходящий IP = зарубежная нода.")
    m._box_info(f"{m.DIM}UDP через egress зависит от upstream mita; "
                f"UDP-тяжёлые сценарии → realm-режим [M].{m.NC}")
    m._box_row()
    m._box_info("Ссылки для клиентов — [5] (или меню каскада → [L]).")
    m._box_bot()
    return True


def _probe_tcp(host: str, port: int) -> Optional[int]:
    try:
        t0 = time.time()
        with socket.create_connection((host, port),
                                      timeout=_TCP_PROBE_TIMEOUT):
            return int((time.time() - t0) * 1000)
    except OSError:
        return None


def stop_egress(st: dict) -> None:
    """Деактивация: xray-инстанс disable --now, mita-конфиг без egress,
    socks-порт освобождён. Данные сохраняются в state."""
    m = _mieru()
    e = st.get("egress") if isinstance(st.get("egress"), dict) else None
    _run(["systemctl", "disable", "--now", _UNIT_NAME], capture=True)
    if e is None:
        return
    p = int(e.get("socks_port") or 0)
    if p:
        ufw_close_port(p, "tcp", SERVICE_MIERU_CASCADE)
        port_unregister(SERVICE_MIERU_CASCADE, port=p)
    # mita: вернуть конфиг без egress (если mita стоит)
    if m._MITA_BIN.exists():
        mst = m.proto_load_state(m._MODULE_STATE)
        try:
            if _rebuild_mita_config(st, mst, with_egress=None):
                print(f"  {m.GREEN}✓{m.NC} mita работает без egress")
        except Exception:
            pass
    _MITA_CFG_BAK.unlink(missing_ok=True)
    if e.get("applied"):
        e["applied"] = False
        state_save(st)
        print(f"  {m.GREEN}✓{m.NC} egress-режим остановлен (mita без "
              f"egress, xray-инстанс погашен)")


def uninstall_egress(st: dict) -> None:
    """Полная зачистка артефактов режима (full uninstall каскада)."""
    stop_egress(st)
    _EGRESS_UNIT.unlink(missing_ok=True)
    _EGRESS_CONF.unlink(missing_ok=True)
    _MITA_CFG_BAK.unlink(missing_ok=True)
    _run(["systemctl", "daemon-reload"], capture=True)


# ══════════════════════════════════════════════════════════════════════════════
#  HEALTH (для health-тика каскада)
# ══════════════════════════════════════════════════════════════════════════════

def egress_health(st: dict, verbose: bool = False) -> dict:
    """Пробы egress-режима: юниты xray/mita + selftest через туннель."""
    m = _mieru()
    e = _egress(st)
    result = {"checked": 0, "changed": [], "rebalanced": False, "ok": False}
    if not e.get("applied"):
        return result
    result["checked"] = 1
    rx = _run(["systemctl", "is-active", _UNIT_NAME], capture=True)
    xray_ok = (rx.stdout or "").strip() == "active"
    rm = _run(["systemctl", "is-active", "mita"], capture=True)
    mita_ok = (rm.stdout or "").strip() == "active"
    tunnel_ok = xray_ok and _selftest_socks5(int(e.get("socks_port") or 0))
    result["ok"] = tunnel_ok and mita_ok
    if verbose:
        mark_x = m.GREEN + "✓" if xray_ok else m.RED + "✗"
        mark_m = m.GREEN + "✓" if mita_ok else m.RED + "✗"
        mark_t = m.GREEN + "✓" if tunnel_ok else m.RED + "✗"
        print(f"  {mark_x}{m.NC} {m.BOLD}xray-egress{m.NC}: "
              f"{'active' if xray_ok else 'не активен'}")
        print(f"  {mark_m}{m.NC} {m.BOLD}mita{m.NC}: "
              f"{'active' if mita_ok else 'не активен'}")
        print(f"  {mark_t}{m.NC} {m.BOLD}туннель{m.NC}: "
              f"{'SOCKS5 → exit OK' if tunnel_ok else 'selftest провален'}")
    # self-healing: мёртвый юнит — рестарт (mita не трогаем: он в ведении
    # standalone-модуля; egress-конфиг применён/откачен только через apply)
    if xray_ok is False:
        _run(["systemctl", "restart", _UNIT_NAME], capture=True)
        if verbose:
            print(f"  {m.YELLOW}⟳{m.NC} {m.BOLD}xray-egress{m.NC}: рестарт "
                  f"(self-healing)")
    return result


# ══════════════════════════════════════════════════════════════════════════════
#  ПОДМЕНЮ ТРАНСПОРТА
# ══════════════════════════════════════════════════════════════════════════════

def _transport_menu(st: dict) -> None:
    m = _mieru()
    e = _egress(st)
    m._box_top("🚇  ТРАНСПОРТ EGRESS  •  через границу")
    m._box_row()
    m._box_info("VLESS Reality — зарубежная Chimera-нода (Режим A) или")
    m._box_info("exit chain-каскада; вставьте её vless://-ссылку.")
    m._box_info("AWG — существующий туннель awg-каскада на этой ноде")
    m._box_info(f"(awg1, fwmark из живых ip rule, интерфейс {_AWG_IFACE}).")
    m._box_row()
    cur = e.get("transport") or ""
    if cur == "vless":
        n = parse_vless_link(e.get("vless_link") or "") or {}
        m._box_kv("Текущий:", f"VLESS → {n.get('host', '—')}:"
                  f"{n.get('port', '—')} {m.DIM}({n.get('proto', '')}){m.NC}")
    elif cur == "awg":
        awg_mark = (e.get("awg") or {}).get("mark")
        m._box_kv("Текущий:", f"AWG {m.DIM}(mark "
                  f"{'0x%x' % awg_mark if awg_mark else '—'}){m.NC}")
    else:
        m._box_kv("Текущий:", f"{m.DIM}не задан{m.NC}")
    m._box_row()
    m._box_item("1", "VLESS-ссылка (Reality / xHTTP / xHTTP+Reality)")
    m._box_item("2", "AWG-туннель awg-каскада (префлайт fwmark)")
    m._box_item("Q", "← Отмена")
    m._box_bot(); print()
    try:
        ch = proto_ask(f"{m.CYAN}Выбор: {m.NC}", c=True).strip().lower()
    except ProtoCancelled:
        return
    if ch == "1":
        raw = proto_ask(f"  {m.CYAN}vless:// ссылка зарубежной ноды: {m.NC}",
                        default="", c=True).strip()
        node = parse_vless_link(raw)
        if not _vless_link_valid(node):
            print(f"  {m.RED}✗{m.NC} ссылка не парсится (формат "
                  f"vless://UUID@host:port?...)")
            m._pause()
            return
        e["transport"] = "vless"
        e["vless_link"] = raw
        e["vless"] = node
        state_save(st)
        print(f"  {m.GREEN}✓{m.NC} нода: {node['host']}:{node['port']} "
              f"({node['proto']}) — применится при [2] Применить")
        m._pause()
    elif ch == "2":
        ok, info = awg_preflight()
        if not ok:
            print(f"  {m.RED}✗{m.NC} {info.get('err', '')}")
            m._pause()
            return
        e["transport"] = "awg"
        e["awg"] = {"mark": info.get("mark"),
                    "table": info.get("table")}
        state_save(st)
        warn = f" {m.YELLOW}{info['warn']}{m.NC}" if info.get("warn") else ""
        print(f"  {m.GREEN}✓{m.NC} awg1: fwmark 0x{info['mark']:x} → "
              f"table {info['table']}{warn}")
        m._pause()


# ══════════════════════════════════════════════════════════════════════════════
#  СТАТУС
# ══════════════════════════════════════════════════════════════════════════════

def _show_egress_status(st: dict) -> None:
    m = _mieru()
    e = _egress(st)
    m._box_top("📊  СТАТУС EGRESS-КАСКАДА")
    m._box_row()
    transport = e.get("transport") or "—"
    m._box_kv("Транспорт:", f"{m.CYAN}{transport}{m.NC}")
    if transport == "vless":
        n = e.get("vless") or {}
        m._box_kv("Зарубежная нода:", f"{n.get('host', '—')}:"
                  f"{n.get('port', '—')} {m.DIM}({n.get('proto', '')}){m.NC}")
    elif transport == "awg":
        mark = (e.get("awg") or {}).get("mark")
        m._box_kv("fwmark:", f"0x{mark:x}" if mark else "—")
    m._box_kv("SOCKS (loopback):", f"127.0.0.1:{e.get('socks_port') or '—'}")
    for unit, label in ((_UNIT_NAME, "xray-egress:"), ("mita", "mita:")):
        r = _run(["systemctl", "is-active", unit], capture=True)
        active = (r.stdout or "").strip() == "active"
        col = m.GREEN if active else m.RED
        m._box_kv(label, f"{col}{(r.stdout or '').strip() or '—'}{m.NC}")
    if e.get("socks_port"):
        st_ok = _selftest_socks5(int(e["socks_port"]))
        col = m.GREEN if st_ok else m.RED
        m._box_kv("Selftest (туннель):", f"{col}"
                  f"{'SOCKS5 → exit OK' if st_ok else 'провален'}{m.NC}")
    m._box_kv("Применён:", "да" if e.get("applied") else "нет")
    ok, line = _ntp_gate()
    col = m.GREEN if ok else m.RED
    m._box_kv("Время NTP:", f"{col}{line}{m.NC}")
    m._box_sep()
    m._box_row(f"  {m.DIM}последние строки journalctl (xray-egress):{m.NC}")
    jr = _run(["journalctl", "-u", _UNIT_NAME, "-n", "10", "--no-pager"],
              capture=True)
    for line in (jr.stdout or "").splitlines()[-10:]:
        m._box_row(f"     {m.DIM}{line[:100]}{m.NC}")
    m._box_bot()
    m._pause()


# ══════════════════════════════════════════════════════════════════════════════
#  ГЛАВНОЕ ПОДМЕНЮ РЕЖИМА
# ══════════════════════════════════════════════════════════════════════════════

def do_egress_menu() -> bool:
    """Подменю УСИЛЕННОГО режима. Возвращает:
    True  — юзер переключил режим ([M]) — диспетчер перерисует новое меню;
    False — выход (Q) — назад в меню Mieru."""
    m = _mieru()
    while True:
        os.system("clear")
        st = state_load()
        e = _egress(st)
        rx = _run(["systemctl", "is-active", _UNIT_NAME], capture=True)
        xray_str = (f"{m.GREEN}● активен{m.NC}"
                    if (rx.stdout or "").strip() == "active"
                    else f"{m.YELLOW}● остановлен{m.NC}")
        rm = _run(["systemctl", "is-active", "mita"], capture=True)
        mita_str = (f"{m.GREEN}● активен{m.NC}"
                    if (rm.stdout or "").strip() == "active"
                    else f"{m.YELLOW}● не активен{m.NC}")
        ntp_ok, ntp_line = _ntp_gate()
        ntp_col = m.GREEN if ntp_ok else m.RED

        m._box_top("🧅  КАСКАД MIERU  •  УСИЛЕННЫЙ L7 (mita egress → Xray)")
        m._box_row()
        m._box_info(f"{m.DIM}Клиент ─mTLS─► mita Entry (RU) ─egress─► SOCKS5 "
                    f"127.0.0.1{m.NC}")
        m._box_info(f"{m.DIM}                └─► Xray (VLESS Reality / AWG "
                    f"awg1) ─► нода Exit (EU) ─► Интернет{m.NC}")
        m._box_row()
        transport = e.get("transport") or "не задан"
        tr_str = transport
        if transport == "vless":
            n = e.get("vless") or {}
            tr_str = f"VLESS {n.get('proto', '')} → {n.get('host', '—')}:" \
                     f"{n.get('port', '—')}"
        elif transport == "awg":
            mark = (e.get("awg") or {}).get("mark")
            tr_str = f"AWG awg1 (mark {'0x%x' % mark if mark else '—'})"
        m._box_kv("Транспорт:", f"{m.CYAN}{tr_str}{m.NC}")
        m._box_kv("SOCKS (loopback):",
                  f"127.0.0.1:{e.get('socks_port') or '—'}")
        m._box_kv("Xray-инстанс:", xray_str)
        m._box_kv("mita (Entry):", mita_str)
        m._box_kv("Применён:", "да" if e.get("applied") else "нет")
        m._box_kv("Время NTP:", f"{ntp_col}{ntp_line}{m.NC}")
        m._box_row()
        m._box_item("1", "🚇  Транспорт (VLESS-ссылка / AWG-туннель)")
        m._box_item("2", "🔄  Применить (xray + selftest + mita egress)")
        m._box_item("3", "🏥  Health check (юниты + selftest туннеля)")
        m._box_item("4", "📊  Статус")
        m._box_item("5", "🔗  Ссылки для клиентов (mita Entry, как обычно)")
        m._box_sep()
        m._box_item("6", "⏸  Деактивировать (откат egress + стоп xray)")
        m._box_item("M", "🔧  Режим каскада (realm / egress / hop)")
        m._box_sep()
        m._box_item("Q", "← Назад в меню Mieru")
        m._box_bot(); print()

        try:
            ch = proto_ask(f"{m.CYAN}Выбор: {m.NC}", c=True).strip().lower()
        except ProtoCancelled:
            return False

        if ch == "1":
            _transport_menu(st)
        elif ch == "2":
            ok = apply_egress(st)
            print(f"  {'✓ применено' if ok else '⚠ apply не удался (см. выше)'}")
            m._pause()
        elif ch == "3":
            res = egress_health(st, verbose=True)
            if not res.get("checked"):
                print("  Режим не применён.")
            m._pause()
        elif ch == "4":
            _show_egress_status(st)
        elif ch == "5":
            from chimera.modules import mieru_cascade
            st["role"] = st.get("role") or "entry"
            mieru_cascade._show_client_links(st, pick_user=True)
        elif ch == "6":
            stop_egress(st)
            print("  Деактивировано (данные сохранены).")
            m._pause()
        elif ch == "m":
            from chimera.modules import mieru_cascade
            if mieru_cascade._select_mode(st):
                return True
        elif ch in ("q", ""):
            return False
