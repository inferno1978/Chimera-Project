"""
chimera/modules/entry_balancer.py
───────────────────────────────────────────────────────────────────────────────
Балансир входов — мульти-нодовые клиентские конфиги с автовыбором.

Идея (запрос владельца 18.12.2026): клиент (sing-box/Tachyon, mihomo,
xray/v2rayNG) импортирует ссылку или JSON — и получает ГОТОВЫЙ автовыбор
между всеми RU-входами флота (как «Автовыбор» на роутере, но генерируется
Химерой и работает в любом клиенте из коробки):

  • реестр входов (entry_balancer.json): ноды × протоколы (VLESS REALITY /
    Mieru / AWG / Hysteria2) с полными клиентскими параметрами;
  • источники нод: ЭТА нода (авто из state.json), SSH-сбор с удалённой
    entry (sshpass -e, пароль только через env, паттерн warp_remote),
    ручной ввод, импорт JSON;
  • группы балансировки: select / urltest / fallback / loadbalance —
    с полным набором параметров каждого клиента;
  • генераторы:
      - sing-box JSON (urltest/selector; vless/mieru/wireguard-AWG/h2;
        Tachyon-совместимые AWG-параметры обфускации верхнего уровня);
      - mihomo / Clash Meta YAML (select/url-test/fallback/load-balance,
        стратегии rr/consistent-hashing/sticky-sessions; REALITY-рецепт B
        c support-x25519mlkem768);
      - Xray JSON (routing.balancers: leastPing/leastLoad/random;
        vless-only — остальные протоколы в xray-клиенте не живут);
      - base64-подписка (vless:// каждой ноды).
  • экспорт: файлы в /var/lib/xray-installer/entry_balancer_export/ +
    печать ссылок в терминале;
  • пробы: TCP-connect до host:port каждого протокола (статус в таблице).

Важно: балансировка входов — КЛИЕНТСКАЯ (клиент сам меряет и выбирает);
серверный leastPing по EXIT-нодам — это smart_balancer (другой контур).

Точка входа из _core.py (Настройки сети → B):
    from chimera.modules.entry_balancer import do_manage_entry_balancer
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import base64
import importlib
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Optional

# ── Цвета (паттерн smart_balancer/warp_exit_toggle) ─────────────────────────
def _detect_colors() -> dict:
    if sys.stdout.isatty():
        return dict(
            RED='\033[31m', GREEN='\033[32m', YELLOW='\033[33m',
            CYAN='\033[36m', BOLD='\033[1m', DIM='\033[2m', NC='\033[0m',
        )
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BOLD', 'DIM', 'NC')}


_C = _detect_colors()
RED, GREEN, YELLOW, CYAN, BOLD, DIM, NC = (
    _C['RED'], _C['GREEN'], _C['YELLOW'], _C['CYAN'],
    _C['BOLD'], _C['DIM'], _C['NC'],
)


# ── Ленивое ядро ─────────────────────────────────────────────────────────────
def _core_module():
    import importlib
    return importlib.import_module("chimera._core")


# ── Пути ─────────────────────────────────────────────────────────────────────
_STATE_FILE = Path("/var/lib/xray-installer/entry_balancer.json")
_EXPORT_DIR = Path("/var/lib/xray-installer/entry_balancer_export")

_CORE_STATE   = Path("/var/lib/xray-installer/state.json")
_CORE_USERS   = Path("/var/lib/xray-installer/users.json")
_MITA_SERVER = Path("/etc/mita/server.json")
_AWG_STATE    = Path("/var/lib/xray-installer/awg_standalone_state.json")
_MIERU_STATE  = Path("/var/lib/xray-installer/mieru/mieru_state.json")

# ── Дефолты (зеркалят живую конфигурацию «Автовыбора» на роутере) ────────────
DEF_URL        = "https://www.gstatic.com/generate_204"
DEF_INTERVAL   = 180      # сек
DEF_TOLERANCE  = 50       # мс
DEF_TIMEOUT_MS = 5000     # мс
DEF_MAX_FAILS  = 3

PROTOS = ("vless", "mieru", "awg", "hysteria2")

GROUP_TYPES = ("select", "urltest", "fallback", "loadbalance")
LB_STRATEGIES = ("round-robin", "consistent-hashing", "sticky-sessions")
XRAY_STRATEGIES = ("leastPing", "leastLoad", "random")

# Поддержка групп/протоколов по форматам (честные предупреждения в экспорте)
FORMAT_SUPPORT = {
    "mihomo":   {"select": True, "urltest": True, "fallback": True,
                 "loadbalance": True,
                 "protos": ("vless", "mieru", "awg", "hysteria2")},
    "singbox":  {"select": True, "urltest": True, "fallback": False,
                 "loadbalance": False,
                 "protos": ("vless", "mieru", "awg", "hysteria2")},
    "xray":     {"select": True, "urltest": True, "fallback": True,
                 "loadbalance": True,
                 "protos": ("vless",)},  # mieru/awg/h2 в xray-клиенте не живут
    "base64":   {"select": False, "urltest": False, "fallback": False,
                 "loadbalance": False,
                 "protos": ("vless", "hysteria2", "awg", "mieru")},
}


# ═════════════════════════════════════════════════════════════════════════════
#  МОДЕЛЬ / РЕЕСТР
# ═════════════════════════════════════════════════════════════════════════════
def _default_settings() -> dict:
    return {
        "master_name": "🚀 Автовыбор",
        "url": DEF_URL,
        "interval": DEF_INTERVAL,
        "tolerance": DEF_TOLERANCE,
        "lazy": True,
        "timeout_ms": DEF_TIMEOUT_MS,
        "max_fails": DEF_MAX_FAILS,
        "mixed_port": 7890,
        "socks_port": 10808,
        "xray_strategy": "leastPing",     # дефолт для urltest-групп в xray
    }


def new_node(label: str = "", host: str = "") -> dict:
    """Шаблон ноды реестра. Протокольные блоки редактируются отдельно."""
    return {
        "id": _gen_id("n"),
        "label": label or host or "Нода",
        "host": host,
        "enabled": True,
        "notes": "",
        "vless": {"enabled": False, "port": 443, "uuid": "", "pbk": "",
                  "sid": "", "sni": "", "fp": "chrome",
                  "flow": "xtls-rprx-vision"},
        "mieru": {"enabled": False, "port": 2012, "username": "user",
                  "password": ""},
        "awg": {"enabled": False, "port": 51820, "private_key": "",
                "public_key": "", "address_v4": "", "address_v6": "",
                "dns": "1.1.1.1", "mtu": 1280, "keepalive": 25,
                "obfuscation": {}},
        "hysteria2": {"enabled": False, "port": 443, "password": "",
                      "sni": "", "obfs": "none", "obfs_password": "",
                      "insecure": False},
    }


def new_group(name: str = "Auto", gtype: str = "urltest") -> dict:
    if gtype not in GROUP_TYPES:
        gtype = "urltest"
    return {
        "id": _gen_id("g"),
        "name": name,
        "type": gtype,
        "members": [],                 # ["<node_id>:<proto>", ...]
        "url": DEF_URL,
        "interval": DEF_INTERVAL,
        "tolerance": DEF_TOLERANCE,
        "lazy": True,
        "timeout_ms": DEF_TIMEOUT_MS,
        "max_fails": DEF_MAX_FAILS,
        "lb_strategy": "round-robin",
        "xray_strategy": "",
    }


def _gen_id(prefix: str) -> str:
    return f"{prefix}{int(time.time() * 1000) % 10**9:x}{os.urandom(2).hex()}"


def state_load() -> dict:
    """Чтение реестра с мягкой деградацией и выживанием чужих ключей."""
    st = {"nodes": [], "groups": [], "settings": _default_settings()}
    if _STATE_FILE.exists():
        try:
            data = json.loads(_STATE_FILE.read_text())
            for k in ("nodes", "groups"):
                if isinstance(data.get(k), list):
                    st[k] = data[k]
            if isinstance(data.get("settings"), dict):
                # merge: известные ключи из файла, прочие сохраняются
                st["settings"] = {**_default_settings(),
                                  **data["settings"]}
        except Exception:
            pass
    return st


def state_save(st: dict) -> bool:
    try:
        _STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        _STATE_FILE.write_text(json.dumps(st, indent=2, ensure_ascii=False))
        return True
    except Exception:
        return False


def node_by_id(st: dict, node_id: str) -> Optional[dict]:
    return next((n for n in st.get("nodes", []) if n.get("id") == node_id),
                None)


def group_by_id(st: dict, gid: str) -> Optional[dict]:
    return next((g for g in st.get("groups", []) if g.get("id") == gid), None)


def proto_ready(node: dict, proto: str) -> bool:
    """Протокол достаточно настроен для экспорта в клиентский конфиг?"""
    p = node.get(proto) or {}
    if not p.get("enabled") or not node.get("enabled"):
        return False
    if proto == "vless":
        return bool(p.get("uuid") and p.get("pbk")
                    and (node.get("host") or p.get("sni")))
    if proto == "mieru":
        return bool(node.get("host") and p.get("username") is not None)
    if proto == "awg":
        return bool(node.get("host") and p.get("private_key")
                    and p.get("public_key"))
    if proto == "hysteria2":
        return bool(node.get("host") and p.get("password"))
    return False


def group_members_resolved(st: dict, group: dict) -> list:
    """[(node, proto)] по ссылкам members, только готовые члены."""
    out = []
    for ref in group.get("members", []):
        nid, _, proto = ref.partition(":")
        node = node_by_id(st, nid)
        if node and proto in PROTOS and proto_ready(node, proto):
            out.append((node, proto))
    return out


def master_group(st: dict) -> dict:
    """Мастер-группа (selector): все группы + все готовые ноды×протоколы."""
    settings = st.get("settings", {})
    master = {
        "id": "master",
        "name": settings.get("master_name", "🚀 Автовыбор"),
        "type": "select",
    }
    members: list = []
    for g in st.get("groups", []):
        if group_members_resolved(st, g):
            members.append(("GROUP", g))
    for n in st.get("nodes", []):
        for proto in PROTOS:
            if proto_ready(n, proto):
                members.append((n, proto))
    master["_members"] = members
    return master


# ═════════════════════════════════════════════════════════════════════════════
#  ССЫЛКИ (URI)
# ═════════════════════════════════════════════════════════════════════════════
def build_vless_uri(node: dict) -> Optional[str]:
    p = node.get("vless") or {}
    if not proto_ready(node, "vless"):
        return None
    host = node.get("host") or p.get("sni")
    q = {
        "encryption": "none",
        "flow": p.get("flow") or "xtls-rprx-vision",
        "security": "reality",
        "sni": p.get("sni") or host,
        "fp": p.get("fp") or "chrome",
        "pbk": p.get("pbk", ""),
        "sid": p.get("sid", ""),
        "type": "tcp",
    }
    qs = "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}"
                  for k, v in q.items() if str(v))
    return (f"vless://{p['uuid']}@{host}:{p.get('port', 443)}?{qs}"
            f"#{urllib.parse.quote(node_label(node) + ' · vless')}")


def build_mieru_uri(node: dict) -> Optional[str]:
    """mierus:// — формат, парсимый Karing/sing-box-extended."""
    p = node.get("mieru") or {}
    if not proto_ready(node, "mieru"):
        return None
    return (f"mierus://{p.get('username', 'user')}:{p.get('password', '')}"
            f"@{node['host']}?port={p.get('port', 2012)}"
            f"&protocol=TCP&profile=default&mtu=1400"
            f"&multiplexing=MULTIPLEXING_HIGH"
            f"#{urllib.parse.quote(node_label(node) + ' · mieru')}")


def build_hysteria2_uri(node: dict) -> Optional[str]:
    p = node.get("hysteria2") or {}
    if not proto_ready(node, "hysteria2"):
        return None
    host = node.get("host")
    qs = []
    if p.get("sni"):
        qs.append(f"sni={urllib.parse.quote(p['sni'])}")
    if p.get("obfs") not in ("none", "", None):
        qs.append(f"obfs={p['obfs']}")
        if p.get("obfs_password"):
            qs.append(f"obfs-password={urllib.parse.quote(p['obfs_password'])}")
    if p.get("insecure"):
        qs.append("insecure=1")
    tail = ("?" + "&".join(qs)) if qs else ""
    return (f"hysteria2://{p.get('password', '')}@{host}:{p.get('port', 443)}"
            f"/{tail}#{urllib.parse.quote(node_label(node) + ' · h2')}")


def build_node_uris(node: dict) -> list:
    """Все ссылки ноды (vless — базовый формат подписки)."""
    out = []
    for builder in (build_vless_uri, build_mieru_uri, build_hysteria2_uri):
        try:
            u = builder(node)
        except Exception:
            u = None
        if u:
            out.append(u)
    return out


def node_label(node: dict) -> str:
    return node.get("label") or node.get("host") or node.get("id", "?")


# ═════════════════════════════════════════════════════════════════════════════
#  ГЕНЕРАТОР: sing-box JSON
# ═════════════════════════════════════════════════════════════════════════════
def _is_domain(host: str) -> bool:
    return bool(re.match(r'^[a-zA-Z0-9][a-zA-Z0-9._-]*\.[a-zA-Z]{2,}$',
                         host or ""))


def _sb_vless_ob(node: dict) -> dict:
    p = node["vless"]
    ob = {
        "type": "vless",
        "tag": _tag(node, "vless"),
        "server": node.get("host"),
        "server_port": int(p.get("port", 443)),
        "uuid": p["uuid"],
    }
    if _is_domain(node.get("host", "")):
        ob["domain_resolver"] = "local-dns"
    if p.get("flow"):
        ob["flow"] = p["flow"]
    ob["tls"] = {
        "enabled": True,
        "server_name": p.get("sni") or node.get("host"),
        "utls": {"enabled": True, "fingerprint": p.get("fp", "chrome")},
        "reality": {
            "enabled": True,
            "public_key": p["pbk"],
            "short_id": p.get("sid", ""),
        },
    }
    return ob


def _sb_mieru_ob(node: dict) -> dict:
    p = node["mieru"]
    ob = {
        "type": "mieru",
        "tag": _tag(node, "mieru"),
        "server": node.get("host"),
        "server_port": int(p.get("port", 2012)),
        "transport": "TCP",
        "username": p.get("username", "user"),
        "password": p.get("password", ""),
        "multiplexing": "MULTIPLEXING_HIGH",
    }
    if _is_domain(node.get("host", "")):
        ob["domain_resolver"] = "local-dns"
    return ob


def _sb_awg_ob(node: dict) -> dict:
    """wireguard outbound. Параметры обфускации AmneziaWG — верхним уровнем:
    официальные sing-box их молча игнорируют (badjson), Tachyon/Karing-AWG
    и awg-форки применяют (живой формат конфига роутера)."""
    p = node["awg"]
    address = []
    if p.get("address_v4"):
        address.append(p["address_v4"])
    if p.get("address_v6"):
        address.append(p["address_v6"])
    ob = {
        "type": "wireguard",
        "tag": _tag(node, "awg"),
        "address": address,
        "private_key": p["private_key"],
        "peers": [{
            "address": node.get("host"),
            "port": int(p.get("port", 51820)),
            "public_key": p["public_key"],
            "allowed_ips": ["0.0.0.0/0", "::/0"],
            "persistent_keepalive_interval": int(p.get("keepalive", 25)),
        }],
        "mtu": int(p.get("mtu", 1280)),
        "dns": [p.get("dns", "1.1.1.1")],
    }
    for k, v in (p.get("obfuscation") or {}).items():
        if v not in (None, "", []):
            ob[k] = v
    return ob


def _sb_h2_ob(node: dict) -> dict:
    p = node["hysteria2"]
    ob = {
        "type": "hysteria2",
        "tag": _tag(node, "hysteria2"),
        "server": node.get("host"),
        "server_port": int(p.get("port", 443)),
        "password": p.get("password", ""),
        "tls": {
            "enabled": True,
            "server_name": p.get("sni") or node.get("host"),
            "insecure": bool(p.get("insecure")),
        },
    }
    if p.get("obfs") not in ("none", "", None):
        ob["obfs"] = {"type": p["obfs"], "password": p.get("obfs_password", "")}
    return ob


def _tag(node: dict, proto: str) -> str:
    return f"{node_label(node)} · {proto}"


def _sb_group_ob(group: dict, member_tags: list, warnings: list,
                 fmt: str = "singbox") -> Optional[dict]:
    """Каноническая группа → outbound sing-box/mihomo-структура."""
    gtype = group.get("type", "urltest")
    if not member_tags:
        return None
    if gtype == "urltest":
        return {
            "type": "urltest",
            "tag": group["name"],
            "outbounds": member_tags,
            "url": group.get("url", DEF_URL),
            "interval": f"{int(group.get('interval', DEF_INTERVAL))}s",
            "tolerance": int(group.get("tolerance", DEF_TOLERANCE)),
        }
    if gtype in ("select", "fallback", "loadbalance"):
        if gtype != "select":
            warnings.append(
                f"«{group['name']}» ({gtype}): sing-box не имеет группы "
                f"{gtype} — экспортирована как selector (mihomo/xray "
                f"поддерживают; для чистого sing-box переключение ручное)")
        ob = {
            "type": "selector",
            "tag": group["name"],
            "outbounds": member_tags,
            "interrupt_exist_connections": False,
        }
        if gtype == "fallback":
            ob["default"] = member_tags[0]
        return ob
    return None


def build_singbox_config(st: dict) -> tuple:
    """sing-box JSON: outbounds + urltest/selector + route.final → мастер."""
    warnings: list = []
    outbounds: list = []
    tag_by_ref: dict = {}

    for node in st.get("nodes", []):
        for proto in PROTOS:
            if not proto_ready(node, proto):
                continue
            if proto not in FORMAT_SUPPORT["singbox"]["protos"]:
                continue
            builder = {"vless": _sb_vless_ob, "mieru": _sb_mieru_ob,
                        "awg": _sb_awg_ob, "hysteria2": _sb_h2_ob}[proto]
            ob = builder(node)
            outbounds.append(ob)
            tag_by_ref[f"{node['id']}:{proto}"] = ob["tag"]

    # группы
    group_tags: list = []
    for g in st.get("groups", []):
        tags = [tag_by_ref[ref] for ref in g.get("members", [])
                if ref in tag_by_ref]
        if not tags:
            continue
        ob = _sb_group_ob(g, tags, warnings)
        if ob:
            outbounds.append(ob)
            group_tags.append(g["name"])

    # мастер
    master = master_group(st)
    master_tags = []
    for entry in master["_members"]:
        if entry[0] == "GROUP":
            master_tags.append(entry[1]["name"])
        else:
            node, proto = entry
            t = tag_by_ref.get(f"{node['id']}:{proto}")
            if t:
                master_tags.append(t)
    if not master_tags:
        return "", ["Нет готовых нод — экспортировать нечего"]
    master_tags.append("direct")
    outbounds.append({
        "type": "selector",
        "tag": master["name"],
        "outbounds": master_tags,
        "interrupt_exist_connections": False,
    })
    outbounds.append({"type": "direct", "tag": "direct"})

    cfg = {
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "local", "tag": "local-dns"}]},
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "final": master["name"],
        },
    }
    return json.dumps(cfg, indent=2, ensure_ascii=False), warnings


# ═════════════════════════════════════════════════════════════════════════════
#  ГЕНЕРАТОР: mihomo / Clash Meta YAML
# ═════════════════════════════════════════════════════════════════════════════
def _yq(s) -> str:
    """YAML double-quoted (имена содержат эмодзи/пробелы)."""
    return '"' + str(s).replace('\\', '\\\\').replace('"', '\\"') + '"'


def _mh_vless_block(node: dict, ind: str = "  ") -> list:
    p = node["vless"]
    # REALITY-рецепт B: mihomo против новых ядер — chrome + MLKEM-флаг
    # (см. комментарий в subscription_multinode._mihomo_proxy_block)
    return [
        f"{ind}- name: {_yq(_tag(node, 'vless'))}",
        f"{ind}  type: vless",
        f"{ind}  server: {node.get('host')}",
        f"{ind}  port: {int(p.get('port', 443))}",
        f"{ind}  ip-version: dual",
        f"{ind}  uuid: {p['uuid']}",
        f"{ind}  network: tcp",
        f"{ind}  tls: true",
        f"{ind}  udp: true",
        f"{ind}  flow: {p.get('flow') or 'xtls-rprx-vision'}",
        f"{ind}  servername: {p.get('sni') or node.get('host')}",
        f"{ind}  reality-opts:",
        f"{ind}    public-key: {p['pbk']}",
        f"{ind}    short-id: {_yq(p.get('sid', ''))}",
        f"{ind}    support-x25519mlkem768: true",
        f"{ind}  client-fingerprint: chrome",
    ]


def _mh_mieru_block(node: dict, ind: str = "  ") -> list:
    p = node["mieru"]
    return [
        f"{ind}- name: {_yq(_tag(node, 'mieru'))}",
        f"{ind}  type: mieru",
        f"{ind}  server: {node.get('host')}",
        f"{ind}  port: {int(p.get('port', 2012))}",
        f"{ind}  username: {_yq(p.get('username', 'user'))}",
        f"{ind}  password: {_yq(p.get('password', ''))}",
        f"{ind}  transport: tcp",
    ]


def _mh_awg_block(node: dict, ind: str = "  ") -> list:
    p = node["awg"]
    lines = [
        f"{ind}- name: {_yq(_tag(node, 'awg'))}",
        f"{ind}  type: wireguard",
        f"{ind}  server: {node.get('host')}",
        f"{ind}  port: {int(p.get('port', 51820))}",
        f"{ind}  ip: {p.get('address_v4', '')}",
        f"{ind}  private-key: {_yq(p.get('private_key', ''))}",
        f"{ind}  public-key: {_yq(p.get('public_key', ''))}",
        f"{ind}  mtu: {int(p.get('mtu', 1280))}",
        f"{ind}  udp: true",
    ]
    if p.get("address_v6"):
        lines.append(f"{ind}  ipv6: {p['address_v6']}")
    if p.get("dns"):
        lines.append(f"{ind}  dns: [{p['dns']}]")
    obs = p.get("obfuscation") or {}
    amnezia_keys = ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
                    "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5")
    if any(obs.get(k) not in (None, "", []) for k in amnezia_keys):
        lines.append(f"{ind}  amnezia-option:")
        for k in amnezia_keys:
            if obs.get(k) not in (None, "", []):
                lines.append(f"{ind}    {k}: {obs[k]}")
    return lines


def _mh_h2_block(node: dict, ind: str = "  ") -> list:
    p = node["hysteria2"]
    lines = [
        f"{ind}- name: {_yq(_tag(node, 'hysteria2'))}",
        f"{ind}  type: hysteria2",
        f"{ind}  server: {node.get('host')}",
        f"{ind}  port: {int(p.get('port', 443))}",
        f"{ind}  password: {_yq(p.get('password', ''))}",
    ]
    if p.get("obfs") not in ("none", "", None):
        lines.append(f"{ind}  obfs: {p['obfs']}")
        lines.append(f"{ind}  obfs-password: {_yq(p.get('obfs_password', ''))}")
    if p.get("sni"):
        lines.append(f"{ind}  sni: {p['sni']}")
    if p.get("insecure"):
        lines.append(f"{ind}  skip-cert-verify: true")
    return lines


def _mh_group_block(group: dict, member_names: list, warnings: list) -> list:
    gtype = group.get("type", "urltest")
    if not member_names:
        return []
    lines = [f"  - name: {_yq(group['name'])}"]
    if gtype == "urltest":
        lines += [
            "    type: url-test",
            f"    url: {group.get('url', DEF_URL)}",
            f"    interval: {int(group.get('interval', DEF_INTERVAL))}",
            f"    tolerance: {int(group.get('tolerance', DEF_TOLERANCE))}",
            f"    timeout: {int(group.get('timeout_ms', DEF_TIMEOUT_MS))}",
            f"    lazy: {str(bool(group.get('lazy', True))).lower()}",
            f"    max-failed-attempts: {int(group.get('max_fails', DEF_MAX_FAILS))}",
        ]
    elif gtype == "fallback":
        lines += [
            "    type: fallback",
            f"    url: {group.get('url', DEF_URL)}",
            f"    interval: {int(group.get('interval', DEF_INTERVAL))}",
            f"    timeout: {int(group.get('timeout_ms', DEF_TIMEOUT_MS))}",
            f"    lazy: {str(bool(group.get('lazy', True))).lower()}",
        ]
    elif gtype == "loadbalance":
        lines += [
            "    type: load-balance",
            f"    strategy: {group.get('lb_strategy', 'round-robin')}",
            f"    url: {group.get('url', DEF_URL)}",
            f"    interval: {int(group.get('interval', DEF_INTERVAL))}",
        ]
    else:  # select
        lines += ["    type: select"]
    lines.append("    proxies:")
    for m in member_names:
        lines.append(f"      - {_yq(m)}")
    return lines


def build_mihomo_config(st: dict) -> tuple:
    """mihomo/Clash Meta YAML: proxies + proxy-groups + правила."""
    warnings: list = []
    settings = st.get("settings", {})
    proxies: list = []
    name_by_ref: dict = {}

    for node in st.get("nodes", []):
        for proto in PROTOS:
            if not proto_ready(node, proto):
                continue
            if proto not in FORMAT_SUPPORT["mihomo"]["protos"]:
                continue
            block = {"vless": _mh_vless_block, "mieru": _mh_mieru_block,
                     "awg": _mh_awg_block,
                     "hysteria2": _mh_h2_block}[proto](node)
            proxies += block
            name_by_ref[f"{node['id']}:{proto}"] = _tag(node, proto)

    group_names: list = []
    groups_yaml: list = []
    for g in st.get("groups", []):
        names = [name_by_ref[ref] for ref in g.get("members", [])
                 if ref in name_by_ref]
        if not names:
            continue
        block = _mh_group_block(g, names, warnings)
        if block:
            groups_yaml += block
            group_names.append(g["name"])

    master = master_group(st)
    master_names = []
    for entry in master["_members"]:
        if entry[0] == "GROUP":
            master_names.append(entry[1]["name"])
        else:
            node, proto = entry
            n = name_by_ref.get(f"{node['id']}:{proto}")
            if n:
                master_names.append(n)
    if not master_names:
        return "", ["Нет готовых нод — экспортировать нечего"]
    master_names.append("DIRECT")
    groups_yaml += [
        f"  - name: {_yq(master['name'])}",
        "    type: select",
        "    proxies:",
    ] + [f"      - {_yq(m)}" for m in master_names]

    out = [
        "mixed-port: {}".format(settings.get("mixed_port", 7890)),
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "unified-delay: true",
        "tcp-concurrent: true",
        "",
        "proxies:",
    ] + proxies + ["", "proxy-groups:"] + groups_yaml + [
        "",
        "rules:",
        "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "  - IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
        "  - GEOIP,LAN,DIRECT,no-resolve",
        f"  - MATCH,{master['name']}",
        "",
    ]
    return "\n".join(out), warnings


# ═════════════════════════════════════════════════════════════════════════════
#  ГЕНЕРАТОР: Xray JSON (vless-only + routing balancers)
# ═════════════════════════════════════════════════════════════════════════════
def _xr_vless_ob(node: dict) -> dict:
    p = node["vless"]
    return {
        "tag": _tag(node, "vless"),
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": node.get("host"),
            "port": int(p.get("port", 443)),
            "users": [{
                "id": p["uuid"],
                "flow": p.get("flow") or "xtls-rprx-vision",
                "encryption": "none",
            }],
        }]},
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": p.get("sni") or node.get("host"),
                "fingerprint": p.get("fp", "chrome"),
                "publicKey": p["pbk"],
                "shortId": p.get("sid", ""),
                "spiderX": "/",
            },
        },
    }


def build_xray_config(st: dict) -> tuple:
    """Xray-core клиентский конфиг: inbounds socks/http + vless-аутбаунды +
    routing balancer (leastPing/leastLoad/random). mieru/awg/h2 в xray-клиенте
    не живут — исключаются с честным предупреждением."""
    warnings: list = []
    settings = st.get("settings", {})
    outbounds: list = []
    tag_by_ref: dict = {}

    for node in st.get("nodes", []):
        for proto in PROTOS:
            if proto != "vless" or not proto_ready(node, "vless"):
                if (proto != "vless" and proto_ready(node, proto)
                        and proto not in FORMAT_SUPPORT["xray"]["protos"]):
                    warnings.append(
                        f"«{node_label(node)}» {proto}: Xray-клиент протокол не "
                        f"поддерживает — нода в xray-экспорт не вошла")
                continue
            ob = _xr_vless_ob(node)
            outbounds.append(ob)
            tag_by_ref[f"{node['id']}:vless"] = ob["tag"]

    if not outbounds:
        return "", ["Нет готовых VLESS-нод — xray-экспорт невозможен"]

    outbounds += [
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "none"}}},
    ]

    socks_port = int(settings.get("socks_port", 10808))
    inbounds = [
        {"tag": "socks-in", "port": socks_port, "listen": "127.0.0.1",
         "protocol": "socks", "settings": {"udp": True}},
        {"tag": "http-in", "port": socks_port + 1, "listen": "127.0.0.1",
         "protocol": "http", "settings": {}},
    ]

    # balancers: одна на каждую группу с vless-членами
    balancers = []
    primary_balancer = None
    for g in st.get("groups", []):
        tags = [tag_by_ref[ref] for ref in g.get("members", [])
                if ref in tag_by_ref]
        if not tags:
            continue
        gtype = g.get("type", "urltest")
        if gtype == "select":
            continue  # селект в xray — просто первый член, balancer не нужен
        if gtype == "loadbalance":
            strategy = g.get("xray_strategy") or "random"
        else:
            strategy = g.get("xray_strategy") or settings.get(
                "xray_strategy", "leastPing")
        if strategy not in XRAY_STRATEGIES:
            strategy = "leastPing"
        btag = f"bal-{g['id']}"
        balancers.append({
            "tag": btag,
            "selector": tags,
            "strategy": {"type": strategy},
        })
        if primary_balancer is None:
            primary_balancer = btag
        if gtype == "fallback":
            warnings.append(
                f"«{g['name']}» fallback: Xray не имеет приоритетного "
                f"столба — группа экспортирована как balancer "
                f"({strategy}); mihomo даёт честный fallback")

    rules = []
    if primary_balancer:
        rules.append({"type": "field",
                      "inboundTag": ["socks-in", "http-in"],
                      "balancerTag": primary_balancer})
    else:
        # только select-группы/ноды без авто — прямой роут через первый vless
        rules.append({"type": "field",
                      "inboundTag": ["socks-in", "http-in"],
                      "outboundTag": outbounds[0]["tag"]})

    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "balancers": balancers,
            "rules": rules,
        },
    }
    return json.dumps(cfg, indent=2, ensure_ascii=False), warnings


# ═════════════════════════════════════════════════════════════════════════════
#  ГЕНЕРАТОР: base64-подписка (vless://)
# ═════════════════════════════════════════════════════════════════════════════
def build_base64_sub(st: dict) -> tuple:
    """base64-подписка (vless:// + mierus:// + hysteria2://; mihomo/sing-box/
    v2rayNG импортируют список ссылок). Группы здесь не живут — только ссылки."""
    uris: list = []
    warnings: list = []
    for node in st.get("nodes", []):
        uris += build_node_uris(node)
    if not uris:
        return "", ["Нет готовых нод — подписка пуста"]
    blob = "\n".join(uris)
    return base64.b64encode(blob.encode()).decode(), warnings


# ═════════════════════════════════════════════════════════════════════════════
#  ЭКСПОРТ (диспетчер)
# ═════════════════════════════════════════════════════════════════════════════
EXPORT_FILES = {
    "singbox": "entry-balancer-singbox.json",
    "mihomo":  "entry-balancer-mihomo.yaml",
    "xray":    "entry-balancer-xray.json",
    "base64":  "entry-balancer-sub.txt",
}


def export_all(st: dict, formats: Optional[list] = None) -> list:
    """[(fmt, path, ok, warnings), ...] — пишет файлы в _EXPORT_DIR."""
    formats = formats or list(EXPORT_FILES)
    builders = {
        "singbox": build_singbox_config,
        "mihomo": build_mihomo_config,
        "xray": build_xray_config,
        "base64": build_base64_sub,
    }
    results = []
    try:
        _EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    for fmt in formats:
        builder = builders.get(fmt)
        if not builder:
            continue
        content, warnings = builder(st)
        if not content:
            results.append((fmt, None, False, warnings))
            continue
        path = _EXPORT_DIR / EXPORT_FILES[fmt]
        try:
            path.write_text(content)
            results.append((fmt, str(path), True, warnings))
        except Exception as e:
            results.append((fmt, None, False, [f"запись не удалась: {e}"]))
    return results


# ═════════════════════════════════════════════════════════════════════════════
#  СБОР ПАРАМЕТРОВ: ЭТА нода / SSH с удалённой entry
# ═════════════════════════════════════════════════════════════════════════════
def _read_json_file(path: Path) -> Optional[dict]:
    try:
        return json.loads(Path(path).read_text())
    except Exception:
        return None


def collect_raw_state(state: dict, users: Optional[dict], mita: Optional[dict],
                      awg: Optional[dict]) -> dict:
    """Чистая функция: сырые state-файлы → предзаполненная нода реестра.

    Best-effort: что нашли — заполнили; остальное — ручной редактор.
    Возвращает node-dict (new_node + протоколы) без id-коллизий."""
    node = new_node()
    # ── host/label из state
    domain = (state or {}).get("domain", "")
    host = domain or (state or {}).get("server_ip", "")
    node["host"] = host
    node["label"] = domain or host or "Нода"

    # ── VLESS REALITY
    s = state or {}
    if s.get("public_key"):
        # SNI: в Mode B + AWG exit клиент обязан видеть reality_dest
        # (та же логика, что subscription_multinode._entry_node)
        sni = domain
        if (s.get("awg_exit_enabled") and s.get("install_mode") == "B"
                and s.get("reality_dest", "")):
            sni = s["reality_dest"].split(":")[0]
        uuid = ""
        if isinstance(users, list) and users:
            uuid = users[0].get("uuid", "")
        elif isinstance(users, dict):
            ul = users.get("users", [])
            if isinstance(ul, list) and ul:
                uuid = ul[0].get("uuid", "")
        # Фолбэк state.uuid: на живых нодах флота users.json отсутствует
        # (проверено на всех 8 — single-user setup, uuid живёт в state.json
        # верхним уровнем). Без фолбэка авто-сбор глушит VLESS →
        # «Нет готовых VLESS-нод — xray-экспорт невозможен» на ровном месте.
        if not uuid:
            uuid = s.get("uuid", "")
        node["vless"] = {
            "enabled": bool(uuid and s.get("public_key")),
            "port": int(s.get("server_port", 443) or 443),
            "uuid": uuid,
            "pbk": s.get("public_key", ""),
            "sid": s.get("short_id", ""),
            "sni": sni,
            "fp": s.get("fingerprint", "chrome") or "chrome",
            "flow": (s.get("xtls_flow", "xtls-rprx-vision")
                     or "xtls-rprx-vision"),
        }

    # ── Mieru (mita server.json: portBindings + users)
    if isinstance(mita, dict):
        pb = (mita.get("portBindings") or [{}])[0]
        port = pb.get("port")
        if port is None and pb.get("portRange"):
            port = pb["portRange"].split("-")[0]
        mu = (mita.get("users") or [{}])[0]
        if mu.get("name"):
            node["mieru"] = {
                "enabled": True,
                "port": int(port or 2012),
                "username": mu.get("name", "user"),
                "password": mu.get("password", ""),
            }

    # ── AWG (awg_standalone_state.json: сервер + первый peer)
    if isinstance(awg, dict) and awg.get("server_pubkey"):
        peers = awg.get("peers") or []
        peer = peers[0] if peers else {}
        if peer.get("client_privkey"):
            addr4 = peer.get("client_ip", "")
            if addr4 and "/" not in addr4:
                addr4 = f"{addr4}/32"
            addr6 = peer.get("client_ipv6", "")
            if addr6 and "/" not in addr6:
                addr6 = f"{addr6}/128"
            node["awg"] = {
                "enabled": True,
                "port": int(awg.get("port", 51820) or 51820),
                "private_key": peer.get("client_privkey", ""),
                "public_key": awg.get("server_pubkey", ""),
                "address_v4": addr4,
                "address_v6": addr6,
                "dns": peer.get("dns1", "1.1.1.1") or "1.1.1.1",
                "mtu": 1280,
                "keepalive": 25,
                "obfuscation": dict(awg.get("params") or {}),
            }

    # ── Hysteria2 (state.json → section hysteria2, первый активный exit)
    h2 = s.get("hysteria2") or {}
    if isinstance(h2, dict) and h2.get("enabled"):
        exits = h2.get("exit_nodes") or []
        active = next((n for n in exits if n.get("status") == "active"), None)
        if active:
            node["hysteria2"] = {
                "enabled": True,
                "port": int((active.get("ports") or [443])[0] or 443),
                "password": active.get("auth", ""),
                "sni": domain or "",
                "obfs": "none", "obfs_password": "", "insecure": False,
            }
    return node


def collect_self() -> Optional[dict]:
    """Собирает ЭТУ ноду из локальных state-файлов."""
    state = _read_json_file(_CORE_STATE)
    if not state:
        return None
    users = _read_json_file(_CORE_USERS)
    mita = _read_json_file(_MITA_SERVER)
    awg = _read_json_file(_AWG_STATE)
    node = collect_raw_state(state, users, mita, awg)
    node["label"] = f"{node['host']} (эта нода)"
    return node


# ── SSH-сбор с удалённой entry ───────────────────────────────────────────────
_REMOTE_SNIPPET = (
    "import json\n"
    "def rd(p):\n"
    "    try:\n"
    "        return json.load(open(p))\n"
    "    except Exception:\n"
    "        return None\n"
    "print(json.dumps({\n"
    "    'state': rd('/var/lib/xray-installer/state.json'),\n"
    "    'users': rd('/var/lib/xray-installer/users.json'),\n"
    "    'mita':  rd('/etc/mita/server.json'),\n"
    "    'awg':   rd('/var/lib/xray-installer/awg_standalone_state.json'),\n"
    "}))\n"
)


def _ensure_sshpass() -> bool:
    """sshpass по образцу warp_remote._ensure_sshpass."""
    if shutil_which("sshpass"):
        return True
    core = _core_module()
    if not core.command_exists("apt-get"):
        return False
    r = core._run(["apt-get", "install", "-y", "-q", "sshpass"],
                  capture=True, check=False)
    return r.returncode == 0 and shutil_which("sshpass")


def shutil_which(bin_name: str) -> Optional[str]:
    import shutil
    return shutil.which(bin_name)


def ssh_collect(host: str, port: int, user: str, password: str) -> tuple:
    """SSH-сбор с удалённой entry → (node|None, err|None).

    Пароль — только через env SSHPASS (sshpass -e), никогда в argv
    (паттерн warp_remote). Возвращает предзаполненную ноду.
    """
    if not _ensure_sshpass():
        return None, "sshpass недоступен (нет apt?)"
    env = dict(os.environ)
    env["SSHPASS"] = password
    cmd = [
        "sshpass", "-e", "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=15",
        "-o", "NumberOfPasswordPrompts=1",
        "-p", str(port or 22),
        f"{user}@{host}",
        f"python3 -c {shlex.quote(_REMOTE_SNIPPET)}",
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=45, env=env)
    except subprocess.TimeoutExpired:
        return None, "SSH: таймаут 45 сек"
    except Exception as e:
        return None, f"SSH: {type(e).__name__}: {e}"
    if r.returncode != 0:
        return None, f"SSH: {(r.stderr or '').strip()[:200] or 'ошибка'}"
    try:
        raw = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        return None, "не удалось распарсить ответ (python3 на ноде?)"
    node = collect_raw_state(raw.get("state") or {},
                             raw.get("users"),
                             raw.get("mita"),
                             raw.get("awg"))
    if not (node["host"] or node["vless"]["pbk"]
            or node["awg"]["public_key"]):
        return None, "на ноде не найдено знакомых state-файлов"
    node["label"] = f"{node['host'] or host} (SSH)"
    return node, None


# ═════════════════════════════════════════════════════════════════════════════
#  ПРОБЫ (TCP-connect)
# ═════════════════════════════════════════════════════════════════════════════
def probe_node(node: dict, timeout: float = 3.0) -> dict:
    """{proto: (ok, ms)} по всем включённым протоколам (TCP connect)."""
    out = {}
    host = node.get("host")
    for proto in PROTOS:
        p = node.get(proto) or {}
        if not p.get("enabled"):
            continue
        if proto == "awg":
            out[proto] = _probe_udp_placeholder(host, p.get("port", 51820))
            continue
        out[proto] = _probe_tcp(host, p.get("port", 443), timeout)
    return out


def _probe_tcp(host: str, port: int, timeout: float) -> tuple:
    if not host:
        return (False, -1)
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return (True, int((time.monotonic() - t0) * 1000))
    except Exception:
        return (False, -1)


def _probe_udp_placeholder(host: str, port: int) -> tuple:
    """AWG — UDP: TCP-проба бессмысленна, но TCP-port-knock покажет,
    что хост жив (порт не отвечает соединением — вернём (None, -1)
    с пометкой «udp»)."""
    return (None, -1)


# ═════════════════════════════════════════════════════════════════════════════
#  TUI (box_renderer)
# ═════════════════════════════════════════════════════════════════════════════
def _box():
    from chimera.modules import box_renderer as br
    return br


def _pause(br=None) -> None:
    try:
        input(f"{CYAN}Нажмите Enter...{NC}")
    except EOFError:
        pass


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def _ask_default(prompt: str, default: str) -> str:
    v = _ask(f"{prompt} [{default}]: ")
    return v if v else default


def _ask_int(prompt: str, default: int) -> int:
    raw = _ask(f"{prompt} [{default}]: ")
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


def _ask_bool(prompt: str, default: bool) -> bool:
    cur = "y/n" if default is None else ("Y/n" if default else "y/N")
    raw = _ask(f"{prompt} [{cur}]: ").lower()
    if not raw:
        return default
    return raw in ("y", "yes", "д", "да", "1")


def _proto_marks(node: dict) -> str:
    marks = []
    for proto in PROTOS:
        p = node.get(proto) or {}
        if p.get("enabled"):
            mark = proto[0].upper()
            marks.append(f"{GREEN}{mark}{NC}" if proto_ready(node, proto)
                         else f"{YELLOW}{mark}~{NC}")
        else:
            marks.append(f"{DIM}·{NC}")
    return " ".join(marks)


_GROUP_TYPE_LABEL = {
    "select": "select · ручной выбор",
    "urltest": "url-test · авто по пингу",
    "fallback": "fallback · приоритетный столб",
    "loadbalance": "load-balance · распределение",
}


def do_manage_entry_balancer() -> None:
    """Главный экран: Настройки сети → B."""
    br = _box()
    st = state_load()
    last_probe: dict = {}
    while True:
        print()
        br._box_top("БАЛАНСИР ВХОДОВ — мульти-нодовый автовыбор для клиентов")
        nodes = st.get("nodes", [])
        groups = st.get("groups", [])
        br._box_row(f"  {BOLD}Нод:{NC} {len(nodes)} · {BOLD}Групп:{NC} "
                    f"{len(groups)} · {BOLD}Протоколы:{NC} VLESS · Mieru · "
                    f"AWG · Hysteria2")
        br._box_sep()
        br._box_row(f"  {CYAN}НОДЫ{NC} ({len(nodes)}) "
                    f"{DIM}V/M/A/H — протоколы включены{NC}")
        if not nodes:
            br._box_row(f"  {DIM}— пусто: добавьте ноды (источники: эта нода, "
                        f"SSH-сбор, вручную){NC}")
        for i, n in enumerate(nodes, 1):
            pr = last_probe.get(n["id"], {})
            extra = []
            for proto in PROTOS:
                if proto in pr:
                    ok, ms = pr[proto]
                    if ok:
                        extra.append(f"{GREEN}{proto[0].upper()}{ms}ms{NC}")
                    elif ok is None:
                        extra.append(f"{DIM}{proto[0].upper()}udp{NC}")
                    else:
                        extra.append(f"{RED}{proto[0].upper()}✗{NC}")
            state_mark = f"{GREEN}●{NC}" if n.get("enabled") else f"{DIM}○{NC}"
            probe_str = (" · " + " ".join(extra)) if extra else ""
            br._box_row(f"  {state_mark} [{i}] {BOLD}{node_label(n)}{NC} "
                        f"{DIM}{n.get('host', '')}{NC}  "
                        f"[{_proto_marks(n)}]{probe_str}")
        br._box_sep()
        br._box_row(f"  {CYAN}ГРУППЫ БАЛАНСИРОВКИ{NC} ({len(groups)})")
        if not groups:
            br._box_row(f"  {DIM}— пусто: без групп клиенты получают только "
                        f"список нод без автовыбора{NC}")
        for i, g in enumerate(groups, 1):
            ready = len(group_members_resolved(st, g))
            total = len(g.get("members", []))
            tl = _GROUP_TYPE_LABEL.get(g.get("type", ""), g.get("type", ""))
            br._box_row(f"  [{i}] {BOLD}{g['name']}{NC} — {DIM}{tl}{NC} · "
                        f"члены {ready}/{total} · "
                        f"{DIM}{g.get('interval', DEF_INTERVAL)}s / "
                        f"{g.get('tolerance', DEF_TOLERANCE)}ms{NC}")
        br._box_sep()
        master = master_group(st)
        br._box_row(f"  {BOLD}Мастер-группа:{NC} {master['name']} "
                    f"{DIM}(selector: все группы + все ноды — клиент видит "
                    f"одним пунктом){NC}")
        br._box_bottom()
        print()
        print(f"  [{BOLD}N{NC}] Нода: добавить   "
              f"[{BOLD}1-9{NC}] Нода: карточка   "
              f"[{BOLD}G{NC}] Группы")
        print(f"  [{BOLD}S{NC}] Проба всех нод (TCP)   "
              f"[{BOLD}E{NC}] Экспорт конфигов   "
              f"[{BOLD}X{NC}] Настройки   "
              f"[{BOLD}q{NC}] Выход")
        ch = _ask("> ")
        if ch == "q" or ch == "Q" or ch == "":
            break
        elif ch.lower() == "n":
            _menu_add_node(st)
        elif ch.lower() == "g":
            _menu_groups(st)
        elif ch.lower() == "s":
            last_probe = {}
            for n in st.get("nodes", []):
                last_probe[n["id"]] = probe_node(n)
        elif ch.lower() == "e":
            _menu_export(st)
        elif ch.lower() == "x":
            _menu_settings(st)
        elif ch.isdigit() and 1 <= int(ch) <= len(nodes):
            _menu_node(st, nodes[int(ch) - 1])


def _menu_add_node(st: dict) -> None:
    br = _box()
    while True:
        print()
        br._box_top("ДОБАВИТЬ НОДУ — источник параметров")
        br._box_item(1, "Эта нода — авто-сбор из локального state.json "
                        "(VLESS/Mieru/AWG/H2, что найдётся)")
        br._box_item(2, "SSH-сбор с удалённой entry (state/пир-конфиги "
                        "одной командой)")
        br._box_item(3, "Вручную — все поля по очереди")
        br._box_item(4, "Импорт JSON-карточки ноды (roundtrip)")
        br._box_back()
        ch = _ask("> ")
        node = None
        if ch in ("q", "Q", ""):
            return
        elif ch == "1":
            node = collect_self()
            if not node:
                print(f"{RED}Не найден локальный state.json — это не "
                      f"нода Chimera?{NC}")
                _pause(br)
                continue
        elif ch == "2":
            node = _ssh_collect_dialog()
            if not node:
                continue
        elif ch == "3":
            node = new_node()
            host = _ask_default("Host (домен или IP)", "")
            node["host"] = host
            node["label"] = _ask_default("Метка", host or "Нода")
        elif ch == "4":
            raw = _ask("Путь к JSON или вставка JSON (файл: /path): ")
            node = _import_node_json(raw)
            if not node:
                print(f"{RED}Не удалось прочитать JSON{NC}")
                _pause(br)
                continue
        if node:
            node["id"] = _gen_id("n")
            st["nodes"].append(node)
            state_save(st)
            _menu_node(st, node)
            return


def _ssh_collect_dialog() -> Optional[dict]:
    br = _box()
    print()
    br._box_top("SSH-СБОР С УДАЛЁННОЙ ENTRY")
    host = _ask("Хост (домен/IP): ")
    if not host:
        return None
    port = _ask_int("SSH-порт", 22)
    user = _ask_default("Пользователь", "root")
    password = _ask("Пароль (ввод не сохраняется, уходит только в env): ")
    if not password:
        return None
    print(f"{DIM}Собираю... (state.json, users.json, mita, awg — одна "
          f"команда){NC}")
    node, err = ssh_collect(host, port, user, password)
    if err:
        print(f"{RED}{err}{NC}")
        _pause(br)
        return None
    found = [p for p in PROTOS if (node.get(p) or {}).get("enabled")]
    print(f"{GREEN}Собрано:{NC} {', '.join(found) or 'ничего'} "
          f"(остальное — ручной редактор)")
    _pause(br)
    return node


def _import_node_json(raw: str) -> Optional[dict]:
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        if raw.startswith("/"):
            raw = Path(raw).read_text()
        data = json.loads(raw)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    node = new_node(data.get("label", ""), data.get("host", ""))
    for key in ("label", "host", "enabled", "notes"):
        if key in data:
            node[key] = data[key]
    for proto in PROTOS:
        if isinstance(data.get(proto), dict):
            node[proto] = {**node[proto], **data[proto]}
    return node


def _menu_node(st: dict, node: dict) -> None:
    br = _box()
    while True:
        print()
        br._box_top(f"НОДА: {node_label(node)}")
        mark = f"{GREEN}вкл{NC}" if node.get("enabled") else f"{DIM}выкл{NC}"
        br._box_row(f"  [{BOLD}0{NC}] Состояние: {mark} · Host: "
                    f"{BOLD}{node.get('host', '')}{NC}")
        br._box_row(f"  [{BOLD}L{NC}] Метка: {node_label(node)}")
        br._box_sep()
        br._box_item(1, f"VLESS REALITY: {_proto_state(node, 'vless')}")
        br._box_item(2, f"Mieru: {_proto_state(node, 'mieru')}")
        br._box_item(3, f"AWG (AmneziaWG): {_proto_state(node, 'awg')}")
        br._box_item(4, f"Hysteria2: {_proto_state(node, 'hysteria2')}")
        br._box_sep()
        br._box_item(5, "Проба (TCP): хост:порт каждого протокола")
        br._box_item(6, "Ссылки ноды (vless:// / mierus:// / hysteria2://)")
        br._box_item(7, "Экспорт карточки JSON (roundtrip)")
        br._box_item(8, f"{RED}Удалить ноду из реестра{NC}")
        br._box_back()
        ch = _ask("> ")
        if ch in ("q", "Q", ""):
            return
        elif ch == "0":
            node["enabled"] = not node.get("enabled", True)
            state_save(st)
        elif ch.lower() == "l":
            node["label"] = _ask_default("Метка", node.get("label", ""))
            state_save(st)
        elif ch == "1":
            _edit_proto(st, node, "vless")
        elif ch == "2":
            _edit_proto(st, node, "mieru")
        elif ch == "3":
            _edit_proto(st, node, "awg")
        elif ch == "4":
            _edit_proto(st, node, "hysteria2")
        elif ch == "5":
            res = probe_node(node)
            for proto, (ok, ms) in res.items():
                if ok:
                    print(f"  {GREEN}●{NC} {proto}: {ms} мс")
                elif ok is None:
                    print(f"  {DIM}●{NC} {proto}: UDP — TCP-проба "
                          f"неприменима")
                else:
                    print(f"  {RED}✗{NC} {proto}: недоступен/таймаут")
            _pause(br)
        elif ch == "6":
            uris = build_node_uris(node)
            if uris:
                for u in uris:
                    print(f"  {CYAN}{u}{NC}")
            else:
                print(f"{YELLOW}Нет готовых протоколов{NC}")
            _pause(br)
        elif ch == "7":
            try:
                _EXPORT_DIR.mkdir(parents=True, exist_ok=True)
                p = _EXPORT_DIR / f"node-{node['id']}.json"
                p.write_text(json.dumps(node, indent=2, ensure_ascii=False))
                print(f"{GREEN}Сохранено:{NC} {p}")
            except Exception as e:
                print(f"{RED}Ошибка: {e}{NC}")
            _pause(br)
        elif ch == "8":
            if _ask_bool(f"{RED}Точно удалить {node_label(node)}?{NC}",
                         False):
                st["nodes"] = [n for n in st.get("nodes", [])
                               if n.get("id") != node.get("id")]
                state_save(st)
                return


def _proto_state(node: dict, proto: str) -> str:
    p = node.get(proto) or {}
    if not p.get("enabled"):
        return f"{DIM}выкл{NC}"
    if proto_ready(node, proto):
        return f"{GREEN}готов{NC}"
    return f"{YELLOW}неполный{NC}"


_PROTO_FIELDS = {
    "vless": [
        ("enabled", "bool", "Включён"),
        ("port", "int", "Порт (443)"),
        ("uuid", "str", "UUID пользователя"),
        ("pbk", "str", "REALITY public key"),
        ("sid", "str", "REALITY short id"),
        ("sni", "str", "SNI (домен маскировки)"),
        ("fp", "str", "Fingerprint (chrome)"),
        ("flow", "str", "Flow (xtls-rprx-vision)"),
    ],
    "mieru": [
        ("enabled", "bool", "Включён"),
        ("port", "int", "Порт (2012)"),
        ("username", "str", "Имя пользователя"),
        ("password", "str", "Пароль"),
    ],
    "hysteria2": [
        ("enabled", "bool", "Включён"),
        ("port", "int", "Порт"),
        ("password", "str", "Пароль (auth)"),
        ("sni", "str", "SNI"),
        ("obfs", "str", "Обфускация (none/salamander)"),
        ("obfs_password", "str", "Пароль обфускации"),
        ("insecure", "bool", "Пропуск проверки сертификата"),
    ],
    "awg": [
        ("enabled", "bool", "Включён"),
        ("port", "int", "Порт сервера"),
        ("private_key", "str", "Приватный ключ КЛИЕНТА"),
        ("public_key", "str", "Публичный ключ СЕРВЕРА"),
        ("address_v4", "str", "Адрес клиента v4 (CIDR)"),
        ("address_v6", "str", "Адрес клиента v6 (CIDR)"),
        ("dns", "str", "DNS (1.1.1.1)"),
        ("mtu", "int", "MTU (1280)"),
        ("keepalive", "int", "Keepalive (25)"),
    ],
}


def _edit_proto(st: dict, node: dict, proto: str) -> None:
    br = _box()
    p = node.setdefault(proto, {})
    while True:
        print()
        br._box_top(f"НОДА {node_label(node)} — {proto.upper()}")
        for i, (key, typ, label) in enumerate(_PROTO_FIELDS[proto], 1):
            val = p.get(key, "")
            shown = val if typ != "str" or len(str(val)) <= 40 \
                else f"{str(val)[:24]}…{str(val)[-12:]}"
            br._box_item(i, f"{label}: {BOLD}{shown}{NC}")
        if proto == "awg":
            br._box_item(10, f"Обфускация AmneziaWG: "
                          f"{_obfusc_state(p)}")
        br._box_back()
        ch = _ask("> ")
        if ch in ("q", "Q", ""):
            state_save(st)
            return
        if not ch.isdigit() or not (1 <= int(ch) <= len(_PROTO_FIELDS[proto])):
            if proto == "awg" and ch == "10":
                _edit_obfuscation(p)
                state_save(st)
            continue
        key, typ, label = _PROTO_FIELDS[proto][int(ch) - 1]
        if typ == "bool":
            p[key] = _ask_bool(label, bool(p.get(key)))
        elif typ == "int":
            p[key] = _ask_int(label, int(p.get(key) or 0))
        else:
            p[key] = _ask_default(label, str(p.get(key, "")))
        state_save(st)



def _obfusc_state(p: dict) -> str:
    obs = p.get("obfuscation") or {}
    if not any(obs.get(k) not in (None, "", []) for k in
               ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
                "h1", "h2", "h3", "h4")):
        return f"{DIM}не задана{NC}"
    return f"{GREEN}jc={obs.get('jc')} jmin={obs.get('jmin')} "
    f"jmax={obs.get('jmax')}{NC}"


_AWG_OBFUSC_KEYS = ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
                    "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5")


def _edit_obfuscation(p: dict) -> None:
    br = _box()
    obs = p.setdefault("obfuscation", {})
    while True:
        print()
        br._box_top("AWG — ОБФУСКАЦИЯ (AmneziaWG-параметры клиента)")
        for i, k in enumerate(_AWG_OBFUSC_KEYS, 1):
            br._box_item(i, f"{k}: {BOLD}{obs.get(k, '')}{NC}")
        br._box_back()
        ch = _ask("> ")
        if ch in ("q", "Q", ""):
            return
        if not ch.isdigit() or not (1 <= int(ch) <= len(_AWG_OBFUSC_KEYS)):
            continue
        k = _AWG_OBFUSC_KEYS[int(ch) - 1]
        raw = _ask_default(f"{k} (пусто = сбросить)", str(obs.get(k, "")))
        obs[k] = _coerce_obf(raw, k)
        if obs[k] in ("", None):
            obs.pop(k, None)


def _coerce_obf(raw: str, key: str) -> object:
    if key[0] in "jsh" and key[1:].isdigit():
        try:
            return int(raw)
        except ValueError:
            return raw
    return raw


def _menu_groups(st: dict) -> None:
    br = _box()
    while True:
        print()
        br._box_top("ГРУППЫ БАЛАНСИРОВКИ")
        groups = st.get("groups", [])
        if not groups:
            br._box_row(f"  {DIM}— нет групп: клиенты не получат автовыбор"
                        f"{NC}")
        for i, g in enumerate(groups, 1):
            tl = _GROUP_TYPE_LABEL.get(g.get("type", ""), "")
            br._box_item(i, f"{g['name']} — {DIM}{tl}{NC} · "
                        f"{len(g.get('members', []))} членов")
        br._box_sep()
        br._box_item("a", "Добавить группу")
        br._box_back()
        ch = _ask("> ")
        if ch in ("q", "Q", ""):
            return
        if ch.lower() == "a":
            name = _ask("Имя группы (например «VLESS Auto»): ")
            if not name:
                continue
            print("Тип: 1 select · 2 url-test · 3 fallback · 4 load-balance")
            tch = _ask("> ")
            gtype = {"1": "select", "2": "urltest", "3": "fallback",
                     "4": "loadbalance"}.get(tch, "urltest")
            g = new_group(name, gtype)
            st["groups"].append(g)
            state_save(st)
            _menu_group(st, g)
        elif ch.isdigit() and 1 <= int(ch) <= len(groups):
            _menu_group(st, groups[int(ch) - 1])


def _menu_group(st: dict, group: dict) -> None:
    br = _box()
    while True:
        print()
        br._box_top(f"ГРУППА: {group['name']}")
        tl = _GROUP_TYPE_LABEL.get(group.get("type", ""), "")
        br._box_row(f"  [{BOLD}1{NC}] Имя: {BOLD}{group['name']}{NC}")
        br._box_row(f"  [{BOLD}2{NC}] Тип: {tl}")
        br._box_row(f"  [{BOLD}3{NC}] Члены ({len(group.get('members', []))}): "
                    f"{_members_preview(st, group)}")
        gtype = group.get("type", "urltest")
        if gtype in ("urltest", "fallback", "loadbalance"):
            br._box_row(f"  [{BOLD}4{NC}] URL теста: {group.get('url', DEF_URL)}")
            br._box_row(f"  [{BOLD}5{NC}] Интервал: {group.get('interval', DEF_INTERVAL)} сек")
            if gtype != "loadbalance":
                br._box_row(f"  [{BOLD}6{NC}] Tolerance: {group.get('tolerance', DEF_TOLERANCE)} мс")
                br._box_row(f"  [{BOLD}7{NC}] Timeout: {group.get('timeout_ms', DEF_TIMEOUT_MS)} мс")
                br._box_row(f"  [{BOLD}8{NC}] Lazy: {group.get('lazy', True)}")
                br._box_row(f"  [{BOLD}9{NC}] Max failed: {group.get('max_fails', DEF_MAX_FAILS)}")
        if gtype == "loadbalance":
            br._box_row(f"  [{BOLD}6{NC}] Стратегия: {group.get('lb_strategy', 'round-robin')}")
        if gtype in ("urltest", "fallback", "loadbalance"):
            cur = group.get("xray_strategy") or st.get("settings", {}).get(
                "xray_strategy", "leastPing")
            br._box_row(f"  [{BOLD}X{NC}] Xray-стратегия: {cur} "
                        f"{DIM}(leastPing/leastLoad/random){NC}")
        br._box_sep()
        br._box_item("d", f"{RED}Удалить группу{NC}")
        br._box_back()
        ch = _ask("> ")
        if ch in ("q", "Q", ""):
            state_save(st)
            return
        if ch == "1":
            group["name"] = _ask_default("Имя", group["name"])
        elif ch == "2":
            print("Тип: 1 select · 2 url-test · 3 fallback · 4 load-balance")
            tch = _ask("> ")
            group["type"] = {"1": "select", "2": "urltest", "3": "fallback",
                             "4": "loadbalance"}.get(tch, group["type"])
        elif ch == "3":
            _pick_members(st, group)
        elif ch == "4" and group.get("type") in ("urltest", "fallback",
                                                  "loadbalance"):
            group["url"] = _ask_default("URL теста", group.get("url", DEF_URL))
        elif ch == "5" and group.get("type") in ("urltest", "fallback",
                                                  "loadbalance"):
            group["interval"] = _ask_int("Интервал, сек",
                                         group.get("interval", DEF_INTERVAL))
        elif ch == "6" and group.get("type") == "loadbalance":
            print("Стратегия: 1 round-robin · 2 consistent-hashing · "
                  "3 sticky-sessions")
            sch = _ask("> ")
            group["lb_strategy"] = {"1": "round-robin",
                                    "2": "consistent-hashing",
                                    "3": "sticky-sessions"}.get(
                                        sch, group.get("lb_strategy",
                                                       "round-robin"))
        elif ch == "6" and group.get("type") != "loadbalance":
            group["tolerance"] = _ask_int("Tolerance, мс",
                                          group.get("tolerance", DEF_TOLERANCE))
        elif ch == "7":
            group["timeout_ms"] = _ask_int("Timeout, мс",
                                          group.get("timeout_ms", DEF_TIMEOUT_MS))
        elif ch == "8":
            group["lazy"] = _ask_bool("Lazy", bool(group.get("lazy", True)))
        elif ch == "9":
            group["max_fails"] = _ask_int("Max failed attempts",
                                          group.get("max_fails", DEF_MAX_FAILS))
        elif ch.lower() == "x":
            print("Стратегия Xray: 1 leastPing · 2 leastLoad · 3 random")
            sch = _ask("> ")
            group["xray_strategy"] = {"1": "leastPing", "2": "leastLoad",
                                      "3": "random"}.get(
                                          sch, group.get("xray_strategy", ""))
        elif ch.lower() == "d":
            if _ask_bool("Удалить группу?", False):
                st["groups"] = [g for g in st.get("groups", [])
                                if g.get("id") != group.get("id")]
                state_save(st)
                return
        state_save(st)


def _members_preview(st: dict, group: dict) -> str:
    if not group.get("members"):
        return f"{DIM}нет{NC}"
    names = []
    for ref in group["members"]:
        nid, _, proto = ref.partition(":")
        n = node_by_id(st, nid)
        names.append(f"{node_label(n)}:{proto}" if n else f"{RED}?{ref}{NC}")
    return ", ".join(names[:4]) + (f" {DIM}+{len(names) - 4}{NC}"
                                   if len(names) > 4 else "")


def _pick_members(st: dict, group: dict) -> None:
    br = _box()
    while True:
        print()
        br._box_top(f"ЧЛЕНЫ ГРУППЫ: {group['name']}")
        nodes = st.get("nodes", [])
        idx = 0
        refs = set(group.get("members", []))
        options: list = []
        for n in nodes:
            for proto in PROTOS:
                if not (n.get(proto) or {}).get("enabled"):
                    continue
                idx += 1
                ref = f"{n['id']}:{proto}"
                mark = f"{GREEN}✓{NC}" if ref in refs else " "
                ready = "" if proto_ready(n, proto) else f"{YELLOW}~{NC}"
                br._box_row(f" {mark} [{idx}] {node_label(n)} · {proto} "
                            f"{ready}")
                options.append(ref)
        br._box_sep()
        br._box_row(f"  {DIM}номер — переключить · a — все · n — снять все · "
                    f"q — готово{NC}")
        br._box_bottom()
        ch = _ask("> ")
        if ch in ("q", "Q", ""):
            return
        if ch.lower() == "a":
            group["members"] = list(options)
            state_save(st)
        elif ch.lower() == "n":
            group["members"] = []
            state_save(st)
        elif ch.isdigit() and 1 <= int(ch) <= len(options):
            ref = options[int(ch) - 1]
            members = group.get("members", [])
            if ref in members:
                members.remove(ref)
            else:
                members.append(ref)
            group["members"] = members
            state_save(st)


def _menu_export(st: dict) -> None:
    br = _box()
    while True:
        print()
        br._box_top("ЭКСПОРТ КЛИЕНТСКИХ КОНФИГОВ")
        br._box_item(1, "sing-box JSON (Tachyon/Karing/NekoBox: urltest + "
                        "selector + все протоколы)")
        br._box_item(2, "mihomo / Clash Meta YAML (select/url-test/fallback/"
                        "load-balance, все протоколы)")
        br._box_item(3, "Xray JSON (vless-only + balancer leastPing/"
                        "leastLoad/random)")
        br._box_item(4, "base64-подписка (vless:// каждой ноды)")
        br._box_item(5, "ВСЕ форматы сразу")
        br._box_item(6, "Ссылки всех нод — печать в терминал")
        br._box_back()
        ch = _ask("> ")
        if ch in ("q", "Q", ""):
            return
        fmt_map = {"1": ["singbox"], "2": ["mihomo"], "3": ["xray"],
                   "4": ["base64"], "5": list(EXPORT_FILES)}
        if ch in fmt_map:
            results = export_all(st, fmt_map[ch])
            for fmt, path, ok, warns in results:
                if ok:
                    print(f"  {GREEN}✓{NC} {fmt}: {path}")
                else:
                    print(f"  {RED}✗{NC} {fmt}: "
                          + ("; ".join(warns) or "не собралось"))
                for w in warns:
                    print(f"      {YELLOW}⚠{NC} {w}")
        elif ch == "6":
            uris: list = []
            for n in st.get("nodes", []):
                uris += build_node_uris(n)
            if uris:
                for u in uris:
                    print(f"  {CYAN}{u}{NC}")
            else:
                print(f"{YELLOW}Нет готовых нод{NC}")
        _pause(br)


def _menu_settings(st: dict) -> None:
    br = _box()
    settings = st.setdefault("settings", _default_settings())
    while True:
        print()
        br._box_top("НАСТРОЙКИ БАЛАНСИРА")
        br._box_row(f"  [{BOLD}1{NC}] Мастер-группа: {settings.get('master_name')}")
        br._box_row(f"  [{BOLD}2{NC}] URL теста: {settings.get('url')}")
        br._box_row(f"  [{BOLD}3{NC}] Интервал, сек: {settings.get('interval')}")
        br._box_row(f"  [{BOLD}4{NC}] Tolerance, мс: {settings.get('tolerance')}")
        br._box_row(f"  [{BOLD}5{NC}] Timeout, мс: {settings.get('timeout_ms')}")
        br._box_row(f"  [{BOLD}6{NC}] Max failed: {settings.get('max_fails')}")
        br._box_row(f"  [{BOLD}7{NC}] mixed-port (mihomo): {settings.get('mixed_port')}")
        br._box_row(f"  [{BOLD}8{NC}] socks-port (xray): {settings.get('socks_port')}")
        br._box_row(f"  [{BOLD}9{NC}] Xray-стратегия: {settings.get('xray_strategy')}")
        br._box_back()
        ch = _ask("> ")
        if ch in ("q", "Q", ""):
            state_save(st)
            return
        if ch == "1":
            settings["master_name"] = _ask_default(
                "Имя мастер-группы", settings.get("master_name", ""))
        elif ch == "2":
            settings["url"] = _ask_default("URL", settings.get("url", DEF_URL))
        elif ch == "3":
            settings["interval"] = _ask_int("Интервал, сек",
                                            settings.get("interval", DEF_INTERVAL))
        elif ch == "4":
            settings["tolerance"] = _ask_int("Tolerance, мс",
                                             settings.get("tolerance", DEF_TOLERANCE))
        elif ch == "5":
            settings["timeout_ms"] = _ask_int("Timeout, мс",
                                              settings.get("timeout_ms", DEF_TIMEOUT_MS))
        elif ch == "6":
            settings["max_fails"] = _ask_int("Max failed",
                                             settings.get("max_fails", DEF_MAX_FAILS))
        elif ch == "7":
            settings["mixed_port"] = _ask_int(
                "mixed-port", settings.get("mixed_port", 7890))
        elif ch == "8":
            settings["socks_port"] = _ask_int(
                "socks-port", settings.get("socks_port", 10808))
        elif ch == "9":
            print("1 leastPing · 2 leastLoad · 3 random")
            sch = _ask("> ")
            settings["xray_strategy"] = {"1": "leastPing", "2": "leastLoad",
                                        "3": "random"}.get(
                                            sch, settings.get("xray_strategy",
                                                              "leastPing"))
        state_save(st)


# ═════════════════════════════════════════════════════════════════════════════
#  АВТОНОМНЫЙ ЗАПУСК
# ═════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    if "--selftest" in sys.argv:
        st = state_load()
        for fmt, path, ok, warns in export_all(st, list(EXPORT_FILES)):
            status = "OK" if ok else "FAIL"
            print(f"[{status}] {fmt}: {path or (warns and warns[0])}")
            for w in warns:
                print(f"  ! {w}")
    else:
        do_manage_entry_balancer()
