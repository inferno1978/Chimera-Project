# -*- coding: utf-8 -*-
"""
xray_flat — миграция outbound-структур Xray на flat-формат (ядро ≥ v26.12.22).

Контекст (инцидент обновления 23.12.2026, vds-эталон / эталон):
    обновление xray-core v26.11.9 → v26.12.22 падало на «ТЕСТ КОНФИГА
    НЕ ПРОШЁЛ»: в релизе v26.12.22 из Xray-core УДАЛЕНЕТЫ «сеточные»
    (обёрточные) форматы outbound-ов. Ошибка ядра:
        The feature VLESS outbound "settings.vnext" has been removed and
        migrated to flat "settings" ("address", "port", ... directly in
        "settings").
    Удалённые (старые) формы и их flat-эквивалент (проверено бинарником
    v26.12.22 cb0b20e, xray run -test, 23.12.2026):
        vless/vmess:  settings.vnext[0]{address,port,users}
                      → settings{address,port,id,encryption,flow | id,alterId,security}
        trojan/ss:    settings.servers[0]{address,port,password|method,password}
                      → settings{address,port,password | method,password}
        socks/http:   settings.servers[0]{address,port,users}
                      → settings{address,port,users}
    НЕ тронуты релизом (остаются как были):
        inbounds (settings.clients валиден; users тоже принимается),
        freedom (settings.domainStrategy; sendThrough — корневое поле
        outbound, а не settings — всегда было), blackhole,
        dns/dokodemo и прочие не-прокси outbound-ы.
    Миграция идемпотентна: уже-flat структура не меняется; чужие
    (не-прокси) протоколы не трогаются вовсе.

Использование:
    from chimera.modules.xray_flat import (
        version_needs_flat, outbound_to_flat, outbound_peer,
        set_outbound_peer_address, migrate_config_dict,
        migrate_config_file, FLAT_MIN_VERSION,
    )

Правило скоупа: flat генерируют ТОЛЬКО серверные конфиги (грузятся
ядром на нодах флота). Клиентские экспорт-генераторы (fragment_*,
entry_balancer) осознанно остаются на vnext: клиентские ядра в поле
разнородны и обновляются отдельно — мигрировать их формат раньше
времени значит ломать клиентов со старым ядром.
"""

from __future__ import annotations

import json
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional

# ─────────────────────────────────────────────────────────────────────────────
#  Константы
# ─────────────────────────────────────────────────────────────────────────────

#: Начиная с этой версии xray-core старые vnext/servers-formаты удалены.
FLAT_MIN_VERSION = "26.12.22"

#: Протоколы с vnext-обёрткой (vless/vmess) → flat расплющивает user-поля.
_VNEXT_PROTOCOLS = ("vless", "vmess")

#: Протоколы с servers-обёрткой (trojan/ss/socks/http) → flat переносит
#: содержимое servers[0] на уровень settings.
_SERVERS_PROTOCOLS = ("trojan", "shadowsocks", "socks", "http")

#: Юзер-поля, расплющиваемые на уровень settings (из users[0]).
_FLAT_USER_FIELDS = ("id", "encryption", "flow", "alterId", "security",
                     "email", "level")

_VER_RE = re.compile(r"[vV]?(\d{1,4})\.(\d{1,3})\.(\d{1,3})")


# ─────────────────────────────────────────────────────────────────────────────
#  Версии
# ─────────────────────────────────────────────────────────────────────────────

def _ver_key(ver: str) -> tuple:
    """'v26.12.22' → (26, 12, 22). Мусор → (0,0,0)."""
    m = _VER_RE.search(str(ver or ""))
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def version_needs_flat(ver: str) -> bool:
    """True, если ядру версии ver нужен flat-формат outbound-ов."""
    return _ver_key(ver) >= _ver_key(FLAT_MIN_VERSION)


# ─────────────────────────────────────────────────────────────────────────────
#  Миграция одного outbound → flat (in-place)
# ─────────────────────────────────────────────────────────────────────────────

def outbound_to_flat(ob: dict) -> dict:
    """
    Идемпотентная миграция outbound в flat-формат Xray ≥ v26.12.22.

    vless: {vnext:[{address,port,users:[{id,encryption,flow}]}]}
        → {address,port,id,encryption,flow}
    vmess: аналогично (id, alterId, security)
    trojan/ss: {servers:[{address,port,password,method}]} → flat
    socks/http: {servers:[{address,port,users}]} → {address,port,users}

    Прочие ключи settings (domainStrategy у freedom и т.п.) сохраняются.
    Чужие протоколы (freedom/blackhole/dns/...) не трогаются.
    """
    if not isinstance(ob, dict):
        return ob
    proto = str(ob.get("protocol") or "").lower()
    s = ob.get("settings")
    if not isinstance(s, dict):
        return ob

    if proto in _VNEXT_PROTOCOLS:
        vnext = s.get("vnext")
        if isinstance(vnext, list) and vnext:
            v0 = vnext[0] if isinstance(vnext[0], dict) else {}
            # user-поля первого юзера → на уровень settings
            users = v0.get("users")
            if isinstance(users, list) and users and isinstance(users[0], dict):
                for k in _FLAT_USER_FIELDS:
                    if k in users[0] and users[0][k] is not None:
                        s.setdefault(k, users[0][k])
            # прочие поля vnext[0] (address, port, email?, прочее) → settings
            for k, val in v0.items():
                if k == "users":
                    # users на уровне settings не нужен в flat (поля
                    # расплющены); но socks/http-подобный users оставляем
                    # только если settings не получил user-полей (vmess/vless).
                    continue
                if val is not None:
                    s.setdefault(k, val)
            s.pop("vnext", None)
    elif proto in _SERVERS_PROTOCOLS:
        servers = s.get("servers")
        if isinstance(servers, list) and servers:
            v0 = servers[0] if isinstance(servers[0], dict) else {}
            for k, val in v0.items():
                if val is not None:
                    s.setdefault(k, val)
            s.pop("servers", None)
    return ob


def is_flat(ob: dict) -> bool:
    """True, если outbound уже во flat-формате (нет vnext/servers-обёртки)."""
    if not isinstance(ob, dict):
        return True
    proto = str(ob.get("protocol") or "").lower()
    if proto in _VNEXT_PROTOCOLS:
        return not isinstance((ob.get("settings") or {}).get("vnext"), list)
    if proto in _SERVERS_PROTOCOLS:
        return not isinstance((ob.get("settings") or {}).get("servers"), list)
    return True


# ─────────────────────────────────────────────────────────────────────────────
#  Унифицированное чтение peer (адрес/порт/юзер) в ЛЮБОМ формате
#  (для парсеров живых конфигов: миграция нод проходит поочерёдно)
# ─────────────────────────────────────────────────────────────────────────────

def outbound_peer(ob: dict) -> Optional[dict]:
    """
    (address, port, user-данные) из outbound в любом формате:
    старом (vnext/servers) или flat. Возвращает dict:
        {"address": str|None, "port": int|None, "user": {...}|None}
    или None, если адрес нечитаем (не-прокси протокол и т.п.).
    """
    if not isinstance(ob, dict):
        return None
    proto = str(ob.get("protocol") or "").lower()
    if proto not in _VNEXT_PROTOCOLS + _SERVERS_PROTOCOLS:
        return None
    s = ob.get("settings") or {}
    if not isinstance(s, dict):
        return None

    if proto in _VNEXT_PROTOCOLS:
        vnext = s.get("vnext")
        if isinstance(vnext, list) and vnext and isinstance(vnext[0], dict):
            v0 = vnext[0]
            user = None
            users = v0.get("users")
            if isinstance(users, list) and users and isinstance(users[0], dict):
                user = users[0]
            return {"address": v0.get("address"), "port": v0.get("port"),
                    "user": user}
        # flat: address/port на уровне settings, user-поля там же
        user = {k: s[k] for k in _FLAT_USER_FIELDS if k in s} or None
        return {"address": s.get("address"), "port": s.get("port"),
                "user": user}

    # servers-протоколы
    servers = s.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        v0 = servers[0]
        user = None
        users = v0.get("users")
        if isinstance(users, list) and users and isinstance(users[0], dict):
            user = users[0]
        return {"address": v0.get("address"), "port": v0.get("port"),
                "user": user}
    # flat
    user = None
    users = s.get("users")
    if isinstance(users, list) and users and isinstance(users[0], dict):
        user = users[0]
    return {"address": s.get("address"), "port": s.get("port"),
            "user": user}


def set_outbound_peer_address(ob: dict, addr: str) -> bool:
    """
    Правка address в outbound в любом формате (старом или flat).
    Возвращает True, если правка применена.
    """
    if not isinstance(ob, dict) or not addr:
        return False
    proto = str(ob.get("protocol") or "").lower()
    s = ob.get("settings")
    if not isinstance(s, dict):
        return False
    if proto in _VNEXT_PROTOCOLS:
        vnext = s.get("vnext")
        if isinstance(vnext, list) and vnext and isinstance(vnext[0], dict):
            vnext[0]["address"] = addr
            return True
        s["address"] = addr
        return True
    if proto in _SERVERS_PROTOCOLS:
        servers = s.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            servers[0]["address"] = addr
            return True
        s["address"] = addr
        return True
    return False


def set_outbound_peer_host_port(ob: dict, host, port) -> bool:
    """Правка address+port в outbound в любом формате (chain-exit resync)."""
    ok_a = set_outbound_peer_address(ob, str(host)) if host else True
    proto = str(ob.get("protocol") or "").lower()
    s = ob.get("settings")
    ok_p = False
    if isinstance(s, dict) and port is not None:
        if proto in _VNEXT_PROTOCOLS:
            vnext = s.get("vnext")
            if isinstance(vnext, list) and vnext and isinstance(vnext[0], dict):
                vnext[0]["port"] = int(port); ok_p = True
            else:
                s["port"] = int(port); ok_p = True
        elif proto in _SERVERS_PROTOCOLS:
            servers = s.get("servers")
            if isinstance(servers, list) and servers and isinstance(servers[0], dict):
                servers[0]["port"] = int(port); ok_p = True
            else:
                s["port"] = int(port); ok_p = True
    return ok_a and ok_p


# ─────────────────────────────────────────────────────────────────────────────
#  Миграция конфига целиком
# ─────────────────────────────────────────────────────────────────────────────

def migrate_config_dict(cfg: dict) -> int:
    """Все outbounds конфига → flat. Возвращает число изменённых."""
    changed = 0
    for ob in (cfg.get("outbounds") or []):
        if not isinstance(ob, dict):
            continue
        if not is_flat(ob):
            outbound_to_flat(ob)
            changed += 1
    return changed


def migrate_config_file(cfg_path, backup_suffix: str = "flatmig") -> dict:
    """
    Миграция файла конфига (outbounds → flat) с бэкапом.

    Возвращает dict:
        {"ok": bool, "changed": int, "backup": str|None, "error": str|None}
    Бэкап: <cfg_path>.bak-<backup_suffix>-<YYYYMMDD-HHMMSS>.
    Если изменённых outbound-ов нет — файл не трогается (бэкап не создаётся).
    """
    p = Path(cfg_path)
    out = {"ok": False, "changed": 0, "backup": None, "error": None}
    try:
        raw = p.read_text(encoding="utf-8")
        cfg = json.loads(raw)
    except Exception as e:
        out["error"] = f"read/parse: {e}"
        return out
    try:
        changed = migrate_config_dict(cfg)
        out["changed"] = changed
        if not changed:
            out["ok"] = True
            return out
        backup = None
        try:
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            backup = p.with_name(p.name + f".bak-{backup_suffix}-{ts}")
            shutil.copy2(p, backup)
        except Exception as e:
            out["error"] = f"backup failed: {e}"
            return out
        try:
            p.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n",
                         encoding="utf-8")
            # сохранить права/владельца исходного файла
            try:
                st = p.stat()
                import os
                os.chown(p, st.st_uid, st.st_gid)
            except Exception:
                pass
        except Exception as e:
            out["error"] = f"write failed: {e}"
            return out
        out["backup"] = str(backup)
        out["ok"] = True
        return out
    except Exception as e:
        out["error"] = str(e)
        return out


def restore_config_file(backup_path) -> bool:
    """Откат конфига из бэкапа (используется при rollback обновления)."""
    try:
        src = Path(backup_path)
        if not src.exists():
            return False
        # путь бэкапа вида config.json.bak-flatmig-TS → цель config.json
        m = re.match(r"^(.*)\.bak-[a-zA-Z0-9_-]+$", str(src))
        dst = Path(m.group(1)) if m else None
        if dst is None or not dst.exists():
            return False
        shutil.copy2(src, dst)
        return True
    except Exception:
        return False
