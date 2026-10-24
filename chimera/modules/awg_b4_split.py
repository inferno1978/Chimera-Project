#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
chimera/modules/awg_b4_split.py — B4-сплит каскада AmneziaWG
───────────────────────────────────────────────────────────────────────────────
B4-сплит для AWG-каскада: выбранные домены (сеты b4 + ручные) напрямую
с RU-entry ноды через DPI-bypass b4, всё остальное — каскадом на exit.

ЗАЧЕМ: Google отключила рекламу для RU-IP → YouTube с RU-egress = без
рекламы. Каскад шлёт YouTube через exit (зарубежный IP) — реклама есть.

СХЕМА (entry-нода, интерфейсы awg0=клиенты, awg1=туннель к exit):

  клиент ──► awg0 ──┬── dst ∈ awg_b4_direct ──► БЕЗ mark 0x8200 ──► main
                    │   (mark НЕ ставится)      → WAN (MASQUERADE есть)
                    │   awg_b4exempt: без 0x8000 → b4 обрабатывает
                    │   (fake SNI + fragmentation + QUIC reject)
                    │   ЦЕЛЬ ВИДИТ RU-IP ноды ★
                    │
                    └── dst ∉ set ──► MARK 0x8200 (b4-exempt) ──► table 2000
                        → awg1 → exit (зарубежный IP) — как раньше

DNS (критично для «глазами каскадные ноды», AAAA-фильтр ОТКЛЮЧЕН по умолчанию):
  udp/tcp 53 из awg0 ──► DNAT на public-IP:53 (AGH: dnscrypt DoH) ──► A+AAAA
  AGH-ответы из awg0 (sport 53) ──► meta 0x8000 (b4 output не трогает)
  v6-DNS из awg0 ──► REJECT (fallback v4 — анти-DNS-leak по v6 upstream).

AAAA-фильтр (||domain^$dnstype=AAAA в user_rules AGH) — ОТКЛЮЧЕН по умолчанию
с 2026-10-11. Исторически включался, чтобы избежать v6-leak в каскад для
AWG-tunnel клиентов с v6: awg_b4_direct был hash:ip (v4-only), и v6-трафик
от awg0 уходил в каскад (зарубежный IP) → реклама возвращалась.

Почему отключен:
  1. B4 начиная с v2.x полностью поддерживает IPv6 DPI-bypass: флаг --ipv6,
     nft-table inet b4_mangle (v4+v6 в одной цепочке), nfq_ipv6.go со всеми
     стратегиями фрагментации (IP/TLS/OOB/disorder/combo/hybrid).
  2. AAAA-фильтр в AGH — ГЛОБАЛЬНЫЙ: режет AAAA для ВСЕХ клиентов ноды,
     включая Xray direct outbound (freedom) и саму ноду. При domainStrategy=
     UseIPv6v4 в Xray freedom получал подменённый AAAA (::) и звонил на
     [::]:443 — YouTube по v6 не работал вообще (инцидент 2026-10-11).
  3. На случай реальной AWG-tunnel+v6 утечки в каскад — B4 имеет СОБСТВЕННЫЙ
     нативный механизм «Force IPv4 for matched domains» (Settings > Core > DNS),
     который режет AAAA только для matched SNI и только в DNS-ответах через
     b4 (nft raw_prerouting/raw_output → NFQUEUE 537-544). Это лучше
     глобального AGH-фильтра.

Если AAAA-фильтр всё же нужен (legacy AWG-tunnel с v6, нет B4 v6) —
поставить aaaa_filter=true в /var/lib/xray-installer/awg_b4_split.json
и запустить refresh_tick_cli() — модуль перепишет user_rules AGH.

ipset awg_b4_direct (iptables-исключение) + nft-сет awg_b4direct в таблице
awg_b4exempt (условный exempt) — ДВА представления одного списка IP.
ПОРЯДОК ОБНОВЛЕНИЯ: сначала nft-сет, потом ipset-swap (промежуточное
состояние консистентно-каскадное: direct-dest уедет в каскад, а не
уедет «напрямую без b4» под ТСПУ).

Fail-safe: пустой набор IP (сеть легла / резолвер умер) НЕ трогает старый
ipset — деградация в каскад (реклама вернётся, но ничего не сломается).

Образцы: mieru_cascade._b4set_refresh (живой кейс 01-02.10.2026,
двухплечевой сплит b4-exempt), dns_redirect, awgs_cascade_failover_setup.
"""
from __future__ import annotations

import base64
import concurrent.futures
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

# ── Константы (марки — из awg_constants, единый источник) ───────────────────
from .awg_constants import (
    AWGS_IPSET_NAME,
    AWGS_CASCADE_FWMARK,
    AWGS_B4_EXEMPT_BIT,
    AWGS_ROUTING_SCRIPT,
    AWGS_CASCADE_DIR,
)

MODULE_NAME    = "awg_b4_split"
_STATE_FILE    = Path("/var/lib/xray-installer/awg_b4_split.json")
_LOG_FILE      = Path("/root/awg/awg_b4_split.log")
_B4_CONFIG     = Path("/etc/b4/config.json")

_IPSET         = "awg_b4_direct"
_IPSET_TMP     = "awg_b4_direct_new"
_SNAPSHOT      = AWGS_CASCADE_DIR / "awg_b4_direct.snapshot"

# IPv6-аналоги (dual-stack split: v4+v6). см. _nft_ensure_base_v6/ipset_apply_v6.
_IPSET_V6      = "awg_b4_direct_v6"
_IPSET_V6_TMP  = "awg_b4_direct_v6_new"
_SNAPSHOT_V6   = AWGS_CASCADE_DIR / "awg_b4_direct_v6.snapshot"

_NFT_TABLE     = "awg_b4exempt"          # inet-таблица b4-exempt (покрывает v4+v6)
_NFT_SET       = "awg_b4direct"          # v4 named set ВНУТРИ таблицы
_NFT_SET_V6    = "awg_b4direct_v6"       # v6 named set ВНУТРИ таблицы

_AGH_YAML      = Path("/opt/AdGuardHome/AdGuardHome.yaml")
_AGH_BACKUP    = Path("/opt/AdGuardHome/AdGuardHome.yaml.bak-b4split")
_AGH_SERVICE   = "AdGuardHome"
_AGH_QLOG_PATHS = (Path("/opt/AdGuardHome/data/querylog.json"),
                   Path("/var/lib/AdGuardHome/data/querylog.json"))

_RULE_COMMENT  = "awg-b4-split"          # comment во всех наших iptables-правилах

_TIMER_SVC     = "/etc/systemd/system/awg-b4-split-refresh.service"
_TIMER_UNIT    = "/etc/systemd/system/awg-b4-split-refresh.timer"
_TIMER_SCRIPT  = Path("/usr/local/sbin/awg-b4-split-refresh.sh")
_TIMER_NAME    = "awg-b4-split-refresh.timer"

_REFRESH_INTERVALS = (30, 60, 300, 900, 3600)   # сек

# Порт резолва (порт из mieru_cascade, проверен в проде 02.10.2026)
_QLOG_TAIL_B      = 4 * 1024 * 1024      # хвост querylog.json за один тик
_QLOG_WINDOW_S    = 24 * 3600            # окно свежести записей
_RESOLVE_MAX_WORKERS = 8
_RESOLVE_OVERALL_S   = 25                # общий таймаут пула резолва

# Правило AAAA (см. _AAAA_ITEM_RE — AGH перезаписывает yaml и срезает
# комментарии, поэтому маркеры не используются)


# ══════════════════════════════════════════════════════════════════════════════
#  ЛОГ / RUN
# ══════════════════════════════════════════════════════════════════════════════

def _log(level: str, msg: str) -> None:
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [{level:5}] {msg}"
    try:
        _LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with _LOG_FILE.open("a") as f:
            f.write(line + "\n")
    except Exception:
        pass


def _info(msg: str) -> None: _log("INFO", msg)
def _warn(msg: str) -> None: _log("WARN", msg)
def _err(msg: str)  -> None: _log("ERR",  msg)


def _run(cmd, capture: bool = False, check: bool = False,
         timeout: int = 60, input_text: Optional[str] = None):
    """subprocess.run-обёртка (cmd — list[str])."""
    try:
        r = subprocess.run(
            cmd, capture_output=capture, text=True, check=check,
            timeout=timeout, input=input_text)
        return r
    except subprocess.TimeoutExpired:
        class _T:  # минимальный заглушечный результат
            returncode = 124
            stdout = ""
            stderr = "timeout"
        return _T()
    except Exception:
        class _E:
            returncode = 1
            stdout = ""
            stderr = "exception"
        return _E()


def _bash(script: str, timeout: int = 60):
    """bash -c с подавлением шума; возвращает CompletedProcess."""
    return _run(["bash", "-c", script], capture=True, timeout=timeout)


# ══════════════════════════════════════════════════════════════════════════════
#  STATE
# ══════════════════════════════════════════════════════════════════════════════

def _state_default() -> dict:
    return {
        "enabled": False,
        "set_ids": [],            # выбранные сеты b4 (id из config.json)
        "extra_domains": [],      # ручные домены поверх сетов
        "dns_redirect": True,     # DNAT udp/tcp 53 из awg0 → AGH ноды
        # AAAA-фильтр по умолчанию ВЫКЛЮЧЕН — B4 v2.x+ имеет нативный v6
        # DPI-bypass (--ipv6 + nft inet b4_mangle + nfq_ipv6.go). Глобальный
        # AAAA-блок в AGH ломает Xray direct outbound с domainStrategy=
        # UseIPv6v4 (freedom получает :: и звонит на [::]:443). См. docstring.
        # Для legacy AWG-tunnel+v6 без B4 v6 — поставить true вручную.
        "aaaa_filter": False,
        "refresh_sec": 60,        # интервал таймера
        "last_stats": {},         # метрики последнего тика
        "aaaa_domains": [],       # последний записанный в AGH список (diff-детект)
        "installed_at": None,
    }


def state_load() -> dict:
    if not _STATE_FILE.exists():
        return _state_default()
    try:
        data = json.loads(_STATE_FILE.read_text())
        base = _state_default()
        base.update({k: v for k, v in data.items() if k in base})
        return base
    except Exception as e:
        _warn(f"state повреждён ({e}), использую дефолт")
        return _state_default()


def state_save(st: dict) -> None:
    _STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = _STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2, ensure_ascii=False))
    tmp.chmod(0o600)
    tmp.replace(_STATE_FILE)


def is_active() -> bool:
    """Сплит включён? (для хуков в awg_cascade — генерация правил)."""
    try:
        return bool(state_load().get("enabled"))
    except Exception:
        return False


def mark_rule_exclusion() -> str:
    """Доп. матч для каскадного mark-правила ('' когда сплит выключен).

    awg_cascade подставляет это в mangle PREROUTING и в boot-скрипт:
    '-m set ! --match-set awg_b4_direct dst' — direct-плечо НЕ маркируется
    (→ main → WAN → b4 → ТСПУ), каскадное плечо маркируется как раньше.
    """
    return f" -m set ! --match-set {_IPSET} dst" if is_active() else ""


# ══════════════════════════════════════════════════════════════════════════════
#  СЕТЫ B4 + ДОМЕНЫ
# ══════════════════════════════════════════════════════════════════════════════

def detect_sets() -> list:
    """Сеты из config.json b4: [{id,name,enabled,domain_count}].

    domain_count = len(targets.sni_domains) — сколько доменов сет даёт для
    сплита (сеты-стратегии с 0 доменов — вариации базового сета, для
    маршрутизации бесполезны: резолвить нечего).
    """
    if not _B4_CONFIG.exists():
        return []
    try:
        cfg = json.loads(_B4_CONFIG.read_text())
    except Exception:
        return []
    out = []
    for s in cfg.get("sets", []):
        domains = ((s.get("targets") or {}).get("sni_domains")) or []
        out.append({
            "id": s.get("id", "?"),
            "name": s.get("name", "?"),
            "enabled": bool(s.get("enabled", True)),
            "domain_count": len(domains),
        })
    return out


def _normalize_domain(raw) -> Optional[str]:
    """'*.X'/'X.'/'X' → 'x'; catch-all/shorthand → None (не резолвим).

    Семантики зеркалят движок b4 (ParseDomainEntry) и
    dpi_bypass._normalize_b4_domain_entry: apex покрывает поддомены.
    """
    d = (raw or "").strip().lower().rstrip(".")
    if not d:
        return None
    if d.startswith("*."):
        d = d[2:]
    if d in ("*", "**", "*.*", "any", "all", "0/0") or d.startswith("regexp:"):
        return None
    # голый IPv4/CIDR — не домен (резолвить нечего; SNI-сеты доменные)
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", d) or "/" in d:
        return None
    if not re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?"
                    r"(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$", d):
        return None                       # IP/CIDR/мусор — не домен
    return d


def collect_domains(st: dict) -> list:
    """Эффективные домены сплита: выбранные И включённые сеты + ручные.

    Сет участвует, если его id ∈ st['set_ids'] И enabled в config.json b4
    (выключенный в b4 сет не обрабатывается b4 — гнать его мимо каскада
    без DPI-bypass опасно). Нормализация + дедуп, сортировка для
    стабильных diff'ов (AAAA-правила пишем только при изменении).
    """
    selected = {sid for sid in (st.get("set_ids") or []) if sid}
    domains: set = set()
    if selected and _B4_CONFIG.exists():
        try:
            cfg = json.loads(_B4_CONFIG.read_text())
            for s in cfg.get("sets", []):
                if s.get("id") not in selected:
                    continue
                if not s.get("enabled", True):
                    continue
                for raw in ((s.get("targets") or {}).get("sni_domains")) or []:
                    d = _normalize_domain(raw)
                    if d:
                        domains.add(d)
        except Exception as e:
            _warn(f"collect_domains: {e}")
    for raw in st.get("extra_domains") or []:
        d = _normalize_domain(raw)
        if d:
            domains.add(d)
    return sorted(domains)


# ══════════════════════════════════════════════════════════════════════════════
#  РЕЗОЛВ: системный вид + харвест querylog AGH (порт из mieru_cascade)
# ══════════════════════════════════════════════════════════════════════════════

def _ip_ok(ip: str) -> bool:
    """Публичный IPv4 (0.0.0.0 «заблокировано» AGH / rebind — мимо ipset)."""
    try:
        p = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    return (p.version == 4 and not p.is_private and not p.is_loopback
            and not p.is_unspecified and not p.is_reserved)


def _resolve_system(domain: str) -> tuple:
    """Системный резолвер ноды (127.0.0.1 → AGH → dnscrypt DoH).

    2026-10-11: возвращает (set(ipv4), set(ipv6)) — dual-stack.
    socket.getaddrinfo() с AF_UNSPEC даёт оба стека сразу; фильтруем через
    _ip_ok/_ip6_ok (публичные, без loopback/private/link-local).
    """
    ips4: set = set()
    ips6: set = set()
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_UNSPEC,
                                   socket.SOCK_STREAM)
        for fam, _, _, _, sockaddr in infos:
            if fam == socket.AF_INET:
                ip = sockaddr[0]
                if _ip_ok(ip):
                    ips4.add(ip)
            elif fam == socket.AF_INET6:
                ip = sockaddr[0]
                # сократить zone-id (::%eth0) — ipaddress не парсит
                ip = ip.split("%")[0] if "%" in ip else ip
                if _ip6_ok(ip):
                    ips6.add(ip)
    except Exception:
        pass
    return ips4, ips6


def _qlog_path() -> Optional[Path]:
    for p in _AGH_QLOG_PATHS:
        try:
            if p.is_file():
                return p
        except Exception:
            continue
    return None


def _qlog_epoch(t: str) -> Optional[float]:
    """RFC3339 AGH (наносекунды/Z) → epoch; мусор → None."""
    if not t:
        return None
    try:
        return datetime.fromisoformat(t).timestamp()
    except ValueError:
        m = re.match(
            r"^(.*T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$", t)
        if not m:
            return None
        base, frac, tz = m.groups()
        tz = (tz or "").replace("Z", "+00:00")
        if tz and ":" not in tz:
            tz = tz[:3] + ":" + tz[3:]
        try:
            return datetime.fromisoformat(
                base + "." + ((frac or "") + "000000")[:6] + tz).timestamp()
        except ValueError:
            return None


def _qh_suffix_match(qh: str, domains: list) -> bool:
    """QH — сам домен или поддомен (граница метки: evilX ≠ X)."""
    qh = (qh or "").strip().lower().rstrip(".")
    if not qh:
        return False
    for d in domains:
        if qh == d or qh.endswith("." + d):
            return True
    return False


def _dns_skip_name(msg: bytes, i: int) -> int:
    while i < len(msg):
        n = msg[i]
        if n == 0:
            return i + 1
        if (n & 0xC0) == 0xC0:
            return i + 2
        i += 1 + n
    return -1


def _dns_a_records(msg: bytes) -> set:
    """Публичные IPv4 из A-записей DNS-ответа (wire); AAAA/CNAME — мимо."""
    out: set = set()
    if len(msg) < 12:
        return out
    try:
        qd = int.from_bytes(msg[4:6], "big")
        an = int.from_bytes(msg[6:8], "big")
        i = 12
        for _ in range(qd):
            i = _dns_skip_name(msg, i)
            if i < 0:
                return out
            i += 4
        for _ in range(an):
            i = _dns_skip_name(msg, i)
            if i < 0 or i + 10 > len(msg):
                return out
            rtype = int.from_bytes(msg[i:i + 2], "big")
            rdl = int.from_bytes(msg[i + 8:i + 10], "big")
            i += 10
            if i + rdl > len(msg):
                return out
            if rtype == 1 and rdl == 4:
                ip = ".".join(str(b) for b in msg[i:i + 4])
                if _ip_ok(ip):
                    out.add(ip)
            i += rdl
    except Exception:
        return out
    return out


def _dns_aaaa_records(msg: bytes) -> set:
    """Публичные IPv6 из AAAA-записей DNS-ответа (wire); A/CNAME — мимо.

    2026-10-11: dual-stack split — собираем v6 IP для awg_b4_direct_v6,
    чтобы AWG-клиенты с v6 тоже шли через B4 direct-плечо, а не в каскад.
    """
    out: set = set()
    if len(msg) < 12:
        return out
    try:
        qd = int.from_bytes(msg[4:6], "big")
        an = int.from_bytes(msg[6:8], "big")
        i = 12
        for _ in range(qd):
            i = _dns_skip_name(msg, i)
            if i < 0:
                return out
            i += 4
        for _ in range(an):
            i = _dns_skip_name(msg, i)
            if i < 0 or i + 10 > len(msg):
                return out
            rtype = int.from_bytes(msg[i:i + 2], "big")
            rdl = int.from_bytes(msg[i + 8:i + 10], "big")
            i += 10
            if i + rdl > len(msg):
                return out
            if rtype == 28 and rdl == 16:
                # 16 байт → IPv6 canonical (socket.inet_ntop)
                raw = msg[i:i + 16]
                try:
                    ip = socket.inet_ntop(socket.AF_INET6, raw)
                except (ValueError, OSError):
                    ip = None
                if ip and _ip6_ok(ip):
                    out.add(ip)
            i += rdl
    except Exception:
        return out
    return out


def _ip6_ok(ip: str) -> bool:
    """Публичный IPv6 (::/8 ::1 fc00::/7 fe80::/10 и пр. — мимо ipset)."""
    try:
        p = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    return (p.version == 6
            and not p.is_private
            and not p.is_loopback
            and not p.is_unspecified
            and not p.is_link_local
            and not p.is_multicast
            and not p.is_reserved)


def harvest_querylog(domains: list) -> tuple:
    """Клиентский вид: IP из querylog.json AGH (что клиенты РЕАЛЬНО получили).

    Критично для rr*.googlevideo.com: пер-видео имена в сетах отсутствуют,
    резолвятся в GGC-кэши провайдера — только querylog их видит.
    Возвращает (set(ipv4), set(ipv6), stats); любые сбои → пусто (мягкая деградация).

    2026-10-11: v6 AAAA harvest добавлен — dual-stack split требует v6-IP
    для awg_b4_direct_v6, иначе AWG-клиенты с v6 уходят в каскад (реклама).
    """
    stats = {"names": 0, "entries": 0, "ips": 0, "ips_v6": 0}
    ips: set = set()
    ips6: set = set()
    if not domains:
        return ips, ips6, stats
    path = _qlog_path()
    if path is None:
        return ips, ips6, stats
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - _QLOG_TAIL_B))
            data = f.read()
    except Exception:
        return ips, ips6, stats
    if not data:
        return ips, ips6, stats
    if size > _QLOG_TAIL_B:
        nl = data.find(b"\n")
        data = data[nl + 1:] if nl >= 0 else b""
    lowered = [d for d in domains]
    floor = time.time() - _QLOG_WINDOW_S
    names: set = set()
    for line in data.decode("utf-8", "replace").splitlines():
        if '"QH"' not in line or '"Answer"' not in line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        qh = (rec.get("QH") or "").strip().lower().rstrip(".")
        if not qh or not _qh_suffix_match(qh, lowered):
            continue
        ts = _qlog_epoch(rec.get("T") or "")
        if ts is None or ts < floor:
            continue
        b64 = rec.get("Answer") or ""
        if not b64:
            continue
        try:
            wire = base64.b64decode(b64 + "===")
        except Exception:
            continue
        got4 = _dns_a_records(wire)
        got6 = _dns_aaaa_records(wire)
        if got4 or got6:
            names.add(qh)
            stats["entries"] += 1
            ips |= got4
            ips6 |= got6
    stats["names"] = len(names)
    stats["ips"] = len(ips)
    stats["ips_v6"] = len(ips6)
    return ips, ips6, stats


def resolve_domains(domains: list) -> dict:
    """Все виды резолва → {'ips': set(ipv4), 'ips_v6': set(ipv6), 'stats': {...}}.

    2026-10-11: dual-stack — собираем и v4 (для awg_b4_direct), и v6
    (для awg_b4_direct_v6). Guard от пустого результата — на вызывающем
    (refresh_tick): пусто → не трогаем старый набор.
    """
    stats = {"domains": len(domains), "sys_failed": 0,
             "qlog_names": 0, "qlog_entries": 0, "qlog_ips": 0, "qlog_ips_v6": 0}
    ips: set = set()
    ips6: set = set()
    if not domains:
        stats["ips"] = 0
        stats["ips_v6"] = 0
        return {"ips": ips, "ips_v6": ips6, "stats": stats}
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=_RESOLVE_MAX_WORKERS) as ex:
        futs = [ex.submit(_resolve_system, d) for d in domains]
        try:
            for f in concurrent.futures.as_completed(
                    futs, timeout=_RESOLVE_OVERALL_S):
                try:
                    r4, r6 = f.result(timeout=1)
                    ips |= r4
                    ips6 |= r6
                except Exception:
                    stats["sys_failed"] += 1
        except concurrent.futures.TimeoutError:
            stats["sys_failed"] += sum(1 for f in futs if not f.done())
    try:
        harvested4, harvested6, hst = harvest_querylog(domains)
    except Exception:
        harvested4, harvested6 = set(), set()
        hst = {"names": 0, "entries": 0, "ips": 0, "ips_v6": 0}
    stats["qlog_names"] = hst["names"]
    stats["qlog_entries"] = hst["entries"]
    stats["qlog_ips"] = hst["ips"]
    stats["qlog_ips_v6"] = hst.get("ips_v6", 0)
    ips |= harvested4
    ips6 |= harvested6
    stats["ips"] = len(ips)
    stats["ips_v6"] = len(ips6)
    return {"ips": ips, "ips_v6": ips6, "stats": stats}


# ══════════════════════════════════════════════════════════════════════════════
#  IPSET (iptables-исключение каскадной марки)
# ══════════════════════════════════════════════════════════════════════════════

def ipset_ensure() -> bool:
    if not shutil.which("ipset"):
        return False
    for name in (_IPSET, _IPSET_TMP):
        _run(["ipset", "create", name, "hash:ip", "hashsize", "1024",
              "maxelem", "65536", "-exist"], capture=True)
    return True


def ipset_restore_snapshot() -> bool:
    """Бут-восстановление из снапшота (если есть) — до первого тика."""
    if not _SNAPSHOT.exists():
        return False
    r = _run(["bash", "-c",
              f"grep -vE '^create|^swap|^flush' {_SNAPSHOT} | "
              f"ipset restore -exist"], capture=True, timeout=60)
    return r.returncode == 0


def ipset_apply(ips: set) -> bool:
    """Атомарный swap: tmp ← ips, swap(tmp, боевой). Пусто → НЕ трогаем."""
    if not ips:
        return False
    if not ipset_ensure():
        return False
    _run(["ipset", "flush", _IPSET_TMP], capture=True)
    try:
        subprocess.run(
            ["ipset", "restore", "-exist"],
            input="".join(f"add {_IPSET_TMP} {ip}\n" for ip in sorted(ips)),
            capture_output=True, text=True, check=False, timeout=30)
    except Exception:
        pass
    _run(["ipset", "swap", _IPSET_TMP, _IPSET], capture=True)
    _run(["ipset", "flush", _IPSET_TMP], capture=True)
    # снапшот для быстрого бут-восстановления (до первого тика таймера)
    try:
        r = _run(["ipset", "save", _IPSET], capture=True, timeout=30)
        if r.returncode == 0 and r.stdout:
            _SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
            _SNAPSHOT.write_text(r.stdout)
    except Exception:
        pass
    return True


def ipset_size() -> int:
    r = _run(["ipset", "list", _IPSET], capture=True)
    if r.returncode != 0:
        return -1
    m = re.search(r"Number of entries:\s+(\d+)", r.stdout or "")
    return int(m.group(1)) if m else 0


def ipset_destroy() -> None:
    _bash(f"ipset destroy {_IPSET_TMP} 2>/dev/null; "
          f"ipset destroy {_IPSET} 2>/dev/null; "
          f"ipset destroy {_IPSET_V6_TMP} 2>/dev/null; "
          f"ipset destroy {_IPSET_V6} 2>/dev/null; true")


# ── IPv6 ipset-аналог (dual-stack split, 2026-10-11) ─────────────────────
# hash:ip family inet6 — для ip6tables исключения каскадной марки по v6-dest.
# Заполняется из AAAA-резолва split-доменов; nft mirror — awg_b4direct_v6.

def ipset_ensure_v6() -> bool:
    """Создать v6 ipset-пару (боевой + tmp) — family inet6."""
    if not shutil.which("ipset"):
        return False
    for name in (_IPSET_V6, _IPSET_V6_TMP):
        _run(["ipset", "create", name, "hash:ip", "family", "inet6",
              "hashsize", "1024", "maxelem", "65536", "-exist"],
             capture=True)
    return True


def ipset_apply_v6(ips6: set) -> bool:
    """Атомарный swap v6: tmp ← ips6, swap(tmp, боевой). Пусто → НЕ трогаем
    (старый набор живее — guard от деградации в каскад при сбое резолва)."""
    if not ips6:
        return False
    if not ipset_ensure_v6():
        return False
    _run(["ipset", "flush", _IPSET_V6_TMP], capture=True)
    try:
        subprocess.run(
            ["ipset", "restore", "-exist"],
            input="".join(f"add {_IPSET_V6_TMP} {ip}\n" for ip in sorted(ips6)),
            capture_output=True, text=True, check=False, timeout=30)
    except Exception:
        pass
    _run(["ipset", "swap", _IPSET_V6_TMP, _IPSET_V6], capture=True)
    _run(["ipset", "flush", _IPSET_V6_TMP], capture=True)
    # снапшот для быстрого бут-восстановления
    try:
        r = _run(["ipset", "save", _IPSET_V6], capture=True, timeout=30)
        if r.returncode == 0 and r.stdout:
            _SNAPSHOT_V6.parent.mkdir(parents=True, exist_ok=True)
            _SNAPSHOT_V6.write_text(r.stdout)
    except Exception:
        pass
    return True


def ipset_restore_snapshot_v6() -> bool:
    """Бут-восстановление v6 из снапшота (если есть) — до первого тика."""
    if not _SNAPSHOT_V6.exists():
        return False
    r = _run(["bash", "-c",
              f"grep -vE '^create|^swap|^flush' {_SNAPSHOT_V6} | "
              f"ipset restore -exist"], capture=True, timeout=60)
    return r.returncode == 0


def ipset_size_v6() -> int:
    r = _run(["ipset", "list", _IPSET_V6], capture=True)
    if r.returncode != 0:
        return -1
    m = re.search(r"Number of entries:\s+(\d+)", r.stdout or "")
    return int(m.group(1)) if m else 0


# ══════════════════════════════════════════════════════════════════════════════
#  NFT: таблица awg_b4exempt (условный exempt + output-защита AGH-ответов)
# ══════════════════════════════════════════════════════════════════════════════

def _nft_ensure_base() -> bool:
    """Таблица + обе цепи + named set (idempotent, ошибку существования
    глотаем — батч ниже всё равно флешит и добавляет заново).

    2026-10-11: создаём и v6 named set (_NFT_SET_V6, type ipv6_addr) для
    dual-stack split — без него v6-трафик от awg0 не матчится по @set и
    уходит в каскад (exit foreign IP → реклама на YouTube).
    """
    r = _bash(
        f"nft add table inet {_NFT_TABLE} 2>/dev/null; "
        f"nft add chain inet {_NFT_TABLE} prerouting "
        f"'{{ type filter hook prerouting priority mangle - 10; policy accept; }}' 2>/dev/null; "
        f"nft add chain inet {_NFT_TABLE} output "
        f"'{{ type filter hook output priority mangle - 10; policy accept; }}' 2>/dev/null; "
        f"nft list set inet {_NFT_TABLE} {_NFT_SET} >/dev/null 2>&1 || "
        f"nft add set inet {_NFT_TABLE} {_NFT_SET} '{{ type ipv4_addr; }}'; "
        f"nft list set inet {_NFT_TABLE} {_NFT_SET_V6} >/dev/null 2>&1 || "
        f"nft add set inet {_NFT_TABLE} {_NFT_SET_V6} '{{ type ipv6_addr; }}'; "
        f"true")
    return r.returncode == 0


def lb_extra_ifaces() -> list:
    """Дополнительные туннельные интерфейсы при LB-балансировке каскада:
    awg2..awgN (N = ЭФФЕКТИВНЫХ exit'ов с учётом lb_exits-выбора пары).
    Пусто — LB выключен/один exit.

    Читается nft_apply_split/nft_apply_blanket (blanket b4-exempt бит
    на inner-пакеты ВСЕХ туннелей) и awg_cascade_lb (хук).
    """
    try:
        from .awg_state import awgs_state_load
        st = awgs_state_load()
        if not st.get("lb_mode"):
            return []
        # состав = lb_effective_exits (выбор пары/подмножества),
        # слоты = lb_slot_map — иначе b4-форма ссылалась бы на
        # несуществующие туннели невыбранных exit'ов
        from .awg_cascade_lb import lb_slot_map
        return [info["iface"] for info in lb_slot_map(st).values()
                if info["slot"] > 1]
    except Exception:
        return []


def _nft_ifaces(primary: str = "awg1") -> str:
    """nft-мультиматч по интерфейсам: `iifname "awg1"` (LB off — форма
    байт-в-байт прежняя) или `iifname { "awg1", "awg2", ... }` (LB on)."""
    extras = lb_extra_ifaces()
    if not extras:
        return f"iifname \"{primary}\""
    allif = [primary] + extras
    inner = ", ".join(f'"{x}"' for x in allif)
    return f"iifname {{ {inner} }}"


def nft_apply_split() -> bool:
    """Сплит-форма awg_b4exempt (АТОМАРНЫЙ nft-батч).

    prerouting: туннели (awg1 [+ awg2..awgN при LB]) → exempt;
    awg0+@set_v4 → return; awg0+@set_v6 → return (b4 обработает v4 И v6);
    awg0 → exempt (каскад). output: AGH-ответы (sport 53 → awg0) exempt —
    иначе b4 output (udp sport 53 → queue) перехватил бы их.

    Порядок prerouting-правил критичен: @set-return ДО blanket-awg0.

    2026-10-11: v6 @set-return добавлен ПЕРЕД blanket-awg0 — иначе v6-трафик
    от AWG-клиентов к YouTube уходил в каскад (реклама на YouTube).
    """
    if not _nft_ensure_base():
        return False
    tun = _nft_ifaces("awg1")
    batch = (
        f"flush chain inet {_NFT_TABLE} prerouting\n"
        f"add rule inet {_NFT_TABLE} prerouting {tun} "
        f"meta mark set meta mark or {AWGS_B4_EXEMPT_BIT:#x} "
        f"ct mark set ct mark or {AWGS_B4_EXEMPT_BIT:#x}\n"
        f"add rule inet {_NFT_TABLE} prerouting iifname \"awg0\" "
        f"ip daddr @{_NFT_SET} return\n"
        # v6: dual-stack split — без этой строки v6-трафик awg0 → cascade
        f"add rule inet {_NFT_TABLE} prerouting iifname \"awg0\" "
        f"ip6 daddr @{_NFT_SET_V6} return\n"
        f"add rule inet {_NFT_TABLE} prerouting iifname \"awg0\" "
        f"meta mark set meta mark or {AWGS_B4_EXEMPT_BIT:#x} "
        f"ct mark set ct mark or {AWGS_B4_EXEMPT_BIT:#x}\n"
        f"flush chain inet {_NFT_TABLE} output\n"
        f"add rule inet {_NFT_TABLE} output oifname \"awg0\" udp sport 53 "
        f"meta mark set meta mark or {AWGS_B4_EXEMPT_BIT:#x}\n"
        f"add rule inet {_NFT_TABLE} output oifname \"awg0\" tcp sport 53 "
        f"meta mark set meta mark or {AWGS_B4_EXEMPT_BIT:#x}\n"
    )
    r = _run(["nft", "-f", "-"], input_text=batch, capture=True, timeout=15)
    if r.returncode != 0:
        _err(f"nft_apply_split: {getattr(r, 'stderr', '')}")
        return False
    return True


def nft_apply_blanket() -> bool:
    """blanket-форма (сплит выключен): blanket awg0 + туннели awg1
    [+ awg2..awgN при LB], без сета/output-цепи. v6-сет тоже сносим."""
    if not _nft_ensure_base():
        return False
    tun = _nft_ifaces("awg1")
    batch = (
        f"flush chain inet {_NFT_TABLE} prerouting\n"
        f"add rule inet {_NFT_TABLE} prerouting iifname \"awg0\" "
        f"meta mark set meta mark or {AWGS_B4_EXEMPT_BIT:#x} "
        f"ct mark set ct mark or {AWGS_B4_EXEMPT_BIT:#x}\n"
        f"add rule inet {_NFT_TABLE} prerouting {tun} "
        f"meta mark set meta mark or {AWGS_B4_EXEMPT_BIT:#x} "
        f"ct mark set ct mark or {AWGS_B4_EXEMPT_BIT:#x}\n"
        f"flush chain inet {_NFT_TABLE} output\n"
        f"delete chain inet {_NFT_TABLE} output\n"
        f"flush set inet {_NFT_TABLE} {_NFT_SET}\n"
        f"delete set inet {_NFT_TABLE} {_NFT_SET}\n"
        # v6-сет тоже сносим (blanket-форма — split выключен)
        f"flush set inet {_NFT_TABLE} {_NFT_SET_V6}\n"
        f"delete set inet {_NFT_TABLE} {_NFT_SET_V6}\n"
    )
    r = _run(["nft", "-f", "-"], input_text=batch, capture=True, timeout=15)
    if r.returncode != 0:
        _err(f"nft_apply_blanket: {getattr(r, 'stderr', '')}")
        return False
    return True


def routing_nft_block() -> str:
    """nft-строки awg_b4exempt для awg-routing.sh (идемпотентные
    grep||add; LB-форма awg-routing.sh — вызывается awg_cascade_lb).

    Сплит-форма (правила awg_b4direct/awg1+awgN/awg0-blanket/output
    AGH 53) при активном сплите, иначе — базовые blanket-строки
    awg0/awg1(+awgN). При LB off существующий скрипт каскада этот
    блок не использует (его генерит awg_cascade как раньше) — форма
    только для lb_routing_script_text.
    """
    b = f"{AWGS_B4_EXEMPT_BIT:#x}"
    tun_grep = _nft_ifaces("awg1")
    lines = [f"nft add table inet {_NFT_TABLE} 2>/dev/null",
             f"nft add chain inet {_NFT_TABLE} prerouting "
             "'{ type filter hook prerouting priority mangle - 10; "
             "policy accept; }' 2>/dev/null"]
    if is_active():
        lines += [
            f"nft add set inet {_NFT_TABLE} {_NFT_SET} '{{ type ipv4_addr; }}' 2>/dev/null",
            f"nft list table inet {_NFT_TABLE} 2>/dev/null | grep -q 'daddr @{_NFT_SET}' || {{",
            f"    nft add rule inet {_NFT_TABLE} prerouting {tun_grep} meta mark set meta mark or {b} ct mark set ct mark or {b}",
            f"    nft add rule inet {_NFT_TABLE} prerouting iifname 'awg0' ip daddr @{_NFT_SET} return",
            f"    nft add rule inet {_NFT_TABLE} prerouting iifname 'awg0' meta mark set meta mark or {b} ct mark set ct mark or {b}",
            "}",
            f"nft add chain inet {_NFT_TABLE} output "
            "'{ type filter hook output priority mangle - 10; "
            "policy accept; }' 2>/dev/null",
            f"nft list chain inet {_NFT_TABLE} output 2>/dev/null | grep -q 'sport 53' || {{",
            f"    nft add rule inet {_NFT_TABLE} output oifname 'awg0' udp sport 53 meta mark set meta mark or {b}",
            f"    nft add rule inet {_NFT_TABLE} output oifname 'awg0' tcp sport 53 meta mark set meta mark or {b}",
            "}",
        ]
    else:
        lines += [
            f"nft list table inet {_NFT_TABLE} 2>/dev/null | grep -q 'iifname \"awg0\"' || "
            f"nft add rule inet {_NFT_TABLE} prerouting iifname 'awg0' meta mark set meta mark or {b} ct mark set ct mark or {b}",
            f"nft list table inet {_NFT_TABLE} 2>/dev/null | grep -q 'iifname \"awg1\"' || "
            f"nft add rule inet {_NFT_TABLE} prerouting {tun_grep} meta mark set meta mark or {b} ct mark set ct mark or {b}",
        ]
    return "\n".join(lines) + "\n"


def nft_set_replace(ips: set) -> bool:
    """Атомарная замена элементов named-сета (flush+add одним батчем)."""
    if not ips:
        return False
    if not _nft_ensure_base():
        return False
    lines = [f"flush set inet {_NFT_TABLE} {_NFT_SET}"]
    sorted_ips = sorted(ips)
    CH = 500                                    # чанк-стейтменты в одном батче
    for i in range(0, len(sorted_ips), CH):
        chunk = ", ".join(sorted_ips[i:i + CH])
        lines.append(
            f"add element inet {_NFT_TABLE} {_NFT_SET} {{ {chunk} }}")
    r = _run(["nft", "-f", "-"], input_text="\n".join(lines) + "\n",
             capture=True, timeout=30)
    if r.returncode != 0:
        _err(f"nft_set_replace: {getattr(r, 'stderr', '')[:300]}")
        return False
    return True


def nft_set_size() -> int:
    r = _run(["nft", "list", "set", "inet", _NFT_TABLE, _NFT_SET],
             capture=True)
    if r.returncode != 0:
        return -1
    m = re.search(r"elements\s*\{", r.stdout or "")
    if not m:
        return 0
    body = (r.stdout or "")[m.end():]
    end = body.find("}")
    elems = [e for e in body[:end].split(",") if e.strip()]
    return len(elems)


# ── IPv6 nft-аналог (dual-stack split, 2026-10-11) ─────────────────────
# nft set awg_b4direct_v6 (type ipv6_addr) — mirror v6 ipset для ip6 daddr match.
# Без правила "iifname 'awg0' ip6 daddr @awg_b4direct_v6 return" v6-трафик
# от AWG-клиентов к YouTube уходил в каскад (реклама). Заполняется из AAAA-резолва.

def nft_set_replace_v6(ips6: set) -> bool:
    """Атомарная замена элементов v6 named-сета (flush+add одним батчем)."""
    if not ips6:
        # пусто → flush, чтобы не осталось устаревших v6-адресов
        r = _run(["nft", "flush", "set", "inet", _NFT_TABLE, _NFT_SET_V6],
                 capture=True, timeout=15)
        return r.returncode == 0
    if not _nft_ensure_base():
        return False
    lines = [f"flush set inet {_NFT_TABLE} {_NFT_SET_V6}"]
    sorted_ips = sorted(ips6)
    CH = 500
    for i in range(0, len(sorted_ips), CH):
        chunk = ", ".join(sorted_ips[i:i + CH])
        lines.append(
            f"add element inet {_NFT_TABLE} {_NFT_SET_V6} {{ {chunk} }}")
    r = _run(["nft", "-f", "-"], input_text="\n".join(lines) + "\n",
             capture=True, timeout=30)
    if r.returncode != 0:
        _err(f"nft_set_replace_v6: {getattr(r, 'stderr', '')[:300]}")
        return False
    return True


def nft_set_size_v6() -> int:
    r = _run(["nft", "list", "set", "inet", _NFT_TABLE, _NFT_SET_V6],
             capture=True)
    if r.returncode != 0:
        return -1
    m = re.search(r"elements\s*\{", r.stdout or "")
    if not m:
        return 0
    body = (r.stdout or "")[m.end():]
    end = body.find("}")
    elems = [e for e in body[:end].split(",") if e.strip()]
    return len(elems)


# ══════════════════════════════════════════════════════════════════════════════
#  КАСКАДНАЯ МАРКА (mangle PREROUTING — добавить исключение/вернуть как было)
# ══════════════════════════════════════════════════════════════════════════════

def _mark_spec(excl: bool) -> list:
    """argv mark-правила после 'iptables -t mangle -A PREROUTING'."""
    spec = ["-i", "awg0", "-m", "set", "!", "--match-set",
            AWGS_IPSET_NAME, "dst"]
    if excl:
        spec += ["-m", "set", "!", "--match-set", _IPSET, "dst"]
    spec += ["-j", "MARK", "--set-mark", hex(AWGS_CASCADE_FWMARK)]
    return spec


def cascade_mark_sync(excl: bool) -> bool:
    """Синхронизировать каскадное mark-правило с формой сплита.

    Add-first-then-delete: пока оба правила существуют, последний MARK
    выигрывает → у direct-dest пакетов остаётся 0x8200 → каскад
    (fail-safe), утечки «напрямую без b4» нет. Удаление легаси-вариантов —
    как в _awgs_cascade_apply_iptables (while-loop).

    LB-режим: каскадного mark-правила НЕТ (трафик идёт через диспетчер
    awg_lb) — исключение сплита живёт в ХУКЕ диспетчера; синхронизируем
    хук (lb_hook_sync, add-first-then-delete тех же двух форм).

    2026-10-11: добавлен v6 аналог (cascade_mark_sync_v6) — без него
    v6-трафик от awg0 к YouTube уходил в каскад (awg_lb6 ставит mark
    0x8200 без исключения awg_b4_direct_v6).
    """
    # v6 split: INSERT RETURN rule для awg_b4_direct_v6 BEFORE awg_lb6 jump
    cascade_mark_sync_v6(excl)

    # LB: исключение переезжает в хук диспетчера
    try:
        from .awg_state import awgs_state_load
        if awgs_state_load().get("lb_mode"):
            from . import awg_cascade_lb
            return awg_cascade_lb.lb_hook_sync(excl)
    except Exception:
        pass
    new = _mark_spec(excl)
    old = _mark_spec(not excl)
    # 1) убедиться что нужная форма есть
    chk = ["iptables", "-t", "mangle", "-C", "PREROUTING"] + new
    add = ["iptables", "-t", "mangle", "-A", "PREROUTING"] + new
    if _run(chk, capture=True).returncode != 0:
        _run(add, capture=True)
    # 2) удалить другую форму (и легаси-марку)
    for other in (old,
                  ["-i", "awg0", "-m", "set", "!", "--match-set",
                   AWGS_IPSET_NAME, "dst", "-j", "MARK",
                   "--set-mark", hex(AWGS_CASCADE_FWMARK & ~AWGS_B4_EXEMPT_BIT)]):
        while _run(["iptables", "-t", "mangle", "-D", "PREROUTING"] + other,
                   capture=True).returncode == 0:
            pass
    return True


def cascade_mark_sync_v6(excl: bool) -> bool:
    """v6 аналог cascade_mark_sync — ip6tables mangle PREROUTING.

    awg_cascade ставит ВСЕМУ v6 из awg0 mark 0x8200 (cascade) — без
    исключения для B4-split. Без этой функции v6-трафик к YouTube
    уходит в каскад даже при активном сплите.

    Решение: INSERT RETURN rule at position 1 — BEFORE awg_lb6 jump.
    RETURN из PREROUTING = stop chain → awg_lb6 не вызывается → mark
    не ставится → main route → ens3 → B4 DPI-bypass.

    При excl=False (split выключен): удалить RETURN-правило.
    """
    if excl:
        # INSERT RETURN для awg_b4_direct_v6 (идемпотентно)
        chk = ["ip6tables", "-t", "mangle", "-C", "PREROUTING",
               "-i", "awg0", "-m", "set", "--match-set", _IPSET_V6, "dst",
               "-j", "RETURN"]
        ins = ["ip6tables", "-t", "mangle", "-I", "PREROUTING", "1",
               "-i", "awg0", "-m", "set", "--match-set", _IPSET_V6, "dst",
               "-j", "RETURN"]
        if _run(chk, capture=True).returncode != 0:
            r = _run(ins, capture=True)
            if r.returncode == 0:
                _info(f"cascade_mark_sync_v6: INSERT RETURN awg_b4_direct_v6 "
                      f"at PREROUTING pos 1 (v6 split active)")
            else:
                _warn(f"cascade_mark_sync_v6: INSERT failed: "
                      f"{getattr(r, 'stderr', '')[:200]}")
    else:
        # DELETE RETURN для awg_b4_direct_v6
        while _run(["ip6tables", "-t", "mangle", "-D", "PREROUTING",
                    "-i", "awg0", "-m", "set", "--match-set", _IPSET_V6, "dst",
                    "-j", "RETURN"], capture=True).returncode == 0:
            pass
    return True


def routing_script_regen() -> bool:
    """Перегенерировать awg-routing.sh под текущее состояние сплита.

    Генератор awg_cascade сам спросит mark_rule_exclusion()/is_active()
    (хук B4-сплита) — здесь только подтягиваем параметры каскада из state.
    """
    try:
        from .awg_cascade import _awgs_cascade_create_routing_script
        from .awg_state import awgs_state_load
        from .awg_net_common import awg_v6_ula_from_subnet
        from .awg_constants import AWGS_DEFAULT_SUBNET
    except Exception as e:
        _warn(f"routing_script_regen: import fail {e}")
        return False
    st = awgs_state_load()
    subnet = st.get("cascade_subnet") or AWGS_DEFAULT_SUBNET
    v6 = awg_v6_ula_from_subnet(subnet) if st.get("allow_ipv6_tunnel") else ""
    _awgs_cascade_create_routing_script(subnet, subnet_v6=v6)
    return True


# ══════════════════════════════════════════════════════════════════════════════
#  DNS: DNAT udp/tcp 53 из awg0 → AGH (public-IP:53); v6-DNS → REJECT
# ══════════════════════════════════════════════════════════════════════════════

def _node_public_ip() -> Optional[str]:
    """Публичный IPv4 ноды (src маршрута наружу; AGH биндит именно его)."""
    r = _run(["ip", "-4", "route", "get", "1.1.1.1"], capture=True)
    m = re.search(r"src (\d{1,3}(?:\.\d{1,3}){3})", r.stdout or "")
    return m.group(1) if m else None


def _agh_dns_alive(pub_ip: str) -> bool:
    """AGH слушает pub:53 (udp)? — health перед DNAT (анти-блэкхол)."""
    r = _run(["bash", "-c",
              f"ss -lun | grep -q '{pub_ip}:53'"], capture=True)
    return r.returncode == 0


def dns_rules_apply() -> bool:
    """DNAT v4-DNS клиентов на AGH + INPUT-разрешение + v6-DNS REJECT.

    Локальная доставка не зависит от каскадной марки: DNAT в nat
    PREROUTING подменяет dst на public-IP, а local-таблица (ip rule pref 0)
    рассматривается РАНЬШЕ fwmark-правил → пакет уходит в INPUT к AGH.
    v6-DNS режем в FORWARD: клиент откатывается на v4 → DNAT → AGH.
    """
    pub = _node_public_ip()
    if not pub:
        _warn("dns_rules_apply: не определил публичный IP ноды")
        return False
    if not _agh_dns_alive(pub):
        _warn(f"dns_rules_apply: AGH не слушает {pub}:53 — DNAT не ставлю")
        return False
    c = _RULE_COMMENT
    rules = [
        # nat: перехват любого v4-DNS из туннеля (анти-DNS-leak)
        f"iptables -t nat -C PREROUTING -i awg0 -p udp --dport 53 -m comment --comment {c} -j DNAT --to-destination {pub}:53 2>/dev/null || "
        f"iptables -t nat -A PREROUTING -i awg0 -p udp --dport 53 -m comment --comment {c} -j DNAT --to-destination {pub}:53",
        f"iptables -t nat -C PREROUTING -i awg0 -p tcp --dport 53 -m comment --comment {c} -j DNAT --to-destination {pub}:53 2>/dev/null || "
        f"iptables -t nat -A PREROUTING -i awg0 -p tcp --dport 53 -m comment --comment {c} -j DNAT --to-destination {pub}:53",
        # filter INPUT: разрешить DNAT'нутый DNS ДО ufw-цепочек
        f"iptables -C INPUT -i awg0 -p udp --dport 53 -m comment --comment {c} -j ACCEPT 2>/dev/null || "
        f"iptables -I INPUT 1 -i awg0 -p udp --dport 53 -m comment --comment {c} -j ACCEPT",
        f"iptables -C INPUT -i awg0 -p tcp --dport 53 -m comment --comment {c} -j ACCEPT 2>/dev/null || "
        f"iptables -I INPUT 1 -i awg0 -p tcp --dport 53 -m comment --comment {c} -j ACCEPT",
        # v6: plain-DNS из туннеля → REJECT (fallback на v4 → AGH);
        # без этого AAAA-фильтр обходится через v6-резолвер → реклама вернётся
        f"ip6tables -C FORWARD -i awg0 -p udp --dport 53 -m comment --comment {c} -j REJECT 2>/dev/null || "
        f"ip6tables -I FORWARD 1 -i awg0 -p udp --dport 53 -m comment --comment {c} -j REJECT",
        f"ip6tables -C FORWARD -i awg0 -p tcp --dport 53 -m comment --comment {c} -j REJECT 2>/dev/null || "
        f"ip6tables -I FORWARD 1 -i awg0 -p tcp --dport 53 -m comment --comment {c} -j REJECT",
    ]
    ok = True
    for rule in rules:
        if _bash(rule).returncode != 0:
            ok = False
            _err(f"dns rule failed: {rule[:80]}")
    return ok


def dns_rules_remove() -> None:
    c = _RULE_COMMENT
    _bash(
        # DNAT-варианты под любым pub-IP: -S → grep наш коммент → -A мутируем в -D
        f"while iptables -t nat -S PREROUTING 2>/dev/null | grep -F -- '--comment {c}' | grep -F DNAT | head -1 | sed 's/^-A /iptables -t nat -D /' | bash 2>/dev/null; do :; done; "
        f"while iptables -S INPUT 2>/dev/null | grep -F -- '--comment {c}' | head -1 | sed 's/^-A /iptables -D /' | bash 2>/dev/null; do :; done; "
        f"while ip6tables -S FORWARD 2>/dev/null | grep -F -- '--comment {c}' | head -1 | sed 's/^-A /ip6tables -D /' | bash 2>/dev/null; do :; done; "
        f"true")


def dns_rules_present() -> bool:
    r = _run(["bash", "-c",
              f"iptables -t nat -S PREROUTING | grep -q '{_RULE_COMMENT}'"],
             capture=True)
    return r.returncode == 0


# ══════════════════════════════════════════════════════════════════════════════
#  AAAA-ФИЛЬТР (user_rules AGH — yaml-хирургия с бэкапом и верификацией)
# ══════════════════════════════════════════════════════════════════════════════

# Наше AAAA-правило в user_rules — опознаём по шаблону ($dnstype=AAAA
# достаточно специфичен; AGH сам перезаписывает yaml и СРЕЗАЕТ комментарии,
# так что маркеры-блоки не живут — см. кейс 05.10: дубли 174→348).
_AAAA_ITEM_RE = re.compile(
    r"^\s*-\s*['\"]\|\|[^'\"]+\^\$dnstype=AAAA['\"]\s*$")


def _user_rules_section(text: str):
    """Секция user_rules: (indent, start, end_excl, lines, had_inline_empty).

    Учитывает оба_layout'а (топ-уровень и вложенный в filtering:) и стиль
    AGH (элементы на уровне ключа или глубже). None — секции нет."""
    lines = text.splitlines(keepends=True)
    for i, ln in enumerate(lines):
        m = re.match(r"^([ \t]*)user_rules:[ \t]*(\[\])?[ \t]*\r?\n?$", ln)
        if not m:
            continue
        indent = m.group(1)
        j = i + 1
        while j < len(lines):
            l2 = lines[j]
            s2 = l2.strip()
            if not s2 or s2.startswith("#"):
                break                      # пустая/комментарий — конец секции
            cur_ind = len(l2) - len(l2.lstrip())
            if cur_ind > len(indent) or (cur_ind == len(indent)
                                         and s2.startswith("-")):
                j += 1
                continue
            break
        return indent, i, j, lines, bool(m.group(2))
    return None


def aaaa_rules_write(domains: list) -> bool:
    """||domain^$dnstype=AAAA для split-доменов в user_rules AGH.

    Бессмаркерная пересборка секции: строки с $dnstype=AAAA считаем НАШИМИ
    (заменяем целиком), остальные — чужими (сохраняем как есть, они выше —
    приоритетнее, AdGuard оценивает top-down). Идемпотентно: без изменений
    рестарта нет. ⚠ AGH при рестарте сам перезаписывает yaml (срезает
    комментарии и сортирует список) — поэтому НЕ полагаемся на маркеры.
    Бэкап + верификация сервиса + откат при падении (DNS ноды важнее).
    """
    if not _AGH_YAML.exists():
        _warn("aaaa_rules_write: AGH yaml не найден")
        return False
    try:
        text = _AGH_YAML.read_text()
    except Exception as e:
        _warn(f"aaaa_rules_write: {e}")
        return False

    sec = _user_rules_section(text)
    if sec is None:
        _warn("aaaa_rules_write: 'user_rules:' не найден в yaml")
        return False
    indent, i, j, lines, _inline = sec
    item_indent = indent + "  "

    items = [ln.rstrip("\n") for ln in lines[i + 1:j]]
    foreign = [it for it in items if not _AAAA_ITEM_RE.match(it)]
    ours_new = [f"{item_indent}- '||{d}^$dnstype=AAAA'" for d in domains]
    ours_new_dedup = list(dict.fromkeys(ours_new))
    existing_ours = [it for it in items if _AAAA_ITEM_RE.match(it)]

    # без изменений (множество совпадает, чужие на месте) — рестарт не нужен
    if (set(existing_ours) == set(ours_new_dedup)
            and len(existing_ours) == len(ours_new_dedup)
            and [it for it in items if it in foreign] == foreign):
        return True

    try:
        if not _AGH_BACKUP.exists():
            _AGH_BACKUP.write_text(text)
    except Exception:
        pass

    new_section = [f"{indent}user_rules:"] + \
        [it for it in foreign] + ours_new_dedup
    new_lines = lines[:i] + [s + "\n" for s in new_section] + lines[j:]
    new_text = "".join(new_lines)

    try:
        _AGH_YAML.write_text(new_text)
    except Exception as e:
        _warn(f"aaaa_rules_write: write fail {e}")
        return False

    # рестарт + верификация (упал → откат)
    _run(["systemctl", "restart", _AGH_SERVICE], capture=True, timeout=30)
    time.sleep(2)
    r = _run(["systemctl", "is-active", _AGH_SERVICE], capture=True)
    if (r.stdout or "").strip() != "active":
        _err("aaaa_rules_write: AGH не поднялся — ОТКАТ бэкапа")
        try:
            if _AGH_BACKUP.exists():
                _AGH_YAML.write_text(_AGH_BACKUP.read_text())
            _run(["systemctl", "restart", _AGH_SERVICE], capture=True)
        except Exception:
            pass
        return False
    _info(f"AAAA-фильтр: {len(ours_new_dedup)} доменов в user_rules AGH "
          f"(чужих правил сохранено: {len(foreign)})")
    return True


def aaaa_rules_remove() -> None:
    """Убрать ВСЕ наши $dnstype=AAAA-правила (чужие — остаются)."""
    if not _AGH_YAML.exists():
        return
    try:
        text = _AGH_YAML.read_text()
    except Exception:
        return
    sec = _user_rules_section(text)
    if sec is None:
        return
    indent, i, j, lines, _inline = sec
    items = [ln.rstrip("\n") for ln in lines[i + 1:j]]
    foreign = [it for it in items if not _AAAA_ITEM_RE.match(it)]
    if len(foreign) == len(items):
        return                           # наших строк и так нет
    new_section = [f"{indent}user_rules:"] + foreign
    new_text = "".join(lines[:i] + [s + "\n" for s in new_section] + lines[j:])
    try:
        _AGH_YAML.write_text(new_text)
        _run(["systemctl", "restart", _AGH_SERVICE], capture=True)
        time.sleep(2)
        r = _run(["systemctl", "is-active", _AGH_SERVICE], capture=True)
        if (r.stdout or "").strip() != "active" and _AGH_BACKUP.exists():
            _AGH_YAML.write_text(_AGH_BACKUP.read_text())
            _run(["systemctl", "restart", _AGH_SERVICE], capture=True)
    except Exception as e:
        _warn(f"aaaa_rules_remove: {e}")


def aaaa_rules_count() -> int:
    if not _AGH_YAML.exists():
        return -1
    try:
        return len(re.findall(r"\|\|[a-z0-9.\-]+\^\$dnstype=AAAA",
                              _AGH_YAML.read_text()))
    except Exception:
        return -1


# ══════════════════════════════════════════════════════════════════════════════
#  REFRESH TICK (минутный тик таймера: резолв → nft → ipset → self-heal)
# ══════════════════════════════════════════════════════════════════════════════

def refresh_tick(verbose: bool = False) -> dict:
    """Один цикл актуализации сплита. Идемпотентен, self-healing."""
    st = state_load()
    out = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "skipped": None}
    if not st.get("enabled"):
        out["skipped"] = "disabled"
        return out

    # 0. self-heal: nft-сплит-форма + v6 cascade mark (другие пути могут
    #    вернуть blanket или пересоздать ip6tables без v6-exclusion)
    nft_ok = nft_apply_split()
    cascade_mark_sync_v6(excl=True)   # v6 RETURN rule для awg_b4_direct_v6

    # 1. b4 жив? (без b4 direct-плечо беззащитно перед ТСПУ — только warn)
    b4_active = (_run(["systemctl", "is-active", "b4"],
                      capture=True).stdout or "").strip() == "active"
    if not b4_active:
        _warn("refresh: сервис b4 не активен — direct-плечо без DPI-bypass!")

    # 2. DNS self-heal: правила должны соответствовать политике и живости AGH
    if st.get("dns_redirect"):
        pub = _node_public_ip()
        if pub and _agh_dns_alive(pub):
            if not dns_rules_present():
                dns_rules_apply()
        else:
            if dns_rules_present():
                _warn("refresh: AGH не слушает :53 — снимаю DNS-редирект "
                      "(DNS клиентов уйдёт в каскад — деградация, не блэкхол)")
                dns_rules_remove()

    # 3. AAAA-синхронизация при изменении списка доменов (рестарт AGH —
    #    только по факту изменения, не каждый тик; список, не hash() —
    #    питоний hash() нестабилен между процессами)
    domains = collect_domains(st)
    if st.get("aaaa_filter") and domains:
        if st.get("aaaa_domains") != domains:
            if aaaa_rules_write(domains):
                st["aaaa_domains"] = domains

    # 4. домены → IP
    out["domains"] = len(domains)
    if not domains:
        out["skipped"] = "no-domains"
        _warn("refresh: домены не выбраны — ipset не трогаю")
        st["last_stats"] = out
        state_save(st)
        return out
    res = resolve_domains(domains)
    ips, ips6, stats = res["ips"], res["ips_v6"], res["stats"]
    out.update(stats)
    if not ips and not ips6:
        # guard пустого результата: старый набор живее (mieru-паттерн)
        out["skipped"] = "empty-resolve"
        _warn("refresh: резолв дал 0 IP (v4+v6) — ipset не трогаю (guard)")
        st["last_stats"] = out
        state_save(st)
        return out

    # 4. nft-сет ПЕРВЫМ (каскад-консистентное окно), затем ipset-swap.
    # v4 и v6 атомарно; guard от пустого ips — не трогаем старый набор
    # (мягкая деградация в каскад при сбое резолва одного из стеков).
    nft_set_ok = nft_set_replace(ips) if ips else True
    ipset_ok   = ipset_apply(ips)     if ips else True
    nft_set_v6_ok = nft_set_replace_v6(ips6)   # flush even if empty
    ipset_v6_ok   = ipset_apply_v6(ips6) if ips6 else True
    out["applied"]    = int(nft_set_ok and ipset_ok)
    out["applied_v6"] = int(nft_set_v6_ok and ipset_v6_ok)
    out["nft_ok"]        = nft_set_ok
    out["ipset_ok"]      = ipset_ok
    out["nft_v6_ok"]     = nft_set_v6_ok
    out["ipset_v6_ok"]   = ipset_v6_ok
    out["nft_form_ok"]   = nft_ok
    out["ips_v6_count"]  = len(ips6)

    if verbose:
        print(f"  сплит: v4={len(ips)} v6={len(ips6)} IP ← {len(domains)} доменов "
              f"(sys fails {stats['sys_failed']}, qlog +{stats['qlog_ips']} v4 / "
              f"+{stats.get('qlog_ips_v6', 0)} v6)")
    st["last_stats"] = out
    state_save(st)
    _info(f"tick: v4={len(ips)} v6={len(ips6)} / {len(domains)} доменов "
          f"(qlog v4 +{stats['qlog_ips']}, v6 +{stats.get('qlog_ips_v6', 0)}, "
          f"applied v4={out['applied']} v6={out['applied_v6']})")
    return out


def refresh_tick_cli() -> None:
    refresh_tick(verbose=False)


# ══════════════════════════════════════════════════════════════════════════════
#  SYSTEMD-TIMER (паттерн awgs_cascade_failover_setup)
# ══════════════════════════════════════════════════════════════════════════════

def timer_install(refresh_sec: int = 60) -> bool:
    if refresh_sec not in _REFRESH_INTERVALS:
        refresh_sec = 60
    try:
        import importlib.util
        spec = importlib.util.find_spec("chimera")
        installer = (str(Path(list(spec.submodule_search_locations)[0]).parent)
                     if spec and spec.submodule_search_locations
                     else "/opt/chimera")
    except Exception:
        installer = "/opt/chimera"

    wrapper = (
        "#!/bin/bash\n"
        "# AWG B4-split refresh — резолв split-доменов → ipset/nft.\n"
        "mkdir -p /root/awg\n"
        f"export PYTHONPATH=\"{installer}:$PYTHONPATH\"\n"
        f"/usr/bin/python3 -c \"\n"
        f"import sys\n"
        f"sys.path.insert(0, '{installer}')\n"
        f"from chimera.modules.awg_b4_split import refresh_tick_cli\n"
        f"refresh_tick_cli()\n"
        f"\" >> /root/awg/awg_b4_split.log 2>&1\n"
    )
    _TIMER_SCRIPT.write_text(wrapper)
    _TIMER_SCRIPT.chmod(0o755)

    Path(_TIMER_SVC).write_text(
        "[Unit]\n"
        "Description=AWG B4-split refresh (resolve split domains)\n"
        "After=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={_TIMER_SCRIPT}\n"
    )
    Path(_TIMER_UNIT).write_text(
        "[Unit]\n"
        "Description=AWG B4-split refresh timer\n"
        "\n"
        "[Timer]\n"
        "OnBootSec=25s\n"
        f"OnUnitActiveSec={refresh_sec}s\n"
        "AccuracySec=5s\n"
        "Persistent=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    _run(["systemctl", "daemon-reload"])
    _run(["systemctl", "enable", "--now", _TIMER_NAME], capture=True)
    r = _run(["systemctl", "is-active", _TIMER_NAME], capture=True)
    return (r.stdout or "").strip() == "active"


def timer_remove() -> None:
    for unit in (_TIMER_NAME, "awg-b4-split-refresh.service"):
        _run(["systemctl", "stop", unit], capture=True)
        _run(["systemctl", "disable", unit], capture=True)
    Path(_TIMER_UNIT).unlink(missing_ok=True)
    Path(_TIMER_SVC).unlink(missing_ok=True)
    _TIMER_SCRIPT.unlink(missing_ok=True)
    _run(["systemctl", "daemon-reload"])


def timer_active() -> bool:
    r = _run(["systemctl", "is-active", _TIMER_NAME], capture=True)
    return (r.stdout or "").strip() == "active"


# ══════════════════════════════════════════════════════════════════════════════
#  APPLY / DEACTIVATE
# ══════════════════════════════════════════════════════════════════════════════

def apply_all(verbose: bool = True) -> bool:
    """Включить сплит целиком (idempotent, self-healing на каждом тике)."""
    st = state_load()
    if not st.get("set_ids") and not st.get("extra_domains"):
        if verbose:
            print("  [!] не выбрано ни одного сета/домена — нечего сплитить")
        return False
    if not ipset_ensure():
        _err("apply: ipset не доступен")
        return False
    if not ipset_ensure_v6():
        _warn("apply: v6 ipset не поднялся — v6 split неактивен (только v4)")
    ok = True
    if not nft_apply_split():
        ok = False
    ipset_restore_snapshot()
    ipset_restore_snapshot_v6()
    cascade_mark_sync(excl=True)
    if st.get("dns_redirect"):
        if not dns_rules_apply():
            _warn("apply: DNS-редирект не встал (AGH жив?) — тик донастроит")
    else:
        dns_rules_remove()
    domains = collect_domains(st)
    if st.get("aaaa_filter"):
        if domains and not aaaa_rules_write(domains):
            _warn("apply: AAAA-фильтр не записан")
        if domains:
            st["aaaa_domains"] = domains   # анти-двойная запись в тике
    else:
        aaaa_rules_remove()
    if not timer_install(st.get("refresh_sec", 60)):
        _warn("apply: таймер не поднялся")
    routing_script_regen()
    tick = refresh_tick(verbose=verbose)
    if tick.get("skipped") in ("empty-resolve", "no-domains") and verbose:
        print("  [!] первый тик пуст — таймер догонит (guard активен)")
    if not st.get("installed_at"):
        st["installed_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    st["enabled"] = True
    state_save(st)
    _info("apply_all: сплит включён (dual-stack v4+v6)")
    return ok


def deactivate(verbose: bool = True) -> None:
    """Выключить сплит и вернуть каскад в blanket-форму (полный cleanup).

    Порядок важен:
      1. enabled=False ДО регена — иначе routing_script_regen()/генератор
         каскада увидят «включён» и запишут split-форму в boot-скрипт;
      2. mark-правило без исключения ДО ipset_destroy — иначе iptables
         держит reference и сет не сносится.
    2026-10-11: v6-снапшот и v6-nft-set (nft_apply_blanket сносит) тоже чистим.
    2026-10-11 (fix LB residue): в LB-режиме cascade_mark_sync делегирует
      в lb_hook_sync, который использует lb_hook_argv с _split_excl() —
      но при выключении сплита _split_excl() уже возвращает '' (state
      enabled=False). Однако legacy правило с 'awg_b4_direct' могло
      остаться от прошлой активации и не удалиться (lb_hook_sync сравнивает
      формы по текущему _split_excl, а не по фактически висящим правилам).
      Жёстко вычищаем ВСЕ PREROUTING правила с awg_b4_direct перед destroy.
    """
    timer_remove()
    dns_rules_remove()
    aaaa_rules_remove()
    st = state_load()
    st["enabled"] = False
    st["last_stats"] = {}
    state_save(st)
    nft_apply_blanket()           # сносит и v4, и v6 nft-set + цепочку output
    cascade_mark_sync(excl=False)
    _purge_legacy_split_prerouting_rules()   # LB-residue fix
    ipset_destroy()               # сносит и v4, и v6 ipset (теперь без ref)
    _SNAPSHOT.unlink(missing_ok=True)
    _SNAPSHOT_V6.unlink(missing_ok=True)
    routing_script_regen()
    _info("deactivate: сплит выключен, каскад в blanket-форме (v4+v6 cleanup)")
    if verbose:
        print("  [OK] сплит снят: blanket-exempt + mark без исключения")


def _purge_legacy_split_prerouting_rules() -> None:
    """Жёстко удалить ВСЕ iptables/ip6tables mangle PREROUTING правила,
    ссылающиеся на awg_b4_direct / awg_b4_direct_v6.

    LB-residue fix (2026-10-11): cascade_mark_sync→lb_hook_sync не всегда
    вычищает старую split-форму хука, если _split_excl() уже пустой —
    сравнение форм идёт по текущему state, а не по фактически висящим
    правилам. Без этой очистки ipset_destroy падает (iptables держит
    reference на awg_b4_direct → set cannot be destroyed).

   Loop-delete по -S | grep | sed -D: удаляет все совпадения, пока есть.
    Безопасно: правило '-i awg0 -j awg_lb' без awg_b4_direct НЕ трогает.
    """
    for ipt in ("iptables", "ip6tables"):
        # получить все -A PREROUTING правила с awg_b4_direct
        r = _run([ipt, "-t", "mangle", "-S", "PREROUTING"], capture=True, timeout=10)
        if r.returncode != 0:
            continue
        for line in (r.stdout or "").splitlines():
            line = line.strip()
            if not line.startswith("-A ") or "awg_b4_direct" not in line:
                continue
            # -A PREROUTING ... → -D PREROUTING ...
            del_argv = [ipt, "-t", "mangle"] + line.replace("-A ", "-D ", 1).split()
            # loop-delete (правило могло дублироваться)
            while _run(del_argv, capture=True, timeout=5).returncode == 0:
                pass


# ══════════════════════════════════════════════════════════════════════════════
#  СТАТУС
# ══════════════════════════════════════════════════════════════════════════════

def status_info() -> dict:
    st = state_load()
    sets = detect_sets()
    sel = {s for s in st.get("set_ids") or []}
    domains = collect_domains(st)
    b4_active = (_run(["systemctl", "is-active", "b4"],
                      capture=True).stdout or "").strip() == "active"
    return {
        "enabled": st.get("enabled", False),
        "sets_total": len(sets),
        "sets_selected": len(sel),
        "sets": [s for s in sets if s["id"] in sel],
        "domains": len(domains),
        "extra_domains": len(st.get("extra_domains") or []),
        "ipset": ipset_size(),
        "nft_set": nft_set_size(),
        "b4_active": b4_active,
        "b4_installed": Path("/usr/local/bin/b4").exists(),
        "dns_redirect": st.get("dns_redirect", True),
        "dns_rules": dns_rules_present(),
        "aaaa_filter": st.get("aaaa_filter", True),
        "aaaa_rules": aaaa_rules_count(),
        "refresh_sec": st.get("refresh_sec", 60),
        "timer": timer_active(),
        "last_stats": st.get("last_stats") or {},
        "mark_excl": bool(mark_rule_exclusion()),
    }


# ══════════════════════════════════════════════════════════════════════════════
#  TUI-МЕНЮ
# ══════════════════════════════════════════════════════════════════════════════

def _core():
    import importlib
    return importlib.import_module("chimera._core")


def do_manage_awg_b4_split() -> None:
    """TUI: B4-сплит для AWG-каскада (Главное меню → 14 → 3 → 6)."""
    core = _core()
    _box_top, _box_row, _box_bottom = core._box_top, core._box_row, core._box_bottom
    _box_item, _box_desc, _box_sep = core._box_item, core._box_desc, core._box_sep
    _box_warn = core._box_warn
    GREEN, RED, YELLOW, CYAN, DIM, NC = (core.GREEN, core.RED, core.YELLOW,
                                         core.CYAN, core.DIM, core.NC)

    while True:
        import os
        os.system("clear")
        print()
        s = status_info()
        _box_top("B4-СPLИТ КАСКАДА: домены напрямую с каскадные ноды")
        _box_row()
        en = (f"{GREEN}ВКЛЮЧЁН{NC}" if s["enabled"] else f"{RED}выключен{NC}")
        _box_row(f"  Состояние:    {en}")
        _box_row(f"  Сетов b4:     {s['sets_selected']} выбрано из "
                 f"{s['sets_total']} (доменов: {s['domains']}"
                 + (f" + {s['extra_domains']} ручных" if s["extra_domains"] else "")
                 + ")")
        ip_col = GREEN if s["ipset"] > 0 else (DIM if not s["enabled"] else RED)
        _box_row(f"  ipset/nft:    {ip_col}{s['ipset']}{NC} IP / "
                 f"{ip_col}{s['nft_set']}{NC} в nft-сете")
        b4_col = GREEN if s["b4_active"] else RED
        _box_row(f"  b4:           {b4_col}{'active' if s['b4_active'] else 'не активен'}{NC}"
                 + ("" if s["b4_installed"] else f" {RED}(не установлен!){NC}"))
        dns = f"{GREEN}on{NC}" if s["dns_redirect"] else f"{DIM}off{NC}"
        live = f"{GREEN}✓{NC}" if s["dns_rules"] else f"{RED}✗{NC}"
        _box_row(f"  DNS→AGH:      {dns} (правила: {live})")
        aaaa = f"{GREEN}on{NC}" if s["aaaa_filter"] else f"{DIM}off{NC}"
        _box_row(f"  AAAA-фильтр:  {aaaa} ({s['aaaa_rules']} правил в AGH)")
        tmr = f"{GREEN}active{NC}" if s["timer"] else f"{RED}off{NC}"
        _box_row(f"  Таймер:       {tmr} (каждые {s['refresh_sec']}с)")
        if s["last_stats"]:
            _box_row(f"  Последний тик: {DIM}{s['last_stats'].get('ts', '?')}"
                     f" — {s['last_stats'].get('ips', '?')} IP"
                     f"{', skip: ' + str(s['last_stats'].get('skipped')) if s['last_stats'].get('skipped') else ''}{NC}")
        if not s["b4_installed"]:
            _box_row()
            _box_warn("b4 не установлен! Сплит без b4 = домены напрямую без "
                      "DPI-bypass (ТСПУ). Установите: Главное меню → 3 → Y → B")
        if s["enabled"] and s["ipset"] == 0:
            _box_row()
            _box_warn("ipset пуст! (первый тик? резолв лёг?) — все домены "
                      "идут каскадом, ждите тика или [8]")
        _box_row()
        _box_row(f"  {DIM}Схема: домены сетов → b4 напрямую (RU-IP), "
                 f"остальное → каскад на exit{NC}")
        _box_row(f"  {DIM}Цель: YouTube и др. с RU-IP (без рекламы){NC}")
        _box_row()
        _box_item("1", "Включить/выключить сплит")
        _box_item("2", "Выбрать сеты b4")
        _box_desc("Какие сеты идут напрямую (домены сетов → ipset).")
        _box_item("3", "Дополнительные домены (поверх сетов)")
        _box_item("4", "DNS→AGH: редирект DNS клиентов на AGH ноды")
        _box_desc("DNAT udp/tcp 53 из awg0 на AGH (dnscrypt DoH) — резолв "
                  "«глазами каскадные ноды», анти-DNS-leak.")
        _box_item("5", "AAAA-фильтр: ||domain^$dnstype=AAAA в AGH")
        _box_desc("Без него браузер уйдёт по v6 → каскад → реклама вернётся.")
        _box_item("6", "Интервал рефреша (30/60/300/900/3600 сек)")
        _box_item("7", "Полный статус (живые правила/сет/сет-лист)")
        _box_item("8", "Рефреш сейчас (ручной тик)")
        _box_item("9", f"{RED}Снять всё и выключить{NC}")
        _box_row()
        _box_item("0", "Назад")
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            return
        if ch in ("q", "0", ""):
            return

        elif ch == "1":
            st = state_load()
            if st.get("enabled"):
                print("\n  Выключаю сплит (возврат к blanket-форме)...")
                deactivate()
            else:
                # валидация контекста
                try:
                    from .awg_state import awgs_state_load
                    role = awgs_state_load().get("cascade_role", "")
                except Exception:
                    role = ""
                if role != "entry":
                    print(f"\n  {RED}[!]{NC} Каскад не настроен как entry "
                          f"(role='{role or '—'}'). Сплит имеет смысл только "
                          f"на RU-entry с каскадом.")
                    input(f"\n{core.BLUE}Enter…{NC}")
                    continue
                if not st.get("set_ids") and not st.get("extra_domains"):
                    sets = detect_sets()
                    preselect = [s["id"] for s in sets
                                 if s["enabled"] and s["domain_count"] > 0
                                 and not s["name"].startswith("watchdog")]
                    if preselect:
                        print(f"\n  Сеты не выбраны — предвыбираю "
                              f"{len(preselect)} шт. с доменами "
                              f"(без watchdog-*).")
                        try:
                            ok = input("  Согласны? [Y/n]: ").strip().lower()
                        except EOFError:
                            ok = "y"
                        if ok in ("", "y", "yes", "д", "да"):
                            st["set_ids"] = preselect
                            state_save(st)
                print("\n  Включаю сплит...")
                apply_all()
            input(f"\n{core.BLUE}Enter…{NC}")

        elif ch == "2":
            _menu_sets()
            input(f"\n{core.BLUE}Enter…{NC}")

        elif ch == "3":
            _menu_extra_domains()
            input(f"\n{core.BLUE}Enter…{NC}")

        elif ch == "4":
            st = state_load()
            st["dns_redirect"] = not st.get("dns_redirect", True)
            state_save(st)
            if st.get("enabled"):
                if st["dns_redirect"]:
                    dns_rules_apply()
                else:
                    dns_rules_remove()
            print(f"  DNS→AGH: {'включён' if st['dns_redirect'] else 'выключен'}")

        elif ch == "5":
            st = state_load()
            st["aaaa_filter"] = not st.get("aaaa_filter", True)
            state_save(st)
            if st.get("enabled"):
                if st["aaaa_filter"]:
                    domains = collect_domains(st)
                    if domains:
                        aaaa_rules_write(domains)
                else:
                    aaaa_rules_remove()
            print(f"  AAAA-фильтр: {'включён' if st['aaaa_filter'] else 'выключен'}")

        elif ch == "6":
            st = state_load()
            print()
            for i, sec in enumerate(_REFRESH_INTERVALS, 1):
                mark = " ←" if sec == st.get("refresh_sec") else ""
                print(f"  {i}. {sec}с{mark}")
            try:
                v = input(f"\n{CYAN}Выбор:{NC} ").strip()
                idx = int(v) - 1
                if 0 <= idx < len(_REFRESH_INTERVALS):
                    st["refresh_sec"] = _REFRESH_INTERVALS[idx]
                    state_save(st)
                    if st.get("enabled"):
                        timer_install(st["refresh_sec"])
            except (ValueError, KeyboardInterrupt):
                pass

        elif ch == "7":
            _menu_full_status()
            input(f"\n{core.BLUE}Enter…{NC}")

        elif ch == "8":
            print("\n  Рефреш...")
            r = refresh_tick(verbose=True)
            if r.get("skipped"):
                print(f"  [!] пропуск: {r['skipped']}")
            input(f"\n{core.BLUE}Enter…{NC}")

        elif ch == "9":
            try:
                ok = input("\n  Точно снять всё? [y/N]: ").strip().lower()
            except EOFError:
                ok = ""
            if ok in ("y", "yes", "д", "да"):
                deactivate()
                input(f"\n{core.BLUE}Enter…{NC}")


def _menu_sets() -> None:
    """Чекбоксы сетов b4 (выбранные И enabled в b4 участвуют)."""
    core = _core()
    _box_top, _box_row, _box_bottom = (
        core._box_top, core._box_row, core._box_bottom)
    CYAN, GREEN, DIM, NC, YELLOW, RED = (core.CYAN, core.GREEN, core.DIM,
                                         core.NC, core.YELLOW, core.RED)
    while True:
        import os
        os.system("clear")
        print()
        sets = detect_sets()
        st = state_load()
        sel = set(st.get("set_ids") or [])
        # Рамочный экран-чеклист (раньше — плоские print-строки)
        _box_top("СЕТЫ B4 • ВЫБОР ДЛЯ СПЛИТА")
        _box_row()
        _box_row(f"  {DIM}Участвуют: выбранные здесь И включённые в b4.{NC}")
        _box_row(f"  {DIM}«0 доменов» — стратегия без своего списка (для сплита бесполезна).{NC}")
        _box_row()
        for i, s in enumerate(sets, 1):
            mark = f"{GREEN}[x]{NC}" if s["id"] in sel else "[ ]"
            en = f"{GREEN}●{NC}" if s["enabled"] else f"{RED}○{NC}"
            dc = s["domain_count"]
            dc_s = (f"{GREEN}{dc}{NC} дом." if dc else f"{DIM}0 дом.{NC}")
            _box_row(f"  [{i}] {mark} {en} {s['name']}  {dc_s}")
        _box_row()
        _box_row(f"  {DIM}номер/диапазон (1,3-5) = toggle, a = все, n = ничего,{NC}")
        _box_row(f"  {DIM}s = сохранить и выйти, q = выход без сохранения{NC}")
        _box_bottom()
        v = core._box_ask("Выбор").lower()
        if v in ("q", ""):
            return
        if v == "s":
            state_save(st)
            # сразу пересинхронизировать, если включён
            if st.get("enabled"):
                domains = collect_domains(st)
                if st.get("aaaa_filter") and domains:
                    aaaa_rules_write(domains)
                    st["aaaa_domains"] = domains
                    state_save(st)
                refresh_tick()
            return
        if v == "a":
            st["set_ids"] = [s["id"] for s in sets if s["enabled"]]
            continue
        if v == "n":
            st["set_ids"] = []
            continue
        # парс "1,3-5"
        idxs = set()
        try:
            for part in v.split(","):
                part = part.strip()
                if "-" in part:
                    a, b = part.split("-")
                    idxs.update(range(int(a), int(b) + 1))
                else:
                    idxs.add(int(part))
        except ValueError:
            continue
        cur = set(st.get("set_ids") or [])
        for i in idxs:
            if 1 <= i <= len(sets):
                sid = sets[i - 1]["id"]
                if sid in cur:
                    cur.discard(sid)
                else:
                    cur.add(sid)
        st["set_ids"] = sorted(cur)


def _menu_extra_domains() -> None:
    core = _core()
    _box_top, _box_row, _box_bottom = (
        core._box_top, core._box_row, core._box_bottom)
    DIM, NC = core.DIM, core.NC
    while True:
        import os
        os.system("clear")
        print()
        st = state_load()
        # Рамочный экран доменов (раньше — плоские print-строки)
        _box_top("ДОПОЛНИТЕЛЬНЫЕ ДОМЕНА (ПОВЕРХ СЕТОВ B4)")
        _box_row()
        doms = st.get("extra_domains") or []
        if doms:
            for d in doms:
                _box_row(f"    - {d}")
        else:
            _box_row(f"  {DIM}(пусто){NC}")
        _box_row()
        _box_row(f"  {DIM}домен = добавить, 'del <домен>' = убрать, q = выход{NC}")
        _box_bottom()
        v = core._box_ask("Ввод")
        if v in ("q", ""):
            return
        if v.lower().startswith("del "):
            tgt = v[4:].strip().lower()
            st["extra_domains"] = [d for d in doms
                                   if d.strip().lower() != tgt]
        else:
            d = _normalize_domain(v)
            if not d:
                core.warn("не похоже на домен")
                continue
            if d not in doms:
                doms.append(d)
                st["extra_domains"] = sorted(set(doms))
        state_save(st)


def _menu_full_status() -> None:
    core = _core()
    _box_top, _box_row, _box_sep, _box_bottom = (
        core._box_top, core._box_row, core._box_sep, core._box_bottom)
    DIM, NC = core.DIM, core.NC
    s = status_info()
    # Рамочный экран живого состояния (раньше — плоские print-строки);
    # _box_row сам переносит длинные iptables/nft-строки по словам
    print()
    _box_top("B4-СPLИТ • ЖИВОЕ СОСТОЯНИЕ")
    _box_row()
    _box_row(f"  {DIM}── живые правила ──{NC}")
    r = _bash("iptables -t mangle -S PREROUTING | grep -E 'awg0' | head -5")
    for line in (r.stdout or "").strip().splitlines():
        _box_row(f"    {line}")
    r = _bash(f"iptables -t nat -S PREROUTING | grep '{_RULE_COMMENT}'")
    _box_sep()
    _box_row(f"  {DIM}── DNS-редирект ──{NC}")
    for line in (r.stdout or "").strip().splitlines() or ["(нет)"]:
        _box_row(f"    {line}")
    r = _run(["nft", "list", "table", "inet", _NFT_TABLE], capture=True)
    _box_sep()
    _box_row(f"  {DIM}── nft {_NFT_TABLE} ──{NC}")
    for line in (r.stdout or "").strip().splitlines():
        _box_row(f"    {line}")
    _box_sep()
    _box_row(f"  {DIM}── выбранные сеты ──{NC}")
    for x in s["sets"]:
        _box_row(f"    {x['name']} ({x['domain_count']} дом., "
                 f"{'on' if x['enabled'] else 'OFF'})")
    ls = s["last_stats"]
    if ls:
        _box_sep()
        _box_row(f"  {DIM}── последний тик ──{NC}")
        for k in ("ts", "domains", "ips", "sys_failed", "qlog_ips",
                  "applied", "skipped"):
            if k in ls:
                _box_row(f"    {k}: {ls[k]}")
    _box_bottom()

