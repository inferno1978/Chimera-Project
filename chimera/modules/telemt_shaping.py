"""
chimera/modules/telemt_shaping.py
───────────────────────────────────────────────────────────────────────────────
Ограничение отдачи клиентам Telemt по IPv4 (порт lib/shaping.sh из MTProxyL).

Механика
────────
Отдельному клиентскому IPv4 — свой класс tc. Дерево htb на egress-интерфейсе:

    a11: (root htb, default 20)
     ├─ a11:1   rate max ceil max        (полная ширина)
     │   ├─ a11:10  rate total ceil total  (ограниченный под-ceil: потолок)
     │   │   ├─ a11:<minor>  rate ip ceil ip + fq_codel  (класс одного IP)
     │   │   └─ a11:40  rate ip ceil ip   (catch-all: новый IP до tick'а)
     │   ├─ a11:20  rate max ceil max    (default: exempt и всё прочее)
     │   └─ a11:30                          (безлимитная цель exempt-IP)

Фильтры flower по `ip_proto tcp src_port <порт прокси> dst_ip <IP>`:
egress-пакеты сервера имеют src_port = порт Telemt, dst_ip = клиент.

Режимы (формулы MTProxyL, всё в бит/с, коэффициент 1024 не применяется):
  manual   — total = manual_total_mbps, ip = manual_ip_mbps;
  fixed    — total = channel·(100−reserve)% , ip = total / expected_users;
  dynamic  — то же, но знаменатель = max(expected_users, active_ips).

Active-IP — из REST API движка /v1/stats/users/active-ips (username → ips);
профильные exempt'ы (имена пользователей) резолвятся в IP этим же ответом,
IP-exempt'ы (CIDR) идут отдельными безлимитными фильтрами.

Tick (таймер, по умолчанию 5 мин): новые IP доезжают классом, сменившиеся
лимиты — tc class change, пропавшие IP сносятся. Boot-юнит восстанавливает
дерево после перезагрузки. Teardown возвращает исходный qdisc.

Кастомизация (/var/lib/xray-installer/telemt-shaping.json):
       enabled, mode (manual|fixed|dynamic), channel_mbps, reserve_percent,
       expected_users, manual_total_mbps, manual_ip_mbps,
       profile_exempt [], ip_exempt [], tick_minutes.

Точки входа:
    from chimera.modules.telemt_shaping import (
        shaping_menu, shaping_status_line, shaping_apply, shaping_remove,
        shaping_tick, shaping_rates,
    )
───────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

# ── Цвета ─────────────────────────────────────────────────────────────────────
def _colors() -> dict:
    if sys.stdout.isatty():
        return dict(RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[0;33m',
                   CYAN='\033[0;36m', BOLD='\033[1m', DIM='\033[2m', NC='\033[0m')
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BOLD', 'DIM', 'NC')}

_C = _colors()
RED, GREEN, YELLOW, CYAN, BOLD, DIM, NC = (
    _C['RED'], _C['GREEN'], _C['YELLOW'], _C['CYAN'], _C['BOLD'], _C['DIM'], _C['NC'],
)

# ── Пути (патчатся в тестах) ──────────────────────────────────────────────────
_STATE_DIR     = Path("/var/lib/xray-installer")
SHAPING_CONFIG = _STATE_DIR / "telemt-shaping.json"
SHAPING_STATE  = _STATE_DIR / "telemt-shaping-state.json"
TELEMT_CONFIG  = Path("/etc/telemt/telemt.toml")
_SCRIPT        = Path("/usr/local/bin/telemt-shaping.sh")
_APPLY_UNIT    = Path("/etc/systemd/system/telemt-shaping.service")
_TICK_UNIT     = Path("/etc/systemd/system/telemt-shaping-tick.service")
_TICK_TIMER    = Path("/etc/systemd/system/telemt-shaping-tick.timer")

DEFAULTS: dict = {
    "enabled":          False,
    "mode":             "manual",     # manual | fixed | dynamic
    "channel_mbps":     1000,
    "reserve_percent":  10,
    "expected_users":   10,
    "manual_total_mbps": 900,
    "manual_ip_mbps":   90,
    "profile_exempt":   [],           # имена пользователей telemt
    "ip_exempt":       [],           # IPv4/CIDR — безлимит
    "tick_minutes":    5,
}
_VALID_MODES = ("manual", "fixed", "dynamic")


# ── Хелперы ───────────────────────────────────────────────────────────────────
def _sh(cmd: list, timeout: int = 30) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return subprocess.CompletedProcess(args=cmd, returncode=124,
                                           stdout="", stderr=str(e))


def _ok(m):    print(f"  {GREEN}✓{NC} {m}")
def _warn(m): print(f"  {YELLOW}⚠{NC}  {m}")
def _err(m):  print(f"  {RED}✗{NC} {m}")


def _load_cfg() -> dict:
    cfg = dict(DEFAULTS)
    try:
        raw = json.loads(SHAPING_CONFIG.read_text())
        if isinstance(raw, dict):
            cfg.update({k: v for k, v in raw.items() if k in DEFAULTS})
    except Exception:
        pass
    return _validate_cfg(cfg)


def _save_cfg(cfg: dict) -> None:
    SHAPING_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    SHAPING_CONFIG.write_text(json.dumps(_validate_cfg(cfg), indent=2,
                                        ensure_ascii=False))
    try:
        SHAPING_CONFIG.chmod(0o640)
    except Exception:
        pass


def _validate_cfg(cfg: dict) -> dict:
    c = dict(cfg)
    if c.get("mode") not in _VALID_MODES:
        c["mode"] = "manual"
    for k, lo, hi in (("channel_mbps", 1, 100000),
                      ("reserve_percent", 0, 90),
                      ("expected_users", 2, 100000),
                      ("manual_total_mbps", 1, 100000),
                      ("manual_ip_mbps", 1, 100000),
                      ("tick_minutes", 1, 1440)):
        try:
            c[k] = min(hi, max(lo, int(float(c.get(k, DEFAULTS[k])))))
        except Exception:
            c[k] = DEFAULTS[k]
    for k in ("enabled",):
        c[k] = bool(c.get(k, DEFAULTS[k]))
    pe = c.get("profile_exempt")
    c["profile_exempt"] = sorted({x for x in (pe if isinstance(pe, list) else [])
                                  if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", str(x))})
    ie = c.get("ip_exempt")
    c["ip_exempt"] = sorted({x for x in (ie if isinstance(ie, list) else [])
                             if _valid_cidr(str(x))})
    return c


def _valid_cidr(entry: str) -> bool:
    try:
        ipaddress.ip_network(entry if "/" in entry else entry + "/32", strict=False)
        return ":" not in entry  # только IPv4 — шейпим v4-отдачу
    except Exception:
        return False


def _ip_in_cidr(ip: str, cidr: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except Exception:
        return False


# ── Формулы MTProxyL (бит/с; 1024 к Мбит/с не применяем) ─────────────────────
def shaping_rates(cfg: dict, active: int = 0) -> dict:
    """{total_bps, ip_bps, denominator}. Порт shaping_rates() из MTProxyL."""
    mode = cfg.get("mode", "manual")
    if mode == "manual":
        return {"total_bps": int(cfg["manual_total_mbps"]) * 1_000_000,
                "ip_bps": int(cfg["manual_ip_mbps"]) * 1_000_000,
                "denominator": None}
    total = int(cfg["channel_mbps"]) * (100 - int(cfg["reserve_percent"])) * 10_000
    n = int(cfg["expected_users"])
    if mode == "dynamic" and active > n:
        n = active
    return {"total_bps": total, "ip_bps": total // n, "denominator": n}


# ── Порты Telemt (все листенеры + server.port) ────────────────────────────────
def _telemt_ports() -> list[int]:
    ports: list[int] = []
    try:
        text = TELEMT_CONFIG.read_text()
    except Exception:
        text = ""
    in_server = False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            in_server = (s == "[server]")
            continue
        if in_server:
            m = re.match(r"^port\s*=\s*(\d+)", s)
            if m:
                ports.append(int(m.group(1)))
    # уникальные, отсортированные; нет конфига/порта — дефолт Chimera 8443
    return sorted(set(ports)) or [8443]


# ── Active-IP из движка ───────────────────────────────────────────────────────
def _active_map() -> list[dict]:
    """[{username, active_ips}] из /v1/stats/users/active-ips (порт MTProxyL)."""
    try:
        from chimera.modules.telemt_runtime import api_get
        rc, data = api_get("/v1/stats/users/active-ips")
        if rc == 0 and isinstance(data, list):
            return [x for x in data if isinstance(x, dict) and x.get("username")]
    except Exception:
        pass
    return []


def _entries_for_apply(cfg: dict) -> list[dict]:
    """
    Список записей [{ip, minor, exempt}] по active-map + exempt-правилам.
    minor присвоен стабильный (персистится в state), exempt → фильтр в a11:20/30.
    """
    st = _load_state()
    minors: dict = dict(st.get("minors", {}))
    next_minor = int(st.get("next_minor", 1))

    amap = _active_map()
    ips: set[str] = set()
    for u in amap:
        for ip in (u.get("active_ips") or []):
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(ip)):
                ips.add(str(ip))
    exempt_cidrs = list(cfg.get("ip_exempt", []))
    profile_exempt = set(cfg.get("profile_exempt", []))

    out: list[dict] = []
    for ip in sorted(ips):
        exempt = any(_ip_in_cidr(ip, c) for c in exempt_cidrs)
        if not exempt and profile_exempt:
            # профиль-экземпт: у пользователя из списка — все его IP безлимитны
            for u in amap:
                if str(u.get("username")) in profile_exempt and ip in (u.get("active_ips") or []):
                    exempt = True
                    break
        if ip not in minors:
            minors[ip] = next_minor
            next_minor += 1
        out.append({"ip": ip, "minor": minors[ip], "exempt": exempt})

    st["minors"] = minors
    st["next_minor"] = next_minor
    _save_state(st)
    return out


def _load_state() -> dict:
    try:
        raw = json.loads(SHAPING_STATE.read_text())
        if isinstance(raw, dict):
            return raw
    except Exception:
        pass
    return {}


def _save_state(st: dict) -> None:
    SHAPING_STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = SHAPING_STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2, ensure_ascii=False))
    tmp.chmod(0o600)
    tmp.replace(SHAPING_STATE)


# ── Egress-интерфейс по умолчанию ────────────────────────────────────────────
def _default_iface() -> str:
    r = _sh(["ip", "-4", "route", "show", "default"])
    m = re.search(r"dev\s+(\S+)", r.stdout or "")
    return m.group(1) if m else ""


def _root_qdisc_kind(iface: str) -> str:
    r = _sh(["tc", "-j", "qdisc", "show", "dev", iface])
    try:
        arr = json.loads(r.stdout or "[]")
        for q in arr:
            if q.get("parent") == "root" or q.get("root") is True:
                return str(q.get("kind") or "")
    except Exception:
        pass
    return ""


# ══════════════════════════════════════════════════════════════════════════════
#  ПРИМЕНЕНИЕ / СНОС ДЕРЕВА
# ══════════════════════════════════════════════════════════════════════════════
_HANDLE_STEP = 64   # у MTProxyL шаг 8 (макс 8 портов); 64 — запас Chimera


def _tc(*args: str) -> bool:
    return _sh(["tc", *args]).returncode == 0


def _filter_handle(minor: int, idx: int) -> str:
    return format(minor * _HANDLE_STEP + idx, "#x")


def shaping_restore_original(iface: str, kind: str) -> bool:
    """Вернуть исходный root-qdisc (teardown)."""
    _sh(["tc", "qdisc", "del", "dev", iface, "root"])
    if kind in ("fq_codel", "fq", "pfifo_fast", "mq"):
        return _sh(["tc", "qdisc", "replace", "dev", iface, "root", kind])
    return True


def shaping_apply(cfg: dict | None = None) -> tuple[bool, str]:
    """Поднять/пересобрать дерево под текущий конфиг. Возвращает (ok, msg)."""
    cfg = cfg or _load_cfg()
    iface = cfg.get("iface") or _default_iface()
    if not iface:
        return False, "не найден egress-интерфейс (ip route show default)"
    if not TELEMT_CONFIG.exists():
        return False, "Telemt не установлен (нет telemt.toml)"
    ports = _telemt_ports()
    if not ports:
        return False, "не найден порт Telemt в telemt.toml"

    st = _load_state()
    # уже стоит наше дерево? тогда это rebuild: снести и поднять заново
    kind = _root_qdisc_kind(iface)
    our = _sh(["tc", "qdisc", "show", "dev", iface]).returncode == 0 and \
        "a11:" in (_sh(["tc", "qdisc", "show", "dev", iface]).stdout or "")
    if not our:
        if kind not in ("fq_codel", "fq", "pfifo_fast", "mq", ""):
            return False, f"на {iface} чужой qdisc '{kind}' — автоматическая замена небезопасна"
        original = kind or "fq_codel"
    else:
        original = st.get("original_kind", "fq_codel")
    if our:
        _sh(["tc", "qdisc", "del", "dev", iface, "root"])

    active = len({u_ip for u in _active_map() for u_ip in (u.get("active_ips") or [])})
    rates = shaping_rates(cfg, active)
    total, ip_bps = rates["total_bps"], rates["ip_bps"]
    max_rate = int(cfg.get("channel_mbps", 1000)) * 1_000_000

    # ── дерево ────────────────────────────────────────────────────────────────
    if not _tc("qdisc", "replace", "dev", iface, "root", "handle", "a11:",
               "htb", "default", "20"):
        return False, "не удалось поставить root htb qdisc"
    ok = all([
        _tc("class", "add", "dev", iface, "parent", "a11:", "classid", "a11:1",
            "htb", "rate", f"{max_rate}bit", "ceil", f"{max_rate}bit", "quantum", "15140"),
        _tc("class", "add", "dev", iface, "parent", "a11:1", "classid", "a11:10",
            "htb", "rate", f"{total}bit", "ceil", f"{total}bit", "quantum", "15140"),
        _tc("class", "add", "dev", iface, "parent", "a11:1", "classid", "a11:20",
            "htb", "rate", f"{max_rate}bit", "ceil", f"{max_rate}bit", "quantum", "15140"),
        _tc("class", "add", "dev", iface, "parent", "a11:10", "classid", "a11:30",
            "htb", "rate", f"{total}bit", "ceil", f"{total}bit", "quantum", "15140"),
        _tc("class", "add", "dev", iface, "parent", "a11:10", "classid", "a11:40",
            "htb", "rate", f"{ip_bps}bit", "ceil", f"{ip_bps}bit", "quantum", "15140"),
    ])
    if not ok:
        shaping_restore_original(iface, original)
        return False, "не удалось построить классы htb — qdisc восстановлен"

    # ── exempt-фильтры (CIDR → безлимитный a11:20), приоритет выше per-IP ────
    priority = 100
    for cidr in cfg.get("ip_exempt", []):
        for port in ports:
            if not _tc("filter", "add", "dev", iface, "parent", "a11:",
                       "protocol", "ip", "pref", str(priority), "flower",
                       "ip_proto", "tcp", "src_port", str(port),
                       "dst_ip", str(cidr), "classid", "a11:20"):
                shaping_restore_original(iface, original)
                return False, f"exempt-фильтр {cidr} не поставился"
            priority += 1

    # ── per-IP классы и фильтры ──────────────────────────────────────────────
    entries = _entries_for_apply(cfg)
    for e in entries:
        classid = f"a11:{e['minor']:x}" if not e["exempt"] else "a11:30"
        if not e["exempt"]:
            if not _tc("class", "add", "dev", iface, "parent", "a11:10",
                       "classid", classid, "htb", "rate", f"{ip_bps}bit",
                       "ceil", f"{ip_bps}bit", "quantum", "15140"):
                shaping_restore_original(iface, original)
                return False, f"класс {e['ip']} не создан"
            if not _tc("qdisc", "add", "dev", iface, "parent", classid, "fq_codel"):
                shaping_restore_original(iface, original)
                return False, f"fq_codel для {e['ip']} не создан"
        for idx, port in enumerate(ports):
            if not _tc("filter", "add", "dev", iface, "parent", "a11:",
                       "protocol", "ip", "pref", "1000", "handle",
                       _filter_handle(e["minor"], idx), "flower",
                       "ip_proto", "tcp", "src_port", str(port),
                       "dst_ip", e["ip"], "classid", classid):
                shaping_restore_original(iface, original)
                return False, f"фильтр {e['ip']}:{port} не поставился"

    # ── catch-all: всё от порта Telemt без своего фильтра → a11:40 (ip rate) ──
    for port in ports:
        if not _tc("filter", "add", "dev", iface, "parent", "a11:",
                   "protocol", "ip", "pref", "10000", "flower",
                   "ip_proto", "tcp", "src_port", str(port), "classid", "a11:40"):
            shaping_restore_original(iface, original)
            return False, "catch-all фильтр не поставился"

    _save_state({
        "interface": iface, "original_kind": original,
        "rate_bps": ip_bps, "total_bps": total,
        "ports": ports, "active_ips": len(entries),
        "minors": _load_state().get("minors", {}),
        "next_minor": _load_state().get("next_minor", 1),
    })
    return True, (f"шейпинг применён на {iface}: потолок {total // 1000000} Мбит/с, "
                  f"на IP {ip_bps // 1000000} Мбит/с, классов {len(entries)}")


def shaping_remove() -> tuple[bool, str]:
    st = _load_state()
    iface = st.get("interface")
    if not iface:
        return True, "дерева нет"
    ok = shaping_restore_original(iface, st.get("original_kind", "fq_codel"))
    _save_state({"minors": st.get("minors", {}), "next_minor": st.get("next_minor", 1)})
    return (True, f"дерево снято, исходный qdisc {st.get('original_kind', '—')} восстановлен"
            if ok else f"дерево снято, но исходный qdisc не восстановился — проверьте {iface}")


# ══════════════════════════════════════════════════════════════════════════════
#  TICK (обновление без пересоздания корня)
# ══════════════════════════════════════════════════════════════════════════════
def shaping_tick() -> tuple[bool, str]:
    """Новые IP классом, сменившийся лимит — tc class change, мусор — снести."""
    st = _load_state()
    iface = st.get("interface")
    if not iface:
        return False, "дерево не поднимано (state пуст)"
    cfg = _load_cfg()
    active = len({u_ip for u in _active_map() for u_ip in (u.get("active_ips") or [])})
    rates = shaping_rates(cfg, active)
    ip_bps = rates["ip_bps"]
    ports = st.get("ports") or _telemt_ports()
    known = {e["ip"]: e for e in _entries_for_apply(cfg)}

    # классы и фильтры для новых IP
    for ip, e in known.items():
        classid = f"a11:{e['minor']:x}"
        if not e["exempt"]:
            _sh(["tc", "class", "change", "dev", iface, "parent", "a11:10",
                 "classid", classid, "htb", "rate", f"{ip_bps}bit",
                 "ceil", f"{ip_bps}bit", "quantum", "15140"])
            for idx, port in enumerate(ports):
                _sh(["tc", "filter", "add", "dev", iface, "parent", "a11:",
                     "protocol", "ip", "pref", "1000", "handle",
                     _filter_handle(e["minor"], idx), "flower",
                     "ip_proto", "tcp", "src_port", str(port),
                     "dst_ip", ip, "classid", classid])
        else:
            for idx, port in enumerate(ports):
                _sh(["tc", "filter", "add", "dev", iface, "parent", "a11:",
                     "protocol", "ip", "pref", "1000", "handle",
                     _filter_handle(e["minor"], idx), "flower",
                     "ip_proto", "tcp", "src_port", str(port),
                     "dst_ip", ip, "classid", "a11:30"])
    # catch-all и существующие a11:40 подстраиваем под новый ip_bps
    _sh(["tc", "class", "change", "dev", iface, "parent", "a11:10",
         "classid", "a11:40", "htb", "rate", f"{ip_bps}bit",
         "ceil", f"{ip_bps}bit", "quantum", "15140"])
    st.update({"rate_bps": ip_bps, "total_bps": rates["total_bps"],
               "active_ips": len(known)})
    _save_state(st)
    return True, f"tick: {len(known)} IP, на IP {ip_bps // 1000000} Мбит/с"


# ══════════════════════════════════════════════════════════════════════════════
#  ЮНИТЫ (boot-restore + tick-таймер), wrapper в идиоме users_watchdog
# ══════════════════════════════════════════════════════════════════════════════
def _installer_path() -> str:
    try:
        return str(Path(__file__).resolve().parents[2])
    except Exception:
        return "/opt/chimera"


def _wrapper(body: str) -> str:
    installer = _installer_path()
    return (
        "#!/bin/bash\n"
        "# telemt-shaping.sh — Chimera Project (автогенер)\n"
        f"INSTALLER=\"{installer}\"\n"
        "[ -d \"$INSTALLER\" ] || INSTALLER=\"/opt/chimera\"\n"
        "PYTHONPATH=\"$INSTALLER:$PYTHONPATH\" exec /usr/bin/python3 -c '\n"
        + body + "\n'\n"
    )


def shaping_install_units(cfg: dict | None = None) -> None:
    cfg = cfg or _load_cfg()
    _SCRIPT.write_text(_wrapper(
        "import sys; from chimera.modules.telemt_shaping import shaping_apply;"
        " ok,msg = shaping_apply(); print(msg); sys.exit(0 if ok else 1)"))
    _SCRIPT.chmod(0o755)
    _APPLY_UNIT.write_text(
        "[Unit]\n"
        "Description=Telemt shaping boot restore (htb per-IPv4)\n"
        "After=network-online.target telemt.service\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={_SCRIPT}\n")
    _TICK_UNIT.write_text(
        "[Unit]\n"
        "Description=Telemt shaping tick (new IPs, changed limits)\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/bin/python3 -c '"
        "from chimera.modules.telemt_shaping import shaping_tick;"
        " ok,msg=shaping_tick(); print(msg)'\n")
    _TICK_TIMER.write_text(
        "[Unit]\n"
        "Description=Telemt shaping tick timer\n"
        "\n"
        "[Timer]\n"
        "OnBootSec=120\n"
        f"OnUnitActiveSec={cfg['tick_minutes']}min\n"
        "AccuracySec=30\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n")
    for u in ("daemon-reload",):
        _sh(["systemctl", u], timeout=60)
    _sh(["systemctl", "enable", "--now", "telemt-shaping.service"], timeout=60)
    _sh(["systemctl", "enable", "--now", "telemt-shaping-tick.timer"], timeout=60)


def shaping_remove_units() -> None:
    _sh(["systemctl", "disable", "--now", "telemt-shaping-tick.timer"], timeout=60)
    _sh(["systemctl", "disable", "--now", "telemt-shaping.service"], timeout=60)
    for f in (_TICK_TIMER, _TICK_UNIT, _APPLY_UNIT, _SCRIPT):
        try:
            f.unlink(missing_ok=True)
        except Exception:
            pass
    _sh(["systemctl", "daemon-reload"], timeout=60)


# ══════════════════════════════════════════════════════════════════════════════
#  СТАТУС + TUI
# ══════════════════════════════════════════════════════════════════════════════
def shaping_status_line() -> str:
    st = _load_state()
    cfg = _load_cfg()
    if not st.get("interface"):
        return f"{DIM}выключен{NC}"
    rates = shaping_rates(cfg)
    mode = cfg["mode"]
    tail = f" (на IP {rates['ip_bps'] // 1000000} Мбит/с)"
    return f"{BOLD}{mode}{NC} потолок {rates['total_bps'] // 1000000} Мбит/с{tail}"


def shaping_menu() -> None:
    """Точка входа [B] из mtproto_menu. Рамки — box_renderer."""
    from chimera.modules.box_renderer import (
        _box_top, _box_sep, _box_bottom, _box_row, _box_item, _box_item_exit,
        GREEN as _GREEN, YELLOW as _YELLOW, CYAN as _CYAN, DIM as _DIM, NC as _NC,
    )
    from chimera.modules.proto_common import ProtoCancelled, proto_ask
    _Cancelled = ProtoCancelled

    def _pause():
        try:
            input(f"\n{_CYAN}Enter — продолжить...{_NC}")
        except EOFError:
            print()

    def _ask_int(prompt, cur, lo, hi):
        raw = proto_ask(f"{_CYAN}{prompt} [{cur}] (Enter — без изменений): {_NC}",
                        c=True).strip()
        if raw and re.fullmatch(r"\d+(\.\d+)?", raw) and lo <= float(raw) <= hi:
            return int(float(raw))
        return cur

    while True:
        import os as _os
        _os.system("clear")
        cfg = _load_cfg()
        st = _load_state()
        rates = shaping_rates(cfg)

        _box_top("ШЕЙПИНГ ОТДАЧИ  •  PER-IPv4 (tc htb)")
        _box_row()
        if st.get("interface"):
            _box_row(f"  Состояние:        {_GREEN}активен{_NC} на {st.get('interface')}"
                     f"  {_DIM}qdisc {st.get('original_kind', '—')}{_NC}")
            _box_row(f"  Клиентских IP:    {st.get('active_ips', 0)} (класс htb на каждый)")
        else:
            _box_row(f"  Состояние:        {_DIM}дерево не поднято{_NC}")
        _box_row(f"  Режим:            {cfg['mode']}")
        if cfg["mode"] == "manual":
            _box_row(f"  Потолок:          {cfg['manual_total_mbps']} Мбит/с "
                     f"(manual_total)")
            _box_row(f"  На IP:            {cfg['manual_ip_mbps']} Мбит/с (manual_ip)")
        else:
            _box_row(f"  Канал:            {cfg['channel_mbps']} Мбит/с, "
                     f"резерв {cfg['reserve_percent']}%")
            dn = f"max({cfg['expected_users']}, active)" if cfg["mode"] == "dynamic" \
                else str(cfg["expected_users"])
            _box_row(f"  Знаменатель:      {dn} IP")
        _box_row(f"  Расчёт сейчас:    total {rates['total_bps'] // 1000000} Мбит/с / "
                 f"IP {rates['ip_bps'] // 1000000} Мбит/с")
        _box_row(f"  Exempt IP:        {', '.join(cfg['ip_exempt']) or '—'}")
        _box_row(f"  Exempt профили:   {', '.join(cfg['profile_exempt']) or '—'}")
        _box_row(f"  Tick:             каждые {cfg['tick_minutes']} мин "
                 f"(новые IP, смена лимитов)")
        _box_row()
        _box_row(f"  {_DIM}Порты Telemt: {', '.join(map(str, _telemt_ports()))}{_NC}")
        _box_row()
        _box_sep()
        _box_item("1", "🚀  Включить / применить сейчас (поднять дерево)")
        _box_item("2", "⚙️   Настройки (режим / лимиты / exempt'ы / tick)")
        _box_item("3", "🔁  Прогнать tick вручную (новые IP, смена лимитов)")
        _box_item("4", "🗑️   Выключить (дерево снято, qdisc восстановлен)")
        _box_item_exit("Q", "← Назад в меню Telemt")
        _box_bottom()
        print()
        try:
            ch = proto_ask(f"{_CYAN}Выбор: {_NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "q":
            return
        if ch == "1":
            cfg["enabled"] = True
            _save_cfg(cfg)
            ok, msg = shaping_apply(cfg)
            (_ok if ok else _err)(msg)
            if ok:
                shaping_install_units(cfg)
                _ok("boot-restore и tick-таймер установлены.")
            _pause()
        elif ch == "2":
            _shaping_settings(cfg)
        elif ch == "3":
            ok, msg = shaping_tick()
            (_ok if ok else _warn)(msg)
            _pause()
        elif ch == "4":
            ok, msg = shaping_remove()
            (_ok if ok else _err)(msg)
            shaping_remove_units()
            cfg["enabled"] = False
            _save_cfg(cfg)
            _pause()


def _shaping_settings(cfg: dict) -> None:
    from chimera.modules.box_renderer import (
        _box_top, _box_bottom, _box_row, _box_item_exit,
        CYAN as _CYAN, DIM as _DIM, NC as _NC,
    )
    from chimera.modules.proto_common import ProtoCancelled, proto_ask
    _Cancelled = ProtoCancelled

    while True:
        import os as _os
        _os.system("clear")
        _box_top("ШЕЙПИНГ  •  НАСТРОЙКИ")
        _box_row()
        _box_row(f"  [1] Режим:               {cfg['mode']} (manual/fixed/dynamic)")
        _box_row(f"  [2] manual: потолок      {cfg['manual_total_mbps']} Мбит/с")
        _box_row(f"  [3] manual: на IP        {cfg['manual_ip_mbps']} Мбит/с")
        _box_row(f"  [4] channel:             {cfg['channel_mbps']} Мбит/с")
        _box_row(f"  [5] резерв:              {cfg['reserve_percent']}% (fixed/dynamic)")
        _box_row(f"  [6] users:               {cfg['expected_users']} (fixed/dynamic)")
        _box_row(f"  [7] exempt IP:           {len(cfg['ip_exempt'])} шт.")
        _box_row(f"  [8] exempt профили:      {len(cfg['profile_exempt'])} шт.")
        _box_row(f"  [9] tick:                {cfg['tick_minutes']} мин")
        _box_item_exit("0", "← Назад (настройки сохраняются)")
        _box_bottom()
        print()
        try:
            ch = proto_ask(f"{_CYAN}Выбор: {_NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "0":
            return
        if ch == "1":
            cfg["mode"] = {"manual": "fixed", "fixed": "dynamic",
                           "dynamic": "manual"}[cfg["mode"]]
        elif ch == "2":
            cfg["manual_total_mbps"] = _ask_i(cfg, "manual_total_mbps",
                                              "Потолок, Мбит/с", 1, 100000)
        elif ch == "3":
            cfg["manual_ip_mbps"] = _ask_i(cfg, "manual_ip_mbps",
                                           "На IP, Мбит/с", 1, 100000)
        elif ch == "4":
            cfg["channel_mbps"] = _ask_i(cfg, "channel_mbps",
                                         "Канал, Мбит/с", 1, 100000)
        elif ch == "5":
            cfg["reserve_percent"] = _ask_i(cfg, "reserve_percent",
                                            "Резерв, %", 0, 90)
        elif ch == "6":
            cfg["expected_users"] = _ask_i(cfg, "expected_users",
                                           "Ожидаемое число IP", 2, 100000)
        elif ch == "7":
            raw = proto_ask(f"{_CYAN}Список IPv4/CIDR через запятую "
                            f"(Enter — очистить): {_NC}", c=True).strip()
            cfg["ip_exempt"] = [x.strip() for x in raw.split(",") if x.strip()]
        elif ch == "8":
            raw = proto_ask(f"{_CYAN}Имена пользователей через запятую: {_NC}",
                            c=True).strip()
            cfg["profile_exempt"] = [x.strip() for x in raw.split(",") if x.strip()]
        elif ch == "9":
            cfg["tick_minutes"] = _ask_i(cfg, "tick_minutes",
                                         "Интервал, мин", 1, 1440)
        _save_cfg(cfg)


def _ask_i(cfg: dict, key: str, prompt: str, lo: int, hi: int) -> int:
    from chimera.modules.proto_common import proto_ask
    raw = proto_ask(f"{CYAN}{prompt} [{cfg[key]}] (Enter — без изменений): {NC}",
                    c=True).strip()
    if raw and re.fullmatch(r"\d+", raw) and lo <= int(raw) <= hi:
        return int(raw)
    return int(cfg[key])
