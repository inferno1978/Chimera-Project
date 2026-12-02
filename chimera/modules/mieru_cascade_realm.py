"""
chimera/modules/mieru_cascade_realm.py
───────────────────────────────────────────────────────────────────────────────
Mieru Cascade — БАЗОВЫЙ режим (L4): ретрансляция realm (zhboner/realm).

Клиент ──mTLS (думает, что это mita)──► realm Entry (RU, 0.0.0.0:2012)
                                          │  zero-copy TCP/UDP, без расшифровки
                                          ▼
                                        mita Exit (EU, standalone-Mieru)
                                          │
                                          ▼
                                        Интернет (exit-IP = EU-нода)

ДЛЯ ЧЕГО: лёгкие случаи — провайдер/ТСПУ блокирует IP/подсеть зарубежного
хостера. Самый быстрый и лёгкий вариант: realm — одно бинарное соединение
splice-типа, минимальная нагрузка на RU-промежутке, никакого ПО Mieru на
Entry вообще не нужно (mita терминирует mTLS на ЗАРУБЕЖНОЙ ноде).

МЕХАНИКА:
  • realm ставится из релиза GitHub (PackageSpec mieru_cascade_packages.
    realm_spec, musl-статик, зеркала канона github_mirrors);
  • конфиг /etc/mieru-cascade/realm.toml — [[endpoints]] на каждый порт
    listen-диапазона: listen "0.0.0.0:P" → remote "EXIT_HOST:P" (порты
    mita на Exit обязаны совпадать с listen-диапазоном Entry);
  • [network] no_tcp/use_udp по протоколу (TCP/UDP/BOTH);
  • мульти-Exit: первый активный = remote, остальные = extra_remotes +
    balance "roundrobin" (штатный LB realm, ядро без iptables); при
    balance=off — active-backup (только первый живой);
  • юнит mieru-cascade-realm.service (simple, Restart=on-failure);
  • порты — port_register_range(SERVICE_MIERU_CASCADE) БЕЗ force +
    ufw_open_port_range (или iptables, если ufw не активен) — конфликт
    с mita на этой же ноде ловится тут же с предложением остановить
    standalone-Mieru (systemctl disable --now mita);
  • health: TCP-проба каждого Exit (гистерезис как в hop-режиме),
    при изменении живого состава — регенерация realm.toml + restart
    (realm-балансировка не умеет health сама — мёртвый remote убираем
    из конфига).

NTP: realm НЕ терминирует mieru-mTLS → часы Entry не критичны. Критичны
часы ЗАРУБЕЖНОЙ mita-ноды и клиента (±30 сек) — в шапке меню индикатор
локального NTP + напоминание в Exit-рамке и клиентской выдаче.

ОБФУСКАЦИЯ: пресет traffic-pattern на Exit (global для realm-режима) —
тот же набор, что в mieru.py «Пресеты обфускации» (disabled/basic/medium/
aggressive/custom); выбранный пресет кодируется blob'ом в mierus://-ссылках
(единая таблица mieru_traffic_presets — источник и для сервера, и для выдачи).

КЛИЕНТСКАЯ ВЫДАЧА: генераторы mieru.py (Karing mierus:// + traffic-pattern
blob, Nekobox/Nyamebox, sing-box JSON, QR) с подстановкой адреса Entry и
listen-портов realm. Юзеры ссылок обязаны существовать в mita на Exit
(создаются там штатным меню Mieru → [2] Управление пользователями).

Точка входа: mieru_cascade.do_mieru_cascade_menu() → mode == "realm" →
    do_realm_menu() → возвращает True (смена режима [M]) / False (Q).
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from chimera.modules.proto_common import (
    ProtoCancelled,
    proto_ask, proto_gen_password,
    proto_get_latest_version,
)
from chimera.modules.port_registry import (
    port_register_range, port_unregister_range,
    ufw_open_port_range, ufw_close_port_range,
    SERVICE_MIERU_CASCADE,
)
from chimera.modules.mieru_cascade import (
    state_load, state_save, _run, _mieru,
    _RE_LABEL, _RE_HOST, _TCP_PROBE_TIMEOUT,
    HEALTH_DOWN_AFTER, HEALTH_UP_AFTER,
    _ask_pattern_menu,
)

# ══════════════════════════════════════════════════════════════════════════════
#  КОНСТАНТЫ
# ══════════════════════════════════════════════════════════════════════════════

_REALM_BIN  = Path("/usr/local/bin/realm")
_REALM_CONF = Path("/etc/mieru-cascade/realm.toml")
_REALM_UNIT = Path("/etc/systemd/system/mieru-cascade-realm.service")
_UNIT_NAME  = "mieru-cascade-realm"

_REALM_GITHUB_API    = "https://api.github.com/repos/zhboner/realm/releases/latest"
_REALM_FALLBACK_VERSION = "2.9.6"

# listen-диапазон по умолчанию — зеркалит дефолт standalone-Mieru
_LISTEN_DEFAULT_START = 2012
_LISTEN_DEFAULT_END   = 2022

# потолок listen-диапазона: [[endpoints]] генерируются по одному на порт,
# раздувать TOML на сотни портов нет смысла (mita-дефолт 2012-2022 = 11)
_REALM_MAX_LISTEN_PORTS = 64

_REALM_PKG_DIR = Path("/tmp/mieru-cascade_packages")   # realm-бинарь из спека


def _ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ══════════════════════════════════════════════════════════════════════════════
#  STATE
# ══════════════════════════════════════════════════════════════════════════════

def _realm_defaults() -> dict:
    return {
        "listen_start": _LISTEN_DEFAULT_START,
        "listen_end": _LISTEN_DEFAULT_END,
        "protocol": "TCP",            # TCP | UDP | BOTH (клиент ↔ mita Exit)
        "balance": True,              # realm extra_remotes + roundrobin
        "exits": [],                  # зарубежные mita-ноды
        "users": [],                  # юзеры ссылок (живут в mita на Exit)
        "preset": "basic",            # пресет обфускации Exit (для blob)
        "pattern_custom": None,       # custom trafficPattern JSON
        "applied": False,
    }


def _realm(st: dict) -> dict:
    """Под-стейт realm (мутабельный, st['realm'])."""
    if not isinstance(st.get("realm"), dict):
        st["realm"] = {}
    data = st["realm"]
    for k, v in _realm_defaults().items():
        data.setdefault(k, v)
    return data


# ══════════════════════════════════════════════════════════════════════════════
#  ГЕНЕРАТОРЫ КОНФИГОВ (чистые функции — тестируются юнит-тестами)
# ══════════════════════════════════════════════════════════════════════════════

def _active_realm_exits(r: dict) -> list:
    """Exits, участвующие в TOML: включённые и не healthy=False."""
    out = []
    for e in r.get("exits", []):
        if not e.get("enabled", True):
            continue
        if e.get("healthy") is False:
            continue
        out.append(e)
    return out


def realm_toml(st: dict) -> str:
    """TOML-конфиг realm v2.x (синтаксис — examples/good.toml upstream
    zhboner/realm: [log]/[network]/[[endpoints]] listen→remote).

    Один [[endpoints]] на порт listen-диапазона; remote = первый активный
    Exit, остальные (при balance) — extra_remotes + balance "roundrobin"
    (штатный LB realm). Без активных Exit — секции endpoints нет (apply
    до этого не доводит — конфиг валиден, но без слушателей)."""
    r = _realm(st)
    proto = (r.get("protocol") or "TCP").upper()
    no_tcp = proto == "UDP"
    use_udp = proto in ("UDP", "BOTH")

    lines = [
        "[log]",
        'level = "warn"',      # output не задаём: stdout → journald
        "",
        "[network]",
        f"no_tcp = {'true' if no_tcp else 'false'}",
        f"use_udp = {'true' if use_udp else 'false'}",
        "",
    ]
    act = _active_realm_exits(r)
    if not act:
        return "\n".join(lines).rstrip() + "\n"

    start = int(r.get("listen_start") or 0)
    end = int(r.get("listen_end") or start)
    balance = bool(r.get("balance", True))
    for port in range(start, end + 1):
        remotes = [f"{e.get('host')}:{port}" for e in act]
        lines += [
            "[[endpoints]]",
            f'listen = "0.0.0.0:{port}"',
            f'remote = "{remotes[0]}"',
        ]
        extra = remotes[1:]
        if extra and balance:
            lines.append("extra_remotes = ["
                         + ", ".join(f'"{x}"' for x in extra) + "]")
            lines.append('balance = "roundrobin"')
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def realm_unit_text() -> str:
    """systemd-юнит realm-релея (Type=simple, Restart=on-failure —
    паттерн mieru-cascade-redsocks@.service)."""
    return (
        "[Unit]\n"
        "Description=Mieru cascade realm L4 relay (Entry→Exit)\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={_REALM_BIN} -c {_REALM_CONF}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "NoNewPrivileges=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


# ══════════════════════════════════════════════════════════════════════════════
#  УСТАНОВКА REALM (download manager)
# ══════════════════════════════════════════════════════════════════════════════

def _realm_version() -> str:
    v = proto_get_latest_version(_REALM_GITHUB_API, strip_v=True)
    return v if v and v != "unknown" else _REALM_FALLBACK_VERSION


def _install_realm() -> bool:
    """Бинарь realm: уже стоит (живая проба --version) → ок; иначе
    fetch_package(realm_spec) + атомарная установка в /usr/local/bin."""
    if _REALM_BIN.exists():
        r = _run([str(_REALM_BIN), "--version"], capture=True)
        if r.returncode == 0:
            return True
    version = _realm_version()
    print(f"  →  realm {version}: скачивание (зеркала GitHub)...")
    from chimera.modules.mieru_cascade_packages import realm_spec
    from chimera.modules.download_manager import fetch_package
    if not fetch_package(realm_spec(version), print_hint_on_failure=True):
        return False
    src = _REALM_PKG_DIR / "realm"
    if not src.exists():
        return False
    try:
        _REALM_BIN.parent.mkdir(parents=True, exist_ok=True)
        tmp = _REALM_BIN.with_name(f".realm.new.{os.getpid()}")
        shutil.copy2(src, tmp)
        tmp.chmod(0o755)
        os.replace(tmp, _REALM_BIN)     # атомарно поверх работающего
    except OSError:
        return False
    r = _run([str(_REALM_BIN), "--version"], capture=True)
    return r.returncode == 0


# ══════════════════════════════════════════════════════════════════════════════
#  ПОРТЫ / UFW
# ══════════════════════════════════════════════════════════════════════════════

def _realm_protocols(r: dict) -> list:
    m = _mieru()
    return [p.lower() for p in m._protocol_variants(r.get("protocol") or "TCP")]


def _register_realm_ports(st: dict) -> bool:
    """Регистрация listen-диапазона в port_registry (БЕЗ force) + ufw.
    Возвращает False при конфликте (msg уже напечатан).

    Конфликт mita на этой же ноде (realm слушает те же 2012, что
    standalone-Mieru) — предлагаем остановить mita; без согласия
    юзера не останавливаем ничего чужого."""
    m = _mieru()
    r = _realm(st)
    ls = int(r["listen_start"])
    le = int(r["listen_end"])
    for proto in _realm_protocols(r):
        # свои прежние записи снимаем и регистрируем заново — честная
        # проверка конфликтов после ЛЮБЫХ изменений окружения
        port_unregister_range(SERVICE_MIERU_CASCADE, ls, le, proto)
        ok, msg = port_register_range(
            SERVICE_MIERU_CASCADE, ls, le, proto,
            comment="mieru-cascade realm listen (Entry→Exit L4)")
        if ok:
            continue
        print(f"  {m.RED}✗{m.NC} порт {proto.upper()}/{ls}-{le} занят: {msg}")
        # mita на этой ноде слушает тот же диапазон?
        mita_here = _run(["systemctl", "is-active", "mita"], capture=True)
        if (mita_here.returncode == 0
                and (mita_here.stdout or "").strip() == "active"):
            raw = proto_ask(
                f"  {m.YELLOW}Standalone-Mieru (mita) активен на этой ноде и,"
                f" вероятно, держит этот диапазон.{m.NC}\n"
                f"  Остановить mita (systemctl disable --now mita)? [y/N]: {m.NC}",
                default="N", c=True).strip().lower()
            if raw in ("y", "yes", "д", "да"):
                _run(["systemctl", "disable", "--now", "mita"])
                time.sleep(1.0)
                ok, msg = port_register_range(
                    SERVICE_MIERU_CASCADE, ls, le, proto,
                    comment="mieru-cascade realm listen (Entry→Exit L4)")
        if not ok:
            return False
    # фаервол: ufw-диапазоны (чужие правила не трогаем) или iptables
    if m._ufw_is_active():
        for proto in _realm_protocols(r):
            ufw_open_port_range(ls, le, proto, SERVICE_MIERU_CASCADE)
    else:
        for proto in _realm_protocols(r):
            m._ipt_open_port(proto.upper(), ls, le)
        from chimera.modules.proto_common import proto_ipt_persist
        proto_ipt_persist()
    return True


def _release_realm_ports(st: dict) -> None:
    m = _mieru()
    r = st.get("realm") if isinstance(st.get("realm"), dict) else {}
    if not isinstance(r, dict):
        return
    ls = int(r.get("listen_start") or 0)
    le = int(r.get("listen_end") or ls)
    if ls <= 0:
        return
    for proto in _realm_protocols(r):
        ufw_close_port_range(ls, le, proto, SERVICE_MIERU_CASCADE)
        port_unregister_range(SERVICE_MIERU_CASCADE, ls, le, proto)


# ══════════════════════════════════════════════════════════════════════════════
#  ПРИМЕНИТЬ / ОСТАНОВИТЬ
# ══════════════════════════════════════════════════════════════════════════════

def apply_realm(st: dict) -> bool:
    """Полный apply realm-режима: зависимости → порты → TOML → юнит →
    сервис. Транзакционно: сервисы ДРУГИХ режимов каскада гасятся ДО
    старта (systemctl disable --now) — конфликт listen-портов исключён."""
    m = _mieru()
    r = _realm(st)
    act = _active_realm_exits(r)
    if not act:
        print(f"  {m.RED}✗{m.NC} нет включённых живых Exit-ов — добавьте [2]")
        return False
    ls, le = int(r["listen_start"]), int(r["listen_end"])
    if not (1 <= ls <= le <= 65535) or (le - ls + 1) > _REALM_MAX_LISTEN_PORTS:
        print(f"  {m.RED}✗{m.NC} недопустимый диапазон портов "
              f"(макс {_REALM_MAX_LISTEN_PORTS} портов)")
        return False

    # нюанс-3: прежний режим (hop/egress) обязан быть погашен ДО старта
    from chimera.modules import mieru_cascade
    mieru_cascade._teardown_other_modes(st, keep="realm")

    if not _install_realm():
        print(f"  {m.RED}✗{m.NC} realm не установлен (download manager не смог)")
        return False
    if not _register_realm_ports(st):
        print(f"  {m.RED}✗{m.NC} порты заняты — apply отменён")
        return False

    _REALM_CONF.parent.mkdir(parents=True, exist_ok=True)
    _REALM_CONF.write_text(realm_toml(st))
    _REALM_UNIT.write_text(realm_unit_text())
    _run(["systemctl", "daemon-reload"])
    _run(["systemctl", "enable", _UNIT_NAME])
    _run(["systemctl", "restart", _UNIT_NAME])
    time.sleep(1.5)
    rr = _run(["systemctl", "is-active", _UNIT_NAME], capture=True)
    if (rr.stdout or "").strip() != "active":
        print(f"  {m.RED}✗{m.NC} realm не поднялся:")
        jr = _run(["journalctl", "-u", _UNIT_NAME, "-n", "8",
                   "--no-pager"], capture=True)
        for line in (jr.stdout or "").splitlines()[-8:]:
            print(f"     {m.DIM}{line}{m.NC}")
        return False

    r["applied"] = True
    state_save(st)

    m._box_top("✅  REALM-РЕЛЕЙ ПРИМЕНЁН")
    m._box_row()
    ls_s = str(ls) if ls == le else f"{ls}-{le}"
    m._box_kv("Слушает:", f"{m.YELLOW}0.0.0.0:{ls_s}/{r['protocol']}{m.NC}")
    m._box_kv("Exit-ов в ротации:", str(len(act)))
    m._box_kv("Балансировка:", "roundrobin (realm)" if r.get("balance") else
              "active-backup (первый живой)")
    m._box_row()
    ok, desc = m._check_time_sync()
    col = m.GREEN if ok else m.YELLOW
    m._box_kv("Время NTP (Entry):", f"{col}{desc}{m.NC}")
    m._box_info(f"{m.DIM}Часы критичны на ЗАРУБЕЖНОЙ mita-ноде и у клиента "
                f"(±30 сек){m.NC}")
    m._box_row()
    m._box_info("Ссылки для клиентов — [7] (или сразу после [4] Применить).")
    m._box_bot()
    return True


def stop_realm(st: dict) -> None:
    """Деактивация realm: systemctl disable --now + освобождение портов.
    Данные (Exit-ы, юзеры, параметры) сохраняются в state."""
    m = _mieru()
    _run(["systemctl", "disable", "--now", _UNIT_NAME], capture=True)
    r = st.get("realm") if isinstance(st.get("realm"), dict) else None
    if r is None:
        return
    try:
        _release_realm_ports(st)
    except Exception:
        pass
    if r.get("applied"):
        r["applied"] = False
        state_save(st)
        print(f"  {m.GREEN}✓{m.NC} realm-релей остановлен, порты освобождены")


def uninstall_realm(st: dict) -> None:
    """Полная зачистка артефактов режима (full uninstall каскада)."""
    stop_realm(st)
    _REALM_UNIT.unlink(missing_ok=True)
    _REALM_CONF.unlink(missing_ok=True)
    _run(["systemctl", "daemon-reload"], capture=True)


# ══════════════════════════════════════════════════════════════════════════════
#  HEALTH (гистерезис hop-режима; смена состава → регенерация TOML)
# ══════════════════════════════════════════════════════════════════════════════

def _probe_exit_tcp(host: str, port: int) -> Optional[int]:
    try:
        t0 = time.time()
        with socket.create_connection((host, port),
                                      timeout=_TCP_PROBE_TIMEOUT):
            return int((time.time() - t0) * 1000)
    except OSError:
        return None


def _regen_and_restart(st: dict) -> None:
    """Перезаписать realm.toml по текущему живому составу + restart."""
    _REALM_CONF.parent.mkdir(parents=True, exist_ok=True)
    _REALM_CONF.write_text(realm_toml(st))
    _run(["systemctl", "restart", _UNIT_NAME])


def realm_health(st: dict, verbose: bool = False) -> dict:
    """Пробы Exit-ов (TCP до mita-порта). Гистерезис вердиктов — как в
    hop-режиме (DOWN после 2 фейлов, выход после 3 успехов). При смене
    живого состава — регенерация TOML (мёртвый remote исключается из
    ротации realm) + restart юнита. Вызывается health-тиком каскада."""
    m = _mieru()
    r = _realm(st)
    result = {"checked": 0, "changed": [], "rebalanced": False}
    if not r.get("applied"):
        return result
    port = int(r.get("listen_start") or 0)
    before = {e.get("id"): e.get("healthy") for e in r.get("exits", [])}
    for e in r.get("exits", []):
        if not e.get("enabled", True):
            continue
        result["checked"] += 1
        lat = _probe_exit_tcp(e.get("host", ""), port)
        if lat is not None:
            if e.get("healthy") is False:
                e["ok_streak"] = int(e.get("ok_streak") or 0) + 1
                if e["ok_streak"] >= HEALTH_UP_AFTER:
                    e["healthy"], e["fail_streak"] = True, 0
                    e["ok_streak"] = 0
            else:
                e["healthy"], e["fail_streak"] = True, 0
                e["ok_streak"] = 0
        else:
            e["fail_streak"] = int(e.get("fail_streak", 0)) + 1
            e["ok_streak"] = 0
            if e["fail_streak"] >= HEALTH_DOWN_AFTER:
                e["healthy"] = False
        e["latency_ms"] = lat
        e["last_check"] = _ts()
        if verbose:
            mark = (m.GREEN + "✓" if e.get("healthy") else m.RED + "✗") + m.NC
            print(f"  {mark} {e.get('label')}: "
                  f"tcp={lat if lat is not None else '—'}мс")
    changed = [e.get("id") for e in r.get("exits", [])
               if before.get(e.get("id")) is not e.get("healthy")]
    result["changed"] = changed
    if changed:
        result["rebalanced"] = True
        _regen_and_restart(st)
        if verbose:
            print(f"  {m.YELLOW}⟳{m.NC} realm.toml перегенерирован "
                  f"(состав Exit-ов изменился: {', '.join(map(str, changed))})")
    state_save(st)
    return result


# ══════════════════════════════════════════════════════════════════════════════
#  КЛИЕНТСКАЯ ВЫДАЧА (генераторы mieru.py: адрес Entry + listen-порты realm)
# ══════════════════════════════════════════════════════════════════════════════

def _show_realm_links(st: dict, pick_user: bool = False) -> None:
    m = _mieru()
    r = _realm(st)
    users = list(r.get("users", []))
    if not users:
        print("  Пользователей нет — добавьте [3] (и создайте их в mita на Exit).")
        m._pause()
        return

    idx = 0
    if pick_user and len(users) > 1:
        for i, u in enumerate(users, 1):
            print(f"  {i}. {u.get('username')}")
        try:
            raw = proto_ask(f"  {m.CYAN}Пользователь [Enter=1] (q=отмена): {m.NC}",
                            default="1", c=True).strip().lower()
        except ProtoCancelled:
            return
        if raw in ("q", ""):
            return
        if raw.isdigit() and 1 <= int(raw) <= len(users):
            idx = int(raw) - 1
    u = users[idx]
    uname = u.get("username", "")
    pwd = u.get("password", "")

    try:
        import urllib.parse
        from chimera.modules.mieru import (
            _gen_client_share_link,
            _gen_client_share_link_nekobox,
            _gen_singbox_outbound,
            _build_karing_full_config,
            _build_karing_multi_config,
            _karing_link_addr,
            _dns_host_is_domain,
            _effective_client_addr,
            _protocol_variants,
            _print_qr,
            _print_link_pairs_outside,
        )
    except ImportError as e:
        print(f"  [!] генераторы ссылок недоступны: {e}")
        m._pause()
        return

    port_start = int(r.get("listen_start") or m._DEFAULT_PORT_START)
    port_end = int(r.get("listen_end") or port_start)
    protocol = r.get("protocol", "TCP")
    client_addr = _effective_client_addr()
    # blob обфускации: единая таблица пресетов (сервер Exit использует тот же)
    blob = ""
    if not r.get("pattern_custom"):
        blob = m._traffic_pattern_blob_for_links(r.get("preset") or "basic")

    variants = _protocol_variants(protocol)
    server_domain = client_addr if _dns_host_is_domain(client_addr) else ""
    link_pairs = []
    outbounds = []
    udp_ip_used = False
    for p in variants:
        # Karing UDP — с IP (баг ядра Karing: домен+UDP = 0 байт/с)
        k_addr, sub = _karing_link_addr(p, client_addr)
        udp_ip_used = udp_ip_used or sub
        karing = _gen_client_share_link(
            k_addr, port_start, port_end, p, uname, pwd,
            traffic_preset="" if blob else "basic")
        neko = _gen_client_share_link_nekobox(
            client_addr, port_start, p, uname, pwd,
            traffic_pattern=blob or "", port_end=port_end)
        if blob:
            tp = "traffic-pattern=" + urllib.parse.quote(blob, safe="")
            karing = f"{karing}&{tp}"
        link_pairs.append((p, karing, neko))
        ob = _gen_singbox_outbound(k_addr, port_start, port_end, p,
                                   uname, pwd)
        if blob:
            ob["traffic_pattern"] = blob
        if len(variants) > 1:
            ob["tag"] = f"{ob['tag']}-{p.lower()}"
        outbounds.append(ob)

    if len(outbounds) > 1:
        full_config = _build_karing_multi_config(outbounds, "", server_domain)
    else:
        full_config = _build_karing_full_config(outbounds[0], "", server_domain)
    cfg_path = Path(f"/tmp/karing-mieru-realm-{uname}.json")
    cfg_saved = False
    try:
        cfg_path.write_text(
            json.dumps(full_config, indent=2, ensure_ascii=False),
            encoding="utf-8")
        cfg_saved = True
    except OSError:
        pass

    os.system("clear")
    m._box_top("🔗  КЛИЕНТСКАЯ ВЫДАЧА  •  REALM-РЕЛЕЙ")
    m._box_row()
    for e in _active_realm_exits(r):
        mark = (f"{m.GREEN}●{m.NC}" if e.get("healthy") is True else
                f"{m.RED}●{m.NC}" if e.get("healthy") is False else "○")
        m._box_row(f"  {mark} {e.get('label')} → {e.get('host')} "
                   f"{m.DIM}(mita Exit, mTLS там){m.NC}")
    m._box_row()
    port_str = str(port_start) if port_start == port_end \
        else f"{port_start}-{port_end}"
    m._box_kv("Пользователь:", f"{m.YELLOW}{uname}{m.NC}")
    m._box_kv("Пароль:", f"{m.YELLOW}{pwd}{m.NC}")
    m._box_kv("Сервер (Entry):", f"{m.YELLOW}{client_addr}{m.NC}")
    m._box_kv("Порт(ы):", f"{m.YELLOW}{port_str}/"
              f"{'+'.join(variants)}{m.NC}")
    preset = r.get("preset") or "basic"
    if r.get("pattern_custom"):
        preset = "custom (blob в ссылки не кодируется)"
    m._box_kv("Обфускация Exit:", f"{m.YELLOW}{preset}{m.NC}")
    m._box_row()
    m._box_info("Клиенты подключаются к Entry (RU); mTLS терминирует mita")
    m._box_info("на ЗАРУБЕЖНОЙ ноде — юзер выше обязан существовать там")
    m._box_info("(меню Mieru на Exit → [2] Управление пользователями).")
    if cfg_saved:
        m._box_info(f"Karing JSON (запасной): {cfg_path}")
    if blob:
        m._box_info("traffic-pattern — blob по пресету Exit (обфускация")
        m._box_info("клиента синхронизирована автоматически)")
    m._box_warn("Время: NTP обязателен на Exit-ноде и у клиента (±30 сек)!")
    if udp_ip_used:
        m._box_warn("UDP для Karing — с IP: домен+UDP в Karing не работает")
    m._box_bot()
    print()
    _print_link_pairs_outside(link_pairs)
    for p, share_link, _neko in link_pairs:
        _print_qr(share_link,
                  f"Karing / mierus:// для {uname} ({p})"
                  if len(link_pairs) > 1 else
                  f"Karing / mierus:// для {uname}")
    m._pause()


# ══════════════════════════════════════════════════════════════════════════════
#  ПОДМЕНЮ: ПАРАМЕТРЫ / EXIT-Ы / ЮЗЕРЫ
# ══════════════════════════════════════════════════════════════════════════════

def _ask_port_range(current: str) -> tuple:
    """Диапазон портов в формате 2012-2022 / 2012. Enter = текущий."""
    m = _mieru()
    raw = proto_ask(
        f"  {m.CYAN}Диапазон портов (= порты mita на Exit) [{current}]: {m.NC}",
        default=current, c=True).strip()
    if not raw:
        raw = current
    raw = raw.replace(" ", "-")
    if "-" in raw:
        a, _, b = raw.partition("-")
        if a.strip().isdigit() and b.strip().isdigit():
            return int(a), int(b)
    if raw.isdigit():
        v = int(raw)
        return v, v
    return 0, 0


def _params_menu(st: dict) -> None:
    m = _mieru()
    r = _realm(st)
    ls, le = _ask_port_range(f"{r['listen_start']}-{r['listen_end']}"
                             if r["listen_start"] != r["listen_end"]
                             else str(r["listen_start"]))
    if ls <= 0 or le < ls or (le - ls + 1) > _REALM_MAX_LISTEN_PORTS:
        print(f"  {m.RED}✗{m.NC} недопустимый диапазон "
              f"(макс {_REALM_MAX_LISTEN_PORTS} портов)")
        m._pause()
        return
    r["listen_start"], r["listen_end"] = ls, le

    raw = proto_ask(
        f"  {m.CYAN}Транспорт клиента/Exit [TCP] (TCP/UDP/BOTH): {m.NC}",
        default=r.get("protocol") or "TCP", c=True).strip().upper()
    if raw in ("TCP", "UDP", "BOTH"):
        r["protocol"] = raw

    raw = proto_ask(
        f"  {m.CYAN}Балансировка между Exit-ами (roundrobin realm)? "
        f"[{'Y/n' if r.get('balance', True) else 'y/N'}]: {m.NC}",
        default="Y" if r.get("balance", True) else "N",
        c=True).strip().lower()
    if raw in ("y", "yes", "д", "да"):
        r["balance"] = True
    elif raw in ("n", "no", "н", "нет"):
        r["balance"] = False

    # обфускация Exit (для blob в ссылках) — то же меню, что в mieru.py
    cur = r.get("preset") or "basic"
    name, custom = _ask_pattern_menu(m, current=cur, subject="mita на Exit")
    if name == "custom" and custom is None:
        name, custom = cur, None
    r["preset"] = name
    r["pattern_custom"] = custom

    state_save(st)
    print(f"  {m.GREEN}✓{m.NC} параметры сохранены — применятся при [4] Применить")
    m._pause()


def _prompt_realm_exit() -> Optional[dict]:
    m = _mieru()
    label = proto_ask(f"  {m.CYAN}Метка (латиница, <=24): {m.NC}", c=True).strip()
    if not _RE_LABEL.match(label):
        print(f"  {m.RED}✗{m.NC} недопустимая метка")
        return None
    host = proto_ask(f"  {m.CYAN}Host Exit (IP/домен): {m.NC}", c=True).strip()
    if not _RE_HOST.match(host):
        print(f"  {m.RED}✗{m.NC} недопустимый host")
        return None
    return {
        "id": f"rex-{int(time.time() * 1000) % 100000}-{label.lower()[:12]}",
        "label": label, "host": host,
        "enabled": True, "healthy": None, "latency_ms": None,
        "last_check": "", "fail_streak": 0, "ok_streak": 0,
    }


def _exits_menu(st: dict) -> None:
    m = _mieru()
    r = _realm(st)
    while True:
        os.system("clear")
        m._box_top("🧩  EXIT-НОДЫ  •  realm-релей")
        m._box_row()
        exits = r.get("exits", [])
        if not exits:
            m._box_row(f"  {m.DIM}Exit-нод нет. Порты mita на Exit обязаны "
                       f"совпадать с listen-диапазоном Entry.{m.NC}")
        for i, e in enumerate(exits, 1):
            state_ch = (f"{m.GREEN}●" if e.get("healthy") is True else
                        f"{m.RED}●" if e.get("healthy") is False else "○")
            en = "" if e.get("enabled", True) else f" {m.DIM}(выкл){m.NC}"
            lat = f" {m.DIM}{e.get('latency_ms')}мс{m.NC}" if e.get("latency_ms") else ""
            m._box_row(f"  {state_ch}{m.NC} {i}. {m.YELLOW}{e['label']}{m.NC} "
                       f"→ {e['host']}:{r['listen_start']}"
                       f"{'-' + str(r['listen_end']) if r['listen_end'] != r['listen_start'] else ''}"
                       f"/{r['protocol']}{en}{lat}")
        m._box_row()
        m._box_item("1", "Добавить Exit")
        m._box_item("2", "Удалить Exit")
        m._box_item("3", "Вкл/выкл Exit")
        m._box_item("Q", "← Назад")
        m._box_bot(); print()
        try:
            ch = proto_ask(f"{m.CYAN}Выбор: {m.NC}", c=True).strip().lower()
        except ProtoCancelled:
            return
        if ch == "1":
            e = _prompt_realm_exit()
            if e:
                if any(x["host"] == e["host"] for x in r.get("exits", [])):
                    print(f"  {m.YELLOW}⚠{m.NC} такой host уже есть — "
                          f"всё равно добавляю")
                r.setdefault("exits", []).append(e)
                state_save(st)
        elif ch == "2" and exits:
            raw = proto_ask("  № для удаления: ", c=True).strip()
            if raw.isdigit() and 1 <= int(raw) <= len(exits):
                exits.pop(int(raw) - 1)
                state_save(st)
                if r.get("applied"):
                    _regen_and_restart(st)
        elif ch == "3" and exits:
            raw = proto_ask("  № для переключения: ", c=True).strip()
            if raw.isdigit() and 1 <= int(raw) <= len(exits):
                e = exits[int(raw) - 1]
                e["enabled"] = not e.get("enabled", True)
                state_save(st)
                if r.get("applied"):
                    _regen_and_restart(st)
        elif ch in ("q", ""):
            return


def _users_menu(st: dict) -> None:
    m = _mieru()
    r = _realm(st)
    while True:
        os.system("clear")
        m._box_top("👥  ПОЛЬЗОВАТЕЛИ ССЫЛОК  •  realm-релей")
        m._box_row()
        m._box_info("Юзеры живут в mita на ЗАРУБЕЖНОЙ ноде; здесь — для")
        m._box_info("генерации mierus://-ссылок через Entry. Создайте их")
        m._box_info("на Exit: меню Mieru → [2] Управление пользователями.")
        m._box_row()
        users = r.get("users", [])
        if not users:
            m._box_row(f"  {m.DIM}Пользователей нет.{m.NC}")
        for i, u in enumerate(users, 1):
            m._box_row(f"  {i}. {m.YELLOW}{u.get('username')}{m.NC} "
                       f"{m.DIM}пароль: {u.get('password')[:4]}…{m.NC}")
        m._box_row()
        m._box_item("1", "➕  Добавить пользователя")
        m._box_item("2", f"{m.RED}🗑   Удалить{m.NC}")
        m._box_item("Q", "← Назад")
        m._box_bot(); print()
        try:
            ch = proto_ask(f"{m.CYAN}Выбор: {m.NC}", c=True).strip().lower()
        except ProtoCancelled:
            return
        if ch == "1":
            username = proto_ask(f"  {m.CYAN}Логин (как в mita на Exit): {m.NC}",
                                 c=True).strip()
            if not m._RE_USERNAME.match(username):
                print(f"  {m.RED}✗{m.NC} недопустимый логин")
                m._pause()
                continue
            if any(u.get("username") == username for u in r.get("users", [])):
                print(f"  {m.RED}✗{m.NC} уже есть")
                m._pause()
                continue
            raw_pass = proto_ask(f"  {m.CYAN}Пароль (Enter=авто, = как в mita): {m.NC}",
                                 default="", c=True).strip()
            password = raw_pass or proto_gen_password()
            r.setdefault("users", []).append(
                {"username": username, "password": password})
            state_save(st)
            print(f"  {m.GREEN}✓{m.NC} добавлен (создайте того же юзера в mita "
                  f"на Exit с этим паролем)")
            m._pause()
        elif ch == "2" and users:
            raw = proto_ask("  № для удаления: ", c=True).strip()
            if raw.isdigit() and 1 <= int(raw) <= len(users):
                users.pop(int(raw) - 1)
                state_save(st)
        elif ch in ("q", ""):
            return


# ══════════════════════════════════════════════════════════════════════════════
#  СТАТУС
# ══════════════════════════════════════════════════════════════════════════════

def _show_realm_status(st: dict) -> None:
    m = _mieru()
    r = _realm(st)
    m._box_top("📊  СТАТУС REALM-РЕЛЕЯ")
    m._box_row()
    svc = _run(["systemctl", "is-active", _UNIT_NAME], capture=True)
    svc_str = (f"{m.GREEN}{(svc.stdout or '').strip() or '—'}{m.NC}"
               if (svc.stdout or "").strip() == "active"
               else f"{m.YELLOW}{(svc.stdout or '').strip() or '—'}{m.NC}")
    m._box_kv("Сервис:", svc_str)
    ls_s = (str(r["listen_start"]) if r["listen_start"] == r["listen_end"]
            else f"{r['listen_start']}-{r['listen_end']}")
    m._box_kv("Слушает:", f"0.0.0.0:{ls_s}/{r['protocol']}")
    m._box_kv("Балансировка:", "roundrobin" if r.get("balance") else
              "active-backup")
    m._box_kv("Применён:", "да" if r.get("applied") else "нет")
    ok, desc = m._check_time_sync()
    col = m.GREEN if ok else m.YELLOW
    m._box_kv("Время NTP (Entry):", f"{col}{desc}{m.NC}")
    m._box_row()
    for e in r.get("exits", []):
        h = e.get("healthy")
        hs = (f"{m.GREEN}жив" if h is True else
              f"{m.RED}недоступен" if h is False else f"{m.DIM}не проверялся")
        en = "" if e.get("enabled", True) else f" {m.DIM}(выкл){m.NC}"
        m._box_row(f"  {m.YELLOW}{e['label']}{m.NC} → {e['host']}:{ls_s}{en}")
        m._box_row(f"     {hs} | {e.get('latency_ms') or '—'}мс "
                   f"| проверка: {e.get('last_check') or '—'}")
    m._box_sep()
    m._box_row(f"  {m.DIM}последние строки journalctl:{m.NC}")
    jr = _run(["journalctl", "-u", _UNIT_NAME, "-n", "10", "--no-pager"],
              capture=True)
    for line in (jr.stdout or "").splitlines()[-10:]:
        m._box_row(f"     {m.DIM}{line[:100]}{m.NC}")
    m._box_bot()
    m._pause()


# ══════════════════════════════════════════════════════════════════════════════
#  ГЛАВНОЕ ПОДМЕНЮ РЕЖИМА
# ══════════════════════════════════════════════════════════════════════════════

def do_realm_menu() -> bool:
    """Подменю БАЗОВОГО режима (realm). Возвращает:
    True  — юзер переключил режим ([M]) — диспетчер перерисует новое меню;
    False — выход (Q) — назад в меню Mieru."""
    m = _mieru()
    while True:
        os.system("clear")
        st = state_load()
        r = _realm(st)
        exits = r.get("exits", [])
        alive = sum(1 for e in exits
                    if e.get("enabled", True) and e.get("healthy") is not False)
        svc = _run(["systemctl", "is-active", _UNIT_NAME], capture=True)
        svc_str = (f"{m.GREEN}● активен{m.NC}"
                   if (svc.stdout or "").strip() == "active"
                   else f"{m.YELLOW}● остановлен{m.NC}")
        ntp_ok, ntp_desc = m._check_time_sync()
        ntp_col = m.GREEN if ntp_ok else m.YELLOW

        m._box_top("🧅  КАСКАД MIERU  •  БАЗОВЫЙ L4 (realm)")
        m._box_row()
        m._box_info(f"{m.DIM}Клиент ─mTLS─► realm Entry (RU) ─zero-copy TCP/UDP─►{m.NC}")
        m._box_info(f"{m.DIM}                              mita Exit (EU) ─► Интернет{m.NC}")
        m._box_row()
        m._box_kv("Сервис:", svc_str)
        ls_s = (str(r["listen_start"]) if r["listen_start"] == r["listen_end"]
                else f"{r['listen_start']}-{r['listen_end']}")
        m._box_kv("Порты (listen):", f"{m.YELLOW}{ls_s}/{r['protocol']}{m.NC}")
        m._box_kv("Exit-ов:", f"{len(exits)} {m.DIM}(в ротации {alive}){m.NC}")
        m._box_kv("Юзеров ссылок:", str(len(r.get("users", []))))
        m._box_kv("Балансировка:", "roundrobin" if r.get("balance") else
                  "active-backup")
        preset = r.get("preset") or "basic"
        if r.get("pattern_custom"):
            preset = "custom"
        m._box_kv("Обфускация Exit:", preset)
        m._box_kv("Время NTP:", f"{ntp_col}{ntp_desc}{m.NC} "
                  f"{m.DIM}(критично на Exit){m.NC}")
        m._box_row()
        m._box_item("1", "⚙  Параметры релея (порты/протокол/баланс/обфускация)")
        m._box_item("2", "🧩  Exit-ноды")
        m._box_item("3", "👥  Пользователи ссылок")
        m._box_item("4", "🔄  Применить (realm + порты + сервис)")
        m._box_item("5", "🏥  Health check (пробы Exit-ов + фейловер)")
        m._box_item("6", "📊  Статус")
        m._box_item("7", "🔗  Ссылки для клиентов (Karing/Nekobox/JSON/QR)")
        m._box_sep()
        m._box_item("8", "⏸  Деактивировать (сервис+порты; данные сохранить)")
        m._box_item("M", "🔧  Режим каскада (realm / egress / hop)")
        m._box_sep()
        m._box_item("Q", "← Назад в меню Mieru")
        m._box_bot(); print()

        try:
            ch = proto_ask(f"{m.CYAN}Выбор: {m.NC}", c=True).strip().lower()
        except ProtoCancelled:
            return False

        if ch == "1":
            _params_menu(st)
        elif ch == "2":
            _exits_menu(st)
        elif ch == "3":
            _users_menu(st)
        elif ch == "4":
            if not _active_realm_exits(r):
                print("  Нет включённых Exit-ов — добавьте через [2].")
                m._pause()
                continue
            ok = apply_realm(st)
            print(f"  {'✓ применено' if ok else '⚠ apply не удался (см. выше)'}")
            if ok:
                _show_realm_links(st)
            else:
                m._pause()
        elif ch == "5":
            res = realm_health(st, verbose=True)
            if not res.get("checked"):
                print("  Нет включённых Exit-ов.")
            m._pause()
        elif ch == "6":
            _show_realm_status(st)
        elif ch == "7":
            _show_realm_links(st, pick_user=True)
        elif ch == "8":
            stop_realm(st)
            print("  Деактивировано (данные сохранены).")
            m._pause()
        elif ch == "m":
            from chimera.modules import mieru_cascade
            if mieru_cascade._select_mode(st):
                return True
        elif ch in ("q", ""):
            return False
