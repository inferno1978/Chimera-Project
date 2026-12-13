"""
chimera/modules/awg_diagnose.py
───────────────────────────────────────────────────────────────────────────────
Диагностика AmneziaWG standalone.

Проверки:
  1. Kernel module: lsmod amnezia, awg --version
  2. Sysctl: ip_forward, BBR, буферы (idempotent check)
  3. UFW: наличие правила для AWG-порта
  4. Service: systemctl is-active awg-quick@awg0
  5. Tunnel: awg show (peers + handshakes + transfer)
  6. Carrier-compare: сравнение текущих JC/JMIN/JMAX/I1 с профилем оператора
"""
from __future__ import annotations

import re
from pathlib import Path

from .awg_constants import (
    AWGS_BIN, AWGS_QUICK_BIN, AWGS_INTERFACE, AWGS_SYSTEMD_AWG_QUICK,
    AWGS_SERVER_CONF, AWGS_SYSCTL_TARGETS, AWGS_SYSCTL_MIN_KEYS,
    AWGS_DEFAULT_PORT,
)
from .awg_state import awgs_state_load, awgs_state_is_installed
from .awg_presets import awgs_presets_compare_with_carrier, awgs_presets_list
from .awg_apply import (
    awgs_service_status, awgs_show_handshakes, awgs_interface_address,
)
from .awg_hw_tuning import awgs_sysctl_get


def _core_module():
    import importlib
    return importlib.import_module("chimera._core")


# ── Отдельные проверки ──────────────────────────────────────────────────────

def _diag_kernel_module() -> dict:
    """Проверка DKMS-модуля."""
    core = _core_module()
    r = core._run(["lsmod"], capture=True, check=False)
    has_module = "amnezia" in r.stdout
    # Версия
    r2 = core._run([AWGS_BIN, "--version"], capture=True, check=False)
    version = r2.stdout.strip() if r2.returncode == 0 else ""
    return {
        "ok":       has_module,
        "status":   "OK" if has_module else "FAIL",
        "module":   "amnezia" if has_module else "не загружен",
        "version":  version,
    }


def _diag_sysctl() -> list:
    """Проверка sysctl-настроек.

    Семантика сравнения:
      • AWGS_SYSCTL_MIN_KEYS (буферы BBR) — «минимум»: current >= target → OK;
        значение выше рекомендованного — это норма (например 128МБ при цели 7.5МБ),
        а не повод для предупреждения;
      • остальные ключи (fq, bbr, forwarding-флаги) — точное соответствие.
    """
    core = _core_module()
    results = []
    for key, target in AWGS_SYSCTL_TARGETS.items():
        # IPv6 forwarding — пропускаем если IPv6 выключен
        if key == "net.ipv6.conf.all.forwarding":
            r = core._run(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"],
                          capture=True, check=False)
            if r.stdout.strip() == "1":
                results.append({
                    "key":     key,
                    "current": "n/a (IPv6 disabled)",
                    "target":  str(target),
                    "status":  "SKIP",
                })
                continue
        current = awgs_sysctl_get(key)
        if key in AWGS_SYSCTL_MIN_KEYS:
            # Буферы: достаточно current >= target; выше — только лучше.
            # Нечисловое/пустое значение (sysctl недоступен) → WARN, не падаем.
            try:
                ok = int(str(current).strip()) >= int(target)
            except (TypeError, ValueError):
                ok = False
        else:
            ok = str(current) == str(target)
        results.append({
            "key":     key,
            "current": current or "(не задано)",
            "target":  str(target),
            "mode":    "min" if key in AWGS_SYSCTL_MIN_KEYS else "exact",
            "status":  "OK" if ok else "WARN",
        })
    return results


def _diag_ufw(port: int) -> dict:
    """Проверка UFW-правила для AWG-порта."""
    core = _core_module()
    r = core._run(["ufw", "status"], capture=True, check=False)
    if r.returncode != 0 or "inactive" in r.stdout.lower():
        return {"ok": True, "status": "SKIP", "msg": "UFW неактивен"}
    has_rule = f"{port}/udp" in r.stdout
    return {
        "ok":      has_rule,
        "status":  "OK" if has_rule else "WARN",
        "msg":     f"UFW {'разрешён' if has_rule else 'НЕ разрешён'} UDP {port}",
    }


def _diag_service() -> dict:
    """Проверка статуса awg-quick@awg0."""
    status = awgs_service_status()
    return {
        "ok":      status["active"],
        "status":  "OK" if status["active"] else "FAIL",
        "active":  status["active"],
        "enabled": status["enabled"],
    }


def _diag_tunnel() -> dict:
    """Проверка туннеля (через awg show)."""
    output = awgs_show_handshakes()
    if not output:
        return {"ok": False, "status": "WARN", "msg": "awg show пуст"}
    # Считаем peers с handshake
    peer_count = output.count("peer: ")
    handshake_count = output.count("latest handshake")
    return {
        "ok":          True,
        "status":      "OK",
        "peers":       peer_count,
        "handshakes":  handshake_count,
        "raw":         output[:500],  # обрезаем для отчёта
    }


def _diag_live_subnet() -> str:
    """Подсеть из ЖИВОГО awg0 (fallback при утерянном state).

    Инцидент 09.11.2026: при вайпе state диагностика проверяла
    MASQUERADE/маршрут для ДЕФОЛТНОЙ 10.66.66.0/24 при реальной
    подсети иной — ложная тревога «ОТСУТСТВУЕТ — клиенты не получат
    интернет!» на каскад-entry с живым туннелем. State — не истина
    в последней инстанции: при его потере смотрим на интерфейс.

    (Свой парсинг, а не awgs_interface_address: та возвращает адрес
    БЕЗ префикса, а для сети нужен CIDR целиком.)
    """
    core = _core_module()
    r = core._run(["ip", "-4", "-o", "address", "show", "dev", AWGS_INTERFACE],
                  capture=True, check=False)
    for line in r.stdout.splitlines():
        # '5: awg0 inet 172.16.82.1/24 scope global awg0'
        tokens = line.split()
        if "inet" in tokens:
            cidr = tokens[tokens.index("inet") + 1]
            if "/" in cidr:
                try:
                    import ipaddress
                    return str(ipaddress.ip_interface(cidr).network)
                except ValueError:
                    continue
    return ""


def _awgs_parse_listen_port(conf_text: str):
    """ListenPort из текста конфига — КАК его применяет AmneziaWG/wg-quick
    (порт bivlked v6.3.2, manage_amneziawg.sh):

      • ключ в любом регистре (listenport = ...);
      • комментарий после значения отбрасывается
        (ListenPort = 51820 # ...);
      • при нескольких строках ListenPort побеждает ПОСЛЕДНЯЯ (так
        применяет конфиг движок — setconf спускается по строкам);
      • «51820=x» и прочее нечисловое — не порт, строка пропускается;
      • строки без '=' не рассматриваются.

    Возвращает int или None (директивы нет / все некорректны).
    """
    port = None
    for line in (conf_text or "").splitlines():
        s = line.split("#", 1)[0].strip()      # inline-комментарий
        if "=" not in s:
            continue
        key, _, val = s.partition("=")
        if key.strip().lower() != "listenport":
            continue
        val = val.strip()
        if val.isdigit():                      # '51820=x' / '' — мимо
            port = int(val)                    # последняя валидная побеждает
    return port


def _diag_live_port() -> int:
    """ListenPort из живого awg0.conf (fallback при утерянном state;
    0 — конфига нет/директивы нет). Парсинг — wg-quick-семантика
    (_awgs_parse_listen_port: комментарий, регистр, последняя строка)."""
    try:
        parsed = _awgs_parse_listen_port(AWGS_SERVER_CONF.read_text())
        return parsed if parsed is not None else 0
    except Exception:
        pass
    return 0


def _diag_masq_covering_src(stdout: str, subnet: str):
    """Источник первого MASQUERADE-правила, покрывающего подсеть.

    Инцидент 09.11.2026 (каскад-entry, follow-up): awg-nat helper
    ставит ШИРОКОЕ 172.16.0.0/12 → WAN, а подсеть ноды —
    172.16.82.0/24; легаси-строковый grep '172.16.82' не матчит
    '172.16.0.0/12' → ложный FAIL при живом NAT. Честно: в каждой
    MASQUERADE-строке первый IP-подобный токен = ИСТОЧНИК правила
    (в выводе -L … -n источник идёт раньше адресата; в -S первым
    идёт -s), покрытие = ip_network(subnet).subnet_of(источник).

    Возвращает CIDR-строку источника покрывающего правила или None;
    '0.0.0.0/0' — catch-all (на наших деплоях это SNAT в каскадный
    туннель awgN: покрывает всё, но РФ-direct-плечу не помогает).
    Конкретное/широкое правило ПРЕДПОЧТИТЕЛЬНЕЕ catch-all (на каскад-1
    awg1-catch-all стоит в POSTROUTING РАНЬШЕ широкого 172.16.0.0/12 —
    первый-покрывший обманывал бы «только туннелем»): catch-all
    возвращается лишь когда конкретного покрытия нет.

    Тонкости формата -L -v (live-баги с каскад-1, iptables 1.8.10 nft):
      • /32-источник печатается БЕЗ суффикса («10.202.54.22») — голый
        IP трактуем как /32, иначе первым «слэшевым» токеном окажется
        адресат 0.0.0.0/0 и правило «покроет» всё;
      • непокрывающее правило (docker 172.17.0.0/16 первым в
        POSTROUTING) НЕ обрывает поиск — смотрим все строки;
      • MASQUERADE без адресов (голое -o awg1 в -S) — не покрывает.
    """
    import ipaddress
    try:
        want = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return None
    catch_all_hit = None
    for line in stdout.splitlines():
        if "MASQUERADE" not in line:
            continue
        src = None
        for tok in line.split():
            try:
                if "/" in tok:
                    src = ipaddress.ip_network(tok, strict=False)
                else:
                    src = ipaddress.ip_network(tok + "/32", strict=False)
            except ValueError:
                continue  # не адрес (pkts/bytes/ifaces/«/*»…) — дальше
            break  # первый адрес строки = источник правила
        if src is None or src.version != want.version \
                or not want.subnet_of(src):
            continue
        if str(src) == "0.0.0.0/0":
            if catch_all_hit is None:
                catch_all_hit = "0.0.0.0/0"
            continue  # ищем конкретное/широкое правило дальше
        return str(src)
    return catch_all_hit


def _diag_masq_covers(stdout: str, subnet: str) -> bool:
    """Покрывает ли какое-нибудь MASQUERADE-правило подсеть (bool-обёртка
    над _diag_masq_covering_src)."""
    return _diag_masq_covering_src(stdout, subnet) is not None


def _diag_is_cascade_entry(state: dict) -> bool:
    """Каскад-entry ли нода («режим В») — для честной семантики
    MASQUERADE-проверки.

    Инцидент 09.11.2026 (follow-up): на каскад-entry отсутствие
    ЛОКАЛЬНОГО MASQUERADE не лишает клиентов интернета — зарубежный
    трафик форвардится awg0 → awg1 и NATится на EXIT-ноде; локальный
    MASQ на entry нужен только РФ-направлениям (клиентские подсети РФ
    ходят через основного провайдера, oif=WAN). Поэтому для entry
    отсутствие MASQ — WARN «отвалится RU-direct», а не FAIL «клиенты
    без интернета».

    Первично cascade_role из state; при вайпе state (корень инцидента
    awg-state 72568b4) — живой сигнал: awg-quick@awg1 active
    (клиентский туннель к exit существует только на entry-ноде).
    """
    if state.get("cascade_role") == "entry":
        return True
    core = _core_module()
    r = core._run(["systemctl", "is-active", "awg-quick@awg1"],
                  capture=True, check=False)
    return r.stdout.strip().lower().startswith("active")


def _diag_nat_routing() -> dict:
    """
    Проверка NAT/MASQUERADE + ip_forward + маршрутизации.
    КРИТИЧНО: без этого 'подключение есть, но интернета нет'.

    Каскад-осознанность (FIX 09.11.2026, follow-up): для каскад-entry
    локальный MASQUERADE не является условием интернета клиентов
    (зарубежный трафик NATится на exit) — отсутствие даёт WARN про
    РФ-направления, а не FAIL; покрытие правила проверяется по
    IP-сетям (subnet_of), а не строковым grep.
    """
    core = _core_module()
    from .awg_constants import AWGS_INTERFACE
    from .awg_state import awgs_state_load
    state = awgs_state_load()
    # FIX 09.11.2026: subnet/port из state доверяем только при живом
    # state; при утерянном — из живой системы (интерфейс/awg0.conf).
    subnet = state.get("subnet", "")
    live_subnet = ""
    if not subnet:
        live_subnet = _diag_live_subnet()
        subnet = live_subnet
    if not subnet:
        subnet = "10.66.66.0/24"

    checks = []

    # 1. ip_forward
    r = core._run(["sysctl", "-n", "net.ipv4.ip_forward"],
                  capture=True, check=False)
    ip_fwd = r.stdout.strip()
    checks.append({
        "name":    "ip_forward",
        "ok":      ip_fwd == "1",
        "status":  "OK" if ip_fwd == "1" else "FAIL",
        "msg":     f"net.ipv4.ip_forward = {ip_fwd} (нужно 1)",
    })

    # 2. MASQUERADE правило (каскад-осознанно, FIX 09.11.2026)
    r = core._run(["iptables", "-t", "nat", "-L", "POSTROUTING", "-n", "-v"],
                  capture=True, check=False)
    # Покрытие честным матчингом сетей: широкое 172.16.0.0/12 → WAN
    # покрывает подсеть ноды; если state-подсеть не покрыта — вторая
    # попытка живой подсетью awg0 (stale state).
    covered_src = _diag_masq_covering_src(r.stdout, subnet)
    if covered_src is None:
        live = live_subnet or _diag_live_subnet()
        if live and live != subnet \
                and _diag_masq_covering_src(r.stdout, live) is not None:
            covered_src = _diag_masq_covering_src(r.stdout, live)
            subnet = live  # в сообщениях — реально покрытая подсеть
    if covered_src is not None and covered_src != "0.0.0.0/0":
        # конкретное/широкое правило (наш кейс: -s <subnet>|172.16.0.0/12
        # -o WAN) — покрывает и туннельное, и РФ-direct-плечо
        checks.append({
            "name":    "MASQUERADE",
            "ok":      True,
            "status":  "OK",
            "msg":     f"MASQUERADE для {subnet}: есть",
        })
    elif covered_src is not None and _diag_is_cascade_entry(state):
        # только catch-all SNAT в каскадный туннель (awgN): зарубежный
        # интернет клиентов жив, но РФ-направления (direct через
        # провайдера entry) без локального MASQ работать не будут
        checks.append({
            "name":    "MASQUERADE",
            "ok":      True,
            "status":  "WARN",
            "msg":     (f"MASQUERADE для {subnet}: только catch-all SNAT "
                        f"в каскадный туннель — зарубежный интернет "
                        f"клиентов жив, но РФ-направления (direct через "
                        f"провайдера entry) отваливаются — systemctl "
                        f"restart awg-nat"),
        })
    elif covered_src is not None:
        # standalone/exit с catch-all — покрывает всё, честно «есть»
        checks.append({
            "name":    "MASQUERADE",
            "ok":      True,
            "status":  "OK",
            "msg":     f"MASQUERADE для {subnet}: есть (catch-all)",
        })
    elif _diag_is_cascade_entry(state):
        checks.append({
            "name":    "MASQUERADE",
            "ok":      True,
            "status":  "WARN",
            "msg":     (f"MASQUERADE для {subnet}: не найден — для "
                        f"каскад-entry НЕ критичен (зарубежный интернет "
                        f"клиентов NATится на exit-ноде); отваливаются "
                        f"только РФ-направления (direct через провайдера "
                        f"entry) — как правило лечится "
                        f"systemctl restart awg-nat"),
        })
    else:
        checks.append({
            "name":    "MASQUERADE",
            "ok":      False,
            "status":  "FAIL",
            "msg":     f"MASQUERADE для {subnet}: ОТСУТСТВУЕТ — клиенты не получат интернет!",
        })

    # 3. FORWARD правило (awg0 → anywhere)
    r = core._run(["iptables", "-L", "FORWARD", "-n", "-v"],
                  capture=True, check=False)
    has_fwd = AWGS_INTERFACE in r.stdout and "ACCEPT" in r.stdout
    checks.append({
        "name":    "FORWARD",
        "ok":      has_fwd,
        "status":  "OK" if has_fwd else "WARN",
        "msg":     f"FORWARD через {AWGS_INTERFACE}: {'разрешён' if has_fwd else 'не найден (может быть в дефолтной политике)'}",
    })

    # 4. Маршрут к подсети awg0
    r = core._run(["ip", "route", "show"], capture=True, check=False)
    has_route = subnet in r.stdout or AWGS_INTERFACE in r.stdout
    if has_route:
        route_hint = "есть"
    else:
        # state-aware подсказка (2026-10-16, кейс тестировщика AWG 3.1):
        # у мёртвого туннеля нет ни маршрута, ни адреса — легаси-подсказка
        # «должен быть /24 не /32» сбивала с толку (баг /32 починен ещё
        # 09.07, c2a7f79; свежая установка всегда пишет /24). Если адрес
        # на awg0 отсутствует — это userspace-стаб awg-quick, который
        # поднимает link, но не назначает адрес.
        addr = awgs_interface_address(AWGS_INTERFACE)
        if addr:
            route_hint = (f"ОТСУТСТВУЕТ при адресе {addr} на интерфейсе — "
                          f"ip route show; journalctl -u {AWGS_SYSTEMD_AWG_QUICK}")
        else:
            route_hint = (f"ОТСУТСТВУЕТ — туннель без адреса "
                          f"(userspace/стаб awg-quick?) — "
                          f"journalctl -u {AWGS_SYSTEMD_AWG_QUICK}")
    checks.append({
        "name":    "Route awg0",
        "ok":      has_route,
        "status":  "OK" if has_route else "FAIL",
        "msg":     f"Маршрут {subnet} dev {AWGS_INTERFACE}: {route_hint}",
    })

    # 5. rp_filter (предупреждение, не блок)
    r = core._run(["sysctl", "-n", f"net.ipv4.conf.{AWGS_INTERFACE}.rp_filter"],
                  capture=True, check=False)
    rp = r.stdout.strip() if r.returncode == 0 else "?"
    checks.append({
        "name":    "rp_filter",
        "ok":      rp in ("0", "2"),
        "status":  "OK" if rp in ("0", "2") else "WARN",
        "msg":     f"rp_filter {AWGS_INTERFACE} = {rp} (0 или 2 — OK, 1 — может ломать NAT)",
    })

    has_fail = any(c["status"] == "FAIL" for c in checks)
    has_warn = any(c["status"] == "WARN" for c in checks)
    return {
        "ok":      not has_fail,
        "status":  "FAIL" if has_fail else ("WARN" if has_warn else "OK"),
        "checks":  checks,
    }


def _diag_carrier_compare(carrier: str) -> dict:
    """Сравнение текущих параметров с профилем оператора."""
    state = awgs_state_load()
    params = state.get("params", {})
    return awgs_presets_compare_with_carrier(params, carrier)


# ── Коллизии длин пакетов (порт bivlked awg_common.sh, v6.3.1+) ─────────────

def _parse_h_range(h_value) -> tuple:
    """H-значение (диапазон 'N-M' или одиночный int) → (lo, hi) | None."""
    hv = str(h_value or "").strip()
    m = re.match(r"^(\d+)-(\d+)$", hv)
    if m:
        lo, hi = int(m.group(1)), int(m.group(2))
        if hi >= lo:
            return (lo, hi)
        return (hi, lo)
    if hv.isdigit():
        v = int(hv)
        return (v, v)
    return None


def awgs_diag_size_collision_warnings(params: dict) -> list:
    """Проверка S1-S4 живого конфига на коллизии длин пакетов (v6.3.1+).

    Порт диагностики bivlked (awg_common.sh, разбор Г2.14 8 oct 2026):
      • пакеты данных, чья длина совпадает с init/response/cookie
        рукопожатием, молча теряются — доля зависит от ширины H-диапазона
        соответствующего сообщения (показываем >= 0.1%);
      • S4 = 16 — длина пакетов данных кратна 16 всегда, как у обычного
        WireGuard (признак виден);
      • S1 - S4 = 12 при H1, начинающемся с 0, — пакеты 113-128 байт
        теряются все (на проверяемом месте нулевая половина счётчика).

    При ненулевом ContentPaddingAddition (3.1) длину данных меняет CPA и
    коллизии длин не работают — проверка пропускается (как в апстриме).

    Возвращает список строк-предупреждений (пустой — всё чисто).
    """
    def _int(k):
        try:
            v = params.get(k)
            return int(v) if v is not None else None
        except (TypeError, ValueError):
            return None

    warnings: list = []
    cpa = params.get("content_padding_addition")
    try:
        cpa_nonzero = int(cpa) != 0
    except (TypeError, ValueError):
        cpa_nonzero = False
    if cpa_nonzero:
        # CPA != 0: длинный паддинг 3.1 меняет длины пакетов данных —
        # совпадения с рукопожатиями не строятся, проверка не нужна.
        return warnings

    from .awg_presets import _awgs_size_collisions
    s1, s2, s3, s4 = (_int("s1"), _int("s2"), _int("s3"), _int("s4"))
    if None in (s1, s2, s3, s4):
        return warnings

    fix = ("Обновите параметры обфускации (ротация в меню AWG) и раздайте "
           "клиентам перевыпущенные конфиги — S-параметры обязаны "
           "совпадать на сервере и клиентах.")

    # S4 = 16 — признак голого WireGuard по кратности длины (v6.3.1)
    if s4 == 16:
        warnings.append(
            f"S4 = 16: длина пакетов данных (S4 + 32 + 16k) кратна 16 при "
            f"любом k — как у обычного WireGuard, признак длины виден "
            f"цензору (S1-S4 = {s1}/{s2}/{s3}/{s4}). {fix}")

    h_map = (("init", "h1", "инициацией"),
             ("response", "h2", "ответом"),
             ("cookie", "h3", "cookie-ответом"))
    for cls, h_key, name in h_map:
        hr = _parse_h_range(params.get(h_key))
        if hr is None:
            continue
        lo, hi = hr
        for c_cls, p in _awgs_size_collisions(s1, s2, s3, s4):
            if c_cls != cls:
                continue
            share = (hi - lo + 1) * 100.0 / 4294967296
            if share < 0.1:
                continue
            note = ""
            if cls == "response" and p == 64:
                note = (" На проверяемом месте у таких пакетов лежит номер "
                        "получателя, он постоянен на сессию: в части сессий "
                        "теряются все такие пакеты, в остальных ни одного.")
            warnings.append(
                f"Пакеты данных с внутренним размером {p - 15}-{p} байт по "
                f"длине совпадают с {name} рукопожатия (S1-S4 = "
                f"{s1}/{s2}/{s3}/{s4}): каждая сторона в среднем молча "
                f"теряет около {share:.2f}% таких пакетов.{note} {fix}")

    # S1 - S4 = 12 + H1 с нулём в начале диапазона: пакеты 113-128 байт
    # совпадают с инициацией, на проверяемом месте — нулевая половина
    # счётчика, теряются ВСЕ такие пакеты (разбор Г2.14 в апстриме).
    hr1 = _parse_h_range(params.get("h1"))
    if (s1 - s4 == 12 and hr1 is not None and hr1[0] == 0):
        warnings.append(
            f"Пакеты данных с внутренним размером 113-128 байт по длине "
            f"совпадают с инициацией рукопожатия, а H1 начинается с 0 "
            f"(S1-S4 = {s1}/{s2}/{s3}/{s4}): на проверяемом месте у них "
            f"нулевая половина счётчика, и каждая сторона теряет все такие "
            f"пакеты. {fix}")

    return warnings


def _diag_size_collisions() -> dict:
    """Секция полного отчёта: коллизии длин S1-S4 живого конфига."""
    state = awgs_state_load()
    params = state.get("params", {})
    warns = awgs_diag_size_collision_warnings(params)
    if warns:
        return {"status": "WARN", "warnings": warns}
    return {"status": "OK",
            "warnings": ["Коллизий длин пакетов нет (S1-S4 проверены)"]}


def _diag_protocol_version() -> dict:
    """диагностика версии протокола (2.0 / 3.1).

    Проверки:
      • version — версия из state ("2.0" | "3.1");
      • conf_directives — соответствие: при 3.1 awg0.conf обязан содержать
        9 транспортных директив (HeaderProtectionKey и т.д.);
      • tools_support — поддерживают ли локальные amneziawg-tools 3.1
        (через awgs_supports_awg31, только для 3.1);
      • params_31 — при 3.1: S1-S4 ≥ 12, I1 = <r N>.

    Статусы: OK / WARN / FAIL (как в остальных секциях отчёта).
    """
    from .awg_protocol import (
        awg_normalize_version, awg_protocol_label, AWG31_DIRECTIVE_NAMES,
    )
    core = _core_module()
    state = awgs_state_load()
    version = awg_normalize_version(state.get("protocol_version", "2.0"))
    result = {
        "version": version,
        "label": awg_protocol_label(version),
        "checks": [],
    }

    result["checks"].append(
        ("OK", f"Версия протокола: {awg_protocol_label(version)}"))

    if version == "3.1":
        # 1. Директивы в awg0.conf
        try:
            from .awg_constants import AWGS_SERVER_CONF
            conf = AWGS_SERVER_CONF.read_text() if AWGS_SERVER_CONF.exists() else ""
            missing = [d for d in AWG31_DIRECTIVE_NAMES.values()
                       if f"{d} = " not in conf]
            if missing:
                result["checks"].append(
                    ("FAIL", f"awg0.conf не содержит 3.1-директивы: "
                             f"{', '.join(missing)} — перезапустите ротацию "
                             f"обфускации или переустановите AWG 3.1"))
            else:
                result["checks"].append(
                    ("OK", "Все 9 транспортных директив 3.1 в awg0.conf"))
        except Exception as e:
            result["checks"].append(("WARN", f"Не удалось прочитать awg0.conf: {e}"))

        # 2. Поддержка инструментами
        try:
            from .awg_compat import awgs_supports_awg31
            if awgs_supports_awg31():
                result["checks"].append(
                    ("OK", "amneziawg-tools поддерживают директивы 3.1"))
            else:
                result["checks"].append(
                    ("FAIL", "amneziawg-tools НЕ поддерживают 3.1 — обновите: "
                             "apt update && apt install --only-upgrade "
                             "amneziawg-tools amneziawg-dkms (PPA amnezia/ppa)"))
        except Exception as e:
            result["checks"].append(("WARN", f"Детект 3.1-инструментов: {e}"))

        # 3. Параметры (S1-S4 >= 12, I1 = <r N>)
        params = state.get("params", {})
        try:
            bad_s = [k.upper() for k in ("s1", "s2", "s3", "s4")
                     if not (isinstance(params.get(k), int) and params[k] >= 12)]
            if bad_s:
                result["checks"].append(
                    ("WARN", f"S-паддинг < 12 ({', '.join(bad_s)}) — "
                             f"HeaderProtectionKey требует S1-S4 >= 12; "
                             f"запустите ротацию обфускации"))
            i1 = str(params.get("i1", ""))
            if not (i1.startswith("<r ") and i1.endswith(">")):
                result["checks"].append(
                    ("WARN", f"I1='{i1[:24]}' не в 3.1-формате '<r N>' — "
                             f"запустите ротацию обфускации"))
        except Exception as e:
            result["checks"].append(("WARN", f"Проверка параметров 3.1: {e}"))

    return result


# ── Полный diagnostic-отчёт ────────────────────────────────────────────────

def awgs_diagnose_full(carrier: str = "") -> dict:
    """
    Полный diagnostic-отчёт.
    Возвращает dict со всеми проверками.
    """
    core = _core_module()
    state = awgs_state_load()
    # FIX 09.11.2026: при утерянном state порт берём из живого awg0.conf
    # (было: дефолт 51820 → ложный WARN в UFW-чеке при реальном порту ином)
    port = state.get("port") or _diag_live_port() or AWGS_DEFAULT_PORT

    report = {
        "installed":     awgs_state_is_installed(),
        "protocol":      _diag_protocol_version(),
        "kernel":        _diag_kernel_module(),
        "sysctl":        _diag_sysctl(),
        "ufw":           _diag_ufw(port),
        "service":       _diag_service(),
        "nat_routing":   _diag_nat_routing(),
        "tunnel":        _diag_tunnel(),
        # Коллизии длин S1-S4 (порт диагностики bivlked v6.3.1+): молчаная
        # потеря части пакетов данных при неудачном наборе параметров.
        "size_collisions": _diag_size_collisions(),
    }

    if carrier:
        report["carrier_compare"] = _diag_carrier_compare(carrier)

    return report


# ── TUI-МЕНЮ ────────────────────────────────────────────────────────────────

def do_awg_diagnose_menu() -> None:
    """TUI-меню диагностики."""
    core = _core_module()
    _box_top = core._box_top
    _box_row = core._box_row
    _box_sep = core._box_sep
    _box_bottom = core._box_bottom
    _box_item = core._box_item
    info = core.info
    warn = core.warn
    GREEN, NC, RED, YELLOW, CYAN, DIM, BOLD = (
        core.GREEN, core.NC, core.RED, core.YELLOW, core.CYAN, core.DIM, core.BOLD
    )

    print()
    # Выбор carrier для сравнения — рамочный список (канон
    # _awgs_prompt_protocol_version; до кейса стилизации был плоский print).
    presets = awgs_presets_list()
    _box_top("СРАВНЕНИЕ С ОПЕРАТОРОМ (CARRIER)")
    _box_row()
    _box_row(f"  {DIM}Сравнит текущие параметры обфускации с профилем{NC}")
    _box_row(f"  {DIM}оператора и покажет отличия в отчёте ниже.{NC}")
    _box_row()
    for i, p in enumerate(presets, 1):
        _box_item(str(i) if i < 10 else "0", p)
    _box_item("Q", "Пропустить сравнение (Enter)")
    _box_bottom()
    carrier_ch = core._box_ask("Выбор")
    carrier = ""
    if carrier_ch:
        try:
            idx = int(carrier_ch) - 1
            if 0 <= idx < len(presets):
                carrier = presets[idx]
        except ValueError:
            pass

    info("Запуск диагностики AmneziaWG standalone...")

    report = awgs_diagnose_full(carrier=carrier)

    # Вывод отчёта
    _box_top(f"Diagnostic report")
    _box_row()

    # Installed
    if report["installed"]:
        _box_row(f"  {GREEN}●{NC} Standalone AWG установлен")
    else:
        # FIX 09.11.2026: отличаем «не установлен» от «STATE УТЕРЯН при
        # живом туннеле» (инцидент: peers=39, handshakes=38, каскад жив,
        # панель показывала «НЕ установлен» — юзер не мог ни клиентов,
        # ни каскад, ни backup).
        # FIX 16.11.2026: добавлен вид потери "stub" — файл есть, JSON
        # валиден, но installed нет при живом awg0.conf (RMW-писатель
        # поверх потери; живые каскады 1/2 10.11).
        from .awg_state import awgs_state_loss_reason
        _loss = awgs_state_loss_reason()
        _t = report.get("tunnel") or {}
        _peers_live = _t.get("peers") or 0
        _svc_live = (report.get("service") or {}).get("active")
        _state_lost = (_loss in ("corrupt", "missing", "stub")
                       and (_peers_live or _svc_live or AWGS_SERVER_CONF.exists()))
        if _loss == "corrupt":
            _box_row(f"  {RED}●{NC} STATE ПОВРЕЖДЁН (JSON не читается)")
        if _loss == "stub":
            _box_row(f"  {RED}●{NC} STATE — СТАБ без installed "
                     f"(потеря, похороненная RMW-писателем)")
        if _state_lost:
            _box_row(f"  {RED}●{NC} Standalone AWG НЕ установлен в state, НО "
                     f"туннель жив (peers={_peers_live}) — state утерян.")
            _box_row(f"    {YELLOW}→ Восстановление: AWG-меню → пункт 9{NC}")
        else:
            _box_row(f"  {RED}●{NC} Standalone AWG НЕ установлен")
    _box_sep()

    # Protocol version (2.0 / 3.1)
    pv = report.get("protocol", {})
    for status, msg in pv.get("checks", []):
        icon = {"OK": "✅", "WARN": "⚠️", "FAIL": "❌"}.get(status, "•")
        _box_row(f"  {icon} {msg}")
    _box_sep()

    # Kernel
    k = report["kernel"]
    icon = "✅" if k["ok"] else "❌"
    _box_row(f"  {icon} Kernel module: {k['module']} {k.get('version', '')}")
    _box_sep()

    # Sysctl
    _box_row(f"  {BOLD}Sysctl:{NC}")
    for s in report["sysctl"]:
        if s["status"] == "OK":
            icon = "✅"
            color = GREEN
        elif s["status"] == "WARN":
            icon = "⚠️"
            color = YELLOW
        else:
            icon = "⏭️"
            color = DIM
        # Буферы показываем как минимум (min), остальные — точная цель (target)
        tgt = f"min: {s['target']}" if s.get("mode") == "min" else f"target: {s['target']}"
        _box_row(f"    {icon} {s['key']}: {color}{s['current']}{NC} ({tgt})")
    _box_sep()

    # UFW
    u = report["ufw"]
    if u["status"] == "SKIP":
        _box_row(f"  ⏭️ UFW: {u['msg']}")
    else:
        icon = "✅" if u["ok"] else "⚠️"
        _box_row(f"  {icon} UFW: {u['msg']}")
    _box_sep()

    # Service
    s = report["service"]
    icon = "✅" if s["ok"] else "❌"
    state_str = "active" if s["active"] else "INACTIVE"
    enabled_str = "enabled" if s["enabled"] else "DISABLED"
    _box_row(f"  {icon} Service awg-quick@awg0: {state_str}, {enabled_str}")
    _box_sep()

    # Tunnel
    t = report["tunnel"]
    if t["status"] == "OK":
        _box_row(f"  ✅ Tunnel: peers={t['peers']}, handshakes={t['handshakes']}")
    else:
        _box_row(f"  ⚠️ Tunnel: {t.get('msg', 'нет данных')}")
    _box_sep()

    # NAT / Routing (КРИТИЧНО для интернета у клиентов)
    nr = report["nat_routing"]
    _box_row(f"  {BOLD}NAT / Routing:{NC} {'✅' if nr['ok'] else '❌'}")
    for c in nr["checks"]:
        if c["status"] == "OK":
            icon = "✅"
            color = GREEN
        elif c["status"] == "WARN":
            icon = "⚠️"
            color = YELLOW
        else:
            icon = "❌"
            color = RED
        _box_row(f"    {icon} {color}{c['name']}{NC}: {c['msg']}")
    _box_sep()

    # Size collisions (S1-S4, порт диагностики bivlked v6.3.1+)
    sc = report.get("size_collisions") or {}
    _box_row(f"  {BOLD}Коллизии длин (S1-S4):{NC}")
    for w in sc.get("warnings", []):
        icon = "⚠️" if sc.get("status") == "WARN" else "✅"
        _box_row(f"    {icon} {DIM}{w}{NC}" if sc.get("status") == "OK" else f"    {icon} {w}")
    _box_sep()

    # Carrier compare (если выбран)
    if "carrier_compare" in report:
        cc = report["carrier_compare"]
        if cc.get("ok"):
            _box_row(f"  {BOLD}Carrier compare ({cc['carrier']}):{NC} {GREEN}{cc['status']}{NC}")
        else:
            _box_row(f"  {BOLD}Carrier compare ({cc.get('carrier', '?')}):{NC} {RED}{cc.get('status', 'ERROR')}{NC}")
        if "error" in cc:
            _box_row(f"    {RED}{cc['error']}{NC}")
        else:
            for name, status, msg in cc.get("checks", []):
                if status == "OK":
                    icon = "✅"
                    color = GREEN
                elif status == "WARN":
                    icon = "⚠️"
                    color = YELLOW
                else:
                    icon = "❌"
                    color = RED
                _box_row(f"    {icon} {color}{name}{NC}: {msg}")
        _box_sep()

    # Подсказки
    _box_row(f"  {DIM}Подсказки:{NC}")
    _box_row(f"    {DIM}• Лог: journalctl -u {AWGS_SYSTEMD_AWG_QUICK} -n 50{NC}")
    _box_row(f"    {DIM}• Конфиг: {AWGS_SERVER_CONF}{NC}")
    _box_row(f"    {DIM}• Awg show: {AWGS_BIN} show {AWGS_INTERFACE}{NC}")
    _box_bottom()
