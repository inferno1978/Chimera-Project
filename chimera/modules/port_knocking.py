"""
chimera/modules/port_knocking.py
───────────────────────────────────────────────────────────────────────────────
Port Knocking — динамический ACL для защиты VPN-портов (443, 9443) от
интернет-сканеров (Censys, Shodan) и пассивного DPI-фингерпринтинга.

Концепция:
  • iptables/ip6tables DROP by default на защищаемом порту (например :443)
  • Каждый SYN-пакет трекается через `recent` iptables-модуль
  • После N SYN за W секунд → IP добавляется в ipset `xray_knocked`
    (или `xray_knocked6` для IPv6) с TTL
  • Если IP в `xray_knocked`/`xray_knocked6` → SYN ACCEPTED → handshake
  • Whitelist IPs в существующем ipset `clients_wl_v4` → обходят knocking
    (приоритет, только IPv4 — whitelist модуль хранит IPv4)
  • Существующие `xray_manual_ban`/`xray_manual_ban6` ipsets → DROP независимо
    от knocking

ИНТЕГРАЦИЯ С БЛОКИРОВКАМИ (bug 1.1, дек.2026 — архитектурный конфликт):
  Терминальный ACCEPT для xray_knocked стоял в INPUT ВЫШЕ переходов в
  ufw-цепочки → любой IP из базы SCANNERS-BLOCK (rkn-guard: РКН/ТСПУ/
  сканеры) или бана AutoBan, сделавший стандартные TCP-ретраи (2+ SYN),
  попадал в xray_knocked и получал ACCEPT на TCP 443, физически не доходя
  до проверок rkn-guard и AutoBan. Теперь PK сам дропает эти базы ВЫШЕ
  своего knocked-ACCEPT (порядок ниже): сканер/забаненный «стучится»,
  но SYN падает на guard-правиле, до recent-трекинга дело не доходит.
  • SCANNERS-BLOCK-V4/V6 — сеты rkn-guard, УСЛОВНОЕ правило (только если
    сет существует на момент apply — iptables -I падает на отсутствующем
    сете). rkn-guard, установленный ПОЗЖЕ PK, лениво дотягивает правило
    через pk_ensure_guard_rules() (hook из rkn_guard._rg_install_flow);
    иначе — следующий re-apply PK (смена параметров/портов/pk_follow_port).
  • xray_autoban — контейнер банов AutoBan: СОЗДАЁТСЯ этим модулем при
    install (hash:ip, без timeout — баны бессрочные), наполняет/чистит
    autoban.py (ipset add/del + сверка с state при каждом прогоне cron).
    Правило ставится всегда (сет гарантированно существует) → бан AutoBan
    действует на защищённом порту немедленно и переживает re-apply PK.
    _pk_remove() сет НЕ уничтожает (данные autoban), как и clients_wl/
    xray_manual_ban. Reboot: баны в сете восстанавливаются ДО iptables-
    restore через /etc/iptables/ipset-boot.conf (см. _pk_persist) —
    autoban обновляет снапшот после каждой мутации сета.

Порядок правил iptables (приоритет — позиция в INPUT; tiers сверху вниз):
  1. INSERT 1: -m set --match-set xray_manual_ban src -j DROP    (бан от ipban.py)
  2. INSERT 2: -m set --match-set xray_autoban src    -j DROP    (бан от autoban.py)
  3. INSERT 3: -m set --match-set clients_wl_v4 src   -j ACCEPT  (wl от user_ip_whitelist.py)
  4. INSERT 4: -m set --match-set SCANNERS-BLOCK-V4 src -j DROP  (rkn-guard; УСЛОВНО)
  5. INSERT 5: -m set --match-set xray_knocked src    -j ACCEPT  (кто постучался)
  6. INSERT:   --syn -m recent --name KNOCK{port} --set           (трекать SYN; перед ufw-цепочками)
  7. INSERT:   --syn -m recent --rcheck --seconds W --hitcount N
              -j SET --add-set xray_knocked src                    (повысить до knocked)
  8. INSERT:   --syn -j DROP                                       (default deny)

  Семантика порядка (first-match-wins):
    баны (ipban + autoban) → whitelist клиентов → сканеры rkn-guard →
    knocked → recent-трекинг → default deny.
  Баны не обходятся ничем; clients_wl остаётся рабочим «аварийным выходом»
  для доверенных клиентов из подсетей, попавших в базы сканеров (кейс
  мобильных операторов в AS-сетях ТСПУ) — wl-ACCEPT стоит ВЫШЕ
  SCANNERS-BLOCK; rkn-guard-совместимость на защищённом порту держится
  именно на этом порядке.

Аналогично для ip6tables (IPv6):
  1. INSERT 1: -m set --match-set xray_manual_ban6 src -j DROP
  2. INSERT 2: -m set --match-set SCANNERS-BLOCK-V6 src -j DROP   (rkn-guard; УСЛОВНО)
  3. INSERT 3: -m set --match-set xray_knocked6 src    -j ACCEPT
  4. INSERT:   --syn -m recent --name KNOCK{port}v6 --set
  5. INSERT:   --syn -m recent --rcheck ... -j SET --add-set xray_knocked6 src
  6. INSERT:   --syn -j DROP

  (IPv6-клиенты не в wl-правиле knocking'а — модуль user_ip_whitelist
   хранит v4/v6 в раздельных сетах; knocking-цепочка здесь IPv4-only.
   xray_autoban в v6 отсутствует: autoban сканирует error.log только
   по IPv4-паттерну.)

UFW-конфликт:
  При install: ufw delete allow <port>/tcp (убирает ACCEPT :port от UFW,
  чтобы knocking-правила не обходились через UFW chain).
  При remove: ufw allow <port>/tcp comment "chimera-vless VLESS REALITY :<port>"
  (восстанавливает IPv4+IPv6 ACCEPT от UFW).

ТРАНЗАКЦИОННОСТЬ (инцидент 02.12.2026, каскад RU→NL, причина B):
  Установка была «наполовину»: сняли ufw allow 443/tcp, но iptables-
  правила knocking (-m recent, ipset xray_knocked) НЕ применились →
  порт 443 закрыт для всех. Теперь:
    • ДО снятия UFW — проба применимости правил в цепочке-песочнице
      CHIMERA-PK-PROBE (_pk_probe_rules): отказ → отмена установки,
      UFW не трогаем, state не включаем;
    • падение ЛЮБОГО шага ПОСЛЕ снятия UFW → полный откат через
      _pk_remove(): правила сняты, ipsets destroyed, ufw allow
      восстановлен, state enabled=false — финальное состояние
      согласовано (state.json ⇔ firewall).

Точка входа из _core.py:
    from chimera.modules.port_knocking import do_manage_port_knocking
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# ── Цвета ─────────────────────────────────────────────────────────────────────
def _detect_colors() -> dict:
    _light = os.environ.get("VLESS_THEME", "").lower() == "light"
    if sys.stdout.isatty():
        if _light:
            return dict(
                RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[0;33m',
                CYAN='\033[0;34m', BLUE='\033[0;35m', BOLD='\033[1m',
                DIM='\033[2m', WHITE='\033[0;30m', NC='\033[0m',
            )
        else:
            return dict(
                RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[1;33m',
                CYAN='\033[0;36m', BLUE='\033[0;34m', BOLD='\033[1m',
                DIM='\033[2m', WHITE='\033[1;37m', NC='\033[0m',
            )
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BLUE',
                            'BOLD', 'DIM', 'WHITE', 'NC')}

_C = _detect_colors()
RED    = _C['RED'];   GREEN  = _C['GREEN'];  YELLOW = _C['YELLOW']
CYAN   = _C['CYAN'];  BLUE   = _C['BLUE'];   BOLD   = _C['BOLD']
DIM    = _C['DIM'];   WHITE  = _C['WHITE'];  NC     = _C['NC']

# ── Пути и константы ──────────────────────────────────────────────────────────
_PK_STATE_FILE = Path("/var/lib/xray-installer/port_knocking.json")
_PK_LOG_FILE   = Path("/var/log/chimera.log")

# ipset-имена:
#   `xray_knocked`    — СОЗДАЁТСЯ этим модулем (с TTL timeout), IPv4
#   `xray_knocked6`   — СОЗДАЁТСЯ этим модулем (с TTL timeout), IPv6 (family inet6)
#   `xray_autoban`    — СОЗДАЁТСЯ этим модулем (контейнер банов AutoBan,
#                       без timeout; наполняет autoban.py — см. шапку, bug 1.1)
#   `clients_wl_v4`   — уже существует (user_ip_whitelist.py) — читаем, не трогаем
#   `xray_manual_ban`  — уже существует (ipban.py) — читаем, не трогаем
#   `xray_manual_ban6` — может существовать (ipban.py для IPv6) — читаем, не трогаем
#   `SCANNERS-BLOCK-V4/V6` — могут существовать (rkn_guard.py) — читаем,
#                       не трогаем; правило по ним УСЛОВНОЕ (сет есть → ставим)
_PK_KNOCKED_SET       = "xray_knocked"
_PK_KNOCKED_SET_V6    = "xray_knocked6"   # IPv6 ipset name
_PK_MANUAL_BAN_SET    = "xray_manual_ban"
_PK_MANUAL_BAN_SET_V6 = "xray_manual_ban6"  # IPv6 manual ban
_PK_WL_SET            = "clients_wl_v4"   # ipmask-1: старый monolithic clients_wl переименован в v4/v6
# Интеграционные сеты блокировок (bug 1.1): их DROP обязан стоять ВЫШЕ
# knocked-ACCEPT, иначе брандмауэрные базы обходятся через knocking.
_PK_AUTOBAN_SET       = "xray_autoban"      # контейнер банов AutoBan (создаём сами)
_PK_SCANNERS_SET      = "SCANNERS-BLOCK-V4"   # сеты rkn-guard (может не быть)
_PK_SCANNERS_SET_V6   = "SCANNERS-BLOCK-V6"   # сеты rkn-guard (может не быть)

# Comment-маркер для всех iptables/ip6tables-правил модуля — для идемпотентной
# установки и безопасной очистки при remove(): ищем/удаляем только свои правила.
# IPv6 rules use suffixed comments like "chimera-port-knocking:DROP-ban6" —
# grep by tag substring works for both.
_PK_COMMENT_TAG = "chimera-port-knocking"

# Цепочка-песочница для пробы применимости правил ДО снятия UFW
# (инцидент 02.12.2026, причина B — см. _pk_probe_rules).
_PK_PROBE_CHAIN = "CHIMERA-PK-PROBE"

# ── Дефолты (с объяснениями) ──────────────────────────────────────────────────
# knock_count = 3       — покрывает Linux/macOS/iOS ретраи (обычно 4 ретрая SYN):
#                         1-й и 2-й SYN "стучат", 3-й — повышает до xray_knocked,
#                         4-й — уже ACCEPT по INSERT-правилу #3 → handshake.
# knock_window_sec = 10 — достаточно для exponential backoff ретраев SYN.
# whitelist_ttl_sec = 3600 — 1 час: баланс между безопасностью (TTL истекает,
#                         сканер не сможет повторно использовать открытый порт)
#                         и удобством (клиент не стучит каждые 5 минут).
_DEFAULT_KNOCK_COUNT       = 3
_DEFAULT_KNOCK_WINDOW_SEC  = 10
_DEFAULT_WHITELIST_TTL_SEC = 3600
_DEFAULT_PORTS             = [443]
_DEFAULT_LOG_SUCCESS       = False


def _pk_default_state() -> dict:
    """Возвращает дефолтное состояние модуля."""
    return {
        "enabled":           False,
        "ports":             list(_DEFAULT_PORTS),
        "knock_count":       _DEFAULT_KNOCK_COUNT,
        "knock_window_sec": _DEFAULT_KNOCK_WINDOW_SEC,
        "whitelist_ttl_sec": _DEFAULT_WHITELIST_TTL_SEC,
        "log_success":       _DEFAULT_LOG_SUCCESS,
        "installed_at":      "",
    }


# ── Логирование ────────────────────────────────────────────────────────────────
def _log(level: str, msg: str) -> None:
    """Пишет в /var/log/chimera.log с префиксом [PK]."""
    try:
        _PK_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with _PK_LOG_FILE.open("a") as f:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            clean = re.sub(r'\033\[[0-9;]*m', '', msg)
            f.write(f"[{ts}] [{level}] [PK] {clean}\n")
    except Exception:
        pass


def _success(msg: str) -> None: print(f"{GREEN}[OK]{NC}    {msg}"); _log("SUCCESS", msg)
def _warn(msg: str)    -> None: print(f"{YELLOW}[WARN]{NC}  {msg}"); _log("WARN", msg)
def _info(msg: str)    -> None: print(f"{CYAN}[INFO]{NC}  {msg}"); _log("INFO", msg)
def _err(msg: str)     -> None: print(f"{RED}[ERR]{NC}   {msg}"); _log("ERR", msg)


# ── TG-уведомления (делегируем в _core через importlib) ───────────────────────
def _tg_notify_event(event: str, detail: str = "") -> None:
    """Лёгкая делегация в _core._tg_notify_event; no-op если _core недоступен."""
    try:
        import importlib
        _core = importlib.import_module("chimera._core")
        _core._tg_notify_event(event, detail)
    except Exception:
        pass  # TG не настроен или _core недоступен


# ── Вспомогательные ───────────────────────────────────────────────────────────
def _run(cmd: list, capture: bool = False, check: bool = False,
         quiet: bool = False, timeout: int = 30) -> subprocess.CompletedProcess:
    """subprocess.run без исключений (таймаут/отсутствие бинарника → rc!=0)."""
    kw: dict = {"check": check}
    if capture:
        kw.update(capture_output=True, text=True, encoding="utf-8", errors="replace")
    elif quiet:
        kw.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        return subprocess.run(cmd, **kw, timeout=timeout)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return subprocess.CompletedProcess(cmd, 126, "", "")


def _cmd_str(cmd: list) -> str:
    """Строковое представление команды для логов (с shlex.quote)."""
    return " ".join(shlex.quote(str(c)) for c in cmd)


# ── STATE ──────────────────────────────────────────────────────────────────────
def _pk_state_load() -> dict:
    """Загружает state из JSON. При ошибке/отсутствии — дефолт.

    Мержит с дефолтами: поля, добавленные в более поздних версиях модуля,
    получают дефолтные значения, если отсутствуют в файле (обратная совместимость).
    """
    try:
        if _PK_STATE_FILE.exists():
            data = json.loads(_PK_STATE_FILE.read_text())
            if isinstance(data, dict):
                merged = _pk_default_state()
                merged.update(data)
                return merged
    except Exception:
        pass
    return _pk_default_state()


def _pk_state_save(state: dict) -> None:
    """Сохраняет state в JSON с chmod 0600."""
    try:
        _PK_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        _PK_STATE_FILE.write_text(json.dumps(state, indent=2, ensure_ascii=False))
        _PK_STATE_FILE.chmod(0o600)
    except Exception as e:
        _log("ERR", f"_pk_state_save failed: {e}")


# ── Валидация ──────────────────────────────────────────────────────────────────
def _pk_validate_int(value, lo: int, hi: int, name: str) -> "tuple[bool, str]":
    """Проверка что value — int в диапазоне [lo, hi]. Возвращает (ok, msg)."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return False, f"{name}: должно быть целое число"
    if not (lo <= v <= hi):
        return False, f"{name}: должно быть в диапазоне [{lo}, {hi}]"
    return True, ""


def _pk_validate(state: dict) -> list:
    """Возвращает список ошибок (пустой если state валиден)."""
    errors: list[str] = []
    ok, msg = _pk_validate_int(state.get("knock_count"), 1, 20, "knock_count")
    if not ok:
        errors.append(msg)
    ok, msg = _pk_validate_int(state.get("knock_window_sec"), 1, 300,
                               "knock_window_sec")
    if not ok:
        errors.append(msg)
    ok, msg = _pk_validate_int(state.get("whitelist_ttl_sec"), 60,
                               86400 * 30, "whitelist_ttl_sec")
    if not ok:
        errors.append(msg)
    ports = state.get("ports", [])
    if not isinstance(ports, list):
        errors.append("ports: должно быть списком")
    else:
        for p in ports:
            ok, msg = _pk_validate_int(p, 1, 65535, "port")
            if not ok:
                errors.append(msg)
                break
    return errors


# ── iptables rules ─────────────────────────────────────────────────────────────
def _pk_recent_name(port: int) -> str:
    """Имя recent-таблицы для порта (уникальное per-port, IPv4).

    xt_recent имеет глобальный лимит на размер таблицы (ip_list_tot, default 100).
    Уникальное имя per-port (KNOCK443, KNOCK9443) позволяет независимо трекать
    SYN на разных портах без взаимных коллизий.
    """
    return f"KNOCK{port}"


def _pk_recent_name_v6(port: int) -> str:
    """Имя recent-таблицы для порта (IPv6).

    Должно отличаться от IPv4-имени, т.к. xt_recent использует отдельные таблицы
    для ip6tables (разное пространство имён в /proc/net/xt_recent).
    """
    return f"KNOCK{port}v6"


def _pk_build_iptables_rules(port: int, state: dict) -> list:
    """Строит список iptables rule descriptors для порта (IPv4).

    Возвращает list of dicts:
      {"op": "insert", "pos": 1, "spec": [...]}   # iptables -I INPUT <pos> <spec>
      {"op": "append", "spec": [...]}             # iptables -A INPUT <spec>

    Порядок INSERT — tiers (bug 1.1: блокировки ВЫШЕ knocked-ACCEPT):
      1 = DROP для xray_manual_ban   (бан ipban — высший приоритет)
      2 = DROP для xray_autoban      (бан AutoBan — не обходится knocking'ом)
      3 = ACCEPT для clients_wl      (wl обходит knocking И SCANNERS-BLOCK —
                                      аварийный выход для доверенных клиентов
                                      из подсетей сканеров)
      4 = DROP для SCANNERS-BLOCK-V4 (базы rkn-guard; УСЛОВНОЕ правило —
                                      install пропускает его, если сета нет)
      5 = ACCEPT для xray_knocked    (кто успешно постучался)
    Порядок APPEND (выполняются после INSERT, для "упавших сквозь" пакетов):
      6 = recent --set              (записать SYN в recent-таблицу)
      7 = recent --rcheck + add-set (если N SYN за W сек → добавить в xray_knocked)
      8 = --syn -j DROP              (default deny для остальных SYN)

    spec — полный список аргументов после `iptables` и `-I/-A INPUT [pos]`.
    Используется одним и тем же кодом для `-C` check и `-I`/`-A` execution
    (позиция для `-C` не нужна — iptables ищет по spec во всей цепочке).
    Относительный порядок сохраняется при любых skip'ах (позиции возрастают
    по ходу применения), pk_ensure_guard_rules() строит spec'ы отсюда же —
    единый источник идемпотентного -C.
    """
    knock_count  = int(state["knock_count"])
    knock_window = int(state["knock_window_sec"])
    recent_name  = _pk_recent_name(port)
    port_str     = str(port)

    base    = ["-p", "tcp", "--dport", port_str]
    comment = ["-m", "comment", "--comment", _PK_COMMENT_TAG]

    # ── INSERT rules (priority: баны > wl > сканеры > knocked) ───────────────
    insert_rules = [
        # 1. DROP для ipset xray_manual_ban (бан от ipban.py — высший приоритет)
        {"op": "insert", "pos": 1,
         "spec": base + ["-m", "set", "--match-set", _PK_MANUAL_BAN_SET, "src",
                         "-j", "DROP"] + comment},
        # 2. DROP для ipset xray_autoban (бан от autoban.py — bug 1.1: баны
        #    AutoBan жили в ufw-user-input/INPUT НИЖЕ терминального ACCEPT
        #    для xray_knocked и обходились 2+ SYN-ретраями)
        {"op": "insert", "pos": 2,
         "spec": base + ["-m", "set", "--match-set", _PK_AUTOBAN_SET, "src",
                         "-j", "DROP"] + comment},
        # 3. ACCEPT для ipset clients_wl_v4 (whitelist от user_ip_whitelist.py)
        {"op": "insert", "pos": 3,
         "spec": base + ["-m", "set", "--match-set", _PK_WL_SET, "src",
                         "-j", "ACCEPT"] + comment},
        # 4. DROP для ipset SCANNERS-BLOCK-V4 (базы РКН/ТСПУ/сканеров от
        #    rkn_guard.py — bug 1.1; УСЛОВНОЕ правило: install пропускает
        #    его при отсутствии сета, pk_ensure_guard_rules() дотягивает
        #    после поздней установки rkn-guard)
        {"op": "insert", "pos": 4,
         "spec": base + ["-m", "set", "--match-set", _PK_SCANNERS_SET, "src",
                         "-j", "DROP"] + comment},
        # 5. ACCEPT для ipset xray_knocked (кто успешно постучался)
        {"op": "insert", "pos": 5,
         "spec": base + ["-m", "set", "--match-set", _PK_KNOCKED_SET, "src",
                         "-j", "ACCEPT"] + comment},
    ]

    # ── APPEND rules (track → promote → drop) ────────────────────────────────
    append_rules = [
        # 6. Записать каждый SYN в recent-таблицу KNOCK{port}
        #    (без -j target: recent match только обновляет таблицу, пакет
        #     продолжает падать ниже по цепочке)
        {"op": "append",
         "spec": base + ["--syn",
                         "-m", "recent", "--name", recent_name, "--set"] + comment},
        # 7. Если N SYN за W секунд → добавить src в xray_knocked (с TTL)
        #    FIX (Bug 5): iptables-nft (nf_tables backend) не поддерживает
        #    `-m set --add-set` — нужно использовать target SET:
        #    `-j SET --add-set xray_knocked src`
        #    (пакет продолжает падать ниже по цепочке → правило 8 его
        #     дропнет; но IP уже в xray_knocked, следующий SYN попадёт
        #     в INSERT #5 и будет ACCEPT)
        {"op": "append",
         "spec": base + ["--syn",
                         "-m", "recent", "--name", recent_name,
                         "--rcheck", "--seconds", str(knock_window),
                         "--hitcount", str(knock_count),
                         "-j", "SET", "--add-set", _PK_KNOCKED_SET,
                         "src"] + comment},
        # 8. Default deny: DROP всех остальных SYN на этом порту
        {"op": "append",
         "spec": base + ["--syn", "-j", "DROP"] + comment},
    ]

    return insert_rules + append_rules


def _pk_build_ip6tables_rules(port: int, state: dict) -> list:
    """Строит список ip6tables rule descriptors для порта (IPv6).

    Аналог _pk_build_iptables_rules, но для IPv6:
      • Использует xray_manual_ban6 / xray_knocked6 ipsets
      • DROP для SCANNERS-BLOCK-V6 (rkn-guard; УСЛОВНОЕ правило — bug 1.1)
      • Использует KNOCK{port}v6 recent-имя (отдельное пространство имён)
      • Без clients_wl_v4 (whitelist модуль не сконфигурирован)
      • Без xray_autoban (autoban сканирует error.log только по IPv4)
      • Comment имеет суффикс :...6 для отладки

    Возвращает 6 rules (3 INSERT + 3 APPEND).
    """
    knock_count  = int(state["knock_count"])
    knock_window = int(state["knock_window_sec"])
    recent_name  = _pk_recent_name_v6(port)
    port_str     = str(port)

    base = ["-p", "tcp", "--dport", port_str]

    # ── INSERT rules (priority: ban6 > сканеры6 > knocked6; no wl6/ab6) ──────
    insert_rules = [
        # 1. DROP для ipset xray_manual_ban6 (IPv6 бан)
        {"op": "insert", "pos": 1,
         "spec": base + ["-m", "set", "--match-set", _PK_MANUAL_BAN_SET_V6, "src",
                         "-j", "DROP",
                         "-m", "comment", "--comment",
                         f"{_PK_COMMENT_TAG}:DROP-ban6"]},
        # 2. DROP для ipset SCANNERS-BLOCK-V6 (базы rkn-guard — bug 1.1;
        #    УСЛОВНОЕ правило: install пропускает при отсутствии сета)
        {"op": "insert", "pos": 2,
         "spec": base + ["-m", "set", "--match-set", _PK_SCANNERS_SET_V6, "src",
                         "-j", "DROP",
                         "-m", "comment", "--comment",
                         f"{_PK_COMMENT_TAG}:DROP-scanners6"]},
        # 3. ACCEPT для ipset xray_knocked6 (IPv6 postучавшие)
        {"op": "insert", "pos": 3,
         "spec": base + ["-m", "set", "--match-set", _PK_KNOCKED_SET_V6, "src",
                         "-j", "ACCEPT",
                         "-m", "comment", "--comment",
                         f"{_PK_COMMENT_TAG}:ACCEPT-knocked6"]},
    ]

    # ── APPEND rules (track → promote → drop) ────────────────────────────────
    append_rules = [
        # 4. Записать каждый SYN в recent-таблицу KNOCK{port}v6
        {"op": "append",
         "spec": base + ["--syn",
                         "-m", "recent", "--name", recent_name, "--set",
                         "-m", "comment", "--comment",
                         f"{_PK_COMMENT_TAG}:recent-set6"]},
        # 5. Если N SYN за W секунд → добавить src в xray_knocked6 (с TTL)
        #    FIX (Bug 5): используем -j SET --add-set (iptables-nft совместимо)
        {"op": "append",
         "spec": base + ["--syn",
                         "-m", "recent", "--name", recent_name,
                         "--rcheck", "--seconds", str(knock_window),
                         "--hitcount", str(knock_count),
                         "-j", "SET", "--add-set", _PK_KNOCKED_SET_V6, "src",
                         "-m", "comment", "--comment",
                         f"{_PK_COMMENT_TAG}:recent-check-add6"]},
        # 6. Default deny: DROP всех остальных SYN на этом порту
        {"op": "append",
         "spec": base + ["--syn", "-j", "DROP",
                         "-m", "comment", "--comment",
                         f"{_PK_COMMENT_TAG}:DROP-default6"]},
    ]

    return insert_rules + append_rules


def _pk_build_ipset_create_cmd(state: dict) -> list:
    """Команда создания ipset xray_knocked с TTL timeout (IPv4).

        ipset create xray_knocked hash:ip timeout 3600 -exist

    `-exist` flag — идемпотентность: не падает если set уже есть.
    FIX (Bug 4): используем `-exist` (с dash), не `exist`.
    """
    return ["ipset", "create", _PK_KNOCKED_SET, "hash:ip",
            "timeout", str(int(state["whitelist_ttl_sec"])), "-exist"]


def _pk_build_ipset_create_cmd_v6(state: dict) -> list:
    """Команда создания ipset xray_knocked6 с TTL timeout (IPv6, family inet6).

        ipset create xray_knocked6 hash:ip timeout 3600 family inet6 -exist

    `family inet6` обязателен для IPv6 ipset — должен быть указан при создании,
    после создания изменить нельзя. Поэтому отдельный set от IPv4.
    """
    return ["ipset", "create", _PK_KNOCKED_SET_V6, "hash:ip",
            "timeout", str(int(state["whitelist_ttl_sec"])),
            "family", "inet6", "-exist"]


def _pk_build_autoban_ipset_create_cmd() -> list:
    """Команда создания ipset xray_autoban — контейнера банов AutoBan (bug 1.1).

        ipset create xray_autoban hash:ip family inet maxelem 65536 -exist

    Отличия от xray_knocked:
      • БЕЗ timeout — баны AutoBan бессрочные (TTL не предусмотрен), снимает их
        только разбан (autoban del + сверка с state при каждом прогоне cron);
      • family inet — autoban сканирует error.log только по IPv4-паттерну;
      • maxelem 65536 — ёмкость как у сетов ipban (пер-IP, не подсети).

    Сет создаётся при каждом install идемпотентно (-exist): если autoban
    уже наполнял его — содержимое не трогаем. Наполняет/чистит autoban.py
    (ipset add/del + reconcile), PK только гарантирует наличие контейнера,
    чтобы DROP-правило по нему ставилось ВСЕГДА (не условно).
    """
    return ["ipset", "create", _PK_AUTOBAN_SET, "hash:ip",
            "family", "inet", "maxelem", "65536", "-exist"]


def _pk_rule_exists(spec: list, table: str = "iptables") -> bool:
    """Проверяет наличие правила через `<table> -C INPUT <spec>`.

    table = "iptables" (IPv4) или "ip6tables" (IPv6).
    """
    cmd = [table, "-C", "INPUT"] + spec
    return _run(cmd, quiet=True).returncode == 0


def _pk_ipset_exists(name: str) -> bool:
    """Существует ли ipset с указанным именем."""
    r = _run(["ipset", "list", name], capture=True)
    return r.returncode == 0


# ── Persistence (best-effort, без падения если tools отсутствуют) ────────────
def _pk_persist() -> None:
    """Сохраняет iptables/ip6tables-правила и ipset, чтобы пережить reboot.

    Best-effort: если netfilter-persistent/iptables-save/ipset save недоступны
    или нет прав на запись — молча пропускаем (правила не переживут reboot,
    но модуль можно повторно активировать через меню).
    """
    # iptables (IPv4)
    try:
        import shutil
        if shutil.which("netfilter-persistent"):
            _run(["netfilter-persistent", "save"], quiet=True)
        else:
            rules_path = Path("/etc/iptables/rules.v4")
            if rules_path.parent.exists():
                r = _run(["iptables-save"], capture=True)
                if r.returncode == 0 and r.stdout:
                    rules_path.write_text(r.stdout)
    except Exception:
        pass
    # ip6tables (IPv6)
    try:
        import shutil
        rules_path = Path("/etc/iptables/rules.v6")
        if rules_path.parent.exists():
            r = _run(["ip6tables-save"], capture=True)
            if r.returncode == 0 and r.stdout:
                rules_path.write_text(r.stdout)
    except Exception:
        pass
    # ipset (both IPv4 + IPv6)
    # Кейс окт.2026 №10: вместо legacy-аппенда в /etc/iptables/ipsets (файл
    # никто не читал при загрузке, а повторные аппенды дублировали
    # create-строки) — синхронизация /etc/iptables/ipset-boot.conf: его
    # восстанавливает telemt-iptables.service ПЕРВЫМ ExecStart, до
    # iptables-restore (иначе restore падает на --match-set по xray_knocked).
    try:
        from chimera.modules.ipset_boot_sync import sync_ipset_boot_conf
        sync_ipset_boot_conf()
    except Exception:
        pass


# ── Install / Remove ───────────────────────────────────────────────────────────
def _pk_find_rule_lines(table: str) -> list:
    """Возвращает номера строк правил с нашим comment-тегом в `<table> -L INPUT`.

    Алгоритм (Bug 1 fix):
      • `<table> -L INPUT --line-numbers -n` → вывод с номерами строк
      • Фильтруем строки с _PK_COMMENT_TAG (substring match — работает и для
        IPv4 cвойствa "chimera-port-knocking", и для IPv6 с суффиксами
        "chimera-port-knocking:DROP-ban6" и т.д.)
      • Извлекаем ведущее число (номер строки)
      • Сортируем по убыванию (bottom-up delete — чтобы номера строк не
        сдвигались при удалении)

    Возвращает list[int] отсортированный по убыванию.
    """
    r = _run([table, "-L", "INPUT", "--line-numbers", "-n"], capture=True)
    if r.returncode != 0:
        return []
    lines: list[int] = []
    for line in (r.stdout or "").splitlines():
        if _PK_COMMENT_TAG not in line:
            continue
        m = re.match(r"\s*(\d+)", line)
        if m:
            lines.append(int(m.group(1)))
    # Сортируем по убыванию — удаляем снизу вверх (номера не сдвигаются)
    return sorted(lines, reverse=True)


# ── Проба применимости правил ДО снятия UFW (инцидент 02.12.2026) ──────────────
# Прыжок INPUT -> цепочка UFW ("-j ufw-before-logging-input" и т.п.)
_PK_UFW_JUMP_RE = re.compile(r"-j\s+(ufw-[a-z-]+)")


def _pk_input_tail_pos(table: str = "iptables") -> int:
    """1-based позиция вставки knocking-правил ПЕРЕД цепочками UFW.

    Баг (07.12.2026): --syn -j DROP и recent-правила ставились в КОНЕЦ
    INPUT (-A), т.е. ПОСЛЕ ufw-цепочек. Любой ufw deny (DPI-detector,
    fail2ban) дропал пакет раньше, чем срабатывал порог knocking, — и
    забаненное устройство не могло постучаться после истечения TTL.

    Возвращает индекс первого INPUT-правила, прыгающего в ufw-*; если
    таких нет — позицию в конец цепочки (len+1). 0 — ошибка чтения
    (вызывающий падает обратно на -A, поведение до фикса).
    """
    r = _run([table, "-S", "INPUT"], capture=True)
    if r.returncode != 0:
        return 0
    pos = 0
    for line in (r.stdout or "").splitlines():
        if not line.startswith("-A INPUT"):
            continue
        pos += 1
        if _PK_UFW_JUMP_RE.search(line):
            return pos
    return pos + 1


def _pk_input_rule_count(table: str = "iptables") -> int:
    """Число живых правил INPUT (по `-S INPUT`), 0 при ошибке чтения.

    Нужно для клампа позиции INSERT в _pk_install: `iptables -I INPUT <pos>`
    валиден только при pos <= len+1 — на «тонких» цепочках (свежий VPS без
    ufw, 1-3 правила) фиксированные позиции 3..5 падали бы сами по себе,
    до применения knocking'а.
    """
    r = _run([table, "-S", "INPUT"], capture=True)
    if r.returncode != 0:
        return 0
    return sum(1 for line in (r.stdout or "").splitlines()
               if line.startswith("-A INPUT"))


def _pk_find_input_line(table: str, *fragments: str) -> int:
    """Номер строки (1-based) первого правила INPUT с нашим comment-тегом,
    содержащего ВСЕ fragments; 0 — не найдено.

    Используется pk_ensure_guard_rules() для поиска якоря (knocked-ACCEPT):
    `-L INPUT --line-numbers -n` показывает comment-тег правила и имена
    set'ов («match-set xray_knocked src»), номер строки = позиция вставки
    «напрямую над якорем». Фрагменты без `--`-префикса — чтобы совпадали
    и -L-формат (match-set …), и spec-формат (--match-set …).
    """
    r = _run([table, "-L", "INPUT", "--line-numbers", "-n"], capture=True)
    if r.returncode != 0:
        return 0
    for line in (r.stdout or "").splitlines():
        if _PK_COMMENT_TAG not in line:
            continue
        if all(f in line for f in fragments):
            m = re.match(r"\s*(\d+)", line)
            if m:
                return int(m.group(1))
    return 0


def _pk_probe_rules(state: dict) -> "tuple[bool, str]":
    """
    Проба применимости knocking-правил в цепочке-песочнице CHIMERA-PK-PROBE.

    Инцидент 02.12.2026 (каскад RU→NL, причина B): установка сняла
    `ufw allow 443/tcp`, но iptables-правила knocking (`-m recent`,
    `-j SET --add-set`, ipset `xray_knocked`) на этой системе НЕ
    применились (iptables-nft без xt_recent и т.п.) → порт закрыт для
    всех. Проба гоняет spec'ы первого порта в отдельной цепочке:
    создать → применить все spec'ы → удалить, ДО снятия UFW. Первый же
    отказ (exit code != 0) → установка отменяется, UFW не трогается.

    Вызывается ПОСЛЕ создания ipset'ов (spec'ы с --match-set / SET
    --add-set требуют живых сетов). Спеки структурно идентичны для всех
    портов (dport + имя recent-таблицы) — пробы первого порта достаточно.

    Возвращает (ok, first_error): ok=False → отмена установки, строка
    ошибки — для сообщения юзеру.
    """
    port = int((state.get("ports") or [443])[0])
    failures: list[str] = []
    # (таблица, builder, ipset'ы с зеркальным skip'ом как в install)
    # Интеграционные сеты (bug 1.1): SCANNERS-BLOCK-* — условные (rkn-guard
    # может быть не установлен); xray_autoban в skip НЕТ — install создаёт
    # контейнер ДО пробы, правило по нему пробуется всегда.
    for table, builder, skip_sets in (
        ("iptables",  _pk_build_iptables_rules,
         (_PK_MANUAL_BAN_SET, _PK_WL_SET, _PK_SCANNERS_SET)),
        ("ip6tables", _pk_build_ip6tables_rules,
         (_PK_MANUAL_BAN_SET_V6, _PK_SCANNERS_SET_V6)),
    ):
        specs: list[list] = []
        for rule in builder(port, state):
            spec = rule["spec"]
            if any(s in spec and not _pk_ipset_exists(s) for s in skip_sets):
                continue   # сета нет — реальный install это правило тоже
                           # пропустит, проба его не касается
            specs.append(spec)
        # Цепочка-песочница: убрать мусор от упавшей прошлой пробы
        _run([table, "-F", _PK_PROBE_CHAIN], quiet=True)
        _run([table, "-X", _PK_PROBE_CHAIN], quiet=True)
        r = _run([table, "-N", _PK_PROBE_CHAIN], capture=True)
        if r.returncode != 0:
            failures.append(f"{table} -N {_PK_PROBE_CHAIN} rc={r.returncode}: "
                            f"{(r.stderr or '').strip()[:80]}")
            continue
        try:
            for spec in specs:
                # -A (а не -I <pos>): для пробы важны match/target-модули,
                # не позиция — -I 3 в ПУСТУЮ цепочку падает сам по себе.
                rr = _run([table, "-A", _PK_PROBE_CHAIN] + spec, capture=True)
                if rr.returncode != 0:
                    failures.append(
                        f"{table} -A [{_cmd_str(spec[:8])}]: "
                        f"{(rr.stderr or '').strip()[:80]}")
                    break   # первого отказа достаточно — модуля нет
        finally:
            _run([table, "-F", _PK_PROBE_CHAIN], quiet=True)
            _run([table, "-X", _PK_PROBE_CHAIN], quiet=True)
    if failures:
        return False, failures[0]
    return True, ""


def _pk_install(state: dict) -> bool:
    """Устанавливает ipset + iptables + ip6tables-правила для всех портов.

    FIX (Bug 2): сначала вызывает _pk_remove() чтобы удалить ВСЕ старые правила
    (даже если порядок был нарушен), потом ставит свежие правила в правильном
    порядке. Идемпотентно — повторный install полностью пересоздаёт состояние.

    FIX (Bug 3): для каждого порта удаляет UFW-правило `allow <port>/tcp` —
    иначе UFW ACCEPT'ит :port ДО достижения knocking-правил, делая knocking
    бесполезным. При remove UFW восстанавливается.

    ТРАНЗАКЦИОННОСТЬ (инцидент 02.12.2026, каскад RU→NL, причина B):
    раньше «частичная установка лучше чем ничего» — при падении правил
    ПОСЛЕ снятия ufw allow порт оставался ЗАКРЫТЫМ для всех (ufw снят,
    knocking-правил нет). Теперь установка атомарна:
      • ДО снятия UFW — проба применимости правил (_pk_probe_rules)
        в цепочке-песочнице: отказ → отмена, UFW не трогается, state
        не включается, ipset'ы за собой сносятся;
      • падение ЛЮБОГО шага ПОСЛЕ снятия UFW → полный откат через
        _pk_remove(): правила сняты, ipsets destroyed, `ufw allow`
        восстановлен, state enabled=false — финальное состояние
        согласовано (state.json ⇔ firewall).

    Шаги:
      1. Валидация state.
      2. _pk_remove() — очистка всех старых правил + восстановление UFW
         (для старого набора портов).
      3. Создаём ipset xray_knocked (IPv4) — идемпотентно через `-exist`.
      4. Создаём ipset xray_knocked6 (IPv6, family inet6) — идемпотентно.
      5. Создаём ipset xray_autoban (контейнер банов AutoBan, bug 1.1) —
         идемпотентно; существующее содержимое (если autoban уже наполнял)
         НЕ трогаем. Благодаря этому DROP-правило по xray_autoban ставится
         ВСЕГДА (не условно) и бан AutoBan не обходится через knocking.
      6. ПРОБА правил (_pk_probe_rules) в песочнице ДО снятия UFW:
         отказ → отмена установки (UFW не трогали, state не включён).
      7. Для каждого порта:
         a. ufw delete allow <port>/tcp (Bug 3 fix)
         b. iptables-правила IPv4 (5 INSERT в начало + 3 INSERT перед
            ufw-цепочками, см. _pk_input_tail_pos) — skip clients_wl_v4 /
            xray_manual_ban / SCANNERS-BLOCK-V4 если соответствующий ipset
            не существует (условные интеграционные сеты); позиция INSERT
            клампится в длину цепочки (тонкие цепочки без ufw);
            идемпотентно через -C check.
         c. ip6tables-правила IPv6 (3 INSERT в начало + 3 INSERT перед
            ufw-цепочками) — skip xray_manual_ban6 / SCANNERS-BLOCK-V6
            если ipset не существует; идемпотентно через -C.
      8. Ошибка применения правил после 7a → полный откат (_pk_remove,
         UFW-allow восстановлен, state enabled=false), установка провалена.
      9. Сохраняем state (enabled=True, installed_at=сейчас).
      10. _pk_persist() для survive reboot.
    """
    errors = _pk_validate(state)
    if errors:
        _err(f"State invalid: {errors[0]}")
        return False

    if not state.get("ports"):
        _warn("No ports configured — nothing to install")
        return False

    # 1. Bug 2 fix: clean ALL old rules first (correct order every time).
    #    _pk_remove loads state from disk (old state), removes old rules,
    #    restores UFW for old ports, saves state with enabled=False.
    _pk_remove()

    # 2. Создаём ipset xray_knocked (IPv4, идемпотентно через -exist)
    ipset_cmd = _pk_build_ipset_create_cmd(state)
    r = _run(ipset_cmd, capture=True)
    if r.returncode != 0:
        _err(f"ipset create (IPv4) failed: {(r.stderr or '').strip()[:120]}")
        return False
    _log("INFO", f"ipset {_PK_KNOCKED_SET} ready "
                 f"(timeout={state['whitelist_ttl_sec']}s)")

    # 3. Создаём ipset xray_knocked6 (IPv6, family inet6, идемпотентно)
    ipset_cmd_v6 = _pk_build_ipset_create_cmd_v6(state)
    r = _run(ipset_cmd_v6, capture=True)
    if r.returncode != 0:
        _err(f"ipset create (IPv6) failed: {(r.stderr or '').strip()[:120]}")
        # транзакционность: IPv4-set уже создан шагом выше — сносим за собой
        _run(["ipset", "flush", _PK_KNOCKED_SET], quiet=True)
        _run(["ipset", "destroy", _PK_KNOCKED_SET], quiet=True)
        return False
    _log("INFO", f"ipset {_PK_KNOCKED_SET_V6} ready (family inet6, "
                 f"timeout={state['whitelist_ttl_sec']}s)")

    # 3.5. Создаём ipset xray_autoban — контейнер банов AutoBan (bug 1.1).
    #      Идемпотентно (-exist): если сет уже существует и наполнялся
    #      autoban'ом — содержимое не трогаем. Сет НЕ уничтожается ни при
    #      откате, ни при _pk_remove — данные принадлежат autoban (как
    #      clients_wl_v4 / xray_manual_ban). Гарантия наличия контейнера
    #      → DROP-правило по нему ставится безусловно, баны AutoBan
    #      действуют на защищённом порту сразу после первого бана.
    r = _run(_pk_build_autoban_ipset_create_cmd(), capture=True)
    if r.returncode != 0:
        _err(f"ipset create ({_PK_AUTOBAN_SET}) failed: "
             f"{(r.stderr or '').strip()[:120]}")
        _run(["ipset", "flush", _PK_KNOCKED_SET], quiet=True)
        _run(["ipset", "destroy", _PK_KNOCKED_SET], quiet=True)
        _run(["ipset", "flush", _PK_KNOCKED_SET_V6], quiet=True)
        _run(["ipset", "destroy", _PK_KNOCKED_SET_V6], quiet=True)
        return False
    _log("INFO", f"ipset {_PK_AUTOBAN_SET} ready (контейнер банов AutoBan)")

    # 4. ПРОБА применимости правил ДО снятия UFW (инцидент 02.12.2026,
    #    причина B): iptables -m recent / -j SET / --match-set могут не
    #    применяться на этом ядре/бэкенде (iptables-nft без xt_recent и
    #    т.п.). Раньше это выяснялось ПОСЛЕ снятия ufw allow → порт
    #    закрыт для всех. Отказ пробы → отмена установки, UFW НЕ трогаем,
    #    state НЕ включаем, ipset'ы за собой сносим.
    probe_ok, probe_err = _pk_probe_rules(state)
    if not probe_ok:
        _err(f"Port knocking: правила НЕ применимы на этой системе "
             f"({probe_err}). Установка отменена ДО снятия UFW — порт "
             f"остаётся открытым как был, state не включён "
             f"(инцидент 02.12.2026, причина B).")
        for set_name in (_PK_KNOCKED_SET, _PK_KNOCKED_SET_V6):
            _run(["ipset", "flush", set_name], quiet=True)
            _run(["ipset", "destroy", set_name], quiet=True)
        return False

    # 5. Bug 3 fix: для каждого порта удаляем UFW-правило allow <port>/tcp.
    #    ufw delete removes BOTH IPv4 and IPv6 rules for that port.
    #    Затем устанавливаем knocking-правила (IPv4 + IPv6).
    #    ТРАНЗАКЦИОННОСТЬ: падение применения правил ПОСЛЕ 5a → полный
    #    откат после цикла (шаг 6 ниже) — порт не остаётся закрытым.
    installed_rules = 0
    failed_specs: list[str] = []
    for port in state["ports"]:
        # 5a. Delete UFW allow rule for this port (Bug 3 fix)
        r_ufw = _run(["ufw", "delete", "allow", f"{port}/tcp"], quiet=True)
        if r_ufw.returncode not in (0, 126):
            # 126 = нет бинарника (ufw не установлен) — не наша забота.
            # Иная ошибка (ufw жив, но правило не снялось) — knocking
            # обходится через UFW-ACCEPT: логируем, не валит установку.
            _log("WARN", f"ufw delete allow {port}/tcp "
                         f"rc={r_ufw.returncode}: "
                         f"{(r_ufw.stderr or '').strip()[:80]}")

        # 5b. Install iptables (IPv4) rules — идемпотентно через -C.
        #     Кламп позиции: на «тонких» цепочках (свежий VPS без ufw)
        #     -I INPUT <pos> с pos > len+1 падает; мин(pos, len+1) держит
        #     установку живой, относительный порядок PK-правил сохраняется
        #     (позиции применяются по возрастанию, каждое правило до этого
        #     сдвигает низ цепочки вниз).
        live_v4 = _pk_input_rule_count("iptables")
        # bug 1.1 (доделка): позиции guard-INSERT'ов нумеруются ДИНАМИЧЕСКИ
        # по факту применения, а не статически из builder'а — при skip'е
        # правила (нет сета SCANNERS-BLOCK) статический pos оставлял дыру:
        # knocked-ACCEPT уезжал ПОД ufw-цепочки (после ufw-before-logging),
        # а хвостовой default-deny DROP вставлялся ВЫШЕ него — knocking
        # умирал целиком (SYN дропался до достижения knocked-ACCEPT).
        # Динамическая нумерация сохраняет tier-порядок шапки при любых
        # skip'ах: баны → wl → сканеры → knocked → хвосты → ufw.
        guard_seq_v4 = 0
        for rule in _pk_build_iptables_rules(port, state):
            # Skip xray_manual_ban rule if ipset doesn't exist on this server
            if _PK_MANUAL_BAN_SET in rule["spec"] and \
                    not _pk_ipset_exists(_PK_MANUAL_BAN_SET):
                _info(f"Skipping {_PK_MANUAL_BAN_SET} rule — ipset not "
                      f"found (configure IP ban in ipban TUI to enable)")
                continue
            # Skip clients_wl rule if ipset doesn't exist on this server
            if _PK_WL_SET in rule["spec"] and not _pk_ipset_exists(_PK_WL_SET):
                _info(f"Skipping {_PK_WL_SET} rule — ipset not found "
                      f"(configure whitelist in chimera TUI to enable)")
                continue
            # Skip SCANNERS-BLOCK-V4 rule if rkn-guard not installed (bug 1.1:
            # сет появляется только при установке rkn-guard; позднее правило
            # дотянет pk_ensure_guard_rules() из rkn_guard._rg_install_flow)
            if _PK_SCANNERS_SET in rule["spec"] and \
                    not _pk_ipset_exists(_PK_SCANNERS_SET):
                _info(f"Skipping {_PK_SCANNERS_SET} rule — ipset not found "
                      f"(install rkn-guard [RG] to enable)")
                continue
            if _pk_rule_exists(rule["spec"], "iptables"):
                continue  # уже есть — пропускаем (идемпотентность)
            if rule["op"] == "insert":
                guard_seq_v4 += 1
                pos = min(guard_seq_v4, live_v4 + 1)
                cmd = ["iptables", "-I", "INPUT", str(pos)] + rule["spec"]
            else:  # append-правила — ПЕРЕД ufw-цепочками (см. _pk_input_tail_pos)
                tail_pos = _pk_input_tail_pos("iptables")
                if tail_pos > 0:
                    cmd = ["iptables", "-I", "INPUT", str(tail_pos)] + rule["spec"]
                else:
                    cmd = ["iptables", "-A", "INPUT"] + rule["spec"]
            r = _run(cmd, capture=True)
            if r.returncode != 0:
                _err(f"iptables rule failed ({_cmd_str(cmd)}): "
                     f"{(r.stderr or '').strip()[:120]}")
                # ИНЦИДЕНТ 02.12.2026 (причина B): ufw для порта уже
                # снят — «частичная установка» оставит порт закрытым для
                # всех. Ошибку собираем, полный откат — после цикла.
                failed_specs.append(f"{_cmd_str(cmd)}: "
                                    f"{(r.stderr or '').strip()[:80]}")
                continue
            installed_rules += 1
            live_v4 += 1

        # 5c. Install ip6tables (IPv6) rules — идемпотентно через -C
        #     (кламп позиции — как в 5b)
        live_v6 = _pk_input_rule_count("ip6tables")
        # Динамическая нумерация guard-INSERT'ов — как в v4-цикле выше
        # (skip'ы scanners6/ban6 не должны раздвигать tiers).
        guard_seq_v6 = 0
        for rule in _pk_build_ip6tables_rules(port, state):
            # Skip xray_manual_ban6 rule if ipset doesn't exist on this server
            if _PK_MANUAL_BAN_SET_V6 in rule["spec"] and \
                    not _pk_ipset_exists(_PK_MANUAL_BAN_SET_V6):
                _info(f"Skipping {_PK_MANUAL_BAN_SET_V6} rule — ipset not "
                      f"found (configure IPv6 ban in ipban TUI to enable)")
                continue
            # Skip SCANNERS-BLOCK-V6 rule if rkn-guard not installed (bug 1.1)
            if _PK_SCANNERS_SET_V6 in rule["spec"] and \
                    not _pk_ipset_exists(_PK_SCANNERS_SET_V6):
                _info(f"Skipping {_PK_SCANNERS_SET_V6} rule — ipset not "
                      f"found (install rkn-guard [RG] to enable)")
                continue
            if _pk_rule_exists(rule["spec"], "ip6tables"):
                continue
            if rule["op"] == "insert":
                guard_seq_v6 += 1
                pos = min(guard_seq_v6, live_v6 + 1)
                cmd = ["ip6tables", "-I", "INPUT", str(pos)] + rule["spec"]
            else:  # append-правила — ПЕРЕД ufw-цепочками (см. _pk_input_tail_pos)
                tail_pos = _pk_input_tail_pos("ip6tables")
                if tail_pos > 0:
                    cmd = ["ip6tables", "-I", "INPUT", str(tail_pos)] + rule["spec"]
                else:
                    cmd = ["ip6tables", "-A", "INPUT"] + rule["spec"]
            r = _run(cmd, capture=True)
            if r.returncode != 0:
                _err(f"ip6tables rule failed ({_cmd_str(cmd)}): "
                     f"{(r.stderr or '').strip()[:120]}")
                failed_specs.append(f"{_cmd_str(cmd)}: "
                                    f"{(r.stderr or '').strip()[:80]}")
                continue
            installed_rules += 1
            live_v6 += 1

    # 6. Транзакционный откат: падение применения правил ПОСЛЕ снятия UFW
    #    → полный rollback (инцидент 02.12.2026, причина B). Порт не
    #    может остаться закрытым для всех: ufw allow восстанавливается,
    #    наши правила снимаются, state → enabled=false.
    if failed_specs:
        _err(f"Port knocking install FAILED после снятия UFW — полный "
             f"откат ({len(failed_specs)} ошибок правил; первая: "
             f"{failed_specs[0][:120]}). UFW-allow восстанавливается, "
             f"state → enabled=false.")
        # state на диск с enabled=True ДО отката — паттерн pk_follow_port:
        # _pk_remove() читает state С ДИСКА и восстанавливает UFW-allow
        # для портов из него (наши НОВЫЕ порты — ufw снят шагом 5a).
        state["enabled"] = True
        state["installed_at"] = ""
        _pk_state_save(state)
        _pk_remove()   # правила сняты, ipsets destroyed, UFW restored,
                       # state сохранён с enabled=False
        _tg_notify_event("port_knocking",
            "<b>Port knocking</b> install FAILED — полный откат: "
            "UFW-allow восстановлен, правила сняты (транзакционность)")
        return False

    # 7. Обновляем state
    state["enabled"] = True
    state["installed_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _pk_state_save(state)

    # 8. Persist для survive reboot
    _pk_persist()

    _success(f"Port knocking installed: ports={state['ports']}, "
             f"knock={state['knock_count']}/{state['knock_window_sec']}s, "
             f"ttl={state['whitelist_ttl_sec']}s "
             f"({installed_rules} new rules, IPv4+IPv6)")
    _log("INFO", f"installed: ports={state['ports']}, "
                 f"new_rules={installed_rules}, ip6tables=included")

    _tg_notify_event("port_knocking",
        f"<b>Port knocking</b> enabled: ports={state['ports']}, "
        f"knock={state['knock_count']}/{state['knock_window_sec']}s, "
        f"ttl={state['whitelist_ttl_sec']}s (IPv4+IPv6)")
    return True


def _pk_remove() -> bool:
    """Удаляет все iptables/ip6tables-правила с нашим comment-тегом + ipsets.

    Безопасно вызывать многократно: если правил/сет нет — ничего не делает.

    FIX (Bug 1): удаляет правила по НОМЕРУ СТРОКИ (а не по -D с неполным spec,
    который не работает т.к. iptables -D требует точного совпадения всех
    аргументов). Алгоритм:
      1. `<table> -L INPUT --line-numbers -n | grep <tag>` → номера строк
      2. Сортируем по убыванию (bottom-up — чтобы номера не сдвигались)
      3. `<table> -D INPUT <N>` для каждого номера

    FIX (Bug 3): после удаления правил восстанавливает UFW-правило
    `allow <port>/tcp comment "chimera-vless VLESS REALITY :<port>"` —
    это возвращает IPv4+IPv6 ACCEPT от UFW для портов, которые мы ранее
    закрывали knocking-ом. Восстановление делается только если state.enabled
    было True (т.е. install ранее действительно удалил UFW).

    Алгоритм:
      1. _pk_state_load() — узнать был ли модуль включён и список портов.
      2. Для iptables и ip6tables: найти номера строк наших правил, удалить
         снизу вверх по номеру.
      3. Flush + destroy ipset xray_knocked и xray_knocked6 (созданы нами;
         данные эфемерные — TTL). xray_autoban (тоже создаётся нами, bug 1.1)
         НЕ уничтожаем: это контейнер банов AutoBan — данные принадлежат
         autoban.py, после снятия PK баны продолжают жить в ufw/iptables-
         правилах autoban, а при повторном включении PK защита от обхода
         подхватится без потери банов.
      4. Если было включено — восстановить UFW для каждого порта.
      5. Сохранить state (enabled=False, installed_at='').
      6. _pk_persist() чтобы сохранить ОЧИЩЕННОЕ состояние.
    """
    removed_rules = 0

    # 1. State: узнать старый статус и порты (для UFW restore)
    state = _pk_state_load()
    was_enabled = bool(state.get("enabled", False))
    ports = list(state.get("ports", []))

    # 2. Bug 1 fix: удаляем правила по номеру строки в ОБЕИХ таблицах
    for table in ("iptables", "ip6tables"):
        line_nums = _pk_find_rule_lines(table)
        for n in line_nums:  # уже отсортированы по убыванию
            r = _run([table, "-D", "INPUT", str(n)], capture=True)
            if r.returncode == 0:
                removed_rules += 1
            else:
                _log("WARN", f"{table} -D INPUT {n} failed: "
                             f"{(r.stderr or '').strip()[:120]}")

    # 3. Flush + destroy оба ipset (созданы нами — безопасно)
    for set_name in (_PK_KNOCKED_SET, _PK_KNOCKED_SET_V6):
        if _pk_ipset_exists(set_name):
            _run(["ipset", "flush", set_name], quiet=True)
            r = _run(["ipset", "destroy", set_name], capture=True)
            if r.returncode != 0:
                _log("WARN", f"ipset destroy {set_name} failed: "
                             f"{(r.stderr or '').strip()[:120]}")

    # 4. Bug 3 fix: восстанавливаем UFW (IPv4 + IPv6) — только если
    #    модуль был включён (т.е. install ранее удалил UFW).
    if was_enabled:
        for port in ports:
            _run(["ufw", "allow", f"{port}/tcp", "comment",
                  f"chimera-vless VLESS REALITY :{port}"], quiet=True)
            _log("INFO", f"UFW restored: allow {port}/tcp")

    # 5. Обновляем state
    state["enabled"] = False
    state["installed_at"] = ""
    _pk_state_save(state)

    # 6. Persist очищенного состояния
    _pk_persist()

    _success(f"Port knocking removed ({removed_rules} rules deleted, "
             f"ipsets {_PK_KNOCKED_SET}+{_PK_KNOCKED_SET_V6} destroyed"
             + (f", UFW restored for {ports}" if was_enabled else "") + ")")
    _log("INFO", f"removed: deleted_rules={removed_rules}, "
                 f"was_enabled={was_enabled}")

    _tg_notify_event("port_knocking", "<b>Port knocking</b> disabled")
    return True


# ── Guard-правила при поздней установке блокировок (bug 1.1) ─────────────────
def pk_ensure_guard_rules() -> int:
    """Гарантирует DROP-правила интеграционных сетов ВЫШЕ knocked-ACCEPT.

    bug 1.1 (архитектурный конфликт PK ↔ rkn-guard/AutoBan): _pk_install
    ставит DROP по SCANNERS-BLOCK-* ТОЛЬКО если сеты rkn-guard существуют
    на момент установки (iptables -I падает на отсутствующем сете). Если
    rkn-guard установили ПОЗЖЕ PK — его сетов при установке PK ещё не было,
    и сканеры из баз РКН/ТСПУ снова обходили бы knocking ретраями SYN.

    Эту функцию ЛЕНИВО вызывает rkn_guard._rg_install_flow() после успешной
    установки rkn-guard (модули развязаны: import внутри try, PK выключен
    → no-op). Также безопасно вызывать откуда угодно ещё — идемпотентно.

    Механика (без полного re-apply — без окна «ufw allow → delete» и без
    пробы в песочнице):
      • только если PK включён и правила живы (state.enabled + _pk_is_active);
      • для каждой таблицы (iptables/ip6tables) и каждого порта ищем spec
        scanners-правила в _pk_build_*_rules (единый источник spec'ов →
        идемпотентный -C, как в install);
      • правило уже стоит (-C) → пропускаем; сета нет → пропускаем;
      • позиция вставки = номер строки knocked-ACCEPT (якорь, ищем через
        -L INPUT --line-numbers) → новое правило встаёт НАД knocked и ПОД
        банами/wl — канонический порядок из шапки модуля;
      • после изменений — _pk_persist() (reboot: rules.v4/v6 + ipset-boot.conf
        восстанавливают и правило, и сеты SCANNERS-BLOCK-*).

    Возвращает число добавленных правил (0 — нечего добавлять/PK не активен).
    """
    state = _pk_state_load()
    if not (state.get("enabled") and _pk_is_active()):
        return 0

    ports = [int(p) for p in (state.get("ports") or [])]
    # (таблица, builder, имя интеграционного сета, якорь knocked-правила)
    # Якорь без «--»-префикса: совпадает и с -L-форматом (match-set …),
    # и со spec'ом (--match-set …); « src» отделяет xray_knocked от
    # xray_knocked6 (после «xray_knocked» в v6-имени идёт «6», не пробел).
    plans = (
        ("iptables",  _pk_build_iptables_rules,  _PK_SCANNERS_SET,
         f"{_PK_KNOCKED_SET} src"),
        ("ip6tables", _pk_build_ip6tables_rules, _PK_SCANNERS_SET_V6,
         f"{_PK_KNOCKED_SET_V6} src"),
    )
    added = 0
    for table, builder, set_name, anchor in plans:
        if not _pk_ipset_exists(set_name):
            continue  # rkn-guard не ставил этот сет (или снял)
        for port in ports:
            for rule in builder(port, state):
                spec = rule["spec"]
                if set_name not in spec:
                    continue
                if _pk_rule_exists(spec, table):
                    continue  # уже стоит (install/предыдущий ensure)
                pos = _pk_find_input_line(table, anchor)
                if pos <= 0:
                    _log("WARN", "pk_ensure_guard_rules: якорь "
                                 f"({anchor}) не найден в {table} INPUT — "
                                 f"правило {set_name} для порта {port} "
                                 f"пропущено (следующий re-apply PK "
                                 f"восстановит порядок целиком)")
                    continue
                r = _run([table, "-I", "INPUT", str(pos)] + spec,
                         capture=True)
                if r.returncode == 0:
                    added += 1
                else:
                    _log("WARN", "pk_ensure_guard_rules: "
                                 f"{table} -I INPUT {pos} ({set_name}) "
                                 f"failed: {(r.stderr or '').strip()[:100]}")
    if added:
        _log("INFO", f"pk_ensure_guard_rules: добавлено правил — {added} "
                     f"(SCANNERS-BLOCK выше knocked-ACCEPT, bug 1.1)")
        _pk_persist()
    return added


# ── Port-follow (смена порта Xray) ────────────────────────────────────────────
def pk_follow_port(new_port: int, old_port: int) -> bool:
    """ (port-follow): переносит port knocking на новый порт Xray.

    Вызывается из reconfigure.do_reconfigure() при смене server_port и из
    _core._release_prev_vless_port() при полной переустановке со сменой
    порта. Раньше state port_knocking.json оставался на СТАРОМ порте:
    стук принимался на мёртвый порт (бесполезен), новый порт оставался
    без knocking-защиты (кейс каскад-1: enabled=true, ports=[9443] при xray
    на 443, при том что живые цепочки вообще отсутствовали).

    Что делает (только если knocking ВКЛЮЧЁН и old_port есть в ports):
      • заменяет old_port → new_port в списке ports (позиция сохраняется,
        дубликаты исключаются, порты других сервисов не трогаются);
      • state сохраняется ДО _pk_install: внутренний _pk_remove() читает
        state с диска и восстанавливает UFW для списка портов из него —
        при сохранённых НОВЫХ портах мёртвый old_port НЕ переоткрывается
        в UFW (его только что закрыл reconfigure/port_registry);
      • _pk_install() полностью пересоздаёт правила (цепочки + ipset) —
        заодно лечит «enabled=true, а живых правил нет» (правила могли
        быть потеряны внешней пересборкой файрволла).

    Возвращает True если перенос выполнен; False — нечего переносить
    (выключен / порты совпадают / old_port не в списке) или install упал.
    """
    state = _pk_state_load()
    if not state.get("enabled"):
        return False
    try:
        new_port = int(new_port)
        old_port = int(old_port)
        ports = [int(p) for p in (state.get("ports") or [])]
    except (TypeError, ValueError):
        return False
    if not old_port or old_port == new_port or old_port not in ports:
        return False
    # Замена old→new с дедупликацией (new уже мог быть в списке)
    new_ports: list = []
    for p in ports:
        q = new_port if p == old_port else p
        if q not in new_ports:
            new_ports.append(q)
    if new_ports == ports:
        return False
    state["ports"] = new_ports
    _log("INFO", f"follow_port: {old_port} → {new_port} "
                 f"(ports={new_ports})")
    #  ДО _pk_install (см. докстринг): _pk_remove внутри прочтёт с диска
    # уже новые порты и не переоткроет мёртвый old_port в UFW.
    _pk_state_save(state)
    if not _pk_install(state):
        _err(f"Port knocking: не удалось пересоздать правила на порт "
             f"{new_port}")
        return False
    _success(f"Port knocking следует за портом Xray: {old_port} → "
             f"{new_port} (правила пересозданы, ports={new_ports})")
    return True


# ── Status ──────────────────────────────────────────────────────────────────────
def _pk_is_active() -> bool:
    """Активен ли модуль сейчас (есть ли правила с нашим тегом в iptables
    ИЛИ ip6tables).

    Проверяет обе таблицы — даже если правила только в одной, считаем активным.
    """
    for table in ("iptables", "ip6tables"):
        r = _run([table, "-S", "INPUT"], capture=True, quiet=True)
        if r.returncode == 0 and _PK_COMMENT_TAG in (r.stdout or ""):
            return True
    return False


def _pk_ipset_size(name: str) -> int:
    """Число записей в ipset (0 если не существует)."""
    r = _run(["ipset", "list", name], capture=True)
    if r.returncode != 0:
        return 0
    m = re.search(r"Number of entries:\s*(\d+)", r.stdout or "")
    return int(m.group(1)) if m else 0


def _pk_recent_stats(port: int) -> dict:
    """Статистика recent-таблицы для порта через /proc/net/xt_recent (IPv4).

    Возвращает dict {name, exists, entries}.
    """
    return _pk_recent_stats_by_name(_pk_recent_name(port))


def _pk_recent_stats_v6(port: int) -> dict:
    """Статистика recent-таблицы для порта (IPv6, имя KNOCK{port}v6)."""
    return _pk_recent_stats_by_name(_pk_recent_name_v6(port))


def _pk_recent_stats_by_name(name: str) -> dict:
    """Shared helper: читает /proc/net/xt_recent/<name>."""
    proc_file = Path("/proc/net/xt_recent") / name
    if not proc_file.exists():
        return {"name": name, "exists": False, "entries": 0}
    try:
        lines = proc_file.read_text(errors="replace").splitlines()
        return {"name": name, "exists": True, "entries": len(lines)}
    except Exception:
        return {"name": name, "exists": False, "entries": 0}


def _pk_ipv6_available() -> bool:
    """Доступен ли IPv6 loopback (::1) на этой машине.

    Простая проверка: создаём AF_INET6 socket. Если ядро не поддерживает
    AF_INET6 — исключение → IPv6 не доступен. Если поддерживает, считаем
    что loopback ::1 доступен (стандарт для всех современных Linux/macOS).
    """
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.settimeout(0.1)
        s.close()
        return True
    except (OSError, ValueError):
        return False


def _pk_status() -> str:
    """Возвращает форматированный статус-строку (ANSI-color, для терминала).

    Включает: enabled/active, порты, knock-параметры, размеры ipset
    xray_knocked (IPv4) + xray_knocked6 (IPv6), статистику recent-таблиц
    на порт (IPv4 KNOCK{port} + IPv6 KNOCK{port}v6), число правил в
    iptables/ip6tables, installed_at.
    """
    state = _pk_state_load()
    active = _pk_is_active()

    if active and state["enabled"]:
        status_line = f"{GREEN}● active{NC}"
    elif state["enabled"] and not active:
        status_line = f"{YELLOW}⚠ enabled but rules missing{NC}"
    else:
        status_line = f"{DIM}○ inactive{NC}"

    knocked_size_v4 = _pk_ipset_size(_PK_KNOCKED_SET) if active else 0
    knocked_size_v6 = _pk_ipset_size(_PK_KNOCKED_SET_V6) if active else 0
    autoban_size    = _pk_ipset_size(_PK_AUTOBAN_SET) if active else 0
    rules_v4 = len(_pk_find_rule_lines("iptables")) if active else 0
    rules_v6 = len(_pk_find_rule_lines("ip6tables")) if active else 0

    # Интеграционный статус (bug 1.1): guard-правила стоят только когда
    # соответствующие сеты существуют (SCANNERS-BLOCK — условное правило).
    rg_v4 = _pk_ipset_exists(_PK_SCANNERS_SET)
    rg_v6 = _pk_ipset_exists(_PK_SCANNERS_SET_V6)
    guard_sc = (f"{'вкл' if rg_v4 else 'нет'}"
                + (f"/{'вкл' if rg_v6 else 'нет'}" if (rg_v4 or rg_v6) else ""))
    rg_state = (f"SCANNERS-BLOCK v4/v6={guard_sc}" if (rg_v4 or rg_v6)
                else "SCANNERS-BLOCK нет (rkn-guard не установлен)")

    lines = [
        f"<b>Port Knocking</b> {status_line}",
        f"Ports:           {CYAN}{state['ports']}{NC}",
        f"Knock:           {state['knock_count']} SYN / "
        f"{state['knock_window_sec']}s",
        f"Whitelist TTL:   {state['whitelist_ttl_sec']}s",
        f"xray_knocked:    {knocked_size_v4} IPs (IPv4)",
        f"xray_knocked6:   {knocked_size_v6} IPs (IPv6)",
        f"Rules:           iptables={rules_v4}, ip6tables={rules_v6}",
        # bug 1.1: видимость интеграции — что реально дропается выше knocked
        f"Guard:           {rg_state}, xray_autoban={autoban_size} IPs "
        f"(AutoBan)",
    ]
    if active:
        for port in state["ports"]:
            rs_v4 = _pk_recent_stats(port)
            rs_v6 = _pk_recent_stats_v6(port)
            if rs_v4["exists"]:
                lines.append(f"  recent KNOCK{port}: "
                             f"{rs_v4['entries']} tracked IPs (IPv4)")
            if rs_v6["exists"]:
                lines.append(f"  recent KNOCK{port}v6: "
                             f"{rs_v6['entries']} tracked IPs (IPv6)")
    if state.get("installed_at"):
        lines.append(f"Installed:       {DIM}{state['installed_at']}{NC}")

    return "\n".join(lines)


# ── Test knock ──────────────────────────────────────────────────────────────────
def _get_server_ipv4():
    """Возвращает публичный IPv4 сервера (из hostname -I).
    Нужно для теста knocking — 127.0.0.1 обходит knocking через
    UFW lo-bypass, поэтому тестировать надо с публичного IP.
    """
    r = _run(["hostname", "-I"], capture=True, quiet=True)
    if r.stdout.strip():
        ips = r.stdout.strip().split()
        # Берем первый non-loopback IPv4
        for ip in ips:
            if not ip.startswith("127.") and "." in ip:
                return ip
    return ""


def _get_server_ipv6():
    """Возвращает глобальный IPv6 адрес сервера."""
    r = _run(["ip", "-6", "addr", "show", "dev", "ens3"], capture=True, quiet=True)
    if r.stdout:
        for line in r.stdout.splitlines():
            line = line.strip()
            if line.startswith("inet6 ") and "scope global" in line:
                # Извлекаем адрес: "inet6 2001:db8:.../64 scope global"
                parts = line.split()
                if len(parts) >= 2:
                    addr = parts[1].split("/")[0]
                    return addr
    return ""


def _pk_test_knock(port: int) -> dict:
    """Тест: отправляет N SYN на **публичный IP**:port для IPv4 и IPv6,
    проверяет добавление в xray_knocked / xray_knocked6.

    FIX: раньше тестировал с 127.0.0.1 — но UFW имеет правило
    `-A ufw-before-input -i lo -j ACCEPT` которое обходит все
    knocking-правила для localhost. Поэтому 127.0.0.1 всегда
    "connected" но никогда не попадал в xray_knocked.

    Теперь тест использует публичный IP сервера (из hostname -I),
    который идёт через ens3 (не lo) и реально проходит через
    knocking-правила.

    Если IP в xray_ru_block (GeoIP) — тест пропускается (GeoIP
    DROP маскирует knocking, нужно тестить с внешнего IP).

    Шаги:
      1. Получает публичный IPv4/IPv6 сервера
      2. Проверяет что IP не в xray_ru_block
      3. Очищает IP из ipset + recent
      4. Отправляет knock_count SYN на <pub_ip>:port
      5. Проверяет что IP в xray_knocked
    """
    state = _pk_state_load()
    knock_count = int(state["knock_count"])
    recent_name    = _pk_recent_name(port)
    recent_name_v6 = _pk_recent_name_v6(port)

    # ── IPv4 test ─────────────────────────────────────────────────────────────
    pub_v4 = _get_server_ipv4()
    skip_v4 = False
    skip_v4_reason = ""
    sent_v4 = 0
    in_set_v4 = False
    v4_bypass = False  # SYN connected but IP not in xray_knocked → lo-bypass

    if not pub_v4:
        skip_v4 = True
        skip_v4_reason = "Не удалось определить публичный IPv4"
    else:
        # Check if pub_v4 is in xray_ru_block (GeoIP would DROP before knocking)
        r_ru = _run(["ipset", "test", "xray_ru_block", pub_v4], quiet=True)
        if r_ru.returncode == 0:
            skip_v4 = True
            skip_v4_reason = f"IP {pub_v4} в xray_ru_block (GeoIP DROP маскирует knocking)"
        else:
            # 1. Clear pub_v4 from xray_knocked
            _run(["ipset", "del", _PK_KNOCKED_SET, pub_v4], quiet=True)
            # 2. Clear pub_v4 from recent table
            recent_proc = Path("/proc/net/xt_recent") / recent_name
            if recent_proc.exists():
                try:
                    with recent_proc.open("w") as f:
                        f.write(f"-{pub_v4}\n")
                except Exception:
                    pass
            # 3. Send N SYN to pub_v4:port
            # NOTE: Linux routes self-connections through lo (loopback),
            # so UFW's '-A ufw-before-input -i lo -j ACCEPT' will bypass
            # knocking. We detect this: if SYN connected but IP not in
            # xray_knocked → lo-bypass detected → report accordingly.
            connected_v4 = False
            for _ in range(knock_count):
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.5)
                    rc = sock.connect_ex((pub_v4, port))
                    sock.close()
                    sent_v4 += 1
                    if rc == 0:
                        connected_v4 = True
                except Exception:
                    pass
                time.sleep(0.05)
            # 4. Wait for kernel processing
            time.sleep(0.5)
            # 5. Check pub_v4 in xray_knocked
            r = _run(["ipset", "list", _PK_KNOCKED_SET], capture=True)
            in_set_v4 = pub_v4 in (r.stdout or "")
            # 6. Detect lo-bypass: SYN connected but IP not in xray_knocked
            if connected_v4 and not in_set_v4:
                v4_bypass = True

    # ── IPv6 test ────────────────────────────────────────────────────────────
    pub_v6 = _get_server_ipv6()
    ipv6_available = _pk_ipv6_available()
    skip_v6 = False
    skip_v6_reason = ""
    sent_v6 = 0
    in_set_v6 = False

    if not ipv6_available:
        skip_v6 = True
        skip_v6_reason = "IPv6 loopback недоступен"
    elif not pub_v6:
        skip_v6 = True
        skip_v6_reason = "Не удалось определить публичный IPv6"
    else:
        # Check if pub_v6 is in xray_ru_block6
        r_ru6 = _run(["ipset", "test", "xray_ru_block6", pub_v6], quiet=True)
        if r_ru6.returncode == 0:
            skip_v6 = True
            skip_v6_reason = f"IPv6 {pub_v6} в xray_ru_block6 (GeoIP DROP)"
        else:
            # 1. Clear pub_v6 from xray_knocked6
            _run(["ipset", "del", _PK_KNOCKED_SET_V6, pub_v6], quiet=True)
            # 2. Clear pub_v6 from recent v6 table
            recent_proc_v6 = Path("/proc/net/xt_recent") / recent_name_v6
            if recent_proc_v6.exists():
                try:
                    with recent_proc_v6.open("w") as f:
                        f.write(f"-{pub_v6}\n")
                except Exception:
                    pass
            # 3. Send N SYN to [pub_v6]:port
            for _ in range(knock_count):
                try:
                    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                    sock.settimeout(0.5)
                    sock.connect_ex((pub_v6, port))
                    sock.close()
                    sent_v6 += 1
                except Exception:
                    pass
                time.sleep(0.05)
            # 4. Wait for kernel processing
            time.sleep(0.5)
            # 5. Check pub_v6 in xray_knocked6
            r = _run(["ipset", "list", _PK_KNOCKED_SET_V6], capture=True)
            in_set_v6 = pub_v6 in (r.stdout or "")

    return {
        "port":              port,
        "knock_count":       knock_count,
        # IPv4
        "ipv4_ip":           pub_v4,
        "sent_syns":         sent_v4,
        "in_xray_knocked":   in_set_v4,
        "success":           in_set_v4,
        "ipv4_skip":         skip_v4,
        "ipv4_skip_reason":  skip_v4_reason,
        "ipv4_bypass":       v4_bypass,
        # IPv6
        "ipv6_available":     ipv6_available,
        "ipv6_ip":           pub_v6,
        "ipv6_sent_syns":     sent_v6,
        "in_xray_knocked6":   in_set_v6,
        "ipv6_success":       in_set_v6,
        "ipv6_skip":          skip_v6,
        "ipv6_skip_reason":  skip_v6_reason,
    }



# ── Box renderer (импорт после хелперов — паттерн honeypot/smart_balancer) ────
from chimera.modules.box_renderer import (
    _box_top, _box_bottom, _box_sep, _box_row, _box_item, _box_back,
)


# ── TUI helpers ─────────────────────────────────────────────────────────────────
def _pk_input(prompt: str, default: str = "") -> str:
    """input() с защитой от EOF/Ctrl+C."""
    try:
        val = input(prompt).strip()
        return val if val else default
    except (EOFError, KeyboardInterrupt):
        return default


# ── TUI menu ────────────────────────────────────────────────────────────────────
def _pk_autoban_active() -> bool:
    """AutoBan включён (или имеет живые баны)? — для предупреждения TUI.

    Читает state-файл autoban НАПРЯМУЮ (json, без импорта модуля и вызова
    его функций — у _autoban_load есть побочные эффекты миграции истории).
    Путь берём лениво из константы модуля — единый источник истины,
    без хардкода. Любая ошибка (файла нет / битый json / модуль недоступен)
    → False (не пугаем юзера предупреждением про невыключенный AutoBan).
    """
    try:
        from chimera.modules.autoban import _XRAY_BAN_STATE as _ab_state
        data = json.loads(_ab_state.read_text())
        if not isinstance(data, dict):
            return False
        return bool(data.get("enabled")) or bool(data.get("banned"))
    except Exception:
        return False


def do_manage_port_knocking() -> None:
    """TUI меню — точка входа из _core.py main_menu [PK].

    Пункты:
      [1] Включить/выключить port knocking
      [2] Настроить параметры (knock_count, window, ttl)
      [3] Добавить/удалить защищаемый порт
      [4] Показать статус (активные правила, ipset, recent, guard-интеграция)
      [5] Тест knocking (N SYN → публичный IP:port)
      [6] Список knocked IP (ipset list xray_knocked)
      [7] Белый список клиентов (clients_wl) — обход knocking доверенными
          IP/подсетями (bug 2.1: раньше управление было доступно только из
          [G] ingress_geoip / портала / TG — в одиночном Режиме A его не
          было, хотя PK полагается на ipset clients_wl_v4; пункт работает
          автономно, без зависимости от состояния ingress_geoip)
      [Q] Назад в главное меню

    При включённом PK и активных блокировках (rkn-guard / AutoBan) шапка
    показывает жёлтый блок-предупреждение о порядке правил (bug 1.1):
    баны и базы сканеров проверяются ВЫШЕ knocked-ACCEPT, whitelist —
    выше SCANNERS-BLOCK, но ниже банов.
    """
    while True:
        os.system("clear")
        print()
        state = _pk_state_load()
        active = _pk_is_active()
        knocked = _pk_ipset_size(_PK_KNOCKED_SET) if active else 0

        status_str = (
            f"{GREEN}● активен{NC}" if active and state["enabled"]
            else f"{YELLOW}⚠ включён, правил нет{NC}" if state["enabled"]
            else f"{DIM}○ не активен{NC}"
        )

        _box_top("🚪  PORT KNOCKING  •  DYNAMIC ACL")
        _box_row(f"  {DIM}Защита VPN-портов от сканеров (Censys/Shodan) через{NC}")
        _box_row(f"  {DIM}dynamic ACL: N SYN за W сек → IP в xray_knocked (TTL).{NC}")
        _box_sep()
        _box_row(f"  Статус:        {status_str}")
        _box_row(f"  Порты:         {CYAN}{state['ports']}{NC}")
        _box_row(f"  Knock:         {state['knock_count']} SYN / "
                 f"{state['knock_window_sec']}s")
        _box_row(f"  Whitelist TTL: {state['whitelist_ttl_sec']}s")
        _box_row(f"  Knocked IPs:   {knocked}")
        if state.get("installed_at"):
            _box_row(f"  Установлен:    {DIM}{state['installed_at']}{NC}")

        # ── Предупреждение об интеграции с блокировками (bug 1.1) ─────────
        # Показывается при включённом PK + активном rkn-guard (сеты
        # существуют) и/или включённом AutoBan: объясняет гарантии порядка,
        # чтобы админ понимал, что чья блокировка кого перекрывает.
        _rg_on = (_pk_ipset_exists(_PK_SCANNERS_SET)
                  or _pk_ipset_exists(_PK_SCANNERS_SET_V6))
        _ab_on = _pk_autoban_active()
        if state["enabled"] and (_rg_on or _ab_on):
            _box_sep()
            _box_row(f"  {YELLOW}🛡  Интеграция с блокировками:{NC}")
            if _rg_on:
                _box_row(f"  {YELLOW}• rkn-guard: базы SCANNERS-BLOCK дропаются{NC}")
                _box_row(f"  {YELLOW}  ВЫШЕ knocked-ACCEPT — сканеры РКН/ТСПУ не{NC}")
                _box_row(f"  {YELLOW}  обходят knocking SYN-ретраями{NC}")
            if _ab_on:
                _box_row(f"  {YELLOW}• AutoBan: баны (ipset xray_autoban) — выше{NC}")
                _box_row(f"  {YELLOW}  whitelist и knocked-ACCEPT{NC}")
            _box_row(f"  {DIM}Порядок INPUT: баны (ipban+autoban) → clients_wl →{NC}")
            _box_row(f"  {DIM}SCANNERS-BLOCK → knocked → recent → default deny.{NC}")
            _box_row(f"  {DIM}Доверенный клиент из базы сканеров — добавьте его{NC}")
            _box_row(f"  {DIM}в clients_wl [7]: wl-ACCEPT выше SCANNERS-BLOCK.{NC}")

        _box_sep()
        _box_item("1", f"{'Выключить' if state['enabled'] else 'Включить'} "
                       f"port knocking")
        _box_item("2", f"Настроить параметры {DIM}(knock/window/ttl){NC}")
        _box_item("3", f"Управление портами {DIM}({len(state['ports'])} шт.){NC}")
        _box_item("4", "Показать статус")
        _box_item("5", f"Тест knocking {DIM}(N SYN → публичный IP:port){NC}")
        _box_item("6", f"Список knocked IP {DIM}({knocked} шт.){NC}")
        _box_item("7", f"Белый список клиентов {DIM}(clients_wl — обход "
                       f"knocking, работает без [G]){NC}")
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор: {NC}").strip().lower()
        except (EOFError, KeyboardInterrupt):
            break

        if ch in ("q", ""):
            break
        elif ch == "1":
            if state["enabled"]:
                _pk_remove()
            else:
                _pk_install(state)
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "2":
            _pk_menu_configure(state)
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "3":
            _pk_menu_ports(state)
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "4":
            print()
            _box_top("🚪  PORT KNOCKING — СТАТУС")
            for line in _pk_status().split("\n"):
                _box_row(f"  {line}")
            _box_bottom()
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "5":
            _pk_menu_test(state)
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "6":
            _pk_menu_list_knocked()
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "7":
            # bug 2.1: управление clients_wl прямо из [PK] — работает в
            # одиночном Режиме A (не зависит от ingress_geoip [G]). Ленивый
            # импорт — паттерн развязки модулей (как в _core.py [6]).
            try:
                from chimera.modules.user_ip_whitelist import (
                    do_manage_user_ip_whitelist,
                )
                do_manage_user_ip_whitelist()
            except Exception as e:
                _warn(f"Не удалось открыть менеджер whitelist: {e}")
            input(f"{BLUE}Нажмите Enter...{NC}")


def _pk_menu_configure(state: dict) -> None:
    """Подменю настройки knock_count, knock_window_sec, whitelist_ttl_sec."""
    print()
    _box_top("🚪  PORT KNOCKING — ПАРАМЕТРЫ")
    _box_row(f"  knock_count:       {CYAN}{state['knock_count']}{NC} "
             f"{DIM}(1-20){NC}")
    _box_row(f"  knock_window_sec:  {CYAN}{state['knock_window_sec']}{NC} "
             f"{DIM}(1-300){NC}")
    _box_row(f"  whitelist_ttl_sec: {CYAN}{state['whitelist_ttl_sec']}{NC} "
             f"{DIM}(60-2592000){NC}")
    _box_sep()
    _box_row(f"  {DIM}Изменения применятся сразу если модуль активен.{NC}")
    _box_bottom()

    raw = _pk_input(f"  {CYAN}Новый knock_count "
                    f"[{state['knock_count']}]: {NC}")
    if raw:
        ok, msg = _pk_validate_int(raw, 1, 20, "knock_count")
        if ok:
            state["knock_count"] = int(raw)
        else:
            _warn(msg)

    raw = _pk_input(f"  {CYAN}Новый knock_window_sec "
                    f"[{state['knock_window_sec']}]: {NC}")
    if raw:
        ok, msg = _pk_validate_int(raw, 1, 300, "knock_window_sec")
        if ok:
            state["knock_window_sec"] = int(raw)
        else:
            _warn(msg)

    raw = _pk_input(f"  {CYAN}Новый whitelist_ttl_sec "
                    f"[{state['whitelist_ttl_sec']}]: {NC}")
    if raw:
        ok, msg = _pk_validate_int(raw, 60, 86400 * 30,
                                   "whitelist_ttl_sec")
        if ok:
            state["whitelist_ttl_sec"] = int(raw)
        else:
            _warn(msg)

    _pk_state_save(state)
    _success("Параметры сохранены")

    # Если активно — переприменяем правила с новыми параметрами
    if _pk_is_active():
        _info("Переприменяем правила с новыми параметрами...")
        _pk_remove()
        _pk_install(state)


def _pk_menu_ports(state: dict) -> None:
    """Подменю добавления/удаления защищаемых портов."""
    print()
    _box_top("🚪  PORT KNOCKING — ПОРТЫ")
    for i, p in enumerate(state["ports"], 1):
        _box_row(f"  {DIM}[{i}]{NC}  {CYAN}{p}{NC}")
    _box_sep()
    _box_row(f"  {DIM}[+]{NC}  Добавить порт")
    _box_row(f"  {DIM}[-]{NC}  Удалить порт по номеру")
    _box_bottom()

    act = _pk_input(f"  {CYAN}Действие [+/-/Enter]: {NC}")
    if act == "+":
        raw = _pk_input(f"  {CYAN}Порт (1-65535): {NC}")
        if raw.isdigit():
            p = int(raw)
            ok, msg = _pk_validate_int(p, 1, 65535, "port")
            if ok:
                if p in state["ports"]:
                    _warn(f"Порт {p} уже в списке")
                else:
                    state["ports"].append(p)
                    state["enabled"] = _pk_is_active()
                    _pk_state_save(state)
                    _success(f"Порт {p} добавлен")
                    if state["enabled"]:
                        _info("Переприменяем правила...")
                        _pk_remove()
                        _pk_install(state)
            else:
                _warn(msg)
        else:
            _warn("Порт должен быть числом")
    elif act == "-" and state["ports"]:
        raw = _pk_input(f"  {CYAN}Номер для удаления "
                        f"[1-{len(state['ports'])}]: {NC}")
        if raw.isdigit() and 1 <= int(raw) <= len(state["ports"]):
            removed = state["ports"].pop(int(raw) - 1)
            state["enabled"] = _pk_is_active()
            _pk_state_save(state)
            _success(f"Порт {removed} удалён")
            if state["enabled"]:
                _info("Переприменяем правила...")
                _pk_remove()
                _pk_install(state)
        else:
            _warn("Неверный номер")


def _pk_menu_test(state: dict) -> None:
    """Подменю теста knocking для выбранного порта."""
    if not state["ports"]:
        _warn("Нет защищаемых портов — добавьте хотя бы один [3]")
        return
    if not _pk_is_active():
        _warn("Port knocking не активен — сначала включите [1]")
        return

    print()
    _box_top("🚪  PORT KNOCKING — ТЕСТ")
    for i, p in enumerate(state["ports"], 1):
        _box_row(f"  {DIM}[{i}]{NC}  port {CYAN}{p}{NC}")
    _box_bottom()

    raw = _pk_input(f"  {CYAN}Выбор порта "
                    f"[1-{len(state['ports'])}]: {NC}")
    if not (raw.isdigit() and 1 <= int(raw) <= len(state["ports"])):
        _warn("Неверный выбор")
        return

    port = state["ports"][int(raw) - 1]
    _info(f"Отправляем {state['knock_count']} SYN на публичный IP:{port}...")
    result = _pk_test_knock(port)

    print()
    _box_top("🚪  PORT KNOCKING — РЕЗУЛЬТАТ ТЕСТА")
    _box_row(f"  Порт:              {CYAN}{result['port']}{NC}")
    _box_row(f"  IPv4 SYN:          {result['sent_syns']}/"
             f"{result['knock_count']}")
    if result["success"]:
        ip_v4 = result.get('ipv4_ip', '?')
        _box_row(f"  {ip_v4} в xray_knocked: {GREEN}ДА{NC}")
        _box_row(f"  {GREEN}✓ IPv4 knocking работает{NC}")
    elif result.get("ipv4_bypass"):
        ip_v4 = result.get('ipv4_ip', '?')
        _box_row(f"  {ip_v4} в xray_knocked: {YELLOW}НЕТ{NC}")
        _box_row(f"  {YELLOW}⚠ IPv4 тест невозможен с сервера{NC}")
        _box_row(f"  {DIM}Linux маршрутизирует self-connections через lo,{NC}")
        _box_row(f"  {DIM}UFW '-i lo -j ACCEPT' обходит knocking.{NC}")
        _box_row(f"  {DIM}Knocking работает для внешних IP.{NC}")
        _box_row(f"  {DIM}Проверьте: /probe <ip> 443 из TG-бота{NC}")
    elif result.get("ipv4_skip"):
        _box_row(f"  {YELLOW}⚠ {result.get('ipv4_skip_reason', 'skip')}{NC}")
    else:
        ip_v4 = result.get('ipv4_ip', '?')
        _box_row(f"  {ip_v4} в xray_knocked: {RED}НЕТ{NC}")
        _box_row(f"  {RED}✗ IPv4 тест не пройден{NC}")
    if result.get("ipv6_available"):
        _box_row(f"  IPv6 SYN:          {result['ipv6_sent_syns']}/"
                 f"{result['knock_count']}")
        if result.get("ipv6_success"):
            ip_v6 = result.get('ipv6_ip', '?')
            _box_row(f"  {ip_v6} в xray_knocked6: {GREEN}ДА{NC}")
            _box_row(f"  {GREEN}✓ IPv6 knocking работает{NC}")
        elif result.get("ipv6_skip"):
            _box_row(f"  {YELLOW}⚠ {result.get('ipv6_skip_reason', 'skip')}{NC}")
        else:
            ip_v6 = result.get('ipv6_ip', '?')
            _box_row(f"  {ip_v6} в xray_knocked6: {RED}НЕТ{NC}")
            _box_row(f"  {RED}✗ IPv6 тест не пройден{NC}")
    else:
        _box_row(f"  IPv6:               {DIM}недоступен{NC}")
    _box_bottom()


def _pk_menu_list_knocked() -> None:
    """Показывает список IP в xray_knocked (ipset list)."""
    print()
    if not _pk_ipset_exists(_PK_KNOCKED_SET):
        _warn(f"ipset {_PK_KNOCKED_SET} не существует")
        return

    r = _run(["ipset", "list", _PK_KNOCKED_SET], capture=True)
    if r.returncode != 0:
        _warn("Не удалось получить список")
        return

    lines = (r.stdout or "").splitlines()
    # Фильтруем заголовки (Name, Type, ...), оставляем строки с IP
    ip_lines = [l for l in lines
                if re.match(r"^\d+\.\d+\.\d+\.\d+", l.strip())]

    _box_top(f"🚪  XRAY_KNOCKED — {len(ip_lines)} IPs")
    if not ip_lines:
        _box_row(f"  {DIM}Список пуст{NC}")
    else:
        for line in ip_lines[-30:]:  # последние 30
            _box_row(f"  {CYAN}{line.strip()}{NC}")
        if len(ip_lines) > 30:
            _box_row(f"  {DIM}... и ещё {len(ip_lines) - 30}{NC}")
    _box_bottom()


# ── Автономный запуск ──────────────────────────────────────────────────────────
if __name__ == "__main__":
    if os.geteuid() != 0:
        print(f"{RED}Запустите от root.{NC}")
        sys.exit(1)
    try:
        do_manage_port_knocking()
    except KeyboardInterrupt:
        print(f"\n{GREEN}До свидания!{NC}")
