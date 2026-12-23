#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
chimera/modules/warp_exit_toggle.py
───────────────────────────────────────────────────────────────────────────────
Тумблер фичи «Exit за Cloudflare WARP» на УЖЕ УСТАНОВЛЕННОМ сервере
(Настройки сети → W). Запрос владельца (17.12.2026): «как сделать так,
чтобы уже на установленном сервере можно было из TUI Химеры
включить/отключить эту фичу? … максимально кастомизируемый модуль в
стиле проекта … синхронизирован со статусом (включена или нет, когда
пользователь проходил flow установки), и отражать реальное состояние
в шапке меню, например "Exit за Cloudflare WARP: On/Off"».

КОНТЕКСТ (что уже было до модуля):
  • Flow установки (c38340b8 + fdcfc496): install_prompts.prompt_warp_choice()
    спрашивает WARP ДО установки; _core._warp_flow_apply() применяет решения
    в самом конце do_full_install():
      Режим A (одиночный/Exit-сервер)  → warp.configure_warp('full',
        ssh_ip, protect_ips=[Entry IP]) — ЛОКАЛЬНО на этом сервере;
      Режим B (этот сервер — Entry)    → warp_remote.warp_remote_install()
        по SSH на каждой exit-ноде (VLESS/AWG; H2 — при настройке меню 7).
  • После установки выключить/включить фичу как ЦЕЛОНОЕ можно было только
    через WARP-менеджер (Настройки сети → 4) — и только для ЛОКАЛЬНОГО
    туннеля. Для Режима B (WARP на exit-нодах, ставился с Entry) не было
    НИ статуса, НИ выключателя вовсе: warp_remote умел только install.

ЧТО ДЕЛАЕТ МОДУЛЬ (зеркалит flow установки, но на живом сервере):
  Режим A — этот сервер (Exit/standalone):
    статус   : реальное состояние egress (конфиг + сервис + live-маршруты
               split-default + свежесть хендшейка) → On/Selective/Off/…;
    вкл      : мастер как во Flow — гео-чек + ТСПУ-предупреждение (красное
               жирное для РФ/неизвестного гео), обязательный IP Entry для
               Exit-ноды каскада, выбор режима (дефолт FULL = сам «Exit за
               WARP»), configure_warp() с commit-confirm 45 сек;
               быстрый путь для установленного-но-остановленного туннеля —
               start + восстановление сохранённого режима;
    выкл     : мягко (туннель вниз, конфиг/аккаунт сохранены — мгновенный
               повторный пуск) или полный uninstall_warp();
    настройка: режим на лету, защищаемые IP (warp_protect_ips — host-маршруты
               мимо туннеля: IP Entry каскада и пр.), SSH IP, Endpoint.
  Режим B — этот сервер Entry, WARP живёт на exit-нодах:
    статус   : перечисление нод из state.json (VLESS chain_nodes / AWG
               awg_exit_host+awg_nodes / H2 hysteria2.exit_nodes) + ЖИВАЯ
               SSH-проба каждой (одна команда-маркеры WEX_*: конфиг, сервис,
               FULL-маршруты, счётчик wg-warp-маршрутов, возраст хендшейка);
    вкл      : per-node вопросы как во Flow → warp_remote_install() с
               защитой IP ЭТОГО Entry; повторное включение остановленной
               ноды — enable --now + идемпотентные postup-сегменты (для
               конфигов без персистентности) + верификация warp=on;
    выкл     : systemctl stop+disable (PostDown-хуки чистят split-default/
               table 1000/rule 30000) + явная зачистка маршрутов (конфиги
               без хуков) + маркер-подтверждение снят; полное отключение —
               + удаление wg-warp.conf (аккаунт wgcf СОХРАНЁН — анти-429,
               переустановка мгновенна без новой регистрации).

СИНХРОНИЗАЦИЯ СОСТОЯНИЙ (единый источник правды — реальность, не флаги):
  • Режим A: verdict считается по ЖИВОМУ серверу (WG_CONFIG + systemd +
    ip route + handshake) — те же артефакты, что пишет Flow через
    warp.configure_warp() → тумблер всегда синхронен с тем, что оставила
    установка, и с любыми изменениями из WARP-менеджера.
  • Режим B: warp_remote_install() оставляет на ноде конфиг+сервис+FULL —
    SSH-проба читает ИМЕННО их; результаты кэшируются в state.json
    (warp_exit.nodes.<host>.last_status) для шапки меню. _core._warp_flow_apply()
    после Flow-цикла пишет туда же (record_flow_result) — сразу после
    установки шапка показывает выбор пользователя, дальше — живые пробы.
  • ШАПКА ГЛАВНОГО МЕНЮ: status_panel рендерит строку «Exit за CF WARP: …»
    (Режим A — живой локальный чек в 20-сек кэше снапшота; Режим B —
    кэш state.json с возрастом последней пробы). Меню самого модуля
    показывает детальный статус и всегда перепроверяет при открытии.

БЕЗОПАСНОСТЬ (дизайн-инварианты, унаследованные от warp/warp_remote):
  • Любое действие на удалённой ноде СНАЧАЛА защищает SSH/Entry host-
    маршрутом через реальный шлюз, ПОТОМ трогает туннель; при провале
    верификации — немедленный откат (связь дороже фичи).
  • Пароли SSH НИКОГДА не пишутся на диск (runtime-only, getpass → env
    SSHPASS — паттерн warp_remote._build_ssh_base); персистятся только
    ssh_port и auth_method на ноду.
  • Все сетевые операции модуля — warning при сбое, не исключение: меню
    не должно падать из-за таймаута SSH.
  • Существующие модули НЕ меняются: warp.py / warp_remote.py /
    install_prompts.py / status_panel.py / _core.py — только читаются
    (ленивые импорты их функций) либо получают аддитивные точки вызова.

CLI (диагностика оператором): python3 warp_exit_toggle.py --selftest | --status
TUI: Настройки сети → W — do_manage_warp_exit()
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

# ── Стандартная библиотека ───────────────────────────────────────────────────
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

# Standalone-запуск (python warp_exit_toggle.py) — паттерн warp.py/warp_remote.py:
# корень проекта в sys.path ДО локальных импортов.
if __name__ == "__main__":
    _project_root = Path(__file__).resolve().parent.parent.parent
    if str(_project_root) not in sys.path:
        sys.path.insert(0, str(_project_root))

# ── Локальные импорты (вывод в стиле проекта: рамки, боксы) ───────────────────
from chimera.modules.box_renderer import (
    _box_top, _box_row, _box_sep, _box_bottom,
    _box_item, _box_desc, _box_back, _box_kv, _box_wrap_msg,
    RED, GREEN, YELLOW, CYAN, BLUE, BOLD, DIM, WHITE, NC,
)


# =============================================================================
#  ЛЕНИВЫЕ ПРИВЯЗКИ (паттерн warp.py — никакого chimera._core на верхнем уровне)
# =============================================================================
def _core_module():
    import importlib
    return importlib.import_module("chimera._core")


def _warp_module():
    """warp.py — локальный WARP-менеджер (статус/действия Режима A)."""
    import importlib
    return importlib.import_module("chimera.modules.warp")


def _warp_remote_module():
    """warp_remote.py — SSH-установка WARP на exit-ноды (Flow-механика)."""
    import importlib
    return importlib.import_module("chimera.modules.warp_remote")


def _info(msg: str) -> None:
    print(f"{CYAN}[INFO]{NC}  {msg}")


def _success(msg: str) -> None:
    print(f"{GREEN}[OK]{NC}    {msg}")


def _warn(msg: str) -> None:
    print(f"{YELLOW}[WARN]{NC}  {msg}")


# =============================================================================
#  КОНСТАНТЫ
# =============================================================================
STATE_FILE     = Path("/var/lib/xray-installer/state.json")
WARP_EXIT_KEY  = "warp_exit"          # секция state.json (персист модуля)
WG_CONF_REMOTE = "/etc/wireguard/wg-warp.conf"
# Свежесть хендшейка для вердикта «on»: FULL-маршруты при мёртвом хендшейке
# (обычно >2 мин молчания без keepalive-ответа) = egress фактически чёрная
# дыра — это НЕ «on», честнее показать проблему.
HS_FRESH_SEC   = 180
# Хендшейк «точно мёртв» для решающих веток отката (как warp_remote:
# WATCHDOG 120 сек + запас).
HS_DEAD_SEC    = 120
SSH_TIMEOUT_SEC = 40
TRACE_PRIMARY  = "https://1.1.1.1/cdn-cgi/trace"   # без DNS-зависимости (прод)

VERDICT_ON        = "on"
VERDICT_SELECTIVE = "selective"
VERDICT_STOPPED   = "stopped"
VERDICT_STALLED   = "stalled"
VERDICT_BROKEN    = "broken"
VERDICT_OFF       = "off"
VERDICT_UNREACHABLE = "unreachable"

# Отображение вердиктов: (метка для шапки, цвет). «Off» — нормальное
# состояние выключенной фичи (не ошибка) → DIM; красный только для проблем.
VERDICT_DISPLAY: dict = {
    VERDICT_ON:          ("On",         GREEN),
    VERDICT_SELECTIVE:   ("Selective",  YELLOW),
    VERDICT_STOPPED:     ("Off",        DIM),
    VERDICT_OFF:         ("Off",        DIM),
    VERDICT_STALLED:     ("Проблема",   RED),
    VERDICT_BROKEN:      ("Проблема",   RED),
    VERDICT_UNREACHABLE: ("SSH ✗",      RED),
}


# =============================================================================
#  ЧИСТЫЕ ФУНКЦИИ (тестируемые без файловой системы / SSH / TUI)
# =============================================================================
def verdict_from_status(installed: bool, active: bool, full: bool,
                        routes: int, handshake_age: int) -> str:
    """Вердикт egress-состояния WARP по объективным фактам.

    on         — туннель поднят, split-default (FULL) стоит, хендшейк свежий:
                 egress реально уходит за Cloudflare;
    selective  — сервис активен, есть wg-warp-маршруты, но FULL нет
                 (selective/runet-подобная конфигурация ноды);
    stalled    — FULL-маршруты стоят, но хендшейк мёртв: пакеты уходят в
                 туннель и погибают — хуже простого Off, показываем проблемой;
    broken     — сервис активен, но НИ ОДНОГО wg-warp-маршрута (FULL
                 откатился/не применился, либо конфиг без Table=off поднялся
                 «вхолостую»);
    stopped    — конфиг есть, сервис остановлен (мягко выключен);
    off        — конфига нет (WARP не установлен / удалён)."""
    if not installed:
        return VERDICT_OFF
    if not active:
        return VERDICT_STOPPED
    if full:
        return VERDICT_ON if handshake_age <= HS_FRESH_SEC else VERDICT_STALLED
    return VERDICT_SELECTIVE if routes > 0 else VERDICT_BROKEN


def detect_role(state: dict) -> str:
    """Роль сервера для фичи: A — WARP на этом сервере (одиночный/Exit),
    B — этот сервер Entry, WARP живёт на exit-нодах, B-empty — Режим B,
    но exit-ноды не найдены (не настроены/удалены)."""
    if (state.get("install_mode") or "A") != "B":
        return "A"
    return "B" if collect_exit_nodes(state) else "B-empty"


def collect_exit_nodes(state: dict) -> list:
    """Все exit-ноды каскада из state.json — ЗЕРКАЛИТ сбор install_prompts.
    prompt_warp_choice() (Режим B): AWG активен → awg_exit_host + awg_nodes;
    иначе → VLESS chain_nodes (+legacy chain_exit_host); H2 → при
    h2_exit_enabled из секции hysteria2.exit_nodes. Дедуп по хосту —
    первая запись побеждает (нода может числиться в двух транспортах).

    Возвращает [{"host": str, "transport": "vless"|"awg"|"h2"}]."""
    nodes: list = []
    seen: set = set()

    def _add(host, transport):
        host = (host or "").strip()
        if host and host not in seen:
            seen.add(host)
            nodes.append({"host": host, "transport": transport})

    # AWG-транспорт (заменяет VLESS-каскад — как во Flow и в «Сети → 7»)
    if state.get("awg_exit_enabled") or state.get("awg_installed"):
        _add(state.get("awg_exit_host"), "awg")
        for n in (state.get("awg_nodes") or []):
            if isinstance(n, dict):
                _add(n.get("host"), "awg")
    else:
        # VLESS-каскад: новый формат chain_nodes + legacy-поля одной ноды
        chain = state.get("chain_nodes")
        if isinstance(chain, list):
            for n in chain:
                if isinstance(n, dict):
                    _add(n.get("host"), "vless")
        else:
            _add(state.get("chain_exit_host"), "vless")

    # Hysteria2 — параллельный транспорт (секция hysteria2.exit_nodes[].ip)
    if state.get("h2_exit_enabled"):
        for n in ((state.get("hysteria2") or {}).get("exit_nodes") or []):
            if isinstance(n, dict):
                _add(n.get("ip"), "h2")
    return nodes


def remote_status_cmd() -> str:
    """Одна SSH-команда → все факты о WARP на ноде (маркеры WEX_*).
    Выполняется ОДНИМ roundtrip: конфиг существует / сервис активен /
    split-default FULL стоит (v4) / v6-сплиты стоят (FULL v2) / сколько
    всего wg-warp-маршрутов / возраст последнего хендшейка (999999 =
    хендшейка нет)."""
    return (
        "if [ -f " + WG_CONF_REMOTE + " ]; then echo WEX_CONF=1; "
        "else echo WEX_CONF=0; fi; "
        "if systemctl is-active --quiet wg-quick@wg-warp 2>/dev/null; "
        "then echo WEX_SVC=1; else echo WEX_SVC=0; fi; "
        "if [ -n \"$(ip route show 0.0.0.0/1 dev wg-warp 2>/dev/null)\" ] && "
        "[ -n \"$(ip route show 128.0.0.0/1 dev wg-warp 2>/dev/null)\" ]; "
        "then echo WEX_FULL=1; else echo WEX_FULL=0; fi; "
        "if [ -n \"$(ip -6 route show ::/1 dev wg-warp 2>/dev/null)\" ] && "
        "[ -n \"$(ip -6 route show 8000::/1 dev wg-warp 2>/dev/null)\" ]; "
        "then echo WEX_FULL6=1; else echo WEX_FULL6=0; fi; "
        "echo WEX_ROUTES=$(ip route show 2>/dev/null | grep -c wg-warp); "
        "H=$(wg show wg-warp latest-handshakes 2>/dev/null | "
        "awk '{print $2}'); NOW=$(date +%s); "
        "if [ -n \"$H\" ] && [ \"$H\" -gt 0 ] 2>/dev/null; "
        "then echo WEX_HS=$((NOW-H)); else echo WEX_HS=999999; fi"
    )


def parse_remote_status(out: str) -> dict:
    """Парсер вывода remote_status_cmd(): маркеры WEX_KEY=value → факты +
    verdict_from_status(). Неизвестные строки игнорируются (systemctl
    disable и пр. могут писать в stdout/stderr свои сообщения)."""
    vals = {"WEX_CONF": 0, "WEX_SVC": 0, "WEX_FULL": 0, "WEX_FULL6": 0,
            "WEX_ROUTES": 0, "WEX_HS": 999999}
    for line in (out or "").splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        if key in vals:
            try:
                vals[key] = int(val.strip())
            except ValueError:
                pass
    installed = bool(vals["WEX_CONF"])
    active    = bool(vals["WEX_SVC"])
    full      = bool(vals["WEX_FULL"])
    routes    = vals["WEX_ROUTES"]
    hs        = vals["WEX_HS"]
    return {
        "installed": installed,
        "active":    active,
        "full":      full,
        "full6":     bool(vals["WEX_FULL6"]),   # FULL v2: v6-сплиты (инфо)
        "routes":    routes,
        "handshake_age": hs,
        "verdict":   verdict_from_status(installed, active, full, routes, hs),
    }


def full_routes_present(route_lines: list) -> bool:
    """Обе половины split-default (0.0.0.0/1 + 128.0.0.0/1) через wg-warp
    в выводе `ip route show` (локальная проверка — те же факты, что
    проверяет remote_status_cmd на нодах)."""
    half1 = any(l.startswith("0.0.0.0/1 ") and "wg-warp" in l
                for l in route_lines)
    half2 = any(l.startswith("128.0.0.0/1 ") and "wg-warp" in l
                for l in route_lines)
    return half1 and half2


def warp_routes_count(route_lines: list) -> int:
    """Сколько всего строк основной таблицы уходит в wg-warp."""
    return sum(1 for l in route_lines if "wg-warp" in l)


def remote_disable_cmd(awg_v4nets=None, awg_v6nets=None) -> str:
    """Мягкое выключение WARP на ноде (конфиг и аккаунт wgcf СОХРАНЯЮТСЯ —
    повторное включение мгновенно, без регистрации и 429).

    Порядок: stop (PostDown-хуки, если записаны, чистят split-default/
    table 1000/rules 30000 v4+v6 сами) → disable (не вернётся после
    ребута ноды) → снятие маркера confirm → ЯВНАЯ зачистка маршрутов
    v4+v6 (конфиги БЕЗ персистентных хуков — wg-quick с Table=off
    маршрутов не знает) → снятие watchdog-таймера установки → маркер
    успеха. Каждая команда глушится от ошибок: цель — выключить, а не
    упасть на «маршрута нет».

    Транзит AWG-каскада (awg_v4nets/awg_v6nets, инцидент 18.12.2026):
    правила awg0↔wg-warp мертвы без интерфейса — PostDown чистит только
    ЗАПИСАННЫЕ хуки, явная зачистка страхует старые конфиги; подсети
    снимаются probe ДО остановки (после stop подсети awg0 недоступны)."""
    tr = "; ".join(_warp_remote_module().awg_cascade_transit_cleanup_segments(
        awg_v4nets, awg_v6nets))
    return (
        "systemctl stop wg-quick@wg-warp 2>/dev/null; "
        "systemctl disable wg-quick@wg-warp 2>/dev/null; "
        + ((tr + "; ") if tr else "")
        + "rm -f /etc/warp-remote-confirmed; "
        "ip route del 0.0.0.0/1 dev wg-warp 2>/dev/null; "
        "ip route del 128.0.0.0/1 dev wg-warp 2>/dev/null; "
        "ip -6 route del ::/1 dev wg-warp 2>/dev/null; "
        "ip -6 route del 8000::/1 dev wg-warp 2>/dev/null; "
        "ip rule del pref 30000 2>/dev/null; "
        "ip -6 rule del pref 30000 2>/dev/null; "
        "ip route del table 1000 default 2>/dev/null; "
        "ip -6 route del table 1000 default 2>/dev/null; "
        "systemctl stop warp-remote-confirm.timer 2>/dev/null; "
        "systemctl reset-failed warp-remote-confirm.service 2>/dev/null; "
        "echo WEX_OFF_OK"
    )


def remote_hard_off_cmd(awg_v4nets=None, awg_v6nets=None) -> str:
    """Полное отключение на ноде: мягкое выключение + удаление конфига
    wg-warp.conf. Аккаунт /etc/wireguard/wgcf-account.toml СОЗНАТЕЛЬНО
    сохраняется (Cloudflare лимитирует регистрации с IP — 429; повторная
    установка с готовым account.toml идёт без регистрации, как
    warp.uninstall_warp() локально)."""
    return (remote_disable_cmd(awg_v4nets, awg_v6nets)
            + f"; rm -f {WG_CONF_REMOTE}; echo WEX_HARD_OK")


def remote_reenable_cmd(endpoint_ips=None, gw=None, iface: str = "",
                        node_ip: str = "", v6: str = "", v6gw: str = "",
                        awg_v4nets=None, awg_v6nets=None) -> str:
    """Повторное включение остановленной ноды (конфиг существует).

    systemctl enable --now поднимет туннель; записанная при установке
    персистентность (PostUp) сама восстановит эндпоинты CF/table 1000
    v4+v6/сплиты/rules 30000. Для конфигов БЕЗ PostUp (старая
    установка) те же сегменты выполняются явно — postup_cmd()
    идемпотентен (route replace / add 2>/dev/null || true), двойное
    применение с записанной персистентностью безопасно. FULL v2
    (17.12.2026): host-маршруты — только эндпоинты CF; защита
    входящих — генерический from-rule; при v6 на ноде — v6-сегменты
    (иначе v6 утекал бы через провайдера). AWG-каскад транзит
    (awg_v4nets/awg_v6nets, инцидент 18.12.2026): старые конфиги без
    персистентности тоже получают правила awg0↔wg-warp — транзит
    каскада не должен зависеть от возраста конфига."""
    postup = _warp_remote_module().postup_cmd(
        endpoint_ips, gw, iface, node_ip, v6=v6, v6gw=v6gw,
        awg_v4nets=awg_v4nets, awg_v6nets=awg_v6nets)
    return (
        "systemctl enable wg-quick@wg-warp >/dev/null 2>&1; "
        "systemctl start wg-quick@wg-warp; "
        f"{postup}; "
        "echo WEX_ON_OK"
    )


def trace_warp_cmd() -> str:
    """Проба egress: warp=on за туннелем (1.1.1.1-first — без DNS, прод;
    фолбэк www.cloudflare.com). Возвращает 'warp=on ip=…' или пусто."""
    return (
        f"curl -s --max-time 25 {TRACE_PRIMARY} 2>/dev/null | "
        "grep -E '^(warp|ip)=' | tr '\\n' ' '"
    )


def _is_ipv4(s: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address((s or "").strip())
        return ":" not in (s or "")
    except ValueError:
        return False


def header_line_parts(verdict: str, mode: str = "",
                      nodes_on: int = 0, nodes_total: int = 0,
                      age_sec: Optional[int] = None) -> tuple:
    """(текст, цвет) для строки шапки «Exit за CF WARP: …».

    Режим A: verdict → On/Selective/Off/Проблема (+режим в скобках).
    Режим B: nodes_on/nodes_total → On (N/N) / Частично (N/M) / Off;
    age_sec — возраст кэша (для Режима B), добавляется приглушённо."""
    label, color = VERDICT_DISPLAY.get(verdict, ("?", YELLOW))
    text = label
    if verdict in (VERDICT_ON, VERDICT_SELECTIVE) and mode:
        text = f"{label} ({mode})"
    if nodes_total > 0:
        if verdict == VERDICT_ON and nodes_on == nodes_total:
            text = f"On ({nodes_on}/{nodes_total})"
        elif nodes_on > 0:
            text = f"Частично ({nodes_on}/{nodes_total})"
        elif verdict in (VERDICT_OFF, VERDICT_STOPPED):
            text = "Off"
        else:
            text = label
    if age_sec is not None and age_sec >= 0:
        mins = int(age_sec // 60)
        suffix = f"проверено {mins} мин назад" if mins >= 1 else "только что"
        text = f"{text}  ·  {suffix}"
    return (text, color)


def node_settings_default() -> dict:
    """Пер-нода настройки (без секретов): SSH-порт и метод аутентификации
    запоминаются, пароль — НИКОГДА (runtime-only, паттерн AWG_SSH_PASSWORD)."""
    return {"ssh_port": 22, "auth_method": "key"}


# =============================================================================
#  ПЕРСИСТ state.json → warp_exit (автономно, паттерн warp.py: fcntl)
# =============================================================================
def _state_json_read() -> dict:
    try:
        return json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {}
    except Exception:
        return {}


def warp_exit_load() -> dict:
    """Секция warp_exit целиком: {"nodes": {host: {ssh_port, auth_method,
    transport, last_status, last_check_ts, last_detail}}}."""
    sec = _state_json_read().get(WARP_EXIT_KEY)
    return sec if isinstance(sec, dict) else {"nodes": {}}


def warp_exit_save(section: dict) -> None:
    """Атомарно обновляет ТОЛЬКО ключ warp_exit в state.json: перечитывает
    файл под эксклюзивной fcntl-блокировкой непосредственно перед записью —
    не затирает UUID пользователей и warp_*-ключи, изменённые конкурентно
    (паттерн warp._warp_state_save_autonomously)."""
    import fcntl
    try:
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        if not STATE_FILE.exists():
            STATE_FILE.write_text("{}")
        with STATE_FILE.open("r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                content = f.read()
                state = json.loads(content) if content else {}
                state[WARP_EXIT_KEY] = section
                f.seek(0)
                f.truncate()
                f.write(json.dumps(state, indent=2, ensure_ascii=False))
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
    except Exception as e:
        _warn(f"Не удалось сохранить warp_exit state: {e}")


def node_settings(host: str) -> dict:
    """Настройки ноды (ssh_port/auth_method + последний статус), с
    санкционированными дефолтами при отсутствии/битой записи."""
    rec = (warp_exit_load().get("nodes") or {}).get((host or "").strip())
    if not isinstance(rec, dict):
        rec = {}
    merged = node_settings_default()
    merged.update({k: v for k, v in rec.items() if k in merged})
    return merged


def node_settings_update(host: str, **kv) -> None:
    """Обновляет поля записи ноды (ssh_port / auth_method / transport /
    last_status / last_check_ts / last_detail), не трогая остальные."""
    section = warp_exit_load()
    section.setdefault("nodes", {})
    host = (host or "").strip()
    rec = section["nodes"].get(host) or {}
    rec.update({k: v for k, v in kv.items() if v is not None})
    section["nodes"][host] = rec
    warp_exit_save(section)


def record_node_status(host: str, verdict: str, transport: str = "",
                       detail: str = "") -> None:
    """Кэш статуса ноды для шапки главного меню (Режим B)."""
    node_settings_update(host, transport=transport or None,
                         last_status=verdict, last_check_ts=int(time.time()),
                         detail=detail or None)


def record_flow_result(results: list) -> None:
    """Точка синхронизации с установочным Flow: _core._warp_flow_apply()
    вызывает после цикла warp_remote_install() — выбор пользователя
    («включить WARP на этой ноде») немедленно отражается в шапке, не
    дожидаясь первой живой пробы. results: [{"host", "transport", "ok"}]."""
    for r in (results or []):
        if isinstance(r, dict) and r.get("host"):
            record_node_status(
                r["host"],
                VERDICT_ON if r.get("ok") else VERDICT_OFF,
                transport=r.get("transport", ""),
                detail="установочный Flow",
            )


# =============================================================================
#  СТАТУС: ЛОКАЛЬНЫЙ (Режим A) — живые факты, как WARP-менеджер
# =============================================================================
def local_warp_status() -> dict:
    """Реальное состояние WARP на ЭТОМ сервере. Читает те же артефакты,
    что оставляет Flow (warp.configure_warp) и WARP-менеджер: конфиг
    /etc/wireguard/wg-warp.conf, транспорт-aware сервис (_warp_service_name
    — wg-quick@wg-warp либо chimera-warp-awg.service), живые маршруты,
    хендшейк (_wg_latest_handshake — wg/awg прозрачны) + режим из state."""
    st = {
        "installed": False, "active": False, "mode": "", "full": False,
        "routes": 0, "handshake_age": 999999, "service": "—",
        "transport": "—", "endpoint": "", "protect_ips": [],
        "ssh_ip": "", "verdict": VERDICT_OFF,
    }
    try:
        warp = _warp_module()
        st["installed"] = warp._warp_is_installed()
        if st["installed"]:
            st["active"]    = warp._warp_service_active()
            st["service"]   = warp._warp_service_name()
            st["transport"] = warp._transport_label()
            st["endpoint"]  = warp._wg_runtime_endpoint() or ""
            hs_epoch = warp._wg_latest_handshake()
            if hs_epoch > 0:
                st["handshake_age"] = max(0, int(time.time() - hs_epoch))
    except Exception as e:  # старые установки без модуля warp — не падаем
        _warn(f"Локальный статус WARP недоступен ({type(e).__name__}: {e})")
        return st

    state = _state_json_read()
    st["mode"]        = (state.get("warp_mode") or "")
    st["protect_ips"] = [ip for ip in (state.get("warp_protect_ips") or [])
                         if isinstance(ip, str)]
    st["ssh_ip"]      = (state.get("warp_ssh_ip") or "")

    try:
        core = _core_module()
        r = core._run(["ip", "route", "show"], capture=True, check=False)
        lines = (r.stdout or "").splitlines()
        st["full"]   = full_routes_present(lines)
        st["routes"] = warp_routes_count(lines)
    except Exception:
        pass

    st["verdict"] = verdict_from_status(
        st["installed"], st["active"], st["full"],
        st["routes"], st["handshake_age"])
    return st


# =============================================================================
#  СТАТУС: УДАЛЁННЫЙ (Режим B) — одна SSH-команда на ноду
# =============================================================================
def _ssh_run(host: str, cmd: str, auth_method: str = "key",
             ssh_password: str = "", ssh_port: int = 22,
             timeout: int = SSH_TIMEOUT_SEC) -> subprocess.CompletedProcess:
    """SSH-выполнение через машинерию warp_remote (sshpass -e / BatchMode).
    Возвращает CompletedProcess; таймаут → rc=124 с пояснением в stderr."""
    core = _core_module()
    wr = _warp_remote_module()
    ssh_base, env = wr._build_ssh_base(host, auth_method, ssh_password,
                                       ssh_port)
    if ssh_base is None:
        return subprocess.CompletedProcess([], 1, stdout="",
                                           stderr="sshpass недоступен")
    try:
        return core._run([*ssh_base, f"root@{host}", cmd],
                         capture=True, check=False, env=env, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess([], 124, stdout="",
                                           stderr=f"SSH timeout {timeout}s")


def remote_warp_status(host: str, auth_method: str = "key",
                       ssh_password: str = "", ssh_port: int = 22) -> dict:
    """Живая проба ноды: remote_status_cmd одной командой → факты+вердикт.
    SSH недоступен → verdict=unreachable (нода не потеряна — возможно,
    нужен пароль/порт, см. настройки ноды в подменю 5)."""
    r = _ssh_run(host, remote_status_cmd(), auth_method, ssh_password,
                 ssh_port)
    out = r.stdout or ""
    if r.returncode != 0 or "WEX_CONF=" not in out:
        err = (r.stderr or "").strip().splitlines()
        detail = err[-1][:120] if err else f"rc={r.returncode}"
        return {"reachable": False, "verdict": VERDICT_UNREACHABLE,
                "error": detail, "installed": False, "active": False,
                "full": False, "routes": 0, "handshake_age": 999999}
    st = parse_remote_status(out)
    st["reachable"] = True
    return st


def _remote_gw_iface(host, auth_method, ssh_password, ssh_port):
    """(gw, iface, node_ip, our_ip, v6, v6gw) ноды — для FULL v2.
    Зеркалит шаги 2 установки warp_remote_install (ip route show default +
    $SSH_CONNECTION: client-ip client-port SERVER-IP server-port +
    глобальный v6 + v6-шлюз — v6 тоже за CF, иначе утечка через
    провайдера при UseIPv6v4)."""
    wr = _warp_remote_module()
    r = _ssh_run(host, "ip route show default", auth_method, ssh_password,
                 ssh_port, timeout=25)
    gw, iface = wr.parse_default_route(r.stdout or "")
    r = _ssh_run(host, "echo $SSH_CONNECTION", auth_method, ssh_password,
                 ssh_port, timeout=25)
    tok = (r.stdout or "").split()
    our_ip  = tok[0] if tok and _is_ipv4(tok[0]) else ""
    node_ip = tok[2] if len(tok) >= 3 and _is_ipv4(tok[2]) else ""
    if not node_ip and _is_ipv4(host):
        node_ip = host
    node_v6, node_v6gw = "", ""
    if iface:
        r = _ssh_run(host, f"ip -6 addr show dev {iface} scope global",
                     auth_method, ssh_password, ssh_port, timeout=25)
        node_v6 = wr.parse_global_v6(r.stdout or "")
        if node_v6:
            r = _ssh_run(host, "ip -6 route show default", auth_method,
                         ssh_password, ssh_port, timeout=25)
            node_v6gw, _ = wr.parse_default_route(r.stdout or "")
    return (gw, iface, node_ip, our_ip, node_v6, node_v6gw)


# =============================================================================
#  ДЕЙСТВИЯ: УДАЛЁННЫЕ НОДЫ (Режим B)
# =============================================================================
def action_remote_install(node: dict, entry_ip: str,
                          auth_method: str = "key",
                          ssh_password: str = "",
                          ssh_port: int = 22) -> bool:
    """Включение WARP на ноде — ровно та же механика, что в установочном
    Flow: warp_remote.warp_remote_install() (полный контракт: пакеты, wgcf
    c SFTP-фолбэком, пиннинг CF-хостов, host-маршруты эндпоинтов CF,
    watchdog 120с, верификация warp=on, персистентность PostUp/PostDown
    FULL v2, рестарт-пруф, endpoint-sweep при мёртвом хендшейке).
    FULL v2 (17.12.2026): IP ЭТОГО Entry больше НЕ получает host-маршрут —
    весь трафик ноды идёт за CF, каскад защищает генерический from-rule
    (entry_ip сохранён в вызове для совместимости Flow)."""
    wr = _warp_remote_module()
    host = node.get("host", "")
    ok = False
    try:
        ok = wr.warp_remote_install(
            host, auth_method=auth_method, ssh_password=ssh_password,
            ssh_port=ssh_port,
            protect_ips=[entry_ip] if entry_ip else None)
    except Exception as e:  # noqa: BLE001 — сбой ноды не валит меню
        _warn(f"WARP на {host}: непредвиденная ошибка: {e}")
    record_node_status(host, VERDICT_ON if ok else VERDICT_OFF,
                       transport=node.get("transport", ""),
                       detail="установка из тумблера" if ok else "сбой установки")
    return ok


def action_remote_disable(host: str, auth_method: str = "key",
                          ssh_password: str = "", ssh_port: int = 22,
                          hard: bool = False) -> bool:
    """Выключение WARP на ноде: soft (stop+disable+зачистка маршрутов,
    конфиг сохранён — повторный пуск мгновенный) или hard (+удаление
    конфига; аккаунт wgcf сохранён — анти-429). Верификация после: SSH
    жив и FULL-маршрутов нет — связь ноды важнее фичи. ДО остановки —
    probe AWG-каскада (инцидент 18.12.2026): подсети awg0 нужны для
    явной зачистки транзита awg0↔wg-warp (после stop они недоступны);
    probe недоступен → транзит не чистим (правила к мёртвому wg-warp
    безвредны, почистятся следующим циклом вкл/выкл)."""
    wr = _warp_remote_module()
    r = _ssh_run(host, wr.awg_cascade_probe_cmd(),
                 auth_method, ssh_password, ssh_port, timeout=30)
    cv4, cv6 = wr.parse_awg_cascade_probe(r.stdout or "")
    _cv4 = [cv4] if cv4 else None
    _cv6 = [cv6] if cv6 else None
    cmd = (remote_hard_off_cmd(_cv4, _cv6) if hard
           else remote_disable_cmd(_cv4, _cv6))
    r = _ssh_run(host, cmd, auth_method, ssh_password, ssh_port, timeout=90)
    marker = "WEX_HARD_OK" if hard else "WEX_OFF_OK"
    if marker not in (r.stdout or ""):
        _warn(f"Команда выключения не подтверждена на {host}: "
              f"{((r.stderr or '').strip() or f'rc={r.returncode}')[:160]}")
        record_node_status(host, VERDICT_UNREACHABLE,
                           detail="сбой выключения")
        return False
    # Верификация: SSH жив, split-default снят
    st = remote_warp_status(host, auth_method, ssh_password, ssh_port)
    if not st.get("reachable"):
        _warn(f"{host}: выключение выполнено, но повторная проба не прошла — "
              f"проверьте ноду вручную (связь могла лечь!)")
        record_node_status(host, VERDICT_UNREACHABLE, detail="нет пробы после выключения")
        return False
    if st.get("full"):
        _warn(f"{host}: FULL-маршруты всё ещё стоят после выключения — "
              f"проверьте ноду вручную (ip route | grep wg-warp)")
        record_node_status(host, st.get("verdict", VERDICT_BROKEN),
                           detail="FULL жив после выключения")
        return False
    record_node_status(host, VERDICT_STOPPED if st.get("installed") else VERDICT_OFF,
                       detail="полное удаление" if hard else "мягкое выключение")
    return True


def action_remote_reenable(host: str, auth_method: str = "key",
                           ssh_password: str = "",
                           ssh_port: int = 22) -> bool:
    """Быстрое включение УСТАНОВЛЕННОЙ, но остановленной ноды: enable --now
    + идемпотентные postup-сегменты FULL v2 (эндпоинты CF + таблицы 1000
    v4/v6 + from-rules + сплиты; v6 — при глобальном v6 ноды) +
    верификация (маршруты + trace warp=on). Провал верификации → откат в
    выключенное состояние (связь ноды дороже фичи). Конфига нет → False
    (нужна установка, пункт 1)."""
    st = remote_warp_status(host, auth_method, ssh_password, ssh_port)
    if not st.get("reachable"):
        record_node_status(host, VERDICT_UNREACHABLE)
        return False
    if not st.get("installed"):
        _warn(f"{host}: конфиг wg-warp не найден — нужно установить WARP "
              f"(пункт 1), быстрый пуск невозможен")
        record_node_status(host, VERDICT_OFF)
        return False

    gw, iface, node_ip, our_ip, node_v6, node_v6gw = _remote_gw_iface(
        host, auth_method, ssh_password, ssh_port)
    if not iface:
        _warn(f"{host}: не удалось определить шлюз ноды — быстрый пуск отменён")
        return False

    # FULL v2 (17.12.2026): host-маршруты — только эндпоинты CF (postup_cmd
    # подставит дефолтный набор); защита SSH/каскада — генерический
    # from-rule (наш IP/Entry НЕ хост-маршрутизируем: весь трафик ноды,
    # включая mtr до любых целей, идёт за CF — просьба владельца). При
    # глобальном v6 на ноде — v6-сегменты (иначе утечка через провайдера).
    # AWG-каскад (инцидент 18.12.2026): probe подсетей awg0 → транзит
    # awg0↔wg-warp в postup — старые конфиги без персистентности тоже.
    wr = _warp_remote_module()
    r = _ssh_run(host, wr.awg_cascade_probe_cmd(),
                 auth_method, ssh_password, ssh_port, timeout=30)
    cv4, cv6 = wr.parse_awg_cascade_probe(r.stdout or "")
    _cv4 = [cv4] if cv4 else None
    _cv6 = [cv6] if cv6 else None
    r = _ssh_run(host, remote_reenable_cmd(None, gw, iface, node_ip,
                                           v6=node_v6, v6gw=node_v6gw,
                                           awg_v4nets=_cv4, awg_v6nets=_cv6),
                 auth_method, ssh_password, ssh_port, timeout=90)
    if "WEX_ON_OK" not in (r.stdout or ""):
        _warn(f"{host}: команда включения не подтверждена — "
              f"{((r.stderr or '').strip() or f'rc={r.returncode}')[:160]}")
        record_node_status(host, VERDICT_BROKEN, detail="сбой пуска")
        return False

    time.sleep(5)  # хендшейк/маршруты (warp_remote_install ждёт так же)
    st = remote_warp_status(host, auth_method, ssh_password, ssh_port)
    if not st.get("reachable"):
        _warn(f"{host}: после включения SSH не отвечает — откат в выключенное")
        action_remote_disable(host, auth_method, ssh_password, ssh_port)
        return False
    if not st.get("full"):
        _warn(f"{host}: FULL-маршруты не встали — откат в выключенное "
              f"(диагностика: WARP-менеджер на ноде)")
        action_remote_disable(host, auth_method, ssh_password, ssh_port)
        return False
    if cv4 or cv6:
        # Транзит каскада обязан стоять при FULL (иначе чёрная дыра —
        # инцидент 18.12.2026): проверяем и при провале откатываем
        # (каскад важнее фичи)
        r = _ssh_run(host, wr.awg_cascade_transit_check_cmd(_cv4, _cv6),
                     auth_method, ssh_password, ssh_port, timeout=30)
        if "AWGC_TR_OK" not in (r.stdout or ""):
            _warn(f"{host}: транзит awg0→wg-warp не подтверждён после "
                  f"пуска — откат в выключенное (каскад важнее фичи)")
            record_node_status(host, VERDICT_BROKEN,
                               detail="транзит каскада не встал")
            action_remote_disable(host, auth_method, ssh_password, ssh_port)
            return False
    # trace: egress реально за Cloudflare?
    r = _ssh_run(host, trace_warp_cmd(), auth_method, ssh_password,
                 ssh_port, timeout=45)
    trace = (r.stdout or "").strip()
    if "warp=on" in trace:
        egress = ""
        for kv in trace.split():
            if kv.startswith("ip="):
                egress = kv[3:]
        _success(f"{host}: Exit за WARP включён (egress: "
                 f"{CYAN}{egress or 'Cloudflare'}{NC})")
        record_node_status(host, VERDICT_ON, detail=f"egress {egress}".strip())
        return True
    # trace пуст: хендшейк свежий → MTU/задержка (оставляем, предупреждаем);
    # мёртвый → egress чёрная дыра, откатываем
    if st.get("handshake_age", 999999) <= HS_DEAD_SEC:
        _warn(f"{host}: включён, но trace без warp=on (хендшейк свеж — "
              f"вероятно MTU/задержка; Endpoint-менеджер на ноде: "
              f"Настройки сети → 4)")
        record_node_status(host, VERDICT_ON, detail="trace пуст (MTU?)")
        return True
    _warn(f"{host}: туннель поднят, но хендшейк мёртв — откат в выключенное "
          f"(Endpoint недоступен с ноды; переустановка подберёт порт свипом)")
    action_remote_disable(host, auth_method, ssh_password, ssh_port)
    record_node_status(host, VERDICT_STOPPED, detail="хендшейк мёртв, откат")
    return False


# =============================================================================
#  ДЕЙСТВИЯ: ЛОКАЛЬНЫЙ WARP (Режим A) — зеркалим Flow и WARP-менеджер
# =============================================================================
def action_local_stop() -> bool:
    """Мягкое выключение — РОВНО ветка «Остановить туннель» WARP-менеджера
    (пункт 1): снять cron SELECTIVE-синка, снять активные маршруты,
    остановить транспорт-aware сервис, WARP_CONNECTED=False, state save.
    Конфиг и аккаунт wgcf остаются — повторное включение мгновенное."""
    try:
        warp = _warp_module()
        service = warp._warp_service_name()
        warp._manage_cron(False)
        warp._clear_active_routes()
        warp._run(["systemctl", "stop", service], check=False)
        warp._state_set("WARP_CONNECTED", False)
        warp._warp_state_save_autonomously()
        _success(f"Туннель WARP остановлен ({service}), маршруты сброшены — "
                 f"Exit за WARP: {BOLD}Off{NC}. Конфиг сохранён.")
        return True
    except Exception as e:  # noqa: BLE001
        _warn(f"Не удалось остановить WARP: {type(e).__name__}: {e}")
        return False


def action_local_start_saved() -> bool:
    """Быстрое включение установленного туннеля — ветка «Запустить туннель»
    WARP-менеджера: start + восстановление сохранённого режима (для FULL —
    с commit-confirm 45 сек: _apply_mode → _apply_full_mode_with_commit_confirm)."""
    try:
        warp = _warp_module()
        service = warp._warp_service_name()
        warp._run(["systemctl", "start", service], check=False)
        time.sleep(2)
        warp._state_set("WARP_CONNECTED", True)
        cur_mode = warp._state_get("WARP_MODE", warp.MODE_FULL) or warp.MODE_FULL
        warp._apply_mode(
            cur_mode,
            warp._state_get("WARP_SSH_CLIENT_IP", ""),
            warp._state_get("WARP_CUSTOM_IPS", []),
            warp._state_get("WARP_CUSTOM_DOMAINS", []))
        _success(f"Туннель WARP запущен ({service}), режим восстановлен: "
                 f"{CYAN}{cur_mode}{NC}")
        return True
    except Exception as e:  # noqa: BLE001
        _warn(f"Не удалось запустить WARP: {type(e).__name__}: {e}")
        return False


def action_local_uninstall() -> bool:
    """Полное удаление локального WARP — warp.uninstall_warp() (полный
    контракт: оба юнита, AWG-транспорт, кроны, конфиги, маршруты, state;
    аккаунт wgcf сохраняется — анти-429)."""
    try:
        return bool(_warp_module().uninstall_warp())
    except Exception as e:  # noqa: BLE001
        _warn(f"Ошибка удаления WARP: {type(e).__name__}: {e}")
        return False


# =============================================================================
#  ИНТЕРАКТИВНЫЕ ВВОДЫ
# =============================================================================
def _prompt_ipv4(text: str, default: str = "") -> str:
    """Валидированный IPv4 (или домен — с подтверждением). Пустой ввод при
    наличии дефолта → дефолт; 's' → отмена (''). Семантика зеркалит
    install_prompts._warp_prompt_ipv4 (это защита каскада, не опция)."""
    import ipaddress
    while True:
        try:
            suffix = f" [{default}]" if default else ""
            raw = input(f"  {text}{suffix}: ").strip()
        except KeyboardInterrupt:
            print()
            return ""
        if not raw and default:
            return default
        if not raw:
            _warn("Пустой ввод недопустим — связь Entry↔Exit будет разорвана "
                  "режимом FULL. Введите IP (или 's' — отмена).")
            continue
        if raw.lower() == "s":
            return ""
        try:
            ipaddress.ip_address(raw)
            return raw
        except ValueError:
            if "." in raw and " " not in raw:
                _warn(f"{raw!r} — не IP, а домен. Это допустимо, но IP "
                      f"надёжнее (резолв может измениться).")
                try:
                    again = input(f"  Оставить домен {raw}? [Y/n]: ").strip().lower()
                except KeyboardInterrupt:
                    return ""
                if again in ("", "y"):
                    return raw
                continue
            _warn(f"{raw!r} не похож на IP-адрес — попробуйте ещё раз "
                  f"(или 's' — отмена).")


def _prompt_yes_no(prompt: str, default: str = "n") -> bool:
    try:
        raw = input(f"  {prompt} ").strip().lower()
    except KeyboardInterrupt:
        print()
        return False
    if not raw:
        return default == "y"
    return raw in ("y", "yes", "да", "д")


def _ask_password(prompt: str) -> str:
    """getpass (без эха). EOF (нет TTY / stdin закрыт) → пустая строка —
    действие честно провалится на SSH-аутентификации с понятной ошибкой.
    KeyboardInterrupt пробрасывается наверх (обрабатывают вызовы).

    ВАЖНО: _core.getpass — это МОДУЛЬ (import getpass в монолите), а не
    функция; прямой вызов core.getpass(...) кидал бы TypeError — берём
    stdlib getpass.getpass явно."""
    import getpass as _gp
    try:
        return _gp.getpass(prompt)
    except EOFError:
        return ""


def _prompt_ssh_method(host: str, ask_password: bool = True) -> Optional[tuple]:
    """SSH-метод для ноды — ЗЕРКАЛИТ вопрос установочного Flow (VLESS-ноды
    не имеют SSH-кредов из установки; AWG-ноды теряют пароль — state
    хранит safe-копию без ssh_password). Возвращает (auth_method,
    ssh_password) или None при отмене. Выбор метода запоминается;
    ask_password=False — только метод (экран настроек: пароль просится
    лишь при реальном действии, см. _creds_for)."""
    saved = node_settings(host)
    default_auth = saved.get("auth_method", "key")
    print()
    _box_row()
    _box_row(f"  SSH-доступ к {BOLD}{host}{NC}:")
    _box_item("1", f"{GREEN}SSH-ключ{NC}  — ~/.ssh/id_ed25519 / id_rsa (рекомендуется)")
    _box_item("2", f"{CYAN}Пароль{NC}    — root-пароль ноды")
    _box_row()
    default_hint = "1" if default_auth == "key" else "2"
    try:
        a = input(f"  {CYAN}Метод SSH [1/2, Enter={default_hint}]:{NC} ").strip()
    except KeyboardInterrupt:
        print()
        return None
    if a == "2":
        node_settings_update(host, auth_method="password")
        if not ask_password:
            return ("password", "")
        try:
            ssh_pass = _ask_password(f"  Пароль root@{host}: ")
        except KeyboardInterrupt:
            print()
            _warn("Ввод пароля отменён — действие по ноде пропущено")
            return None
        return ("password", ssh_pass)
    node_settings_update(host, auth_method="key")
    return ("key", "")


def _prompt_ssh_creds(host: str) -> Optional[tuple]:
    """Метод + пароль для немедленного действия (мастер включения)."""
    return _prompt_ssh_method(host, ask_password=True)


def _creds_for(node: dict, ask_if_password: bool = True) -> Optional[tuple]:
    """Креды для действия над нодой: сохранённый метод (дефолт key);
    при password — пароль спрашивается (не персистится НИКОГДА)."""
    host = node.get("host", "")
    saved = node_settings(host)
    auth = saved.get("auth_method", "key")
    port = int(saved.get("ssh_port", 22) or 22)
    if auth == "password" and ask_if_password:
        try:
            ssh_pass = _ask_password(f"  Пароль root@{host}: ")
        except KeyboardInterrupt:
            print()
            return None
        return (auth, ssh_pass, port)
    return (auth, "", port)


# =============================================================================
#  ШАПКА ГЛАВНОГО МЕНЮ (status_panel) — «Exit за Cloudflare WARP: On/Off»
# =============================================================================
def header_payload() -> dict:
    """Данные строки шапки. Режим A — живой локальный чек (быстрый:
    файл+systemctl+ip route+wg — в 20-сек кэше снапшота панели). Режим B —
    кэш state.json (SSH-пробы в панели были бы недопустимо медленными);
    возраст кэша честно показывается."""
    state = _state_json_read()
    role = detect_role(state)
    payload = {"role": role, "verdict": "", "mode": "", "text": "",
               "color": DIM, "nodes_on": 0, "nodes_total": 0,
               "age_sec": None}
    if role == "A":
        st = local_warp_status()
        text, color = header_line_parts(st["verdict"], mode=st["mode"])
        payload.update({"verdict": st["verdict"], "mode": st["mode"],
                        "text": text, "color": color})
        return payload
    nodes = collect_exit_nodes(state)
    recs = (state.get(WARP_EXIT_KEY) or {}).get("nodes") or {}
    on = 0
    known = 0
    ssh_fail = 0
    last_ts = 0
    for n in nodes:
        rec = recs.get(n["host"]) or {}
        v = rec.get("last_status") or ""
        if v == VERDICT_UNREACHABLE:
            # «SSH не ответил» — это НЕ знание о состоянии ноды (нужен
            # порт/пароль); в счётчик известных не идёт, но флагается
            ssh_fail += 1
        elif v:
            known += 1
        if v == VERDICT_ON:
            on += 1
        ts = rec.get("last_check_ts") or 0
        last_ts = max(last_ts, int(ts) if isinstance(ts, int) else 0)
    payload["nodes_on"] = on
    payload["nodes_total"] = len(nodes)
    if known == 0 and ssh_fail == 0:
        payload.update({"verdict": "", "text": "—  (проверка: Сеть → W)",
                        "color": DIM})
        return payload
    if on == len(nodes) and len(nodes) > 0:
        verdict = VERDICT_ON
    elif on > 0:
        verdict = "partial"
    elif on == 0:
        verdict = VERDICT_OFF if known else VERDICT_UNREACHABLE
    text, color = header_line_parts(
        verdict, nodes_on=on, nodes_total=len(nodes),
        age_sec=max(0, int(time.time()) - last_ts) if last_ts else None)
    if ssh_fail:
        text += f"  ·  SSH ✗{ssh_fail}"
    payload.update({"verdict": verdict, "text": text, "color": color})
    return payload


# =============================================================================
#  МАСТЕР ВКЛЮЧЕНИЯ: ЛОКАЛЬНЫЙ (Режим A) — зеркалит install_prompts Flow
# =============================================================================
def _geo_warning_box() -> None:
    """Гео-чек + предупреждение ТСПУ — дословная логика Flow
    (prompt_warp_choice Режим A): РФ/неизвестно → красное жирное; не-РФ →
    жёлтое (гео-чек врёт — предупреждение есть всегда, но мягче)."""
    cc, cname, cflag = ("??", "Unknown", "🌐")
    try:
        from chimera.modules.resources import get_server_country_cached
        cc, cname, cflag = get_server_country_cached()
    except Exception as e:
        _info(f"Гео-чек недоступен ({e}) — показываю полное предупреждение.")
    geo_ru = (cc or "").upper() == "RU"
    geo_unknown = (cc or "") in ("??", "")
    _box_desc(f"Гео этого сервера: {cflag} {cname} ({cc or '?'})"
              f"{YELLOW} — гео-чек иногда ошибается{NC}")
    _box_row()
    if geo_ru or geo_unknown:
        _box_wrap_msg(f"  {RED}{BOLD}", 2,
            "⚠ ВНИМАНИЕ: ТСПУ (DPI) зачастую БЛОКИРУЕТ WARP на российских "
            "хостингах — хендшейк не проходит, туннель мёртв. "
            "Возможна установка, но с большой вероятностью потребует "
            "подбора Endpoint (порт 864/IPv6 и т.п.).")
        _box_wrap_msg(f"  {RED}{BOLD}", 2,
            "Если этот сервер — зарубежная Exit-нода каскада, WARP "
            "безопасен и рекомендуется.")
    else:
        _box_wrap_msg(f"  {YELLOW}", 2,
            "Сервер определён как зарубежный — ТСПУ-блокировка WARP "
            "неактуальна. Но гео-чек иногда ошибается: если сервер "
            "фактически в РФ — WARP может не прохендшейкаться "
            "(лечится подбором Endpoint в WARP manager).")


def prompt_local_enable() -> None:
    """Мастер включения «Exit за WARP» на этом сервере — тот же сценарий,
    что предлагал установочный Flow (Режим A): гео/ТСПУ → IP Entry для
    Exit-ноды каскада → режим (дефолт FULL) → configure_warp() с
    commit-confirm. Отдельный быстрый путь для установленного туннеля.
    При уже включённом WARP — предложение переконфигурировать (полный
    мастер: смена режима/защиты с commit-confirm, конфиг переиспользуется)."""
    warp = _warp_module()
    st = local_warp_status()

    reconfigure = False
    if st["verdict"] == VERDICT_ON:
        print()
        _box_top("☁  EXIT ЗА CLOUDFLARE WARP — уже включён")
        _box_row()
        _box_row(f"  WARP активен (режим {CYAN}{st['mode'] or '?'}{NC}) — egress уже "
                 f"уходит за Cloudflare")
        _box_row()
        _box_desc("Переконфигурация: смена режима, защита Entry-IP, списки")
        _box_desc("SELECTIVE — с commit-confirm 45 сек (для FULL).")
        _box_bottom()
        if not _prompt_yes_no(f"{YELLOW}Переконфигурировать WARP? [y/N]:{NC}"):
            return
        reconfigure = True

    print()
    _box_top("☁  EXIT ЗА CLOUDFLARE WARP — включение на этом сервере")
    _box_row()
    _box_desc("Интернет будет видеть IP Cloudflare (104.28.x.x), а не реальный IP ноды.")
    _box_desc("Жалобы/баны уходят в Cloudflare; реальный IP сервера не светится.")
    _box_row()
    _geo_warning_box()
    _box_row()

    # ── Быстрый путь: туннель установлен, но не активен/не в FULL ───────────
    if st["installed"] and not reconfigure:
        _box_row(f"  WARP {GREEN}установлен{NC} (режим: {st['mode'] or 'не задан'}), "
                 f"текущее состояние: {st['verdict']}")
        _box_row()
        _mode_hint = f" {st['mode']}" if st["mode"] else ""
        _box_item("1", f"🟢 Быстрый пуск — запустить туннель и восстановить "
                       f"сохранённый режим{_mode_hint}")
        _box_item("2", "🛠  Полный мастер (гео-предупреждения, защита Entry-IP, "
                       "выбор режима, переустановка конфига при необходимости)")
        _box_item("0", "Отмена")
        _box_bottom()
        try:
            ch = input(f"  {CYAN}Выбор [1]:{NC} ").strip() or "1"
        except KeyboardInterrupt:
            print()
            return
        if ch == "0":
            return
        if ch == "1":
            action_local_start_saved()
            return
        # ch == "2" — полный мастер в НОВОМ боксе
        print()
        _box_top("☁  CLOUDFLARE WARP — параметры включения")
    _box_row()
    _box_item("Y", "Этот сервер будет Exit-нодой каскада (chimera на Entry где-то ещё)")
    _box_desc("Тогда нужен IP Entry-ноды — под него строится защитный")
    _box_desc("host-маршрут мимо WARP-туннеля.")
    _box_item("N", "Обычный одиночный сервер (без Entry)")
    _box_row()
    while True:
        try:
            ch2 = input(f"  {CYAN}Это Exit-нода каскада? [y/N]:{NC} ").strip().lower()
        except KeyboardInterrupt:
            print()
            return
        if ch2 in ("", "n"):
            protect_entry_ip = ""
            break
        if ch2 == "y":
            _box_wrap_msg(f"  {RED}{BOLD}", 2,
                "УКАЖИТЕ IP ВХОДНОЙ НОДЫ (Entry) — ОБЯЗАТЕЛЬНО! Без него "
                "режим FULL уведёт связь Entry↔Exit в туннель WARP и "
                "РАЗОРВЁТ каскад (и, возможно, SSH). "
                f"{NC}('s' — отказаться от WARP)")
            saved_protect = (st.get("protect_ips") or [""])[0]
            entry_ip = _prompt_ipv4(f"{BOLD}IP Entry-ноды:{NC}",
                                    default=saved_protect)
            if not entry_ip:
                _warn("IP Entry не указан — включение WARP отменено "
                      "(каскад в безопасности).")
                return
            protect_entry_ip = entry_ip
            break
        _warn("Введите y или n")

    _box_row()
    _box_row(f"  {BLUE}Режим маршрутизации WARP:{NC}")
    _box_item("1", f"🌐 FULL — весь трафик {GREEN}(это и есть «Exit за WARP»){NC}")
    _box_item("2", f"🎯 SELECTIVE — выборочные ресурсы")
    _box_item("3", f"🇷🇺 RUNET — заблокированные РФ ресурсы")
    _box_row()
    mode_map = {"1": "full", "2": "selective", "3": "runet"}
    while True:
        try:
            mv = input(f"  {CYAN}Режим [1]:{NC} ").strip() or "1"
        except KeyboardInterrupt:
            print()
            return
        if mv in mode_map:
            mode_selected = mode_map[mv]
            break
        _warn("Введите 1, 2 или 3")

    custom_ips, custom_domains = [], []
    if mode_selected == "selective":
        custom_ips, custom_domains = warp._prompt_selective_lists()

    _box_bottom()  # закрываем бокс параметров — вывод configure_warp идёт вне рамки
    if not _prompt_yes_no(f"{YELLOW}Установить и включить WARP? [y/N]:{NC}"):
        _info("Отменено — состояние сервера не изменилось")
        return

    ssh_ip = warp._detect_ssh_client_ip()
    protect = [protect_entry_ip] if protect_entry_ip else (
        st.get("protect_ips") or None)
    try:
        ok = warp.configure_warp(
            mode=mode_selected,
            ssh_client_ip=ssh_ip,
            custom_ips=custom_ips,
            custom_domains=custom_domains,
            protect_ips=protect,
        )
    except Exception as e:  # noqa: BLE001
        _warn(f"Ошибка включения WARP: {e}")
        return

    print()
    _box_top("☁  EXIT ЗА CLOUDFLARE WARP — РЕЗУЛЬТАТ")
    _box_row()
    if ok:
        _box_row(f"  {GREEN}{BOLD}Включён{NC} — egress уходит за Cloudflare "
                 f"(режим {CYAN}{mode_selected}{NC})")
        if mode_selected == "full":
            _box_row(f"  Подтвердите связность в commit-confirm промпте выше "
                     f"{DIM}(y в течение 45 сек — иначе автооткат){NC}")
            _box_row(f"  Endpoint по умолчанию: {DIM}engage.cloudflareclient.com:2408{NC}")
            _box_row(f"  Подобрать/сменить Endpoint: {BOLD}WARP-менеджер "
                     f"(Настройки сети → 4) → 6{NC}")
        _box_row(f"  Статус фичи — в шапке главного меню: "
                 f"{GREEN}Exit за CF WARP: On{NC}")
    else:
        _box_row(f"  {YELLOW}Не включён{NC} (регистрация CF/сеть?) — сервер "
                 f"работает как раньше")
        _box_row(f"  Диагностика: {BOLD}WARP-менеджер (Настройки сети → 4){NC}")
    _box_bottom()


# =============================================================================
#  МАСТЕР ВКЛЮЧЕНИЯ: УДАЛЁННЫЙ (Режим B) — per-node вопросы как во Flow
# =============================================================================
def _entry_ip_cached() -> str:
    """IP этого Entry (идёт в host-маршрутную защиту каждой ноды)."""
    try:
        from chimera.modules.resources import get_server_ip
        return (get_server_ip("4") or "").strip()
    except Exception:
        return ""


def prompt_remote_enable(nodes: list, statuses: dict) -> None:
    """Мастер по нодам — ЗЕРКАЛИТ per-node вопросы Flow (Режим B):
    для каждой ноды, где WARP ещё не включён, — вопрос y/N; при y —
    SSH-метод (key/password) и warp_remote_install с защитой IP Entry."""
    entry_ip = _entry_ip_cached()
    print()
    _box_top(f"☁  EXIT ЗА CLOUDFLARE WARP — включение на exit-нодах ({len(nodes)})")
    _box_row()
    _box_desc("WARP ставится на ноду по SSH (wgcf + WireGuard + FULL).")
    _box_desc(f"Ваш IP ({entry_ip or '?'}) и IP этого Entry уходят в защиту")
    _box_desc("маршрутов — каскад не ложится в туннель.")
    _box_row()
    if not entry_ip:
        _warn("IP этого Entry не определён — защита каскада неполная "
              "(установка продолжится, нода сама защищает live-SSH)")
    _box_bottom()

    for idx, node in enumerate(nodes, 1):
        host = node["host"]
        st = statuses.get(host) or {}
        verdict = st.get("verdict", "")
        if verdict == VERDICT_ON:
            _info(f"Нода {idx}/{len(nodes)}: {host} — WARP уже включён, пропуск")
            continue
        print()
        _box_top(f"Нода {idx}/{len(nodes)}: {host} "
                 f"({node.get('transport', '?').upper()})")
        _box_row()
        if verdict:
            label, color = VERDICT_DISPLAY.get(verdict, (verdict, DIM))
            _box_row(f"  Текущий статус: {color}{label}{NC}")
            _box_row()
        if not _prompt_yes_no(f"{CYAN}Установить WARP на {host}? [y/N]:{NC}"):
            _box_bottom()
            continue
        creds = _prompt_ssh_creds(host)  # строки внутри открытого бокса
        _box_bottom()  # закрыть ДО установки — warp_remote_install рисует свои боксы
        if creds is None:
            continue
        auth, ssh_pass = creds
        saved = node_settings(host)
        action_remote_install(node, entry_ip, auth_method=auth,
                              ssh_password=ssh_pass,
                              ssh_port=int(saved.get("ssh_port", 22) or 22))
    print()
    _box_top("☁  EXIT ЗА CLOUDFLARE WARP — включение завершено")
    _box_row()
    _box_row(f"  {DIM}Статусы нод обновлены — шапка главного меню и пункт W{NC}")
    _box_bottom()


def prompt_remote_disable(nodes: list, statuses: dict, hard: bool = False) -> None:
    """Выключение на всех нодах: подтверждение → per-node действие
    (creds из сохранённых настроек, пароль — по запросу)."""
    word = "УДАЛИТЬ WARP на всех нодах" if hard else "Выключить WARP на всех нодах"
    print()
    _box_top(f"☁  EXIT ЗА CLOUDFLARE WARP — {word}")
    _box_row()
    if hard:
        _box_wrap_msg(f"  {RED}{BOLD}", 2,
            "На ВСЕХ перечисленных нодах будет удалён конфиг wg-warp. "
            "Аккаунты wgcf сохраняются (переустановка без 429). "
            "Egress нод вернётся к их реальным IP.")
    else:
        _box_wrap_msg(f"  {YELLOW}", 2,
            "Туннели будут остановлены (конфиги сохранены — повторное "
            "включение мгновенное). Egress нод вернётся к их реальным IP.")
    _box_row()
    for node in nodes:
        st = statuses.get(node["host"]) or {}
        v = st.get("verdict", "не проверен")
        _box_row(f"  • {node['host']} ({node.get('transport', '?').upper()}): {v}")
    _box_row()
    if not _prompt_yes_no(f"{YELLOW}Подтвердить? [y/N]:{NC}"):
        _box_bottom()
        _info("Отменено")
        return
    _box_bottom()  # закрыть ДО действий — каждый action печатает свой вывод

    ok_n = 0
    for node in nodes:
        host = node["host"]
        st = statuses.get(host) or {}
        if st.get("verdict") in (VERDICT_OFF, ""):
            continue  # не установлен/не проверен — выключать нечего
        creds = _creds_for(node)
        if creds is None:
            _warn(f"{host}: пропущена (нет кредов)")
            continue
        auth, ssh_pass, port = creds
        if action_remote_disable(host, auth_method=auth, ssh_password=ssh_pass,
                                 ssh_port=port, hard=hard):
            ok_n += 1
    if ok_n:
        _success(f"Готово: {ok_n} нод(а) обработано — Exit за WARP: {BOLD}Off{NC}")
    else:
        _warn("Ни одна нода не обработана")


def check_all_nodes(nodes: list, quiet: bool = False) -> dict:
    """Живая SSH-проба всех нод (метод из сохранённых настроек; для
    password-нод пароль НЕ спрашивается — статус-проба идёт отложенно,
    verdict=unreachable честно показывает 'нужен пароль'). Результат:
    {host: status-dict}; каждый статус кэшируется для шапки."""
    statuses: dict = {}
    total = len(nodes)
    for idx, node in enumerate(nodes, 1):
        host = node["host"]
        if not quiet:
            print(f"  {DIM}[{idx}/{total}]{NC} проба {BOLD}{host}{NC} ...",
                  end="", flush=True)
        saved = node_settings(host)
        st = remote_warp_status(
            host,
            auth_method=saved.get("auth_method", "key"),
            ssh_password="",  # статуса достаточно и по ключу
            ssh_port=int(saved.get("ssh_port", 22) or 22))
        statuses[host] = st
        record_node_status(host, st["verdict"],
                           transport=node.get("transport", ""))
        if not quiet:
            label, color = VERDICT_DISPLAY.get(st["verdict"], ("?", YELLOW))
            print(f" {color}{label}{NC}")
    return statuses


# =============================================================================
#  ПОДМЕНЮ: НОДА (Режим B)
# =============================================================================
def _verdict_detail(st: dict) -> str:
    """Человекочитаемая деталь статуса ноды для таблицы."""
    v = st.get("verdict", "")
    if v == VERDICT_ON:
        hs = st.get("handshake_age", 999999)
        return f"FULL активен, хендшейк {hs} сек назад"
    if v == VERDICT_SELECTIVE:
        return f"маршруты wg-warp: {st.get('routes', 0)} (не FULL)"
    if v == VERDICT_STALLED:
        return "FULL стоит, но хендшейк мёртв — egress гибнет!"
    if v == VERDICT_BROKEN:
        return "сервис активен, маршрутов нет"
    if v == VERDICT_STOPPED:
        return "установлен, туннель остановлен"
    if v == VERDICT_OFF:
        return "не установлен"
    if v == VERDICT_UNREACHABLE:
        return f"SSH не ответил ({st.get('error', '?')})"
    return "не проверен"


def _probe_node(host: str, transport: str = "") -> dict:
    """Одна живая проба ноды по сохранённым настройкам (без пароля —
    password-нода честно вернёт unreachable: для статуса по ключу его
    достаточно) + кэширование результата для шапки меню."""
    saved = node_settings(host)
    st = remote_warp_status(
        host, auth_method=saved.get("auth_method", "key"),
        ssh_password="", ssh_port=int(saved.get("ssh_port", 22) or 22))
    record_node_status(host, st["verdict"], transport=transport)
    return st


def _menu_node(node: dict) -> None:
    """Подменю одной exit-ноды: статус + вкл (установка/быстрый пуск) /
    выкл (мягко/полное) / перепроверка / SSH-настройки (порт/метод).
    Проба — при входе и после КАЖДОГО действия (навигация по меню не
    должна ждать SSH); пункт 5 — принудительная перепроверка."""
    host = node["host"]
    st = _probe_node(host, node.get("transport", ""))
    while True:
        os.system("clear")
        print()
        saved = node_settings(host)
        label, color = VERDICT_DISPLAY.get(st["verdict"], ("?", YELLOW))

        _box_top(f"☁  EXIT-НОДА: {host}")
        _box_row()
        _box_kv("Транспорт", node.get("transport", "?").upper())
        _box_kv("Exit за CF WARP", f"{color}{label}{NC}")
        _box_kv("Детали", _verdict_detail(st))
        _box_kv("SSH", f"root@{host}:{saved.get('ssh_port', 22)} "
                       f"({saved.get('auth_method', 'key')})")
        _box_row()
        _box_desc("Мягкое выключение сохраняет конфиг и аккаунт wgcf —")
        _box_desc("повторное включение мгновенное, без регистрации Cloudflare.")
        _box_row()
        if st["verdict"] == VERDICT_ON:
            _box_item("1", "🔄 Переустановить WARP (полный контракт с подбором Endpoint)")
            _box_item("2", "⏹  Выключить (мягко — конфиг сохранён)")
            _box_item("3", "🗑  Удалить полностью (конфиг удалён, аккаунт wgcf сохранён)")
        elif st["verdict"] in (VERDICT_STOPPED, VERDICT_STALLED, VERDICT_BROKEN,
                               VERDICT_SELECTIVE):
            _box_item("1", "🔄 Переустановить WARP (полный контракт с подбором Endpoint)")
            _box_item("2", "🟢 Быстрый пуск (enable --now + восстановление FULL)")
            _box_item("3", "⏹  Выключить (мягко) / удалить — с подтверждением")
        else:
            _box_item("1", "🟢 Установить WARP (как в установочном Flow)")
            if st["verdict"] == VERDICT_UNREACHABLE:
                _box_item("2", f"{YELLOW}SSH не ответил — задайте порт/пароль "
                               f"в настройках ноды [4]{NC}")
        _box_item("4", "⚙  SSH-настройки ноды (порт, ключ/пароль)")
        _box_item("5", "♻  Перепроверить статус")
        _box_row()
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break
        if ch in ("0", "q", "Q", "b", "B", ""):
            break

        try:
            if ch == "1":
                creds = _prompt_ssh_creds(host)
                if creds:
                    auth, ssh_pass = creds
                    action_remote_install(
                        node, _entry_ip_cached(), auth_method=auth,
                        ssh_password=ssh_pass,
                        ssh_port=int(node_settings(host).get("ssh_port", 22) or 22))
                    st = _probe_node(host, node.get("transport", ""))
            elif ch == "2" and st["verdict"] == VERDICT_ON:
                creds = _creds_for(node)
                if creds:
                    auth, ssh_pass, port = creds
                    action_remote_disable(host, auth, ssh_pass, port, hard=False)
                    st = _probe_node(host, node.get("transport", ""))
            elif ch == "2" and st["verdict"] in (VERDICT_STOPPED, VERDICT_STALLED,
                                                 VERDICT_BROKEN, VERDICT_SELECTIVE):
                creds = _creds_for(node)
                if creds:
                    auth, ssh_pass, port = creds
                    action_remote_reenable(host, auth, ssh_pass, port)
                    st = _probe_node(host, node.get("transport", ""))
            elif ch == "2" and st["verdict"] == VERDICT_UNREACHABLE:
                _menu_node_ssh_settings(node)
                st = _probe_node(host, node.get("transport", ""))
            elif ch == "3":
                if st["verdict"] == VERDICT_ON:
                    # bugreport 17.12.2026: пункт подписан «Удалить полностью»,
                    # но уходил в soft-выключение (hard=False) БЕЗ подтверждения
                    # — дублировал [2] и не удалял конфиг. Теперь — подтверждение
                    # + hard=True (конфиг удалён, аккаунт wgcf сохранён).
                    if _prompt_yes_no(f"{YELLOW}Полное удаление WARP на {host}? "
                                      f"(конфиг будет удалён, аккаунт wgcf "
                                      f"сохранён) [y/N]:{NC}"):
                        creds = _creds_for(node)
                        if creds:
                            auth, ssh_pass, port = creds
                            action_remote_disable(host, auth, ssh_pass, port,
                                                   hard=True)
                elif st["verdict"] in (VERDICT_STOPPED, VERDICT_STALLED,
                                       VERDICT_BROKEN, VERDICT_SELECTIVE):
                    if _prompt_yes_no(f"{YELLOW}Полное удаление (или Enter — "
                                      f"мягкое выключение)? [y=удалить/N=мягко]:{NC}"):
                        creds = _creds_for(node)
                        if creds:
                            auth, ssh_pass, port = creds
                            action_remote_disable(host, auth, ssh_pass, port, hard=True)
                    else:
                        creds = _creds_for(node)
                        if creds:
                            auth, ssh_pass, port = creds
                            action_remote_disable(host, auth, ssh_pass, port, hard=False)
                st = _probe_node(host, node.get("transport", ""))
            elif ch == "4":
                _menu_node_ssh_settings(node)
                st = _probe_node(host, node.get("transport", ""))
            elif ch == "5":
                st = _probe_node(host, node.get("transport", ""))
                _success(f"Статус {host}: {_verdict_detail(st)}")
            else:
                _warn("Неверный выбор.")
        except Exception as e:  # noqa: BLE001 — меню не должно падать
            _warn(f"Ошибка действия: {type(e).__name__}: {e}")
        try:
            input(f"{BLUE}Нажмите Enter...{NC}")
        except (KeyboardInterrupt, EOFError):
            print()
            break


def _menu_node_ssh_settings(node: dict) -> None:
    """SSH-настройки ноды: порт + метод (персист в warp_exit.nodes.<host>;
    пароль НИКОГДА не сохраняется — запрашивается при каждом действии)."""
    host = node["host"]
    saved = node_settings(host)
    print()
    _box_top(f"⚙  SSH-НАСТРОЙКИ НОДЫ: {host}")
    _box_row()
    _box_kv("SSH-порт", str(saved.get("ssh_port", 22)))
    _box_kv("Метод", "SSH-ключ" if saved.get("auth_method") == "key" else "пароль")
    _box_row()
    _box_desc("Метод сохраняется; пароль спрашивается при каждом действии")
    _box_desc("и на диск не пишется (политика проекта: runtime-only).")
    _box_row()
    try:
        port_raw = input(f"  {CYAN}SSH-порт [{saved.get('ssh_port', 22)}] "
                         f"(Enter — без изменений):{NC} ").strip()
        if port_raw.isdigit() and 1 <= int(port_raw) <= 65535:
            node_settings_update(host, ssh_port=int(port_raw))
            _success(f"Порт ноды {host}: {port_raw}")
        elif port_raw:
            _warn(f"{port_raw!r} не похож на порт — не изменён")
        _prompt_ssh_method(host, ask_password=False)  # только метод
    except KeyboardInterrupt:
        print()
    _box_bottom()


# =============================================================================
#  ПОДМЕНЮ: КАСТОМИЗАЦИЯ ЛОКАЛЬНОГО WARP (Режим A)
# =============================================================================
def _menu_local_settings() -> None:
    """Кастомизация фичи на этом сервере: режим на лету (WARP-менеджер),
    защищаемые IP (warp_protect_ips — свой редактор: единственное место,
    где список можно править ЦЕЛИКОМ, без переустановки), SSH IP, Endpoint."""
    warp = _warp_module()
    while True:
        os.system("clear")
        print()
        st = local_warp_status()
        state = _state_json_read()
        protect = [ip for ip in (state.get("warp_protect_ips") or [])
                   if isinstance(ip, str)]
        _box_top("⚙  EXIT ЗА CLOUDFLARE WARP — КАСТОМИЗАЦИЯ")
        _box_row()
        _box_kv("Режим", st["mode"] or "не задан")
        _box_kv("Защищаемые IP", (", ".join(protect) if protect
                                  else f"{DIM}нет (только live-SSH){NC}"))
        _box_row()
        _box_desc("Защищаемые IP получают host-маршруты мимо туннеля при FULL:")
        _box_desc("IP Entry-ноды каскада, борды, мониторинг — без них split-default")
        _box_desc("уведёт их связь в WARP. Live-SSH-сессии защищаются всегда.")
        _box_row()
        _box_item("1", "🔄 Режим маршрутизации (FULL/SELECTIVE/RUNET — на лету)")
        _box_item("2", "🛡  Защищаемые IP — редактор (warp_protect_ips)")
        _box_item("3", "🔑 SSH IP (исключение из туннеля FULL)")
        _box_item("4", "🧭 Менеджер Endpoint (узел подключения Cloudflare)")
        _box_row()
        _box_back()
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break
        if ch in ("0", "q", "Q", "b", "B", ""):
            break
        try:
            if ch == "1":
                warp._menu_switch_mode()
            elif ch == "2":
                _menu_protect_ips()
            elif ch == "3":
                warp._menu_change_ssh_ip()
            elif ch == "4":
                warp._menu_endpoint_manager()
            else:
                _warn("Неверный выбор.")
        except Exception as e:  # noqa: BLE001
            _warn(f"Ошибка: {type(e).__name__}: {e}")


def _menu_protect_ips() -> None:
    """Редактор warp_protect_ips: add/remove/clear + немедленное
    переприменение АКТИВНОГО FULL с новым списком. Удаление IP
    живой SSH-сессии безопасно: _warp_apply_full_mode пересобирает защиту
    по live-сессиям (_refresh_ssh_protection_set) и вернёт её сам.

    bugreport 17.12.2026: переприменение — ТОЛЬКО когда FULL реально
    активен (verdict on/stalled). При selective редактор раньше молча
    накатывал FULL поверх SELECTIVE напрямую через _warp_apply_full_mode
    (без commit-confirm и смены режима без ведома пользователя) — теперь
    список просто сохраняется: SELECTIVE подхватит его при следующем
    применении режима (через меню WARP с подтверждением)."""
    warp = _warp_module()
    while True:
        state = _state_json_read()
        protect = [ip for ip in (state.get("warp_protect_ips") or [])
                   if isinstance(ip, str)]
        os.system("clear")
        print()
        _box_top("🛡  ЗАЩИЩАЕМЫЕ IP (host-маршруты мимо WARP)")
        _box_row()
        if protect:
            for i, ip in enumerate(protect, 1):
                _box_row(f"  {i}. {CYAN}{ip}{NC}")
        else:
            _box_row(f"  {DIM}список пуст — защищаются только live-SSH и Endpoint{NC}")
        _box_row()
        _box_item("A", "Добавить IP")
        _box_item("R", "Удалить IP по номеру")
        _box_item("C", "Очистить список")
        _box_row()
        _box_back()
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print()
            return
        if ch in ("0", "q", "b", ""):
            return
        if ch == "a":
            ip = _prompt_ipv4(f"{BOLD}IP для защиты (или 's' — отмена):{NC}")
            if ip and ip not in protect:
                protect.append(ip)
        elif ch == "r" and protect:
            try:
                n = input("  Номер IP для удаления: ").strip()
                if n.isdigit() and 1 <= int(n) <= len(protect):
                    removed = protect.pop(int(n) - 1)
                    _info(f"Удалён: {removed}")
            except KeyboardInterrupt:
                print()
                continue
        elif ch == "c":
            if _prompt_yes_no(f"{YELLOW}Очистить весь список? [y/N]:{NC}"):
                protect = []
        else:
            _warn("Неверный выбор.")
            continue

        # Сохранение + переприменение при активном FULL (bugreport 17.12.2026:
        # SELECTIVE не трогаем — FULL поверх SELECTIVE без commit-confirm —
        # это смена режима за спиной пользователя)
        warp._state_set("WARP_PROTECT_IPS", list(protect))
        warp._warp_state_save_autonomously()
        st = local_warp_status()
        if st["verdict"] in (VERDICT_ON, VERDICT_STALLED) \
                and st["active"]:
            _info("Переприменяю активный FULL с новым списком защиты...")
            warp._warp_apply_full_mode(
                warp._state_get("WARP_SSH_CLIENT_IP", ""),
                extra_protect_ips=list(protect))
        elif st["verdict"] == VERDICT_SELECTIVE and st["active"]:
            _info("Список сохранён. Режим SELECTIVE не меняется — новые IP "
                  "подхватятся при следующем применении режима (меню WARP).")
        _success(f"Защищаемые IP обновлены ({len(protect)})")


# =============================================================================
#  ГЛАВНЫЙ ЭКРАН МОДУЛЯ — Настройки сети → W
# =============================================================================
def _render_header_block(role: str, st: Optional[dict], nodes: list,
                         statuses: dict) -> tuple:
    """Шапка модуля: ГЛАВНАЯ строка «Exit за Cloudflare WARP: On/Off» +
    детальные строки (роль, туннель, режим, Endpoint, защита / таблица нод).
    Возвращает (verdict_for_actions, nodes_on, nodes_total)."""
    if role == "A":
        label, color = VERDICT_DISPLAY.get(st["verdict"], ("?", YELLOW))
        mode_labels = {"full": "FULL — весь трафик за Cloudflare",
                       "selective": "SELECTIVE — выборочные ресурсы",
                       "runet": "RUNET — заблокированные РФ ресурсы"}
        _box_row(f"  {CYAN}Роль сервера:{NC}      одиночный/Exit (Режим A) — "
                 f"WARP на этом сервере")
        _box_row(f"  {BOLD}Exit за CF WARP:{NC}   {color}{BOLD}{label}{NC}"
                 + (f"  {DIM}({mode_labels.get(st['mode'], st['mode'])}){NC}"
                    if st["mode"] else ""))
        _box_row(f"  {DIM}Туннель:{NC}           "
                 f"{GREEN if st['active'] else YELLOW}{st['service']}{NC}")
        if st["endpoint"]:
            _box_row(f"  {DIM}Endpoint:{NC}          {st['endpoint']}")
        hs = st["handshake_age"]
        if st["installed"]:
            hs_str = (f"{GREEN}{hs} сек назад{NC}" if hs <= HS_FRESH_SEC
                      else f"{RED}> {HS_FRESH_SEC} сек — мёртв!{NC}")
            _box_row(f"  {DIM}Хендшейк:{NC}          {hs_str}")
        # Guard-строка (23.12.2026): автопилот этого туннеля (Сеть → G).
        # Аддитивно и guarded: старые установки без модуля строку не видят.
        try:
            from chimera.modules.warp_exit_guard import header_payload as _wgh
            _gp = _wgh()
            if _gp and _gp.get("text"):
                _box_row(f"  {DIM}Guard:{NC}              "
                         f"{_gp.get('color', '')}{_gp['text']}{NC}  "
                         f"{DIM}(Сеть → G){NC}")
        except Exception:
            pass
        protect = st.get("protect_ips") or []
        _box_row(f"  {DIM}Защита SSH/Entry:{NC}  "
                 + (", ".join(protect) if protect else f"{DIM}live-SSH всегда{NC}"))
        return (st["verdict"], 1 if st["verdict"] == VERDICT_ON else 0, 1)

    # Режим B: таблица нод
    _box_row(f"  {CYAN}Роль сервера:{NC}      Entry (Режим B) — WARP живёт на "
             f"exit-нодах каскада")
    on = sum(1 for n in nodes
             if (statuses.get(n["host"]) or {}).get("verdict") == VERDICT_ON)
    known = sum(1 for n in nodes
                if (statuses.get(n["host"]) or {}).get("verdict"))
    if nodes and on == len(nodes) and on > 0:
        head = f"{GREEN}{BOLD}On{NC}  {DIM}({on}/{len(nodes)} нод){NC}"
    elif on > 0:
        head = f"{YELLOW}{BOLD}Частично{NC}  {DIM}({on}/{len(nodes)} нод){NC}"
    elif known == 0:
        head = f"{DIM}— не проверено{NC}"
    else:
        head = f"{DIM}{BOLD}Off{NC}  {DIM}(0/{len(nodes)} нод){NC}"
    _box_row(f"  {BOLD}Exit за CF WARP:{NC}   {head}")
    _box_row()
    for i, n in enumerate(nodes, 1):
        stn = statuses.get(n["host"]) or {}
        v = stn.get("verdict", "")
        label, color = VERDICT_DISPLAY.get(v, ("не проверен", DIM))
        _box_row(f"   {i}. {n['host']:<24} {n.get('transport', '?').upper():<6} "
                 f"{color}{label}{NC}")
    if not nodes:
        _box_row(f"  {YELLOW}Exit-ноды не найдены — добавьте их: Сеть → 7/8 "
                 f"(VLESS/AWG) или меню 7 (Hysteria2){NC}")
    return ("", on, len(nodes))


def do_manage_warp_exit() -> None:
    """Главный экран тумблера (Настройки сети → W).

    Шапка — реальное состояние фичи (Режим A: локальный живой чек при
    каждой отрисовке — дёшево; Режим B: SSH-проба всех нод ПРИ ВХОДЕ в
    меню и после действий/по пункту 4 — навигация не должна ждать SSH,
    каждая проба 2-4 сек × N нод). Действия зеркалят установочный Flow:
    включение — те же мастера/SSH-установки, выключение — обратные
    операции с сохранением аккаунтов wgcf."""
    # Первичная проба нод (Режим B) — ДО первой отрисовки
    state0 = _state_json_read()
    nodes0 = collect_exit_nodes(state0) if detect_role(state0) == "B" else []
    statuses: dict = check_all_nodes(nodes0, quiet=True) if nodes0 else {}

    while True:
        os.system("clear")
        print()
        state = _state_json_read()
        role = detect_role(state)
        st = local_warp_status() if role == "A" else None
        nodes = collect_exit_nodes(state)

        _box_top("☁  EXIT ЗА CLOUDFLARE WARP — ТУМБЛЕР ФИЧИ")
        _box_row()

        verdict, on, total = _render_header_block(role, st, nodes, statuses)
        _box_row()
        _box_desc("Фича: egress сервера/нод уходит за Cloudflare — интернет")
        _box_desc("видит IP Cloudflare, абузы уходят в CF, реальный IP не светится.")
        _box_row()
        _box_sep()

        if role == "A":
            if verdict != VERDICT_ON:
                _box_item("1", f"🟢 Включить {GREEN}(мастер как при установке: "
                               f"гео/ТСПУ, защита Entry-IP, режим){NC}")
            else:
                _box_item("1", "🔄 Переконфигурировать (мастер установки)")
            _box_item("2", "⏹  Отключить (мягко: туннель вниз, конфиг/аккаунт сохранены)")
            _box_item("3", "🗑  Удалить WARP полностью (uninstall)")
            _box_item("4", "♻  Перепроверить статус")
            _box_item("5", "⚙  Кастомизация (режим, защищаемые IP, SSH IP, Endpoint)")
        elif role == "B":
            _box_item("1", "🟢 Включить (мастер по нодам — как в установке)")
            _box_item("2", "⏹  Выключить все ноды (мягко — конфиги сохранены)")
            _box_item("3", "🗑  Удалить WARP на всех нодах (аккаунты wgcf сохранены)")
            _box_item("4", "♻  Перепроверить статус всех нод")
            _box_item("5", "🎯 Нода: действия по одной (вкл/выкл/удалить/SSH)")
        else:  # B-empty
            _box_item("1", f"{DIM}Включить — сначала добавьте exit-ноды{NC}")
        _box_row()
        _box_item("6", "☁  WARP-менеджер этого сервера (Endpoint/диагностика — Сеть → 4)")
        _box_row()
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break
        if ch in ("0", "q", "Q", ""):
            break

        try:
            if ch == "1" and role == "A":
                prompt_local_enable()
                try:
                    input(f"{BLUE}Нажмите Enter...{NC}")
                except (KeyboardInterrupt, EOFError):
                    print()
            elif ch == "1" and role == "B":
                prompt_remote_enable(nodes, statuses)
                statuses = check_all_nodes(nodes, quiet=True)
                try:
                    input(f"{BLUE}Нажмите Enter...{NC}")
                except (KeyboardInterrupt, EOFError):
                    print()
            elif ch == "1" and role == "B-empty":
                _warn("Сначала настройте exit-ноды: Сеть → 7/8 или меню 7 (H2)")
                time.sleep(2)
            elif ch == "2" and role == "A":
                if st["installed"]:
                    if _prompt_yes_no(f"{YELLOW}Остановить туннель WARP? [y/N]:{NC}"):
                        action_local_stop()
                else:
                    _info("WARP не установлен — выключать нечего")
                try:
                    input(f"{BLUE}Нажмите Enter...{NC}")
                except (KeyboardInterrupt, EOFError):
                    print()
            elif ch == "2" and role == "B":
                prompt_remote_disable(nodes, statuses, hard=False)
                statuses = check_all_nodes(nodes, quiet=True)
                try:
                    input(f"{BLUE}Нажмите Enter...{NC}")
                except (KeyboardInterrupt, EOFError):
                    print()
            elif ch == "3" and role == "A":
                if st["installed"] and _prompt_yes_no(
                        f"{RED}{BOLD}Полностью удалить WARP с этого сервера? [y/N]:{NC}"):
                    action_local_uninstall()
                else:
                    _info("WARP не установлен — удалять нечего")
                try:
                    input(f"{BLUE}Нажмите Enter...{NC}")
                except (KeyboardInterrupt, EOFError):
                    print()
            elif ch == "3" and role == "B":
                prompt_remote_disable(nodes, statuses, hard=True)
                statuses = check_all_nodes(nodes, quiet=True)
                try:
                    input(f"{BLUE}Нажмите Enter...{NC}")
                except (KeyboardInterrupt, EOFError):
                    print()
            elif ch == "4":
                if role == "B":
                    statuses = check_all_nodes(nodes)
                try:
                    input(f"{BLUE}Нажмите Enter...{NC}")
                except (KeyboardInterrupt, EOFError):
                    print()
            elif ch == "5" and role == "A":
                _menu_local_settings()
            elif ch == "5" and role == "B":
                if nodes:
                    _menu_node_picker(nodes)
                    statuses = check_all_nodes(nodes, quiet=True)
                else:
                    _warn("Нет нод для управления")
                    time.sleep(1)
            elif ch == "6":
                _warp_module().do_manage_warp()
            else:
                _warn("Неверный выбор.")
                time.sleep(1)
        except Exception as e:  # noqa: BLE001 — меню обязано жить
            _warn(f"Ошибка: {type(e).__name__}: {e}")
            try:
                input(f"{BLUE}Нажмите Enter...{NC}")
            except (KeyboardInterrupt, EOFError):
                print()


def _menu_node_picker(nodes: list) -> None:
    """Выбор ноды для подменю действий (Режим B, пункт 5)."""
    print()
    _box_top("🎯 ВЫБОР EXIT-НОДЫ")
    _box_row()
    for i, n in enumerate(nodes, 1):
        _box_item(str(i), f"{n['host']}  {DIM}({n.get('transport', '?').upper()}){NC}")
    _box_row()
    _box_back()
    _box_bottom()
    try:
        ch = input(f"{CYAN}Выбор:{NC} ").strip()
    except (KeyboardInterrupt, EOFError):
        print()
        return
    if ch.isdigit() and 1 <= int(ch) <= len(nodes):
        _menu_node(nodes[int(ch) - 1])


# =============================================================================
#  CLI: selftest чистых функций / быстрый статус для оператора
# =============================================================================
def _cli_selftest() -> None:
    """Smoke чистых функций (паттерн warp_remote.__main__)."""
    # verdict_from_status — вся матрица
    assert verdict_from_status(False, False, False, 0, 999999) == VERDICT_OFF
    assert verdict_from_status(True, False, False, 0, 999999) == VERDICT_STOPPED
    assert verdict_from_status(True, True, True, 2, 10) == VERDICT_ON
    assert verdict_from_status(True, True, True, 2, 999999) == VERDICT_STALLED
    assert verdict_from_status(True, True, False, 5, 10) == VERDICT_SELECTIVE
    assert verdict_from_status(True, True, False, 0, 10) == VERDICT_BROKEN
    # parse_remote_status — маркеры + мусор-строки
    out = ("WEX_CONF=1\nWEX_SVC=1\nWEX_FULL=1\nWEX_ROUTES=2\nWEX_HS=42\n"
           "Removed symlink /etc/systemd/…\n")
    st = parse_remote_status(out)
    assert st["verdict"] == VERDICT_ON and st["handshake_age"] == 42
    st = parse_remote_status("WEX_CONF=1\nWEX_SVC=0\nWEX_FULL=0\nWEX_ROUTES=0\nWEX_HS=999999\n")
    assert st["verdict"] == VERDICT_STOPPED
    st = parse_remote_status("")
    assert st["verdict"] == VERDICT_OFF
    # full_routes_present / warp_routes_count
    lines = ["0.0.0.0/1 dev wg-warp scope link",
             "128.0.0.0/1 dev wg-warp scope link",
             "default via 10.0.0.1 dev ens3 onlink"]
    assert full_routes_present(lines) and warp_routes_count(lines) == 2
    assert not full_routes_present(lines[:1] + lines[2:])
    # команды: маркеры, идемпотентность, зачистка
    assert remote_disable_cmd().endswith("echo WEX_OFF_OK")
    assert "systemctl disable wg-quick@wg-warp" in remote_disable_cmd()
    assert "0.0.0.0/1 dev wg-warp" in remote_disable_cmd()
    # транзит AWG-каскада (инцидент 18.12.2026): без подсетей команды
    # байт-в-байт как раньше (старые вызовы/тесты), с подсетями — зачистка
    assert "awg0" not in remote_disable_cmd()
    _dis = remote_disable_cmd(["172.16.91.0/24"], ["fd66:66:91::/64"])
    assert "-D FORWARD -i awg0 -o wg-warp -j ACCEPT" in _dis
    assert "iptables -t nat -D POSTROUTING -s 172.16.91.0/24 -o wg-warp" in _dis
    assert "ip6tables -t nat -D POSTROUTING -s fd66:66:91::/64 -o wg-warp" in _dis
    assert "-D FORWARD" in remote_hard_off_cmd(["172.16.91.0/24"], None)
    assert remote_hard_off_cmd().endswith("echo WEX_HARD_OK")
    assert "rm -f /etc/wireguard/wg-warp.conf" in remote_hard_off_cmd()
    assert "wgcf-account.toml" not in remote_hard_off_cmd()  # аккаунт жив
    # detect_role / collect_exit_nodes
    assert detect_role({"install_mode": "A"}) == "A"
    assert detect_role({}) == "A"
    assert detect_role({"install_mode": "B", "chain_nodes": [{"host": "1.2.3.4"}]}) == "B"
    assert detect_role({"install_mode": "B"}) == "B-empty"
    nodes = collect_exit_nodes({
        "install_mode": "B",
        "chain_nodes": [{"host": "1.2.3.4"}, {"host": "1.2.3.4"}],
        "awg_exit_enabled": True, "awg_exit_host": "5.6.7.8",
        "awg_nodes": [{"host": "5.6.7.8"}, {"host": "9.9.9.9"}],
        "h2_exit_enabled": True,
        "hysteria2": {"exit_nodes": [{"ip": "1.2.3.4"}, {"ip": "5.6.8.7"}]},
    })
    # AWG активен → VLESS chain_nodes НЕ собирается; дедуп: 1.2.3.4 (h2) уже был? нет —
    # AWG ветка не добавила 1.2.3.4, h2 добавляет первым вхождением transport=h2
    hosts = [n["host"] for n in nodes]
    assert hosts == ["5.6.7.8", "9.9.9.9", "1.2.3.4", "5.6.8.7"], hosts
    nodes2 = collect_exit_nodes({
        "install_mode": "B",
        "chain_exit_host": "3.3.3.3",  # legacy-формат одной ноды
    })
    assert [n["host"] for n in nodes2] == ["3.3.3.3"]
    # header_line_parts
    assert header_line_parts(VERDICT_ON, mode="full")[0] == "On (full)"
    assert header_line_parts(VERDICT_OFF)[0] == "Off"
    assert header_line_parts(VERDICT_ON, nodes_on=2, nodes_total=2)[0] == "On (2/2)"
    assert header_line_parts("partial", nodes_on=1, nodes_total=3)[0] == "Частично (1/3)"
    assert "мин назад" in header_line_parts(VERDICT_OFF, age_sec=300)[0]
    # remote_reenable_cmd — идемпотентные сегменты postup
    cmd = remote_reenable_cmd(["1.2.3.4"], "10.0.0.1", "ens3", "5.6.7.8")
    assert cmd.endswith("echo WEX_ON_OK")
    assert "systemctl enable wg-quick@wg-warp" in cmd
    assert "ip route replace table 1000" in cmd
    assert "pref 30000" in cmd
    # node_settings_default — без секретов
    assert set(node_settings_default()) == {"ssh_port", "auth_method"}
    print("warp_exit_toggle: pure-function smoke OK")


def _cli_status() -> None:
    """Быстрый статус для оператора (без TUI): роль + вердикт/ноды."""
    payload = header_payload()
    state = _state_json_read()
    print()
    _box_top("Exit за Cloudflare WARP — статус")
    _box_row()
    _box_kv("Роль", "A (этот сервер)" if payload["role"] == "A"
            else f"B (Entry, нод: {payload['nodes_total']})")
    _box_kv("Exit за CF WARP", f"{payload['color']}{payload['text']}{NC}")
    if payload["role"] == "A":
        st = local_warp_status()
        _box_kv("Туннель", st["service"])
        _box_kv("Режим", st["mode"] or "—")
        # bugreport 17.12.2026: без установленного WARP handshake_age —
        # сентинел 999999 → «Хендшейк: 999999 сек назад». Шапка TUI
        # (_render_header_block) уже показывает строку только при
        # installed — CLI зеркалирует это поведение.
        if st["installed"]:
            _box_kv("Хендшейк", f"{st['handshake_age']} сек назад")
    else:
        sec = warp_exit_load().get("nodes") or {}
        for host, rec in sorted(sec.items()):
            v = rec.get("last_status", "")
            label, color = VERDICT_DISPLAY.get(v, ("—", DIM))
            _box_kv(host, f"{color}{label}{NC}")
    _box_bottom()


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _cli_selftest()
    elif "--status" in sys.argv:
        _cli_status()
    else:
        print("Использование: warp_exit_toggle.py --selftest | --status")
