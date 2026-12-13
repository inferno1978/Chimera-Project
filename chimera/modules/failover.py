"""
chimera/modules/failover.py
───────────────────────────────────────────────────────────────────────────────
Failover-мониторинг exit-нод + авто-фолбэк (Режим B → A).

Две логические части (объединены, т.к. обе работают с состоянием exit-нод):

1. **Failover watchdog** (cron каждую минуту): проверяет exit-ноды полным
   REALITY-зондом (мост main.py --hm-check, волна-5; TCP — последний
   рубеж), пишет результаты в /var/lib/xray-installer/failover.json и
   алертит в Telegram при падении ноды. Экран статуса — do_failover_status.

2. **Auto-fallback** (cron каждую минуту): если все exit-ноды недоступны
   (полный REALITY-зонд через мост --hm-check, волна-5; TCP — последний
   рубеж) — переключает Xray в Режим A (прямой выход); при восстановлении
   хотя бы одной ноды — возвращает Режим B. Экран управления —
   do_manage_auto_fallback (пункт [~] в главном меню).

Точки входа из _core.py:
    from chimera.modules.failover import (
        _FAILOVER_LOG, _FAILOVER_SCRIPT, _FAILOVER_CRON, _FAILOVER_STATE,
        _failover_load, _failover_save, _failover_install, do_failover_status,
        _auto_fallback_install, _auto_fallback_set_flag, do_manage_auto_fallback,
    )

Константы _AUTO_FALLBACK_* импортируются из smart_balancer; здесь доступны
через core._AUTO_FALLBACK_* (lazy binding).

Доступ к helpers ядра (success/warn/info, _run, _box_*, цвета, STATE_FILE,
_nodes_from_state, _speed_test_node_latency, switch_mode_ab) — через
importlib (lazy binding), как и в других извлечённых модулях.

UI-канон (окт.2026, третья партия стилизации): все диалоги — рамки
box_renderer, ввод/паузы EOF-безопасны (диалоги выдерживают пайп /
</dev/null — EOF = значение по умолчанию / отмена, канон icmp_gate и
as_direct): _fo_pause/_box_ask/_box_input, формы и логи в рамках.
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import shlex
import sys
import textwrap
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

# ── Константы (failover-секция) ──────────────────────────────────────────────
_FAILOVER_LOG      = Path("/var/log/xray-failover.log")
_FAILOVER_SCRIPT   = Path("/usr/local/bin/xray-failover-watch.sh")
_FAILOVER_CRON     = Path("/etc/cron.d/xray-failover-watch")
_FAILOVER_STATE    = Path("/var/lib/xray-installer/failover.json")


# =============================================================================
#  ОТЛОЖЕННАЯ ПРИВЯЗКА К ЯДРУ (_core.py)
# =============================================================================
def _core_module():
    """Возвращает модуль chimera._core, импортируя его лениво.

    При запуске через cron (python -c 'from ... import ...') модуль ещё не
    загружен — importlib полноценно его импортирует. При вызове из
    интерактивного инсталлятора модуль уже в sys.modules (был импортирован
    одним из поздних lazy-вызовов внутри других модулей) — это просто lookup.
    """
    import importlib
    return importlib.import_module("chimera._core")


# =============================================================================
#  UI-ХЕЛПЕРЫ (канон box_renderer; EOF-безопасность — icmp_gate._ig_pause)
# =============================================================================
def _fo_pause() -> None:
    """Пауза после действия; EOF/Ctrl+C безопасны (канон icmp_gate._ig_pause)."""
    core = _core_module()
    DIM   = core.DIM
    NC    = core.NC
    try:
        input(f"{DIM}Enter - назад в меню...{NC}")
    except (EOFError, KeyboardInterrupt):
        pass


def _fo_warn_box(msg: str) -> None:
    """Мини-бокс с предупреждением (канон «карточка ошибки» as_direct)."""
    core = _core_module()
    _box_top    = core._box_top
    _box_warn   = core._box_warn
    _box_bottom = core._box_bottom
    print()
    _box_top()
    _box_warn(msg)
    _box_bottom()


def _fo_show_log(log_path: Path, title: str, tail: int = 30) -> None:
    """Рамочный просмотр хвоста лога (общий для failover/auto-fallback)."""
    core = _core_module()
    _box_top    = core._box_top
    _box_row    = core._box_row
    _box_bottom = core._box_bottom
    _box_warn   = core._box_warn
    DIM = core.DIM
    NC  = core.NC
    print()
    _box_top(title)
    if log_path.exists():
        lines = [l for l in log_path.read_text(errors="replace").splitlines()
                 if l.strip()]
        if lines:
            for line in lines[-tail:]:
                _box_row(f"  {DIM}{line[:94]}{NC}")
        else:
            _box_row(f"  {DIM}(лог пуст){NC}")
    else:
        _box_warn("Лог не найден — watchdog ещё ничего не писал")
    _box_bottom()
    _fo_pause()


def _fo_ask_telegram() -> tuple:
    """Рамочная форма алертов watchdog → (token, chat).

    Enter/EOF в token = без алертов (канон hysteria2: default на EOF).
    """
    core = _core_module()
    _box_top    = core._box_top
    _box_row    = core._box_row
    _box_bottom = core._box_bottom
    _box_input  = core._box_input
    _box_kv     = core._box_kv
    _box_desc   = core._box_desc
    DIM         = core.DIM
    NC          = core.NC

    _box_top("TELEGRAM-АЛЕРТЫ WATCHDOG")
    _box_desc("Watchdog проверяет exit-ноды полным REALITY-зондом каждую минуту (cron) и присылает "
              "в Telegram сообщение при падении/восстановлении ноды.")
    _box_kv("Bot Token", "пусто = без алертов (молчаливый режим)")
    _box_kv("Chat ID", "нужен, только если введён token")
    tg_token = _box_input("Telegram Bot Token (Enter = без алертов)")
    tg_chat = ""
    if tg_token:
        tg_chat = _box_input("Telegram Chat ID", reopen=False)
    else:
        _box_row(f"  {DIM}Алерты отключены — watchdog работает молча{NC}")
        _box_bottom()
    return tg_token, tg_chat


def _fo_confirm_install(what: str) -> bool:
    """y/N-подтверждение установки watchdog; EOF/Ctrl+C = НЕТ (пайп-безопасно)."""
    core = _core_module()
    _box_ask = core._box_ask
    ans = _box_ask(f"{what}? [y/N]").strip().lower()
    return ans in ("y", "yes", "д", "да")


# =============================================================================
#  FAILOVER СТАТУС EXIT-НОД
# =============================================================================
def _failover_load() -> dict:
    try:
        if _FAILOVER_STATE.exists():
            return json.loads(_FAILOVER_STATE.read_text())
    except Exception:
        pass
    return {}


def _failover_save(data: dict) -> None:
    try:
        _FAILOVER_STATE.parent.mkdir(parents=True, exist_ok=True)
        _FAILOVER_STATE.write_text(json.dumps(data, indent=2, ensure_ascii=False))
    except Exception:
        pass


def _fo_node_labels(nodes: list) -> list:
    """Человекочитаемые метки нод для вшивки в watchdog-скрипт:
    «NL · node-nl.example.com [203.0.113.40]» (node_identity.key_label —
    алиас из наблюдателя трафика + DNS-резолв с кэшем). Баш не умеет
    DNS/алиасы, поэтому метки готовит генератор в момент установки.
    Фолбэк — «host:port» (прежний вид). Не бросает."""
    out: list = []
    for nd in nodes or []:
        host = str((nd or {}).get("host") or "").strip()
        try:
            port = int((nd or {}).get("port") or 443)
        except (TypeError, ValueError):
            port = 443
        label = f"{host}:{port}" if host else "?"
        if host:
            try:
                from chimera.modules.node_identity import key_label
                label = key_label(f"{host}:{port}") or label
            except Exception:
                pass
        out.append(label)
    return out


def _fo_hdr_prefix() -> str:
    """Префикс заголовка «[каскад-1 · домен · IP] » для watchdog-увед
    (node_identity.server_header). Вшивается при генерации: скрипт не
    читает telegram.json в рантайме (токен/chat уже запечены — единый
    стиль генератора). node_identity недоступен → без заголовка
    (прежний вид уведы). Не бросает."""
    try:
        from chimera.modules.node_identity import server_header
        hdr = str(server_header() or "").strip()
        return f"[{hdr}] " if hdr else ""
    except Exception:
        return ""


def _fo_installer_paths() -> tuple:
    """(installer_path, main_py) для моста --hm-check в генератах
    (паттерн install_health_monitor / nginx_watchdog._installer_path:
    find_spec("chimera") → родитель пакета, фолбэк /opt/chimera)."""
    try:
        import importlib.util
        try:
            spec = importlib.util.find_spec("chimera")
        except (ValueError, ModuleNotFoundError):
            spec = None
        if spec and spec.submodule_search_locations:
            installer_path = str(Path(list(spec.submodule_search_locations)[0]).parent)
        else:
            installer_path = "/opt/chimera"
    except Exception:
        installer_path = "/opt/chimera"
    return installer_path, f"{installer_path}/main.py"


# Отступ шаблонов генератов внутри textwrap-литералов (пробелов)
_TMPL_INDENT = " " * 8


def _fo_dedent_fixed(src: str) -> str:
    """dedent генератов, стойкий к колонке-0 внутри шаблона.

    textwrap.dedent здесь НЕ работает: python-хердоки (update_state,
    чтения state.json) и tg_block стоят на колонке 0 → общий префикс
    пуст → dedent не срезает ничего, shebang остаётся с 8-пробельным
    отступом. При установке cron делает execve, интерпретатор по
    смещённому «#!» не распознаётся (ENOEXEC) → /bin/sh откатывается на
    dash, а в dash нет bash-массивов NODE_LABELS — скрипт мёртв при
    живом bash -n (байт-0 ловится только исполнитель). Срезаем РОВНО
    отступ шаблона со строк, где он есть; хердоки (<8 пробелов) и
    dedent-нутый tg_block не трогаем — их разметка самоценна.
    """
    tail = "\n" if src.endswith("\n") else ""
    lines = [ln[len(_TMPL_INDENT):] if ln.startswith(_TMPL_INDENT) else ln
             for ln in src.splitlines()]
    # хвостовой мусор шаблона (отступ перед закрывающими кавычками
    # textwrap-литерала) — в дело не играет, cron-логи не засоряем
    return ("\n".join(lines) + tail).rstrip() + "\n"


def _failover_install(nodes: list, tg_token: str = "", tg_chat: str = "") -> None:
    """Устанавливает watchdog-скрипт для exit-нод с Telegram-алертом.

    Метки нод и заголовок сервера вшиваются генератором (волна-3,
    канон node_identity): bash-скрипт не умеет DNS/алиасы, а конфиги
    токена уже запечены в текст — метки готовятся здесь же.

    Волна-5: генерат зондирует exit-ноды полным REALITY-зондом через
    мост main.py --hm-check (голый TCP к REALITY-порту — бан-фуд
    fail2ban xray-reality + DPI-detector на ноде-цели, живой кейс
    окт.2026 №3); голый TCP — только последний рубеж при поломке
    моста. flock -n гарнит от нахлёста раундов: полный зонд мёртвой
    ноды может идти >60 c, а cron поминутно стартует новый раунд —
    гонка над failover.json (read-modify-write) и дубль DOWN-уведы.
    """
    core = _core_module()
    success = core.success
    _installer_path, _main_py = _fo_installer_paths()

    # Метки нод + заголовок сервера (вшивка при генерации — см. докстринг).
    # Мёртвый блок nodes_str ("STATUS=$(check_node …" с незакрытой подстановкой)
    # удалён волной-4: генерат не проходил bash -n — скрипт никогда не
    # работал, per-node DOWN уведы не уходили; рабочий цикл проверки ниже.
    _labels_bash = " ".join(shlex.quote(l) for l in _fo_node_labels(nodes))
    _hdr_prefix_bash = shlex.quote(_fo_hdr_prefix())
    tg_block = ""
    if tg_token and tg_chat:
        try:
            _px = ""
            _tj = Path("/var/lib/xray-installer/telegram.json")
            if _tj.exists():
                _px = str(json.loads(_tj.read_text()).get("proxy")
                          or "").strip()
        except Exception:
            _px = ""
        _popt = f" -x '{_px}'" if _px else ""
        tg_block = textwrap.dedent(f"""\
            send_tg() {{
                curl -s -o /dev/null -m 5{_popt} \\
                    "https://api.telegram.org/bot{tg_token}/sendMessage" \\
                    -d chat_id="{tg_chat}" -d text="$1" || true
            }}
        """)
    else:
        tg_block = "send_tg() { : ; }"  # no-op

    script = _fo_dedent_fixed(f"""\
        #!/bin/bash
        # Xray Failover Watchdog (VLESS Installer)
        LOG="{_FAILOVER_LOG}"
        STATE="{_FAILOVER_STATE}"
        DATE=$(date '+%Y-%m-%d %H:%M:%S')

        # Волна-5: полный REALITY-зонд через мост main.py --hm-check (паттерн
        # HM/chain_relay: via-цепочка → прямой REALITY full-path → TCP-fallback
        # при сбое механизма). Голый TCP к REALITY-порту — бан-фуд fail2ban
        # xray-reality + DPI-detector на ноде-цели (живой кейс окт. 2026 №3:
        # u1nl забанила entry за поминутные TCP-зонды) — поминутный watchdog
        # сам себя банит. Валидный REALITY-хендшейк легитимен (invalid-логов
        # не пишет, банами не считается) и проверяет реальную работу ноды.
        MAIN_PY="{_main_py}"
        export PYTHONPATH="{_installer_path}:$PYTHONPATH"

        # Гард нахлёста раундов: полный зонд мёртвой ноды может идти >60 c
        # (лестница проб с таймаутами) — cron поминутно стартует новый раунд,
        # пока старый жив; flock -n пропускает раунд вместо гонки над
        # failover.json (read-modify-write) и дубля DOWN-уведы. Нет flock —
        # как прежде, без гарда.
        if command -v flock >/dev/null 2>&1; then
            exec 9>/var/run/xray-failover-watch.lock
            flock -n 9 || exit 0
        fi

        {tg_block}

        check_node() {{
            local HOST=$1
            local PORT=$2
            local OUT RC
            OUT=$(timeout -k 5 60 python3 "$MAIN_PY" --hm-check "$HOST:$PORT" 2>/dev/null)
            RC=$?
            if [ "$RC" = "0" ] && [ "$OUT" = "up" ]; then
                echo "up"
            elif [ "$RC" = "1" ] && [ "$OUT" = "down" ]; then
                echo "down"
            else
                # Мост не дал честного вердикта (пустой stdout/краш/таймаут,
                # код 2+): прежний TCP-путь — последний рубеж, мониторинг живёт,
                # пока мост чинится (в норме сюда не попадаем: мост сам
                # фолбэкнится на TCP при сбое механизма зонда)
                if timeout 5 bash -c ">/dev/tcp/$HOST/$PORT" 2>/dev/null; then
                    echo "up"
                else
                    echo "down"
                fi
            fi
        }}

        update_state() {{
            local HOST=$1 STATUS=$2
            python3 -c "
import json, os, sys, time
p = '$STATE'
d = {{}}
if os.path.exists(p):
    with open(p) as f: d = json.load(f)
key = '$HOST'
prev = d.get(key, {{}})
d[key] = {{'status': '$STATUS', 'last_check': time.time(), 'host': '$HOST'}}
if prev.get('status') != '$STATUS':
    d[key]['changed_at'] = time.time()
with open(p, 'w') as f: json.dump(d, f, indent=2)
sys.exit(0 if prev.get('status') == '$STATUS' else 1)
" 2>/dev/null
            return $?
        }}

        # Метки нод (вшиты генератором — bash не умеет DNS/алиасы) и
        # заголовок сервера «[каскад-1 · домен · IP] » (node_identity; пусто —
        # уведа без заголовка, прежний вид)
        NODE_LABELS=({_labels_bash})
        HDR_PREFIX={_hdr_prefix_bash}

        # Inline loop — генерируем для каждой ноды
        LI=0
        for ITEM in {' '.join(nd['host']+':'+str(nd.get('port',443)) for nd in nodes)}; do
            HOST=${{ITEM%%:*}}
            PORT=${{ITEM##*:}}
            LABEL="${{NODE_LABELS[$LI]:-$HOST:$PORT}}"
            LI=$((LI + 1))
            STATUS=$(check_node "$HOST" "$PORT")
            update_state "$HOST" "$STATUS"
            RET=$?
            if [ "$STATUS" = "down" ]; then
                echo "[$DATE] FAILOVER: $HOST:$PORT DOWN" >> "$LOG"
                if [ "$RET" -ne 0 ]; then
                    send_tg "⚠️ ${{HDR_PREFIX}}VLESS Exit Node DOWN: $LABEL"
                fi
            fi
        done
    """)
    _FAILOVER_SCRIPT.write_text(script)
    _FAILOVER_SCRIPT.chmod(0o750)
    _FAILOVER_CRON.write_text(f"* * * * * root {_FAILOVER_SCRIPT}\n")
    _FAILOVER_CRON.chmod(0o644)
    success("Failover watchdog установлен (cron каждую минуту)")


def do_failover_status() -> None:
    """Показывает таблицу uptime exit-нод + управление failover watchdog."""
    core = _core_module()
    success = core.success
    warn    = core.warn
    info    = core.info
    STATE_FILE              = core.STATE_FILE
    _nodes_from_state       = core._nodes_from_state
    _speed_test_node_latency = core._speed_test_node_latency
    _box_top                = core._box_top
    _box_row                = core._box_row
    _box_sep                = core._box_sep
    _box_bottom             = core._box_bottom
    _box_item               = core._box_item
    _box_back               = core._box_back
    _box_warn               = core._box_warn
    _box_ok                 = core._box_ok
    _box_ask                = core._box_ask
    BLUE = core.BLUE
    CYAN = core.CYAN
    DIM = core.DIM
    GREEN = core.GREEN
    NC = core.NC
    RED = core.RED
    YELLOW = core.YELLOW

    # ── AWG-режим: failover нод не применим ──────────────────────────────────
    try:
        if STATE_FILE.exists():
            _st = json.loads(STATE_FILE.read_text())
            if _st.get("awg_exit_enabled", False) and _st.get("install_mode") == "B":
                print()
                _box_top("Failover Exit-нод")
                _box_warn("В режиме AWG 2.0 нет VLESS exit-нод для failover.")
                _box_row(f"  {DIM}Мониторинг туннеля awg0 выполняется через AWG Watchdog.{NC}")
                _box_row(f"  {DIM}Меню → Безопасность → [W] AWG Tunnel Watchdog{NC}")
                _box_bottom()
                _fo_pause()
                return
    except Exception:
        pass

    while True:
        os.system("clear")
        print()
        _box_top(f"Failover Exit-нод")

        cron_active = _FAILOVER_CRON.exists()
        _box_row(f"  Watchdog: {''+GREEN+'активен'+NC if cron_active else ''+YELLOW+'отключён'+NC}")

        # Таблица статусов
        state_data = _failover_load()
        if state_data:
            _box_row(f"  {'Нода':<35} {'Статус':<10} {'Изменился'}")
            _box_row(f"  {'─'*60}")
            for host, info_d in state_data.items():
                st = info_d.get("status", "?")
                colour = GREEN if st == "up" else RED
                changed = info_d.get("changed_at", 0)
                changed_str = (datetime.fromtimestamp(changed).strftime("%d.%m %H:%M")
                               if changed else "—")
                _box_row(f"  {CYAN}{host:<35}{NC} {colour}{st:<10}{NC} {DIM}{changed_str}{NC}")
        else:
            _box_row(f"  {DIM}Нет данных — запустите watchdog или проверку вручную{NC}")

        _box_item("1", f"{'Отключить' if cron_active else 'Включить'} watchdog")
        _box_item("2", f"Проверить все ноды прямо сейчас")
        _box_item("3", f"Показать лог ({_FAILOVER_LOG})")
        _box_back()
        _box_bottom()
        ch = _box_ask("Выбор [1/2/3/Q]").strip().lower()

        if ch == "1":
            if cron_active:
                _FAILOVER_CRON.unlink(missing_ok=True)
                _FAILOVER_SCRIPT.unlink(missing_ok=True)
                success("Failover watchdog отключён")
            else:
                # Загружаем ноды
                try:
                    nodes = _nodes_from_state(json.loads(STATE_FILE.read_text()))
                except Exception:
                    nodes = []
                if not nodes:
                    _fo_warn_box("Ноды не найдены — установите Режим B")
                    _fo_pause()
                    continue
                tg_token, tg_chat = _fo_ask_telegram()
                if _fo_confirm_install("Установить watchdog (cron каждую минуту)"):
                    _failover_install(nodes, tg_token, tg_chat)
                else:
                    info("Отмена — watchdog не установлен")
            _fo_pause()

        elif ch == "2":
            try:
                nodes = _nodes_from_state(json.loads(STATE_FILE.read_text()))
            except Exception:
                nodes = []
            if not nodes:
                _fo_warn_box("Ноды не найдены — установите Режим B")
                _fo_pause()
                continue
            print()
            _box_top("ПРОВЕРКА EXIT-НОД ПРЯМО СЕЙЧАС")
            _box_row(f"  {DIM}TCP-проба каждой ноды с замером задержки{NC}")
            _box_row(f"  {'─'*60}")
            new_state = {}
            up = 0
            for nd in nodes:
                host = nd["host"]
                port = nd.get("port", 443)
                lat = _speed_test_node_latency(host, port)
                st  = "up" if "мс" in lat else "down"
                colour = GREEN if st == "up" else RED
                mark = "✓" if st == "up" else "✗"
                _box_row(f"  {colour}{mark}{NC} {CYAN}{host}:{port}{NC}"
                         f" → {colour}{st}{NC}  {DIM}{lat}{NC}")
                if st == "up":
                    up += 1
                new_state[host] = {
                    "status": st, "host": host,
                    "last_check": time.time(), "changed_at": time.time()
                }
            _failover_save(new_state)
            _box_sep()
            if up:
                _box_ok(f"Живых нод: {up} из {len(nodes)}")
            else:
                _box_warn("Все ноды недоступны")
            _box_bottom()
            _fo_pause()

        elif ch == "3":
            _fo_show_log(_FAILOVER_LOG, "ЛОГ FAILOVER WATCHDOG")

        elif ch in ("q", "0", ""):
            break
        else:
            warn("Неверный выбор")
            time.sleep(1)


# =============================================================================
#  AUTO-FALLBACK: Режим B → A при отказе всех exit-нод
# =============================================================================
def _auto_fallback_install(nodes: list, tg_token: str = "", tg_chat: str = "") -> None:
    """
    Устанавливает cron-скрипт авто-фолбэка.
    Каждую минуту проверяет все exit-ноды; если ни одна не отвечает —
    переводит xray в временный Режим A (прямой выход).
    При восстановлении хотя бы одной ноды — возвращает Режим B.

    Заголовок сервера и метки нод вшиты генератором (волна-3, канон
    node_identity) — единый стиль с _failover_install: токен/chat уже
    запечены в текст, bash не умеет DNS/алиасы.

    Волна-5: генерат зондирует exit-ноды полным REALITY-зондом через
    мост main.py --hm-check (голый TCP к REALITY-порту — бан-фуд
    fail2ban/DPI-detector на ноде-цели, живой кейс окт.2026 №3); голый
    TCP — только последний рубеж при поломке моста. flock -n гарнит
    от нахлёста раундов (полный зонд мёртвой ноды >60 c при поминутном
    cron — гонка над state.json/_fallback_active и дубль увед).
    """
    core = _core_module()
    success           = core.success
    STATE_FILE        = core.STATE_FILE
    _AUTO_FALLBACK_LOGFILE = core._AUTO_FALLBACK_LOGFILE
    _AUTO_FALLBACK_SCRIPT  = core._AUTO_FALLBACK_SCRIPT
    _AUTO_FALLBACK_CRON    = core._AUTO_FALLBACK_CRON
    _installer_path, _main_py = _fo_installer_paths()

    nodes_list = " ".join(
        f'{nd["host"]}:{nd.get("port", 443)}' for nd in nodes
    )
    # Метки всех нод (состав каскада в all-dead-уведе) + заголовок сервера
    all_labels = ", ".join(_fo_node_labels(nodes))
    _labels_bash = shlex.quote(all_labels)
    _hdr_prefix_bash = shlex.quote(_fo_hdr_prefix())

    tg_block = ""
    if tg_token and tg_chat:
        tg_block = textwrap.dedent(f"""\
            send_tg() {{
                curl -s -o /dev/null -m 5 \\
                    "https://api.telegram.org/bot{tg_token}/sendMessage" \\
                    -d chat_id="{tg_chat}" -d text="$1" || true
            }}
        """)
    else:
        tg_block = "send_tg() { : ; }"

    script = _fo_dedent_fixed(f"""\
        #!/bin/bash
        # Xray Auto-Fallback: Mode B → A при отказе всех exit-нод
        # Установлен Chimera Project
        LOG="{_AUTO_FALLBACK_LOGFILE}"
        STATE_FILE="{STATE_FILE}"
        FAILOVER_STATE="{_FAILOVER_STATE}"
        DATE=$(date '+%Y-%m-%d %H:%M:%S')
        NODES="{nodes_list}"
        # Метки всех нод + заголовок сервера (вшиты генератором; канон
        # node_identity — состав каскада читается в уведе целиком)
        ALL_LABELS={_labels_bash}
        HDR_PREFIX={_hdr_prefix_bash}
        # Волна-5: АБСОЛЮТНЫЙ путь main.py. Прежний sys.argv[0] генератора —
        # относительный (меню: «python3 main.py» из /opt/chimera) — cron
        # исполняет скрипт с cwd=/ → «python3 main.py --switch-mode-a»
        # падал бы «can't open file '/main.py'» — режимный переключатель
        # никогда не срабатывал. Абсолютный путь работает из любого cwd
        # (тот же _fo_installer_paths, что и мост --hm-check).
        SCRIPT="{_main_py}"

        {tg_block}

        log() {{ echo "[$DATE] $1" >> "$LOG"; }}

        # Волна-5: полный REALITY-зонд через мост main.py --hm-check —
        # голый TCP к REALITY-порту банится на ноде-цели (живой кейс
        # окт.2026 №3), валидный REALITY-хендшейк легитимен; TCP остаётся
        # последним рубежом при поломке моста.
        MAIN_PY="{_main_py}"
        export PYTHONPATH="{_installer_path}:$PYTHONPATH"

        # Гард нахлёста раундов: полный зонд мёртвой ноды может идти >60 c
        # (лестница проб с таймаутами), а cron стартует раунд каждую минуту
        # — без flock -n новый раунд гонится со старым над state.json
        # (read-modify-write _fallback_active) и дублирует режимные уведы.
        # Нет flock — как прежде, без гарда.
        if command -v flock >/dev/null 2>&1; then
            exec 9>/var/run/xray-auto-fallback.lock
            flock -n 9 || exit 0
        fi

        # Читаем флаг auto_fallback_to_direct из state.json
        ENABLED=$(python3 -c "
import json, sys
try:
    d = json.load(open('$STATE_FILE'))
    print('1' if d.get('auto_fallback_to_direct', False) else '0')
except: print('0')
")
        [ "$ENABLED" = "0" ] && exit 0

        # Текущий install_mode из state.json
        CUR_MODE=$(python3 -c "
import json, sys
try:
    d = json.load(open('$STATE_FILE'))
    print(d.get('install_mode', 'A'))
except: print('A')
")

        # Флаг «мы сами переключились в A как фолбэк»
        IN_FALLBACK=$(python3 -c "
import json, sys
try:
    d = json.load(open('$STATE_FILE'))
    print('1' if d.get('_fallback_active', False) else '0')
except: print('0')
")

        # Проверяем каждую ноду — полный REALITY-зонд (мост --hm-check, волна-5;
        # голый TCP к REALITY-порту банится на цели — живой кейс окт.2026 №3),
        # TCP — только последний рубеж при поломке моста
        ANY_UP=0
        for ITEM in $NODES; do
            HOST=${{ITEM%%:*}}
            PORT=${{ITEM##*:}}
            OUT=$(timeout -k 5 60 python3 "$MAIN_PY" --hm-check "$HOST:$PORT" 2>/dev/null)
            RC=$?
            if [ "$RC" = "0" ] && [ "$OUT" = "up" ]; then
                ANY_UP=1
                break
            fi
            if [ "$RC" != "1" ] || [ "$OUT" != "down" ]; then
                # мост не дал честного вердикта — прежний TCP-рубеж
                if timeout 5 bash -c ">/dev/tcp/$HOST/$PORT" 2>/dev/null; then
                    ANY_UP=1
                    break
                fi
            fi
        done

        if [ "$ANY_UP" = "0" ]; then
            # Все ноды мертвы
            if [ "$CUR_MODE" = "B" ] && [ "$IN_FALLBACK" = "0" ]; then
                log "Все exit-ноды недоступны. Переключение в Режим A (фолбэк)."
                # Помечаем фолбэк в state.json
                python3 -c "
import json
p = '$STATE_FILE'
d = json.load(open(p))
d['_fallback_active'] = True
d['_fallback_original_mode'] = d.get('install_mode', 'B')
open(p, 'w').write(json.dumps(d, indent=2))
"
                python3 "$SCRIPT" --switch-mode-a
                send_tg "⚠️ ${{HDR_PREFIX}}VLESS: все exit-ноды DOWN (${{ALL_LABELS}}). Переключён в Режим A (прямой выход)."
            fi
        else
            # Есть живая нода
            if [ "$IN_FALLBACK" = "1" ]; then
                log "Exit-нода восстановлена. Возврат в Режим B."
                python3 -c "
import json
p = '$STATE_FILE'
d = json.load(open(p))
d['_fallback_active'] = False
open(p, 'w').write(json.dumps(d, indent=2))
"
                python3 "$SCRIPT" --switch-mode-b
                send_tg "✅ ${{HDR_PREFIX}}VLESS: exit-нода восстановлена. Возврат в Режим B (каскад)."
            fi
        fi

        # Если режим B и pinned активен — проверяем живость закреплённой ноды
        if [ "$CUR_MODE" = "B" ] && [ "$IN_FALLBACK" = "0" ]; then
            python3 "$SCRIPT" --pinned-fallback-check >> "$LOG" 2>&1 || true
        fi
    """)

    _AUTO_FALLBACK_SCRIPT.write_text(script)
    _AUTO_FALLBACK_SCRIPT.chmod(0o750)
    _AUTO_FALLBACK_CRON.write_text(f"* * * * * root {_AUTO_FALLBACK_SCRIPT}\n")
    _AUTO_FALLBACK_CRON.chmod(0o644)
    success("Auto-fallback watchdog установлен (cron каждую минуту).")


def _auto_fallback_set_flag(enabled: bool) -> None:
    """Включает/выключает флаг auto_fallback_to_direct в state.json."""
    core = _core_module()
    success    = core.success
    warn       = core.warn
    STATE_FILE = core.STATE_FILE

    if not STATE_FILE.exists():
        warn("state.json не найден.")
        return
    try:
        state = json.loads(STATE_FILE.read_text())
        state["auto_fallback_to_direct"] = enabled
        STATE_FILE.write_text(json.dumps(state, indent=2, ensure_ascii=False))
        status = "включён" if enabled else "отключён"
        success(f"Флаг auto_fallback_to_direct → {status}.")
    except Exception as e:
        warn(f"Ошибка обновления state.json: {e}")


def do_manage_auto_fallback() -> None:
    """
    Меню управления авто-фолбэком (Режим B → A при отказе всех нод).
    Пункт [~] в главном меню.
    """
    core = _core_module()
    success       = core.success
    warn          = core.warn
    info          = core.info
    STATE_FILE    = core.STATE_FILE
    _nodes_from_state = core._nodes_from_state
    switch_mode_ab    = core.switch_mode_ab
    _AUTO_FALLBACK_CRON    = core._AUTO_FALLBACK_CRON
    _AUTO_FALLBACK_SCRIPT  = core._AUTO_FALLBACK_SCRIPT
    _AUTO_FALLBACK_LOGFILE = core._AUTO_FALLBACK_LOGFILE
    _box_top    = core._box_top
    _box_row    = core._box_row
    _box_bottom = core._box_bottom
    _box_item   = core._box_item
    _box_back   = core._box_back
    _box_warn   = core._box_warn
    _box_ask    = core._box_ask
    BLUE = core.BLUE
    CYAN = core.CYAN
    DIM = core.DIM
    GREEN = core.GREEN
    NC = core.NC
    YELLOW = core.YELLOW

    # ── AWG-режим: авто-фолбэк на ноды не применим ──────────────────────────
    try:
        if STATE_FILE.exists():
            _st = json.loads(STATE_FILE.read_text())
            if _st.get("awg_exit_enabled", False) and _st.get("install_mode") == "B":
                print()
                _box_top("Авто-фолбэк: Режим B → A")
                _box_warn("В режиме AWG 2.0 авто-фолбэк по нодам недоступен.")
                _box_row(f"  {DIM}Для мониторинга и восстановления AWG-туннеля используйте:{NC}")
                _box_row(f"  {DIM}Меню → Безопасность → [W] AWG Tunnel Watchdog{NC}")
                _box_bottom()
                _fo_pause()
                return
    except Exception:
        pass

    while True:
        os.system("clear")
        _box_top(f"Авто-фолбэк: Режим B → A")

        cron_active = _AUTO_FALLBACK_CRON.exists()

        # Читаем текущий флаг из state
        flag_enabled = False
        fallback_active = False
        try:
            st = json.loads(STATE_FILE.read_text())
            flag_enabled = st.get("auto_fallback_to_direct", False)
            fallback_active = st.get("_fallback_active", False)
            install_mode = st.get("install_mode", "A")
        except Exception:
            install_mode = "A"

        _box_row(f"  Watchdog (cron): "
              f"{''+GREEN+'активен'+NC if cron_active else ''+YELLOW+'отключён'+NC}")
        _box_row(f"  Флаг auto_fallback_to_direct: "
              f"{''+GREEN+'ВКЛ'+NC if flag_enabled else ''+YELLOW+'ВЫКЛ'+NC}")
        _box_row(f"  Текущий режим Xray:  {CYAN}{install_mode}{NC}")
        if fallback_active:
            _box_row(f"  {YELLOW}⚠ Сейчас активен фолбэк (все ноды были недоступны){NC}")

        _box_item("1", f'{"Выключить" if flag_enabled else "Включить"} флаг auto_fallback_to_direct')
        _box_item("2", f"{'Отключить' if cron_active else 'Установить'} watchdog-cron")
        if fallback_active:
            _box_item("3", f"{YELLOW}Принудительно вернуться в Режим B прямо сейчас{NC}")
        _box_item("L", f"Показать лог фолбэка")
        _box_back()

        _box_bottom()
        ch = _box_ask("Выбор [1/2/L/Q]").strip().lower()

        if ch == "1":
            _auto_fallback_set_flag(not flag_enabled)
            _fo_pause()

        elif ch == "2":
            if cron_active:
                _AUTO_FALLBACK_CRON.unlink(missing_ok=True)
                _AUTO_FALLBACK_SCRIPT.unlink(missing_ok=True)
                success("Auto-fallback watchdog отключён.")
            else:
                if install_mode != "B":
                    _fo_warn_box("Авто-фолбэк актуален только при Режиме B")
                    _fo_pause()
                    continue
                try:
                    nodes = _nodes_from_state(json.loads(STATE_FILE.read_text()))
                except Exception:
                    nodes = []
                if not nodes:
                    _fo_warn_box("Ноды не найдены — установите Режим B")
                    _fo_pause()
                    continue
                tg_token, tg_chat = _fo_ask_telegram()
                if _fo_confirm_install(
                        "Установить авто-фолбэк watchdog (cron каждую минуту)"):
                    _auto_fallback_install(nodes, tg_token, tg_chat)
                    # Включаем флаг автоматически при установке watchdog
                    _auto_fallback_set_flag(True)
                else:
                    info("Отмена — watchdog не установлен")
            _fo_pause()

        elif ch == "3" and fallback_active:
            info("Принудительный возврат в Режим B...")
            try:
                st2 = json.loads(STATE_FILE.read_text())
                st2["_fallback_active"] = False
                STATE_FILE.write_text(json.dumps(st2, indent=2, ensure_ascii=False))
            except Exception:
                pass
            switch_mode_ab()   # текущий режим A → переключит в B

        elif ch == "l":
            _fo_show_log(_AUTO_FALLBACK_LOGFILE, "ЛОГ АВТО-ФОЛБЭКА", tail=40)

        elif ch in ("q", "0", ""):
            break
        else:
            warn("Неверный выбор.")
            time.sleep(1)
