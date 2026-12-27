"""
chimera/modules/tg_bot.py
───────────────────────────────────────────────────────────────────────────────
Telegram Bot — единая точка для всего, что связано с Telegram в проекте.

Объединяет и заменяет разрозненные TG_CONFIG_FILE / _tg_load / _tg_save /
tg_send / _tg_notify_event / _tg_install_monitor_cron из _core.py.
В _core.py оставляем тонкие обёртки-делегаты (2 строки), которые
импортируют функции отсюда — обратная совместимость полная.

════════════════════════════════════════════════════════════════════════════════
ЧАСТЬ 1: Уведомления (admin-only, одностороннее)
  Текущая функциональность: xray_down/up, cert_expire, traffic_limit,
  health_report, node_down — всё сохранено без изменений.

ЧАСТЬ 2: Пользовательский бот (раздача конфигов)
  Пользователь пишет боту → получает свою ссылку/QR/конфиг.
  Поддерживает все режимы: A, B, B-Multi, REALITY, xHTTP.
  Работает как systemd-сервис (long-polling), никаких внешних зависимостей
  кроме python3 и curl (уже есть на сервере).

Команды бота:
  /start       — приветствие, список команд
  /config      — VLESS-ссылка для этого пользователя (если авторизован)
  /status      — статус сервера (только для admin chat_id)
  /users       — список пользователей (только admin)
  /help        — справка

Авторизация пользователей:
  Белый список Telegram user_id в tg_bot.json → "allowed_users": [123, 456]
  Или открытый режим: admin выдаёт одноразовый invite-токен через меню.
  Пользователь вводит /start <token> → добавляется в allowed_users.

Хранение:
  /var/lib/xray-installer/tg_bot.json   — конфиг бота
  /var/lib/xray-installer/telegram.json — конфиг уведомлений (совместимость)

Публичное API (обратная совместимость с _core.py):
  tg_load()                    → dict  (= _tg_load)
  tg_save(cfg)                          (= _tg_save)
  tg_send(msg, token, chat_id) → bool  (= tg_send)
  tg_notify_event(event, detail)        (= _tg_notify_event)
  do_manage_telegram()                  — меню уведомлений (как раньше)
  do_tg_bot_menu()                      — меню бота (новое)
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

# ── Цвета ─────────────────────────────────────────────────────────────────────
def _detect_colors() -> dict:
    if sys.stdout.isatty():
        light = os.environ.get("VLESS_THEME", "").lower() == "light"
        if light:
            return dict(RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[0;33m',
                        CYAN='\033[0;34m', BLUE='\033[0;35m', BOLD='\033[1m',
                        DIM='\033[2m', WHITE='\033[0;30m', NC='\033[0m')
        return dict(RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[1;33m',
                    CYAN='\033[0;36m', BLUE='\033[0;34m', BOLD='\033[1m',
                    DIM='\033[2m', WHITE='\033[1;37m', NC='\033[0m')
    return {k: '' for k in ('RED','GREEN','YELLOW','CYAN','BLUE','BOLD','DIM','WHITE','NC')}

_C = _detect_colors()
RED=_C['RED']; GREEN=_C['GREEN']; YELLOW=_C['YELLOW']; CYAN=_C['CYAN']
BLUE=_C['BLUE']; BOLD=_C['BOLD']; DIM=_C['DIM']; WHITE=_C['WHITE']; NC=_C['NC']

# ── Константы ─────────────────────────────────────────────────────────────────
_NOTIF_FILE  = Path("/var/lib/xray-installer/telegram.json")   # уведомления (совместимость)
_BOT_FILE    = Path("/var/lib/xray-installer/tg_bot.json")     # бот
_STATE_FILE  = Path("/var/lib/xray-installer/state.json")
_LOG_FILE    = Path("/var/log/chimera.log")
_BOT_SVC     = Path("/etc/systemd/system/xray-tg-bot.service")
_BOT_SCRIPT  = Path("/usr/local/bin/xray-tg-bot.py")
_MONITOR_SVC = Path("/etc/cron.d/xray-tg-monitor")

# ── Авто-деплой helper-скриптов каскада ────────────────────────────────────────
# Инцидент 15.12.2026 (скрин юзера): админ-бот на свежей установке отвечал
# на ВСЕ каскадные команды (/geo /f2b /users /ban …) одинаковым
#   «[Errno 2] No such file or directory: '/usr/local/bin/chimera-remote-cmd.py'»
# — скрипт нужен и локально (primary), и на peers (SSH-выполнение), но
# НИКТО его не деплоил: он лежал только в scripts/ дерева проекта.
# Тот же класс проблемы у chimera-remote-status.py (сводка /status по peers —
# FAQ утверждал «деплоится автоматически», что не соответствовало коду).
# Деплоим оба helper'а при каждой (пере)установке бота — идемпотентно,
# по содержимому (см. _deploy_helper_scripts + self-heal в inner-скрипте).
_REMOTE_HELPERS    = ("chimera-remote-cmd.py", "chimera-remote-status.py")
_REMOTE_HELPER_DST = Path("/usr/local/bin")


def _deploy_helper_scripts(dst_root: Optional[Path] = None,
                           src_roots: Optional[list] = None) -> dict:
    """Деплоит scripts/chimera-remote-{cmd,status}.py → /usr/local/bin.

    Источник — дерево текущей установки (parents[2] от этого файла —
    канон tg_client_bot.PROJECT_ROOT), фолбэк — /opt/chimera. Идемпотентно:
    перезапись только при отличии содержимого (mtime без причины не
    трогаем — боты на peers сверяются по содержимому, а не по дате),
    права 0o755 (исполняемый, читаемый всеми — peer-сценарий sudo).

    dst_root/src_roots — точки внедрения для тестов (по умолчанию —
    продовые значения).

    Возвращает {имя_скрипта: "deployed"|"kept"|"missing-source"|"error: …"}.
    Ошибка деплоя одного скрипта НЕ блокирует остальные и НЕ падает —
    бот ставится в любом случае (деплой подхватит self-heal при первом
    каскадном запросе).
    """
    here = Path(__file__).resolve()
    # here = .../chimera/modules/tg_bot.py → parents[2] = корень проекта
    default_roots = [here.parents[2], Path("/opt/chimera")]
    roots = list(src_roots) if src_roots is not None else default_roots
    dst_dir = Path(dst_root) if dst_root is not None else _REMOTE_HELPER_DST

    status: dict = {}
    for name in _REMOTE_HELPERS:
        dst = dst_dir / name
        src = None
        for root in roots:
            cand = Path(root) / "scripts" / name
            try:
                if cand.is_file() and cand.stat().st_size > 0:
                    src = cand
                    break
            except OSError:
                continue
        if src is None:
            status[name] = "missing-source"
            continue
        try:
            data = src.read_bytes()
            if dst.is_file():
                try:
                    if dst.read_bytes() == data:
                        status[name] = "kept"
                        continue
                except OSError:
                    pass
            dst.write_bytes(data)
            dst.chmod(0o755)
            status[name] = "deployed"
            _log("SUCCESS", f"helper-деплой: {src} → {dst}")
        except Exception as e:  # noqa: BLE001 — деплой не должен ронять установку
            status[name] = f"error: {e}"[:120]
    return status

# ── box_renderer ───────────────────────────────────────────────────────────────
from chimera.modules.box_renderer import (
    _box_top, _box_sep, _box_bottom, _box_row, _box_item,
    _box_back, _box_info, _box_warn, _box_desc,
)

# ── Логирование ────────────────────────────────────────────────────────────────
def _log(level: str, msg: str) -> None:
    try:
        _LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        clean = re.sub(r'\x1b\[[0-9;]*m', '', msg)
        with _LOG_FILE.open("a") as f:
            f.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] [TG] [{level}] {clean}\n")
    except Exception:
        pass

def _info(msg: str):  print(f"{CYAN}[INFO]{NC}  {msg}");   _log("INFO",    msg)
def _ok(msg: str):    print(f"{GREEN}[OK]{NC}    {msg}");  _log("SUCCESS", msg)
def _warn(msg: str):  print(f"{YELLOW}[WARN]{NC}  {msg}"); _log("WARN",    msg)
def _err(msg: str):   print(f"{RED}[ERR]{NC}   {msg}");    _log("ERROR",   msg)

def _run(cmd: list, capture: bool = False, quiet: bool = False) -> subprocess.CompletedProcess:
    kw: dict = {}
    if capture:
        kw.update(capture_output=True, text=True, encoding="utf-8", errors="replace")
    elif quiet:
        kw.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.run(cmd, **kw)

# ══════════════════════════════════════════════════════════════════════════════
#  ЧАСТЬ 1: Уведомления — публичное API (обратная совместимость с _core.py)
# ══════════════════════════════════════════════════════════════════════════════

def tg_load() -> dict:
    """Загружает конфиг уведомлений. Совместим с _tg_load() из _core.py."""
    try:
        if _NOTIF_FILE.exists():
            return json.loads(_NOTIF_FILE.read_text())
    except Exception:
        pass
    return {}


def tg_save(cfg: dict) -> None:
    """Сохраняет конфиг уведомлений. Совместим с _tg_save() из _core.py."""
    _NOTIF_FILE.parent.mkdir(parents=True, exist_ok=True)
    _NOTIF_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False))
    _NOTIF_FILE.chmod(0o600)


def tg_send(msg: str, token: str = "", chat_id: str = "") -> bool:
    """
    Отправляет сообщение в Telegram через curl.
    Если token/chat_id не переданы — берёт из _NOTIF_FILE.
    Совместим с tg_send() из _core.py.

    Прокси: необязательный ключ "proxy" в telegram.json — curl -x
    (напр. "http://127.0.0.1:25181", локальный mieru-прокси; кейс
    каскад-3 — хостовый инжектор рвёт прямые TG-потоки, 2026-10-08).
    """
    cfg = tg_load()
    if not token or not chat_id:
        token   = token or cfg.get("token", "")
        chat_id = chat_id or cfg.get("chat_id", "")
    if not token or not chat_id:
        return False
    try:
        cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
               "-m", "10"]
        proxy = str(cfg.get("proxy") or "").strip()
        if proxy:
            cmd += ["-x", proxy]
        cmd += [
            f"https://api.telegram.org/bot{token}/sendMessage",
            "-d", f"chat_id={chat_id}",
            "-d", f"text={msg}",
            "-d", "parse_mode=HTML",
        ]
        r = _run(cmd, capture=True)
        return r.stdout.strip() == "200"
    except Exception:
        return False


def tg_send_code(msg: str, token: str = "", chat_id: str = "") -> str:
    """Как tg_send, но возвращает HTTP-код ("200"/"000"/"401"/...) —
    для честной диагностики в меню (тест-отправка)."""
    cfg = tg_load()
    if not token or not chat_id:
        token   = token or cfg.get("token", "")
        chat_id = chat_id or cfg.get("chat_id", "")
    if not token or not chat_id:
        return "no-config"
    try:
        cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
               "-m", "10"]
        proxy = str(cfg.get("proxy") or "").strip()
        if proxy:
            cmd += ["-x", proxy]
        cmd += [
            f"https://api.telegram.org/bot{token}/sendMessage",
            "-d", f"chat_id={chat_id}",
            "-d", f"text={msg}",
            "-d", "parse_mode=HTML",
        ]
        r = _run(cmd, capture=True)
        return (r.stdout or "").strip() or "000"
    except Exception:
        return "000"


def tg_send_diag_msg(code: str) -> str:
    """Человекочитаемая причина ошибки тест-отправки по HTTP-коду."""
    return {
        "000": "нет связи с api.telegram.org (сеть/DPI/прокси — токен ни при чём;"
               " проверьте маршрут или задайте proxy в telegram.json)",
        "401": "токен неверён (отозван в BotFather?) — обновите токен",
        "400": "chat_id неверён (бот не найдёт диалог) — проверьте Chat ID",
        "403": "бот заблокирован пользователем или не может писать в чат",
        "404": "токен неверён (бот не существует) — обновите токен",
        "429": "слишком часто (flood limit) — повторите позже",
        "no-config": "не задан token/chat_id в telegram.json",
    }.get(code, f"HTTP {code} — см. документацию Telegram Bot API")


def tg_notify_event(event: str, detail: str = "") -> None:
    """
    Отправляет уведомление если соответствующее событие включено.
    Совместим с _tg_notify_event() из _core.py.

    Формат сообщения:
      {icon} [<server_header>] {detail}
      <ts>

    server_header — «server_name · домен · IP» (node_identity):
    имя из telegram.json → server_name (напр. «каскад-1»), домен установки
    из state.json → domain, IP из telegram.json → server_ip. Части
    опциональны; без них — фолбэк на hostname (обратная
    совместимость со старыми конфигами).
    """
    cfg = tg_load()
    if not cfg.get("token") or not cfg.get("chat_id"):
        return
    events = cfg.get("events", {})
    if not events.get(event, True):
        return
    # Заголовок сервера: server_name · домен · IP (фолбэк — hostname)
    hostname = ""
    try:
        hostname = _run(["hostname", "-s"], capture=True).stdout.strip()
    except Exception:
        pass
    try:
        from chimera.modules.node_identity import server_header
        header = server_header(cfg, hostname=hostname) or hostname
    except Exception:
        header = hostname
    ts = datetime.now().strftime("%d.%m.%Y %H:%M")
    icons = {
        "xray_down":     "🔴",
        "xray_up":       "🟢",
        "cert_expire":   "🔒",
        "traffic_limit": "⚠️",
        "user_connect":  "👤",
        "health_report": "📋",
        "node_down":     "📡",
        "port_blocked":  "🚫",
        "autoban":       "🚫",  # FIX-2 (2026-09-25): было 🛡️ — пользователь просил «перечёркнутый красный кружок»
        # Fail2Ban-баны (кейс 27.12.2026: VPS Manager слал отчёты о банах,
        # штатный монитор Химеры молчал — события не существовало; иконка 🛡️ —
        # паритет с визуальным языком бан-отчётов VPS Manager)
        "fail2ban_ban":  "🛡️",
        "port_hopping":  "⚡",
        # события переключений exit-нод/каскадов (до окт.2026 не имели
        # иконок — fallback ℹ️; кейс №8: уведы о переключениях пропали из
        # виду после перехода ротации на нативный chain-balancer)
        "node_connect":    "🔀",   # SmartBalancer: смена активной ноды
        "relay_failover":  "🔁",   # SmartBalancer: failover via-релея
        "cascade_lb_change": "⚖️",  # VLESS-каскад: состав LB изменён вручную
        "awg_failover":    "🔁",   # AWG-каскад: failover
        "exit_set_change": "🔄",   # exit_switch_watcher: состав ротации
        "exit_switch":     "🔀",   # exit_switch_watcher: режимное переключение
        "exit_ip_change":  "🌐",   # exit_switch_watcher: смена exit-IP
        "exit_snapshot":   "📊",   # exit_switch_watcher: дайджест ротации
        # наблюдатель трафика exit-нод (exit_traffic_watcher.py; счётчики
        # Stats API — фактическое распределение трафика по нодам)
        "traffic_dominant_change": "🧭",  # доминирующая нода сменилась
        "traffic_snapshot":        "📈",  # дайджест распределения трафика
        "traffic_node_starved":    "💤",  # нода в ротации без трафика
        "traffic_stats_error":     "⚠️",  # Stats API недоступен
        "traffic_node_down":       "📴",  # активная проба: нода недоступна
        "traffic_node_degraded":   "🐌",  # активная проба: нода тупит (RTT)
        "traffic_node_up":         "🔌",  # активная проба: нода восстановлена
        # split-direction AWG-каскада (awg_split_direction.py; пара
        # однонаправленных туннелей для сред «отправить можем, принять
        # нет» — кейс Виталия, см. AWG_SPLIT_DIRECTION_FAQ)
        "awg_split_on":        "↔️",   # режим включён (e2e верифицирована)
        "awg_split_dir_dead":  "🩹",   # плечо умирало, рестарт спас
        "awg_split_off":       "↩️",   # авто-откат на штатный awg1
        # kernel-relay AWG-каскада (awg_kernel_relay.py; один туннель +
        # userspace UDP-релей, кейс Виталия — двусторонний кат; релизы
        # 26.11 шли без иконок — класс бага кейса окт.2026 №8; notify-only
        # (фичареквест Виталия 26.11): hold/recovered — удержание без отката)
        "awg_relay_on":        "🛰️",   # релей включён (endpoint → loop)
        "awg_relay_dir_dead":  "🚑",   # флоу умирал, relaunch спас/не помог
        "awg_relay_off":       "↩️",   # выключен (вручную/авто-откат/ребут)
        "awg_relay_hold":      "⏸️",   # notify-only: лестница исчерпана, держим
        "awg_relay_recovered": "🔌",   # notify-only: флоу ожил после удержания
        # Naive-каскад: минимальный upstream-watcher (exit_traffic_watcher,
        # мультитранспортность 11.11.2026 — проба upstream Entry→Exit)
        "naive_upstream_down":     "📴",  # Naive: upstream недоступен
        "naive_upstream_up":       "🔌",  # Naive: upstream восстановлен
        "ttl_expiring":    "⏳",   # TTL-пользователи: скоро истекает
        "ttl_expired":     "⌛",   # TTL-пользователи: истёк
        "port_knocking":   "🚪",   # port knocking: события
        "ingress_geoip":   "🛡️",   # ingress-блокировка: события
        "install_complete": "🏁",  # honeypot: установка завершена
        # users-watchdog (целостность клиентов в конфиге Xray; кейс
        # окт.2026 №9: события существовали в коде, но шлёт дамп без иконок)
        "users_drift":     "🧩",   # дрейф клиентов (расхождение с users.json)
        "users_restored":  "🛠️",   # клиенты восстановлены автоматически
        "users_restore_failed": "❌",  # авто-восстановление не удалось
        "users_watchdog_budget": "⛔",  # лимит восстановлений исчерпан
        # system-doctor (гигиена ОС; кейс окт.2026 №13: флот-аудит вскрыл
        # класс одинаковых болячек — journald/rc.local/netplan/права на логи)
        "doctor_alert":  "🚨",   # найдено критичное / фикс не удался
        "doctor_fixed":  "🩺",   # сводка применённых авто-фиксов
        "doctor_report": "📋",   # полный дайджест прохода (по желанию)
        # v6-adaptive (наблюдатель DNS/domain-стратегии): событие шлёт
        # модуль с релиза e04eba0, но шло без иконки — fallback ℹ️
        # (класс бага кейса окт.2026 №8; выявлено 03.11 при вопросе
        # владельца «а уведы в ТГ будут приходить?»)
        "v6_strategy_switch": "📶",  # v6-adaptive: стратегия v6↔v4 переключена
        # Hysteria2-стек (hysteria2_common._tg_h2_event; волна-2 11.11.2026:
        # события существовали всегда, но шли мимо конвейера — без иконок
        # и пунктов меню (ℹ️ + невозможность выключить из [5]→[3]))
        "h2_up":      "🟢",   # Hysteria2: нода поднялась
        "h2_down":    "🔴",   # Hysteria2: нода упала
        "h2_cert":    "🔒",   # Hysteria2: сертификат
        "h2_switch":  "🔀",   # Hysteria2: переключение
        "h2_update":  "⬆️",   # Hysteria2: обновление
        "h2_weights": "⚖️",   # Hysteria2: веса
        "h2_port_fb": "🔁",   # Hysteria2: port hopping fallback
        "h2_traffic": "📊",   # Hysteria2: трафик-отчёт
        # прочие события-«невидимки» (шли через конвейер, но без иконок/меню)
        "dpi_response":   "📡",   # dpi_response: скоринг DPI-эпизода
        "bandwidth_alert": "📶",  # bandwidth_monitor: алерт полосы канала
        "icmp_gate":      "🚪",   # icmp_gate: инфраструктурный ICMP-гейт
        # волна-4 (доп. покрытие): новые события
        "h2_quality": "📊",   # Hysteria2: отчёт качества нод (с метками)
        "bandwidth_report": "📈",   # bandwidth_monitor: полный замер полосы
        "bandwidth_daily":  "🗓️",   # bandwidth_monitor: дневной отчёт
        "diag_report": "🩺",   # diagnostics: ручной отчёт из меню
        "fw_guard": "🧯",   # fw_guard: восстановление firewall-правил
        # авто-апдейтер Chimera (update_scheduler.py; фичареквест 05.12.2026:
        # «проверять апдейты в течение дня и предлагать скачать свежий код»)
        "chimera_update_offer":   "⬆️",   # найдено обновление — предложение
        "chimera_update_applied": "✅",   # применено (авто по расписанию / вручную)
        "chimera_update_failed":  "⚠️",   # плановое обновление не применено
        "chimera_update_noop":    "🌙",   # пульс: сработало, обновлений нет
    }
    icon = icons.get(event, "ℹ️")
    text = f"{icon} <b>[{header}]</b> {detail}\n<i>{ts}</i>"
    tg_send(text)
    _log("INFO", f"TG notify: {event} — {detail}")


def _install_monitor_cron() -> None:
    """Устанавливает cron-скрипт мониторинга Xray (xray_down/up, cert).

    v2 (2026-10-02) — фикс инцидента со спамом cert-алертами:
      • токен/chat_id/server_ip больше НЕ запекаются в скрипт — читаются
        из telegram.json при каждом запуске (смена токена в меню [5][1]
        подхватывается без переустановки cron'а);
      • каждый send() проверяет флаг events.<event> — выключение события
        в меню [5]→[3] глушит соответствующий алерт немедленно. Раньше
        «Сертификат истекает через N дн.» летело при каждом запуске cron
        (каждые 5 минут = до 288 алертов/сутки), игнорируя выключенные
        алерты — источник «знатного» спама последнего месяца;
      • анти-спам cert-алерта: максимум 1 алерт в сутки (stamp-файл),
        сброс при продлении серта (>= 30 дней).
    """
    cfg = tg_load()
    token   = cfg.get("token", "")
    chat_id = cfg.get("chat_id", "")
    if not token or not chat_id:
        _warn("Сначала настройте токен и Chat ID")
        return

    script = Path("/usr/local/bin/xray-tg-monitor.sh")
    script.write_text(
        "#!/bin/bash\n"
        "# xray-tg-monitor (Chimera) — мониторинг Xray + срока сертификата\n"
        "# v2 (2026-10-02): TG-конфиг читается из telegram.json при каждом\n"
        "# запуске; каждый алерт проверяет events.<event>; cert — 1 алерт/сутки.\n"
        "STAMP_CERT=/var/lib/xray-installer/tg-cert-alert.stamp\n"
        "\n"
        "# send <event> <message> — плейсхолдер {H} заменяется на [имя · домен · IP]\n"
        "send() {\n"
        "  python3 -c '\n"
        "import json, socket, subprocess, sys\n"
        "from pathlib import Path\n"
        "event, msg = sys.argv[1], sys.argv[2].replace(\"\\\\n\", \"\\n\")\n"
        "try:\n"
        "    cfg = json.loads(Path(\"/var/lib/xray-installer/telegram.json\").read_text())\n"
        "    token, chat = cfg.get(\"token\"), cfg.get(\"chat_id\")\n"
        "    if not token or not chat:\n"
        "        sys.exit(0)\n"
        "    if event and not cfg.get(\"events\", {}).get(event, True):\n"
        "        sys.exit(0)\n"
        "    name = cfg.get(\"server_name\") or socket.gethostname().split(\".\")[0]\n"
        "    try:\n"
        "        domain = json.loads(Path(\"/var/lib/xray-installer/state.json\").read_text()).get(\"domain\") or \"\"\n"
        "    except Exception:\n"
        "        domain = \"\"\n"
        "    ip = cfg.get(\"server_ip\", \"\")\n"
        "    parts = [name]\n"
        "    if domain and domain != name:\n"
        "        parts.append(domain)\n"
        "    if ip:\n"
        "        parts.append(ip)\n"
        "    header = \"[\" + \" \u00b7 \".join(parts) + \"]\"\n"
        "    proxy = (cfg.get(\"proxy\") or \"\").strip()\n"
        "    cmd = [\"curl\", \"-s\", \"-o\", \"/dev/null\", \"-m\", \"10\"]\n"
        "    if proxy:\n"
        "        cmd += [\"-x\", proxy]\n"
        "    cmd += [\n"
        "        \"https://api.telegram.org/bot\" + token + \"/sendMessage\",\n"
        "        \"-d\", \"chat_id=\" + chat,\n"
        "        \"-d\", \"text=\" + msg.replace(\"{H}\", header),\n"
        "        \"-d\", \"parse_mode=HTML\"]\n"
        "    subprocess.run(cmd, capture_output=True)\n"
        "except Exception:\n"
        "    pass\n"
        "' \"$1\" \"$2\"\n"
        "}\n"
        "\n"
        "TS=$(date '+%d.%m.%Y %H:%M')\n"
        "\n"
        "if ! systemctl is-active --quiet xray 2>/dev/null; then\n"
        "  STAMP=/tmp/xray-tg-down.stamp\n"
        "  if [ ! -f \"$STAMP\" ]; then touch \"$STAMP\";\n"
        "    send \"xray_down\" \"🔴 <b>{H}</b> Xray не запущен!\\n<i>$TS</i>\"; fi\n"
        "else\n"
        "  if [ -f /tmp/xray-tg-down.stamp ]; then rm -f /tmp/xray-tg-down.stamp;\n"
        "    send \"xray_up\" \"🟢 <b>{H}</b> Xray восстановился.\\n<i>$TS</i>\"; fi\n"
        "fi\n"
        "# Проверка срока сертификата (< 30 дней; анти-спам: 1 алерт в сутки)\n"
        "CERT=$(find /etc/letsencrypt/live -name 'cert.pem' 2>/dev/null | head -1)\n"
        "if [ -n \"$CERT\" ]; then\n"
        "  EXP=$(openssl x509 -enddate -noout -in \"$CERT\" 2>/dev/null | cut -d= -f2)\n"
        "  if [ -n \"$EXP\" ]; then\n"
        "    DAYS=$(( ( $(date -d \"$EXP\" +%s) - $(date +%s) ) / 86400 ))\n"
        "    if [ \"$DAYS\" -lt 30 ]; then\n"
        "      TAG=\"$(date '+%Y-%m-%d'):$DAYS\"\n"
        "      if [ \"$(cat \"$STAMP_CERT\" 2>/dev/null)\" != \"$TAG\" ]; then\n"
        "        echo \"$TAG\" > \"$STAMP_CERT\"\n"
        "        send \"cert_expire\" \"🔒 <b>{H}</b> Сертификат истекает через $DAYS дн.\\n<i>$TS</i>\"\n"
        "      fi\n"
        "    else\n"
        "      rm -f \"$STAMP_CERT\" 2>/dev/null\n"
        "    fi\n"
        "  fi\n"
        "fi\n"
    )
    script.chmod(0o755)

    _MONITOR_SVC.parent.mkdir(parents=True, exist_ok=True)
    _MONITOR_SVC.write_text(
        "# xray-tg-monitor — installed by vless-installer\n"
        f"*/5 * * * * root {script} 2>/dev/null\n"
    )
    _ok(f"Cron-мониторинг установлен: {script}")
    _log("INFO", "TG monitor cron installed (v2: events-aware, cert anti-spam)")


# ══════════════════════════════════════════════════════════════════════════════
#  ЧАСТЬ 2: Пользовательский бот — раздача конфигов
# ══════════════════════════════════════════════════════════════════════════════

def _bot_load() -> dict:
    try:
        if _BOT_FILE.exists():
            return json.loads(_BOT_FILE.read_text())
    except Exception:
        pass
    return {}


def _bot_save(cfg: dict) -> None:
    _BOT_FILE.parent.mkdir(parents=True, exist_ok=True)
    _BOT_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False))
    _BOT_FILE.chmod(0o600)


def _bot_running() -> bool:
    """Проверяет, запущен ли systemd-сервис бота."""
    r = _run(["systemctl", "is-active", "--quiet", "xray-tg-bot"], quiet=False)
    return r.returncode == 0


def _load_state() -> dict:
    try:
        if _STATE_FILE.exists():
            return json.loads(_STATE_FILE.read_text())
    except Exception:
        pass
    return {}


def _get_vless_link(user_uuid: Optional[str] = None) -> str:
    """
    Формирует VLESS-ссылку из state.json.
    Поддерживает все режимы: A, B, B-Multi, REALITY, xHTTP.
    user_uuid — если задан, подставляется вместо основного UUID (для мультипользователей).
    """
    state = _load_state()
    domain       = state.get("domain", "")
    port         = state.get("server_port", 443)
    uuid_val     = user_uuid or state.get("uuid", "")
    proto        = state.get("protocol_mode", "reality")
    pub_key      = state.get("public_key", "")
    short_id     = state.get("short_id", "")
    fp           = state.get("fingerprint", "chrome") or "chrome"
    xtls_flow    = state.get("xtls_flow", "xtls-rprx-vision") or ""
    xhttp_path   = state.get("xhttp_path", "/")
    xhttp_mode   = state.get("xhttp_mode", "stream-up")
    install_mode = state.get("install_mode", "A")
    awg_exit     = state.get("awg_exit_enabled", False)

    # SNI: для режима B с AWG — используем reality_dest, иначе domain.
    # xhttp_reality наследует правило REALITY (те же ключи/dest маскировки).
    sni = domain
    if proto in ("reality", "xhttp_reality") and awg_exit and install_mode == "B":
        sni = state.get("reality_dest", domain).split(":")[0]

    if not domain or not uuid_val:
        return ""

    if proto == "xhttp_reality":
        # xHTTP + REALITY: транспорт xhttp + маскировка REALITY.
        # security=reality, type=xhttp, БЕЗ flow (xhttp-транспорт не
        # поддерживает xtls-rprx-vision). pbk/sid — как у reality-ветки,
        # path/mode — как у xhttp-ветки.
        from urllib.parse import quote as _uq
        path_enc = _uq(xhttp_path, safe="/")
        link = (
            f"vless://{uuid_val}@{domain}:{port}"
            f"?encryption=none&security=reality&sni={sni}"
            f"&fp={fp}&pbk={pub_key}&sid={short_id}"
            f"&type=xhttp&path={path_enc}&mode={xhttp_mode}#VLESS-xHTTP-REALITY"
        )
    elif proto == "xhttp":
        link = (
            f"vless://{uuid_val}@{domain}:{port}"
            f"?type=xhttp&security=tls&path={xhttp_path}"
            f"&sni={sni}&fp={fp}#VLESS-xHTTP"
        )
    else:
        flow_part = f"&flow={xtls_flow}" if xtls_flow else ""
        link = (
            f"vless://{uuid_val}@{domain}:{port}"
            f"?type=tcp&security=reality"
            f"&pbk={pub_key}&sid={short_id}&sni={sni}&fp={fp}"
            f"{flow_part}#VLESS-REALITY"
        )
    return link


def _get_server_status_text() -> str:
    """Формирует текст статуса сервера для отправки в бот."""
    state = _load_state()
    hostname = ""
    try:
        hostname = _run(["hostname", "-s"], capture=True).stdout.strip()
    except Exception:
        pass

    # Статус Xray
    r = _run(["systemctl", "is-active", "xray"], capture=True)
    xray_status = "🟢 запущен" if r.stdout.strip() == "active" else "🔴 не запущен"

    # Аптайм
    uptime_str = ""
    try:
        r2 = _run(["uptime", "-p"], capture=True)
        uptime_str = r2.stdout.strip()
    except Exception:
        pass

    lines = [
        f"📊 <b>Статус сервера [{hostname}]</b>",
        f"",
        f"Xray: {xray_status}",
        f"Протокол: {state.get('protocol_mode', '?').upper()}",
        f"Порт: {state.get('server_port', '?')}",
        f"Режим: {state.get('install_mode', '?')}",
    ]
    if uptime_str:
        lines.append(f"Аптайм: {uptime_str}")
    lines.append(f"\n<i>{datetime.now().strftime('%d.%m.%Y %H:%M')}</i>")
    return "\n".join(lines)


def _generate_bot_script(bot_cfg: dict, notif_cfg: dict) -> str:
    """
    Генерирует Python-скрипт бота (long-polling, без внешних зависимостей).
    Скрипт запускается как systemd-сервис.

    Опциональное поле bot_cfg['cascade_peers']: список удалённых серверов
    для multi-server /status через SSH. Формат:
        [
            {"host": "203.0.113.103", "user": "root", "port": 22,
             "name": "Server 2", "sudo": false},
            {"host": "203.0.113.102", "user": "inferno1978", "port": 22,
             "name": "Server 3", "sudo": true},
            ...
        ]
    Если cascade_peers задан и непустой — /status собирает сводку со всех
    серверов через SSH (нужен passwordless SSH-ключ на этом сервере к каждому
    peer). Если cascade_peers пустой/отсутствует — /status работает как
    раньше (только локальный статус текущего сервера).
    """
    token        = json.dumps(bot_cfg.get("token") or notif_cfg.get("token", ""), ensure_ascii=False)
    admin_id     = json.dumps(str(bot_cfg.get("admin_id") or notif_cfg.get("chat_id", "")), ensure_ascii=False)
    allowed      = json.dumps(bot_cfg.get("allowed_users", []), ensure_ascii=False)
    invite_tokens = json.dumps(bot_cfg.get("invite_tokens", {}), ensure_ascii=False)
    # NOTE: для cascade_peers используем repr() а не json.dumps(), потому что
    # в Python значения True/False (а в JSON — true/false). repr() даёт
    # валидный Python-литерал.
    cascade_peers = repr(bot_cfg.get("cascade_peers", []))
    # Локальные метаданные для primary-сервера (этот сервер). Выводятся в
    # /status перед локальным hostname, чтобы было видно какой это сервер.
    local_name = repr(bot_cfg.get("local_name", ""))
    local_ip   = repr(bot_cfg.get("local_ip", ""))
    state_file   = str(_STATE_FILE)
    bot_file     = str(_BOT_FILE)
    # Корень установки — для self-heal деплоя helper-скриптов каскада
    # (инцидент 15.12.2026: chimera-remote-cmd.py не был задеплоен никем —
    # все каскадные секции бота сыпали [Errno 2]). Канон tg_client_bot
    # PROJECT_ROOT: путь вычисляется В МОМЕНТ ГЕНЕРАЦИИ (inner-скрипт лежит
    # в /usr/local/bin — Path(__file__) внутри него бесполезен);
    # fallback-кандидаты в самом inner-скрипте: /opt/chimera, ~/chimera.
    installer_root = json.dumps(str(Path(__file__).resolve().parents[2]),
                                ensure_ascii=False)

    script = f'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# xray-tg-bot — auto-generated by vless-installer
# НЕ РЕДАКТИРОВАТЬ ВРУЧНУЮ — перегенерируется из меню установщика

import json, os, sys, time, re, subprocess, urllib.request, urllib.parse, urllib.error
import http.client
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

# IPv4-first (инцидент 08.10.2026, каскад-2): мёртвый IPv6-маршрут убивал
# urllib-поллинг (Errno 101 Network is unreachable) — urllib, в отличие
# от curl, не умеет happy-eyeballs. Принудительно предпочитаем A-записи;
# если их нет — прежний резолв (поведение не меняется).
import socket as _socket
_gai_orig = _socket.getaddrinfo
def _gai_ipv4_first(host, port, family=0, type=0, proto=0, flags=0):
    try:
        return _gai_orig(host, port, _socket.AF_INET,
                         type or _socket.SOCK_STREAM, proto, flags)
    except Exception:
        return _gai_orig(host, port, family, type, proto, flags)
_socket.getaddrinfo = _gai_ipv4_first

TOKEN    = {token}
ADMIN_ID = {admin_id}
CASCADE_PEERS = {cascade_peers}
LOCAL_NAME = {local_name}
LOCAL_IP   = {local_ip}
# ── Helper-скрипты каскада + self-heal (инцидент 15.12.2026) ──────────
# Каскадные команды (/geo /f2b /users /ban …) исполняют
# /usr/local/bin/chimera-remote-cmd.py локально (primary) и на peers
# (SSH); скрипт раньше не деплоился никем — на свежих установках ВСЕ
# секции бота сыпали «[Errno 2] No such file or directory».
# INSTALLER_ROOT — корень установки на момент генерации (source для
# self-heal); REMOTE_BIN — каталог helper'ов (точка внедрения тестов).
INSTALLER_ROOT = Path({installer_root})
REMOTE_BIN     = Path("/usr/local/bin")
REMOTE_CMD     = REMOTE_BIN / "chimera-remote-cmd.py"
BOT_FILE = Path("{bot_file}")
STATE_F  = Path("{state_file}")
LOG_F    = Path("/var/log/chimera.log")
# Активная exit-нода (корона 👑 в статус-борде /nodes): лидер по трафику
# из наблюдателей каскада (TW — счётчики, EW — окно дельты) + фолбэк
# SmartBalancer (для режима, где ротацией владеет он сам)
SB_F     = Path("/var/lib/xray-installer/smart_balancer.json")
TW_F     = Path("/var/lib/xray-installer/exit_traffic_watcher.json")
EW_F     = Path("/var/lib/xray-installer/exit_switch_watcher.json")
OFFSET   = 0

def _log(msg):
    try:
        with LOG_F.open("a") as f:
            f.write(f"[{{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}}] [BOT] {{msg}}\\n")
    except Exception:
        pass

# ══════════════════════════════════════════════════════════════════════════════
#  SELF-HEAL HELPER-СКРИПТОВ КАСКАДА (инцидент 15.12.2026)
#  chimera-remote-cmd.py / chimera-remote-status.py раньше не деплоились
#  в /usr/local/bin никем → все каскадные секции сыпали Errno 2. Бот
#  восстанавливает скрипты сам: локально (из дерева установки) и на
#  peers (SSH stdin → tee, root или sudo -n).
# ══════════════════════════════════════════════════════════════════════════════

_REMOTE_CMD_MISSING_HINT = (
    "chimera-remote-cmd.py отсутствует на этой ноде и не восстановлен "
    "из дерева установки. Обновите Chimera на сервере (TUI → Обновление) "
    "или скопируйте scripts/chimera-remote-cmd.py → /usr/local/bin/ "
    "(chmod 755) и перегенерируйте бота (меню Telegram)."
)

def _local_script_candidates(name):
    """Кандидаты исходника helper-скрипта: дерево установки + каноны."""
    return [
        INSTALLER_ROOT / "scripts" / name,
        Path("/opt/chimera/scripts") / name,
        Path("/root/chimera/scripts") / name,
        Path.home() / "chimera" / "scripts" / name,
    ]

def _ensure_local_script(name):
    """Гарантирует наличие /usr/local/bin/<name> (self-heal).

    При отсутствии/пустом файле — восстановление из кандидатов
    (дерево установки в первую очередь). Возвращает True, когда
    скрипт на месте. Ошибки не бросает — только лог.
    """
    dst = REMOTE_BIN / name
    try:
        if dst.is_file() and dst.stat().st_size > 0:
            return True
    except Exception:
        pass
    for src in _local_script_candidates(name):
        try:
            if not (src.is_file() and src.stat().st_size > 0):
                continue
            data = src.read_bytes()
            dst.write_bytes(data)
            dst.chmod(0o755)
            _log(f"self-heal: {{name}} развёрнут из {{src}}")
            return True
        except Exception as e:
            _log(f"self-heal {{name}}: {{src}}: {{e}}")
    return False

def _deploy_script_to_peer(peer, name):
    """Заливает локальный helper-скрипт на peer через SSH (stdin → tee).

    Источник — локальная /usr/local/bin/<name> (при отсутствии —
    self-heal). Root-peer: tee + chmod; sudo-peer: sudo -n. Возвращает
    True при успехе. Ошибки не бросает — только лог.
    """
    if not _ensure_local_script(name):
        return False
    local = REMOTE_BIN / name
    try:
        data = local.read_bytes()
    except Exception:
        return False
    host = peer.get("host", "")
    if not host:
        return False
    user = peer.get("user", "root")
    port = peer.get("port", 22)
    use_sudo = peer.get("sudo", False)
    ssh_target = f"{{user}}@{{host}}" if user != "root" else host
    remote_path = f"/usr/local/bin/{{name}}"
    if use_sudo:
        remote_cmd = (f"sudo -n tee {{remote_path}} > /dev/null && "
                      f"sudo -n chmod 755 {{remote_path}}")
    else:
        remote_cmd = f"tee {{remote_path}} > /dev/null && chmod 755 {{remote_path}}"
    ssh_cmd = [
        "ssh", "-o", "StrictHostKeyChecking=no",
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
        "-p", str(port), ssh_target, remote_cmd,
    ]
    try:
        r = subprocess.run(ssh_cmd, input=data, capture_output=True, timeout=30)
        if r.returncode == 0:
            _log(f"self-heal: {{name}} развёрнут на peer {{host}}")
            return True
        _log(f"self-heal peer {{host}}: exit={{r.returncode}}: "
             f"{{r.stderr.decode('utf-8', 'replace')[:120]}}")
        return False
    except Exception as e:
        _log(f"self-heal peer {{host}}: {{e}}")
        return False

def _is_missing_script_error(stderr_text, script_name):
    """True, если ошибка SSH — отсутствие helper-скрипта на peer.

    Покрывает оба реальных формата: root-peer
    («/usr/local/bin/…: No such file or directory», exit 127) и
    sudo-peer («sudo: …: command not found», exit 1). Прочие ошибки
    (таймаут/недоступность/авторизация) — False.
    """
    s = (stderr_text or "").lower()
    return (script_name in s
            and ("no such file" in s or "not found" in s))

def _bot_load():
    try:
        return json.loads(BOT_FILE.read_text()) if BOT_FILE.exists() else {{}}
    except Exception:
        return {{}}

def _bot_save(cfg):
    BOT_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False))
    BOT_FILE.chmod(0o600)

def _state():
    try:
        return json.loads(STATE_F.read_text()) if STATE_F.exists() else {{}}
    except Exception:
        return {{}}

def _api_connect(sock_timeout):
    """Новое соединение: HTTP-прокси туннель (если задан) + TLS + TCP_NODELAY."""
    try:
        _tgp = Path("/var/lib/xray-installer/telegram.json")
        _pc = json.loads(_tgp.read_text()) if _tgp.exists() else {{}}
        _px = str(_pc.get("proxy") or "").strip()
    except Exception:
        _px = ""
    if _px:
        _p = _px[len("http://"):] if _px.startswith("http://") else _px
        _ph, _, _ppt = _p.rpartition(":")
        conn = http.client.HTTPSConnection(_ph or _p, int(_ppt or 8080),
                                           timeout=sock_timeout)
        conn.set_tunnel("api.telegram.org", 443)
    else:
        conn = http.client.HTTPSConnection("api.telegram.org", 443,
                                           timeout=sock_timeout)
    conn.connect()
    try:
        conn.sock.settimeout(sock_timeout)
        conn.sock.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_NODELAY, 1)
    except Exception:
        pass
    return conn

# Персистентное keep-alive соединение (фикс 13.10.2026, медленные ответы
# ботов): urllib открывал новое TCP+CONNECT+TLS на каждый вызов (~230 мс,
# замер каскад-3), при флапе mieru — вис до 30 с на попытку. Keep-alive: ~56 мс.
_API_CONN = {{"conn": None}}

def api(method, **params):
    """Вызов Telegram Bot API по keep-alive соединению (http.client).

    Прокси: ключ "proxy" в telegram.json — HTTP CONNECT-туннель через
    mieru. Ключа нет → напрямую. Сокет-таймауты: getUpdates (long-poll
    25 с на сервере) — 35 с, остальные вызовы — 15 с (быстрый отказ).
    """
    data = urllib.parse.urlencode(params).encode()
    sock_timeout = 35 if method == "getUpdates" else 15
    for _att in range(1, 4):
        try:
            if _API_CONN["conn"] is None:
                _API_CONN["conn"] = _api_connect(sock_timeout)
            conn = _API_CONN["conn"]
            try:
                conn.sock.settimeout(sock_timeout)
            except Exception:
                pass
            conn.request("POST", f"/bot{{TOKEN}}/{{method}}", data,
                        {{"Content-Type": "application/x-www-form-urlencoded",
                          "Connection": "keep-alive"}})
            resp = conn.getresponse()
            raw = resp.read()
            if resp.will_close:
                try:
                    conn.close()
                except Exception:
                    pass
                _API_CONN["conn"] = None
            return json.loads(raw)
        except Exception as e:
            try:
                if _API_CONN["conn"] is not None:
                    _API_CONN["conn"].close()
            except Exception:
                pass
            _API_CONN["conn"] = None
            _log(f"API error {{method}} (попытка {{_att}}/3): {{e}}")
            if _att < 3:
                time.sleep(1)
    return {{}}

def send(chat_id, text, parse_mode="HTML"):
    api("sendMessage", chat_id=chat_id, text=text, parse_mode=parse_mode)

def is_admin(uid):
    return str(uid) == ADMIN_ID

def is_allowed(uid):
    cfg = _bot_load()
    allowed = cfg.get("allowed_users", [])
    return str(uid) in [str(x) for x in allowed] or is_admin(uid)

def get_vless_link(user_uuid=None):
    st = _state()
    domain    = st.get("domain", "")
    port      = st.get("server_port", 443)
    uuid_val  = user_uuid or st.get("uuid", "")
    proto     = st.get("protocol_mode", "reality")
    pub_key   = st.get("public_key", "")
    short_id  = st.get("short_id", "")
    fp        = st.get("fingerprint", "chrome") or "chrome"
    xtls_flow = st.get("xtls_flow", "xtls-rprx-vision") or ""
    xhttp_path = st.get("xhttp_path", "/")
    xhttp_mode = st.get("xhttp_mode", "stream-up")
    awg_exit  = st.get("awg_exit_enabled", False)
    mode      = st.get("install_mode", "A")
    # SNI: для режима B с AWG — reality_dest (xhttp_reality наследует
    # правило REALITY — те же ключи/dest маскировки), иначе domain.
    sni = domain
    if proto in ("reality", "xhttp_reality") and awg_exit and mode == "B":
        sni = st.get("reality_dest", domain).split(":")[0]
    if not domain or not uuid_val:
        return ""
    if proto == "xhttp_reality":
        # xHTTP + REALITY: security=reality + type=xhttp, БЕЗ flow
        # (xhttp-транспорт не поддерживает xtls-rprx-vision).
        path_enc = urllib.parse.quote(xhttp_path, safe="/")
        return (f"vless://{{uuid_val}}@{{domain}}:{{port}}"
                f"?encryption=none&security=reality&sni={{sni}}"
                f"&fp={{fp}}&pbk={{pub_key}}&sid={{short_id}}"
                f"&type=xhttp&path={{path_enc}}&mode={{xhttp_mode}}#VLESS-xHTTP-REALITY")
    if proto == "xhttp":
        return (f"vless://{{uuid_val}}@{{domain}}:{{port}}"
                f"?type=xhttp&security=tls&path={{xhttp_path}}"
                f"&sni={{sni}}&fp={{fp}}#VLESS-xHTTP")
    flow_part = f"&flow={{xtls_flow}}" if xtls_flow else ""
    return (f"vless://{{uuid_val}}@{{domain}}:{{port}}"
            f"?type=tcp&security=reality"
            f"&pbk={{pub_key}}&sid={{short_id}}&sni={{sni}}&fp={{fp}}"
            f"{{flow_part}}#VLESS-REALITY")

def get_status_text():
    st = _state()
    try:
        host = subprocess.check_output(["hostname", "-s"], text=True).strip()
    except Exception:
        host = "server"
    try:
        r = subprocess.run(["systemctl", "is-active", "xray"],
                           capture_output=True, text=True)
        xs = "🟢 запущен" if r.stdout.strip() == "active" else "🔴 не запущен"
    except Exception:
        xs = "❓ неизвестно"
    try:
        up = subprocess.check_output(["uptime", "-p"], text=True).strip()
    except Exception:
        up = ""
    ts = datetime.now().strftime("%d.%m.%Y %H:%M")
    return (f"📊 <b>Статус [{{host}}]</b>\\n\\n"
            f"Xray: {{xs}}\\n"
            f"Протокол: {{st.get('protocol_mode','?').upper()}}\\n"
            f"Порт: {{st.get('server_port','?')}}\\n"
            f"Режим: {{st.get('install_mode','?')}}\\n"
            + (f"Аптайм: {{up}}\\n" if up else "") +
            f"\\n<i>{{ts}}</i>")

def _local_status_dict():
    """Собирает локальный статус в dict (для агрегации с remote)."""
    st = _state()
    try:
        host = subprocess.check_output(["hostname", "-s"], text=True).strip()
    except Exception:
        host = "localhost"
    try:
        r = subprocess.run(["systemctl", "is-active", "xray"],
                           capture_output=True, text=True, timeout=5)
        xray_status = r.stdout.strip()
    except Exception:
        xray_status = "unknown"
    try:
        up = subprocess.check_output(["uptime", "-p"], text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        up = ""
    d = {{
        "host":     host,
        # Локальные метаданные из bot_cfg — используются в выводе
        "name":     LOCAL_NAME or host,
        "ip":       LOCAL_IP,
        "xray":     xray_status,
        "proto":    st.get("protocol_mode", "?"),
        "port":     st.get("server_port", "?"),
        "mode":     st.get("install_mode", "?"),
        "uptime":   up,
        "local":    True,
    }}
    # Mieru-каскад (Entry): mita + Exit-ы + живость health-тика.
    # Поля добавляются только при настроенном каскаде (старые peers
    # без mieru-полей просто не показывают сегмент — обратная совместимость).
    try:
        mcs = json.loads(Path("/var/lib/xray-installer/mieru_cascade.json").read_text())
        exits = [e for e in mcs.get("exits", []) if e.get("enabled", True)]
        if mcs.get("role") == "entry" and exits:
            n_ok = sum(1 for e in exits if e.get("healthy"))
            try:
                r2 = subprocess.run(["systemctl", "is-active", "mita"],
                                    capture_output=True, text=True, timeout=5)
                mita = r2.stdout.strip() or "unknown"
            except Exception:
                mita = "unknown"
            newest = 0.0
            for e in exits:
                v = e.get("last_check", "")
                try:
                    import datetime as _dt
                    ts = _dt.datetime.strptime(str(v), "%Y-%m-%d %H:%M:%S").timestamp()
                    newest = max(newest, ts)
                except Exception:
                    pass
            stalled = newest and (time.time() - newest > 300)
            d["mieru"] = {{"ok": n_ok, "total": len(exits), "mita": mita,
                           "stalled": bool(stalled)}}
    except Exception:
        pass
    # AWG-каскад (v3, 08.10.2026): сегмент только при настроенном
    # каскаде — формат ключа зеркалит chimera-remote-status.py v3.
    try:
        _awg = _awg_local_status()
        if _awg:
            d["awg"] = _awg
    except Exception:
        pass
    return d


def _awg_hs_age(text):
    """Возраст handshake из вывода `awg show` (сек) или None.

    «latest handshake: 1 minute, 10 seconds ago» → 70.
    Зеркало chimera-remote-status.py v3 _hs_age / awg_cascade.
    """
    m = re.search(r"latest handshake:\\s*(.+?)\\s+ago", text or "")
    if not m:
        return None
    total, found = 0, False
    for part in m.group(1).split(","):
        pm = re.match(r"(\\d+)\\s+(second|minute|hour|day|week)s?",
                      part.strip())
        if pm:
            found = True
            total += int(pm.group(1)) * {{
                "second": 1, "minute": 60, "hour": 3600,
                "day": 86400, "week": 604800}}[pm.group(2)]
    return total if found else None


def _awg_svc_active(unit):
    """systemctl is-active <unit> → bool (False при любой ошибке)."""
    try:
        r = subprocess.run(["systemctl", "is-active", unit],
                           capture_output=True, text=True, timeout=5)
        return (r.stdout or "").strip() == "active"
    except Exception:
        return False


def _awg_local_status():
    """Статус AWG-каскада ЭТОЙ ноды (dict) или None (каскада нет).

    Ключ awg — тот же формат, что отдаёт chimera-remote-status.py v3:
      entry → {{role, awg1, routing, hs, exits, active}} или
              {{..., lb, strategy, slots, alive}} в LB-режиме;
      exit  → {{role, awg0}}.
    Слоты awg1..awgN перебираются только до эффективного числа
    экзитов (LB-фильтр lb_exits), handshake — минимальный возраст.
    """
    try:
        awst = json.loads(Path(
            "/var/lib/xray-installer/awg_standalone_state.json").read_text())
    except Exception:
        return None
    arole = awst.get("cascade_role", "")
    if arole == "entry":
        all_exits = awst.get("cascade_exits") or []
        sel = awst.get("lb_exits") or None
        eff = [e for e in all_exits if (not sel or e.get("name") in sel)]
        n_eff = min(len(eff), 10)
        hs = None
        for i in range(1, n_eff + 1):
            try:
                r = subprocess.run(["awg", "show", "awg%d" % i],
                                   capture_output=True, text=True, timeout=5)
                if r.returncode == 0:
                    age = _awg_hs_age(r.stdout or "")
                    if age is not None and (hs is None or age < hs):
                        hs = age
            except Exception:
                pass
        awg = {{"role": "entry",
               "awg1": _awg_svc_active("awg-quick@awg1"),
               "routing": _awg_svc_active("awg-cascade-routing"),
               "hs": hs, "exits": len(all_exits)}}
        if awst.get("lb_mode") and n_eff >= 2:
            alive = awst.get("lb", {{}}).get("alive") or []
            eff_names = {{e.get("name") for e in eff}}
            awg["lb"] = True
            awg["strategy"] = awst.get("lb_strategy", "")
            awg["slots"] = n_eff
            awg["alive"] = len([a for a in alive if a in eff_names])
        else:
            awg["active"] = awst.get("cascade_active_exit", "")
        return awg
    if arole == "exit":
        return {{"role": "exit",
                "awg0": _awg_svc_active("awg-quick@awg0")}}
    return None

def _remote_status_dict(peer):
    """Получает статус с удалённого сервера через SSH.

    peer = dict с ключами host, user, port, name, sudo (bool).
    Удалённый сервер должен иметь /usr/local/bin/chimera-remote-status.py
    (этот скрипт деплоится chimera-setup).

    Возвращает dict (при успехе) или dict с ключом 'error' (при ошибке).
    """
    host = peer.get("host", "")
    user = peer.get("user", "root")
    port = peer.get("port", 22)
    name = peer.get("name", host)
    use_sudo = peer.get("sudo", False)

    # SSH target (user@host or just host if root)
    ssh_target = f"{{user}}@{{host}}" if user != "root" else host

    # Build ssh argv list. We invoke /usr/local/bin/chimera-remote-status.py
    # on remote — no shell-interpolation issues, just one path argument.
    # If use_sudo (non-root SSH user with sudo NOPASSWD) — prefix with sudo -n.
    ssh_cmd = [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-p", str(port),
        ssh_target,
    ]
    if use_sudo:
        ssh_cmd.extend(["sudo", "-n", "/usr/local/bin/chimera-remote-status.py"])
    else:
        ssh_cmd.extend(["/usr/local/bin/chimera-remote-status.py"])

    try:
        r = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            # Self-heal (инцидент 15.12.2026): на peer нет
            # chimera-remote-status.py (никем не деплоился) — заливаем
            # через SSH и повторяем ОДИН раз; прочие ошибки — как раньше.
            if _is_missing_script_error(r.stderr, "chimera-remote-status.py"):
                if _deploy_script_to_peer(peer, "chimera-remote-status.py"):
                    r = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=20)
            if r.returncode != 0:
                return {{"error": f"exit={{r.returncode}}: {{r.stderr.strip()[:80]}}"}}
        out = r.stdout.strip()
        # Output is single JSON line (chimera-remote-status.py:print(json.dumps(...)))
        try:
            data = json.loads(out.split("\\n")[-1])
            data["name"] = name
            data["ip"] = host  # IP peer (peer["host"])
            data["local"] = False
            return data
        except Exception:
            # Fallback — maybe stderr warnings pollute stdout
            for line in out.split("\\n"):
                line = line.strip()
                if line.startswith("{{"):
                    try:
                        data = json.loads(line)
                        data["name"] = name
                        data["ip"] = host
                        data["local"] = False
                        return data
                    except Exception:
                        continue
            return {{"error": f"parse fail: {{out[:80]}}"}}
    except subprocess.TimeoutExpired:
        return {{"error": "timeout (>20s)"}}
    except Exception as e:
        return {{"error": str(e)[:80]}}



def get_status_text_all():
    """Агрегированный статус: локальный + все cascade_peers через SSH.

    Возвращает HTML-сообщение со списком всех серверов.

    Пиры опрашиваются ПАРАЛЛЕЛЬНО (ThreadPoolExecutor): последовательный
    SSH-опрос стоил до 20с на пир (медленные каскадные линги + таймауты
    недоступных) — сводка собиралась заметно дольше, чем юзер ждал ответ.
    ex.map сохраняет порядок строк = порядок CASCADE_PEERS.
    """
    ts = datetime.now().strftime("%d.%m.%Y %H:%M")
    lines = [f"📊 <b>Статус каскада ({{ts}})</b>\\n"]

    # Локальный статус (этот сервер)
    local = _local_status_dict()
    lines.append(_format_status_line(local, is_first=True))

    # Remote peers — параллельно (фолбэк на последовательный опрос при
    # любом сбое пула — сводка важнее скорости)
    if CASCADE_PEERS:
        try:
            with ThreadPoolExecutor(
                    max_workers=max(1, len(CASCADE_PEERS))) as ex:
                results = list(ex.map(_remote_status_dict, CASCADE_PEERS))
        except Exception:
            results = [_remote_status_dict(p) for p in CASCADE_PEERS]
        for peer, r in zip(CASCADE_PEERS, results):
            if "error" in r:
                # ошибка remote: показываем peer name + peer IP + причину
                peer_ip = peer.get("host", "?")
                lines.append(
                    f"\\n• <b>{{peer.get('name', peer_ip)}}</b> ({{peer_ip}}): ❌ {{r['error']}}")
            else:
                lines.append(_format_status_line(r, is_first=False))

    return "\\n".join(lines)

def _fmt_hs(sec):
    """Компактный возраст handshake: 70с / 5м / 3ч / 2д (None → —)."""
    if sec is None:
        return "—"
    if sec < 90:
        return f"{{sec}}с"
    if sec < 5400:
        return f"{{sec // 60}}м"
    if sec < 129600:
        return f"{{sec // 3600}}ч"
    return f"{{sec // 86400}}д"


def _format_status_line(d, is_first=False):
    """Форматирует dict статуса в HTML-строку.

    Формат:  • <name> — <ip>
                🟢 Xray=active | REALITY:443 | Режим B | 🛡 AWG: вход ✓ · LB smart 5/5 · hs 70с | 🧅 Mieru: 4/4 ✓ | Апт: up X days

    Сегменты 🛡 AWG / 🧅 Mieru — только если сервер отдал соответствующие
    поля (обратная совместимость со старыми remote-status без них).
    """
    if "error" in d:
        ip = d.get("ip", "")
        ip_part = f" — {{ip}}" if ip else ""
        return f"• <b>{{d.get('name', '?')}}</b> ({{d.get('host', '?')}}){{ip_part}}: ❌ {{d['error']}}"
    host = d.get("host", "?")
    # name: для local используем LOCAL_NAME (или host если пусто),
    # для remote — peer["name"] (или host если пусто)
    name = d.get("name") or host
    ip = d.get("ip", "")
    ip_part = f" — <code>{{ip}}</code>" if ip else ""
    # Дедуп hostname: имя пира из конфига часто уже содержит его в
    # скобках («Server 2 (entry-нода)») — не дублируем «(entry-нода)».
    host_part = "" if f"({{host}})" in name else f" ({{host}})"
    xray = d.get("xray", "?")
    xray_emoji = "🟢" if xray == "active" else "🔴" if xray in ("inactive", "failed") else "❓"
    proto = str(d.get("proto", "?")).upper()
    port = d.get("port", "?")
    mode = d.get("mode", "?")
    up = d.get("uptime", "")
    up_str = f" | Апт: {{up}}" if up else ""
    # AWG-каскад (v3): вход здоров = awg1 + routing + свежий handshake
    # (<= 180с); LB-режим — стратегия и живые слоты, иначе активный exit.
    aw = d.get("awg")
    awg_str = ""
    if isinstance(aw, dict):
        if aw.get("role") == "entry":
            hs = aw.get("hs")
            healthy = (aw.get("awg1") and aw.get("routing")
                       and hs is not None and hs <= 180)
            mark = "✓" if healthy else "✗"
            seg = f"вход {{mark}}"
            if aw.get("lb"):
                seg += (f" · LB {{aw.get('strategy') or 'on'}} "
                        f"{{aw.get('alive', '?')}}/{{aw.get('slots', '?')}}")
            elif aw.get("active"):
                seg += f" · актив {{aw['active']}}"
            seg += f" · hs {{_fmt_hs(hs)}}"
            awg_str = f" | 🛡 AWG: {{seg}}"
        elif aw.get("role") == "exit":
            mark = "✓" if aw.get("awg0") else "✗"
            awg_str = f" | 🛡 AWG: выход {{mark}}"
    # Mieru-каскад: сегмент только если сервер отдал mieru-поля
    # (старые chimera-remote-status.py без mieru — просто нет ключа).
    mi = d.get("mieru")
    mieru_str = ""
    if isinstance(mi, dict):
        ok, total = mi.get("ok", 0), mi.get("total", 0)
        mark = "✓" if (total > 0 and ok == total) else ("⚠️" if ok > 0 else "✗")
        mieru_str = f" | 🧅 Mieru: {{ok}}/{{total}} {{mark}}"
        if mi.get("mita") not in (None, "active"):
            mieru_str += " [mita ✗]"
        if mi.get("stalled"):
            mieru_str += " [tick ✗]"
    return (f"• <b>{{name}}</b>{{host_part}}{{ip_part}}\\n"
            f"   {{xray_emoji}} Xray={{xray}} | {{proto}}:{{port}} | Режим {{mode}}{{awg_str}}{{mieru_str}}{{up_str}}")


def get_users_text():
    """Список пользователей Xray (из config.json)."""
    cfg_paths = [
        Path("/usr/local/etc/xray/config.json"),
        Path("/etc/xray/config.json"),
    ]
    for p in cfg_paths:
        if p.exists():
            try:
                cfg = json.loads(p.read_text())
                users = []
                for ib in cfg.get("inbounds", []):
                    for client in ib.get("settings", {{}}).get("clients", []):
                        email = client.get("email", "—")
                        uid   = client.get("id", "")[:8] + "..."
                        users.append(f"  • {{email}}  <code>{{uid}}</code>")
                if users:
                    return "👥 <b>Пользователи:</b>\\n" + "\\n".join(users)
            except Exception:
                pass
    return "Список пользователей недоступен"

def handle_start(msg, args):
    uid  = msg["from"]["id"]
    uname = msg["from"].get("username", str(uid))
    cfg = _bot_load()

    # Invite-токен
    if args:
        token_val = args[0]
        invites = cfg.get("invite_tokens", {{}})
        if token_val in invites:
            allowed = cfg.get("allowed_users", [])
            if uid not in allowed:
                allowed.append(uid)
                cfg["allowed_users"] = allowed
            del invites[token_val]
            cfg["invite_tokens"] = invites
            _bot_save(cfg)
            send(uid, f"✅ Вы авторизованы! Используйте /config для получения ссылки.")
            _log(f"User @{{uname}} ({{uid}}) authorized via invite token")
            return

    if is_admin(uid):
        send(uid, (
            "👋 <b>VLESS Admin Bot</b>\\n\\n"
            "<b>Быстрый старт:</b>\\n"
            "/menu   — меню-клавиатура команд\\n"
            "/help   — расширенная справка по всем командам\\n"
            "/status — статус каскада со всех серверов\\n\\n"
            "<b>Самые популярные:</b>\\n"
            "/config        — ваша VLESS-ссылка\\n"
            "/users         — список пользователей\\n"
            "/ban &lt;ip&gt;      — забанить IP вручную\\n"
            "/restart &lt;svc&gt; — перезапуск сервиса\\n"
            "/logs [svc]    — последние строки лога\\n"
            "/cert          — статус сертификатов\\n\\n"
            f"Сервер: <code>{{LOCAL_NAME or 'primary'}}</code> ({{LOCAL_IP or '?'}})"
        ))
    elif is_allowed(uid):
        send(uid, "👋 Привет! Используйте /config для получения вашей ссылки.")
    else:
        send(uid, (
            "👋 Для доступа запросите у администратора invite-ссылку.\\n"
            f"Ваш ID: <code>{{uid}}</code>"
        ))

def handle_config(msg):
    uid = msg["from"]["id"]
    if not is_allowed(uid):
        send(uid, "⛔ Нет доступа. Запросите invite-ссылку у администратора.")
        return
    # Multi-node: если cascade_peers задан — показать конфиги со всех нод
    if CASCADE_PEERS:
        send(uid, get_config_all())
    else:
        link = get_vless_link()
        if not link:
            send(uid, "⚠️ Сервер ещё не настроен или конфиг недоступен.")
            return
        send(uid, (
            f"🔗 <b>Ваша VLESS-ссылка:</b>\\n\\n"
            f"<code>{{link}}</code>\\n\\n"
            f"Скопируйте и импортируйте в NekoBox / v2rayNG / Happ."
        ))
    _log(f"Config sent to user {{uid}}")


def get_config_all():
    """Агрегированные конфиги: локальный + все cascade_peers через SSH.

    Для каждого сервера показывает: hostname, IP, VLESS-ссылку, AWG endpoint,
    Mieru endpoint. Локальный — из state.json, remote — через
    chimera-remote-cmd.py config (SSH).
    """
    def _safe_html(s):
        return (str(s or "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    from concurrent.futures import ThreadPoolExecutor
    ts = datetime.now().strftime("%d.%m.%Y %H:%M")
    lines = [f"🔗 <b>Конфиги всех нод ({{ts}})</b>\\n"]

    # Локальная нода
    local_name = LOCAL_NAME or "primary"
    local_link = get_vless_link()
    lines.append(f"📡 <b>{{local_name}}</b>")
    if local_link:
        lines.append(f"   VLESS: <code>{{_safe_html(local_link)}}</code>")
    else:
        lines.append("   VLESS: ⚠️ недоступен")
    # Локальный AWG
    try:
        import subprocess as _sp
        r = _sp.run(["awg", "show", "awg0", "public-key"],
                    capture_output=True, text=True, timeout=5)
        if r.returncode == 0 and r.stdout.strip():
            awg_pub = r.stdout.strip()
            awg_conf = Path("/etc/amnezia/amneziawg/awg0.conf")
            awg_port = ""
            if awg_conf.exists():
                for ln in awg_conf.read_text().splitlines():
                    if ln.startswith("ListenPort"):
                        awg_port = ln.split("=")[1].strip()
            local_ip = LOCAL_IP or ""
            lines.append(f"   AWG: <code>{{_safe_html(awg_pub)}} @ {{_safe_html(local_ip)}}:{{_safe_html(awg_port)}}</code>")
    except Exception:
        pass
    lines.append("")

    # Remote peers — параллельно
    if CASCADE_PEERS:
        try:
            with ThreadPoolExecutor(max_workers=4) as ex:
                results = list(ex.map(_fetch_remote_config, CASCADE_PEERS))
        except Exception:
            results = [_fetch_remote_config(p) for p in CASCADE_PEERS]
        for peer, result in zip(CASCADE_PEERS, results):
            peer_name = peer.get("name", peer.get("host", "?"))
            if "error" in result:
                lines.append(f"📡 <b>{{_safe_html(peer_name)}}</b>")
                lines.append(f"   ❌ {{_safe_html(result['error'])}}")
                lines.append("")
                continue
            lines.append(f"📡 <b>{{_safe_html(peer_name)}}</b>")
            vless = result.get("vless", "")
            if vless:
                lines.append(f"   VLESS: <code>{{_safe_html(vless)}}</code>")
            else:
                lines.append("   VLESS: ⚠️ недоступен")
            awg = result.get("awg", {{}})
            if awg.get("public_key") and awg.get("port"):
                peer_ip = result.get("ip", peer.get("host", ""))
                lines.append(f"   AWG: <code>{{_safe_html(awg['public_key'])}} @ {{_safe_html(peer_ip)}}:{{_safe_html(awg['port'])}}</code>")
            mieru = result.get("mieru", {{}})
            if mieru.get("username"):
                peer_ip = result.get("ip", peer.get("host", ""))
                lines.append(f"   Mieru: <code>{{_safe_html(mieru['username'])}}:{{_safe_html(mieru['password'])}} @ {{_safe_html(peer_ip)}}:{{_safe_html(str(mieru.get('port_start','')))}}-{{_safe_html(str(mieru.get('port_end','')))}}</code>")
            lines.append("")
    return "\\n".join(lines)


def _fetch_remote_config(peer):
    """Получает конфиг с удалённого сервера через SSH (chimera-remote-cmd.py config).

    Возвращает dict (при успехе) или dict с ключом 'error' (при ошибке).
    """
    host = peer.get("host", "")
    user = peer.get("user", "root")
    port = peer.get("port", 22)
    name = peer.get("name", host)
    use_sudo = peer.get("sudo", False)
    ssh_target = f"{{user}}@{{host}}" if user != "root" else host

    ssh_cmd = [
        "ssh", "-o", "StrictHostKeyChecking=no",
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
        "-p", str(port), ssh_target,
    ]
    if use_sudo:
        ssh_cmd.extend(["sudo", "-n", "/usr/local/bin/chimera-remote-cmd.py", "config"])
    else:
        ssh_cmd.extend(["/usr/local/bin/chimera-remote-cmd.py", "config"])

    try:
        r = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            # Self-heal (инцидент 15.12.2026): на peer нет
            # chimera-remote-cmd.py — деплой через SSH + один повтор.
            if _is_missing_script_error(r.stderr, "chimera-remote-cmd.py"):
                if _deploy_script_to_peer(peer, "chimera-remote-cmd.py"):
                    r = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=20)
            if r.returncode != 0:
                return {{"error": f"SSH exit={{r.returncode}}: {{r.stderr.strip()[:80]}}"}}
        out = r.stdout.strip()
        # Output is JSON: wrapper with ok+output keys
        try:
            wrapper = json.loads(out.split("\\n")[-1])
            if wrapper.get("ok"):
                inner = json.loads(wrapper["output"])
                return inner
            else:
                return {{"error": wrapper.get("output", "unknown error")[:80]}}
        except Exception:
            return {{"error": f"parse fail: {{out[:80]}}"}}
    except subprocess.TimeoutExpired:
        return {{"error": "timeout (>20s)"}}
    except Exception as e:
        return {{"error": str(e)[:80]}}

def handle_status(msg):
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    # FIX: если cascade_peers задан — /status возвращает агрегированную сводку
    # со всех серверов (через SSH). Иначе — старый локальный /status.
    if CASCADE_PEERS:
        send(uid, get_status_text_all())
    else:
        send(uid, get_status_text())

def handle_status_local(msg):
    """Локальный статус текущего сервера — без агрегации."""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    send(uid, get_status_text())

# ══════════════════════════════════════════════════════════════════════════════
#  НОВЫЕ ADMIN-КОМАНДЫ (v6+):
#    /restart /reload_nginx /logs /health
#    /ban /unban /banlist /whitelist /wl_add /wl_del
#    /geo /geo_toggle /f2b_status
#    /traffic /traffic_top /user /reset_user /users_active
#    /nodes /probe /cert /version /menu
# ══════════════════════════════════════════════════════════════════════════════

# Список сервисов, которые можно перезапускать через /restart
# (whitelist — безопасные. Никаких shutdown/reboot/systemctl poweroff).
ALLOWED_RESTART_SERVICES = {{
    "xray":         ("systemctl", "restart", "xray"),
    "nginx":        ("systemctl", "restart", "nginx"),
    "dnscrypt":     ("systemctl", "restart", "dnscrypt-proxy"),
    "agh":          ("systemctl", "restart", "AdGuardHome"),
    "adguardhome":  ("systemctl", "restart", "AdGuardHome"),
    "fail2ban":     ("systemctl", "restart", "fail2ban"),
    "warp":         ("systemctl", "restart", "wg-quick@wg-warp"),
}}

LOG_PATHS = {{
    "xray":     "/var/log/xray/error.log",
    "xray_acc": "/var/log/xray/access.log",
    "nginx":    "/var/log/nginx/error.log",
    "nginx_acc":"/var/log/nginx/access.log",
    "chimera":  "/var/log/chimera.log",
    "fail2ban": "/var/log/fail2ban.log",
    "dnscrypt": "/var/log/dnscrypt-proxy.log",
    "system":   "/var/log/syslog",
}}

def _validate_ip(ip_str):
    """Валидация IP / CIDR / wildcard-маски (176.9.*.*). True/False."""
    return _normalize_ip_input(ip_str) is not None

def _normalize_ip_input(ip_str):
    """IP / CIDR / маска → канонический токен для chimera-remote-cmd.py.

    Маска с хвостовыми звёздочками (176.9.*.* → 176.9.0.0/16,
    152.65.*.* → 152.65.0.0/16, 176.* → 176.0.0.0/8) приводится к CIDR —
    ipset hash:net / iptables -s понимают только CIDR. Примеры в коде —
    не догма: значения октетов любые (0-255).
    Запрещено: *.*.*.*, звёздочки в середине (176.*.9.1), IPv6-маски.
    SYNC: chimera/modules/ip_mask.py (канонические правила) +
          scripts/chimera-remote-cmd.py (двойник).
    Возвращает None при невалидном вводе."""
    import ipaddress
    if not ip_str or not isinstance(ip_str, str):
        return None
    v = ip_str.strip()
    if not v:
        return None
    if "*" in v:
        if ":" in v or "/" in v:
            return None
        parts = v.split(".")
        if len(parts) > 4:
            return None
        parts = parts + ["*"] * (4 - len(parts))
        base = []
        for p in parts:
            if p == "*":
                break
            if not p.isdigit() or int(p) > 255:
                return None
            base.append(int(p))
        if not base or len(base) >= 4:
            return None
        if any(p != "*" for p in parts[len(base):]):
            return None
        return (".".join(str(x) for x in base) +
                ".0" * (4 - len(base)) + "/" + str(8 * len(base)))
    try:
        if "/" in v:
            return str(ipaddress.ip_network(v, strict=False))
        return str(ipaddress.ip_address(v))
    except ValueError:
        return None

# ══════════════════════════════════════════════════════════════════════════════
#  CASCADE EXEC HELPERS — для каскадного выполнения команд на peer'ах
#  через SSH + chimera-remote-cmd.py
# ══════════════════════════════════════════════════════════════════════════════

# Whitelist команд которые можно выполнять каскадно (через chimera-remote-cmd.py)
# На peer'ах — единственный executor. Локально (на primary) — handle_* функции
# с той же логикой, для скорости (без subprocess overhead).
CASCADE_REMOTE_COMMANDS = {{
    "ban", "unban", "banlist", "whitelist", "wl_add", "wl_del",
    "geo", "f2b", "restart", "reload_nginx", "logs",
    "users", "users_active", "user", "traffic", "status", "version",
}}

def _parse_server_arg(args):
    """Парсит опциональный последний аргумент [server].

    Возвращает (args_without_server, server_target) где:
    - server_target: None/'local' (primary), '1'/'2'/'3' (peer), 'all' (cascade)
    - args_without_server: список аргументов без последнего server-маркера

    Примеры:
        ['1.2.3.4']             → (['1.2.3.4'], None)
        ['1.2.3.4', 'all']      → (['1.2.3.4'], 'all')
        ['1.2.3.4', '2']        → (['1.2.3.4'], '2')
        ['xray']                → (['xray'], None)
        ['xray', '3']           → (['xray'], '3')
        ['nginx', '50', 'all']  → (['nginx', '50'], 'all')
    """
    if not args:
        return args, None
    last = args[-1].lower()
    if last in ("all", "1", "2", "3", "local"):
        return args[:-1], last
    return args, None


def _exec_remote_via_ssh(peer, command, *cmd_args):
    """Выполняет chimera-remote-cmd.py на peer через SSH.

    peer: dict с host/user/port/sudo (CASCADE_PEERS)
    command: имя команды ('ban', 'unban', 'restart', etc.)
    cmd_args: tuple аргументов команды

    Возвращает: dict {{"ok": bool, "output": str}} (формат chimera-remote-cmd.py)
    или {{"ok": False, "output": "<error>"}} при ошибке SSH.
    """
    host = peer.get("host", "")
    user = peer.get("user", "root")
    port = peer.get("port", 22)
    use_sudo = peer.get("sudo", False)
    ssh_target = f"{{user}}@{{host}}" if user != "root" else host

    # Build argv for chimera-remote-cmd.py on remote
    remote_argv = ["/usr/local/bin/chimera-remote-cmd.py", command] + [str(a) for a in cmd_args]

    # Build ssh command argv (no shell-interpolation)
    ssh_cmd = [
        "ssh",
        "-o", "StrictHostKeyChecking=no",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        "-p", str(port),
        ssh_target,
    ]
    if use_sudo:
        ssh_cmd.extend(["sudo", "-n"] + remote_argv)
    else:
        ssh_cmd.extend(remote_argv)

    try:
        r = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            # Self-heal (инцидент 15.12.2026): на peer нет
            # chimera-remote-cmd.py (никем не деплоился) — заливаем
            # через SSH и повторяем ОДИН раз.
            if _is_missing_script_error(r.stderr, "chimera-remote-cmd.py"):
                if _deploy_script_to_peer(peer, "chimera-remote-cmd.py"):
                    r = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=20)
            if r.returncode != 0:
                err = r.stderr.strip()[:200]
                if _is_missing_script_error(err, "chimera-remote-cmd.py"):
                    err = ("chimera-remote-cmd.py не установлен на peer "
                           f"({{host}}) и автодеплой по SSH не удался — "
                           "обновите Chimera на той ноде или скопируйте "
                           "scripts/chimera-remote-cmd.py → /usr/local/bin/")
                return {{"ok": False, "output": f"SSH exit={{r.returncode}}: {{err}}"}}
        out = r.stdout.strip()
        # Try to parse as JSON (chimera-remote-cmd.py returns single JSON line)
        try:
            return json.loads(out.split("\\n")[-1])
        except Exception:
            return {{"ok": False, "output": f"parse fail: {{out[:200]}}"}}
    except subprocess.TimeoutExpired:
        return {{"ok": False, "output": "timeout (>20s)"}}
    except Exception as e:
        return {{"ok": False, "output": str(e)[:100]}}


def _exec_cascade(server_target, command, *cmd_args):
    """Выполняет command с cmd_args на указанном сервере (или на всех).

    server_target: None/'local'/'1' (primary), '2'/'3' (peer), 'all' (cascade)
    command: имя команды для chimera-remote-cmd.py
    cmd_args: tuple аргументов команды

    Возвращает: список tuples [(server_name, result_dict), ...]
    """
    results = []

    # Primary (local execution через chimera-remote-cmd.py на primary)
    if server_target in (None, "local", "1", "all"):
        primary_name = LOCAL_NAME or "primary"
        # Self-heal (инцидент 15.12.2026): скрипт не задеплоен —
        # восстановить из дерева установки; не вышло — внятный вердикт
        # вместо сырого «[Errno 2] No such file or directory».
        if not _ensure_local_script("chimera-remote-cmd.py"):
            result = {{"ok": False, "output": _REMOTE_CMD_MISSING_HINT}}
        else:
            try:
                local_argv = [str(REMOTE_CMD), command] + [str(a) for a in cmd_args]
                r = subprocess.run(local_argv, capture_output=True, text=True, timeout=30)
                if r.returncode == 0:
                    try:
                        result = json.loads(r.stdout.strip().split("\\n")[-1])
                    except Exception:
                        result = {{"ok": False, "output": f"parse fail: {{r.stdout.strip()[:200]}}"}}
                else:
                    result = {{"ok": False, "output": f"local exit={{r.returncode}}: {{r.stderr.strip()[:200]}}"}}
            except Exception as e:
                result = {{"ok": False, "output": str(e)[:100]}}
        results.append((primary_name, result))
        if server_target in (None, "local", "1"):
            return results  # only primary

    # Remote peers
    if server_target == "all":
        for peer in CASCADE_PEERS:
            peer_name = peer.get("name", peer.get("host", "?"))
            result = _exec_remote_via_ssh(peer, command, *cmd_args)
            results.append((peer_name, result))
    elif server_target in ("2", "3"):
        # Нумерация peers в CASCADE_PEERS: '2' = peer[0], '3' = peer[1]
        peer_idx = int(server_target) - 2
        if peer_idx < 0 or peer_idx >= len(CASCADE_PEERS):
            return [(f"server{{server_target}}", {{"ok": False, "output": f"no peer with number {{server_target}}"}})]
        peer = CASCADE_PEERS[peer_idx]
        peer_name = peer.get("name", peer.get("host", "?"))
        result = _exec_remote_via_ssh(peer, command, *cmd_args)
        results.append((peer_name, result))

    return results


def _format_cascade_results(results, command_intro=""):
    """Форматирует список [(server_name, result_dict), ...] в HTML-сообщение."""
    lines = []
    if command_intro:
        lines.append(command_intro)
        lines.append("")
    for server_name, result in results:
        ok = result.get("ok", False)
        output = result.get("output", "(no output)")
        # Truncate output to keep message within Telegram 4096 limit
        if len(output) > 1000:
            output = "..." + output[-1000:]
        emoji = "✅" if ok else "❌"
        lines.append(f"{{emoji}} <b>{{server_name}}</b>")
        # Output may be multiline — wrap each line with indent
        for out_line in output.split("\\n"):
            lines.append(f"   <code>{{out_line}}</code>")
        lines.append("")
    return "\\n".join(lines)



def handle_ban(msg, args):
    """Ручной бан IP в xray_manual_ban ipset. /ban <ip> [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    # Парсим [server] из args
    args_no_server, server_target = _parse_server_arg(args)
    if not args_no_server or not _validate_ip(args_no_server[0]):
        send(uid, "Использование: <code>/ban &lt;ip|cidr|маска&gt; [1|2|3|all|local]</code>\\n"
                  "Например: <code>/ban 1.2.3.4</code>, <code>/ban 10.0.0.0/24</code>, <code>/ban 176.9.*.*</code>")
        return
    ip = _normalize_ip_input(args_no_server[0])
    # Execute on target(s)
    results = _exec_cascade(server_target, "ban", ip)
    intro = f"🛡️ <b>Ban {{ip}}</b>" + (f" (cascade)" if server_target == "all" else
            (f" (server {{server_target}})" if server_target else ""))
    send(uid, _format_cascade_results(results, intro))
    # Audit log
    target_str = server_target or "local"
    _log(f"Ban {{ip}} on {{target_str}} by admin {{uid}}: result={{results[0][1].get('ok') if results else 'no_result'}}")


def handle_unban(msg, args):
    """Разбан IP. /unban <ip> [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args)
    if not args_no_server or not _validate_ip(args_no_server[0]):
        send(uid, "Использование: <code>/unban &lt;ip|cidr|маска&gt; [1|2|3|all|local]</code>")
        return
    ip = _normalize_ip_input(args_no_server[0])
    results = _exec_cascade(server_target, "unban", ip)
    intro = f"✅ <b>Unban {{ip}}</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))
    _log(f"Unban {{ip}} on {{server_target or 'local'}} by admin {{uid}}")


def handle_banlist(msg, args=None):
    """Список забаненных IP. /banlist [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args or [])
    results = _exec_cascade(server_target, "banlist")
    intro = "📋 <b>Ban list</b>" + (f" (cascade)" if server_target == "all" else
            (f" (server {{server_target}})" if server_target else " (primary)"))
    send(uid, _format_cascade_results(results, intro))


def handle_whitelist(msg, args=None):
    """Список whitelist IP. /whitelist [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args or [])
    results = _exec_cascade(server_target, "whitelist")
    intro = "📋 <b>Whitelist</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))


def handle_wl_add(msg, args):
    """Добавить IP в whitelist. /wl_add <ip> [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args)
    if not args_no_server or not _validate_ip(args_no_server[0]):
        send(uid, "Использование: <code>/wl_add &lt;ip|cidr|маска&gt; [1|2|3|all|local]</code>")
        return
    ip = _normalize_ip_input(args_no_server[0])
    results = _exec_cascade(server_target, "wl_add", ip)
    intro = f"✅ <b>WL add {{ip}}</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))
    _log(f"WL add {{ip}} on {{server_target or 'local'}} by admin {{uid}}")


def handle_wl_del(msg, args):
    """Удалить IP из whitelist. /wl_del <ip> [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args)
    if not args_no_server or not _validate_ip(args_no_server[0]):
        send(uid, "Использование: <code>/wl_del &lt;ip|cidr|маска&gt; [1|2|3|all|local]</code>")
        return
    ip = _normalize_ip_input(args_no_server[0])
    results = _exec_cascade(server_target, "wl_del", ip)
    intro = f"✅ <b>WL del {{ip}}</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))
    _log(f"WL del {{ip}} on {{server_target or 'local'}} by admin {{uid}}")


def handle_geo(msg, args=None):
    """Статус ingress GeoIP-блокировки. /geo [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args or [])
    results = _exec_cascade(server_target, "geo")
    intro = "🌍 <b>GeoIP</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))


def handle_geo_toggle(msg):
    """Вкл/выкл ingress GeoIP-блокировку (ОТКЛЮЧЕНО из TG)."""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    send(uid, "⚠️ Toggle ingress GeoIP — это потенциально опасная операция.\\n"
              "Используйте chimera TUI на сервере: Меню → Управление GeoIP → [3] Toggle.\\n"
              "Из Telegram эта команда отключена в целях безопасности.")
    _log(f"Geo toggle requested by admin {{uid}} — denied (use TUI)")


def handle_f2b(msg, args=None):
    """Статус fail2ban + список забаненных. /f2b [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args or [])
    results = _exec_cascade(server_target, "f2b")
    intro = "🛡️ <b>fail2ban</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))


def handle_traffic(msg, args):
    """Топ пользователей по трафику. /traffic [n] [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args)
    n = "10"
    if args_no_server and args_no_server[0].isdigit():
        n = str(min(int(args_no_server[0]), 50))
    results = _exec_cascade(server_target, "traffic", n)
    intro = f"📊 <b>Traffic top {{n}}</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))


def handle_traffic_top(msg):
    """Алиас к /traffic 20."""
    handle_traffic(msg, ["20"])


def handle_users(msg, args=None):
    """Список пользователей Xray. /users [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args or [])
    results = _exec_cascade(server_target, "users")
    intro = "👥 <b>Users</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))


def handle_users_active(msg, args=None):
    """Активные пользователи за последний час. /users_active [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args or [])
    results = _exec_cascade(server_target, "users_active")
    intro = "👥 <b>Active users</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))


def handle_user(msg, args):
    """Детальная инфа по пользователю. /user <email> [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args)
    if not args_no_server:
        send(uid, "Использование: <code>/user &lt;email&gt; [1|2|3|all|local]</code>")
        return
    email = args_no_server[0]
    results = _exec_cascade(server_target, "user", email)
    intro = f"👤 <b>{{email}}</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))


def handle_reset_user(msg, args):
    """Сброс трафик-счётчика (отключено из TG)."""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    if not args:
        send(uid, "Использование: <code>/reset_user &lt;email&gt;</code>")
        return
    email = args[0]
    send(uid, f"⚠️ Сброс трафика для <code>{{email}}</code> — требует chimera TUI.\\n"
              f"Из Telegram отключено в целях безопасности. Используйте: Меню → Управление пользователями → Сброс трафика.")
    _log(f"Reset user {{email}} requested by admin {{uid}} — denied (use TUI)")


def handle_restart(msg, args):
    """Перезапуск сервиса. /restart <service> [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args)
    if not args_no_server:
        send(uid, "Использование: <code>/restart &lt;service&gt; [1|2|3|all|local]</code>\\n"
                  f"Доступные: <code>{{', '.join(sorted(ALLOWED_RESTART_SERVICES.keys()))}}</code>")
        return
    svc = args_no_server[0].lower()
    if svc not in ALLOWED_RESTART_SERVICES:
        send(uid, f"❌ Неизвестный сервис: <code>{{svc}}</code>\\n"
                  f"Доступные: <code>{{', '.join(sorted(ALLOWED_RESTART_SERVICES.keys()))}}</code>")
        return
    results = _exec_cascade(server_target, "restart", svc)
    intro = f"🔄 <b>Restart {{svc}}</b>" + (f" (cascade)" if server_target == "all" else
            (f" (server {{server_target}})" if server_target else ""))
    send(uid, _format_cascade_results(results, intro))
    _log(f"Restart {{svc}} on {{server_target or 'local'}} by admin {{uid}}")


def handle_reload_nginx(msg, args=None):
    """Мягкий reload nginx. /reload_nginx [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args or [])
    results = _exec_cascade(server_target, "reload_nginx")
    intro = "🔄 <b>nginx reload</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))
    _log(f"Nginx reload on {{server_target or 'local'}} by admin {{uid}}")


def handle_logs(msg, args):
    """Последние строки лога. /logs [service] [n] [1|2|3|all|local]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    args_no_server, server_target = _parse_server_arg(args)
    service = args_no_server[0].lower() if args_no_server else "xray"
    n_lines = 20
    if len(args_no_server) > 1 and args_no_server[1].isdigit():
        n_lines = min(int(args_no_server[1]), 100)
    if service not in LOG_PATHS:
        send(uid, f"❌ Неизвестный лог: <code>{{service}}</code>\\n"
                  f"Доступные: <code>{{', '.join(sorted(LOG_PATHS.keys()))}}</code>")
        return
    results = _exec_cascade(server_target, "logs", service, n_lines)
    intro = f"📄 <b>Logs {{service}} {{n_lines}} lines</b>" + (f" (cascade)" if server_target == "all" else "")
    send(uid, _format_cascade_results(results, intro))


def handle_health(msg):
    """Запускает chimera diagnostics и возвращает summary (primary-only)."""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    send(uid, "⏳ Запускаю диагностику... (может занять до 30 сек)")
    try:
        r = subprocess.run(
            ["python3", "-c",
             "import sys; sys.path.insert(0, '/opt/chimera'); "
             "from chimera.modules.diagnostics import run_split_tunnel_diagnostics; "
             "import io, contextlib; "
             "buf = io.StringIO(); "
             "contextlib.redirect_stdout(buf).__enter__(); "
             "run_split_tunnel_diagnostics(); "
             "print(buf.getvalue()[-3000:])"],
            capture_output=True, text=True, timeout=60
        )
        if r.returncode == 0:
            content = r.stdout.strip() or "(diagnostics returned no output)"
            if len(content) > 3800:
                content = "..." + content[-3800:]
            send(uid, f"📋 <b>Chimera Diagnostics</b>\\n\\n<code>{{content}}</code>")
        else:
            send(uid, f"❌ Diagnostics error (exit={{r.returncode}}):\\n<code>{{r.stderr.strip()[:300]}}</code>")
    except subprocess.TimeoutExpired:
        send(uid, "⚠️ Диагностика превысила 60 сек — возможно зависла")
    except Exception as e:
        send(uid, f"❌ Ошибка: {{str(e)[:100]}}")

def _node_aliases():
    """Алиасы нод {{host:port → имя}} из конфига наблюдателя трафика."""
    try:
        return (json.loads(Path("/var/lib/xray-installer/exit_traffic_watcher.json").read_text()) or {{}}).get("aliases") or {{}}
    except Exception:
        return {{}}


def _node_cached_ip(host):
    """IPv4 домена из кэша node_identity (/var/lib/xray-installer/
    node_dns_cache.json — кэш ведёт node_identity в проде). Бот НЕ
    резолвит сам (без getent/DNS): нет записи в кэше — без IP."""
    try:
        ent = (json.loads(Path("/var/lib/xray-installer/node_dns_cache.json").read_text()) or {{}}).get(host) or {{}}
        return str(ent.get("ip") or "").strip()
    except Exception:
        return ""


def _node_label(host, port, aliases):
    """Человекочитаемая метка ноды «alias · домен [IP](:порт)» —
    канон node_identity.node_label (алиас из наблюдателя трафика,
    IP из DNS-кэша; дефолтный :443 не пишется)."""
    h = str(host or "?")
    al = str(aliases.get(f"{{h}}:{{port}}") or aliases.get(h) or "").strip()
    try:
        p = int(port or 0)
    except (TypeError, ValueError):
        p = 0
    base = h
    ip = _node_cached_ip(h)
    if ip and ip != h:
        base = f"{{base}} [{{ip}}]"
    if p and p != 443:
        base = f"{{base}}:{{p}}"
    if al and al.lower() != h.lower():
        return f"{{al}} · {{base}}"
    return base


def _tcp_ping_ms(host, port, timeout=3.0):
    """TCP-ping (время connect) до host:port — мс, None = недоступна.
    Ровно то, что видит клиент каскада при установке VLESS-соединения.
    _socket уже с IPv4-first обёрткой (инцидент 08.10.2026, каскад-2)."""
    try:
        t0 = time.monotonic()
        s = _socket.create_connection((host, int(port) or 443),
                                      timeout=timeout)
        s.close()
        return int((time.monotonic() - t0) * 1000)
    except Exception:
        return None


def _active_node_key(nodes):
    """host:port активной exit-ноды + её доля трафика (None, None —
    активная не определена).

    Кто реально несёт трафик сейчас — лидер по объёму из данных
    наблюдателей каскада (кейс 06.12.2026: корона из
    smart_balancer.active_node_idx показывала протухший октябрьский
    индекс — с переходом на нативный chain-balancer Xray SmartBalancer
    адрес не патчит и idx не обновляет; дайджест наблюдателя при этом
    честно показывает лидера по трафику). Приоритет:
    1) дельта счётчиков за окно наблюдателя переключений (те же
       данные, что в его строке «Активная нода: … NN%»);
    2) кумулятивные счётчики с рестарта xray;
    3) последняя нода с трафиком (last_traffic_ts наблюдателя);
    4) фолбэк smart_balancer.active_node_idx — только для режима,
       где ротацией владеет сам SmartBalancer."""
    key_of = {{}}
    for i, nd in enumerate(nodes or []):
        host = str((nd or {{}}).get("host") or "").strip()
        if not host:
            continue
        port = int((nd or {{}}).get("port") or 443)
        key_of[f"chain-exit-{{i + 1}}"] = f"{{host}}:{{port}}"

    def _lead(vol):
        if not vol:
            return None, None
        total = sum(vol.values())
        lead = max(vol, key=lambda k: vol[k])
        share = int(round(100.0 * vol[lead] / total)) if total else 0
        return lead, share

    def _vol(src):
        out = {{}}
        for tag, key in key_of.items():
            c = (src or {{}}).get(tag) or {{}}
            v = int(c.get("up") or 0) + int(c.get("down") or 0)
            if v > 0:
                out[key] = v
        return out

    try:
        tw = (json.loads(TW_F.read_text()) or {{}}).get("__state__") or {{}}
    except Exception:
        tw = {{}}
    try:
        ew = (json.loads(EW_F.read_text()) or {{}}).get("__state__") or {{}}
    except Exception:
        ew = {{}}

    # 1) Дельта за окно наблюдателя переключений: счётчики сейчас
    #    минус его копия с прошлого прогона (рестарт xray: cur < prev →
    #    дельта от cur — паттерн _tw_deltas наблюдателя трафика).
    delta = {{}}
    for tag, key in key_of.items():
        c = (tw.get("counters") or {{}}).get(tag) or {{}}
        p = (ew.get("tw_counters") or {{}}).get(tag) or {{}}
        up = int(c.get("up") or 0) - int(p.get("up") or 0)
        dn = int(c.get("down") or 0) - int(p.get("down") or 0)
        if up < 0:
            up = int(c.get("up") or 0)
        if dn < 0:
            dn = int(c.get("down") or 0)
        if up + dn > 0:
            delta[key] = up + dn
    lead, share = _lead(delta)
    if lead:
        return lead, share

    # 2) Кумулятивные счётчики с рестарта xray
    lead, share = _lead(_vol(tw.get("counters")))
    if lead:
        return lead, share

    # 3) Последняя нода с трафиком
    lt = tw.get("last_traffic_ts") or {{}}
    best_key, best_ts = None, 0.0
    for tag, ts in lt.items():
        if tag not in key_of:
            continue
        try:
            t = float(ts or 0)
        except (TypeError, ValueError):
            continue
        if t > best_ts:
            best_key, best_ts = key_of[tag], t
    if best_key:
        return best_key, None

    # 4) Фолбэк SmartBalancer (режим patch-ротации)
    try:
        d = json.loads(SB_F.read_text())
        if d.get("enabled"):
            idx = d.get("active_node_idx")
            if (isinstance(idx, int) and not isinstance(idx, bool)
                    and 0 <= idx < len(nodes or [])):
                nd = (nodes or [])[idx]
                host = str(nd.get("host") or "").strip()
                if host:
                    return f"{{host}}:{{int(nd.get('port') or 443)}}", None
    except Exception:
        pass
    return None, None


def handle_nodes(msg):
    """Статус-борд exit-нод: ✅ up / 🚫 down, TCP-ping мс, 👑 активная.
    /nodes и кнопка «🔗 Ноды» из /menu (фичареквест 05.12.2026)."""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    st = _state()
    nodes = st.get("chain_nodes", [])
    if not nodes and st.get("chain_exit_host"):
        nodes = [{{"host": st["chain_exit_host"], "port": st.get("chain_exit_port", 443),
                "sni": st.get("chain_exit_sni", "")}}]
    if not nodes:
        send(uid, "❌ Exit-ноды не настроены (не Режим B?)")
        return
    aliases = _node_aliases()
    active_key, active_share = _active_node_key(nodes)
    # Параллельный замер: 5 нод × 3с таймаута последовательно = до 15с
    # ожидания борда; пул держит всё в ~3с.
    try:
        with ThreadPoolExecutor(max_workers=max(1, len(nodes))) as ex:
            pings = list(ex.map(
                lambda nd: _tcp_ping_ms(nd.get("host", "?"),
                                        nd.get("port", 443) or 443),
                nodes))
    except Exception:
        pings = [None] * len(nodes)
    text_lines = [f"🔗 <b>Exit-ноды каскада</b> ({{len(nodes)}} шт)",
                  "<i>✅ up · 🚫 down · 👑 активная</i>\\n"]
    for i, nd in enumerate(nodes, 1):
        host = nd.get("host", "?")
        port = nd.get("port", 443)
        sni = nd.get("sni", "")
        # Метка «alias · домен [IP](:порт)» — канон node_identity
        label = _node_label(host, port, aliases)
        ms = pings[i - 1] if i <= len(pings) else None
        # 👑 — кто реально несёт трафик (по данным наблюдателей каскада)
        is_active = bool(active_key) and (
            f"{{host}}:{{port}}" == active_key
            or host == active_key.split(":", 1)[0])
        crown = "👑 " if is_active else ""
        act = (f" · активная ({{active_share}}%)"
               if is_active and active_share else "")
        if ms is not None:
            line = f"{{crown}}<b>Нода #{{i}}</b>: ✅ {{label}} — up · {{ms}} мс{{act}}"
        else:
            line = f"{{crown}}<b>Нода #{{i}}</b>: 🚫 {{label}} — down{{act}}"
        sni_line = f"\\n  SNI: <code>{{sni}}</code>" if sni and sni != host else ""
        text_lines.append(line + sni_line)
    if not active_key:
        text_lines.append("\\n<i>Активная нода не определена — нет данных "
                          "наблюдателей трафика за окно (👑 не показана)</i>")
    send(uid, "\\n".join(text_lines))


def handle_probe(msg, args):
    """TCP-ping до произвольного IP/port. /probe <ip> [port]"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    if not args:
        send(uid, "Использование: <code>/probe &lt;ip/host&gt; [port]</code>\\nНапример: <code>/probe 8.8.8.8 443</code>")
        return
    host = args[0]
    port = args[1] if len(args) > 1 and args[1].isdigit() else "443"
    try:
        r = subprocess.run(["timeout", "5", "bash", "-c",
                            f"echo > /dev/tcp/{{host}}/{{port}}"],
                           capture_output=True, text=True, timeout=6)
        if r.returncode == 0:
            send(uid, f"🟢 <code>{{host}}:{{port}}</code> — TCP достижим (5s timeout)")
        else:
            send(uid, f"🔴 <code>{{host}}:{{port}}</code> — недостижим (timeout или отказ)")
    except Exception as e:
        send(uid, f"❌ {{str(e)[:80]}}")


def handle_cert(msg):
    """Статус TLS-сертификатов на всех 3 серверах. /cert"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    text_lines = ["🔒 <b>Сертификаты TLS</b>\\n"]
    # Local cert
    try:
        cert_path = next(Path("/etc/letsencrypt/live").glob("*/cert.pem"), None)
        if cert_path:
            r = subprocess.run(["openssl", "x509", "-enddate", "-noout", "-in", str(cert_path)],
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                exp_date = r.stdout.split("=")[-1].strip()
                r2 = subprocess.run(["bash", "-c",
                                     f"days=$((( $(date -d '{{exp_date}}' +%s) - $(date +%s) ) / 86400)); echo $days"],
                                    capture_output=True, text=True, timeout=10)
                days = r2.stdout.strip()
                emoji = "🟢" if int(days) > 30 else "🔴" if int(days) > 0 else "💀"
                text_lines.append(f"<b>Server 1 ({{LOCAL_NAME or 'local'}})</b>\\n  {{emoji}} истекает {{exp_date}} ({{days}} дн.)\\n")
        else:
            text_lines.append("<b>Server 1</b>\\n  ⚠️ сертификат не найден\\n")
    except Exception as e:
        text_lines.append(f"<b>Server 1</b>\\n  ❌ ошибка: {{str(e)[:60]}}\\n")
    # Remote certs via SSH
    for peer in CASCADE_PEERS:
        name = peer.get("name", peer.get("host", "?"))
        host = peer.get("host", "")
        use_sudo = peer.get("sudo", False)
        ssh_target = f"{{peer.get('user','root')}}@{{host}}" if peer.get("user","root") != "root" else host
        ssh_cmd = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes",
                   "-o", "ConnectTimeout=10", "-p", str(peer.get("port", 22)), ssh_target]
        cmd = "openssl x509 -enddate -noout -in $(ls /etc/letsencrypt/live/*/cert.pem 2>/dev/null | head -1) 2>/dev/null"
        if use_sudo:
            ssh_cmd.extend(["sudo", "-n", "bash", "-c", cmd])
        else:
            ssh_cmd.extend(["bash", "-c", cmd])
        try:
            r = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=15)
            if r.returncode == 0 and r.stdout.strip():
                exp_date = r.stdout.split("=")[-1].strip()
                r2 = subprocess.run(["bash", "-c",
                                     f"days=$((( $(date -d '{{exp_date}}' +%s) - $(date +%s) ) / 86400)); echo $days"],
                                    capture_output=True, text=True, timeout=10)
                days = r2.stdout.strip() or "?"
                try:
                    d_int = int(days)
                    emoji = "🟢" if d_int > 30 else "🔴" if d_int > 0 else "💀"
                except Exception:
                    emoji = "❓"
                text_lines.append(f"<b>{{name}}</b> ({{host}})\\n  {{emoji}} истекает {{exp_date}} ({{days}} дн.)\\n")
            else:
                text_lines.append(f"<b>{{name}}</b> ({{host}})\\n  ⚠️ не найден\\n")
        except Exception as e:
            text_lines.append(f"<b>{{name}}</b> ({{host}})\\n  ❌ ошибка: {{str(e)[:60]}}\\n")
    send(uid, "\\n".join(text_lines))


def handle_version(msg):
    """Версия chimera + последний коммит + uptime бота. /version"""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    try:
        r = subprocess.run(["git", "-C", "/opt/chimera", "log", "--oneline", "-1"],
                           capture_output=True, text=True, timeout=10)
        commit = r.stdout.strip() if r.returncode == 0 else "??"
    except Exception:
        commit = "??"
    try:
        host = subprocess.check_output(["hostname", "-s"], text=True).strip()
    except Exception:
        host = "?"
    send(uid, f"📋 <b>Chimera version</b>\\n\\n"
              f"Git commit: <code>{{commit}}</code>\\n"
              f"Host: <code>{{host}}</code>\\n"
              f"Local: <code>{{LOCAL_NAME}}</code> ({{LOCAL_IP}})\\n"
              f"Cascade peers: <code>{{len(CASCADE_PEERS)}}</code>")


def handle_menu(msg):
    """Inline-клавиатура с кнопками для всех admin-команд.
    Только клавиатура: статус-борд нод приходит по нажатию кнопки
    «🔗 Ноды» (репорт 06.12.2026: борд при /menu приходил дважды —
    сразу с меню И по кнопке; теперь /menu = только меню)."""
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    keyboard = {{
        "inline_keyboard": [
            [{{"text": "📊 Статус каскада", "callback_data": "/status"}}],
            [{{"text": "👥 Пользователи", "callback_data": "/users"}},
             {{"text": "🛡️ Бан-лист", "callback_data": "/banlist"}}],
            [{{"text": "🔒 Сертификаты", "callback_data": "/cert"}},
             {{"text": "📋 Версия", "callback_data": "/version"}}],
            [{{"text": "🌍 Geo-IP", "callback_data": "/geo"}},
             {{"text": "🛡️ fail2ban", "callback_data": "/f2b"}}],
            [{{"text": "🔗 Ноды", "callback_data": "/nodes"}},
             {{"text": "🚦 Трафик", "callback_data": "/traffic"}}],
            [{{"text": "🔄 Restart menu", "callback_data": "/restart"}}],
            [{{"text": "❓ Помощь", "callback_data": "/help"}}],
        ]
    }}
    api("sendMessage", chat_id=str(uid),
        text="🎛️ <b>Admin menu</b>\\n\\nВыберите команду:",
        parse_mode="HTML",
        reply_markup=json.dumps(keyboard))


def handle_invite(msg):
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    cfg = _bot_load()
    invites = cfg.get("invite_tokens", {{}})
    import secrets as _sec
    tok = _sec.token_urlsafe(12)
    invites[tok] = {{"created": datetime.now().isoformat(), "by": uid}}
    cfg["invite_tokens"] = invites
    _bot_save(cfg)
    bot_info = api("getMe")
    bot_username = bot_info.get("result", {{}}).get("username", "YOUR_BOT")
    invite_link = f"https://t.me/{{bot_username}}?start={{tok}}"
    send(uid, (
        f"🔑 <b>Invite-ссылка создана:</b>\\n\\n"
        f"<code>{{invite_link}}</code>\\n\\n"
        f"Одноразовая. Отправьте пользователю."
    ))
    _log(f"Invite token created by admin {{uid}}: {{tok}}")

def handle_broadcast(msg, args):
    uid = msg["from"]["id"]
    if not is_admin(uid):
        send(uid, "⛔ Только для администратора.")
        return
    if not args:
        send(uid, "Использование: /broadcast текст сообщения")
        return
    text = " ".join(args)
    cfg = _bot_load()
    allowed = cfg.get("allowed_users", [])
    ok = 0
    for u in allowed:
        try:
            send(u, f"📢 <b>Сообщение от администратора:</b>\\n\\n{{text}}")
            ok += 1
            time.sleep(0.05)
        except Exception:
            pass
    send(uid, f"✅ Разослано {{ok}} из {{len(allowed)}} пользователей.")
    _log(f"Broadcast by admin {{uid}}: {{text[:50]}}")

def handle_help(msg):
    uid = msg["from"]["id"]
    # Basic help for non-admin users
    base = (
        "📖 <b>Справка</b>\\n\\n"
        "/start  — начало работы\\n"
        "/config — получить VLESS-ссылку\\n"
        "/help   — эта справка\\n"
    )
    if not is_admin(uid):
        send(uid, base)
        return
    # Extended admin help — grouped by category
    text = (
        "📖 <b>Admin Help — справка</b>\\n\\n"
        "<b>📋 Базовые команды</b>\\n"
        "/start            — приветствие + список команд\\n"
        "/config           — VLESS+AWG+Mieru со ВСЕХ нод каскада\\n"
        "/help             — эта справка\\n"
        "/menu             — меню-клавиатура команд\\n"
        "\\n<b>📊 Статус и мониторинг</b>\\n"
        "/status           — агрегированный статус всех серверов каскада (через SSH)\\n"
        "/status_local     — статус только текущего сервера\\n"
        "/health           — запустить chimera diagnostics (11 проверок)\\n"
        "/version          — версия chimera + последний git commit\\n"
        "/cert             — статус TLS-сертификатов на всех серверах\\n"
        "\\n<b>👥 Пользователи</b>\\n"
        "/users [N]        — список пользователей Xray (N=1|2|3|all — на каком сервере)\\n"
        "/users_active [N] — активные за последний час\\n"
        "/user &lt;email&gt; [N]   — детальная инфа (UUID, TTL, лимит)\\n"
        "/reset_user &lt;email&gt; — сброс трафик-счётчика (требует TUI)\\n"
        "/traffic [n] [N]  — топ-N по подключениям (дефолт 10)\\n"
        "/traffic_top [N]  — алиас для /traffic 20\\n"
        "/invite           — создать одноразовую invite-ссылку\\n"
        "/broadcast &lt;текст&gt; — рассылка всем привязанным пользователям\\n"
        "\\n<b>🛡️ Бан-лист и whitelist</b>\\n"
        "/ban &lt;ip|маска&gt; [N] — бан IP/CIDR/маски 176.9.*.* (N=all → на всех)\\n"
        "/unban &lt;ip&gt; [N]  — разбан IP/CIDR/маски\\n"
        "/banlist [N]      — список забаненных IP\\n"
        "/whitelist [N]    — список whitelist IP (clients_wl)\\n"
        "/wl_add &lt;ip&gt; [N] — добавить IP/CIDR/маску в whitelist (защита от autoban)\\n"
        "/wl_del &lt;ip&gt; [N] — удалить IP из whitelist\\n"
        "\\n<b>🌍 GeoIP и fail2ban</b>\\n"
        "/geo [N]          — статус ingress GeoIP-блокировки\\n"
        "/geo_toggle       — переключить (отключено из TG — используйте TUI)\\n"
        "/f2b [N]          — статус fail2ban + список banned по jail'ам\\n"
        "\\n<b>🔗 Каскад и ноды</b>\\n"
        "/nodes            — статус-борд нод: ✅/🚫 · пинг мс · 👑 активная\\n"
        "/probe &lt;ip/host&gt; [port] — TCP-ping до произвольного адреса (дефолт 443)\\n"
        "\\n<b>🔄 Управление сервисами</b>\\n"
        "/restart &lt;service&gt; [N] — перезапуск (xray/nginx/dnscrypt/agh/fail2ban/warp)\\n"
        "/reload_nginx [N] — мягкий reload nginx без обрыва соединений\\n"
        "/logs [service] [n] [N] — последние N строк лога (дефолт xray, 20)\\n"
        "                     services: xray, xray_acc, nginx, nginx_acc, chimera, fail2ban, dnscrypt, system\\n"
        "\\n<b>🎯 Каскадное выполнение (опциональный последний аргумент N)</b>\\n"
        "  <code>N=1</code>     — только primary (по умолчанию)\\n"
        "  <code>N=2</code>     — server 2 (через SSH к cascade_peers[0])\\n"
        "  <code>N=3</code>     — server 3 (через SSH к cascade_peers[1])\\n"
        "  <code>N=all</code>   — на ВСЕХ серверах (cascade)\\n"
        "  <code>N=local</code> — то же что N=1\\n\\n"
        "  Примеры:\\n"
        "  <code>/ban 176.9.*.* all</code>  — бан подсети на всех 3 серверах\\n"
        "  <code>/restart xray 2</code>      — restart xray на server 2\\n"
        "  <code>/logs nginx 50 all</code>   — логи nginx со всех 3\\n"
        "  <code>/users 2</code>             — пользователи server 2\\n"
        "\\n<i>Команды выполняются на текущем (primary) сервере: {{LOCAL_NAME or 'localhost'}}</i>\\n"
        "<i>Если нужен статус с других серверов каскада — используйте /status</i>"
    )
    send(uid, text)

def process_update(update):
    msg = update.get("message") or update.get("edited_message")
    if not msg or "text" not in msg:
        # Check for callback_query (inline keyboard button press)
        cb = update.get("callback_query")
        if cb:
            handle_callback_query(cb)
        return
    text  = msg["text"].strip()
    parts = text.split()
    cmd   = parts[0].split("@")[0].lower() if parts else ""
    args  = parts[1:]
    # Existing commands
    if cmd == "/start":   handle_start(msg, args)
    elif cmd == "/config": handle_config(msg)
    elif cmd == "/status": handle_status(msg)
    elif cmd == "/status_local": handle_status_local(msg)
    elif cmd == "/users":  handle_users(msg)
    elif cmd == "/invite": handle_invite(msg)
    elif cmd == "/broadcast": handle_broadcast(msg, args)
    elif cmd == "/help":   handle_help(msg)
    # New: server management
    elif cmd == "/restart":      handle_restart(msg, args)
    elif cmd == "/reload_nginx": handle_reload_nginx(msg)
    elif cmd == "/logs":        handle_logs(msg, args)
    elif cmd == "/health":       handle_health(msg)
    # New: ban/whitelist
    elif cmd == "/ban":          handle_ban(msg, args)
    elif cmd == "/unban":        handle_unban(msg, args)
    elif cmd == "/banlist":      handle_banlist(msg)
    elif cmd == "/whitelist":    handle_whitelist(msg)
    elif cmd == "/wl_add":       handle_wl_add(msg, args)
    elif cmd == "/wl_del":       handle_wl_del(msg, args)
    # New: geo/f2b
    elif cmd == "/geo":          handle_geo(msg)
    elif cmd == "/geo_toggle":   handle_geo_toggle(msg)
    elif cmd == "/f2b":          handle_f2b(msg)
    elif cmd == "/f2b_status":   handle_f2b(msg)
    # New: traffic/users
    elif cmd == "/traffic":      handle_traffic(msg, args)
    elif cmd == "/traffic_top":  handle_traffic_top(msg)
    elif cmd == "/user":         handle_user(msg, args)
    elif cmd == "/reset_user":   handle_reset_user(msg, args)
    elif cmd == "/users_active": handle_users_active(msg)
    # New: cascade/nodes
    elif cmd == "/nodes":        handle_nodes(msg)
    elif cmd == "/probe":        handle_probe(msg, args)
    elif cmd == "/cert":         handle_cert(msg)
    elif cmd == "/version":      handle_version(msg)
    # New: convenience
    elif cmd == "/menu":         handle_menu(msg)

def handle_callback_query(cb):
    """Обрабатывает нажатия inline-кнопок (из /menu).

    Callback data — это имя команды (например "/status"). Нажатие кнопки
    эмулирует выполнение этой команды от имени пользователя.
    """
    cb_data = cb.get("data", "")
    cb_id   = cb.get("id", "")
    cb_from = cb.get("from", {{}})
    # Construct a fake msg with from.id = cb.from.id, so handlers see admin id
    fake_msg = {{
        "from": cb_from,
        "text": cb_data,
    }}
    # Answer the callback (removes the loading spinner)
    api("answerCallbackQuery", callback_query_id=cb_id)
    # Re-dispatch through process_update with a fake message
    # Strip leading "/" from callback_data and re-add to match the cmd format
    parts = cb_data.split()
    cmd = parts[0].split("@")[0].lower() if parts else ""
    args = parts[1:]
    if cmd == "/start":   handle_start(fake_msg, args)
    elif cmd == "/config": handle_config(fake_msg)
    elif cmd == "/status": handle_status(fake_msg)
    elif cmd == "/status_local": handle_status_local(fake_msg)
    elif cmd == "/users":  handle_users(fake_msg)
    elif cmd == "/invite": handle_invite(fake_msg)
    elif cmd == "/broadcast": handle_broadcast(fake_msg, args)
    elif cmd == "/help":   handle_help(fake_msg)
    elif cmd == "/restart":      handle_restart(fake_msg, args)
    elif cmd == "/reload_nginx": handle_reload_nginx(fake_msg)
    elif cmd == "/logs":        handle_logs(fake_msg, args)
    elif cmd == "/health":       handle_health(fake_msg)
    elif cmd == "/ban":          handle_ban(fake_msg, args)
    elif cmd == "/unban":        handle_unban(fake_msg, args)
    elif cmd == "/banlist":      handle_banlist(fake_msg)
    elif cmd == "/whitelist":    handle_whitelist(fake_msg)
    elif cmd == "/wl_add":       handle_wl_add(fake_msg, args)
    elif cmd == "/wl_del":       handle_wl_del(fake_msg, args)
    elif cmd == "/geo":          handle_geo(fake_msg)
    elif cmd == "/geo_toggle":   handle_geo_toggle(fake_msg)
    elif cmd == "/f2b":          handle_f2b(fake_msg)
    elif cmd == "/f2b_status":   handle_f2b(fake_msg)
    elif cmd == "/traffic":      handle_traffic(fake_msg, args)
    elif cmd == "/traffic_top":  handle_traffic_top(fake_msg)
    elif cmd == "/user":         handle_user(fake_msg, args)
    elif cmd == "/reset_user":   handle_reset_user(fake_msg, args)
    elif cmd == "/users_active": handle_users_active(fake_msg)
    elif cmd == "/nodes":        handle_nodes(fake_msg)
    elif cmd == "/probe":        handle_probe(fake_msg, args)
    elif cmd == "/cert":         handle_cert(fake_msg)
    elif cmd == "/version":      handle_version(fake_msg)
    elif cmd == "/menu":         handle_menu(fake_msg)

def main():
    global OFFSET
    _log("Bot started")
    fail_count = 0
    while True:
        try:
            r = api("getUpdates", offset=OFFSET, timeout=25, limit=10)
            # api() гасит исключения сама и при ошибке возвращает {{}} —
            # поэтому проверяем результат явно, а не полагаемся на except
            # ниже (иначе при недоступности сети, например блокировке
            # Telegram на РФ-адресе entry-ноды или упавшем WARP/AWG
            # туннеле, цикл крутится без задержки и заливает лог тысячами
            # одинаковых строк в минуту).
            if not r:
                fail_count += 1
                if fail_count in (1, 10) or fail_count % 60 == 0:
                    _log(f"Poll: нет ответа от API ({{fail_count}} попыток подряд)")
                time.sleep(5)
                continue
            fail_count = 0
            for upd in r.get("result", []):
                OFFSET = upd["update_id"] + 1
                try:
                    process_update(upd)
                except Exception as e:
                    _log(f"Update error: {{e}}")
        except Exception as e:
            _log(f"Poll error: {{e}}")
            time.sleep(5)

if __name__ == "__main__":
    main()
'''

    # Применяем патч fingerprint-команд (/fp, /setfp)
    try:
        from chimera.modules.user_fp_manager import patch_tg_bot_script
        return patch_tg_bot_script(script)
    except Exception:
        return script


def _install_bot_service(bot_cfg: dict) -> bool:
    """Устанавливает systemd-сервис для бота."""
    notif_cfg = tg_load()
    script_content = _generate_bot_script(bot_cfg, notif_cfg)

    _BOT_SCRIPT.write_text(script_content)
    _BOT_SCRIPT.chmod(0o700)

    # Авто-деплой helper-скриптов каскада (инцидент 15.12.2026): без
    # них все каскадные команды бота отвечали Errno 2. Деплой не должен
    # ронять установку бота — ошибки глотаются внутри и логируются.
    try:
        _deploy_helper_scripts()
    except Exception as e:  # noqa: BLE001
        _log("WARN", f"helper-деплой при установке бота: {e}")

    svc = (
        "[Unit]\n"
        "Description=VLESS Telegram Config Bot\n"
        "After=network.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        "ExecStart=/usr/bin/python3 /usr/local/bin/xray-tg-bot.py\n"
        "Restart=always\n"
        "RestartSec=10\n"
        "StandardOutput=journal\n"
        "StandardError=journal\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    _BOT_SVC.write_text(svc)
    _run(["systemctl", "daemon-reload"], quiet=True)
    _run(["systemctl", "enable", "xray-tg-bot"], quiet=True)
    r = _run(["systemctl", "restart", "xray-tg-bot"])
    time.sleep(2)
    return _bot_running()


def _stop_bot_service() -> None:
    _run(["systemctl", "stop", "xray-tg-bot"], quiet=True)
    _run(["systemctl", "disable", "xray-tg-bot"], quiet=True)
    _BOT_SCRIPT.unlink(missing_ok=True)
    _BOT_SVC.unlink(missing_ok=True)
    _run(["systemctl", "daemon-reload"], quiet=True)


def _regenerate_bot() -> bool:
    """Перегенерирует скрипт бота (после смены токена/пользователей)."""
    bot_cfg  = _bot_load()
    notif_cfg = tg_load()
    if not (bot_cfg.get("token") or notif_cfg.get("token")):
        return False
    script_content = _generate_bot_script(bot_cfg, notif_cfg)
    _BOT_SCRIPT.write_text(script_content)
    _BOT_SCRIPT.chmod(0o700)
    # Self-heal helper'ов каскада — вместе с каждой перегенерацией
    # (инцидент 15.12.2026; идемпотентно — "kept" при свежих копиях).
    try:
        _deploy_helper_scripts()
    except Exception as e:  # noqa: BLE001
        _log("WARN", f"helper-деплой при перегенерации бота: {e}")
    if _bot_running():
        _run(["systemctl", "restart", "xray-tg-bot"], quiet=True)
        time.sleep(1)
    return True

# ══════════════════════════════════════════════════════════════════════════════
#  МЕНЮ: Уведомления (оригинальная функциональность, без изменений интерфейса)
# ══════════════════════════════════════════════════════════════════════════════

def do_manage_telegram() -> None:
    """Меню настройки Telegram-уведомлений. Совместим с _core.py."""
    while True:
        os.system("clear")
        cfg = tg_load()
        token   = cfg.get("token", "")
        chat_id = cfg.get("chat_id", "")
        events  = cfg.get("events", {})
        configured = bool(token and chat_id)

        # event_labels определён здесь — доступен во всех ветках ch
        event_labels = {
            "xray_down":    "Xray упал / не отвечает",
            "xray_up":      "Xray восстановился",
            "cert_expire":  "Сертификат истекает (< 30 дней)",
            "traffic_limit":"Трафик пользователя превысил лимит",
            "health_report":"Ежедневный health-отчёт (08:00)",
            "node_down":    "Exit-нода недоступна",
            "port_blocked": "Порт недоступен (ТСПУ/firewall/knocking)",
            "autoban":      "AutoBan — IP забанен автоматически",
            # кейс 27.12.2026: события fail2ban-банов не существовало —
            # отправка через action chimera-telegram (меню [5]→[9])
            "fail2ban_ban": "Fail2Ban: IP забанен (jail)",
            # mieru-каскад (mieru_cascade_monitor.py; добавляются в
            # telegram.json при первом toggle, отсутствующий = ВКЛ)
            "mieru_down":     "Mieru: mita упал",
            "mieru_up":       "Mieru: mita восстановился",
            "mieru_exit_down": "Mieru: Exit недоступен (2+ фейла)",
            "mieru_exit_up":  "Mieru: Exit восстановился",
            "mieru_no_exits": "Mieru: все Exit-ы недоступны",
            "mieru_stalled":  "Mieru: health-tick не обновляется",
            # b4 ops-слой (b4_monitor.py; отсутствующий ключ = ВКЛ)
            "b4_down":        "B4: сервис упал",
            "b4_up":          "B4: сервис восстановился",
            "b4_degraded":    "B4: прямой путь деградировал",
            "b4_recovered":   "B4: прямой путь восстановился",
            "b4_stalled":     "B4: health-tick не обновляется",
            "b4_restarted":   "B4: рестарт (self-heal)",
            "b4_discovery":   "B4: запущен Discovery (ремедия)",
            "b4_preset":      "B4: ротация пресета (ремедия)",
            "b4_exempt_empty": "B4: ipset exempt пуст",
            "b4_exempt_ok":   "B4: ipset exempt заполнен",
            # ключ = ВКЛ — паттерн b4/mieru)
            # CPU Steal монитор (steal_monitor.py; отсутствующий ключ = ВКЛ)
            "steal_report":   "Steal: дневной отчёт (оверселл)",
            "steal_alert":    "Steal: критический всплеск",
            # переключения exit-нод/каскадов (кейс окт.2026 №8: события
            # существовали в коде, но не были видны в меню — управлять
            # ими было невозможно; отсутствующий ключ = ВКЛ)
            "node_connect":   "SmartBalancer: смена активной exit-ноды",
            "relay_failover": "SmartBalancer: failover via-релея (объезд)",
            "cascade_lb_change": "VLESS-каскад: изменён состав балансировки",
            "awg_failover":   "AWG-каскад: failover ноды",
            # split-direction / kernel-relay AWG-каскада (события
            # существовали с релизов 19.11/26.11, но не были видны в меню
            # — класс кейса окт.2026 №8; kernel-relay: hold/recovered —
            # режимы notify-only watchdog'а, фичареквест Виталия 26.11)
            "awg_split_on":        "AWG-split: режим включён",
            "awg_split_dir_dead":  "AWG-split: плечо умирало (рестарт)",
            "awg_split_off":       "AWG-split: авто-откат на штатный awg1",
            "awg_relay_on":        "AWG-релей: режим включён",
            "awg_relay_dir_dead":  "AWG-релей: флоу умирал (relaunch)",
            "awg_relay_off":       "AWG-релей: выключен (откат/вручную)",
            "awg_relay_hold":      "AWG-релей: лестница исчерпана — держим без отката",
            "awg_relay_recovered": "AWG-релей: флоу ожил после удержания",
            # наблюдатель переключений exit-нод (exit_switch_watcher.py)
            "exit_set_change": "Наблюдатель: состав ротации exit-нод изменён",
            "exit_switch":    "Наблюдатель: режимное переключение (нода/стратегия/pin)",
            "exit_ip_change": "Наблюдатель: смена exit-IP ноды",
            "exit_snapshot":  "Наблюдатель: дайджест ротации exit-нод",
            # наблюдатель трафика exit-нод (exit_traffic_watcher.py)
            "traffic_dominant_change": "Трафик-наблюдатель: доминирующая нода сменилась",
            "traffic_snapshot":        "Трафик-наблюдатель: дайджест распределения по нодам",
            "traffic_node_starved":    "Трафик-наблюдатель: нода в ротации без трафика",
            "traffic_stats_error":     "Трафик-наблюдатель: Stats API недоступен",
            "traffic_node_down":       "Трафик-наблюдатель: нода недоступна (проба)",
            "traffic_node_degraded":   "Трафик-наблюдатель: нода тупит (RTT)",
            "traffic_node_up":         "Трафик-наблюдатель: нода восстановлена",
            # Naive-каскад: upstream-watcher (мультитранспортность)
            "naive_upstream_down":     "Naive: upstream недоступен (каскад без выхода)",
            "naive_upstream_up":       "Naive: upstream восстановлен",
            # TTL-пользователи (user_lifecycle / ttl_users)
            "ttl_expiring":   "TTL-пользователь: срок истекает (<24ч)",
            "ttl_expired":    "TTL-пользователь: срок истёк (удалён)",
            # прочие модули
            "port_knocking":   "Port Knocking: события (открытие/блок)",
            "ingress_geoip":   "Блокировка входящих из РФ: события",
            "install_complete": "Установка компонента завершена",
            # users-watchdog (целостность клиентов; кейс окт.2026 №9)
            "users_drift": "Users Watchdog: клиенты в конфиге разошлись с users.json",
            "users_restored": "Users Watchdog: клиенты восстановлены автоматически",
            "users_restore_failed": "Users Watchdog: авто-восстановление не удалось",
            "users_watchdog_budget": "Users Watchdog: лимит восстановлений исчерпан",
            # system-doctor (гигиена ОС; кейс окт.2026 №13 — флот-аудит)
            "doctor_alert":  "Doctor: критичные проблемы ОС / фикс не удался",
            "doctor_fixed":  "Doctor: авто-фиксы применены",
            "doctor_report": "Doctor: дайджест медосмотра ОС",
            # v6-adaptive (наблюдатель DNS/domain-стратегии; событие
            # существовало с релиза e04eba0, но не было видно в меню)
            "v6_strategy_switch": "V6-adaptive: переключение DNS-стратегии (v6↔v4)",
            # Hysteria2-стек (hysteria2_common._tg_h2_event; волна-2 11.11:
            # события шли мимо конвейера — без иконок/пунктов меню; до
            # этого выключить h2-уведы из меню было невозможно)
            "h2_up":      "Hysteria2: нода поднялась",
            "h2_down":    "Hysteria2: нода упала",
            "h2_cert":    "Hysteria2: сертификат",
            "h2_switch":  "Hysteria2: переключение",
            "h2_update":  "Hysteria2: обновление",
            "h2_weights": "Hysteria2: веса",
            "h2_port_fb": "Hysteria2: port hopping fallback",
            "h2_traffic": "Hysteria2: трафик-отчёт",
            # события-«невидимки» прочих модулей (шли через конвейер,
            # но без иконок/пунктов меню — ℹ️ и неуправляемость)
            "dpi_response":   "DPI-эпизод: скоринг",
            "bandwidth_alert": "Полоса канала: алерт",
            "icmp_gate":      "ICMP-гейт",
            # волна-4 (доп. покрытие): новые события
            "h2_quality": "Hysteria2: отчёт качества нод",
            "bandwidth_report": "Полоса канала: полный замер",
            "bandwidth_daily":  "Полоса канала: дневной отчёт",
            "diag_report": "Диагностический отчёт (из меню)",
            "fw_guard": "FW Guard: восстановление firewall-правил",
            # авто-апдейтер Chimera (update_scheduler.py)
            "chimera_update_offer":   "Chimera: найдено обновление (предложение)",
            "chimera_update_applied": "Chimera: обновление применено (авто/вручную)",
            "chimera_update_failed":  "Chimera: плановое обновление не применено",
            "chimera_update_noop":    "Chimera: пульс ночного обновления",
        }

        print()
        _box_top("🔔  Telegram-уведомления (admin)")
        _box_row(f"  Статус:  {''+GREEN+'НАСТРОЕН'+NC if configured else ''+YELLOW+'НЕ НАСТРОЕН'+NC}")
        if configured:
            _box_row(f"  Токен:   {DIM}{token[:10]}...{NC}")
            _box_row(f"  Chat ID: {CYAN}{chat_id}{NC}")
            try:
                from chimera.modules.node_identity import server_header
                _hdr = server_header(cfg)
            except Exception:
                _hdr = ""
            if _hdr:
                _box_row(f"  Сервер в уведах: {BOLD}{_hdr}{NC}")
            _box_row(f"  {BOLD}Включённые события:{NC}")
            for ev, label in event_labels.items():
                en = events.get(ev, True)
                col = GREEN if en else DIM
                _box_row(f"    {col}{'✓' if en else '✗'}{NC} {label}")
        _box_sep()
        _box_item("1", f"{'Изменить' if configured else 'Настроить'} токен и Chat ID")
        _box_item("2", "Тест — отправить тестовое сообщение")
        _box_item("3", "Включить/выключить отдельные события")
        _box_item("4", "Установить cron-мониторинг Xray")
        _box_item("8", "Имя/IP этого сервера в уведомлениях  "
                     f"{DIM}(server_name / server_ip){NC}")
        _box_item("6", "🔀 Наблюдатель переключений exit-нод  "
                     f"{DIM}(состав ротации / стратегии / IP){NC}")
        _box_item("7", "🧭 Наблюдатель трафика exit-нод  "
                     f"{DIM}(через какую ноду идёт трафик){NC}")
        _box_item("9", "🛡️ Fail2Ban: уведомления о банах  "
                     f"{DIM}(мгновенные / дайджест раз в сутки){NC}")
        _box_item("5", f"{RED}Отключить уведомления{NC} (удалить конфиг)")
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except KeyboardInterrupt:
            return

        if ch == "1":
            print()
            new_token = input(f"  Bot Token (Enter = оставить): ").strip()
            if new_token:
                cfg["token"] = new_token
            new_chat = input(f"  Chat ID (Enter = оставить): ").strip()
            if new_chat:
                cfg["chat_id"] = new_chat
            if "events" not in cfg:
                cfg["events"] = {k: True for k in event_labels}
            tg_save(cfg)
            # Перегенерируем бот-скрипт если он настроен
            _regenerate_bot()
            _ok("Конфиг сохранён")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "2":
            if not cfg.get("token") or not cfg.get("chat_id"):
                _warn("Сначала настройте токен и Chat ID [1]")
            else:
                _info("Отправка тестового сообщения...")
                ok = tg_send(
                    "✅ <b>VLESS Installer</b>: тестовое сообщение. Уведомления работают!",
                    cfg["token"], cfg["chat_id"]
                )
                _ok("Сообщение отправлено!") if ok else _warn("Ошибка — проверьте токен и chat_id")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "8":
            print()
            _info("Как этот сервер подписывает уведомления "
                  "(заголовок [имя · домен · IP])")
            cur_name = cfg.get("server_name", "")
            cur_ip = cfg.get("server_ip", "")
            try:
                from chimera.modules.node_identity import server_header
                _info(f"Текущий заголовок: [{server_header(cfg)}]")
            except Exception:
                pass
            new_name = input(f"  Имя сервера (напр. RU1; Enter = "
                             f"{'оставить ' + cur_name if cur_name else 'не задавать'}): ").strip()
            if new_name:
                cfg["server_name"] = new_name
            elif new_name == "" and cur_name:
                pass
            new_ip = input(f"  IP сервера (Enter = "
                           f"{'оставить ' + cur_ip if cur_ip else 'авто'}): ").strip()
            if new_ip:
                cfg["server_ip"] = new_ip
            tg_save(cfg)
            try:
                from chimera.modules.node_identity import server_header
                _ok(f"Заголовок увед: [{server_header(cfg)}]")
            except Exception:
                _ok("Конфиг сохранён")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "3":
            ev_keys = ["xray_down","xray_up","cert_expire","traffic_limit",
                       "health_report","node_down","port_blocked","autoban",
                       "fail2ban_ban",
                       "mieru_down","mieru_up","mieru_exit_down",
                       "mieru_exit_up","mieru_no_exits","mieru_stalled",
                       "b4_down","b4_up","b4_degraded","b4_recovered",
                       "b4_stalled","b4_restarted","b4_discovery",
                       "b4_preset","b4_exempt_empty","b4_exempt_ok",
                       "steal_report","steal_alert",
                       # переключения exit-нод/каскадов (кейс окт.2026 №8)
                       "node_connect","relay_failover","cascade_lb_change",
                       # split/kernel-relay AWG-каскада (кейс №8: были без
                       # тумблеров; kernel-relay + hold/recovered — 26.11)
                       "awg_split_on","awg_split_dir_dead","awg_split_off",
                       "awg_relay_on","awg_relay_dir_dead","awg_relay_off",
                       "awg_relay_hold","awg_relay_recovered",
                       "awg_failover","exit_set_change","exit_switch",
                       "exit_ip_change","exit_snapshot",
                       "traffic_dominant_change","traffic_snapshot",
                       "traffic_node_starved","traffic_stats_error",
                       "traffic_node_down","traffic_node_degraded",
                       "traffic_node_up",
                       "naive_upstream_down","naive_upstream_up",
                       "ttl_expiring","ttl_expired","port_knocking",
                       "ingress_geoip","install_complete",
                       "users_drift","users_restored","users_restore_failed",
                       "users_watchdog_budget",
                       "doctor_alert","doctor_fixed","doctor_report",
                       "v6_strategy_switch",
                       # Hysteria2-стек + события-«невидимки» (волна-2 11.11)
                       "h2_up","h2_down","h2_cert","h2_switch","h2_update",
                       "h2_weights","h2_port_fb","h2_traffic",
                       "dpi_response","bandwidth_alert","icmp_gate",
                       # волна-4 (доп. покрытие): новые события
                       "h2_quality","bandwidth_report","bandwidth_daily",
                       "diag_report","fw_guard",
                       # авто-апдейтер Chimera (update_scheduler.py)
                       "chimera_update_offer","chimera_update_applied",
                       "chimera_update_failed","chimera_update_noop"]
            ev_labels = [
                "Xray упал","Xray восстановился","Сертификат истекает",
                "Лимит трафика","Daily health-отчёт","Exit-нода недоступна",
                "Порт недоступен (ТСПУ/firewall/knocking)","AutoBan — IP забанен",
                "Fail2Ban: IP забанен",
                "Mieru: mita упал","Mieru: mita восстановился",
                "Mieru: Exit недоступен","Mieru: Exit восстановился",
                "Mieru: все Exit-ы недоступны","Mieru: health-tick не обновляется",
                "B4: сервис упал","B4: сервис восстановился",
                "B4: прямой путь деградировал","B4: прямой путь восстановился",
                "B4: health-tick не обновляется","B4: рестарт (self-heal)",
                "B4: запущен Discovery (ремедия)","B4: ротация пресета (ремедия)",
                "B4: ipset exempt пуст","B4: ipset exempt заполнен",
                "Steal: дневной отчёт (оверселл)","Steal: критический всплеск",
                "SmartBalancer: смена активной exit-ноды",
                "SmartBalancer: failover via-релея",
                "VLESS-каскад: состав балансировки изменён",
                "AWG-split: режим включён",
                "AWG-split: плечо умирало (рестарт)",
                "AWG-split: авто-откат на штатный awg1",
                "AWG-релей: режим включён",
                "AWG-релей: флоу умирал (relaunch)",
                "AWG-релей: выключен (откат/вручную)",
                "AWG-релей: лестница исчерпана — держим без отката",
                "AWG-релей: флоу ожил после удержания",
                "AWG-каскад: failover ноды",
                "Наблюдатель: состав ротации изменён",
                "Наблюдатель: режимное переключение",
                "Наблюдатель: смена exit-IP ноды",
                "Наблюдатель: дайджест ротации",
                "Трафик-наблюдатель: сменилась доминирующая нода",
                "Трафик-наблюдатель: дайджест распределения",
                "Трафик-наблюдатель: нода без трафика",
                "Трафик-наблюдатель: Stats API недоступен",
                "Трафик-наблюдатель: нода недоступна (проба)",
                "Трафик-наблюдатель: нода тупит (RTT)",
                "Трафик-наблюдатель: нода восстановлена",
                "Naive: upstream недоступен (каскад без выхода)",
                "Naive: upstream восстановлен",
                "TTL: срок истекает","TTL: срок истёк",
                "Port Knocking: события","Блокировка входящих: события",
                "Установка завершена",
                "Users Watchdog: дрейф клиентов",
                "Users Watchdog: клиенты восстановлены",
                "Users Watchdog: восстановление не удалось",
                "Users Watchdog: лимит восстановлений",
                "Doctor: критичные проблемы ОС",
                "Doctor: авто-фиксы применены",
                "Doctor: дайджест медосмотра",
                "V6-adaptive: переключение стратегии",
                "Hysteria2: нода поднялась",
                "Hysteria2: нода упала",
                "Hysteria2: сертификат",
                "Hysteria2: переключение",
                "Hysteria2: обновление",
                "Hysteria2: веса",
                "Hysteria2: port hopping fallback",
                "Hysteria2: трафик-отчёт",
                "DPI-эпизод: скоринг",
                "Полоса канала: алерт",
                "ICMP-гейт",
                "Hysteria2: отчёт качества нод",
                "Полоса канала: полный замер",
                "Полоса канала: дневной отчёт",
                "Диагностический отчёт (из меню)",
                "FW Guard: восстановление firewall-правил",
                "Chimera: найдено обновление (предложение)",
                "Chimera: обновление применено (авто/вручную)",
                "Chimera: плановое обновление не применено",
                "Chimera: пульс ночного обновления",
            ]
            events = cfg.get("events", {k: True for k in ev_keys})
            print()
            _box_top("Уведомления — вкл/выкл событий")
            for i, (k, lbl) in enumerate(zip(ev_keys, ev_labels), 1):
                en = events.get(k, True)
                _box_item(f"{i}", f"{''+GREEN+'[ВКЛ]'+NC if en else ''+DIM+'[ВЫКЛ]'+NC} {lbl}")
            _box_back()
            _box_bottom()
            raw = input("  Номер для переключения (Enter = выход): ").strip()
            if raw.isdigit() and 1 <= int(raw) <= len(ev_keys):
                k = ev_keys[int(raw)-1]
                events[k] = not events.get(k, True)
                cfg["events"] = events
                tg_save(cfg)
                _ok(f"{'Включено' if events[k] else 'Выключено'}: {ev_labels[int(raw)-1]}")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "4":
            _install_monitor_cron()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "6":
            # Наблюдатель переключений exit-нод (кейс окт.2026 №8):
            # уведы о ротации пропали после перехода на нативный
            # chain-balancer — модуль-наблюдатель возвращает их.
            try:
                from chimera.modules.exit_switch_watcher import (
                    do_exit_watcher_menu)
                do_exit_watcher_menu()
            except Exception as _e:
                _warn(f"Наблюдатель недоступен: {_e}")
                time.sleep(1)

        elif ch == "7":
            # Наблюдатель трафика exit-нод (exit_traffic_watcher):
            # фактическое распределение трафика по нодам через счётчики
            # Stats API — работает во всех режимах балансировки.
            try:
                from chimera.modules.exit_traffic_watcher import (
                    do_traffic_watcher_menu)
                do_traffic_watcher_menu()
            except Exception as _e:
                _warn(f"Трафик-наблюдатель недоступен: {_e}")
                time.sleep(1)

        elif ch == "9":
            # Fail2Ban-баны (кейс 27.12.2026): VPS Manager слал отчёты о банах,
            # штатный монитор Химеры молчал — события не существовало.
            # Тумблер события — пункт [3] этого меню, здесь — action-обвязка.
            try:
                from chimera.modules.fail2ban_setup import do_manage_f2b_notify
                do_manage_f2b_notify()
            except Exception as _e:
                _warn(f"Меню недоступно: {_e}")
                time.sleep(1)

        elif ch == "5":
            try:
                ans = input(f"  {RED}Удалить конфиг уведомлений? [y/N]:{NC} ").strip().lower()
            except KeyboardInterrupt:
                continue
            if ans == "y":
                _NOTIF_FILE.unlink(missing_ok=True)
                Path("/etc/cron.d/xray-tg-monitor").unlink(missing_ok=True)
                Path("/usr/local/bin/xray-tg-monitor.sh").unlink(missing_ok=True)
                _ok("Конфиг уведомлений удалён")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch in ("q", "Q", "0", ""):
            return
        else:
            _warn("Неверный выбор")
            time.sleep(1)

# ══════════════════════════════════════════════════════════════════════════════
#  МЕНЮ: Пользовательский бот
# ══════════════════════════════════════════════════════════════════════════════

def do_tg_bot_menu() -> None:
    """Меню управления Telegram Config Bot."""

    while True:
        os.system("clear")
        bot_cfg   = _bot_load()
        notif_cfg = tg_load()
        running   = _bot_running()

        # Токен может быть в bot_cfg или взят из notif_cfg
        token     = bot_cfg.get("token") or notif_cfg.get("token", "")
        admin_id  = bot_cfg.get("admin_id") or notif_cfg.get("chat_id", "")
        allowed   = bot_cfg.get("allowed_users", [])
        invites   = bot_cfg.get("invite_tokens", {})

        configured = bool(token and admin_id)

        print()
        _box_top("🤖  TELEGRAM CONFIG BOT — раздача конфигов пользователям")
        _box_desc(
            "Пользователь пишет боту /config → получает свою VLESS-ссылку. "
            "Администратор управляет доступом через invite-токены."
        )
        _box_sep()
        _box_row(f"  Статус бота:      {''+GREEN+'ЗАПУЩЕН'+NC if running else ''+DIM+'ОСТАНОВЛЕН'+NC}")
        _box_row(f"  Конфиг:           {''+GREEN+'НАСТРОЕН'+NC if configured else ''+YELLOW+'НЕ НАСТРОЕН'+NC}")
        if configured:
            _box_row(f"  Токен:            {DIM}{token[:10]}...{NC}")
            _box_row(f"  Admin Chat ID:    {CYAN}{admin_id}{NC}")
            _box_row(f"  Авторизовано:     {CYAN}{len(allowed)}{NC} пользователей")
            if invites:
                _box_row(f"  Активных invite:  {YELLOW}{len(invites)}{NC}")
        _box_sep()
        if not configured:
            _box_item("1", f"Настроить бота (токен + admin ID)")
        else:
            _box_item("1", f"Изменить настройки")
            if running:
                _box_item("2", f"Перезапустить бота")
                _box_item("3", f"{RED}Остановить бота{NC}")
            else:
                _box_item("2", f"{GREEN}Запустить бота{NC}")
            _box_item("4", f"Создать invite-ссылку для пользователя")
            _box_item("5", f"Список авторизованных пользователей")
            _box_item("6", f"Удалить пользователя из списка")
            _box_item("7", f"Проверить статус сервиса")
        _box_sep()
        _box_info("Бот работает как systemd-сервис xray-tg-bot")
        _box_info("Токен: @BotFather → /newbot")
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except KeyboardInterrupt:
            return

        if ch == "1":
            _menu_bot_configure(bot_cfg, notif_cfg)
        elif ch == "2" and configured:
            if running:
                _info("Перезапускаю...")
                _run(["systemctl", "restart", "xray-tg-bot"], quiet=True)
                time.sleep(2)
                _ok("Перезапущен") if _bot_running() else _warn("Не запустился — см. journalctl -u xray-tg-bot")
            else:
                _menu_bot_start(bot_cfg)
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "3" and configured and running:
            _menu_bot_stop()
        elif ch == "4" and configured:
            _menu_bot_invite(bot_cfg, token, admin_id)
        elif ch == "5" and configured:
            _menu_bot_list_users(bot_cfg)
        elif ch == "6" and configured:
            _menu_bot_remove_user(bot_cfg)
        elif ch == "7" and configured:
            _menu_bot_svc_status()
        elif ch in ("q", "Q", "0", ""):
            return
        else:
            _warn("Неверный выбор")
            time.sleep(1)


def _menu_bot_configure(bot_cfg: dict, notif_cfg: dict) -> None:
    """Настройка токена и admin ID."""
    os.system("clear")
    print()
    _box_top("🤖  Настройка Telegram Bot")
    _box_desc(
        "Создайте бота через @BotFather (/newbot). "
        "Если токен тот же что для уведомлений — можно использовать один бот. "
        "Admin Chat ID — ваш личный Telegram ID (узнать: @userinfobot)."
    )
    _box_sep()
    cur_token    = bot_cfg.get("token") or notif_cfg.get("token", "")
    cur_admin_id = bot_cfg.get("admin_id") or notif_cfg.get("chat_id", "")
    if cur_token:
        _box_row(f"  Текущий токен:    {DIM}{cur_token[:10]}...{NC}")
    if cur_admin_id:
        _box_row(f"  Текущий admin ID: {CYAN}{cur_admin_id}{NC}")
    _box_bottom()
    print()

    try:
        new_token = input(f"  Bot Token [{DIM}Enter = оставить{NC}]: ").strip()
        new_admin = input(f"  Admin Chat ID [{DIM}Enter = оставить{NC}]: ").strip()
    except KeyboardInterrupt:
        return

    if new_token:
        bot_cfg["token"] = new_token
    elif cur_token and not bot_cfg.get("token"):
        bot_cfg["token"] = cur_token

    if new_admin:
        bot_cfg["admin_id"] = new_admin
    elif cur_admin_id and not bot_cfg.get("admin_id"):
        bot_cfg["admin_id"] = cur_admin_id

    if not bot_cfg.get("token") or not bot_cfg.get("admin_id"):
        _warn("Токен и Admin ID обязательны")
        input(f"{BLUE}Нажмите Enter...{NC}")
        return

    _bot_save(bot_cfg)

    # Синхронизируем токен в уведомлениях если это тот же токен
    if bot_cfg["token"] == notif_cfg.get("token") or not notif_cfg.get("token"):
        notif_cfg["token"]   = bot_cfg["token"]
        notif_cfg["chat_id"] = bot_cfg["admin_id"]
        tg_save(notif_cfg)

    print()
    _info("Устанавливаю systemd-сервис бота...")
    if _install_bot_service(bot_cfg):
        _ok("Бот запущен!")
        print()
        # Проверяем токен через getMe
        r = _run([
            "curl", "-s", "-m", "10",
            f"https://api.telegram.org/bot{bot_cfg['token']}/getMe"
        ], capture=True)
        try:
            data = json.loads(r.stdout)
            if data.get("ok"):
                uname = data["result"].get("username", "")
                _ok(f"Бот: @{uname}")
                _box_top("📋  Готово!")
                _box_row(f"  Ссылка на бота: {CYAN}https://t.me/{uname}{NC}")
                _box_info(f"Напишите боту /start для проверки")
                _box_info(f"Admin Chat ID {bot_cfg['admin_id']} имеет полный доступ")
                _box_bottom()
            else:
                _warn("Бот запущен, но токен может быть неверным")
        except Exception:
            _ok("Бот запущен (не удалось проверить токен)")
    else:
        _err("Бот не запустился — проверьте journalctl -u xray-tg-bot")

    input(f"\n{BLUE}Нажмите Enter...{NC}")


def _menu_bot_start(bot_cfg: dict) -> None:
    _info("Запускаю бота...")
    if _install_bot_service(bot_cfg):
        _ok("Бот запущен")
    else:
        _err("Не удалось запустить — проверьте journalctl -u xray-tg-bot")


def _menu_bot_stop() -> None:
    try:
        ans = input(f"  {YELLOW}Остановить бота? [y/N]:{NC} ").strip().lower()
    except KeyboardInterrupt:
        return
    if ans == "y":
        _stop_bot_service()
        _ok("Бот остановлен и удалён из автозапуска")
    input(f"{BLUE}Нажмите Enter...{NC}")


def _menu_bot_invite(bot_cfg: dict, token: str, admin_id: str) -> None:
    """Создаёт одноразовый invite-токен и показывает ссылку."""
    # Получаем username бота
    bot_username = ""
    try:
        r = _run([
            "curl", "-s", "-m", "10",
            f"https://api.telegram.org/bot{token}/getMe"
        ], capture=True)
        data = json.loads(r.stdout)
        if data.get("ok"):
            bot_username = data["result"].get("username", "")
    except Exception:
        pass

    tok = secrets.token_urlsafe(12)
    invites = bot_cfg.get("invite_tokens", {})
    invites[tok] = {"created": datetime.now().isoformat(), "by": "admin_menu"}
    bot_cfg["invite_tokens"] = invites
    _bot_save(bot_cfg)
    _regenerate_bot()

    print()
    _ok(f"Invite-токен создан")
    print()
    if bot_username:
        invite_link = f"https://t.me/{bot_username}?start={tok}"
        _box_top("📋  Invite-ссылка")
        _box_row(f"  {CYAN}{invite_link}{NC}")
        _box_info("Одноразовая — после использования удаляется")
        _box_info("Отправьте пользователю — он нажмёт и получит доступ к /config")
        _box_bottom()
    else:
        _box_top("📋  Invite-токен")
        _box_row(f"  Токен: {CYAN}{tok}{NC}")
        _box_info("Пользователь должен написать боту: /start <токен>")
        _box_bottom()

    # Уведомляем себя в TG
    if bot_username:
        tg_send(
            f"🔑 <b>Новая invite-ссылка создана:</b>\n\nhttps://t.me/{bot_username}?start={tok}",
            token, admin_id
        )

    input(f"\n{BLUE}Нажмите Enter...{NC}")


def _menu_bot_list_users(bot_cfg: dict) -> None:
    os.system("clear")
    print()
    allowed = bot_cfg.get("allowed_users", [])
    _box_top("👥  Авторизованные пользователи")
    if not allowed:
        _box_row(f"  {DIM}(пусто){NC}")
    else:
        for i, uid in enumerate(allowed, 1):
            _box_row(f"  {i}. {CYAN}{uid}{NC}")
    _box_bottom()
    print()
    input(f"{BLUE}Нажмите Enter...{NC}")


def _menu_bot_remove_user(bot_cfg: dict) -> None:
    allowed = bot_cfg.get("allowed_users", [])
    if not allowed:
        _warn("Список пользователей пуст")
        time.sleep(1)
        return
    print()
    _box_top("Удалить пользователя")
    for i, uid in enumerate(allowed, 1):
        _box_row(f"  {i}. {uid}")
    _box_back()
    _box_bottom()
    try:
        raw = input(f"  Номер (Enter = отмена): ").strip()
    except KeyboardInterrupt:
        return
    if raw.isdigit() and 1 <= int(raw) <= len(allowed):
        removed = allowed.pop(int(raw)-1)
        bot_cfg["allowed_users"] = allowed
        _bot_save(bot_cfg)
        _regenerate_bot()
        _ok(f"Удалён: {removed}")
    time.sleep(1)


def _menu_bot_svc_status() -> None:
    os.system("clear")
    print()
    _box_top("🔍  Статус сервиса xray-tg-bot")
    _box_bottom()
    print()
    _run(["systemctl", "status", "xray-tg-bot", "--no-pager", "-l"])
    print()
    input(f"{BLUE}Нажмите Enter...{NC}")


# ── Алиасы для обратной совместимости с _core.py ──────────────────────────────
# В _core.py достаточно заменить:
#   from chimera.modules.tg_bot import (
#       tg_load as _tg_load, tg_save as _tg_save,
#       tg_send, tg_notify_event as _tg_notify_event,
#       do_manage_telegram,
#   )
# И убрать дублирующиеся определения TG_CONFIG_FILE/_tg_load/_tg_save/tg_send/_tg_notify_event

TG_CONFIG_FILE = _NOTIF_FILE  # совместимость
_tg_load       = tg_load
_tg_save       = tg_save
_tg_notify_event = tg_notify_event
