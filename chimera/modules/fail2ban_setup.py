"""
chimera/modules/fail2ban_setup.py
───────────────────────────────────────────────────────────────────────────────
Fail2ban-конфигурация и Xray watchdog (systemd timer каждые 2 минуты).

  • setup_fail2ban()       — пишет /etc/fail2ban/jail.d/xray-reality.conf
                              + фильтры, перезапускает fail2ban.
                              Вызывается из do_full_install (группа install
                              orchestration, остаётся в _core.py).

  • _watchdog_install()    — ставит systemd-timer xray-watchdog.timer +
                              скрипт /usr/local/bin/xray-watchdog.sh.
  • _watchdog_remove()     — удаляет watchdog.
  • do_manage_watchdog()   — меню управления watchdog.

  • install_f2b_notify()   — TG-уведомления о банах fail2ban: action
                              chimera-telegram + автономный скрипт
                              /usr/local/bin/xray-f2b-notify.sh + обвязка
                              jail.d (кейс 27.12.2026: VPS Manager слал
                              отчёты о банах, штатный монитор Химеры молчал
                              — события fail2ban в конвейере не существовало).
  • remove_f2b_notify()    — удаляет action-обвязку.
  • f2b_notify_status()    — сводка состояния (files/tg/event/f2b + digest).
  • do_manage_f2b_notify() — меню (меню [5] → [9]).

  ДАЙДЖЕСТ-РЕЖИМ (кейс 28.12.2026: после включения мгновенных уведы
  владелец получил 60+ сообщений за 40 минут от сканер-подсетей —
  каждый бан = отдельное сообщение): режим digest (events.
  fail2ban_ban_mode='digest' в telegram.json) — баны копятся в
  локальный журнал f2b_digest_journal.jsonl, раз в сутки шлётся
  ОДНО агрегированное сообщение (бокс в <pre>, канон рамок TUI).
  • f2b_digest_config()    — конфиг дайджеста (дефолты + telegram.json
                              fail2ban_digest, нормализованный).
  • f2b_digest_set_config() — запись ключей конфига (read-modify-write,
                              остальные ключи telegram.json сохраняются).
  • f2b_digest_mode()      — 'instant' | 'digest' (мастер-флаг —
                              events.fail2ban_ban, как раньше).
  • f2b_digest_set_mode()  — переключение режима.
  • f2b_digest_journal_info() — сводка журнала (для меню/статуса).
  • do_manage_f2b_digest() — подменю настроек дайджеста ([5]→[9]→[4]):
                              режим/время/топы/подсети/гео/заголовок/ширина
                              бокса/лимит журнала/отправить сейчас.

Все функции — pure file-template writers. Никаких state.json мутаций
(setup_fail2ban читает SERVER_PORT из globals ядра; _watchdog_install
читает server_port из state.json напрямую).

Точки входа из _core.py:
    from chimera.modules.fail2ban_setup import (
        FAIL2BAN_CONF, _WATCHDOG_TIMER, _WATCHDOG_SERVICE, _WATCHDOG_SCRIPT,
        setup_fail2ban, _watchdog_install, _watchdog_remove, do_manage_watchdog,
        install_f2b_notify, remove_f2b_notify, f2b_notify_status,
        do_manage_f2b_notify,
    )
Дайджест-меню вызывается только из do_manage_f2b_notify ([5]→[9]→[4]) —
в _core.py не экспортируется.
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import sys
import textwrap
import time
from pathlib import Path
from typing import Optional

# ── Константы ─────────────────────────────────────────────────────────────────
FAIL2BAN_CONF        = Path("/etc/fail2ban/jail.d/xray-reality.conf")
_WATCHDOG_TIMER      = Path("/etc/systemd/system/xray-watchdog.timer")
_WATCHDOG_SERVICE    = Path("/etc/systemd/system/xray-watchdog.service")
_WATCHDOG_SCRIPT     = Path("/usr/local/bin/xray-watchdog.sh")

# ── Константы: TG-уведомления о банах fail2ban ──────────────────────────────
_F2B_ACTION_CONF     = Path("/etc/fail2ban/action.d/chimera-telegram.conf")
_F2B_JAIL_OVERRIDE   = Path("/etc/fail2ban/jail.d/chimera-tg-notify.conf")
_F2B_NOTIFY_SCRIPT   = Path("/usr/local/bin/xray-f2b-notify.sh")
_F2B_NOTIFY_LOG      = Path("/var/log/xray-f2b-notify.log")
_F2B_GEO_CACHE       = Path("/var/lib/xray-installer/f2b_notify_geo.json")
_TG_NOTIF_FILE       = Path("/var/lib/xray-installer/telegram.json")

# ── Константы: дайджест-режим (кейс 28.12.2026) ──────────────────────────────
# Баны копятся в журнал, раз в сутки — одно агрегированное сообщение.
# Отправитель — автономный xray-f2b-digest.sh (тик каждые 5 мин из
# /etc/cron.d/chimera-f2b-digest; пора ли — решает сам по hour:min из
# telegram.json, читаемого при каждом запуске).
_F2B_DIGEST_SCRIPT   = Path("/usr/local/bin/xray-f2b-digest.sh")
_F2B_DIGEST_CRON     = Path("/etc/cron.d/chimera-f2b-digest")
_F2B_DIGEST_JOURNAL  = Path("/var/lib/xray-installer/f2b_digest_journal.jsonl")
_F2B_DIGEST_STATE    = Path("/var/lib/xray-installer/f2b_digest_state.json")
_F2B_DIGEST_LOG      = Path("/var/log/xray-f2b-digest.log")

# Канон-дефолты дайджеста. Дублируются в автономном скрипте
# _f2b_digest_script_body() (DEFAULTS там) — скрипт живёт без import
# chimera, синхронность сверяет тест (test_fail2ban_digest).
#   hour/min         — время отправки дайджеста (локальное время ноды;
#                      дефолт 09:00 — после 08:00 health-отчёта);
#   empty_send       — слать «0 банов», когда ничего не накопилось;
#   top_ips          — размер списка топ-IP (0 = скрыть, максимум 50);
#   top_subnets      — топ подсетей /24 v4 + /48 v6 (0 = скрыть, макс. 20);
#   subnet_v4/v6     — префиксы агрегации подсетей;
#   group_by_jail    — секция разбивки по джейлам;
#   geo              — GeoIP-флаги у топ-IP (общий кеш с мгновенными);
#   title            — заголовок сообщения;
#   box_width        — внутренняя ширина бокса в <pre> (28–64);
#   journal_max      — лимит журнала, старое обрезается (анти-разростание).
_F2B_DIGEST_DEFAULTS = {
    "hour": 9, "min": 0, "empty_send": False,
    "top_ips": 10, "top_subnets": 5,
    "subnet_v4": 24, "subnet_v6": 48,
    "group_by_jail": True, "geo": True,
    "title": "Fail2Ban — дайджест банов",
    "box_width": 36, "journal_max": 5000,
}


# ── Ленивый доступ к ядру ────────────────────────────────────────────────────
def _core_module():
    """Возвращает модуль chimera._core (импорт лениво)."""
    import importlib
    return importlib.import_module("chimera._core")


# ============================================================================
#  FAIL2BAN SETUP
# ============================================================================
def setup_fail2ban() -> None:
    core = _core_module()
    command_exists = core.command_exists
    warn           = core.warn
    info           = core.info
    success        = core.success
    _run           = core._run
    SERVER_PORT    = core.SERVER_PORT

    if not command_exists("fail2ban-server"):
        warn("Fail2ban не установлен, пропускаем")
        return
    info("Настройка Fail2ban...")

    FAIL2BAN_CONF.parent.mkdir(parents=True, exist_ok=True)
    Path("/etc/fail2ban/filter.d").mkdir(parents=True, exist_ok=True)

    # ignoreip для xray-reality: собственные IP сервера + IP нод каскада +
    # whitelist из autoban.json (единая БД, её же читают dpi_detector и
    # autoban). Без этого fail2ban банит легитимных соседей по инфраструктуре:
    # живой кейс окт. 2026 №3 — мониторящие зонды (Health Monitor /
    # SmartBalancer / диагностика) входной ноды пишут на chimera-exit-ноде
    # «REALITY: processed invalid connection», fail2ban банит entry-IP →
    # все проверки падают «Connection refused» при живом трафике.
    _ignore = ["127.0.0.1/8", "::1"]
    try:
        _ab = core._autoban_load()
        for _ip in (_ab.get("whitelist") or []):
            _ip = str(_ip).strip()
            if _ip and _ip not in _ignore:
                _ignore.append(_ip)
        for _ip in (core._autoban_get_chain_ips() or []):
            _ip = str(_ip).strip()
            if _ip and _ip not in _ignore:
                _ignore.append(_ip)
    except Exception:
        pass
    _ignoreip_line = " ".join(_ignore)

    FAIL2BAN_CONF.write_text(textwrap.dedent(f"""\
        [xray-reality]
        enabled = true
        port = {SERVER_PORT}
        filter = xray-reality
        backend = polling
        logpath = /var/log/xray/*.log
        maxretry = 5
        bantime = 3600
        findtime = 600
        ignoreip = {_ignoreip_line}

        [sshd]
        enabled = true
        port = 22
        backend = systemd
        logpath = %(sshd_log)s
        maxretry = 5
        bantime = 3600

        [nginx-http-auth]
        enabled = true
        port = http,https
        logpath = /var/log/nginx/*error.log
        maxretry = 5
        bantime = 3600

        [nginx-limit-req]
        enabled = true
        port = http,https
        filter = nginx-limit-req
        logpath = /var/log/nginx/*error.log
        maxretry = 5
        bantime = 3600
    """))

    Path("/etc/fail2ban/filter.d/xray-reality.conf").write_text(textwrap.dedent("""\
        [Definition]
        failregex = ^.*REALITY: processed invalid connection from <HOST>:
                ^.*TLS.*handshake.*from <HOST>.*fail
                ^.*<HOST>.*blocked.*$
                ^.*authentication.*from <HOST>.*fail
                ^.*<HOST>.*invalid.*hello
        ignoreregex =
    """))

    Path("/etc/fail2ban/filter.d/nginx-limit-req.conf").write_text(textwrap.dedent("""\
        [Definition]
        failregex = limiting requests, excess:.* by zone.*client: <HOST>
        ignoreregex =
    """))

    # Гарантируем наличие файлов логов xray до старта fail2ban,
    # иначе fail2ban падает с "Have not found any log file for xray-reality jail"
    xray_log_dir = Path("/var/log/xray")
    xray_log_dir.mkdir(parents=True, exist_ok=True)
    for log_file in ("access.log", "error.log"):
        lp = xray_log_dir / log_file
        lp.touch(exist_ok=True)
        try:
            import pwd
            xray_uid = pwd.getpwnam("xray").pw_uid
            xray_gid = pwd.getpwnam("xray").pw_gid
            os.chown(str(lp), xray_uid, xray_gid)
        except Exception:
            pass
        lp.chmod(0o644)
    xray_log_dir.chmod(0o755)

    info("Перезапуск fail2ban: stop → start → restart...")
    _run(["systemctl", "stop",    "fail2ban"], check=False, quiet=True); time.sleep(1)
    _run(["systemctl", "start",   "fail2ban"], check=False, quiet=True); time.sleep(2)
    _run(["systemctl", "restart", "fail2ban"], check=False, quiet=True); time.sleep(2)

    r = _run(["systemctl", "is-active", "fail2ban"], capture=True, check=False)
    if r.stdout.strip() == "active":
        success("Fail2ban настроен и активен (IPv4+IPv6)")
    else:
        warn("Fail2ban запущен, но не перешёл в активное состояние")

    # TG-уведомления о банах (кейс 27.12.2026: владелец сравнил — VPS Manager
    # шлёт отчёты о банах, штатный монитор Химеры молчал: события fail2ban
    # в конвейере уведомлений не существовало). Автономный action: без
    # настроенного telegram.json скрипт отправки тихо молчит — установка
    # безвредна на нодах без TG. restart=False: fail2ban перезапущен выше.
    try:
        install_f2b_notify(restart=False)
    except Exception:
        pass


# ============================================================================
#  F2B TG-NOTIFY: уведомления о банах fail2ban (кейс 27.12.2026)
# ============================================================================
# Наблюдение владельца: «VPSManagerTelegram_bot шлёт мне отчёты [о банах
# fail2ban], тогда как монитор штатный Химеры — молчит». Диагноз по живым
# нодам: монитор-крон (xray-tg-monitor.sh) следит только за Xray и
# сертификатом; события «fail2ban-бан» в конвейере tg_notify_event НЕ
# СУЩЕСТВОВАЛО — молчание было не поломкой, а отсутствием функции.
#
# Решение — event-driven action fail2ban (мгновенные уведы, как у VPS
# Manager, без лага поллинга): каждый бан дёргает автономный скрипт
# отправки. Механика проверена на живой ноде (fail2ban 1.1.0, Debian 13):
#   • jail.d [DEFAULT] c «action = %(action_)s + chimera-telegram» —
#     валидна, базовый banaction (nftables/iptables) сохраняется;
#   • fail2ban-client reload действия НЕ пересоздаёт (ни полный, ни
#     per-jail) — применение ТОЛЬКО через systemctl restart fail2ban;
#   • norestored=true обязателен: рестарт восстанавливает баны из
#     sqlite-БД (десятки штук) — без флага каждый рестарт = залп уведомлений;
#     проверено: 72 восстановленных бана → 0 срабатываний;
#   • баны переживают restart (dbfile), тег <ip> подставляется в runtime,
#     <name> (имя джейла) — на этапе парсинга конфига.

def _f2b_notify_script_body() -> str:
    """Текст автономного скрипта отправки /usr/local/bin/xray-f2b-notify.sh.

    Канон автономных нодовых скриптов (xray-tg-monitor.sh v2, xray-autoban.sh):
      • без import chimera — переживает любые обновления /opt/chimera;
      • telegram.json читается при каждом запуске — смена токена в меню
        [5]→[1] подхватывается без переустановки action;
      • пустой token/chat_id или events.fail2ban_ban=false → тихий выход
        ДО сетевого вызова (fail2ban работает без уведомлений);
      • дайджест-режим (events.fail2ban_ban_mode='digest', кейс 28.12.2026:
        60+ уведомлений за 40 минут от сканер-подсетей) → бан пишется в
        локальный журнал f2b_digest_journal.jsonl (лимит journal_max из
        конфига, хвост обрезается), БЕЗ сети и GeoIP — раз в сутки журнал
        забирает xray-f2b-digest.sh (cron */5, время в конфиге);
      • заголовок [имя · домен · IP] — канон node_identity;
      • GeoIP (флаг страны + название) — best-effort ip-api.com (тот же
        endpoint, что в ASN-кеше autoban), кеш 7 дней, сбой = без гео;
      • лог /var/log/xray-f2b-notify.log: HTTP-код каждой отправки,
        самостоятельная ротация (хвост 500 строк при >256 КБ).
    """
    return '''#!/usr/bin/env python3
# xray-f2b-notify (Chimera) — TG-уведомление о бане fail2ban.
# Ставится install_f2b_notify() (меню [5]→[9] / main.py --f2b-notify on).
# Вызывается action.d/chimera-telegram.conf: actionban = ... <ip> <name>.
# Автономен: telegram.json читается при каждом запуске; без токена или
# при events.fail2ban_ban=false — тихий выход (баны работают, уведы нет).
# Дайджест-режим (events.fail2ban_ban_mode='digest', меню [5]→[9]→[4]):
# бан → журнал f2b_digest_journal.jsonl, суточный дайджест шлёт
# xray-f2b-digest.sh — на каждый бан НЕ ходим в сеть и в GeoIP.

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

TG_CONFIG    = Path('/var/lib/xray-installer/telegram.json')
STATE_FILE   = Path('/var/lib/xray-installer/state.json')
GEO_CACHE    = Path('/var/lib/xray-installer/f2b_notify_geo.json')
LOG_FILE     = Path('/var/log/xray-f2b-notify.log')
JOURNAL_FILE = Path('/var/lib/xray-installer/f2b_digest_journal.jsonl')
GEO_TTL    = 7 * 86400
GEO_MAX    = 2000


def _log(msg):
    try:
        line = '%s %s' % (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), msg)
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > 262144:
            old = LOG_FILE.read_text().splitlines()[-500:]
            LOG_FILE.write_text('\\n'.join(old) + '\\n')
        with LOG_FILE.open('a') as f:
            f.write(line + '\\n')
    except Exception:
        pass


def _geo(ip):
    import time
    now = time.time()
    try:
        cache = json.loads(GEO_CACHE.read_text())
    except Exception:
        cache = {}
    ent = cache.get(ip)
    if isinstance(ent, dict) and now - ent.get('ts', 0) < GEO_TTL:
        return ent.get('geo') or None
    try:
        r = subprocess.run(
            ['curl', '-s', '-m', '5',
             'http://ip-api.com/json/%s?fields=status,country,countryCode' % ip],
            capture_output=True, timeout=8)
        d = json.loads(r.stdout.decode('utf-8', 'replace'))
        if d.get('status') == 'success':
            geo = {'cc': str(d.get('countryCode') or ''),
                   'country': str(d.get('country') or '')}
            cache[ip] = {'ts': int(now), 'geo': geo}
            if len(cache) > GEO_MAX:
                for k in sorted(cache, key=lambda k: cache[k].get('ts', 0))[:GEO_MAX // 4]:
                    cache.pop(k, None)
            try:
                GEO_CACHE.write_text(json.dumps(cache))
            except Exception:
                pass
            return geo
    except Exception:
        pass
    return None


def _journal_ban(ip, jail, cfg):
    # Дайджест-режим: бан → локальный журнал (без сети, без GeoIP).
    # Журнал — JSONL {"ts":…, "ip":…, "jail":…}; лимит fail2ban_digest.
    # journal_max из telegram.json (дефолт 5000, минимум 100) — при
    # превышении хвост обрезается (самые старые записи). Ошибка записи
    # НЕ мешает бану: fail2ban важнее уведомлений (канон install).
    try:
        dmax = 5000
        try:
            dmax = int((cfg.get('fail2ban_digest') or {}).get('journal_max') or 5000)
        except Exception:
            pass
        if dmax < 100:
            dmax = 100
        lines = []
        try:
            if JOURNAL_FILE.exists():
                lines = [l for l in JOURNAL_FILE.read_text().splitlines()
                         if l.strip()]
        except Exception:
            lines = []
        lines.append(json.dumps({'ts': int(datetime.now().timestamp()),
                                 'ip': ip, 'jail': jail}))
        if len(lines) > dmax:
            lines = lines[-dmax:]
        JOURNAL_FILE.parent.mkdir(parents=True, exist_ok=True)
        JOURNAL_FILE.write_text('\\n'.join(lines) + '\\n')
        _log('journal %s %s (+1, всего %d)' % (jail, ip, len(lines)))
    except Exception:
        pass


def main():
    if len(sys.argv) < 3:
        return
    ip, jail = sys.argv[1], sys.argv[2]
    try:
        cfg = json.loads(TG_CONFIG.read_text())
    except Exception:
        return
    token = str(cfg.get('token') or '')
    chat = str(cfg.get('chat_id') or '')
    if not token or not chat:
        return
    if not (cfg.get('events') or {}).get('fail2ban_ban', True):
        return
    # Дайджест-режим (кейс 28.12.2026: 60+ уведомлений за 40 минут от
    # сканер-подсетей): бан → журнал, сообщение одно, раз в сутки
    # (xray-f2b-digest.sh, время — fail2ban_digest.hour/min в меню
    # [5]→[9]→[4]). До сети и GeoIP не доходим — бан дешевле.
    if str((cfg.get('events') or {}).get('fail2ban_ban_mode') or '') == 'digest':
        _journal_ban(ip, jail, cfg)
        return
    # Заголовок «[имя · домен · IP]» — канон node_identity (tg_notify_event)
    import socket
    name = str(cfg.get('server_name') or '').strip() or socket.gethostname().split('.')[0]
    parts = [name]
    try:
        dom = str(json.loads(STATE_FILE.read_text()).get('domain') or '').strip()
        if dom and dom.lower() != name.lower():
            parts.append(dom)
    except Exception:
        pass
    sip = str(cfg.get('server_ip') or '').strip()
    if sip:
        parts.append(sip)
    header = '[' + ' \u00b7 '.join(parts) + ']'
    geo_s = ''
    geo = _geo(ip)
    if geo:
        flag = ''.join(chr(0x1F1E6 + ord(c) - 65)
                       for c in (geo.get('cc') or '') if 'A' <= c <= 'Z')
        country = geo.get('country') or ''
        if flag or country:
            geo_s = (' ' + flag + ' ' + country).rstrip()
    ts = datetime.now().strftime('%d.%m.%Y %H:%M')
    text = ('\U0001f6e1\ufe0f <b>' + header + '</b> Fail2Ban забанил IP ' + ip
            + geo_s + ' (jail: ' + jail + ')\\n<i>' + ts + '</i>')
    cmd = ['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', '-m', '10']
    proxy = str(cfg.get('proxy') or '').strip()
    if proxy:
        cmd += ['-x', proxy]
    cmd += ['https://api.telegram.org/bot' + token + '/sendMessage',
            '-d', 'chat_id=' + chat,
            '-d', 'text=' + text,
            '-d', 'parse_mode=HTML']
    code = '000'
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=15)
        code = (r.stdout or b'').decode('utf-8', 'replace').strip() or '000'
    except Exception:
        pass
    _log('%s %s -> HTTP %s' % (jail, ip, code))


if __name__ == '__main__':
    main()
'''


#  Cron-тик дайджеста: скрипт сам решает, пора ли (hour/min читаются из
#  telegram.json при каждом запуске — смена времени НЕ требует правки
#  крона). Интервал 5 мин = фактическое время отправки в пределах
#  [hour:min .. hour:min+5).
_F2B_DIGEST_CRON_TEXT = """\
# chimera-f2b-digest — суточный TG-дайджест банов fail2ban (Chimera).
# Режим digest включается меню [5]→[9]→[4] (events.fail2ban_ban_mode);
# время отправки — fail2ban_digest.hour/min в telegram.json, скрипт
# читает его при каждом запуске — этот файл менять не нужно.
*/5 * * * * root /usr/local/bin/xray-f2b-digest.sh >/dev/null 2>&1
"""


def _f2b_digest_script_body() -> str:
    """Текст автономного скрипта /usr/local/bin/xray-f2b-digest.sh.

    Отправитель суточного дайджеста банов (режим digest, кейс 28.12.2026:
    после включения мгновенных уведы владелец получил 60+ сообщений
    за 40 минут — каждый бан = отдельное сообщение):
      • тик каждые 5 мин из /etc/cron.d/chimera-f2b-digest; пора ли —
        решает сам (_due: локальное время >= hour:min сегодняшнего дня
        и последний дайджест был ДО этого момента);
      • агрегирует журнал f2b_digest_journal.jsonl (его копит
        xray-f2b-notify.sh в digest-режиме): всего/уникальные IP,
        разбивка по джейлам, топ подсетей (/p4 v4, /p6 v6), топ IP
        с повторами и GeoIP-флагами (общий кеш с мгновенными уведами);
      • формат — бокс в <pre> (канон рамок TUI): ширина box_width,
        заголовок title, лимиты списков — всё из telegram.json
        fail2ban_digest (меню [5]→[9]→[4]);
      • пустой журнал → тихий выход (день закрывается last_sent) или
        «0 банов» при empty_send=true;
      • сбой отправки (HTTP != 200) → журнал НЕ чистится, повтор
        следующим тиком; баны дороже уведов — потерять журнал нельзя;
      • --force — отправить сейчас, игнорируя расписание (тест из
        меню [5]→[9]→[4], явное действие человека);
      • автономность — канон xray-tg-monitor.sh v2: telegram.json при
        каждом запуске, без import chimera, лог с самортизацией.
    """
    return '''#!/usr/bin/env python3
# xray-f2b-digest (Chimera) — суточный TG-дайджест банов fail2ban.
# Ставится install_f2b_notify() (меню [5]→[9] / main.py --f2b-notify on);
# тик каждые 5 мин из /etc/cron.d/chimera-f2b-digest. Пора ли — решает
# сам по hour:min из telegram.json (читается при каждом запуске — смена
# времени НЕ требует переустановки крона). Баны в журнал пишет
# xray-f2b-notify.sh (events.fail2ban_ban_mode='digest', меню [5]→[9]→[4]).
# --force — отправить сейчас, игнорируя расписание (тест из меню).

import ipaddress
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

TG_CONFIG    = Path('/var/lib/xray-installer/telegram.json')
STATE_FILE   = Path('/var/lib/xray-installer/state.json')
GEO_CACHE    = Path('/var/lib/xray-installer/f2b_notify_geo.json')
JOURNAL_FILE = Path('/var/lib/xray-installer/f2b_digest_journal.jsonl')
DIGEST_STATE = Path('/var/lib/xray-installer/f2b_digest_state.json')
LOG_FILE     = Path('/var/log/xray-f2b-digest.log')
GEO_TTL = 7 * 86400
GEO_MAX = 2000

# Канон-дефолты дайджеста — синхронен с fail2ban_setup.
# _F2B_DIGEST_DEFAULTS (сверяет test_fail2ban_digest): скрипт автономен
# и живёт без import chimera, поэтому словарь продублирован.
DEFAULTS = {
    'hour': 9, 'min': 0, 'empty_send': False,
    'top_ips': 10, 'top_subnets': 5,
    'subnet_v4': 24, 'subnet_v6': 48,
    'group_by_jail': True, 'geo': True,
    'title': 'Fail2Ban — дайджест банов',
    'box_width': 36, 'journal_max': 5000,
}


def _log(msg):
    try:
        line = '%s %s' % (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), msg)
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > 262144:
            old = LOG_FILE.read_text().splitlines()[-500:]
            LOG_FILE.write_text('\\n'.join(old) + '\\n')
        with LOG_FILE.open('a') as f:
            f.write(line + '\\n')
    except Exception:
        pass


def _dcfg(cfg):
    # Конфиг дайджеста: telegram.json fail2ban_digest поверх дефолтов,
    # нормализация — битые значения тихо заменяются дефолтом (канон
    # меню: границы те же, что в do_manage_f2b_digest).
    d = dict(DEFAULTS)
    raw = cfg.get('fail2ban_digest') or {}
    if isinstance(raw, dict):
        d.update(dict((k, v) for k, v in raw.items() if k in DEFAULTS))
    try:
        d['hour'] = max(0, min(23, int(d['hour'])))
    except Exception:
        d['hour'] = DEFAULTS['hour']
    try:
        d['min'] = max(0, min(59, int(d['min'])))
    except Exception:
        d['min'] = DEFAULTS['min']
    for k in ('top_ips', 'top_subnets', 'box_width', 'journal_max'):
        try:
            d[k] = max(0, int(d[k]))
        except Exception:
            d[k] = DEFAULTS[k]
    d['top_ips'] = min(50, d['top_ips'])
    d['top_subnets'] = min(20, d['top_subnets'])
    d['box_width'] = max(28, min(64, d['box_width']))
    try:
        p = int(d['subnet_v4'])
        if not 8 <= p <= 32:
            p = DEFAULTS['subnet_v4']
    except Exception:
        p = DEFAULTS['subnet_v4']
    d['subnet_v4'] = p
    try:
        p = int(d['subnet_v6'])
        if not 16 <= p <= 128:
            p = DEFAULTS['subnet_v6']
    except Exception:
        p = DEFAULTS['subnet_v6']
    d['subnet_v6'] = p
    for k in ('empty_send', 'group_by_jail', 'geo'):
        d[k] = bool(d[k])
    d['title'] = str(d['title'] or DEFAULTS['title']).strip() or DEFAULTS['title']
    return d


def _geo(ip):
    # Общий кеш с мгновенными уведами (xray-f2b-notify.sh): флаг страны
    # для топ-IP, best-effort ip-api.com, сбой = без гео.
    import time
    now = time.time()
    try:
        cache = json.loads(GEO_CACHE.read_text())
    except Exception:
        cache = {}
    ent = cache.get(ip)
    if isinstance(ent, dict) and now - ent.get('ts', 0) < GEO_TTL:
        return ent.get('geo') or None
    try:
        r = subprocess.run(
            ['curl', '-s', '-m', '5',
             'http://ip-api.com/json/%s?fields=status,country,countryCode' % ip],
            capture_output=True, timeout=8)
        d = json.loads(r.stdout.decode('utf-8', 'replace'))
        if d.get('status') == 'success':
            geo = {'cc': str(d.get('countryCode') or ''),
                   'country': str(d.get('country') or '')}
            cache[ip] = {'ts': int(now), 'geo': geo}
            if len(cache) > GEO_MAX:
                for k in sorted(cache, key=lambda k: cache[k].get('ts', 0))[:GEO_MAX // 4]:
                    cache.pop(k, None)
            try:
                GEO_CACHE.write_text(json.dumps(cache))
            except Exception:
                pass
            return geo
    except Exception:
        pass
    return None


def _flag(geo):
    # Флаг страны из countryCode: NL → 🇳🇱 (канон мгновенных уведов).
    out = ''
    for c in str((geo or {}).get('cc') or ''):
        if 'A' <= c <= 'Z':
            out += chr(0x1F1E6 + ord(c) - 65)
    return out


def _dlen(s):
    # Display-ширина для моноширинного бокса: emoji = 2, флаг страны —
    # ПАРА региональных индикаторов, рендерится одним глифом (2, не 4).
    w = 0
    i = 0
    n = len(s)
    while i < n:
        o = ord(s[i])
        if 0x1F1E6 <= o <= 0x1F1FF:
            w += 2
            i += 2
            continue
        w += 2 if o >= 0x1F000 else 1
        i += 1
    return w


def _fmt_count(n):
    # 12345 → '12 345' — типографика больших чисел отчёта.
    s = str(int(n))
    parts = []
    while s:
        parts.append(s[-3:])
        s = s[:-3]
    return ' '.join(reversed(parts))


def _row(text, width):
    # Строка бокса: │ text… │ — обрезка по display-ширине с '…'.
    if _dlen(text) > width - 2:
        out = ''
        for ch in text:
            if _dlen(out + ch) > width - 3:
                break
            out += ch
        text = out + '…'
    pad = width - _dlen(text) - 1
    return '│ ' + text + ' ' * max(1, pad) + '│'


def _two(left, right, width):
    # Строка вида 'left … right': правая колонка прижата вправо
    # (счётчики банов выравниваются по вертикали).
    if _dlen(left) + _dlen(right) + 4 > width:
        out = ''
        for ch in left:
            if _dlen(out + ch) > width - _dlen(right) - 4:
                break
            out += ch
        left = out
    gap = width - _dlen(left) - _dlen(right) - 3
    return left + ' ' * max(1, gap) + right


def _subnet(ip, p4, p6):
    # Подсеть бана: /p4 для IPv4, /p6 для IPv6 (настройки из меню).
    try:
        a = ipaddress.ip_address(str(ip))
        p = p4 if a.version == 4 else p6
        return str(ipaddress.ip_network('%s/%d' % (a, p), strict=False))
    except Exception:
        return None


def _read_journal():
    # Журнал — JSONL, битые строки пропускаются (анти-курьёз).
    entries = []
    try:
        if JOURNAL_FILE.exists():
            for line in JOURNAL_FILE.read_text().splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except Exception:
                    continue
                if isinstance(e, dict):
                    entries.append(e)
    except Exception:
        pass
    return entries


def _read_state():
    try:
        st = json.loads(DIGEST_STATE.read_text())
        return st if isinstance(st, dict) else {}
    except Exception:
        return {}


def _write_state(**kw):
    try:
        st = _read_state()
        st.update(kw)
        DIGEST_STATE.parent.mkdir(parents=True, exist_ok=True)
        DIGEST_STATE.write_text(json.dumps(st))
    except Exception:
        pass


def _due(dcfg):
    # Пора ли: локальное время перевалило за hour:min СЕГОДНЯ и
    # последний дайджест был ДО этого момента. Тики каждые 5 мин —
    # фактическая отправка = первый тик после hour:min.
    now = datetime.now()
    dt = now.replace(hour=dcfg['hour'], minute=dcfg['min'],
                     second=0, microsecond=0)
    if now < dt:
        return False
    try:
        last = float(_read_state().get('last_sent') or 0)
    except Exception:
        last = 0.0
    return last < dt.timestamp()


def _aggregate(entries, dcfg):
    # Счётчики: джейлы, повторы IP, подсети, границы периода.
    jails = {}
    ips = {}
    subnets = {}
    first_ts = None
    last_ts = None
    for e in entries:
        try:
            ts = int(e.get('ts') or 0)
        except Exception:
            ts = 0
        ip = str(e.get('ip') or '?')
        jail = str(e.get('jail') or '?')
        if first_ts is None or ts < first_ts:
            first_ts = ts
        if last_ts is None or ts > last_ts:
            last_ts = ts
        jails[jail] = jails.get(jail, 0) + 1
        ips[ip] = ips.get(ip, 0) + 1
        sn = _subnet(ip, dcfg['subnet_v4'], dcfg['subnet_v6'])
        if sn:
            subnets[sn] = subnets.get(sn, 0) + 1
    return jails, ips, subnets, first_ts, last_ts


def _header(cfg):
    # Заголовок «[имя · домен · IP]» — канон node_identity (tg_notify_event
    # и xray-f2b-notify.sh): одинаковый отправитель у всех сообщений ноды.
    import socket
    name = str(cfg.get('server_name') or '').strip() or socket.gethostname().split('.')[0]
    parts = [name]
    try:
        dom = str(json.loads(STATE_FILE.read_text()).get('domain') or '').strip()
        if dom and dom.lower() != name.lower():
            parts.append(dom)
    except Exception:
        pass
    sip = str(cfg.get('server_ip') or '').strip()
    if sip:
        parts.append(sip)
    return '[' + ' \\u00b7 '.join(parts) + ']'


def _render(cfg, dcfg, entries, last_sent):
    # Бокс в <pre> — канон рамок TUI; ширина/заголовок/лимиты — конфиг.
    # Возвращает (текст сообщения HTML, всего банов).
    import html as _html
    W = dcfg['box_width']
    jails, ips, subnets, first_ts, last_ts = _aggregate(entries, dcfg)
    total = len(entries)
    now = datetime.now()
    rows = []

    def row(t):
        rows.append(_row(t, W))

    start_ts = last_sent or first_ts
    if start_ts:
        t_from = datetime.fromtimestamp(float(start_ts)).strftime('%d.%m %H:%M')
    else:
        t_from = now.strftime('%d.%m %H:%M')
    t_to = now.strftime('%d.%m %H:%M')
    row('Период:  %s → %s' % (t_from, t_to))
    row('Банов: %s · IP: %s' % (_fmt_count(total), _fmt_count(len(ips))))
    if total == 0:
        row('За период банов не было.')
    if dcfg['group_by_jail'] and jails:
        row('')
        row('Джейлы:')
        cw = _dlen(_fmt_count(max(jails.values())))
        ordered = sorted(jails.items(), key=lambda kv: (-kv[1], kv[0]))
        for jail, n in ordered[:20]:
            row('  ' + _two(jail, _fmt_count(n).rjust(cw), W - 2))
        if len(ordered) > 20:
            row('  … ещё %s' % _fmt_count(len(ordered) - 20))
    if dcfg['top_subnets'] and subnets:
        row('')
        row('Топ подсети (/%s v4, /%s v6):' % (dcfg['subnet_v4'], dcfg['subnet_v6']))
        cw = _dlen(_fmt_count(max(subnets.values())))
        ordered = sorted(subnets.items(), key=lambda kv: (-kv[1], str(kv[0])))
        for sn, n in ordered[:dcfg['top_subnets']]:
            row('  ' + _two(sn, _fmt_count(n).rjust(cw), W - 2))
    if dcfg['top_ips'] and ips:
        row('')
        row('Топ IP (повторы):')
        ordered = sorted(ips.items(), key=lambda kv: (-kv[1], kv[0]))
        for ip, n in ordered[:dcfg['top_ips']]:
            right = '×%s' % _fmt_count(n)
            if dcfg['geo']:
                g = _flag(_geo(ip))
                if g:
                    right = g + ' ' + right
            row('  ' + _two(ip, right, W - 2))
    box = '┌' + '─' * W + '┐' + '\\n' + '\\n'.join(rows) + '\\n' + '└' + '─' * W + '┘'
    title = _html.escape(dcfg['title'])
    text = ('\\U0001f6e1\\ufe0f <b>' + _header(cfg) + ' ' + title + '</b>\\n'
            + '<pre>' + box + '</pre>\\n<i>'
            + now.strftime('%d.%m.%Y %H:%M')
            + ' · дайджест раз в сутки · меню [5]→[9]→[4]</i>')
    return text, total


def _send(cfg, token, chat, text):
    # curl-канон xray-f2b-notify.sh: прокси, таймаут, HTTP-код наружу.
    cmd = ['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', '-m', '15']
    proxy = str(cfg.get('proxy') or '').strip()
    if proxy:
        cmd += ['-x', proxy]
    cmd += ['https://api.telegram.org/bot' + token + '/sendMessage',
            '-d', 'chat_id=' + chat,
            '-d', 'text=' + text,
            '-d', 'parse_mode=HTML']
    code = '000'
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=25)
        code = (r.stdout or b'').decode('utf-8', 'replace').strip() or '000'
    except Exception:
        pass
    return code


def main():
    force = '--force' in sys.argv
    for a in sys.argv[1:]:
        if a not in ('--force',):
            return
    try:
        cfg = json.loads(TG_CONFIG.read_text())
    except Exception:
        return
    token = str(cfg.get('token') or '')
    chat = str(cfg.get('chat_id') or '')
    if not token or not chat:
        return
    events = cfg.get('events') or {}
    if not events.get('fail2ban_ban', True):
        return
    dcfg = _dcfg(cfg)
    if not force:
        if str(events.get('fail2ban_ban_mode') or 'instant') != 'digest':
            return
        if not _due(dcfg):
            return
    entries = _read_journal()
    total = len(entries)
    if total == 0 and not dcfg['empty_send'] and not force:
        # Нечего слать; день закрываем (last_sent=now), чтобы тики
        # не перечитали журнал впустую до следующего часа отправки.
        _write_state(last_sent=datetime.now().timestamp(),
                     last_count=0, last_status='empty')
        return
    last_sent = _read_state().get('last_sent')
    text, total = _render(cfg, dcfg, entries, last_sent)
    code = _send(cfg, token, chat, text)
    if code == '200':
        try:
            JOURNAL_FILE.unlink(missing_ok=True)
        except Exception:
            try:
                JOURNAL_FILE.write_text('')
            except Exception:
                pass
        _write_state(last_sent=datetime.now().timestamp(),
                     last_count=total, last_status='sent')
        _log('digest sent: %s bans -> HTTP %s' % (total, code))
    else:
        # Журнал НЕ чистим — следующий тик (через 5 мин) повторит;
        # потерять баны дороже, чем продублировать дайджест.
        _write_state(last_status='failed', last_code=str(code),
                     last_count=total)
        _log('digest FAILED: %s bans -> HTTP %s (журнал сохранён)'
             % (total, code))


if __name__ == '__main__':
    main()
'''


# ── Конфиг дайджеста: чтение/запись в telegram.json ──────────────────────────
def _f2b_digest_normalize(d: dict) -> dict:
    """Нормализация конфига дайджеста (та же логика в автономном скрипте).

    Битые значения тихо заменяются дефолтом; границы — канон меню
    do_manage_f2b_digest. Возвращает НОВЫЙ словарь, вход не мутируется.
    """
    out = dict(_F2B_DIGEST_DEFAULTS)
    out.update({k: v for k, v in d.items()
                if k in _F2B_DIGEST_DEFAULTS})
    try:
        out["hour"] = max(0, min(23, int(out["hour"])))
    except Exception:
        out["hour"] = _F2B_DIGEST_DEFAULTS["hour"]
    try:
        out["min"] = max(0, min(59, int(out["min"])))
    except Exception:
        out["min"] = _F2B_DIGEST_DEFAULTS["min"]
    for k in ("top_ips", "top_subnets", "box_width", "journal_max"):
        try:
            out[k] = max(0, int(out[k]))
        except Exception:
            out[k] = _F2B_DIGEST_DEFAULTS[k]
    out["top_ips"] = min(50, out["top_ips"])
    out["top_subnets"] = min(20, out["top_subnets"])
    out["box_width"] = max(28, min(64, out["box_width"]))
    # floor 100 — тот же, что в _journal_ban автономного скрипта (защита
    # от slice-бага [-0:] и бессмысленных «0 банов в журнале»)
    out["journal_max"] = max(100, out["journal_max"])
    try:
        p = int(out["subnet_v4"])
        if not 8 <= p <= 32:
            p = _F2B_DIGEST_DEFAULTS["subnet_v4"]
    except Exception:
        p = _F2B_DIGEST_DEFAULTS["subnet_v4"]
    out["subnet_v4"] = p
    try:
        p = int(out["subnet_v6"])
        if not 16 <= p <= 128:
            p = _F2B_DIGEST_DEFAULTS["subnet_v6"]
    except Exception:
        p = _F2B_DIGEST_DEFAULTS["subnet_v6"]
    out["subnet_v6"] = p
    for k in ("empty_send", "group_by_jail", "geo"):
        out[k] = bool(out[k])
    out["title"] = (str(out["title"] or "").strip()
                    or _F2B_DIGEST_DEFAULTS["title"])
    return out


def f2b_digest_config() -> dict:
    """Конфиг дайджеста: telegram.json fail2ban_digest + канон-дефолты.

    Для меню/CLI/статуса; нормализация — _f2b_digest_normalize.
    """
    raw: dict = {}
    try:
        cfg = json.loads(_TG_NOTIF_FILE.read_text())
        r = cfg.get("fail2ban_digest")
        if isinstance(r, dict):
            raw = r
    except Exception:
        pass
    return _f2b_digest_normalize(raw)


def f2b_digest_set_config(**updates) -> bool:
    """Записать ключи конфига дайджеста в telegram.json (read-modify-write).

    Остальные ключи (token/chat_id/events/…) сохраняются; формат записи —
    канон tg_save (indent=2, ensure_ascii=False, chmod 600).
    """
    updates = {k: v for k, v in updates.items()
               if k in _F2B_DIGEST_DEFAULTS}
    if not updates:
        return False
    try:
        cfg: dict = {}
        if _TG_NOTIF_FILE.exists():
            cfg = json.loads(_TG_NOTIF_FILE.read_text())
            if not isinstance(cfg, dict):
                cfg = {}
        cur = cfg.get("fail2ban_digest")
        cur = dict(cur) if isinstance(cur, dict) else {}
        cur.update(updates)
        cfg["fail2ban_digest"] = _f2b_digest_normalize(cur)
        _TG_NOTIF_FILE.parent.mkdir(parents=True, exist_ok=True)
        _TG_NOTIF_FILE.write_text(
            json.dumps(cfg, indent=2, ensure_ascii=False))
        _TG_NOTIF_FILE.chmod(0o600)
        return True
    except Exception:
        return False


def f2b_digest_mode() -> str:
    """Текущий режим уведомлений о банах: 'instant' | 'digest'.

    Мастер-флаг events.fail2ban_ban отдельно (off гасит оба режима);
    отсутствующий fail2ban_ban_mode = 'instant' (обратная совместимость).
    """
    try:
        cfg = json.loads(_TG_NOTIF_FILE.read_text())
        ev = cfg.get("events") or {}
    except Exception:
        return "instant"
    return ("digest"
            if str(ev.get("fail2ban_ban_mode") or "").lower() == "digest"
            else "instant")


def f2b_digest_set_mode(mode: str) -> bool:
    """Переключить режим уведомлений о банах (digest | instant).

    Пишет events.fail2ban_ban_mode в telegram.json (read-modify-write,
    остальные ключи сохраняются). Мастер-флаг events.fail2ban_ban не
    трогает: off остаётся off, включение режима ≠ включение события.
    """
    mode = str(mode or "").strip().lower()
    if mode not in ("digest", "instant"):
        return False
    try:
        cfg: dict = {}
        if _TG_NOTIF_FILE.exists():
            cfg = json.loads(_TG_NOTIF_FILE.read_text())
            if not isinstance(cfg, dict):
                cfg = {}
        ev = cfg.get("events")
        ev = dict(ev) if isinstance(ev, dict) else {}
        ev["fail2ban_ban_mode"] = mode
        cfg["events"] = ev
        _TG_NOTIF_FILE.parent.mkdir(parents=True, exist_ok=True)
        _TG_NOTIF_FILE.write_text(
            json.dumps(cfg, indent=2, ensure_ascii=False))
        _TG_NOTIF_FILE.chmod(0o600)
        return True
    except Exception:
        return False


def f2b_digest_journal_info() -> dict:
    """Сводка журнала дайджеста для меню и статуса (без отправки)."""
    info: dict = {"entries": 0, "first_ts": None, "last_ts": None,
                  "unique_ips": 0}
    try:
        if _F2B_DIGEST_JOURNAL.exists():
            ips = set()
            for line in _F2B_DIGEST_JOURNAL.read_text().splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except Exception:
                    continue
                if not isinstance(e, dict):
                    continue
                info["entries"] += 1
                ips.add(str(e.get("ip") or "?"))
                try:
                    ts = int(e.get("ts") or 0)
                except Exception:
                    ts = 0
                if info["first_ts"] is None or ts < info["first_ts"]:
                    info["first_ts"] = ts
                if info["last_ts"] is None or ts > info["last_ts"]:
                    info["last_ts"] = ts
            info["unique_ips"] = len(ips)
    except Exception:
        pass
    return info


#  Action-конфиг: norestored=true — баны, восстановленные из sqlite-БД после
#  рестарта fail2ban, НЕ дёргают actionban (анти-спам: до сотен уведомлений
#  за рестарт на живых нодах; проверено на fail2ban 1.1.0 — 72 бана → 0).
_F2B_ACTION_TEXT = """\
# Chimera: TG-уведомления о банах fail2ban (штатный мониторинг).
# Управление: main.py --f2b-notify on|off|status (меню [5] -> [9]).
# norestored=true: рестарт восстанавливает баны из sqlite-БД — повторные
# уведомления о уже забаненных не шлём (анти-спам).
[Definition]
norestored = true
actionstart =
actionstop =
actionban = /usr/local/bin/xray-f2b-notify.sh <ip> <name>
actionunban =
"""

#  Обвязка джейлов: [DEFAULT] добавляет action chimera-telegram ко ВСЕМ
#  джейлам (в т.ч. появившимся вне Chimera), базовый banaction %(action_)s
#  (iptables/nftables по дистрибутиву) сохраняется. Отдельный файл —
#  регенерация xray-reality.conf его не трогает, удаление = отключение.
_F2B_JAIL_OVERRIDE_TEXT = """\
# Chimera: TG-уведомления о банах fail2ban — action-обвязка всех джейлов.
# Базовый banaction (%(action_)s) сохраняется, chimera-telegram добавляется.
# ВАЖНО: применение изменений требует systemctl restart fail2ban —
# reload действия не пересоздаёт (проверено на fail2ban 1.1.0).
[DEFAULT]
action = %(action_)s
         chimera-telegram
"""


def install_f2b_notify(restart: bool = True) -> bool:
    """Ставит TG-уведомления о банах fail2ban (меню [5]→[9] / --f2b-notify on).

    Пять артефактов:
      • /etc/fail2ban/action.d/chimera-telegram.conf — action (norestored);
      • /usr/local/bin/xray-f2b-notify.sh — автономный скрипт отправки
        (в digest-режиме — журнализация банов);
      • /etc/fail2ban/jail.d/chimera-tg-notify.conf — [DEFAULT]-обвязка;
      • /usr/local/bin/xray-f2b-digest.sh — отправитель суточного дайджеста
        (спит, пока режим instant; код не меняется на нодах при выкле —
        дайджест включается меню [5]→[9]→[4], без переустановки);
      • /etc/cron.d/chimera-f2b-digest — тик каждые 5 мин; пора ли —
        решает скрипт по telegram.json (дороже — рестарт fail2ban не нужен).

    Применение: fail2ban-client -t (валидация) → systemctl restart fail2ban
    (reload действия НЕ пересоздаёт). Провал валидации или нездоровье
    fail2ban после рестарта → откат ВСЕХ артефактов (защита от бана
    важнее уведов). Digest-артефакты конфиг fail2ban не трогают —
    ставятся/удаляются в одной связке с action для атомарности.
    """
    core = _core_module()
    _run          = core._run
    info          = core.info
    warn          = core.warn
    success       = core.success
    command_exists = core.command_exists

    if not command_exists("fail2ban-server"):
        warn("Fail2ban не установлен — уведомления о банах ставить некуда")
        return False

    info("Установка TG-уведомлений о банах fail2ban...")
    _artifacts = (_F2B_ACTION_CONF, _F2B_NOTIFY_SCRIPT, _F2B_JAIL_OVERRIDE,
                  _F2B_DIGEST_SCRIPT, _F2B_DIGEST_CRON)
    try:
        _F2B_ACTION_CONF.parent.mkdir(parents=True, exist_ok=True)
        _F2B_JAIL_OVERRIDE.parent.mkdir(parents=True, exist_ok=True)
        _F2B_NOTIFY_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
        _F2B_DIGEST_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
        _F2B_DIGEST_CRON.parent.mkdir(parents=True, exist_ok=True)
        _F2B_ACTION_CONF.write_text(_F2B_ACTION_TEXT)
        _F2B_NOTIFY_SCRIPT.write_text(_f2b_notify_script_body())
        _F2B_NOTIFY_SCRIPT.chmod(0o755)
        _F2B_JAIL_OVERRIDE.write_text(_F2B_JAIL_OVERRIDE_TEXT)
        _F2B_DIGEST_SCRIPT.write_text(_f2b_digest_script_body())
        _F2B_DIGEST_SCRIPT.chmod(0o755)
        _F2B_DIGEST_CRON.write_text(_F2B_DIGEST_CRON_TEXT)
        _F2B_DIGEST_CRON.chmod(0o644)
    except Exception as e:
        warn(f"Не удалось написать артефакты action: {e}")
        return False

    # Валидация конфига ДО рестарта: битый action не должен ронять fail2ban
    # (timeout не передаём: у ядрового _run нет такого параметра)
    r = _run(["fail2ban-client", "-t"], capture=True, check=False)
    out = ((r.stdout or "") + (r.stderr or "")).strip()
    if r.returncode != 0 or "OK" not in out:
        for p in _artifacts:
            p.unlink(missing_ok=True)
        reason = out.splitlines()[-1][:160] if out else "без вывода"
        warn(f"fail2ban-client -t не прошёл ({reason}) — артефакты откачены")
        return False

    if restart:
        # reload не пересоздаёт actions (проверено на fail2ban 1.1.0) —
        # только restart; баны переживают его через sqlite-БД, restored-баны
        # не уведомляются (norestored=true)
        _run(["systemctl", "restart", "fail2ban"], check=False, quiet=True)
        time.sleep(3)
        a = _run(["systemctl", "is-active", "fail2ban"], capture=True, check=False)
        if (a.stdout or "").strip() != "active":
            # fail2ban важнее уведомлений: откат и повторный рестарт
            for p in _artifacts:
                p.unlink(missing_ok=True)
            _run(["systemctl", "restart", "fail2ban"], check=False, quiet=True)
            time.sleep(2)
            warn("Fail2ban не поднялся с action — артефакты откачены, "
                 "fail2ban перезапущен без них (см. journalctl -u fail2ban -n 20)")
            return False

    success("TG-уведомления о банах fail2ban установлены "
            "(action chimera-telegram, все джейлы; дайджест-инфра — ")
    success("в спящем режиме instant, включение — меню [5]→[9]→[4])")
    return True


def remove_f2b_notify() -> bool:
    """Удаляет action-обвязку уведомлений о банах (--f2b-notify off).

    Вместе с digest-артефактами: скрипт, cron, журнал и state (данные
    дайджеста без action бессмысленны). Логи остаются (канон: доказа-
    тельная база отправок при удалении функции).
    """
    core = _core_module()
    _run     = core._run
    warn     = core.warn
    success  = core.success

    for p in (_F2B_JAIL_OVERRIDE, _F2B_ACTION_CONF, _F2B_NOTIFY_SCRIPT,
              _F2B_GEO_CACHE, _F2B_DIGEST_CRON, _F2B_DIGEST_SCRIPT,
              _F2B_DIGEST_JOURNAL, _F2B_DIGEST_STATE):
        p.unlink(missing_ok=True)

    r = _run(["systemctl", "is-active", "fail2ban"], capture=True, check=False)
    if (r.stdout or "").strip() == "active":
        _run(["systemctl", "restart", "fail2ban"], check=False, quiet=True)
        time.sleep(2)
    success("TG-уведомления о банах fail2ban отключены "
            "(action + дайджест удалены)")
    return True


def f2b_notify_status() -> dict:
    """Сводка состояния уведомлений о банах (для меню и --f2b-notify status).

    Кроме базовых ключей — дайджест: режим, время, cron, журнал,
    последний результат (sent/empty/failed).
    """
    st = {
        "files":        bool(_F2B_ACTION_CONF.exists() and
                              _F2B_NOTIFY_SCRIPT.exists() and
                              _F2B_JAIL_OVERRIDE.exists()),
        "tg_configured": False,
        "event_enabled": True,
        "f2b_active":    False,
        "mode":         "instant",
        "digest_time":   "09:00",
        "digest_installed": False,
        "digest_journal":  0,
        "digest_last":     None,
    }
    try:
        cfg = json.loads(_TG_NOTIF_FILE.read_text())
        st["tg_configured"] = bool(cfg.get("token") and cfg.get("chat_id"))
        st["event_enabled"] = bool((cfg.get("events") or {})
                                    .get("fail2ban_ban", True))
    except Exception:
        pass
    st["mode"] = f2b_digest_mode()
    try:
        d = f2b_digest_config()
        st["digest_time"] = "%02d:%02d" % (d["hour"], d["min"])
    except Exception:
        pass
    st["digest_installed"] = bool(_F2B_DIGEST_SCRIPT.exists()
                                  and _F2B_DIGEST_CRON.exists())
    st["digest_journal"] = f2b_digest_journal_info()["entries"]
    try:
        ds = json.loads(_F2B_DIGEST_STATE.read_text())
        if isinstance(ds, dict):
            st["digest_last"] = {
                "ts": ds.get("last_sent"),
                "count": ds.get("last_count"),
                "status": ds.get("last_status"),
            }
    except Exception:
        pass
    try:
        r = _core_module()._run(["systemctl", "is-active", "fail2ban"],
                                capture=True, check=False)
        st["f2b_active"] = (r.stdout or "").strip() == "active"
    except Exception:
        pass
    return st


def do_manage_f2b_notify() -> None:
    """Меню: TG-уведомления о банах fail2ban (меню [5] → [9])."""
    core = _core_module()
    _run        = core._run
    info        = core.info
    warn        = core.warn
    _box_top    = core._box_top
    _box_row    = core._box_row
    _box_item   = core._box_item
    _box_bottom = core._box_bottom
    _box_sep    = core._box_sep
    # регрессия NameError (латентный баг HEAD e11ce59: меню [5]→[9] падало
    # «Меню недоступно» на _box_back без импорта; поймано тест-прогоном
    # подменю дайджеста 28.12) — импортируем и в родителе, и в подменю
    _box_back   = core._box_back
    _BOX_W      = core._BOX_W
    BLUE = core.BLUE
    CYAN = core.CYAN
    DIM  = core.DIM
    GREEN = core.GREEN
    NC   = core.NC
    YELLOW = core.YELLOW

    while True:
        os.system("clear")
        st = f2b_notify_status()
        installed = st["files"]
        digest = st["mode"] == "digest"

        print()
        _box_top("🛡️  FAIL2BAN — УВЕДОМЛЕНИЯ О БАНАХ")
        if digest:
            _box_row(f"  {DIM}Режим дайджеста: баны копятся в журнал,{NC}")
            _box_row(f"  {DIM}одно сообщение в сутки ({st['digest_time']}).{NC}")
        else:
            _box_row(f"  {DIM}Мгновенные TG-уведы о каждом бане (все джейлы).{NC}")
        _box_row(f"  {DIM}Шлёт бот из telegram.json (меню [5] → [1]).{NC}")
        _box_sep()
        _box_row(f"  Action:          {(GREEN + 'установлен') if installed else (DIM + 'не установлен')}{NC}")
        _box_row(f"  TG-конфиг:       {(GREEN + 'задан') if st['tg_configured'] else (YELLOW + 'НЕ задан [5]→[1]')}{NC}")
        _box_row(f"  Событие вкл/выкл: {(GREEN + 'вкл') if st['event_enabled'] else (DIM + 'выкл')}{NC}"
                 f"  {DIM}(меню [5] → [3]){NC}")
        _box_row(f"  Fail2ban:        {(GREEN + 'активен') if st['f2b_active'] else (YELLOW + 'не активен')}{NC}")
        _box_row(f"  Режим:           {(CYAN + 'дайджест ' + st['digest_time']) if digest else (GREEN + 'мгновенные')}{NC}"
                 f"  {DIM}(пункт 4){NC}")
        if digest and installed:
            _box_row(f"  Журнал:          {st['digest_journal']} бан(ов) ждёт дайджест{NC}")
            dl = st.get("digest_last")
            if dl and dl.get("ts"):
                _when = time.strftime("%d.%m %H:%M", time.localtime(dl["ts"]))
                _st_color = (GREEN if dl.get("status") == "sent"
                             else DIM if dl.get("status") == "empty"
                             else YELLOW)
                _st_txt = {"sent": "отправлен",
                           "empty": "пусто",
                           "failed": "ОШИБКА отправки"}.get(
                              str(dl.get("status")), str(dl.get("status")))
                _box_row(f"  Последний:        {_when} — "
                         f"{_st_color}{dl.get('count', '?')} бан(ов), {_st_txt}{NC}")
        if installed and _F2B_NOTIFY_LOG.exists():
            try:
                lines = _F2B_NOTIFY_LOG.read_text().splitlines()[-3:]
                if lines:
                    _box_row(f"  {DIM}Последние отправки:{NC}")
                    for l in lines:
                        if len(l) > _BOX_W - 6:
                            l = l[:_BOX_W - 7] + "…"
                        _box_row(f"    {DIM}{l}{NC}")
            except Exception:
                pass
        _box_sep()
        if not installed:
            _box_item("1", "Установить уведомления (action + скрипт)")
        else:
            _box_item("1", "Переустановить (обновить скрипт/action)")
            _box_item("2", f"{YELLOW}Отключить и удалить action{NC}")
            _box_item("3", "🧪 Тест: бан 192.0.2.1 → сообщение в чат")
        _box_item("4", f"📦 Режим и дайджест (раз в сутки, "
                       f"{CYAN}настройки{NC})")
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except KeyboardInterrupt:
            return

        if ch == "1":
            install_f2b_notify()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "2" and installed:
            remove_f2b_notify()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "3" and installed:
            if not st["tg_configured"]:
                warn("Сначала настройте токен и Chat ID: меню [5] → [1]")
            elif not st["f2b_active"]:
                warn("Fail2ban не активен — сначала запустите его")
            else:
                if digest:
                    info("Режим дайджеста: тест-бан уйдёт в ЖУРНАЛ "
                         "(сообщение — в дайджесте)")
                    info(f"Отправить дайджест сейчас можно в меню [4] → [11]")
                else:
                    info("Тестовый бан 192.0.2.1 (jail sshd) — ждём отправку...")
                _run(["fail2ban-client", "set", "sshd", "banip", "192.0.2.1"],
                     check=False, quiet=True)
                time.sleep(8)
                _run(["fail2ban-client", "set", "sshd", "unbanip", "192.0.2.1"],
                     check=False, quiet=True)
                try:
                    if digest:
                        jinfo = f2b_digest_journal_info()
                        if jinfo["entries"]:
                            info(f"Журнал: {jinfo['entries']} бан(ов), "
                                 f"последний {time.strftime('%H:%M:%S', time.localtime(jinfo['last_ts']))}")
                    else:
                        tail = _F2B_NOTIFY_LOG.read_text().splitlines()[-1:]
                        for l in tail:
                            info(f"Лог отправки: {l}")
                except Exception:
                    pass
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "4":
            try:
                do_manage_f2b_digest()
            except Exception as e:
                warn(f"Меню дайджеста недоступно: {e}")
                time.sleep(1)

        elif ch in ("q", "Q", ""):
            return
        else:
            warn("Неверный выбор")
            time.sleep(1)


def _f2b_digest_ask_int(label: str, cur, lo: int, hi: int) -> Optional[int]:
    """Спросить целое [lo..hi] в меню дайджеста; None = отмена/ошибка.

    Пустой ввод = оставить как есть (возвращает текущее значение,
    помеченное неизменённым — вызывающий код сравнивает и молчит).
    """
    core = _core_module()
    warn = core.warn
    try:
        raw = input(f"  {label} [{cur}] (пусто = не менять): ").strip()
    except KeyboardInterrupt:
        return None
    if not raw:
        return cur
    try:
        v = int(raw)
    except ValueError:
        warn(f"Нужно целое число {lo}–{hi}")
        return None
    if not lo <= v <= hi:
        warn(f"Диапазон: {lo}–{hi}")
        return None
    return v


def do_manage_f2b_digest() -> None:
    """Подменю: дайджест банов fail2ban — режим и настройки ([5]→[9]→[4]).

    Максимум кастомизации без правки кода: режим, время отправки,
    размеры списков, префиксы подсетей, разбивка по джейлам, GeoIP,
    пустой дайджест, заголовок, ширина бокса, лимит журнала,
    «отправить сейчас» и сброс к дефолтам. Всё пишется в telegram.json
    (fail2ban_digest / events.fail2ban_ban_mode) — скрипты читают
    конфиг при каждом запуске, рестарт fail2ban не нужен.
    """
    core = _core_module()
    _run        = core._run
    info        = core.info
    warn        = core.warn
    success     = core.success
    _box_top    = core._box_top
    _box_row    = core._box_row
    _box_item   = core._box_item
    _box_bottom = core._box_bottom
    _box_sep    = core._box_sep
    _box_back   = core._box_back
    _BOX_W      = core._BOX_W
    BLUE = core.BLUE
    CYAN = core.CYAN
    DIM  = core.DIM
    GREEN = core.GREEN
    NC   = core.NC
    YELLOW = core.YELLOW

    def _yn(flag: bool) -> str:
        return (GREEN + "вкл" + NC) if flag else (DIM + "выкл" + NC)

    while True:
        os.system("clear")
        mode = f2b_digest_mode()
        digest = mode == "digest"
        d = f2b_digest_config()
        jinfo = f2b_digest_journal_info()
        st_all = f2b_notify_status()
        installed = st_all["files"]

        print()
        _box_top("📦  FAIL2BAN — ДАЙДЖЕСТ БАНОВ")
        _box_row(f"  {DIM}Одно сообщение в сутки вместо уведы на каждый бан.{NC}")
        _box_row(f"  {DIM}Баны копит журнал, шлёт xray-f2b-digest.sh (cron */5).{NC}")
        _box_sep()
        _hm = "%02d:%02d" % (d["hour"], d["min"])
        _box_row(f"  Режим:     {(CYAN + 'дайджест ' + _hm) if digest else (GREEN + 'мгновенные')}{NC}")
        if jinfo["entries"]:
            _from = (time.strftime("%d.%m %H:%M", time.localtime(jinfo["first_ts"]))
                     if jinfo["first_ts"] else "—")
            _to = (time.strftime("%d.%m %H:%M", time.localtime(jinfo["last_ts"]))
                   if jinfo["last_ts"] else "—")
            _box_row(f"  Журнал:    {jinfo['entries']} бан(ов) · "
                     f"{jinfo['unique_ips']} IP · {_from} → {_to}{NC}")
        else:
            _box_row(f"  Журнал:    {DIM}пусто{NC}")
        dl = st_all.get("digest_last")
        if dl and dl.get("ts"):
            _when = time.strftime("%d.%m %H:%M", time.localtime(dl["ts"]))
            _box_row(f"  Последний дайджест: {_when} — "
                     f"{dl.get('count', '?')} бан(ов) "
                     f"({dl.get('status')}){NC}")
        if not st_all["digest_installed"]:
            _box_row(f"  {YELLOW}Скрипт/cron дайджеста не установлены "
                     f"(пункт 1 в родительском меню){NC}")
        _box_sep()
        _box_row(f"  {DIM}Отправка: {d['hour']:02d}:{d['min']:02d} · топ-IP: "
                 f"{d['top_ips']} · подсети: {d['top_subnets']}{NC}")
        _box_row(f"  {DIM}/префиксы: v4 /{d['subnet_v4']} · v6 /{d['subnet_v6']} · "
                 f"ширина бокса: {d['box_width']}{NC}")
        _box_sep()
        _box_item("1", f"Режим: {'мгновенные ↔ ' + CYAN + 'ДАЙДЖЕСТ' + NC if not digest else YELLOW + 'ДАЙДЖЕСТ ↔ мгновенные' + NC}")
        _box_item("2", f"Время отправки: {CYAN}{d['hour']:02d}:{d['min']:02d}{NC} {DIM}(ЧЧ[:ММ], 00:00–23:59){NC}")
        _box_item("3", f"Топ IP: {d['top_ips']} {DIM}(0 = скрыть, максимум 50){NC}")
        _box_item("4", f"Топ подсетей: {d['top_subnets']} {DIM}(0 = скрыть, макс. 20) + префиксы{NC}")
        _box_item("5", f"Разбивка по джейлам: {_yn(d['group_by_jail'])}")
        _box_item("6", f"GeoIP-флаги стран: {_yn(d['geo'])}")
        _box_item("7", f"Пустой дайджест («0 банов»): {_yn(d['empty_send'])}")
        _box_item("8", f"Заголовок: {CYAN}«{d['title']}»{NC}")
        _box_item("9", f"Ширина бокса в сообщении: {d['box_width']} {DIM}(28–64){NC}")
        _box_item("10", f"Лимит журнала: {d['journal_max']} банов {DIM}(100–100000){NC}")
        _box_item("11", "🧪 Отправить дайджест сейчас (игнорируя расписание)")
        _box_item("12", f"{YELLOW}Сброс настроек дайджеста к дефолтам{NC}")
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except KeyboardInterrupt:
            return

        if ch == "1":
            new_mode = "instant" if digest else "digest"
            if f2b_digest_set_mode(new_mode):
                if new_mode == "digest":
                    success(f"Режим дайджеста ВКЛЮЧЁН: баны копятся в журнал, "
                            f"сообщение раз в сутки ({d['hour']:02d}:{d['min']:02d})")
                else:
                    success("Режим мгновенных уведомлений ВКЛЮЧЁН "
                            "(журнал сохранён до следующего дайджеста)")
            else:
                warn("Не удалось записать режим (telegram.json)")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "2":
            try:
                raw = input(f"  Время ЧЧ[:ММ] [{d['hour']:02d}:{d['min']:02d}]: ").strip()
            except KeyboardInterrupt:
                continue
            if not raw:
                pass
            else:
                parts = raw.replace(",", ":").split(":")
                ok = False
                try:
                    h = int(parts[0])
                    m = int(parts[1]) if len(parts) > 1 else d["min"]
                    if 0 <= h <= 23 and 0 <= m <= 59:
                        ok = f2b_digest_set_config(hour=h, min=m)
                except ValueError:
                    ok = False
                if ok:
                    success("Время отправки дайджеста обновлено")
                else:
                    warn("Формат: ЧЧ или ЧЧ:ММ (например 9, 09:30, 21:05)")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "3":
            v = _f2b_digest_ask_int("Топ IP", d["top_ips"], 0, 50)
            if v is not None and v != d["top_ips"]:
                if f2b_digest_set_config(top_ips=v):
                    success(f"Топ IP: {v}")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "4":
            v = _f2b_digest_ask_int("Топ подсетей", d["top_subnets"], 0, 20)
            if v is not None and v != d["top_subnets"]:
                if f2b_digest_set_config(top_subnets=v):
                    success(f"Топ подсетей: {v}")
            p4 = _f2b_digest_ask_int("Префикс IPv4 (8–32)", d["subnet_v4"], 8, 32)
            if p4 is not None and p4 != d["subnet_v4"]:
                f2b_digest_set_config(subnet_v4=p4)
            p6 = _f2b_digest_ask_int("Префикс IPv6 (16–128)", d["subnet_v6"], 16, 128)
            if p6 is not None and p6 != d["subnet_v6"]:
                f2b_digest_set_config(subnet_v6=p6)
            success(f"Подсети: топ {v if v is not None else d['top_subnets']} · "
                    f"v4 /{p4 if p4 is not None else d['subnet_v4']} · "
                    f"v6 /{p6 if p6 is not None else d['subnet_v6']}")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "5":
            if f2b_digest_set_config(group_by_jail=not d["group_by_jail"]):
                success(f"Разбивка по джейлам: "
                        f"{'вкл' if not d['group_by_jail'] else 'выкл'}")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "6":
            if f2b_digest_set_config(geo=not d["geo"]):
                success(f"GeoIP-флаги: {'вкл' if not d['geo'] else 'выкл'}")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "7":
            if f2b_digest_set_config(empty_send=not d["empty_send"]):
                success(f"Пустой дайджест: "
                        f"{'вкл (слать «0 банов»)' if not d['empty_send'] else 'выкл (тишина)'}")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "8":
            try:
                raw = input(f"  Заголовок [{d['title']}]: ").strip()
            except KeyboardInterrupt:
                continue
            if raw:
                if f2b_digest_set_config(title=raw):
                    success(f"Заголовок: «{raw}»")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "9":
            v = _f2b_digest_ask_int("Ширина бокса", d["box_width"], 28, 64)
            if v is not None and v != d["box_width"]:
                if f2b_digest_set_config(box_width=v):
                    success(f"Ширина бокса: {v}")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "10":
            v = _f2b_digest_ask_int("Лимит журнала", d["journal_max"], 100, 100000)
            if v is not None and v != d["journal_max"]:
                if f2b_digest_set_config(journal_max=v):
                    success(f"Лимит журнала: {v}")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "11":
            if not installed:
                warn("Сначала установите уведомления (пункт 1 "
                     "в родительском меню)")
            elif not st_all["tg_configured"]:
                warn("Сначала настройте токен и Chat ID: меню [5] → [1]")
            elif not _F2B_DIGEST_SCRIPT.exists():
                warn("Скрипт дайджеста не найден — переустановите "
                     "уведомления (пункт 1)")
            else:
                info("Отправка дайджеста сейчас (--force, расписание "
                     "игнорируется)...")
                _run([str(_F2B_DIGEST_SCRIPT), "--force"],
                     check=False, quiet=False)
                try:
                    if _F2B_DIGEST_LOG.exists():
                        tail = _F2B_DIGEST_LOG.read_text().splitlines()[-1:]
                        for l in tail:
                            info(f"Лог дайджеста: {l}")
                except Exception:
                    pass
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "12":
            if f2b_digest_set_config(**_F2B_DIGEST_DEFAULTS):
                success("Настройки дайджеста сброшены к дефолтам")
            else:
                warn("Не удалось сбросить настройки")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch in ("q", "Q", ""):
            return
        else:
            warn("Неверный выбор")
            time.sleep(1)


# ============================================================================
#  XRAY WATCHDOG (systemd timer каждые 2 минуты)
# ============================================================================
def _watchdog_install() -> None:
    """Устанавливает watchdog: скрипт + systemd timer каждые 2 минуты."""
    core = _core_module()
    _run        = core._run
    success     = core.success
    STATE_FILE  = core.STATE_FILE

    # Определяем порт из state
    port = 443
    try:
        if STATE_FILE.exists():
            port = json.loads(STATE_FILE.read_text()).get("server_port", 443)
    except Exception:
        pass

    script = textwrap.dedent(f"""\
        #!/bin/bash
        # Xray Watchdog (установлено VLESS Installer)
        LOG="/var/log/xray-watchdog.log"
        DATE=$(date '+%Y-%m-%d %H:%M:%S')
        PORT={port}

        is_active=$(systemctl is-active xray 2>/dev/null)
        port_listening=$(ss -tlnp 2>/dev/null | grep -q ":$PORT " && echo yes || echo no)

        # Не вмешиваться если xray в процессе перезапуска балансировщиком
        if [ "$is_active" = "reloading" ]; then
            exit 0
        fi

        if [ "$is_active" != "active" ] || [ "$port_listening" != "yes" ]; then
            echo "[$DATE] WATCHDOG: xray=$is_active port=$PORT listening=$port_listening — перезапуск" >> "$LOG"
            python3 {sys.argv[0]} --tg-event xray_down "🔴 Watchdog: xray=$is_active port=$PORT — перезапуск" >> "$LOG" 2>&1 || true
            # (start-limit-fix): reset-failed ОБЯЗАТЕЛЕН — если xray упал с
            # start-limit-hit (счётчик StartLimitBurst юнита исчерпан), то
            # сам restart без сброса failed-состояния тоже отклоняется, и
            # watchdog не может поднять сервис. reset-failed снимает блок.
            systemctl reset-failed xray >> "$LOG" 2>&1 || true
            systemctl restart xray >> "$LOG" 2>&1
            sleep 5
            is_active2=$(systemctl is-active xray 2>/dev/null)
            # Повтор: если первый restart упал в start-limit — сбрасываем и пробуем снова
            if [ "$is_active2" != "active" ]; then
                systemctl reset-failed xray >> "$LOG" 2>&1 || true
                systemctl restart xray >> "$LOG" 2>&1
                sleep 5
                is_active2=$(systemctl is-active xray 2>/dev/null)
            fi
            echo "[$DATE] WATCHDOG: после перезапуска xray=$is_active2" >> "$LOG"
            if [ "$is_active2" = "active" ]; then
                python3 {sys.argv[0]} --tg-event xray_up "🟢 Watchdog: Xray восстановлен (порт $PORT)" >> "$LOG" 2>&1 || true
                # ВАЖНО: restart, не reload — только restart пересоздаёт Unix-сокет
                # /dev/shm/XXXX.socket который xray удаляет при старте через ExecStartPre.
                nginx_active=$(systemctl is-active nginx 2>/dev/null)
                if [ "$nginx_active" = "active" ]; then
                    systemctl restart nginx >> "$LOG" 2>&1 \\
                        && echo "[$DATE] WATCHDOG: nginx restart — OK" >> "$LOG" \\
                        || echo "[$DATE] WATCHDOG: nginx restart — FAIL" >> "$LOG"
                fi
            else
                python3 {sys.argv[0]} --tg-event xray_down "🔴 Watchdog: Xray НЕ запустился после перезапуска!" >> "$LOG" 2>&1 || true
            fi
        fi
    """)
    _WATCHDOG_SCRIPT.write_text(script)
    _WATCHDOG_SCRIPT.chmod(0o750)

    _WATCHDOG_SERVICE.write_text(textwrap.dedent("""\
        [Unit]
        Description=Xray Watchdog (VLESS Installer)
        After=network.target

        [Service]
        Type=oneshot
        ExecStart=/usr/local/bin/xray-watchdog.sh
    """))

    _WATCHDOG_TIMER.write_text(textwrap.dedent("""\
        [Unit]
        Description=Xray Watchdog Timer

        [Timer]
        OnBootSec=2min
        OnUnitActiveSec=2min
        Unit=xray-watchdog.service

        [Install]
        WantedBy=timers.target
    """))

    _run(["systemctl", "daemon-reload"], check=False, quiet=True)
    _run(["systemctl", "enable", "--now", "xray-watchdog.timer"],
         check=False, quiet=True)
    success("Watchdog установлен: systemd timer каждые 2 минуты")
    success(f"Лог: /var/log/xray-watchdog.log")


def _watchdog_remove() -> None:
    core = _core_module()
    _run     = core._run
    success  = core.success

    _run(["systemctl", "disable", "--now", "xray-watchdog.timer"],
         check=False, quiet=True)
    for p in (_WATCHDOG_TIMER, _WATCHDOG_SERVICE, _WATCHDOG_SCRIPT):
        p.unlink(missing_ok=True)
    _run(["systemctl", "daemon-reload"], check=False, quiet=True)
    success("Watchdog удалён")


def do_manage_watchdog() -> None:
    """Меню управления watchdog."""
    core = _core_module()
    _run     = core._run
    warn     = core.warn
    _box_top  = core._box_top
    _box_row  = core._box_row
    _box_item = core._box_item
    _box_bottom = core._box_bottom
    _BOX_W   = core._BOX_W
    BLUE = core.BLUE
    CYAN = core.CYAN
    DIM = core.DIM
    GREEN = core.GREEN
    NC = core.NC
    YELLOW = core.YELLOW
    GREEN, YELLOW, NC, CYAN, BLUE, DIM = (
        core.GREEN, core.YELLOW, core.NC, core.CYAN, core.BLUE, core.DIM
    )

    while True:
        os.system("clear")
        active = _WATCHDOG_TIMER.exists()
        r = _run(["systemctl", "is-active", "xray-watchdog.timer"],
                 capture=True, check=False)
        timer_status = r.stdout.strip() if r.returncode == 0 else "неактивен"

        print()
        _box_top(f"Watchdog авторестарт Xray")
        _box_row(f"  Статус:  {GREEN if timer_status == 'active' else YELLOW}{timer_status}{NC}")
        if active:
            wlog = Path("/var/log/xray-watchdog.log")
            if wlog.exists():
                lines = wlog.read_text().splitlines()[-5:]
                if lines:
                    _box_row(f"  {DIM}Последние события:{NC}")
                    max_line_w = _BOX_W - 6
                    for l in lines:
                        if len(l) > max_line_w:
                            l = l[:max_line_w - 1] + "…"
                        _box_row(f"    {DIM}{l}{NC}")
        _box_item("1", f"{'Отключить watchdog' if active else 'Включить watchdog (timer каждые 2 мин)'}")
        _box_item("2", f"Запустить проверку вручную прямо сейчас")
        _box_item("Q", f"Назад")
        _box_bottom()
        ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()

        if ch == "1":
            if active:
                _watchdog_remove()
            else:
                _watchdog_install()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "2":
            if _WATCHDOG_SCRIPT.exists():
                _run(["bash", str(_WATCHDOG_SCRIPT)], check=False, quiet=False)
            else:
                warn("Watchdog не установлен — сначала включите его")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch in ("q", "Q", ""):
            break
        else:
            warn("Неверный выбор")
            time.sleep(1)
