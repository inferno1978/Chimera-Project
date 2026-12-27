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
  • f2b_notify_status()    — сводка состояния (files/tg/event/f2b).
  • do_manage_f2b_notify() — меню (меню [5] → [9]).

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

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

TG_CONFIG  = Path('/var/lib/xray-installer/telegram.json')
STATE_FILE = Path('/var/lib/xray-installer/state.json')
GEO_CACHE  = Path('/var/lib/xray-installer/f2b_notify_geo.json')
LOG_FILE   = Path('/var/log/xray-f2b-notify.log')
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

    Три артефакта:
      • /etc/fail2ban/action.d/chimera-telegram.conf — action (norestored);
      • /usr/local/bin/xray-f2b-notify.sh — автономный скрипт отправки;
      • /etc/fail2ban/jail.d/chimera-tg-notify.conf — [DEFAULT]-обвязка.

    Применение: fail2ban-client -t (валидация) → systemctl restart fail2ban
    (reload действия НЕ пересоздаёт). Провал валидации или нездоровье
    fail2ban после рестарта → откат артефактов (защита от бана важнее уведов).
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
    _artifacts = (_F2B_ACTION_CONF, _F2B_NOTIFY_SCRIPT, _F2B_JAIL_OVERRIDE)
    try:
        _F2B_ACTION_CONF.parent.mkdir(parents=True, exist_ok=True)
        _F2B_JAIL_OVERRIDE.parent.mkdir(parents=True, exist_ok=True)
        _F2B_NOTIFY_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
        _F2B_ACTION_CONF.write_text(_F2B_ACTION_TEXT)
        _F2B_NOTIFY_SCRIPT.write_text(_f2b_notify_script_body())
        _F2B_NOTIFY_SCRIPT.chmod(0o755)
        _F2B_JAIL_OVERRIDE.write_text(_F2B_JAIL_OVERRIDE_TEXT)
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
            "(action chimera-telegram, все джейлы)")
    return True


def remove_f2b_notify() -> bool:
    """Удаляет action-обвязку уведомлений о банах (--f2b-notify off)."""
    core = _core_module()
    _run     = core._run
    warn     = core.warn
    success  = core.success

    for p in (_F2B_JAIL_OVERRIDE, _F2B_ACTION_CONF, _F2B_NOTIFY_SCRIPT,
              _F2B_GEO_CACHE):
        p.unlink(missing_ok=True)

    r = _run(["systemctl", "is-active", "fail2ban"], capture=True, check=False)
    if (r.stdout or "").strip() == "active":
        _run(["systemctl", "restart", "fail2ban"], check=False, quiet=True)
        time.sleep(2)
    success("TG-уведомления о банах fail2ban отключены (action удалён)")
    return True


def f2b_notify_status() -> dict:
    """Сводка состояния уведомлений о банах (для меню и --f2b-notify status)."""
    st = {
        "files":        bool(_F2B_ACTION_CONF.exists() and
                              _F2B_NOTIFY_SCRIPT.exists() and
                              _F2B_JAIL_OVERRIDE.exists()),
        "tg_configured": False,
        "event_enabled": True,
        "f2b_active":    False,
    }
    try:
        cfg = json.loads(_TG_NOTIF_FILE.read_text())
        st["tg_configured"] = bool(cfg.get("token") and cfg.get("chat_id"))
        st["event_enabled"] = bool((cfg.get("events") or {})
                                    .get("fail2ban_ban", True))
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

        print()
        _box_top("🛡️  FAIL2BAN — УВЕДОМЛЕНИЯ О БАНАХ")
        _box_row(f"  {DIM}Мгновенные TG-уведы о каждом бане (все джейлы).{NC}")
        _box_row(f"  {DIM}Шлёт бот из telegram.json (меню [5] → [1]).{NC}")
        _box_sep()
        _box_row(f"  Action:          {(GREEN + 'установлен') if installed else (DIM + 'не установлен')}{NC}")
        _box_row(f"  TG-конфиг:       {(GREEN + 'задан') if st['tg_configured'] else (YELLOW + 'НЕ задан [5]→[1]')}{NC}")
        _box_row(f"  Событие вкл/выкл: {(GREEN + 'вкл') if st['event_enabled'] else (DIM + 'выкл')}{NC}"
                 f"  {DIM}(меню [5] → [3]){NC}")
        _box_row(f"  Fail2ban:        {(GREEN + 'активен') if st['f2b_active'] else (YELLOW + 'не активен')}{NC}")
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
                info("Тестовый бан 192.0.2.1 (jail sshd) — ждём отправку...")
                _run(["fail2ban-client", "set", "sshd", "banip", "192.0.2.1"],
                     check=False, quiet=True)
                time.sleep(8)
                _run(["fail2ban-client", "set", "sshd", "unbanip", "192.0.2.1"],
                     check=False, quiet=True)
                try:
                    tail = _F2B_NOTIFY_LOG.read_text().splitlines()[-1:]
                    for l in tail:
                        info(f"Лог отправки: {l}")
                except Exception:
                    pass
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
