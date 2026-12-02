"""
chimera/modules/telemt_geoip_bypass.py
───────────────────────────────────────────────────────────────────────────────
GEOIP-обход SYN-лимитера Telemt (порт из MTPROTO_FIX_By_MEKO, data/rules.sh,
функции install_geoip_bypass / geoip_status / remove_geoip_bypass).

ЗАЧЕМ: SYN-лимитер (telemt_syn_limiter, 54/мин per-IP + REJECT tcp-reset) —
защита от ретрай-шторма SYN, который душит подключение «Подключение...».
Но лимитер нужен ТОЛЬКО клиентам из стран с ТСПУ (РФ/КНР/Иран/…): зарубежный
клиент без цензуры не генерирует ретрай-шторм и не должен попадать под лимит.
xt_geoip пускает трафик из стран вне «чёрного» списка мимо лимита:

    iptables -I INPUT 1 -p tcp --dport <PORT> \
        -m geoip ! --src-cc RU,CN,IR,VN,CU,SO,NP,TM,OM,UA -j ACCEPT

(страна НЕ из списка → ACCEPT до хешлимит-правил лимитера; из списка →
обычный путь лимитера). Правило вставляется ПЕРВЫМ в INPUT — до правил
syn_limiter, которые аппендятся в конец цепочки.

Зависимости (ставятся автоматически при отсутствии):
  • пакет xtables-addons (apt: xtables-addons-common + -dkms; dnf: xtables-addons)
  • perl-CSV (libtext-csv-perl) + curl + unzip — для xt_geoip_dl/xt_geoip_build
  • база GeoLite2 Country → /usr/share/xt_geoip/*.iv4 (китайский формат xt_geoip)
  • /etc/cron.daily/xt_geoip — ежедневное обновление базы

Утилиты xt_geoip_dl / xt_geoip_build ищутся в PATH и в известных каталогах
(/usr/libexec/xtables-addons — Debian/Ubuntu держит их там, вне PATH).

Кастомизация (/var/lib/xray-installer/telemt-geoip-bypass.json):
    enabled, cc_list (по умолчанию RU,CN,IR,VN,CU,SO,NP,TM,OM,UA), port.
Порт по умолчанию берётся из telemt.toml (тот же паттерн, что syn_limiter).

Точки входа:
    from chimera.modules.telemt_geoip_bypass import (
        geoip_bypass_menu, geoip_status_line, geoip_bypass_apply,
        geoip_bypass_remove,
    )
───────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

# ── Цвета ─────────────────────────────────────────────────────────────────────
def _colors() -> dict:
    if sys.stdout.isatty():
        return dict(RED='\033[31m', GREEN='\033[32m', YELLOW='\033[33m',
                    CYAN='\033[36m', BOLD='\033[1m', DIM='\033[2m', NC='\033[0m')
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BOLD', 'DIM', 'NC')}

_C = _colors()
RED, GREEN, YELLOW, CYAN, BOLD, DIM, NC = (
    _C['RED'], _C['GREEN'], _C['YELLOW'], _C['CYAN'], _C['BOLD'], _C['DIM'], _C['NC'],
)

# ── Пути (патчатся в тестах) ──────────────────────────────────────────────────
GEOIP_CONFIG = Path("/var/lib/xray-installer/telemt-geoip-bypass.json")
GEOIP_DB_DIR = Path("/usr/share/xt_geoip")
GEOIP_CRON = Path("/etc/cron.daily/xt_geoip")
CONFIG_FILE = Path("/etc/telemt/telemt.toml")

DEFAULT_CC_LIST = "RU,CN,IR,VN,CU,SO,NP,TM,OM,UA"

# Куда Debian/Ubuntu прячет утилиты xtables-addons (в PATH их нет)
_GEOIP_TOOL_DIRS = (
    "/usr/libexec/xtables-addons",
    "/usr/lib/xtables-addons",
    "/usr/share/xtables-addons",
)

DEFAULTS: dict = {
    "enabled": False,
    "cc_list": DEFAULT_CC_LIST,   # страны, для которых обход НЕ действует
    "port": 0,                    # 0 → взять из telemt.toml
}


# ── Хелперы ───────────────────────────────────────────────────────────────────
def _sh(cmd: list, timeout: int = 60, stdin: str | None = None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, input=stdin)
    except Exception as e:
        return subprocess.CompletedProcess(args=cmd, returncode=124,
                                          stdout="", stderr=str(e))


def _ok(m):    print(f"  {GREEN}✓{NC} {m}")
def _warn(m): print(f"  {YELLOW}⚠{NC}  {m}")
def _err(m):  print(f"  {RED}✗{NC} {m}")


# ══════════════════════════════════════════════════════════════════════════════
#  КОНФИГ / ВАЛИДАЦИЯ
# ══════════════════════════════════════════════════════════════════════════════
def validate_cc_list(raw: str) -> Optional[str]:
    """Список ISO-кодов стран через запятую; None = валиден, иначе текст ошибки."""
    s = (raw or "").strip().strip(",")
    if not s:
        return "пустой список"
    for cc in s.split(","):
        if not re.fullmatch(r"[A-Z]{2}", cc.strip()):
            return f"«{cc.strip()}» не двухбуквенный ISO-код"
    return None


def _validate_cfg(cfg: dict) -> dict:
    c = dict(cfg)
    c["enabled"] = bool(c.get("enabled"))
    cc = str(c.get("cc_list") or DEFAULT_CC_LIST).upper()
    if validate_cc_list(cc) is not None:
        cc = DEFAULT_CC_LIST
    c["cc_list"] = cc
    try:
        p = int(c.get("port") or 0)
    except (TypeError, ValueError):
        p = 0
    c["port"] = p if 0 < p <= 65535 else 0
    return c


def _load_cfg() -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))
    try:
        raw = json.loads(GEOIP_CONFIG.read_text())
        if isinstance(raw, dict):
            for k in DEFAULTS:
                if k in raw:
                    cfg[k] = raw[k]
    except Exception:
        pass
    return _validate_cfg(cfg)


def _save_cfg(cfg: dict) -> None:
    GEOIP_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    tmp = GEOIP_CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps(_validate_cfg(cfg), indent=2, ensure_ascii=False))
    tmp.chmod(0o640)
    tmp.replace(GEOIP_CONFIG)


def _telemt_port() -> int:
    """Текущий порт Telemt из telemt.toml (паттерн syn_limiter)."""
    try:
        m = re.search(r'^port\s*=\s*(\d+)', CONFIG_FILE.read_text(), re.MULTILINE)
        return int(m.group(1)) if m else 0
    except Exception:
        return 0


def geoip_port(cfg: Optional[dict] = None) -> int:
    """Порт правила: cfg.port или из telemt.toml, иначе 443."""
    c = cfg or _load_cfg()
    if c.get("port"):
        return int(c["port"])
    return _telemt_port() or 443


# ══════════════════════════════════════════════════════════════════════════════
#  ДЕТЕКТ МОДУЛЯ / УТИЛИТ / БАЗЫ (порт MEKO)
# ══════════════════════════════════════════════════════════════════════════════
def geoip_module_available() -> bool:
    """xt_geoip в ядре или подключаем: lsmod или `iptables -m geoip -h`."""
    r = _sh(["sh", "-c", "lsmod 2>/dev/null | grep -q '^xt_geoip'"])
    if r.returncode == 0:
        return True
    r = _sh(["iptables", "-m", "geoip", "-h"])
    return r.returncode == 0


def _geoip_tool(name: str) -> Optional[str]:
    """Путь к xt_geoip_dl / xt_geoip_build: PATH или известные каталоги."""
    r = _sh(["sh", "-c", f"command -v {name}"])
    if r.returncode == 0 and r.stdout.strip():
        return r.stdout.strip().splitlines()[0]
    for d in _GEOIP_TOOL_DIRS:
        p = Path(d) / name
        import os as _os
        if p.is_file() and _os.access(str(p), _os.X_OK):
            return str(p)
    return None


def geoip_db_present() -> bool:
    return any(GEOIP_DB_DIR.glob("*.iv4"))


def geoip_rule_present(port: int, cc_list: str) -> bool:
    cmd = ["iptables", "-C", "INPUT", "-p", "tcp", "--dport", str(port),
           "-m", "geoip", "!", "--src-cc", cc_list, "-j", "ACCEPT"]
    return _sh(cmd).returncode == 0


# ══════════════════════════════════════════════════════════════════════════════
#  CRON-ОБНОВЛЕНИЕ БАЗЫ
# ══════════════════════════════════════════════════════════════════════════════
_CRON_BODY = """#!/bin/bash
# Обновление базы xt_geoip (GEOIP-обход SYN-лимита telemt)
set -e
mkdir -p /usr/share/xt_geoip
cd /usr/share/xt_geoip
find_geoip_tool() {
    local n="$1" d
    if command -v "$n" >/dev/null 2>&1; then command -v "$n"; return 0; fi
    for d in /usr/libexec/xtables-addons /usr/lib/xtables-addons /usr/share/xtables-addons; do
        if [ -x "$d/$n" ]; then printf '%s' "$d/$n"; return 0; fi
    done
    return 1
}
DL=$(find_geoip_tool xt_geoip_dl) || { echo "xt_geoip_dl не найден" >&2; exit 1; }
BLD=$(find_geoip_tool xt_geoip_build) || { echo "xt_geoip_build не найден" >&2; exit 1; }
"$DL"
"$BLD" -D /usr/share/xt_geoip
"""


def _install_cron() -> bool:
    """cron.daily-скрипт обновления базы (atomic write)."""
    try:
        GEOIP_CRON.parent.mkdir(parents=True, exist_ok=True)
        tmp = GEOIP_CRON.with_suffix(".tmp")
        tmp.write_text(_CRON_BODY)
        tmp.chmod(0o755)
        tmp.replace(GEOIP_CRON)
        return True
    except Exception:
        return False


# ══════════════════════════════════════════════════════════════════════════════
#  УСТАНОВКА ЗАВИСИМОСТЕЙ
# ══════════════════════════════════════════════════════════════════════════════
def _install_xtables_addons() -> bool:
    """xtables-addons + perl-CSV: apt или dnf (порт подбора пакетов MEKO)."""
    if geoip_module_available():
        return True
    if _sh(["sh", "-c", "command -v apt-get"]).returncode == 0:
        _sh(["apt-get", "update", "-qq"], timeout=120)
        r = _sh(["apt-get", "install", "-y",
                 "xtables-addons-common", "xtables-addons-dkms",
                 "libtext-csv-perl", "curl", "unzip"], timeout=300)
        if r.returncode != 0:
            r2 = _sh(["apt-get", "install", "-y", "xtables-addons-common",
                      "libtext-csv-perl", "curl", "unzip"], timeout=300)
            if r2.returncode != 0:
                _err(f"xtables-addons не установлен: {r.stderr.strip()[:160]}")
                return False
    elif _sh(["sh", "-c", "command -v dnf"]).returncode == 0:
        r = _sh(["dnf", "install", "-y", "xtables-addons",
                 "libtext-csv-perl", "curl", "unzip"], timeout=300)
        if r.returncode != 0:
            _err(f"xtables-addons не установлен (dnf): {r.stderr.strip()[:160]}")
            return False
    else:
        _err("Не найден apt/dnf — установите xtables-addons вручную")
        return False
    _sh(["modprobe", "xt_geoip"])
    if not geoip_module_available():
        _err("Модуль xt_geoip недоступен после установки (проверьте: modprobe xt_geoip)")
        return False
    return True


def _build_geoip_db() -> bool:
    """Скачивание + сборка базы GeoLite2 Country в /usr/share/xt_geoip."""
    if geoip_db_present():
        return True
    dl = _geoip_tool("xt_geoip_dl")
    bld = _geoip_tool("xt_geoip_build")
    if not dl or not bld:
        _err("Утилиты xt_geoip_dl/xt_geoip_build не найдены (пакет xtables-addons?)")
        return False
    GEOIP_DB_DIR.mkdir(parents=True, exist_ok=True)
    r = _sh(["sh", "-c", f'cd "{GEOIP_DB_DIR}" && "{dl}"'], timeout=300)
    if not geoip_db_present():
        r2 = _sh(["sh", "-c", f'"{bld}" -D "{GEOIP_DB_DIR}" 2>/dev/null || '
                              f'cd "{GEOIP_DB_DIR}" && "{bld}"'], timeout=300)
    if geoip_db_present():
        return True
    _warn("База GeoIP не собрана — без *.iv4 правило не применилось бы.")
    return geoip_db_present()


# ══════════════════════════════════════════════════════════════════════════════
#  ПРИМЕНЕНИЕ / СНЯТИЕ
# ══════════════════════════════════════════════════════════════════════════════
def _drop_rule(port: int, cc_list: str, ipt: str = "iptables") -> int:
    """Удалить ВСЕ копии правила (идемпотентность: снять дубли, потом вставить)."""
    removed = 0
    while True:
        r = _sh([ipt, "-D", "INPUT", "-p", "tcp", "--dport", str(port),
                 "-m", "geoip", "!", "--src-cc", cc_list, "-j", "ACCEPT"])
        if r.returncode != 0:
            return removed
        removed += 1


def geoip_bypass_apply(cfg: Optional[dict] = None) -> tuple:
    """Установить GEOIP-обход: пакеты → база → правило IPv4 (+IPv6 best-effort)
    → cron. Возвращает (ok, сообщение)."""
    c = _validate_cfg(cfg or _load_cfg())
    port = geoip_port(c)
    cc = c["cc_list"]

    if not _install_xtables_addons():
        return False, "xt_geoip недоступен"
    if not _build_geoip_db():
        return False, "база GeoIP не собрана"
    _install_cron()

    _drop_rule(port, cc)
    r = _sh(["iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", str(port),
             "-m", "geoip", "!", "--src-cc", cc, "-j", "ACCEPT"])
    if r.returncode != 0:
        return False, f"IPv4-правило не добавлено: {r.stderr.strip()[:160]}"
    _ok(f"Правило IPv4: INPUT 1 TCP/{port} ! --src-cc {cc} -j ACCEPT")

    if _sh(["sh", "-c", "command -v ip6tables"]).returncode == 0:
        _drop_rule(port, cc, "ip6tables")
        r6 = _sh(["ip6tables", "-I", "INPUT", "1", "-p", "tcp", "--dport",
                  str(port), "-m", "geoip", "!", "--src-cc", cc, "-j", "ACCEPT"])
        if r6.returncode == 0:
            _ok("Правило IPv6 добавлено")
        else:
            _warn(f"IPv6-правило не добавлено ({r6.stderr.strip()[:80]}) — пропускаю")

    c["enabled"] = True
    _save_cfg(c)
    return True, f"GEOIP-обход SYN-лимита установлен (порт {port}, вне {cc})"


def geoip_bypass_remove() -> tuple:
    """Снять правило (v4+v6), удалить cron; пакеты/базу НЕ трогаем (порт MEKO)."""
    c = _load_cfg()
    port = geoip_port(c)
    cc = c["cc_list"]
    n = _drop_rule(port, cc)
    if _sh(["sh", "-c", "command -v ip6tables"]).returncode == 0:
        _drop_rule(port, cc, "ip6tables")
    try:
        GEOIP_CRON.unlink(missing_ok=True)
        _ok("Cron-задача удалена")
    except Exception:
        pass
    c["enabled"] = False
    _save_cfg(c)
    return True, f"GEOIP-обход снят (удалено правил: {n}; база и пакеты остаются)"


# ══════════════════════════════════════════════════════════════════════════════
#  СТАТУС / МЕНЮ
# ══════════════════════════════════════════════════════════════════════════════
def geoip_status_line() -> str:
    """Одна строка статуса для шапки меню Telemt."""
    cfg = _load_cfg()
    if not cfg["enabled"]:
        return f"{DIM}выключен{NC}"
    port = geoip_port(cfg)
    if geoip_rule_present(port, cfg["cc_list"]):
        return f"{GREEN}вкл{NC} (порт {port}, вне {cfg['cc_list']})"
    return f"{YELLOW}вкл (конфиг), правила нет — примените{NC}"


def geoip_bypass_menu() -> None:
    """[O] GEOIP-обход SYN-лимита из mtproto_menu. Рамки — box_renderer."""
    from chimera.modules.box_renderer import (
        _box_top, _box_sep, _box_bottom, _box_row, _box_item, _box_item_exit,
        _box_kv, _box_info, _box_warn,
        GREEN as _GREEN, YELLOW as _YELLOW, CYAN as _CYAN, DIM as _DIM,
        BOLD as _BOLD, NC as _NC,
    )
    from chimera.modules.proto_common import ProtoCancelled, proto_ask
    _Cancelled = ProtoCancelled

    def _pause():
        try:
            input(f"\n{_CYAN}Enter — продолжить...{_NC}")
        except EOFError:
            print()

    while True:
        import os as _os
        _os.system("clear")
        cfg = _load_cfg()
        port = geoip_port(cfg)
        module_ok = geoip_module_available()
        rule_ok = geoip_rule_present(port, cfg["cc_list"])
        db_ok = geoip_db_present()

        _box_top("GEOIP-ОБХОД SYN-ЛИМИТА  •  TELEMT (порт MEKO)")
        _box_row()
        state = (f"{_GREEN}вкл, правило активно{_NC}"
                  if cfg["enabled"] and rule_ok
                  else (f"{_YELLOW}вкл (конфиг), правила нет{_NC}"
                        if cfg["enabled"] else f"{_DIM}выключен{_NC}"))
        _box_kv("Состояние:", state)
        _box_kv("Порт:", str(port) + f" {_DIM}(правило TCP/{port}){_NC}")
        _box_kv("Страны лимита:", cfg["cc_list"] + f" {_DIM}(эти — через лимитер){_NC}")
        _box_kv("Модуль xt_geoip:", f"{_GREEN}доступен{_NC}" if module_ok
                else f"{_YELLOW}нет{_NC}")
        _box_kv("База GeoIP:", f"{_GREEN}есть{_NC} ({GEOIP_DB_DIR})" if db_ok
                else f"{_YELLOW}нет{_NC}")
        _box_kv("Cron-обновление:", f"{_GREEN}{GEOIP_CRON}{_NC}"
                if GEOIP_CRON.exists() else f"{_DIM}отсутствует{_NC}")
        _box_row()
        _box_info("IP из стран вне списка идут в INPUT первыми — до лимитера;")
        _box_info("только клиенты из стран с цензурой попадают под 54/мин лимит.")
        _box_row()
        _box_sep()
        _box_item("1", "⚡  Установить / переприменить (пакеты + база + правило)")
        _box_item("2", "🌍  Изменить список стран (только они — под лимитом)")
        _box_item("3", "🔧  Порт правила (сейчас из telemt.toml)")
        _box_item("4", "🔄  Обновить базу GeoIP сейчас (xt_geoip_dl + build)")
        _box_item("8", "🚫  Выключить (снять правило + cron)")
        _box_item_exit("0", "← Назад в меню Telemt")
        _box_bottom()
        print()
        try:
            ch = proto_ask(f"{_CYAN}Выбор: {_NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "0":
            return
        if ch == "1":
            ok, msg = geoip_bypass_apply(cfg)
            (_ok if ok else _err)(msg)
            _pause()
        elif ch == "2":
            raw = proto_ask(
                f"{_CYAN}ISO-коды через запятую (Enter = {DEFAULT_CC_LIST}): {_NC}",
                default=DEFAULT_CC_LIST, c=True).strip().upper()
            err = validate_cc_list(raw)
            if err:
                print(f"\n{_YELLOW}⚠  {err}{_NC}")
                _pause()
                continue
            cfg["cc_list"] = raw
            _save_cfg(cfg)
            if cfg["enabled"]:
                ok, msg = geoip_bypass_apply(cfg)
                (_ok if ok else _err)(msg)
            else:
                _ok(f"список стран: {raw} (применится при включении)")
            _pause()
        elif ch == "3":
            raw = proto_ask(f"{_CYAN}Порт 1..65535 (Enter = из telemt.toml): {_NC}",
                            c=True).strip()
            if not raw:
                cfg["port"] = 0
                _save_cfg(cfg)
                _ok(f"порт: из telemt.toml ({_telemt_port() or 443})")
            elif re.fullmatch(r"\d+", raw) and 1 <= int(raw) <= 65535:
                cfg["port"] = int(raw)
                _save_cfg(cfg)
                if cfg["enabled"]:
                    ok, msg = geoip_bypass_apply(cfg)
                    (_ok if ok else _err)(msg)
                else:
                    _ok(f"порт правила: {raw}")
            else:
                print(f"\n{_YELLOW}⚠  Некорректный порт.{_NC}")
            _pause()
        elif ch == "4":
            dl = _geoip_tool("xt_geoip_dl")
            bld = _geoip_tool("xt_geoip_build")
            if not dl or not bld:
                print(f"\n{_YELLOW}⚠  Утилиты xt_geoip не найдены — поставьте "
                      f"пунктом [1].{_NC}")
                _pause()
                continue
            GEOIP_DB_DIR.mkdir(parents=True, exist_ok=True)
            _sh(["sh", "-c", f'cd "{GEOIP_DB_DIR}" && "{dl}"'], timeout=300)
            _sh(["sh", "-c", f'"{bld}" -D "{GEOIP_DB_DIR}"'], timeout=300)
            (_ok if geoip_db_present() else _warn)(
                "база обновлена" if geoip_db_present()
                else "база не собралась — проверьте xt_geoip_dl вручную")
            _pause()
        elif ch == "8":
            ans = proto_ask(f"{_CYAN}Снять GEOIP-обход? [y/N]: {_NC}",
                            default="N", c=True)
            if ans.strip().lower() in ("y", "yes", "д", "да"):
                ok, msg = geoip_bypass_remove()
                (_ok if ok else _err)(msg)
                _pause()
