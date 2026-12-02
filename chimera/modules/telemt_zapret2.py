"""
chimera/modules/telemt_zapret2.py
───────────────────────────────────────────────────────────────────────────────
Zapret2 MTProto-fix Telemt — серверный обход блокировки через пакетный
манипулятор nfqws2 (порт data/zapret2_fix.sh из MTPROTO_FIX_By_MEKO с
профилями v2/v3; механика и lua — родом из MTProxyL, zapret2.md / lib/nft.sh;
движок — bol-van/zapret2 v1.0.7).

МЕХАНИКА (эскалация над SYN-лимитером — «фикс v4»):
  SYN-лимитер лишь стабилизирует подключение; zapret2 вмешивается в сам
  TCP-хендшейк. nftables заворачивает пакеты порта прокси в NFQUEUE, nfqws2
  (со встроенным Lua) отдаёт их ядру с правками:

  Профиль v1 (lets_resend, MTProxyL-классика):
    • SYN+ACK: окно зажимается до 1400 → клиент обязан слать ClientHello
      по частям (ядро не может отправить больше окна);
    • первый data-пакет режется на 3 части (400): 1-я и 3-я как есть,
      средняя — с badsum (disorder): ТСПУ не может собрать цельный ClientHello;
    • пустые ACK: окно 10 → удержание дробления до конца ClientHello;
    • iOS-клиенты распознаются по TCP-опциям SYN (mss,nop,wscale,nop,nop,TS,
      sackOK,eol) и исключаются (у них свой путь: ServerHello режется по MSS).

  Профиль v2 (window simulation): фиктивное окно считается из win/len с учётом
  wscale клиента (ack_window), вмешательство до release-at, iOS — исключение
  или MSS-дробление.

  Профиль v3 (paws, «ios+all»): всех клиентов: SYN+ACK с окном hold (500),
  после подтверждения — служебный поток total (55296) из фейков, хвост
  придерживается (stash до 8 КБ), ответ (ServerHello) режется по sh (92) байта.
  Волна MTProxyL v1.8.10–v1.8.12 (03.12.2026): iOS-режим bypass (полный
  пропуск без фрагментации ответа); v3_other_fragment (отдельное отключение
  фрагментации ответа для не-iOS клиентов — iOS сохраняет свой путь);
  conntrack-учёт при старте v3: modprobe nf_conntrack/nfnetlink_queue ДО
  sysctl acct, отказ фатален (на модульных ядрах после ребута правила с ct
  молча не работали); invalid-drop в v3 только по портам прокси (blanket
  задевал посторонний трафик хоста); Lua: транзакционность stash/hold,
  обработка ошибок отправки (фейки/шрейдер/хвост), обёртка seq по модулю
  SEQ_SPACE, bridge_state для DNAT-режимов (в хост-режиме Химеры инертен);
  ревизия v3-правил V3_RULES_REV — штамп в старт-скрипт + авто-перегенерация
  при открытии меню. Docker-bridge-механика апстрима (forward-цепочка,
  bridge=1 в конфиге, порты контейнера) в хост-режиме Химеры неприменима —
  не переносилась.

  Выход из очереди: пакеты с fwmark (инъекции nfqws2) не возвращаются в
  очередь; после queue-limit пакетов данные соединения отпускаются
  (FIN/SYN/RST всегда остаются в очереди — nfqws2 закрывает свои записи).
  ct-mark соединения после разбора идут мимо очереди (v1).
  net.ipv4.tcp_tw_reuse=1 — иначе TIME_WAIT-сокеты ядра рвут повторные
  подключения за NAT/CGNAT (порт MTProxyL zapret2.md).

КОНФЛИКТ С SYN-ЛИМИТЕРОМ: zapret2 работает на уровне пакетов и заменяет его —
при установке предлагаем выключить telemt_syn_limiter (порт MEKO).

Кастомизация (/var/lib/xray-installer/telemt-zapret2.json): profile v1|v2|v3,
параметры профилей (split_len/win_synack/win_ack, v2_win/v2_len/v2_release,
v3_hold/v3_total/v3_chop/v3_other_fragment), ios bypass|exclude|split|normal
+ ios_mss, порты (главный из telemt.toml + extra), qnum + queue_limit, fwmark,
debug + лог, exclude-лист IPv4 (/etc/telemt-zapret2/zapret2-exclude.list).

Точки входа:
    from chimera.modules.telemt_zapret2 import (
        zapret2_menu, zapret2_status_line,
    )
───────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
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

# ── Пути/константы (патчатся в тестах) ───────────────────────────────────────
ZAPRET2_DIR = Path("/opt/telemt-zapret2")          # bin/ + lua/ + version
ZAPRET2_BIN = ZAPRET2_DIR / "bin" / "nfqws2"
ZAPRET2_LUA_DIR = ZAPRET2_DIR / "lua"
ZAPRET2_LUA = ZAPRET2_LUA_DIR / "mtproto.lua"
ZAPRET2_ETC_DIR = Path("/etc/telemt-zapret2")
ZAPRET2_CONF = ZAPRET2_ETC_DIR / "mtproto.conf"
EXCLUDE_FILE = ZAPRET2_ETC_DIR / "zapret2-exclude.list"
SERVICE = "telemt-zapret2.service"
UNIT_PATH = Path(f"/etc/systemd/system/{SERVICE}")   # патчится в тестах
START_SCRIPT = Path("/usr/local/sbin/telemt-zapret2-start.sh")
NFT_TABLE = "telemt_zapret2"
STATE_FILE = Path("/var/lib/xray-installer/telemt-zapret2.json")
SYSCTL_FILE = Path("/etc/sysctl.d/99-telemt-zapret2.conf")
CONFIG_FILE = Path("/etc/telemt/telemt.toml")

BUNDLE_VER = "v1.0.7"
BUNDLE_SHA256 = "547a5dce3f4820721a425680ea3f7f3971b7e9c772b8c795dd2d623148da0928"
BUNDLE_URL = ("https://github.com/bol-van/zapret2/releases/download/"
              f"{BUNDLE_VER}/zapret2-{BUNDLE_VER}.tar.gz")

_CT_MARK = "0x00040000"
_FWMARK_DEFAULT = "0x40000000"
_LUA_NAMES = ("zapret-lib", "zapret-antidpi", "zapret-auto")
_QUEUE_PROC = Path("/proc/net/netfilter/nfnetlink_queue")   # патчится в тестах
V3_RULES_REV = 4     # ревизия v3-правил старт-скрипта (MTProxyL
                     # ZAPRET2_V3_RULES_REV): бамп при изменении v3-механики
                     # → старые скрипты перегенерируются (rules_stale)


# ── Хелперы ───────────────────────────────────────────────────────────────────
def _sh(cmd: list, timeout: int = 60):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args=cmd, returncode=124,
                                          stdout="", stderr="timeout")
    except Exception as e:
        return subprocess.CompletedProcess(args=cmd, returncode=1,
                                          stdout="", stderr=str(e))


def _ok(m):    print(f"  {GREEN}✓{NC} {m}")
def _info(m): print(f"  {CYAN}→{NC}  {m}")
def _warn(m): print(f"  {YELLOW}⚠{NC}  {m}")
def _err(m):  print(f"  {RED}✗{NC} {m}")


DEFAULTS: dict = {
    "applied": False,
    "service_enabled": False,
    "profile": "v1",             # v1 | v2 | v3
    "prev_profile": "v2",
    "extra_ports": "",            # "8443,9000-9100" через запятую
    "qnum": 200,
    "queue_limit": 64,            # потолок пакетов соединения в очереди (0 = выкл)
    "out_range": "a",
    "in_range": "a",
    "split_len": 400,             # v1: длина частей разрезки ClientHello
    "win_synack": 1400,           # v1: окно в SYN+ACK
    "win_ack": 10,                # v1: окно в пустых ACK
    "v2_win": 768,
    "v2_len": 256,
    "v2_release": 1400,
    "ios": "exclude",             # bypass | exclude | split | normal
    "ios_mss": 92,
    "v3_hold": 500,
    "v3_total": 55296,
    "v3_chop": 92,
    "v3_other_fragment": True,   # v3: фрагментация ответа для не-iOS клиентов
    "fwmark": _FWMARK_DEFAULT,
    "debug": False,
    "debug_log": "/var/log/nfqws2-mtproto.log",
}


# ══════════════════════════════════════════════════════════════════════════════
#  ВАЛИДАТОРЫ (порт MEKO, чистые функции)
# ══════════════════════════════════════════════════════════════════════════════
def validate_v2(win: int, ln: int) -> bool:
    """1 <= len < win <= 1400."""
    return win >= 1 and 1 <= ln < win <= 1400


def validate_v3(hold: int, total: int, chop: int) -> bool:
    """hold 100..4000; total 0 или 4096..200000; chop 0 или 32..1460."""
    if not (100 <= hold <= 4000):
        return False
    if total != 0 and not (4096 <= total <= 200000):
        return False
    if chop != 0 and not (32 <= chop <= 1460):
        return False
    return True


def validate_ios(mode: str, mss: int) -> bool:
    """bypass|exclude|split|normal; MSS 64..1460 (MSS актуален для v1/v2)."""
    return mode in ("bypass", "exclude", "split", "normal") and 64 <= mss <= 1460


def validate_v2_extra(release: int, mode: str, mss: int) -> bool:
    """release 1..65535 + общие параметры iOS."""
    return 1 <= release <= 65535 and validate_ios(mode, mss)


def validate_port_item(p: str) -> bool:
    """'443' | '9000-9100' в 1..65535, a<=b."""
    if not re.fullmatch(r"\d{1,5}(-\d{1,5})?", p or ""):
        return False
    a, _, b = p.partition("-")
    b = b or a
    return 1 <= int(a) <= 65535 and int(a) <= int(b) <= 65535


def validate_extra_ports(lst: str) -> bool:
    """Список через запятую; пустой допустим; без ',,' / краёв."""
    s = (lst or "").strip()
    if not s:
        return True
    if s.startswith(",") or s.endswith(",") or ",," in s:
        return False
    return all(validate_port_item(x.replace(" ", "")) for x in s.split(","))


def validate_ipv4(ip: str) -> bool:
    m = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", ip or "")
    return bool(m) and all(0 <= int(g) <= 255 for g in m.groups())


def _telemt_port() -> int:
    try:
        m = re.search(r'^port\s*=\s*(\d+)', CONFIG_FILE.read_text(), re.MULTILINE)
        return int(m.group(1)) if m else 0
    except Exception:
        return 0


def filter_ports(st: dict) -> str:
    """Главный порт (telemt.toml) + extra без дублей."""
    main = _telemt_port() or 443
    out = str(main)
    for item in (st.get("extra_ports") or "").split(","):
        item = item.replace(" ", "")
        if not item:
            continue
        if item in out.split(","):
            continue
        out += "," + item
    return out


def nft_port_spec(st: dict) -> str:
    """Для nft: один порт как есть, несколько — { 443, 8443 }."""
    lst = filter_ports(st)
    if "," in lst:
        return "{ " + lst.replace(",", ", ") + " }"
    return lst


def limit_match(queue_limit: int) -> str:
    """Потолок пакетов соединения в очереди (данные → мимо после лимита;
    FIN/SYN/RST всегда в очереди — по ним nfqws2 закрывает записи)."""
    q = int(queue_limit or 0)
    if q <= 0:
        return ""
    return f"tcp flags & (fin | syn | rst) == 0 ct packets > {q}"


def exclude_normalize(entry: str) -> Optional[str]:
    """IPv4 или IPv4-CIDR → сетевой адрес (выравнивание по префиксу)."""
    ip = (entry or "").split("/")[0].strip()
    if not validate_ipv4(ip):
        return None
    prefix = 32
    if "/" in (entry or ""):
        p = entry.split("/", 1)[1].strip()
        if not re.fullmatch(r"\d{1,2}", p) or int(p) > 32:
            return None
        prefix = int(p)
    net = int.from_bytes(tuple(int(o) for o in ip.split(".")), "big")
    net = (net >> (32 - prefix)) << (32 - prefix)
    out = ".".join(str((net >> s) & 255) for s in (24, 16, 8, 0))
    return out if prefix == 32 else f"{out}/{prefix}"


# ══════════════════════════════════════════════════════════════════════════════
#  STATE
# ══════════════════════════════════════════════════════════════════════════════
def _validate_st(st: dict) -> dict:
    c = dict(DEFAULTS)
    for k in c:
        if k in st:
            c[k] = st[k]
    if c["profile"] not in ("v1", "v2", "v3"):
        c["profile"] = "v1"
    if c["prev_profile"] not in ("v1", "v2", "v3"):
        c["prev_profile"] = "v2"
    if not validate_ios(c["ios"], c["ios_mss"]):
        c["ios"], c["ios_mss"] = "exclude", 92
    if not validate_v2(c["v2_win"], c["v2_len"]):
        c["v2_win"], c["v2_len"] = 768, 256
    if not (1 <= c["v2_release"] <= 65535):
        c["v2_release"] = 1400
    if not validate_v3(c["v3_hold"], c["v3_total"], c["v3_chop"]):
        c["v3_hold"], c["v3_total"], c["v3_chop"] = 500, 55296, 92
    c["v3_other_fragment"] = c["v3_other_fragment"] not in (False, "off", 0, None)
    if not (1 <= c["split_len"] < c["win_synack"] <= 1400):
        c["split_len"], c["win_synack"] = 400, 1400
    if not (1 <= c["win_ack"] <= 65535):
        c["win_ack"] = 10
    if not validate_extra_ports(c["extra_ports"]):
        c["extra_ports"] = ""
    try:
        c["qnum"] = int(c["qnum"])
    except (TypeError, ValueError):
        c["qnum"] = 200
    try:
        c["queue_limit"] = int(c["queue_limit"])
    except (TypeError, ValueError):
        c["queue_limit"] = 64
    if not re.fullmatch(r"0x[0-9A-Fa-f]+", str(c["fwmark"])):
        c["fwmark"] = _FWMARK_DEFAULT
    c["debug"] = bool(c["debug"])
    c["applied"] = bool(c["applied"])
    c["service_enabled"] = bool(c["service_enabled"])
    return c


def _load_st() -> dict:
    try:
        raw = json.loads(STATE_FILE.read_text())
        if isinstance(raw, dict):
            return _validate_st(raw)
    except Exception:
        pass
    return _validate_st({})


def _save_st(st: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(_validate_st(st), indent=2, ensure_ascii=False))
    tmp.chmod(0o640)
    tmp.replace(STATE_FILE)


# ══════════════════════════════════════════════════════════════════════════════
#  NFQUEUE
# ══════════════════════════════════════════════════════════════════════════════
def queue_in_use(qnum: int) -> bool:
    """Занята ли очередь (по /proc/net/netfilter/nfnetlink_queue)."""
    _sh(["modprobe", "nfnetlink_queue"])
    try:
        for line in _QUEUE_PROC.read_text().splitlines():
            if line.split() and line.split()[0] == str(qnum):
                return True
    except Exception:
        pass
    return False


def find_free_queue(start: int = 200, end: int = 299) -> Optional[int]:
    _sh(["modprobe", "nfnetlink_queue"])
    for q in range(start, end + 1):
        if not queue_in_use(q):
            return q
    return None


# ══════════════════════════════════════════════════════════════════════════════
#  ЗАГРУЗКА БАНДЛА (порт MEKO zapret2_download_bundle)
# ══════════════════════════════════════════════════════════════════════════════
def detect_arch() -> tuple:
    """(uname-arch, каталог-в-бандле) или ('', '')."""
    a = _sh(["uname", "-m"]).stdout.strip()
    return {"x86_64": ("x86_64", "x86_64"),
            "aarch64": ("aarch64", "arm64"),
            "arm64": ("aarch64", "arm64")}.get(a, ("", ""))


def bundle_fresh() -> bool:
    if not ZAPRET2_BIN.is_file() or not os_exec(ZAPRET2_BIN):
        return False
    r = _sh([str(ZAPRET2_BIN), "--version"])
    return BUNDLE_VER in (r.stdout or r.stderr)


def os_exec(p: Path) -> bool:
    import os as _os
    return _os.access(str(p), _os.X_OK)


def download_bundle() -> bool:
    """tar.gz бандла → nfqws2 (+mdig/ip2net) + lua-библиотеки → version-файл."""
    arch, zapret_arch = detect_arch()
    if not arch:
        _err(f"Неподдерживаемая архитектура: {_sh(['uname', '-m']).stdout.strip()}")
        return False
    _info(f"Архитектура: {arch} ({zapret_arch}); скачивание {BUNDLE_URL}")
    tmp = Path(tempfile.mkdtemp(prefix="zapret2-unpack-"))
    tarpath = tmp.parent / "zapret2-release.tar.gz"
    try:
        urllib.request.urlretrieve(BUNDLE_URL, tarpath)
    except Exception as e:
        _err(f"Не удалось скачать zapret2 релиз: {e}")
        return False
    h = hashlib.sha256(tarpath.read_bytes()).hexdigest()
    if h != BUNDLE_SHA256:
        _err(f"Контрольная сумма архива не совпала ({h[:16]}…)")
        return False
    _info("Распаковка…")
    try:
        with tarfile.open(tarpath) as tf:
            tf.extractall(tmp)      # nosec: trusted upstream bundle + sha256
    except Exception as e:
        _err(f"Не удалось распаковать архив: {e}")
        return False
    root = next((d for d in sorted(tmp.iterdir()) if d.is_dir()), None)
    if root is None:
        _err("Не удалось найти корень архива")
        return False
    bindir = root / "binaries" / zapret_arch
    if not bindir.is_dir() or not (bindir / "nfqws2").is_file():
        _err(f"Бинарники для {zapret_arch} не найдены в архиве")
        if (root / "binaries").is_dir():
            _info("Доступные архитектуры: " +
                  ", ".join(p.name for p in (root / "binaries").iterdir()))
        return False
    luasrc = next((d for d in (root / "nfq2" / "lua", root / "lua", root / "nfq" / "lua")
                   if d.is_dir() and any(d.glob("zapret-lib.lua*"))), None)
    if luasrc is None:
        _err("Lua файлы не найдены в архиве")
        return False

    ZAPRET2_BIN.parent.mkdir(parents=True, exist_ok=True)
    ZAPRET2_LUA_DIR.mkdir(parents=True, exist_ok=True)
    ZAPRET2_ETC_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copy2(bindir / "nfqws2", ZAPRET2_BIN)
    for extra in ("mdig", "ip2net"):
        if (bindir / extra).is_file():
            shutil.copy2(bindir / extra, ZAPRET2_BIN.parent / extra)
    for f in ZAPRET2_BIN.parent.iterdir():
        f.chmod(0o755)
    for name in _LUA_NAMES:
        for suffix in (".lua", ".lua.gz"):
            src = luasrc / (name + suffix)
            if src.is_file():
                shutil.copy2(src, ZAPRET2_LUA_DIR / (name + suffix))
                break
        else:
            _warn(f"Lua файл {name}.lua не найден")
    (ZAPRET2_DIR / "version").write_text(
        f"zapret2 {BUNDLE_VER} (chimera telemt port)")
    r = _sh([str(ZAPRET2_BIN), "--version"])
    if r.returncode != 0:
        _err("Бинарник nfqws2 не работает")
        return False
    _ok(f"nfqws2 установлен: {(r.stdout or r.stderr).splitlines()[0] if (r.stdout or r.stderr) else 'ok'}")
    _ok(f"zapret2 {BUNDLE_VER} установлен в {ZAPRET2_DIR}")
    shutil.rmtree(tmp, ignore_errors=True)
    tarpath.unlink(missing_ok=True)
    return True


# ══════════════════════════════════════════════════════════════════════════════
#  КОНФИГ nfqws2 (порт zapret2_write_conf)
# ══════════════════════════════════════════════════════════════════════════════
def _combined_mark(st: dict) -> int:
    return int(st["fwmark"], 16) | int(_CT_MARK, 16)


def write_conf(st: dict) -> bool:
    """mtproto.conf: qnum/fwmark/lua/filter-tcp/ranges/desync. v2/v3 работают
    по всему потоку: окно считается внутри lua (out/in-range = a)."""
    ZAPRET2_ETC_DIR.mkdir(parents=True, exist_ok=True)
    ports = filter_ports(st)
    debug_line = f"--debug=@{st['debug_log']}\n" if st["debug"] else ""
    out = st["out_range"] if st["profile"] == "v1" else "a"
    inn = st["in_range"] if st["profile"] == "v1" else "a"
    exclude_line = (f"--ipset-exclude={EXCLUDE_FILE}\n"
                    if EXCLUDE_FILE.is_file() else "")

    if st["profile"] == "v3":
        ios = {"normal": "all", "bypass": "bypass"}.get(st["ios"], "split")
        frag = "" if st["v3_other_fragment"] else ":other_fragment=off"
        body = (
            f"--qnum {st['qnum']}\n"
            f"--fwmark={st['fwmark']}\n"
            "--server\n"
            f"{debug_line}"
            f"--lua-init=@{ZAPRET2_LUA_DIR}/zapret-lib.lua\n"
            f"--lua-init=@{ZAPRET2_LUA_DIR}/zapret-auto.lua\n"
            f"--lua-init=@{ZAPRET2_LUA}\n"
            f"--filter-tcp={ports}\n"
            f"{exclude_line}"
            f"--out-range={out}\n"
            f"--in-range={inn}\n"
            "--payload-disable=all\n"
            f"--lua-desync=paws:mode=ts:hold={st['v3_hold']}:total={st['v3_total']}"
            f":seg=1300:tsback=120000:seqoff=1073741824:sh={st['v3_chop']}"
            f":shlimit=8192:ios={ios}{frag}\n"
            "--new\n")
    else:
        body = (
            f"--qnum {st['qnum']}\n"
            f"--fwmark={st['fwmark']}\n"
            "--server\n"
            f"{debug_line}"
            f"--lua-init=@{ZAPRET2_LUA_DIR}/zapret-lib.lua\n"
            f"--lua-init=@{ZAPRET2_LUA_DIR}/zapret-antidpi.lua\n"
            f"--lua-init=@{ZAPRET2_LUA_DIR}/zapret-auto.lua\n"
            f"--lua-init=@{ZAPRET2_LUA}\n"
            f"--filter-tcp={ports}\n"
            f"{exclude_line}"
            f"--out-range={out}\n"
            f"--in-range={inn}\n"
            "--payload-disable=all\n"
            "--lua-desync=lets_resend\n"
            "--new\n")
    try:
        tmp = ZAPRET2_CONF.with_suffix(".tmp")
        tmp.write_text(body)
        tmp.replace(ZAPRET2_CONF)
    except Exception as e:
        _err(f"Не удалось записать конфиг: {e}")
        return False
    _ok(f"Конфиг записан: {ZAPRET2_CONF} (порт={ports} профиль={st['profile']})")
    return True


# ══════════════════════════════════════════════════════════════════════════════
#  LUA-СКРИПТЫ (шаблоны MEKO/MTProxyL, подстановка @TOKEN@)
# ══════════════════════════════════════════════════════════════════════════════
LUA_V1 = r"""-- Zapret2 MTProto fix — MTProxyL
-- Серверный обход: disorder + badsum + window control
-- https://github.com/Liafanx/MTProxyL
local ios_mss, ios_limit = @IOS_MSS@, 8192
local sequence_space = 4294967296

local function is_ios_syn(tcp)
    if tcp.th_win ~= 65535 or not tcp.options then return false end
    local o, n = tcp.options, #tcp.options
    if n == 8 and o[8].kind == 0 then n = 7 end
    return n == 7 and o[1].kind == 2 and o[2].kind == 1 and o[3].kind == 3 and
        o[4].kind == 1 and o[5].kind == 1 and o[6].kind == 8 and o[7].kind == 4
end

local function ios_client_data(ctx, state, tcp, payload)
    local offset = (tcp.th_seq - state.ack0) % sequence_space
    if state.hello_end then
        if state.ios_reply and offset >= state.hello_end and offset < sequence_space / 2 then
            instance_cutoff(ctx, nil)
        end
    elseif offset < 6 then
        -- Собираем первые шесть байт даже при разбитом заголовке TLS.
        local h = state.hello_header or {}
        state.hello_header = h
        for i = 1, math.min(#payload, 6 - offset) do h[offset + i] = payload:byte(i) end
        if h[1] and h[2] and h[3] and h[4] and h[5] and h[6] then
            local size = h[4] * 256 + h[5]
            if h[1] == 22 and h[2] == 3 and h[6] == 1 and size >= 4 and size <= 16384 then
                state.hello_end = 5 + size
            else
                instance_cutoff(ctx, nil)
            end
        end
    end
    return VERDICT_PASS
end

local function ios_server_data(ctx, desync, state, tcp, payload)
    if #payload == 0 then return VERDICT_PASS end
    local offset = (tcp.th_seq - state.ios_server_seq) % sequence_space
    if not state.hello_end or offset >= ios_limit then
        instance_cutoff(ctx, nil)
        return VERDICT_PASS
    end
    state.ios_reply = true
    local limit = math.min(#payload, ios_limit - offset)
    if limit <= ios_mss then return VERDICT_PASS end
    -- Инъекции получают штатную метку nfqws2 и проходят мимо очереди.
    for off = 0, limit - 1, ios_mss do
        local piece = payload:sub(off + 1, math.min(off + ios_mss, limit))
        if not rawsend_payload_segmented(desync, piece, off) then return VERDICT_PASS end
    end
    if limit < #payload and not rawsend_payload_segmented(desync, payload:sub(limit + 1), limit) then
        return VERDICT_PASS
    end
    return VERDICT_DROP
end

function lets_resend(ctx, desync)
    local dis = desync.dis
    local tcp = dis.tcp
    local payload = dis.payload or ""
    local state = desync.track and desync.track.lua_state
    if not tcp then return VERDICT_PASS end
    local flags = tcp.th_flags
    if bitand(flags, TH_FIN + TH_RST) ~= 0 then return VERDICT_PASS end

    -- Клиентский SYN: iOS обрабатываем только дроблением ServerHello.
    if state and not desync.outgoing and bitand(flags, TH_SYN + TH_ACK) == TH_SYN then
        state.ios = ios_mss > 0 and is_ios_syn(tcp)
        return VERDICT_PASS
    end

    if desync.outgoing then
        -- SYN+ACK: запоминаем ack и зажимаем окно
        if bitand(flags, TH_SYN + TH_ACK) == (TH_SYN + TH_ACK) then
            if not state then return VERDICT_PASS end
            state.ack0 = tcp.th_ack
            if state.ios then
                state.ios_server_seq = (tcp.th_seq + 1) % sequence_space
                return VERDICT_PASS
            end
            tcp.th_win = @WIN_SYNACK@
            return VERDICT_MODIFY
        end
        if state and state.ios then return ios_server_data(ctx, desync, state, tcp, payload) end
        -- Пустые ACK: зажимаем окно, отпускаем после первого payload
        if bitand(flags, TH_SYN + TH_ACK) == TH_ACK then
            local ack0 = state and state.ack0
            if ack0 and (tcp.th_ack - ack0 >= @WIN_SYNACK@) then
                instance_cutoff(ctx, true)
                desync.arg.fwmark = 0x40000
                rawsend_dissect_segmented(desync)
                return VERDICT_DROP
            end
            tcp.th_win = @WIN_ACK@
            return VERDICT_MODIFY
        end
    elseif state and state.ios then
        if #payload == 0 then return VERDICT_PASS end
        return ios_client_data(ctx, state, tcp, payload)
    end

    -- Только первый data-пакет клиента
    if #payload == 0 or desync.track == nil or desync.track.pos.client.tcp.rseq ~= 1 then
        return VERDICT_PASS
    end

    -- Split на 3 части, средняя с badsum (disorder)
    local len = @SPLIT_LEN@
    local first  = string.sub(payload, 1, len)
    local second = string.sub(payload, len + 1, 2 * len)
    local third  = string.sub(payload, 2 * len + 1)
    rawsend_payload_segmented(desync, first)
    rawsend_payload_segmented(desync, third, 2 * len)
    desync.arg["badsum"] = true
    rawsend_payload_segmented(desync, second, len)
    instance_cutoff(ctx, false)
    return VERDICT_DROP
end"""

LUA_V2 = r"""-- Zapret2 MTProto fix v2 — MTProxyL
local win, len, release_at = @V2_WIN@, @V2_LEN@, @V2_RELEASE@
local ios_mss, ios_limit = @IOS_MSS@, 8192
local sequence_space = 4294967296

local function get_wscale(options)
    local i = find_tcp_option(options, TCP_KIND_SCALE)
    local data = i and options[i].data
    return math.min(data and data:byte(1) or 0, 14)
end

local function ack_window(shift)
    local unit = 2 ^ shift
    return math.max(math.floor(win / unit + 0.5), math.floor(len / unit) + 1)
end

local function is_ios_syn(tcp)
    if tcp.th_win ~= 65535 or not tcp.options then return false end
    local o, n = tcp.options, #tcp.options
    if n == 8 and o[8].kind == 0 then n = 7 end
    return n == 7 and o[1].kind == 2 and o[2].kind == 1 and o[3].kind == 3 and
        o[4].kind == 1 and o[5].kind == 1 and o[6].kind == 8 and o[7].kind == 4
end

local function ios_client_data(ctx, state, tcp, payload)
    local offset = (tcp.th_seq - state.ack0) % sequence_space
    if state.hello_end then
        if state.ios_reply and offset >= state.hello_end and offset < sequence_space / 2 then
            instance_cutoff(ctx, nil)
        end
    elseif offset < 6 then
        -- Собираем первые шесть байт даже при разбитом заголовке TLS.
        local h = state.hello_header or {}
        state.hello_header = h
        for i = 1, math.min(#payload, 6 - offset) do h[offset + i] = payload:byte(i) end
        if h[1] and h[2] and h[3] and h[4] and h[5] and h[6] then
            local size = h[4] * 256 + h[5]
            if h[1] == 22 and h[2] == 3 and h[6] == 1 and size >= 4 and size <= 16384 then
                state.hello_end = 5 + size
            else
                instance_cutoff(ctx, nil)
            end
        end
    end
    return VERDICT_PASS
end

local function ios_server_data(ctx, desync, state, tcp, payload)
    if #payload == 0 then return VERDICT_PASS end
    local offset = (tcp.th_seq - state.ios_server_seq) % sequence_space
    if not state.hello_end or offset >= ios_limit then
        instance_cutoff(ctx, nil)
        return VERDICT_PASS
    end
    state.ios_reply = true
    local limit = math.min(#payload, ios_limit - offset)
    if limit <= ios_mss then return VERDICT_PASS end
    -- Инъекции получают штатную метку nfqws2 и проходят мимо очереди.
    for off = 0, limit - 1, ios_mss do
        local piece = payload:sub(off + 1, math.min(off + ios_mss, limit))
        if not rawsend_payload_segmented(desync, piece, off) then return VERDICT_PASS end
    end
    if limit < #payload and not rawsend_payload_segmented(desync, payload:sub(limit + 1), limit) then
        return VERDICT_PASS
    end
    return VERDICT_DROP
end

function lets_resend(ctx, desync)
    local dis = desync.dis
    local tcp = dis.tcp
    local payload = dis.payload or ""
    local state = desync.track and desync.track.lua_state
    if not tcp or not state then return VERDICT_PASS end
    local flags = tcp.th_flags
    if bitand(flags, TH_FIN + TH_RST) ~= 0 then return VERDICT_PASS end
    if not desync.outgoing and bitand(flags, TH_SYN + TH_ACK) == TH_SYN then
        state.ios = ios_mss > 0 and is_ios_syn(tcp)
        return VERDICT_PASS
    end

    if desync.outgoing then
        if bitand(flags, TH_SYN + TH_ACK) == TH_SYN + TH_ACK then
            state.ack0 = tcp.th_ack
            state.broken_upto = 0
            if state.ios then
                state.ios_server_seq = (tcp.th_seq + 1) % sequence_space
                return VERDICT_PASS
            end
            state.win_ack = ack_window(get_wscale(tcp.options))
            -- На SYN+ACK масштаб объявляется, а поле окна передаётся в байтах.
            wsize_rewrite(dis, {wsize = math.min(win, tcp.th_win)})
            return VERDICT_MODIFY
        end
        if not state.ack0 or bitand(flags, TH_ACK) == 0 then return VERDICT_PASS end
        if state.ios then return ios_server_data(ctx, desync, state, tcp, payload) end
        if #payload > 0 or (tcp.th_ack - state.ack0) % sequence_space >= release_at then
            instance_cutoff(ctx, nil)
            return VERDICT_PASS
        end
        wsize_rewrite(dis, {wsize = math.min(state.win_ack, tcp.th_win)})
        return VERDICT_MODIFY
    end

    if not state.ack0 or #payload == 0 then return VERDICT_PASS end
    if state.ios then return ios_client_data(ctx, state, tcp, payload) end
    local offset = (tcp.th_seq - state.ack0) % sequence_space
    if offset >= release_at or offset < state.broken_upto then return VERDICT_PASS end
    if #payload <= len then return VERDICT_PASS end

    local first = payload:sub(1, len)
    local middle = payload:sub(len + 1, 2 * len)
    local tail = payload:sub(2 * len + 1)
    if not rawsend_payload_segmented(desync, first) then return VERDICT_PASS end
    if #tail > 0 and not rawsend_payload_segmented(desync, tail, 2 * len) then return VERDICT_PASS end
    local saved_badsum = desync.arg.badsum
    desync.arg.badsum = true
    local sent = rawsend_payload_segmented(desync, middle, len)
    desync.arg.badsum = saved_badsum
    if not sent then return VERDICT_PASS end
    state.broken_upto = offset + #payload
    return VERDICT_DROP
end"""

LUA_V3 = r"""-- Zapret2 MTProto fix v3 — MTProxyL (волна v1.8.10–v1.8.12)
-- Профиль ios+all: обработка всех клиентов на этапе рукопожатия.
-- https://github.com/Liafanx/MTProxyL

local SEQ_SPACE = 4294967296
local DEF_HOLD = @V3_HOLD@
local DEF_TOTAL = @V3_TOTAL@
local DEF_SEG = 1300
local DEF_TSBACK = 120000
local DEF_SEQOFF = 0x40000000
local DEF_HOLDWIN = @V3_HOLD@
local DEF_SH = @V3_CHOP@
local DEF_SHLIMIT = 8192
local DEF_BANNER = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"
local TAIL_CAP = 8192
local bridge_pending = {}
local bridge_count, bridge_sweep_at = 0, 0

-- string.unpack в песочнице nfqws2 недоступен — считаем байты вручную.
local function u32be(d, pos)
        return d:byte(pos) * 16777216 + d:byte(pos + 1) * 65536 + d:byte(pos + 2) * 256 + d:byte(pos + 3)
end

local function u32bin(v)
        v = v % SEQ_SPACE
        return string.char(math.floor(v / 16777216) % 256,
                math.floor(v / 65536) % 256, math.floor(v / 256) % 256, v % 256)
end

local function is_ios_syn(tcp)
        if tcp.th_win ~= 65535 or not tcp.options then return false end
        local o, n = tcp.options, #tcp.options
        if n == 8 and o[8].kind == 0 then n = 7 end
        return n == 7 and o[1].kind == 2 and o[2].kind == 1 and o[3].kind == 3 and
                o[4].kind == 1 and o[5].kind == 1 and o[6].kind == 8 and o[7].kind == 4
end

-- Bridge (Docker DNAT): связывает состояние потока между хуками, где
-- DNAT уже сменил адрес/порт (forward↔postrouting). Хост-режим Химеры
-- не задаёт bridge=1 — код инертен. Порт MTProxyL v1.8.10 дословно.
local function bridge_state(dis, state, outgoing, flags)
        local tcp = dis.tcp
        local syn = bitand(flags, TH_SYN + TH_ACK)
        if syn ~= TH_SYN and syn ~= TH_SYN + TH_ACK then return state.bridge_flow end
        local now = os.time()
        if now >= bridge_sweep_at then
                for key, entry in pairs(bridge_pending) do
                        if entry.expires <= now then
                                bridge_pending[key], bridge_count = nil, bridge_count - 1
                        end
                end
                bridge_sweep_at = now + 5
        end
        if not outgoing and syn == TH_SYN then
                if state.bridge_flow then return state.bridge_flow end
                local key = dis.ip.ip_src .. ":" .. tcp.th_sport .. ":" .. ((tcp.th_seq + 1) % SEQ_SPACE)
                local entry = bridge_pending[key]
                if entry then
                        entry.flow = nil
                        return nil
                end
                if bridge_count < 4096 then
                        local flow = {}
                        bridge_pending[key] = { flow = flow, expires = now + 30 }
                        bridge_count = bridge_count + 1
                        state.bridge_flow = flow
                        return flow
                end
                return nil
        end
        if outgoing and syn == TH_SYN + TH_ACK then
                local key = dis.ip.ip_dst .. ":" .. tcp.th_dport .. ":" .. tcp.th_ack
                local entry = bridge_pending[key]
                local flow = entry and entry.expires > now and entry.flow
                if flow and (not state.bridge_flow or state.bridge_flow == flow) then
                        bridge_pending[key], bridge_count = nil, bridge_count - 1
                        state.bridge_flow = flow
                end
                return state.bridge_flow
        end
end

local function ts_shift(dis, delta)
        local tcp = dis.tcp
        if not tcp or not tcp.options then return false end
        local i = find_tcp_option(tcp.options, TCP_KIND_TS)
        if not i then return false end
        local d = tcp.options[i].data
        if not d or #d < 8 then return false end
        local tsval = u32be(d, 1)
        local tsecr = d:sub(5, 8)
        tcp.options[i].data = u32bin(tsval - delta) .. tsecr
        return true
end

local function piece(banner, off, len)
        local s = off == 0 and banner or ""
        if #s >= len then return s:sub(1, len) end
        local fill = "0123456789abcdef"
        local need = len - #s
        local reps = math.ceil(need / #fill)
        return s .. string.rep(fill, reps):sub(1, need)
end

local function fake_desync(desync, dis)
        return {
                dis = dis,
                arg = {},
                ifout = nil,
                fwmark = desync.fwmark,
                tcp_mss = desync.tcp_mss or 1400,
                outgoing = false,
                track = desync.track,
        }
end

local function send_fakes(desync, opt)
        local dis = deepcopy(desync.dis)
        local ok
        if opt.mode == "badseq" then
                dis.tcp.th_seq = (dis.tcp.th_seq + opt.seqoff) % SEQ_SPACE
                ok = true
        else
                ok = ts_shift(dis, opt.tsback)
        end
        if not ok then return 0 end
        dis.payload = ""
        local fake = {
                dis = dis,
                arg = {},
                ifout = desync.ifout,
                fwmark = desync.fwmark,
                tcp_mss = desync.tcp_mss or 1400,
                outgoing = true,
                track = desync.track,
        }
        local sent = 0
        for off = 0, opt.total - 1, opt.seg do
                local len = math.min(opt.seg, opt.total - off)
                if not rawsend_payload_segmented(fake, piece(opt.banner, off, len), off) then break end
                sent = sent + len
        end
        DLOG("paws: sent "..sent.." mode="..opt.mode.." ok="..tostring(ok).." seqoff="..opt.seqoff)
        return sent
end

local function flush_tail(desync, state)
        local list = state.paws_pending
        if not list then return 0 end
        local total = 0
        for i = 1, #list do
                local p = list[i]
                if rawsend_payload_segmented(fake_desync(desync, p.dis), p.dis.payload) then
                        total = total + #p.dis.payload
                end
        end
        state.paws_pending = nil
        return total
end

local function stash(state, dis, payload, seq_off)
        if not state.paws_pending then state.paws_pending = {} end
        local used = state.paws_bytes or 0
        if used + #payload > TAIL_CAP then return false end
        local d = deepcopy(dis)
        d.payload = payload
        d.tcp.th_seq = (d.tcp.th_seq + seq_off) % SEQ_SPACE
        table.insert(state.paws_pending, { dis = d })
        state.paws_bytes = used + #payload
        return true
end

function paws(ctx, desync)
        local dis = desync.dis
        local tcp = dis.tcp
        local state = desync.track and desync.track.lua_state
        if not tcp or not state then return VERDICT_PASS end
        local flags = tcp.th_flags
        if bitand(flags, TH_FIN + TH_RST) ~= 0 then return VERDICT_PASS end
        -- DNAT меняет адрес/порт между forward и postrouting.
        if desync.arg.bridge and dis.ip then
                state = bridge_state(dis, state, desync.outgoing, flags)
                if not state then return VERDICT_PASS end
        end
        local payload = dis.payload or ""
        local hold = tonumber(desync.arg.hold) or DEF_HOLD
        local mode = desync.arg.mode or "ts"
        local ios_mode = desync.arg.ios or "all"
        local fragment_others = desync.arg.other_fragment ~= "off"
        if state.paws_ios and ios_mode == "bypass" then return VERDICT_PASS end

        if desync.outgoing then
                if bitand(flags, TH_SYN + TH_ACK) == TH_SYN + TH_ACK then
                        if state.paws_ios and ios_mode ~= "all" then
                                state.paws_sisn = tcp.th_seq
                                state.paws_ok = true
                                state.paws_ready = true
                                DLOG("paws: ios chop only")
                                return VERDICT_PASS
                        end
                        state.paws_client0 = tcp.th_ack
                        state.paws_sisn = tcp.th_seq
                        local has_ts = find_tcp_option(tcp.options, TCP_KIND_TS) ~= nil
                        -- Клиентам без TCP-timestamps отправляем внеоконный вариант.
                        local effmode = mode
                        if mode ~= "chop" and mode ~= "badseq" and not has_ts then effmode = "badseq" end
                        state.paws_effmode = effmode
                        state.paws_ok = (effmode == "badseq") or (mode == "chop") or has_ts
                        DLOG("paws: synack mode="..mode.." eff="..effmode.." ts="..tostring(has_ts))
                        if mode == "chop" then state.paws_ready = true; return VERDICT_PASS end
                        local hw = tonumber(desync.arg.holdwin) or DEF_HOLDWIN
                        if state.paws_ok and hw > 0 then
                                tcp.th_win = hw
                                state.paws_holdwin = hw
                                DLOG("paws: synack win "..hw)
                                return VERDICT_MODIFY
                        end
                        return VERDICT_PASS
                end
                if state.paws_ok and not state.paws_ready and #payload == 0
                                and bitand(flags, TH_ACK) ~= 0 then
                        local acked = (tcp.th_ack - (state.paws_client0 or 0)) % SEQ_SPACE
                        if state.paws_client0 and acked >= hold then
                                send_fakes(desync, {
                                        mode = state.paws_effmode or mode,
                                        total = tonumber(desync.arg.total) or DEF_TOTAL,
                                        seg = tonumber(desync.arg.seg) or DEF_SEG,
                                        tsback = tonumber(desync.arg.tsback) or DEF_TSBACK,
                                        seqoff = tonumber(desync.arg.seqoff) or DEF_SEQOFF,
                                        banner = desync.arg.banner or DEF_BANNER,
                                })
                                state.paws_ready = true
                                local sent = flush_tail(desync, state)
                                DLOG("paws: tail flushed "..sent)
                        end
                        return VERDICT_PASS
                end
                if state.paws_ok and state.paws_ready and #payload > 0 and state.paws_sisn then
                        local sh = tonumber(desync.arg.sh) or DEF_SH
                        local lim = tonumber(desync.arg.shlimit) or DEF_SHLIMIT
                        local offset = (tcp.th_seq - (state.paws_sisn + 1)) % SEQ_SPACE
                        if sh > 0 and offset < lim and (fragment_others or state.paws_ios) then
                                for off = 0, #payload - 1, sh do
                                        if not rawsend_payload_segmented(desync, payload:sub(off + 1, off + sh), off) then
                                                return VERDICT_PASS
                                        end
                                end
                                DLOG("paws: sh chopped "..#payload.." by "..sh.." at "..offset)
                                return VERDICT_DROP
                        end
                end
                return VERDICT_PASS
        end

        -- Отмечаем iOS для независимой настройки ответа.
        if (ios_mode ~= "all" or not fragment_others) and #payload == 0 and bitand(flags, TH_SYN + TH_ACK) == TH_SYN and is_ios_syn(tcp) then
                state.paws_ios = true
                DLOG("paws: ios client")
                return VERDICT_PASS
        end

        -- Входящие данные клиента.
        if #payload == 0 or not state.paws_client0 or not state.paws_ok then return VERDICT_PASS end
        if state.paws_ready then return VERDICT_PASS end
        local offset = (tcp.th_seq - state.paws_client0) % SEQ_SPACE
        if not state.paws_hold then
                if offset ~= 0 or #payload <= hold then return VERDICT_PASS end
                local head = payload:sub(1, hold)
                if not rawsend_payload_segmented(desync, head) then return VERDICT_PASS end
                if not stash(state, dis, payload:sub(hold + 1), hold) then return VERDICT_PASS end
                state.paws_hold = true
                DLOG("paws: hold "..hold.." of "..#payload)
                return VERDICT_DROP
        end
        if stash(state, dis, payload, 0) then return VERDICT_DROP end
        state.paws_ready = true
        flush_tail(desync, state)
        return VERDICT_PASS
end"""


def _lua_render(template: str, st: dict) -> str:
    """Подстановка параметров в lua-шаблон (@IOS_MSS@ подставляется по ios)."""
    ios_mss = st["ios_mss"] if st["ios"] == "split" else 0
    repl = {
        "@IOS_MSS@": str(ios_mss),
        "@SPLIT_LEN@": str(st["split_len"]),
        "@WIN_SYNACK@": str(st["win_synack"]),
        "@WIN_ACK@": str(st["win_ack"]),
        "@V2_WIN@": str(st["v2_win"]),
        "@V2_LEN@": str(st["v2_len"]),
        "@V2_RELEASE@": str(st["v2_release"]),
        "@V3_HOLD@": str(st["v3_hold"]),
        "@V3_TOTAL@": str(st["v3_total"]),
        "@V3_CHOP@": str(st["v3_chop"]),
    }
    out = template
    for k, v in repl.items():
        out = out.replace(k, v)
    return out


def write_lua(st: dict) -> bool:
    """mtproto.lua текущего профиля (атомарная запись)."""
    ZAPRET2_LUA_DIR.mkdir(parents=True, exist_ok=True)
    template = {"v1": LUA_V1, "v2": LUA_V2, "v3": LUA_V3}[st["profile"]]
    if st["profile"] == "v2" and not (validate_v2(st["v2_win"], st["v2_len"])
                                      and validate_v2_extra(st["v2_release"],
                                                            st["ios"], st["ios_mss"])):
        _err("Параметры v2 некорректны: 1 <= len < win <= 1400, "
             "release 1..65535, iOS exclude|split|normal, MSS 64..1460")
        return False
    if st["profile"] == "v3" and not validate_v3(st["v3_hold"], st["v3_total"],
                                                  st["v3_chop"]):
        _err("Параметры v3 некорректны: hold 100..4000, total 0 или "
             "4096..200000, sh 0 или 32..1460")
        return False
    try:
        tmp = ZAPRET2_LUA.with_suffix(".tmp")
        tmp.write_text(_lua_render(template, st))
        tmp.chmod(0o644)
        tmp.replace(ZAPRET2_LUA)
    except Exception as e:
        _err(f"Не удалось записать lua: {e}")
        return False
    _ok(f"Lua-скрипт записан: {ZAPRET2_LUA} ({st['profile']})")
    return True


# ══════════════════════════════════════════════════════════════════════════════
#  СТАРТ-СКРИПТ + СЛУЖБА (порт zapret2_write_service; режим хоста — без docker)
# ══════════════════════════════════════════════════════════════════════════════
def write_service(st: dict) -> bool:
    """/usr/local/sbin/telemt-zapret2-start.sh (nft-таблица + exec nfqws2) и
    systemd-юнит с ExecStop=удаление таблицы. tcp_tw_reuse=1 — TIME_WAIT-сокеты
    ядра не должны рвать повторные подключения за NAT (порт MTProxyL).
    v3 (волна v1.8.10–v1.8.12): modprobe conntrack до sysctl acct (отказ
    фатален), invalid-drop только по портам прокси, штамп V3_RULES_REV."""
    port = nft_port_spec(st)
    fwmark = st["fwmark"]
    combined = f"0x{_combined_mark(st):08x}"
    limit = limit_match(st["queue_limit"])
    try:
        START_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
        body = f"""#!/bin/bash
set -e
TABLE="{NFT_TABLE}"
FWMARK="{fwmark}"
PORT="{port}"
QNUM="{st['qnum']}"
PROFILE="{st['profile']}"
V3_RULES_REV={V3_RULES_REV}
CT_MARK="{_CT_MARK}"
COMBINED_MARK="{combined}"
LIMIT_MATCH="{limit}"
# TIME_WAIT-сокеты не должны рвать повторные подключения за NAT/CGNAT
sysctl -w net.ipv4.tcp_tw_reuse=1 >/dev/null 2>&1 || true
# Учёт conntrack: v3-правила используют ct state, потолок — ct packets. На
# модульных ядрах после ребута ключа sysctl ещё нет — modprobe ДО sysctl
# (MTProxyL v1.8.12); для v3 отказ фатален: правила молча не работали бы.
if [ "$PROFILE" = "v3" ]; then
    modprobe nf_conntrack 2>/dev/null || true
    modprobe nfnetlink_queue 2>/dev/null || true
    sysctl -w net.netfilter.nf_conntrack_acct=1 >/dev/null || {{
        echo "telemt zapret2: не удалось включить учёт пакетов conntrack" >&2
        exit 1
    }}
fi
nft delete table ip "$TABLE" 2>/dev/null || true
nft add table ip "$TABLE"
nft "add chain ip $TABLE predefrag {{ type filter hook output priority -401; policy accept; }}"
if [ "$PROFILE" = "v1" ]; then
    nft "add rule ip $TABLE predefrag meta mark $COMBINED_MARK counter accept"
fi
nft "add rule ip $TABLE predefrag meta mark and $FWMARK != 0x00000000 counter notrack"
if [ "$PROFILE" = "v1" ]; then
    nft "add chain ip $TABLE output {{ type route hook output priority mangle; policy accept; }}"
    nft "add rule ip $TABLE output meta mark and $COMBINED_MARK == $COMBINED_MARK ct mark set $CT_MARK counter accept"
fi
nft "add chain ip $TABLE postrouting {{ type filter hook postrouting priority srcnat + 1; policy accept; }}"
if [ "$PROFILE" = "v1" ]; then
    nft "add rule ip $TABLE postrouting ct mark $CT_MARK counter accept"
fi
[ -z "$LIMIT_MATCH" ] || nft "add rule ip $TABLE postrouting $LIMIT_MATCH counter accept"
nft "add rule ip $TABLE postrouting meta mark and $FWMARK == 0x00000000 tcp sport $PORT counter queue num $QNUM bypass"
nft "add chain ip $TABLE prerouting {{ type filter hook prerouting priority mangle; policy accept; }}"
if [ "$PROFILE" = "v3" ]; then
    # v3: invalid-drop только по портам прокси — blanket-правило задевало
    # посторонний трафик хоста (MTProxyL v1.8.10)
    nft "add rule ip $TABLE prerouting tcp dport $PORT ct state invalid counter drop"
else
    nft "add rule ip $TABLE prerouting ct state invalid counter drop"
fi
if [ "$PROFILE" = "v1" ]; then
    nft "add rule ip $TABLE prerouting ct mark $CT_MARK counter accept"
fi
[ -z "$LIMIT_MATCH" ] || nft "add rule ip $TABLE prerouting $LIMIT_MATCH counter accept"
nft "add rule ip $TABLE prerouting meta mark and $FWMARK == 0x00000000 tcp dport $PORT counter queue num $QNUM bypass"
echo "telemt zapret2: NFT table $TABLE applied (port=$PORT qnum=$QNUM fwmark=$FWMARK profile=$PROFILE)"
# Учёт пакетов conntrack для потолка очереди (без него правило молча не работает)
[ -z "$LIMIT_MATCH" ] || sysctl -w net.netfilter.nf_conntrack_acct=1 >/dev/null 2>&1 || true
exec {ZAPRET2_BIN} @{ZAPRET2_CONF}
"""
        tmp = START_SCRIPT.with_suffix(".tmp")
        tmp.write_text(body)
        tmp.chmod(0o755)
        tmp.replace(START_SCRIPT)

        unit = UNIT_PATH
        unit.write_text(
            f"[Unit]\n"
            f"Description=Telemt Zapret2 MTProto fix (chimera)\n"
            f"After=network-online.target nftables.service\n"
            f"Wants=network-online.target\n\n"
            f"[Service]\n"
            f"Type=simple\n"
            f"ExecStart={START_SCRIPT}\n"
            f"ExecStop=/usr/sbin/nft delete table ip {NFT_TABLE}\n"
            f"Restart=on-failure\n"
            f"RestartSec=2\n"
            f"StandardOutput=journal\n"
            f"StandardError=journal\n\n"
            f"[Install]\n"
            f"WantedBy=multi-user.target\n")
        unit.chmod(0o644)
        # tcp_tw_reuse переживает перезагрузку (порт MTProxyL)
        SYSCTL_FILE.write_text("net.ipv4.tcp_tw_reuse = 1\n")
        _sh(["systemctl", "daemon-reload"])
        _sh(["systemctl", "reset-failed", SERVICE])
    except Exception as e:
        _err(f"Не удалось записать службу: {e}")
        return False
    _ok(f"Служба создана: {SERVICE}")
    return True


def write_all(st: dict) -> bool:
    return write_conf(st) and write_lua(st) and write_service(st)


def rules_stale(st: dict) -> bool:
    """Старт-скрипт v3 старой ревизии правил? (штамп V3_RULES_REV; после
    апгрейда Химеры v3-механика должна быть перегенерирована — порт
    MTProxyL zapret2_nft_profile_current)."""
    if st.get("profile") != "v3" or not st.get("applied"):
        return False
    try:
        return f"V3_RULES_REV={V3_RULES_REV}" not in START_SCRIPT.read_text()
    except Exception:
        return False


# ══════════════════════════════════════════════════════════════════════════════
#  NFT-ПРАВИЛА (переприменение при работающей службе — порт zapret2_apply_nft)
# ══════════════════════════════════════════════════════════════════════════════
def _conntrack_acct(st: dict) -> bool:
    """Учёт conntrack (порт MTProxyL v1.8.12
    _zapret2_enable_conntrack_accounting): на ядрах, где nf_conntrack —
    модуль, после перезагрузки ключ net.netfilter.nf_conntrack_acct ещё не
    существует — правила с ct молча не работают. modprobe ДО sysctl; для
    v3 отказ фатален, для остальных профилей — только при потолке очереди
    (ct packets) и не строго."""
    if st["profile"] == "v3":
        _sh(["modprobe", "nf_conntrack"])
        _sh(["modprobe", "nfnetlink_queue"])
        r = _sh(["sysctl", "-w", "net.netfilter.nf_conntrack_acct=1"])
        if r.returncode != 0:
            _err("Zapret2 v3: не удалось включить учёт пакетов conntrack "
                 "(nf_conntrack как модуль? modprobe nf_conntrack)")
            return False
        return True
    if not limit_match(st["queue_limit"]):
        return True
    _sh(["sysctl", "-w", "net.netfilter.nf_conntrack_acct=1"])
    return True


def apply_nft(st: dict) -> bool:
    """Таблица ip telemt_zapret2 (режим хоста): predefrag/output(v1)/
    postrouting/prerouting + queue. v3: invalid-drop только по портам
    прокси + обязательный conntrack-учёт (волна MTProxyL v1.8.10–v1.8.12)."""
    port = nft_port_spec(st)
    fwmark = st["fwmark"]
    combined = f"0x{_combined_mark(st):08x}"
    limit = limit_match(st["queue_limit"])
    if not port:
        _err("Порт не задан — невозможно применить NFT правила")
        return False
    if not _conntrack_acct(st):
        return False
    _sh(["nft", "delete", "table", "ip", NFT_TABLE])
    if _sh(["nft", "add", "table", "ip", NFT_TABLE]).returncode != 0:
        _err(f"Не удалось создать таблицу ip {NFT_TABLE}")
        return False
    cmds = [
        f"add chain ip {NFT_TABLE} predefrag {{ type filter hook output priority -401; policy accept; }}",
    ]
    if st["profile"] == "v1":
        cmds.append(f"add rule ip {NFT_TABLE} predefrag meta mark {combined} counter accept")
    cmds.append(f"add rule ip {NFT_TABLE} predefrag meta mark and {fwmark} != 0x00000000 counter notrack")
    if st["profile"] == "v1":
        cmds.append(f"add chain ip {NFT_TABLE} output {{ type route hook output priority mangle; policy accept; }}")
        cmds.append(f"add rule ip {NFT_TABLE} output meta mark and {combined} == {combined} ct mark set {_CT_MARK} counter accept")
    cmds.append(f"add chain ip {NFT_TABLE} postrouting {{ type filter hook postrouting priority srcnat + 1; policy accept; }}")
    if st["profile"] == "v1":
        cmds.append(f"add rule ip {NFT_TABLE} postrouting ct mark {_CT_MARK} counter accept")
    if limit:
        cmds.append(f"add rule ip {NFT_TABLE} postrouting {limit} counter accept")
    cmds.append(f"add rule ip {NFT_TABLE} postrouting meta mark and {fwmark} == 0x00000000 tcp sport {port} counter queue num {st['qnum']} bypass")
    cmds.append(f"add chain ip {NFT_TABLE} prerouting {{ type filter hook prerouting priority mangle; policy accept; }}")
    if st["profile"] == "v3":
        # v3: invalid-drop только по портам прокси — blanket задевал
        # посторонний трафик хоста (MTProxyL v1.8.10)
        cmds.append(f"add rule ip {NFT_TABLE} prerouting tcp dport {port} ct state invalid counter drop")
    else:
        cmds.append(f"add rule ip {NFT_TABLE} prerouting ct state invalid counter drop")
    if st["profile"] == "v1":
        cmds.append(f"add rule ip {NFT_TABLE} prerouting ct mark {_CT_MARK} counter accept")
    if limit:
        cmds.append(f"add rule ip {NFT_TABLE} prerouting {limit} counter accept")
    cmds.append(f"add rule ip {NFT_TABLE} prerouting meta mark and {fwmark} == 0x00000000 tcp dport {port} counter queue num {st['qnum']} bypass")
    ok = True
    for c in cmds:
        if _sh(["nft", c]).returncode != 0:
            ok = False
            break
    if ok:
        _ok(f"NFT таблица {NFT_TABLE} применена (порт={filter_ports(st)} "
            f"qnum={st['qnum']} fwmark={fwmark} профиль={st['profile']})")
    return ok


def remove_nft() -> None:
    _sh(["nft", "delete", "table", "ip", NFT_TABLE])


# ══════════════════════════════════════════════════════════════════════════════
#  ЖИЗНЕННЫЙ ЦИКЛ
# ══════════════════════════════════════════════════════════════════════════════
def _syn_limiter_present() -> bool:
    """Правила syn_limiter в INPUT? (конфликт: zapret2 заменяет лимитер)."""
    r = _sh(["iptables", "-S", "INPUT"])
    return "telemt-syn-limit" in (r.stdout or "")


def _syn_limiter_disable() -> bool:
    """Выключить syn-limiter через его же state + снятие правил (best-effort)."""
    try:
        from chimera.modules import telemt_syn_limiter as _sl
        cfg = _sl._load_state()
        cfg.enabled = False
        _sl._save_state(cfg)
        _sl._remove_rules()
        return True
    except Exception:
        return False


def service_active() -> bool:
    return _sh(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0


def zapret2_start(st: dict) -> bool:
    if not (ZAPRET2_BIN.is_file() and os_exec(ZAPRET2_BIN)):
        _err(f"Бинарник nfqws2 не найден: {ZAPRET2_BIN}")
        return False
    _sh(["systemctl", "daemon-reload"])
    _sh(["systemctl", "enable", "--now", SERVICE])
    import time as _t
    _t.sleep(1)
    if not service_active():
        _err("zapret2 не запустился")
        _sh(["sh", "-c",
             f"journalctl -u {SERVICE} -n 10 --no-pager 2>/dev/null || true"])
        return False
    st["service_enabled"] = True
    _save_st(st)
    _ok("zapret2 запущен и добавлен в автозапуск")
    return True


def zapret2_start_existing(st: dict) -> bool:
    """Запуск уже установленного (refresh lua → start → apply_nft; при
    устаревшей ревизии v3-правил — полная перегенерация)."""
    if not st["applied"] or not (ZAPRET2_BIN.is_file() and os_exec(ZAPRET2_BIN)):
        _err("Zapret2 не установлен — используйте установку")
        return False
    _sh(["systemctl", "daemon-reload"])
    _sh(["systemctl", "enable", SERVICE])
    if not START_SCRIPT.is_file() or rules_stale(st):
        _info("Старт-скрипт устарел (V3_RULES_REV) или отсутствует — перегенерация")
        write_all(st)
    else:
        write_lua(st)
    _sh(["systemctl", "start", SERVICE])
    import time as _t
    _t.sleep(1)
    if not apply_nft(st):
        return False
    if service_active():
        st["service_enabled"] = True
        _save_st(st)
        _ok("zapret2 запущен и NFT правила применены")
        return True
    _err("zapret2 не запустился")
    _sh(["sh", "-c",
         f"journalctl -u {SERVICE} -n 10 --no-pager 2>/dev/null || true"])
    return False


def zapret2_stop(st: dict) -> bool:
    _sh(["systemctl", "stop", SERVICE])
    _sh(["systemctl", "disable", SERVICE])
    remove_nft()
    st["service_enabled"] = False
    _save_st(st)
    _ok("zapret2 остановлен (NFT таблица удалена)")
    return True


def zapret2_update_config(st: dict) -> bool:
    """Пересоздать конфиг/lua/службу; рестарт если была активна (порт MEKO)."""
    if not st["applied"]:
        _warn("Zapret2 не установлен")
        return False
    was_active = service_active()
    if not write_all(st):
        return False
    _sh(["systemctl", "daemon-reload"])
    _sh(["systemctl", "enable", SERVICE])
    if not was_active:
        _info("Служба остановлена — изменения применятся при следующем запуске")
        return True
    _sh(["systemctl", "restart", SERVICE])
    import time as _t
    _t.sleep(1)
    apply_nft(st)
    if service_active():
        _ok("Конфигурация обновлена, zapret2 перезапущен, NFT правила переприменены")
        return True
    _err("zapret2 не запустился после обновления конфигурации")
    return False


def zapret2_install(st: dict, ask_confirm: bool = True) -> bool:
    """Полная установка: бандл → конфликт с лимитером → очередь → write_all →
    старт (с откатом при неудаче)."""
    if ask_confirm:
        _info(f"Скачивание и установка zapret2 {BUNDLE_VER} (bol-van).")
    if not bundle_fresh():
        if not download_bundle():
            return False
    elif ask_confirm:
        _ok(f"Бандл уже свежий ({BUNDLE_VER})")

    if _syn_limiter_present():
        print(f"  {YELLOW}⚠  SYN-лимитер активен: zapret2 работает на уровне "
              f"пакетов и заменяет его.{NC}")
        print(f"  {DIM}Использование обоих одновременно не рекомендуется.{NC}")
        ans = input(f"  {BOLD}Выключить SYN-лимитер? [Y/n]: {NC}")
        if ans.strip().lower() not in ("n", "no", "н", "нет"):
            if _syn_limiter_disable():
                _ok("SYN-лимитер выключен")
            else:
                _warn("Не удалось выключить SYN-лимитер — возможны конфликты")

    if service_active() or st.get("applied"):
        _info("Остановка службы для переустановки…")
        _sh(["systemctl", "stop", SERVICE])
        remove_nft()
        _sh(["pkill", "-f", str(ZAPRET2_BIN)])

    if queue_in_use(st["qnum"]):
        new_q = find_free_queue(250, 299) or find_free_queue(201, 249)
        if new_q:
            _warn(f"NFQUEUE {st['qnum']} уже занята")
            st["qnum"] = new_q
            _save_st(st)
            _ok(f"Выбрана свободная очередь: {new_q}")
        else:
            _err("Не удалось найти свободную NFQUEUE в диапазоне 201..299")
            return False

    if not write_all(st):
        return False
    if not zapret2_start(st):
        _warn("zapret2 не запустился — выполняю откат")
        cleanup_failed(st)
        return False
    st["applied"] = True
    _save_st(st)
    return True


def cleanup_failed(st: dict) -> None:
    """Следы неудачной установки (порт MEKO zapret2_cleanup_failed_install)."""
    _sh(["systemctl", "stop", SERVICE])
    _sh(["systemctl", "disable", SERVICE])
    _sh(["pkill", "-9", "-f", str(ZAPRET2_BIN)])
    remove_nft()
    UNIT_PATH.unlink(missing_ok=True)
    START_SCRIPT.unlink(missing_ok=True)
    _sh(["systemctl", "daemon-reload"])
    _sh(["systemctl", "reset-failed", SERVICE])
    st["applied"] = False
    st["service_enabled"] = False
    _save_st(st)
    _ok("Следы неудачной установки zapret2 очищены")


def zapret2_remove(st: dict) -> bool:
    """Полное удаление: служба + NFT + конфиг + lua + каталоги + state."""
    _sh(["systemctl", "stop", SERVICE])
    _sh(["systemctl", "disable", SERVICE])
    remove_nft()
    UNIT_PATH.unlink(missing_ok=True)
    START_SCRIPT.unlink(missing_ok=True)
    _sh(["systemctl", "daemon-reload"])
    _sh(["systemctl", "reset-failed", SERVICE])
    ZAPRET2_CONF.unlink(missing_ok=True)
    ZAPRET2_LUA.unlink(missing_ok=True)
    shutil.rmtree(ZAPRET2_DIR, ignore_errors=True)
    shutil.rmtree(ZAPRET2_ETC_DIR, ignore_errors=True)
    SYSCTL_FILE.unlink(missing_ok=True)
    st["applied"] = False
    st["service_enabled"] = False
    _save_st(st)
    _ok("Zapret2 MTProto fix полностью удалён")
    return True


# ══════════════════════════════════════════════════════════════════════════════
#  WSCALE (v1: окно в ACK и масштаб ядра — порт MEKO zapret2_check_wscale)
# ══════════════════════════════════════════════════════════════════════════════
def wscale_info() -> dict:
    """wscale ядра из буфера приёма + рекомендуемый win ACK для порога <1400."""
    def sysctl(name, default=""):
        r = _sh(["sysctl", "-n", name])
        return r.stdout.strip() or default

    try:
        rmem = int(sysctl("net.core.rmem_max", "212992"))
    except ValueError:
        rmem = 212992
    try:
        tcp_rmem_max = int((sysctl("net.ipv4.tcp_rmem", "4096 131072 212992").split() or ["0"] * 3)[2])
    except (ValueError, IndexError):
        tcp_rmem_max = rmem
    buf = max(rmem, tcp_rmem_max)
    wscale, shifted = 0, buf
    while shifted > 65535:
        wscale += 1
        shifted = buf >> wscale
    scale = 1 << wscale
    win_ack_rec = max(1, 1399 // scale)
    real_win = win_ack_rec * scale
    return {"rmem_max": rmem, "tcp_rmem_max": tcp_rmem_max, "buf": buf,
            "wscale": wscale, "scale": scale, "win_ack_rec": win_ack_rec,
            "real_win": real_win, "impossible": scale >= 1400}


# ══════════════════════════════════════════════════════════════════════════════
#  EXCLUDE-ЛИСТ IPv4
# ══════════════════════════════════════════════════════════════════════════════
def exclude_list() -> list:
    try:
        return [ln for ln in EXCLUDE_FILE.read_text().splitlines()
                if ln.strip() and not ln.strip().startswith("#")]
    except Exception:
        return []


def exclude_change(action: str, entry: str) -> bool:
    """add/remove IPv4/CIDR в zapret2-exclude.list (+переприменение, если жив)."""
    norm = exclude_normalize(entry)
    if not norm:
        return False
    try:
        ZAPRET2_ETC_DIR.mkdir(parents=True, exist_ok=True)
        lines = exclude_list()
        if action == "remove" and norm in lines:
            lines.remove(norm)
        elif action == "add" and norm not in lines:
            lines.append(norm)
        EXCLUDE_FILE.write_text("\n".join(lines) + ("\n" if lines else ""))
        EXCLUDE_FILE.chmod(0o644)
    except Exception:
        return False
    st = _load_st()
    if st["applied"] and "--ipset-exclude=" not in ZAPRET2_CONF.read_text():
        zapret2_update_config(st)
    return True


# ══════════════════════════════════════════════════════════════════════════════
#  СТАТУС / СТАТУС-СТРОКА
# ══════════════════════════════════════════════════════════════════════════════
def zapret2_status_line() -> str:
    """Одна строка для шапки меню Telemt."""
    st = _load_st()
    if not st["applied"]:
        return f"{DIM}не установлен{NC}"
    if not (ZAPRET2_BIN.is_file() and os_exec(ZAPRET2_BIN)):
        return f"{YELLOW}бинарник не найден{NC}"
    dbg = f" {YELLOW}debug{NC}" if st["debug"] else ""
    if service_active():
        if st["profile"] == "v3":
            frag = "" if st["v3_other_fragment"] else f" {YELLOW}фрагм-ост=выкл{NC}"
            return (f"{GREEN}активен{NC} (v3 hold={st['v3_hold']} "
                    f"total={st['v3_total']} sh={st['v3_chop']} "
                    f"iOS={st['ios']}/{st['ios_mss']}){dbg}{frag}")
        if st["profile"] == "v2":
            return (f"{GREEN}активен{NC} (v2 win={st['v2_win']} len={st['v2_len']} "
                    f"release={st['v2_release']} iOS={st['ios']}/{st['ios_mss']}){dbg}")
        return (f"{GREEN}активен{NC} (v1 len={st['split_len']} "
                f"win={st['win_synack']}/{st['win_ack']} "
                f"iOS={st['ios']}/{st['ios_mss']}){dbg}")
    return f"{YELLOW}установлен, остановлен{NC} (профиль {st['profile']})"


# ══════════════════════════════════════════════════════════════════════════════
#  МЕНЮ [Z] из mtproto_menu
# ══════════════════════════════════════════════════════════════════════════════
def zapret2_menu() -> None:
    """[Z] Zapret2 MTProto-fix. Рамки — box_renderer."""
    from chimera.modules.box_renderer import (
        _box_top, _box_sep, _box_bottom, _box_row, _box_item, _box_item_exit,
        _box_kv, _box_info, _box_warn,
        GREEN as _GREEN, YELLOW as _YELLOW, CYAN as _CYAN, DIM as _DIM,
        BOLD as _BOLD, RED as _RED, NC as _NC,
    )
    from chimera.modules.proto_common import ProtoCancelled, proto_ask
    _Cancelled = ProtoCancelled

    def _pause():
        try:
            input(f"\n{_CYAN}Enter — продолжить...{_NC}")
        except EOFError:
            print()

    def _ask_int(prompt: str, lo: int, hi: int, cur) -> Optional[int]:
        raw = proto_ask(f"{_CYAN}{prompt} [Enter = {cur}]: {_NC}",
                        default=str(cur), c=True).strip()
        if not raw:
            return None
        if re.fullmatch(r"\d+", raw) and lo <= int(raw) <= hi:
            return int(raw)
        print(f"  {_YELLOW}⚠  Нужно целое {lo}..{hi}{_NC}")
        return None

    while True:
        import os as _os
        _os.system("clear")
        st = _load_st()
        if st["applied"] and rules_stale(st):
            _info("v3-правила старой ревизии (V3_RULES_REV) — перегенерация…")
            zapret2_update_config(st)
        active = service_active() if st["applied"] else False
        fresh = bundle_fresh()

        _box_top("ZAPRET2 MTPROTO-FIX  •  TELEMT (nfqws2, порт MEKO/MTProxyL)")
        _box_row()
        state = (f"{_GREEN}активен{_NC}" if active else
                 (f"{_YELLOW}установлен, остановлен{_NC}" if st["applied"]
                  else f"{_DIM}не установлен{_NC}"))
        _box_kv("Состояние:", state + (f" {_DIM}(бандл {BUNDLE_VER} {'✓' if fresh else 'устарел'}){_NC}"
                 if st["applied"] else ""))
        _box_kv("Профиль:", st["profile"] + {"v1": " — lets_resend (disorder+badsum+окно)",
                                             "v2": " — window simulation",
                                             "v3": " — paws (придержание+фейки+резка)"}[st["profile"]])
        _box_kv("Порты:", filter_ports(st))
        _box_kv("NFQUEUE:", f"{st['qnum']} "
                 + (f"({_DIM}занята!{_NC})" if queue_in_use(st["qnum"]) and not active else ""))
        _box_kv("Потолок очереди:", str(st["queue_limit"]) + " пак. "
                 + (f"{_DIM}(0 = выкл){_NC}" if st["queue_limit"] else ""))
        ios_note = {"bypass": "мимо всего", "exclude": "искл.",
                    "split": "MSS-резка", "normal": "не трогать"}.get(st["ios"], "—")
        _box_kv("iOS:", f"{st['ios']}/{st['ios_mss']} "
                 + f"{_DIM}({ios_note}){_NC}")
        if st["profile"] == "v3":
            frag = (f"{_GREEN}вкл{_NC}" if st["v3_other_fragment"]
                    else f"{_YELLOW}выкл{_NC}")
            _box_kv("v3 фрагм. ост.:", frag + f" {_DIM}(ServerHello не-iOS клиентов){_NC}")
        _box_kv("fwmark:", st["fwmark"] + f" {_DIM}(ct {_CT_MARK}){_NC}")
        ex = exclude_list()
        _box_kv("Exclude IPv4:", ", ".join(ex[:5]) + (f" +{len(ex) - 5}" if len(ex) > 5 else "")
                if ex else f"{_DIM}нет{_NC}")
        if st["debug"]:
            _box_kv("Debug:", f"{_YELLOW}вкл{_NC} → {st['debug_log']}")
        _box_row()
        if st["profile"] == "v1":
            ws = wscale_info()
            if ws["impossible"]:
                _box_warn(f"2^wscale={ws['scale']} ≥ 1400 — дробление ClientHello "
                          "невозможно! Уменьшите rmem_max (пункт [9]).")
            else:
                _box_info(f"wscale={ws['wscale']}: win ACK {st['win_ack']} → "
                          f"{st['win_ack'] * ws['scale']} байт "
                          f"({'<1400 ✓' if st['win_ack'] * ws['scale'] < 1400 else '≥1400 — проверить!'})")
        _box_info("Замена SYN-лимитеру: вмешательство в TCP-хендшейк на уровне")
        _box_info("пакетов; клиенты не требуют установки чего-либо.")
        _box_row()
        _box_sep()
        _box_item("1", "🚀  Установить / обновить бандл + применить")
        _box_item("2", "⏯  Запуск / остановка (NFT-таблица управляется службой)")
        _box_item("3", "🔁  Профиль: v1 | v2 | v3 (переприменить)")
        _box_item("4", "⚙️  Параметры текущего профиля")
        _box_item("5", "🍎  iOS: режим + MSS (дробление ServerHello)")
        _box_item("6", "🔌  Порты: главный (telemt.toml) + дополнительные")
        _box_item("7", "🧵  NFQUEUE: номер + потолок пакетов соединения")
        _box_item("8", "🚫  Exclude-лист IPv4 (не обрабатывать эти клиентов)")
        _box_item("9", "📏  Wscale-проверка + оптимизация win ACK (v1)")
        _box_item("D", "🐞  Debug: вкл/выкл (+ лог)")
        _box_item("X", f"{_RED}🗑️   Полное удаление zapret2{_NC}")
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
            zapret2_install(st, ask_confirm=True)
            _pause()
        elif ch == "2":
            if not st["applied"]:
                print(f"\n{_YELLOW}⚠  Сначала установите zapret2 (пункт 1).{_NC}")
                _pause()
            elif active:
                zapret2_stop(st)
                _pause()
            else:
                zapret2_start_existing(st)
                _pause()
        elif ch == "3":
            for k, v, d in (("1", "v1", "lets_resend: disorder+badsum+окно (классика MTProxyL)"),
                            ("2", "v2", "window simulation: фиктивное окно с wscale"),
                            ("3", "v3", "paws: придержание окна + служебный поток + резка")):
                mark = f" {_GREEN}★{_NC}" if v == st["profile"] else ""
                print(f"  {_DIM}[{k}]{NC} {v}{mark} {_DIM}— {d}{NC}")
            c = proto_ask(f"{_CYAN}Профиль [1-3]: {_NC}", c=True).strip()
            pick = {"1": "v1", "2": "v2", "3": "v3"}.get(c)
            if pick and pick != st["profile"]:
                if pick == "v3":
                    st["prev_profile"] = st["profile"]
                st["profile"] = pick
                _save_st(st)
                if st["applied"]:
                    zapret2_update_config(st)
                else:
                    _ok(f"профиль: {pick} (применится при установке)")
            _pause()
        elif ch == "4":
            if st["profile"] == "v1":
                v = _ask_int("len (длина частей, 64..1400)", 64, 1400, st["split_len"])
                if v is not None:
                    st["split_len"] = v
                v = _ask_int("win SYN+ACK (1..1400)", 1, 1400, st["win_synack"])
                if v is not None:
                    st["win_synack"] = v
                v = _ask_int("win ACK (1..65535)", 1, 65535, st["win_ack"])
                if v is not None:
                    st["win_ack"] = v
                if not (1 <= st["split_len"] < st["win_synack"] <= 1400):
                    _warn("нужно 1 <= len < win <= 1400 — откат")
                    st["split_len"], st["win_synack"] = 400, 1400
            elif st["profile"] == "v2":
                v = _ask_int("win (1..1400)", 1, 1400, st["v2_win"])
                if v is not None:
                    st["v2_win"] = v
                v = _ask_int("len (1..win-1)", 1, 1399, st["v2_len"])
                if v is not None:
                    st["v2_len"] = v
                v = _ask_int("release-at (1..65535)", 1, 65535, st["v2_release"])
                if v is not None:
                    st["v2_release"] = v
                if not validate_v2(st["v2_win"], st["v2_len"]):
                    _warn("нужно 1 <= len < win <= 1400 — откат")
                    st["v2_win"], st["v2_len"] = 768, 256
            else:
                v = _ask_int("hold (100..4000)", 100, 4000, st["v3_hold"])
                if v is not None:
                    st["v3_hold"] = v
                v = _ask_int("total (0 или 4096..200000)", 0, 200000, st["v3_total"])
                if v is not None:
                    st["v3_total"] = v
                v = _ask_int("sh (0 или 32..1460)", 0, 1460, st["v3_chop"])
                if v is not None:
                    st["v3_chop"] = v
                if not validate_v3(st["v3_hold"], st["v3_total"], st["v3_chop"]):
                    _warn("hold 100..4000; total 0/4096..200000; sh 0/32..1460 — откат")
                    st["v3_hold"], st["v3_total"], st["v3_chop"] = 500, 55296, 92
                cur = "вкл" if st["v3_other_fragment"] else "выкл"
                ans = proto_ask(f"{_CYAN}Фрагментация ответа для остальных "
                                f"устройств ({cur}). Переключить? [y/N]: {_NC}",
                                default="N", c=True)
                if ans.strip().lower() in ("y", "yes", "д", "да"):
                    st["v3_other_fragment"] = not st["v3_other_fragment"]
                    _ok(f"фрагментация ответа остальных: "
                        f"{'вкл' if st['v3_other_fragment'] else 'выкл'}")
            _save_st(st)
            if st["applied"]:
                zapret2_update_config(st)
            _pause()
        elif ch == "5":
            if st["profile"] == "v3":
                print(f"  {_DIM}bypass — полный пропуск iOS (без фрагментации "
                      f"ответа); exclude/split — только фрагментация ответа; "
                      f"normal — обычная обработка.{_NC}")
            else:
                print(f"  {_DIM}bypass — как exclude; split — только дробление "
                      f"ServerHello; normal — как обычный клиент{_NC}")
            for k, v, d in (("1", "bypass", "полный пропуск iOS (v3)"),
                            ("2", "exclude", "iOS не трогаем (искл. из схемы)"),
                            ("3", "split", "ServerHello дробится по MSS"),
                            ("4", "normal", "iOS обрабатывается общей схемой")):
                mark = f" {_GREEN}★{_NC}" if v == st["ios"] else ""
                print(f"  {_DIM}[{k}]{NC} {v}{mark} {_DIM}— {d}{NC}")
            c = proto_ask(f"{_CYAN}Режим [1-4]: {_NC}", c=True).strip()
            pick = {"1": "bypass", "2": "exclude", "3": "split",
                    "4": "normal"}.get(c)
            if pick:
                st["ios"] = pick
            if st["profile"] != "v3":
                # MSS актуален для v1/v2 (в v3 ответ режется по sh)
                v = _ask_int("MSS ServerHello (64..1460)", 64, 1460, st["ios_mss"])
                if v is not None:
                    st["ios_mss"] = v
            _save_st(st)
            if st["applied"]:
                zapret2_update_config(st)
            _pause()
        elif ch == "6":
            main = _telemt_port() or 443
            print(f"  Главный порт берётся из telemt.toml: {_CYAN}{main}{NC}")
            raw = proto_ask(f"{_CYAN}Доп. порты/диапазоны через запятую "
                            f"(Enter = без доп., 8443,9000-9100): {_NC}",
                            default=st["extra_ports"], c=True).strip()
            if validate_extra_ports(raw):
                st["extra_ports"] = raw.replace(" ", "")
                _save_st(st)
                if st["applied"]:
                    zapret2_update_config(st)
            else:
                _warn("некорректный список портов (пример: 8443,9000-9100)")
            _pause()
        elif ch == "7":
            v = _ask_int("Номер NFQUEUE (1..65535)", 1, 65535, st["qnum"])
            if v is not None:
                st["qnum"] = v
            v = _ask_int("Потолок пакетов в очереди (0..65535)", 0, 65535,
                         st["queue_limit"])
            if v is not None:
                st["queue_limit"] = v
            if st["applied"]:
                zapret2_update_config(st)
            else:
                _save_st(st)
            _pause()
        elif ch == "8":
            print(f"\n{_BOLD}— exclude-лист IPv4 —{_NC}")
            for ln in exclude_list():
                print(f"  {ln}")
            raw = proto_ask(f"{_CYAN}IPv4 или CIDR (+add / -1.2.3.4 / Enter): {_NC}",
                            c=True).strip()
            if raw.startswith("+"):
                entry = raw[1:].strip()
                (_ok if exclude_change("add", entry) else
                 lambda m: _err(f"некорректный IPv4/CIDR: {entry}"))("добавлен")
            elif raw.startswith("-"):
                entry = raw[1:].strip()
                (_ok if exclude_change("remove", entry) else
                 lambda m: _err(f"некорректный IPv4/CIDR: {entry}"))("удалён")
            elif raw:
                (_ok if exclude_change("add", raw) else
                 lambda m: _err(f"некорректный IPv4/CIDR: {raw}"))("добавлен")
            _pause()
        elif ch == "9":
            ws = wscale_info()
            print()
            print(f"  {_BOLD}Wscale ядра:{NC} {ws['wscale']} "
                  f"({ws['scale']} байт/шаг; rmem {ws['rmem_max']})")
            if ws["impossible"]:
                print(f"  {_RED}⚠ КРИТИЧНО: 2^wscale = {ws['scale']} ≥ 1400 — "
                      f"дробление ClientHello невозможно!{_NC}")
                print(f"  {_YELLOW}Пример для wscale=7:{NC}")
                print(f"    {_DIM}sysctl -w net.core.rmem_max=8388608{_NC}")
                print(f"    {_DIM}sysctl -w net.ipv4.tcp_rmem='4096 131072 8388608'{_NC}")
            else:
                rec = ws["win_ack_rec"]
                print(f"  Рекомендуемый win ACK: {_GREEN}{rec}{NC} "
                      f"(реальное окно {ws['real_win']} байт)")
                if st["win_ack"] != rec:
                    ans = proto_ask(
                        f"{_CYAN}Применить win ACK {st['win_ack']} → {rec}? [y/N]: {_NC}",
                        default="N", c=True)
                    if ans.strip().lower() in ("y", "yes", "д", "да"):
                        st["win_ack"] = rec
                        _save_st(st)
                        if st["applied"]:
                            zapret2_update_config(st)
                        else:
                            _ok(f"win ACK: {rec}")
            _pause()
        elif ch == "d":
            st["debug"] = not st["debug"]
            _save_st(st)
            if st["applied"]:
                zapret2_update_config(st)
            else:
                (_info if st["debug"] else _info)(
                    f"debug {'вкл' if st['debug'] else 'выкл'} (лог: {st['debug_log']})")
            _pause()
        elif ch == "x":
            if not st["applied"]:
                print(f"\n{_DIM}Zapret2 не установлен.{NC}")
                _pause()
                continue
            ans = proto_ask(f"{_CYAN}Удалить zapret2 полностью "
                            f"(служба+NFT+конфиг+бандл)? [y/N]: {_NC}",
                            default="N", c=True)
            if ans.strip().lower() in ("y", "yes", "д", "да"):
                zapret2_remove(st)
                _pause()
