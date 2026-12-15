#!/usr/bin/env python3
"""
chimera/modules/warp_awg.py
───────────────────────────────────────────────────────────────────────────────
Транспорт WARP-over-AmneziaWG: маскировка ТОГО ЖЕ прод-туннеля wg-warp под
AmneziaWG-обфускацию — для сетей, где DPI режет vanilla-WireGuard UDP
(ветка wg_udp_blocked движка здоровья: «TCP жив, handshake нигде»).

ЧТО НЕ МЕНЯЕТСЯ (принципиально):
  • интерфейс wg-warp, конфиг /etc/wireguard/wg-warp.conf, ключи wgcf,
    Endpoint, режимы маршрутизации — всё остаётся как есть; меняются
    только AWG-директивы в [Interface], тип kernel-link (wireguard →
    amneziaawg), бинарь утилит (wg → awg) и systemd-юнит.

ОБФУСКАЦИЯ (ground truth — vernette/warpscout `-p awg` против CF):
  • пишутся ТОЛЬКО Jc/Jmin/Jmax + I1-I5. Пир Cloudflare — vanilla-WireGuard:
    он не поймёт перекодированные S1-S4/H1-H4 (изменённые magic-заголовки
    handshake-пакетов), и связь оборвётся на первом же пакете — поэтому
    S1-S4/H1-H4 НЕ пишутся принципиально (см. WAWG_FORBIDDEN_DIRECTIVES);
  • I1-I5 генерятся билдерами DNS/STUN/QUIC/SIP (stdlib, без зависимостей)
    — junk-пакеты неотличимы от фонового трафика; пресеты light/standard/
    quic/paranoid + custom (hex I1-I5, можно из дампа Wireshark);
  • перегенерация параметров (анти-фингерпринт): новый отпечаток обфускации
    по той же схеме — DPI не успевает написать статичное правило.

ЮНИТ chimera-warp-awg.service — с ЯВНЫМ путём к конфигу (паттерн Mode B
awg_transport): пакетный awg-quick@.service ищет конфиги ТОЛЬКО в
/etc/amnezia/amneziawg/, наш живёт в /etc/wireguard/ — шаблонный юнит его
не найдёт. Остарт/останов — awg-quick up/down /etc/wireguard/wg-warp.conf.

CPS-БЁРСТ (идея Skiro1/warp-awg-gen): DNS/STUN-датаграммы в Endpoint ПЕРЕД
handshake — «разогрев» DPI-бюджета флоу. Автоматически при включении
транспорта и смене Endpoint, плюс вручную из меню.

ENABLE/DISABLE — с ПОЛНОЙ верификацией (handshake + warp=on) и ПОЛНЫМ
откатом при любой неудаче В ОБЕ СТОРОНЫ: не поднялся AWG — вернули vanilla
wg-quick; не вернулся vanilla — вернули AWG. uninstall вычищает оба юнита,
AWG-директивы из конфига и state.

ИНТЕГРАЦИЯ С ДВИЖКОМ ЗДОРОВЬЯ (warp_endpoint_health):
  • транспорт-хелперы живут в warp.py (_wg_bin/_wg_link_type/
    _warp_service_name/_transport_label/_awg_scout_junk_args) — движок и
    таблица подсетей резолвят их ЛЕНИВО, этот модуль их НЕ тенит;
  • awg_kernel_supported() — детект kernel-AmneziaWG: когда движок
    диагностирует wg_udp_blocked, транспорт «предлагает себя» (меню
    диагностики и статус-экран ссылаются на эту проверку);
  • awg_transport_enabled()/awg_params_current() — единственный источник
    состояния для warp._awg_transport_state() (конфиг-сниф Jc в warp.py —
    ground truth, state-файл — кэш мнения).

АРХИТЕКТУРА (канон репо): модуль импортирует warp на верхнем уровне
(как warp_subnet_table), а warp импортирует warp_awg ЛЕНИВО — цикла нет.
Никакого root/сети в момент импорта; все команды — через собственную
_run() (тонкая обёртка над warp._run — мокается в тестах одним патчем).
Точка входа из меню: from chimera.modules.warp_awg import do_manage_warp_awg
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import random
import re
import socket
import struct
import time
from pathlib import Path
from typing import Optional

# warp.py лежит рядом — импорт пакета при любом запуске (канон
# warp_subnet_table: warp импортирует warp_awg лениво, цикла нет).
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
import sys

if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules.box_renderer import (
    _box_top, _box_row, _box_sep, _box_bottom,
    RED, GREEN, BLUE, CYAN, YELLOW, DIM, NC,
)
from chimera.modules import warp as _warp

# ── Константы ─────────────────────────────────────────────────────────────
# Имя юнита обязано совпадать с warp.AWG_WARP_SERVICE (транспорт-абстракция
# warp.py резолвит имя юнита по состоянию транспорта).
WAWG_SERVICE = "chimera-warp-awg.service"
WAWG_UNIT_PATH = Path("/etc/systemd/system") / WAWG_SERVICE
WAWG_STATE_FILE = Path("/var/lib/chimera/warp_awg_state.json")
# Бэкап vanilla-конфига на время мутации (канон УТ-11 endpoint-backup:
# удаляется после успешного применения; выживший после сбоя бэкап —
# самовосстановление при следующем входе в транспорт).
WAWG_CONF_BACKUP = Path("/etc/wireguard/wg-warp.conf.awg-backup")

# Директивы, которые пишем (ground truth warpscout -p awg против CF).
WAWG_WRITTEN_DIRECTIVES: tuple = ("Jc", "Jmin", "Jmax", "I1", "I2", "I3", "I4", "I5")
# Директивы, которые НЕ пишутся НИКОГДА и вычищаются при любом transform:
# vanilla-WG пир CF не поймёт изменённые заголовки/паддинг handshake-
# пакетов — S/H ломают связь с Cloudflare принципиально.
WAWG_FORBIDDEN_DIRECTIVES: tuple = ("S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4")

# Любая директива семейства AWG (для strip — чистим и S/H, если их туда
# записал внешний генератор: конфиг, уходящий к CF, обязан быть чист).
_AWG_FAMILY_RE = re.compile(
    r"^[ \t]*(Jc|Jmin|Jmax|I[1-5]|S[1-4]|H[1-4])[ \t]*=", re.IGNORECASE)

# CPS-теги кросс-движковые (amneziawg-tools kernel + amneziaawg-go клиенты):
# <b 0xHEX> — статичные байты; <r N> — N случайных байт; <t> — timestamp.
_CPS_TAG_RE = re.compile(r"<(b|t|r|rc|rd)\b([^>]*)>")
_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")

# Сколько UDP-датаграмм в CPS-бёрсте (по одной на junk-цепочку, циклом).
CPS_BURST_DEFAULT = 3
CPS_BURST_TIMEOUT = 1.0  # сек на весь бёрст (датаграммы без ответа)


def _run(cmd: list, capture: bool = True, quiet: bool = False,
         check: bool = False):
    """Единая точка выполнения внешних команд модуля — тонкая обёртка над
    warp._run (FileNotFoundError-норма, utf-8 + errors=replace). В тестах
    патчится ОДНИМ patch.object(warp_awg, "_run")."""
    return _warp._run(cmd, capture=capture, quiet=quiet, check=check)


def _info(msg: str) -> None:
    _warp.info(msg)


def _success(msg: str) -> None:
    _warp.success(msg)


def _warn(msg: str) -> None:
    _warp.warn(msg)


# =============================================================================
#  БИЛДЕРЫ JUNK-ПАКЕТОВ (I1-I5) — stdlib, без зависимостей
# =============================================================================
# Каждый билдер возвращает ОДИН junk-пакет в CPS tag-формате AWG 2.0
# (словарь тегов amneziaawg-go obf.go: <b 0x…> + <r N> + <rc N>…). Заголовок
# протокола-донора — статичными байтами (<b>), переменная часть — <r>/<rc>:
# DPI видит датаграмму с корректной структурой DNS/STUN/QUIC/SIP.
def _hex(data: bytes) -> str:
    return data.hex()


def junk_dns(rng: random.Random) -> str:
    """DNS A-запрос (RFC 1035): id random, RD=1, qname из 2-3 случайных
    меток, qtype A/qclass IN. Порт 53 — самый «прозрачный» для поля трафик:
    резать DNS не может практически ни один оператор."""
    labels = [
        "".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=rng.randint(4, 10)))
        for _ in range(rng.randint(2, 3))
    ]
    qname = b"".join(bytes([len(l)]) + l.encode() for l in labels) + b"\x00"
    header = struct.pack("!HHHH", rng.randint(0, 0xFFFF), 0x0100, 1, 0)
    tail = struct.pack("!HH", 1, 1)  # A, IN
    return f"<b 0x{_hex(header + qname + tail)}><r {rng.randint(8, 24)}>"


def junk_stun(rng: random.Random) -> str:
    """STUN Binding Request (RFC 5389): type 0x0001, len 0, magic cookie
    0x2112A442, 12-байтный transaction id (<r> — уникален для каждого
    пакета, как у настоящего STUN-клиента)."""
    return (f"<b 0x000100002112a442>"
            f"<r 12>"            # transaction id
            f"<r {rng.randint(0, 16)}>")  # опц. атрибут-паддинг


def junk_quic(rng: random.Random) -> str:
    """QUIC v1 Initial (RFC 9000 §17.2): long-header (0xC0 + рандомные биты
    spin/fixed), version 0x00000001, DCID len 8, SCID len 0. Variable часть —
    случайные байты (реальный Initial зашифрован — энтропия честная)."""
    hdr = bytes([0xC0 | rng.randint(0, 0x3F)]) + b"\x00\x00\x00\x01" + bytes([0x08, 0x00])
    return f"<b 0x{_hex(hdr)}><r {rng.randint(40, 120)}>"


def junk_sip(rng: random.Random) -> str:
    """SIP INVITE (RFC 3261) поверх UDP: ASCII-заголовок «INVITE sip:…» +
    случайный user-хвост (<rc> — латиница, как_displayed_name у клиента)."""
    user = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=8))
    head = f"INVITE sip:{user}@sip.example.com SIP/2.0\r\n".encode()
    return f"<b 0x{_hex(head)}><rc {rng.randint(8, 16)}><r {rng.randint(0, 32)}>"


def junk_random(rng: random.Random) -> str:
    """Нейтральная энтропия — «пустой» профиль без протокола-донора."""
    return f"<r {rng.randint(32, 256)}>"


WAWG_JUNK_BUILDERS = {
    "dns": junk_dns,
    "stun": junk_stun,
    "quic": junk_quic,
    "sip": junk_sip,
    "random": junk_random,
}

# ── Пресеты: диапазоны Jc/Jmin/Jmax + профиль junk-цепочки I1-I5 ──────────
WAWG_PRESETS: dict = {
    "light": {
        "title": "Лёгкий: минимум junk-пакетов, только DNS-профиль",
        "jc": (1, 3), "jmin": (30, 64), "jmax_delta": (20, 60),
        "chain": ("dns",),
        "hint": "Наименьшие накладные расходы; для слабых DPI-фильтров.",
    },
    "standard": {
        "title": "Стандартный: DNS/STUN/QUIC/SIP — сбалансированная маскировка",
        "jc": (3, 6), "jmin": (40, 90), "jmax_delta": (50, 150),
        "chain": ("dns", "stun", "quic", "sip", "random"),
        "hint": "Рекомендуется по умолчанию: полная цепочка I1-I5.",
    },
    "quic": {
        "title": "QUIC: мимикрия под HTTP/3-трафик (порт 443 профиль)",
        "jc": (3, 8), "jmin": (50, 100), "jmax_delta": (60, 180),
        "chain": ("quic", "quic", "dns", "stun", "random"),
        "hint": "Когда поле активно классифицирует не-QUIC UDP на 443.",
    },
    "paranoid": {
        "title": "Параноидальный: максимум junk-объёма на handshake",
        "jc": (8, 16), "jmin": (60, 120), "jmax_delta": (100, 250),
        "chain": ("dns", "stun", "quic", "sip", "random"),
        "hint": "Тяжёлые DPI (персистентный пин кортежей); больше накладных.",
    },
    "custom": {
        "title": "Custom: hex I1-I5 вручную (можно из дампа Wireshark)",
        "jc": (3, 6), "jmin": (40, 90), "jmax_delta": (50, 150),
        "chain": (),
        "hint": "Jc/Jmin/Jmax генерятся, I1-I5 — ваши hex/CPS-цепочки.",
    },
}


# =============================================================================
#  ГЕНЕРАЦИЯ ПАРАМЕТРОВ ОБФУСКАЦИИ
# =============================================================================
def _normalize_custom_chain(value: str, key: str) -> str:
    """Custom I1-I5: голый hex (дамп Wireshark) → CPS-тег <b 0x…>;
    готовая CPS-цепочка — как есть. ValueError с точной причиной."""
    val = str(value or "").strip()
    if not val:
        raise ValueError(f"{key}: пустое значение")
    if _HEX_RE.match(val) and len(val) % 2 == 0:
        if len(val) < 8:
            raise ValueError(f"{key}: hex-дамп короче 4 байт — слишком узнаваемо")
        return f"<b 0x{val.lower()}>"
    if not _CPS_TAG_RE.search(val):
        raise ValueError(
            f"{key}: ожидался hex (a1b2…) или CPS-цепочка (<b 0x…><r N>…)")
    return val


def generate_params(preset: str = "standard",
                    custom: Optional[dict] = None,
                    rng: Optional[random.Random] = None) -> dict:
    """Полный набор обфускации для транспорта: {"preset", "jc", "jmin",
    "jmax", "i1".."i5"}. S1-S4/H1-H4 НЕ генерируются принципиально (пир CF —
    vanilla-WG, см. шапку). custom — dict с ключами i1..i5 (hex/CPS) и
    опционально jc/jmin/jmax (пресет custom). rng — детерминизм тестов."""
    r = rng or random.Random()
    name = preset if preset in WAWG_PRESETS else "standard"
    spec = WAWG_PRESETS[name]
    custom = custom or {}

    jc = int(custom["jc"]) if custom.get("jc") else r.randint(*spec["jc"])
    jmin = int(custom["jmin"]) if custom.get("jmin") else r.randint(*spec["jmin"])
    jmax = int(custom["jmax"]) if custom.get("jmax") else jmin + r.randint(*spec["jmax_delta"])
    if jmax < jmin:
        jmax = jmin

    params: dict = {"preset": name, "jc": jc, "jmin": jmin, "jmax": jmax}
    if name == "custom" or any(custom.get(k) for k in ("i1", "i2", "i3", "i4", "i5")):
        # custom-цепочки: hex/CPS от пользователя, нормализация + валидация
        for k in ("i1", "i2", "i3", "i4", "i5"):
            raw = custom.get(k)
            params[k] = _normalize_custom_chain(raw, k) if raw else ""
        if not params["i1"]:
            raise ValueError("custom требует непустой I1 (якорь junk-цепочки)")
    else:
        # цепочка из пресета: light — только I1, остальные — полные I1-I5
        modes = spec["chain"] or ("dns",)
        for idx, k in enumerate(("i1", "i2", "i3", "i4", "i5")):
            if idx >= len(modes):
                params[k] = ""
            else:
                builder = WAWG_JUNK_BUILDERS.get(modes[idx], junk_random)
                params[k] = builder(r)
    return params


def regenerate_params(rng: Optional[random.Random] = None) -> Optional[dict]:
    """Перегенерация параметров (анти-фингерпринт): новый отпечаток на том
    же пресете. Возвращает НОВЫЕ параметры (применение — regenerate_and_apply
    или transport_enable с ними); None — пресет custom без своих цепочек
    (перегенерировать нечего: значения пользовательские)."""
    state = state_load()
    preset = state.get("preset") or "standard"
    if preset == "custom":
        return None
    return generate_params(preset, rng=rng)


# =============================================================================
#  CPS-ЦЕПОЧКА → БАЙТЫ (для бёрста и проверки размеров)
# =============================================================================
def cps_chain_bytes(chain: str, rng: Optional[random.Random] = None) -> bytes:
    """Разворачивает CPS-цепочку в байты (словарь тегов amneziaawg-go):
    <b 0x…> — статика; <r N> — случайные байты; <rc N> — латиница; <rd N> —
    цифры; <t> — timestamp. Незнакомый мусор между тегами игнорируется —
    как и парсер obf.go (строгий разбор делает движок AWG)."""
    r = rng or random.Random()
    out = bytearray()
    for m in _CPS_TAG_RE.finditer(str(chain or "")):
        tag, arg = m.group(1), (m.group(2) or "").strip()
        if tag == "b":
            hexs = arg.removeprefix("0x").removeprefix("0X")
            if hexs and len(hexs) % 2 == 0:
                out += bytes.fromhex(hexs)
        elif tag == "t":
            out += struct.pack("!I", int(time.time()) & 0xFFFFFFFF)
        elif tag == "r":
            n = int(arg) if arg.isdigit() else 0
            out += bytes(r.getrandbits(8) for _ in range(n))
        elif tag == "rc":
            n = int(arg) if arg.isdigit() else 0
            out += "".join(r.choices("abcdefghijklmnopqrstuvwxyz", k=n)).encode()
        elif tag == "rd":
            n = int(arg) if arg.isdigit() else 0
            out += "".join(r.choices("0123456789", k=n)).encode()
    return bytes(out)


# =============================================================================
#  ТРАНСФОРМАЦИЯ КОНФИГА (round-trip: add ↔ strip ↔ parse)
# =============================================================================
def awg_directives_text(params: dict) -> str:
    """Рендер AWG-директив для [Interface]: Jc/Jmin/Jmax + непустые I1-I5.
    S1-S4/H1-H4 не рендерятся НИКОГДА (WAWG_FORBIDDEN_DIRECTIVES) — даже
    если их подсунули в params, они молча отбрасываются."""
    lines = [
        "# ── Chimera WARP-over-AmneziaWG: обфускация (S/H НЕ пишутся: пир CF — vanilla-WG)",
        f"Jc = {int(params.get('jc', 4))}",
        f"Jmin = {int(params.get('jmin', 40))}",
        f"Jmax = {int(params.get('jmax', 70))}",
    ]
    for k in ("i1", "i2", "i3", "i4", "i5"):
        val = str(params.get(k) or "").strip()
        if val:
            lines.append(f"{k.upper()} = {val}")
    return "\n".join(lines)


def config_strip_awg(conf_text: str) -> str:
    """Убирает ВСЕ AWG-директивы (включая S/H от внешних генераторов и
    наш маркер-комментарий) — конфиг возвращается к vanilla-wg. Идемпотентен."""
    keep = [ln for ln in (conf_text or "").splitlines()
            if not _AWG_FAMILY_RE.match(ln)
            and not ln.strip().startswith("# ── Chimera WARP-over-AmneziaWG")]
    text = "\n".join(keep)
    if conf_text.endswith("\n") and text:
        text += "\n"
    return text


def config_add_awg(conf_text: str, params: dict) -> str:
    """Вставляет AWG-директивы в [Interface] (строками ПЕРЕД [Peer] —
    wg-quick/awg-quick парсят директивы только в [Interface]). Идемпотентен:
    существующие AWG-строки сначала вычищаются, дублей не бывает."""
    base = config_strip_awg(conf_text)
    block = awg_directives_text(params).splitlines()
    lines = base.splitlines()
    out: list = []
    inserted = False
    for ln in lines:
        if not inserted and ln.strip().lower().startswith("[peer]"):
            out.extend(block)
            inserted = True
        out.append(ln)
    if not inserted:  # [Peer] нет (дефектный конфиг) — в конец
        out.extend(block)
    text = "\n".join(out)
    if base.endswith("\n"):
        text += "\n"
    return text


def config_parse_awg_params(conf_text: str) -> Optional[dict]:
    """Текущие AWG-параметры из конфига (round-trip с awg_directives_text).
    None — директив нет (vanilla). Битовые значения честно игнорируются."""
    params: dict = {}
    for raw in (conf_text or "").splitlines():
        m = _AWG_FAMILY_RE.match(raw)
        if not m:
            continue
        key = m.group(1).upper()
        val = raw.split("=", 1)[1].strip() if "=" in raw else ""
        if key in ("JC", "JMIN", "JMAX"):
            if val.isdigit():
                params[key.lower()] = int(val)
        elif re.fullmatch(r"I[1-5]", key):
            if val:
                params[key.lower()] = val
    if "jc" not in params:
        return None
    return params


# =============================================================================
#  STATE (единственный источник для warp._awg_transport_state)
# =============================================================================
def state_load() -> dict:
    """Читает WAWG_STATE_FILE; НИКОГДА не бросает и не возвращает None:
    нет файла/битый JSON → честный каркас {'enabled': False, …}."""
    try:
        if WAWG_STATE_FILE.exists():
            import json
            data = json.loads(WAWG_STATE_FILE.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict):
                data.setdefault("enabled", False)
                data.setdefault("preset", None)
                data.setdefault("params", None)
                return data
    except Exception:  # noqa: BLE001 — битый state = дефолты, не авария
        pass
    return {"enabled": False, "preset": None, "params": None}


def state_save(state: dict) -> bool:
    """Атомарная запись state (tmp + os.replace). False — без root/нет
    каталога (телеметрия не рвёт транспорт)."""
    try:
        import json
        import os
        WAWG_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = WAWG_STATE_FILE.with_name(WAWG_STATE_FILE.name + ".tmp")
        tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False),
                       encoding="utf-8")
        os.replace(tmp, WAWG_STATE_FILE)
        return True
    except OSError:
        return False


def awg_transport_enabled() -> bool:
    """Включён ли транспорт (state-файл). Никогда не бросает и не None —
    ровно bool: warp._awg_transport_state зовёт это фолбэком после
    конфиг-снифа (конфиг — ground truth, state — кэш мнения)."""
    return state_load().get("enabled") is True


def awg_params_current() -> Optional[dict]:
    """Действующие параметры обфускации: state-параметры, иначе парс из
    конфига прода (awg-quick читает именно их). None — параметров нет
    (транспорт выключен/конфиг недоступен)."""
    params = state_load().get("params")
    if isinstance(params, dict) and params.get("jc") is not None:
        return params
    try:
        return config_parse_awg_params(
            _warp.WG_CONFIG.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None


# =============================================================================
#  ДОСТУПНОСТЬ KERNEL-AmneziaWG (детект «транспорт может предложить себя»)
# =============================================================================
def _can_create_amnezia_link() -> bool:
    """Сухая проба: `ip link add wg-awg-test type amneziaawg` + немедленный
    del. Единственный надёжный детект для ВСТРОЕННОГО в ядро модуля
    (нет ни /sys/module, ни modprobe). Мусора не оставляет (del в любом
    порядке следования команд)."""
    r = _run(["ip", "link", "add", "wg-awg-test", "type", "amneziaawg"],
             capture=True, check=False)
    if r.returncode != 0:
        return False
    _run(["ip", "link", "del", "wg-awg-test"], capture=True, quiet=True, check=False)
    return True


def awg_kernel_supported() -> tuple:
    """(поддержка, причина): бинарь awg + awg-quick + возможность поднять
    amneziaawg-линк (загруженный модуль / modprobe / встроен — сухая проба).
    Отказы формулируются точно — это то, что показывает меню и ветка
    wg_udp_blocked движка здоровья («транспорт может предложить себя»)."""
    for binname in ("awg", "awg-quick"):
        if not _warp._tool_on_path(binname):
            return False, f"утилита {binname} не найдена (установите amneziaawg-tools)"
    if Path("/sys/module/amnezia").exists():
        return True, "модуль ядра amnezia загружен"
    r = _run(["modprobe", "amnezia"], capture=True, check=False)
    if r.returncode == 0:
        return True, "модуль ядра amnezia загружен (modprobe)"
    if _can_create_amnezia_link():
        return True, "amneziaawg-линк поднимается (модуль встроен в ядро)"
    return False, ("kernel-модуль amnezia недоступен (modprobe отказал; "
                   "userspace amneziawg-go не подходит — нужен kernel-link)")


# =============================================================================
#  ЮНИТ chimera-warp-awg.service (Mode B: ЯВНЫЙ путь к конфигу)
# =============================================================================
def unit_content() -> str:
    """systemd-юнит транспорта: awg-quick up/down /etc/wireguard/wg-warp.conf
    с ЯВНЫМ путём — пакетный awg-quick@.service ищет конфиги только в
    /etc/amnezia/amneziawg/ (паттерн Mode B awg_transport), наш конфиг
    живёт в /etc/wireguard/. RemainAfterExit — oneshot c активным состоянием."""
    quick = "$(command -v awg-quick || echo /usr/local/bin/awg-quick)"
    return (
        "# Chimera — транспорт WARP-over-AmneziaWG (warp_awg.py)\n"
        "# Конфиг тот же, что у wg-quick@wg-warp: /etc/wireguard/wg-warp.conf\n"
        "# с AWG-директивами (Jc/Jmin/Jmax + I1-I5; S/H не пишутся).\n"
        "[Unit]\n"
        "Description=Chimera WARP-over-AmneziaWG (wg-warp)\n"
        "# DNS-гонка на буте (инцидент 16.12.2026): awg setconf молча\n"
        "# оставляет пир без endpoint при нерезолвящемся домене — After=\n"
        "# на DNS-сервисы + ExecStartPre-ожидание (как у wg-quick@wg-warp).\n"
        "After=network-online.target AdGuardHome.service dnscrypt-proxy.service\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        "ExecStartPre=/usr/local/bin/chimera-wg-endpoint-dns-wait\n"
        f"ExecStart=/bin/bash -c '{quick} up {_warp.WG_CONFIG}'\n"
        f"ExecStop=/bin/bash -c '{quick} down {_warp.WG_CONFIG}'\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _unit_install() -> bool:
    """Пишет юнит-файл + daemon-reload. Идемпотентен (перезапись тем же
    содержанием безвредна). Заодно ставит скрипт ExecStartPre-ожидания
    DNS (гонка на буте, инцидент 16.12.2026 — см. unit_content)."""
    _warp._ensure_wg_dns_bootfix()  # скрипт ожидания резолва для ExecStartPre
    try:
        WAWG_UNIT_PATH.parent.mkdir(parents=True, exist_ok=True)
        WAWG_UNIT_PATH.write_text(unit_content(), encoding="utf-8")
    except OSError as e:
        _warn(f"Не удалось записать юнит {WAWG_UNIT_PATH}: {e}")
        return False
    _run(["systemctl", "daemon-reload"], capture=True, quiet=True, check=False)
    return True


def _unit_remove() -> None:
    """Останавливает/разрешает выключение юнита и удаляет файл + reload."""
    _run(["systemctl", "disable", "--now", WAWG_SERVICE],
         capture=True, quiet=True, check=False)
    try:
        WAWG_UNIT_PATH.unlink(missing_ok=True)
    except OSError:
        pass
    _run(["systemctl", "daemon-reload"], capture=True, quiet=True, check=False)


def _service_active(unit: str) -> bool:
    r = _run(["systemctl", "is-active", unit], capture=True, check=False)
    return (r.stdout or "").strip() == "active"


# =============================================================================
#  CPS-БЁРСТ (идея Skiro1/warp-awg-gen)
# =============================================================================
def cps_burst(endpoint: Optional[str] = None, count: int = CPS_BURST_DEFAULT,
              timeout: float = CPS_BURST_TIMEOUT,
              rng: Optional[random.Random] = None) -> int:
    """DNS/STUN junk-датаграммы в Endpoint ПЕРЕД handshake — «разогрев»
    DPI-бюджета флоу: поле, уже пропустившее легитимные датаграммы, с
    меньшей вероятностью зарежет следующий WireGuard-initiation. Автоматом
    вызывается при включении транспорта и смене Endpoint; вручную — из
    меню. Возвращает число отправленных датаграмм (0 — endpoint не
    резолвится/сокет не открылся; бёрст — best-effort, не вердикт)."""
    endpoint = endpoint or _warp._get_warp_endpoint()
    if not endpoint:
        _warn("CPS-бёрст: Endpoint не определён — нечем греть флоу.")
        return 0
    host, port = _warp._parse_endpoint_host_port(endpoint)
    if not host or not port:
        _warn(f"CPS-бёрст: некорректный endpoint {endpoint!r}.")
        return 0
    params = awg_params_current() or generate_params("standard", rng=rng)
    chains = [params.get(k) for k in ("i1", "i2", "i3", "i4", "i5")
              if params.get(k)]
    if not chains:
        chains = [junk_dns(random.Random())]
    r = rng or random.Random()
    sent = 0
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            for i in range(max(1, int(count))):
                chain = chains[i % len(chains)]
                try:
                    sock.sendto(cps_chain_bytes(chain, rng=r), (host, port))
                    sent += 1
                except OSError:
                    break
    except OSError as e:
        _warn(f"CPS-бёрст: сокет не открылся ({e}).")
        return sent
    if sent:
        _info(f"CPS-бёрст: {sent} junk-датаграмм в {host}:{port} "
              f"(DPI-бюджет флоу прогрет перед handshake).")
    return sent


# =============================================================================
#  ВЕРИФИКАЦИЯ + ЖИЗНЕННЫЙ ЦИКЛ ТРАНСПОРТА (enable/disable с полным откатом)
# =============================================================================
class _TransportError(Exception):
    """Сбой этапа применения — сигнал к ПОЛНОМУ откату (см. transport_*)."""


def _verify_transport() -> tuple:
    """(healthy, причина): handshake ИЛИ warp=on (тот же критерий, что у
    warp._change_warp_endpoint — rollback только если ОБА не выполняются).
    Проба warp._verify_warp_handshake — транспорт-aware (awg show через
    warp._wg_bin)."""
    handshake_ok, warp_on = _warp._verify_warp_handshake()
    if handshake_ok and warp_on:
        return True, "handshake подтверждён, warp=on"
    if handshake_ok:
        return True, "handshake подтверждён (warp=off — trace через туннель не ответил)"
    if warp_on:
        return True, "warp=on (handshake ещё не отображён в awg show)"
    return False, "handshake не подтверждён и warp=off — туннель не поднялся"


def _restore_stale_backup() -> None:
    """Выживший после сбоя бэкап vanilla-конфига — самовосстановление ДО
    любой новой мутации (иначе второй enable лёг бы на полу-AWG-конфиг)."""
    if not WAWG_CONF_BACKUP.exists():
        return
    _warn("Обнаружен бэкап от прерванного переключения транспорта — восстанавливаю.")
    try:
        _warp.WG_CONFIG.write_text(
            WAWG_CONF_BACKUP.read_text(encoding="utf-8", errors="replace"))
        WAWG_CONF_BACKUP.unlink(missing_ok=True)
    except OSError as e:
        _warn(f"Восстановление бэкапа не удалось: {e} — проверьте конфиг вручную.")


def transport_enable(preset: Optional[str] = None,
                     custom: Optional[dict] = None,
                     interactive: bool = True) -> tuple:
    """Включение WARP-over-AmneziaWG: AWG-директивы в конфиг → отдельный
    юнит с ЯВНЫМ путём → CPS-бёрст → верификация (handshake + warp=on).

    ЛЮБАЯ неудача — ПОЛНЫЙ откат: awg-юнит остановлен и выключен, файл
    юнита удалён, конфиг побайтово восстановлен, vanilla wg-quick@wg-warp
    запущен обратно. Возвращает (ok, причина-для-пользователя)."""
    if not _warp.WG_CONFIG.exists():
        return False, "WARP не установлен — транспорт не на чем поднимать"
    ok, why = awg_kernel_supported()
    if not ok:
        return False, f"kernel-AmneziaWG недоступен: {why}"

    _restore_stale_backup()

    state = state_load()
    preset = preset or state.get("preset") or "standard"
    try:
        params = generate_params(preset, custom=custom)
    except ValueError as e:
        return False, str(e)

    if config_parse_awg_params(
            _warp.WG_CONFIG.read_text(encoding="utf-8", errors="replace")) is not None:
        return False, ("транспорт уже включён (в конфиге есть AWG-директивы) — "
                       "сначала disable, либо «перегенерация параметров»")

    orig_conf = _warp.WG_CONFIG.read_text(encoding="utf-8", errors="replace")
    unit_installed = False
    try:
        WAWG_CONF_BACKUP.write_text(orig_conf, encoding="utf-8")
        try:
            WAWG_CONF_BACKUP.chmod(0o600)
        except OSError:
            pass
        _warp.WG_CONFIG.write_text(config_add_awg(orig_conf, params), encoding="utf-8")

        if not _unit_install():
            raise _TransportError(f"юнит {WAWG_SERVICE} не установился")
        unit_installed = True
        # vanilla-юнит глушим ПОСЛЕ успешной установки awg-юнита: если упадёт
        # _unit_install, прод продолжает работать как ни в чём не бывало.
        _run(["systemctl", "disable", "--now", _warp.WG_SERVICE],
             capture=True, quiet=True, check=False)
        r_start = _run(["systemctl", "enable", "--now", WAWG_SERVICE],
                       capture=True, check=False)
        if r_start.returncode != 0:
            raise _TransportError(
                f"{WAWG_SERVICE} не стартовал: "
                f"{(r_start.stderr or '').strip()[:200] or 'неизвестная ошибка'}")

        cps_burst(_warp._get_warp_endpoint())

        healthy, why = _verify_transport()
        if not healthy:
            raise _TransportError(f"верификация не прошла: {why}")
    except Exception as e:  # noqa: BLE001 — ЛЮБАЯ неудача = полный откат
        rollback_note = _rollback_to_vanilla(unit_installed)
        return False, (f"включение транспорта не удалось: {e}. "
                       f"Откат: {rollback_note}")

    WAWG_CONF_BACKUP.unlink(missing_ok=True)
    state.update({"enabled": True, "preset": preset, "params": params,
                  "enabled_at": int(time.time())})
    state_save(state)
    return True, (f"транспорт включён ({WAWG_SERVICE}, пресет {preset}: "
                  f"Jc={params['jc']}, Jmin={params['jmin']}, Jmax={params['jmax']})")


def _rollback_to_vanilla(unit_installed: bool) -> str:
    """Полный откат к vanilla-wg: остановка/удаление awg-юнита, побайтовое
    восстановление конфига, запуск wg-quick@wg-warp. Возвращает однострочный
    статус отката (для честного сообщения пользователю)."""
    notes = []
    try:
        _run(["systemctl", "stop", WAWG_SERVICE],
             capture=True, quiet=True, check=False)
        if unit_installed:
            _unit_remove()
            notes.append("awg-юнит удалён")
        try:
            if WAWG_CONF_BACKUP.exists():
                _warp.WG_CONFIG.write_text(
                    WAWG_CONF_BACKUP.read_text(encoding="utf-8", errors="replace"),
                    encoding="utf-8")
                notes.append("конфиг восстановлен из бэкапа")
            else:
                _warp.WG_CONFIG.write_text(
                    config_strip_awg(
                        _warp.WG_CONFIG.read_text(encoding="utf-8", errors="replace")),
                    encoding="utf-8")
                notes.append("AWG-директивы вычищены из конфига")
        except OSError as e:
            notes.append(f"КОНФИГ НЕ ВОССТАНОВЛЕН ({e}) — проверьте вручную!")
        WAWG_CONF_BACKUP.unlink(missing_ok=True)
        _run(["systemctl", "enable", _warp.WG_SERVICE],
             capture=True, quiet=True, check=False)
        _run(["systemctl", "start", _warp.WG_SERVICE],
             capture=True, quiet=True, check=False)
        notes.append("vanilla wg-quick@wg-warp запущен"
                     + ("" if _service_active(_warp.WG_SERVICE)
                        else " (is-active не подтвердил — проверьте)"))
    except Exception as e:  # noqa: BLE001 — откат не имеет права падать
        notes.append(f"сбой отката: {type(e).__name__}: {e}")
    state = state_load()
    state["enabled"] = False
    state_save(state)
    return "; ".join(notes)


def transport_disable(interactive: bool = True) -> tuple:
    """Выключение транспорта: стоп awg-юнита → AWG-директивы вычищены →
    vanilla wg-quick@wg-warp запущен → верификация. Неудача — откат ОБРАТНО
    В AWG (не оставляем узел без туннеля). Возвращает (ok, причина)."""
    if not _warp.WG_CONFIG.exists():
        return False, "WARP не установлен"
    _restore_stale_backup()

    conf_with_awg = _warp.WG_CONFIG.read_text(encoding="utf-8", errors="replace")
    if config_parse_awg_params(conf_with_awg) is None and not awg_transport_enabled():
        return False, "транспорт AWG не включён — выключать нечего"

    try:
        WAWG_CONF_BACKUP.write_text(conf_with_awg, encoding="utf-8")
        try:
            WAWG_CONF_BACKUP.chmod(0o600)
        except OSError:
            pass
        _run(["systemctl", "disable", "--now", WAWG_SERVICE],
             capture=True, quiet=True, check=False)
        _warp.WG_CONFIG.write_text(config_strip_awg(conf_with_awg), encoding="utf-8")
        _run(["systemctl", "enable", _warp.WG_SERVICE],
             capture=True, quiet=True, check=False)
        r_start = _run(["systemctl", "start", _warp.WG_SERVICE],
                       capture=True, check=False)
        if r_start.returncode != 0:
            raise _TransportError(
                f"wg-quick@wg-warp не стартовал: "
                f"{(r_start.stderr or '').strip()[:200] or 'неизвестная ошибка'}")
        healthy, why = _verify_transport()
        if not healthy:
            raise _TransportError(f"верификация vanilla не прошла: {why}")
    except Exception as e:  # noqa: BLE001 — неудача = откат обратно в AWG
        note = _rollback_to_awg(conf_with_awg)
        return False, (f"выключение транспорта не удалось: {e}. "
                       f"Откат в AWG: {note}")

    WAWG_CONF_BACKUP.unlink(missing_ok=True)
    state = state_load()
    state["enabled"] = False
    state["params"] = None
    state_save(state)
    return True, "транспорт выключен: vanilla wg-quick@wg-warp восстановлен"


def _rollback_to_awg(conf_with_awg: str) -> str:
    """Откат выключения: конфиг с AWG-директивами возвращён, awg-юнит
    запущен (узел не остаётся без туннеля). Однострочный статус."""
    notes = []
    try:
        _warp.WG_CONFIG.write_text(conf_with_awg, encoding="utf-8")
        notes.append("AWG-конфиг возвращён")
        _run(["systemctl", "stop", _warp.WG_SERVICE],
             capture=True, quiet=True, check=False)
        if not WAWG_UNIT_PATH.exists():
            _unit_install()
            notes.append("awg-юнит переустановлен")
        _run(["systemctl", "start", WAWG_SERVICE],
             capture=True, quiet=True, check=False)
        notes.append("awg-юнит запущен"
                     + ("" if _service_active(WAWG_SERVICE)
                        else " (is-active не подтвердил — проверьте)"))
    except Exception as e:  # noqa: BLE001
        notes.append(f"сбой отката: {type(e).__name__}: {e}")
    WAWG_CONF_BACKUP.unlink(missing_ok=True)
    return "; ".join(notes)


def transport_uninstall() -> tuple:
    """Полное удаление транспорта: оба юнита остановлены/выключены, файл
    awg-юнита удалён, AWG-директивы вычищены из конфига, бэкапы и state
    удалены. Vanilla wg-quick@wg-warp остаётся работать (если был)."""
    if not _warp.WG_CONFIG.exists():
        _unit_remove()
        for p in (WAWG_STATE_FILE, WAWG_CONF_BACKUP):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        return True, "юниты и состояние транспорта вычищены"
    conf = _warp.WG_CONFIG.read_text(encoding="utf-8", errors="replace")
    _unit_remove()
    _run(["systemctl", "disable", "--now", _warp.WG_SERVICE],
         capture=True, quiet=True, check=False)
    try:
        _warp.WG_CONFIG.write_text(config_strip_awg(conf), encoding="utf-8")
    except OSError as e:
        return False, f"не удалось вычистить конфиг: {e}"
    # vanilla поднимаем только если он был активен до удаления
    if _service_active(_warp.WG_SERVICE) or _service_active(WAWG_SERVICE):
        _run(["systemctl", "enable", _warp.WG_SERVICE],
             capture=True, quiet=True, check=False)
        _run(["systemctl", "start", _warp.WG_SERVICE],
             capture=True, quiet=True, check=False)
    for p in (WAWG_STATE_FILE, WAWG_CONF_BACKUP):
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass
    return True, ("транспорт удалён: юнит-файл, AWG-директивы и состояние "
                  "вычищены; WARP (vanilla) не тронут")


def regenerate_and_apply(interactive: bool = True) -> tuple:
    """Перегенерация параметров на живом транспорте (анти-фингерпринт):
    новые Jc/Jmin/Jmax + I1-I5 → конфиг → рестарт awg-юнита → верификация.
    Откат — на прежние параметры при любой неудаче."""
    state = state_load()
    if not awg_transport_enabled():
        return False, "транспорт не включён — перегенерировать нечего"
    new_params = regenerate_params()
    if not new_params:
        return False, "пресет custom: значения пользовательские, перегенерация не применима"
    old_params = state.get("params") or {}
    conf = _warp.WG_CONFIG.read_text(encoding="utf-8", errors="replace")
    try:
        WAWG_CONF_BACKUP.write_text(conf, encoding="utf-8")
        _warp.WG_CONFIG.write_text(config_add_awg(conf, new_params), encoding="utf-8")
        r = _run(["systemctl", "restart", WAWG_SERVICE], capture=True, check=False)
        if r.returncode != 0:
            raise _TransportError(
                f"рестарт {WAWG_SERVICE} не удался: "
                f"{(r.stderr or '').strip()[:200]}")
        healthy, why = _verify_transport()
        if not healthy:
            raise _TransportError(why)
    except Exception as e:  # noqa: BLE001
        try:
            _warp.WG_CONFIG.write_text(conf, encoding="utf-8")
            _run(["systemctl", "restart", WAWG_SERVICE],
                 capture=True, quiet=True, check=False)
        except OSError:
            pass
        WAWG_CONF_BACKUP.unlink(missing_ok=True)
        return False, f"перегенерация не удалась ({e}) — прежние параметры возвращены"
    WAWG_CONF_BACKUP.unlink(missing_ok=True)
    state["params"] = new_params
    state["regenerated_at"] = int(time.time())
    state_save(state)
    return True, (f"параметры перегенерированы (анти-фингерпринт): "
                  f"Jc={new_params['jc']}, Jmin={new_params['jmin']}, "
                  f"Jmax={new_params['jmax']}")


# =============================================================================
#  СТАТУС + МЕНЮ (точка входа do_manage_warp_awg)
# =============================================================================
def transport_status() -> dict:
    """Сводка для статус-экрана: транспорт, пресет, параметры, юниты,
    kernel-поддержка (это же — «предложение себя» для ветки wg_udp_blocked
    движка здоровья)."""
    state = state_load()
    params = awg_params_current()
    ok, why = awg_kernel_supported()
    return {
        "enabled": awg_transport_enabled(),
        "config_has_directives": config_parse_awg_params(
            _safe_conf_read()) is not None,
        "preset": state.get("preset"),
        "params": params,
        "unit_active": _service_active(WAWG_SERVICE),
        "vanilla_active": _service_active(_warp.WG_SERVICE),
        "kernel_ok": ok,
        "kernel_reason": why,
        "transport_label": _warp._transport_label(),
    }


def _safe_conf_read() -> str:
    try:
        return _warp.WG_CONFIG.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def do_manage_warp_awg() -> None:
    """Меню транспорта WARP-over-AmneziaWG (пункт меню WARP → «Транспорт»)."""
    while True:
        import os
        os.system("clear")
        st = transport_status()
        _box_top("WARP-OVER-AMNEZIAWG — МАСКИРОВАННЫЙ ТРАНСПОРТ")
        _box_row()
        _box_row("  Тот же wg-warp/конфиг/ключи, но handshake маскируется")
        _box_row("  junk-пакетами AmneziaWG (DNS/STUN/QUIC/SIP) — для сетей,")
        _box_row("  где DPI режет vanilla-WireGuard UDP.")
        _box_row()
        if st["enabled"]:
            _box_row(f"  Состояние:   {GREEN}ВКЛЮЧЁН{NC} ({st['transport_label']})")
        elif st["config_has_directives"]:
            _box_row(f"  Состояние:   {YELLOW}директивы в конфиге, state молчит{NC}")
        else:
            _box_row(f"  Состояние:   {DIM}выключен (vanilla WireGuard){NC}")
        params = st.get("params") or {}
        if params:
            _box_row(f"  Пресет:      {st.get('preset') or '?'}  "
                     f"(Jc={params.get('jc', '?')}, Jmin={params.get('jmin', '?')}, "
                     f"Jmax={params.get('jmax', '?')})")
        _box_row(f"  Юниты:       {WAWG_SERVICE}: "
                 f"{'активен' if st['unit_active'] else 'не активен'} · "
                 f"wg-quick@wg-warp: "
                 f"{'активен' if st['vanilla_active'] else 'не активен'}")
        _box_row(f"  Kernel-AWG:  {'✓ ' + st['kernel_reason'] if st['kernel_ok'] else RED + '✗ ' + st['kernel_reason'] + NC}")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  Включить транспорт (выбор пресета)")
        _box_row(f"  {GREEN}2{NC}  Выключить (vanilla WireGuard, с верификацией)")
        _box_row(f"  {GREEN}3{NC}  Перегенерировать параметры (анти-фингерпринт)")
        _box_row(f"  {GREEN}4{NC}  CPS-бёрст вручную (DNS/STUN в Endpoint)")
        _box_row(f"  {GREEN}5{NC}  Custom: hex I1-I5 (дамп Wireshark)")
        _box_row(f"  {GREEN}6{NC}  Полное удаление транспорта (юниты+state)")
        _box_row(f"  {YELLOW}Q{NC}  Назад")
        _box_bottom()
        ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        if ch in ("q", ""):
            return
        if ch == "1":
            _menu_enable()
        elif ch == "2":
            ok, why = transport_disable()
            (_success if ok else _warn)(why)
        elif ch == "3":
            ok, why = regenerate_and_apply()
            (_success if ok else _warn)(why)
        elif ch == "4":
            n = cps_burst()
            (_success if n else _warn)(
                f"CPS-бёрст: {n} датаграмм отправлено." if n
                else "CPS-бёрст не удался (см. сообщение выше).")
        elif ch == "5":
            _menu_custom()
        elif ch == "6":
            if input(f"{YELLOW}Удалить транспорт полностью? [y/N]:{NC} ").strip().lower() == "y":
                ok, why = transport_uninstall()
                (_success if ok else _warn)(why)
        input(f"{BLUE}Enter для возврата...{NC}")


def _menu_enable() -> None:
    """Подменю выбора пресета для включения."""
    import os
    os.system("clear")
    _box_top("WARP-OVER-AMNEZIAWG — ПРЕСЕТ ОБФУСКАЦИИ")
    _box_row()
    for i, (name, spec) in enumerate(WAWG_PRESETS.items(), start=1):
        _box_row(f"  {GREEN}{i}{NC}  {name}: {spec['title']}")
        _box_row(f"     {DIM}{spec['hint']}{NC}")
    _box_row()
    _box_row(f"  {YELLOW}Q{NC}  Отмена")
    _box_bottom()
    names = list(WAWG_PRESETS)
    ch = input(f"{CYAN}Пресет [1-{len(names)}]:{NC} ").strip().lower()
    if ch in ("q", "") or not ch.isdigit() or not (1 <= int(ch) <= len(names)):
        return
    ok, why = transport_enable(preset=names[int(ch) - 1])
    (_success if ok else _warn)(why)
    if ok:
        _info("Смена Endpoint теперь автоматически прогревает флоу CPS-бёрстом.")


def _menu_custom() -> None:
    """Ввод custom I1-I5 (hex из дампа Wireshark или CPS-цепочки)."""
    print(f"{DIM}Введите I1-I5: голый hex (как в дампе Wireshark) или CPS-теги"
          f" вида <b 0x…><r 16>. Пустая строка — параметр не задаётся.{NC}")
    custom: dict = {}
    for key in ("i1", "i2", "i3", "i4", "i5"):
        val = input(f"{CYAN}{key.upper()}:{NC} ").strip()
        if val:
            custom[key] = val
    if not custom.get("i1"):
        _warn("I1 — якорь junk-цепочки — обязателен. Отмена.")
        return
    jc = input(f"{CYAN}Jc (Enter = авто):{NC} ").strip()
    if jc.isdigit():
        custom["jc"] = int(jc)
    ok, why = transport_enable(preset="custom", custom=custom)
    (_success if ok else _warn)(why)


if __name__ == "__main__":  # pragma: no cover — ручной запуск из шелла
    do_manage_warp_awg()
