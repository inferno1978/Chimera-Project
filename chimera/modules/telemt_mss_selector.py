"""
chimera/modules/telemt_mss_selector.py
───────────────────────────────────────────────────────────────────────────────
Выбор MSS-пресета для защиты Telemt от JA4/JA3 DPI-дактилоскопии TSPU.

Контекст
────────
С 1 апреля 2026 г. TSPU (часть АСБИ) развернул правила JA4-фингерпринтинга,
распознающие MTProxy Fake-TLS по уникальному паттерну TLS ClientHello.
Механизм обхода — объявление малого TCP MSS в SYN/ACK: клиент вынужден
фрагментировать ClientHello по нескольким сегментам, ALPN и
signature_algorithms (ключевые поля для JA4) попадают во 2-й / 3-й сегмент —
одно-пакетный экстрактор TSPU видит неверный хэш и пропускает соединение.

Параметр `client_mss` появился в telemt ≥ 3.4.15.
Параметр `client_mss_bulk` появился позже (по состоянию на Telemt 3.5.x).
Параметр `client_mss_prefix` — в git Telemt с 09.11.2026 (коммит 7e6fc15, после
тега 3.5.17); в бинарниках — с релиза 3.5.18. ВАЖНО: на бинарнике 3.5.17 поле
в telemt.toml безопасно игнорируется (у ServerConfig нет deny_unknown_fields,
config_strict мы не пишем) — параметр «оживает» сам после обновления бинарника.
При установке на более ранней версии поля будут проигнорированы telemt'ом
без ошибки, поэтому добавление в конфиг безопасно при любой версии.

Два режима MSS
--------------
1. **Handshake-only fragmentation** (поведение по умолчанию, прежнее):
   `client_mss` задаёт низкий MSS, который остаётся на всё соединение.
   Дробится и ClientHello, и весь последующий трафик.

2. **Two-tier MSS** (`client_mss_bulk` задан):
   `client_mss` применяется только на время TLS-handshake (включая
   инспектируемый DPI ServerHello); как только соединение переходит в
   фазу relay, MSS клиентского сокета поднимается до `client_mss_bulk`.
   Сохраняется anti-DPI фрагментация handshake, но для данных возвращаются
   пакеты нормального размера. Снижает исходящий packets-per-second
   примерно во столько раз, каков segment multiplier у `client_mss`
   (например, ~10x для `"tspu"`). Полезно на хостингах, где abuse-детекция
   считает packets-per-second, а не полосу.

Пресеты
───────
  Пресеты с именем (tspu, 2in8, extreme-low) — нативные алиасы telemt.
  Числовые значения (256, 512, 1024) — сырые MSS, передаются как строки.
  Пустая строка — параметр не записывается в конфиг, ядро выбирает MSS само.

Интеграция с mtproto.py
───────────────────────
  Вызывается из _run_install_inner() через:
      from chimera.modules.telemt_mss_selector import (
          mss_select_interactive,
          mss_bulk_select_interactive,
          mss_prefix_select_interactive,
          mss_status_line,
          mss_bulk_status_line,
          mss_prefix_status_line,
          MSS_PRESET_NONE,
      )
  Возвращаемые значения передаются в _write_config(client_mss=...,
  client_mss_bulk=..., client_mss_prefix=...).
───────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

from chimera.modules.text_width import wlen as _wlen, plain as _plain

import re
import sys
from pathlib import Path
from typing import Optional

# ── Константы ────────────────────────────────────────────────────────────────
_CONFIG_FILE = Path("/etc/telemt/telemt.toml")

MSS_PRESET_NONE = ""   # не добавлять client_mss в конфиг

# ── Цвета (self-contained, не импортируем из mtproto) ────────────────────────
def _colors() -> dict:
    if sys.stdout.isatty():
        return dict(
            RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[1;33m',
            CYAN='\033[0;36m', BOLD='\033[1m', DIM='\033[2m',
            WHITE='\033[1;37m', NC='\033[0m',
        )
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BOLD', 'DIM', 'WHITE', 'NC')}

_C = _colors()
RED, GREEN, YELLOW, CYAN, BOLD, DIM, WHITE, NC = (
    _C['RED'], _C['GREEN'], _C['YELLOW'], _C['CYAN'],
    _C['BOLD'], _C['DIM'], _C['WHITE'], _C['NC'],
)

# ══════════════════════════════════════════════════════════════════════════════
#  ПРЕСЕТЫ
# ══════════════════════════════════════════════════════════════════════════════

# Каждый пресет: (key, value, mss_bytes_or_None, label, detail, recommended)
#   key          — символ для ввода пользователем
#   value        — строка, которая пойдёт в telemt.toml: client_mss = "<value>"
#                  пустая строка → параметр не пишется в конфиг
#   mss_int      — числовое значение MSS (только для отображения), None если нет
#   label        — короткое название
#   detail       — однострочное пояснение
#   recommended  — True → помечаем ★

_PRESETS: list[tuple] = [
    # key   value          mss_int  label                    detail                                            recommended
    ("1",  "tspu",         92,      "TSPU Stealth",
     "MSS 92 — нативный пресет против TSPU JA4. Дробит ClientHello на 5–7 сегментов.",
     True),

    ("2",  "2in8",         256,     "2-in-8 Split",
     "MSS 256 — умеренная фрагментация. ClientHello в 3–4 сегмента. Меньше overhead.",
     False),

    ("3",  "512",          512,     "Half-MSS",
     "MSS 512 — лёгкая фрагментация. Снижает нагрузку на CPU, слабее обходит JA4.",
     False),

    ("4",  "extreme-low",  88,      "Extreme Low",
     "MSS 88 — максимальная фрагментация. Используйте если tspu не помогает.",
     False),

    ("5",  "1024",         1024,    "Soft Split",
     "MSS 1024 — минимальная фрагментация. Для линий с высокой потерей пакетов.",
     False),

    ("6",  "768",          768,     "Balanced",
     "MSS 768 — баланс между фрагментацией и накладными расходами TCP.",
     False),

    ("7",  "336",          336,     "3-in-3 Split",
     "MSS 336 — ClientHello в ~3 сегмента. Хороший компромисс для мобильных клиентов.",
     False),

    ("8",  "176",          176,     "Deep Fragment",
     "MSS 176 — глубокая фрагментация. Эффективно против реассемблирующего DPI.",
     False),

    ("9",  "128",          128,     "Micro Segment",
     "MSS 128 — очень мелкая нарезка. Значительный overhead, высокая антидетект-надёжность.",
     False),

    ("0",  MSS_PRESET_NONE, None,  "Без изменений",
     "MSS выбирает ядро (~1460 LAN / ~1360 VPN). client_mss не пишется в конфиг.",
     False),
]

# ══════════════════════════════════════════════════════════════════════════════
#  ВСПОМОГАТЕЛЬНЫЕ
# ══════════════════════════════════════════════════════════════════════════════

_BOX_W = 66



def _box_top(title: str = "") -> None:
    print(f"{CYAN}╔{'═' * _BOX_W}╗{NC}")
    if title:
        pad  = _BOX_W - _wlen(title)
        lpad = pad // 2
        rpad = pad - lpad
        print(f"{CYAN}║{NC}{' ' * lpad}{BOLD}{WHITE}{title}{NC}{' ' * rpad}{CYAN}║{NC}")
        print(f"{CYAN}╠{'═' * _BOX_W}║{NC}")

def _box_sep() -> None:
    print(f"{CYAN}╠{'═' * _BOX_W}║{NC}")

def _box_bot() -> None:
    print(f"{CYAN}╚{'═' * _BOX_W}╝{NC}")

def _box_row(text: str = "") -> None:
    w = _wlen(text)
    if w > _BOX_W:
        acc = 0
        plain = _plain(text)
        cut = 0
        import unicodedata as _ud
        for i, ch in enumerate(plain):
            acc += 2 if _ud.east_asian_width(ch) in ("W", "F") else 1
            if acc > _BOX_W - 1:
                cut = i; break
        text = text[:cut] + "…"
        w = _wlen(text)
    pad = max(0, _BOX_W - w)
    print(f"{CYAN}║{NC}{text}{chr(32) * pad}{CYAN}║{NC}")

def _box_wrap(text: str, indent: str = "  ") -> None:
    """Выводит текст с переносом по словам внутри рамки."""
    max_w = _BOX_W
    words = _plain(text).split()
    line = indent
    line_w = _wlen(indent)
    indent_w = _wlen(indent)
    for word in words:
        ww = _wlen(word)
        sep_w = 1 if line_w > indent_w else 0
        if line_w + sep_w + ww > max_w:
            pad = max(0, max_w - line_w)
            print(f"{CYAN}║{NC}{line}{chr(32) * pad}{CYAN}║{NC}")
            line = indent + word
            line_w = indent_w + ww
        else:
            if line_w > indent_w:
                line += " "
                line_w += 1
            line += word
            line_w += ww
    if _plain(line).strip():
        pad = max(0, max_w - line_w)
        print(f"{CYAN}║{NC}{line}{chr(32) * pad}{CYAN}║{NC}")

def _box_info(msg: str) -> None:
    _box_row(f"  {CYAN}→{NC}  {msg}")

def _box_ok(msg: str) -> None:
    _box_row(f"  {GREEN}✓{NC}  {msg}")

def _box_warn(msg: str) -> None:
    _box_row(f"  {YELLOW}⚠{NC}  {msg}")

class _Cancelled(Exception):
    pass

def _ask(prompt: str, default: str = "", c: bool = False) -> str:
    try:
        print(prompt, end="", flush=True)
        val = input().strip()
        return val if val else default
    except (EOFError, UnicodeDecodeError):
        print(); return default
    except KeyboardInterrupt:
        print()
        if c: raise _Cancelled()
        return default

# ══════════════════════════════════════════════════════════════════════════════
#  ПУБЛИЧНЫЙ API
# ══════════════════════════════════════════════════════════════════════════════

def mss_select_interactive() -> str:
    """
    Интерактивный экран выбора MSS-пресета.

    Возвращает строку-значение для client_mss в telemt.toml:
      "tspu", "2in8", "extreme-low", "512", "256", ...
    или пустую строку MSS_PRESET_NONE — параметр не добавляется в конфиг.

    Бросает _Cancelled при Ctrl+C — вызывающий код должен перехватить.
    """
    import os
    os.system("clear")

    _box_top("ЗАЩИТА ОТ DPI  •  MSS ФРАГМЕНТАЦИЯ CLIENT HELLO")
    _box_row()
    _box_info("С 01.04.2026 TSPU блокирует MTProxy Fake-TLS через JA4 fingerprint.")
    _box_info("TCP MSS < MTU дробит ClientHello — DPI-экстрактор видит неверный хэш.")
    _box_info("Параметр client_mss требует telemt ≥ 3.4.15. На старых версиях")
    _box_info("он игнорируется без ошибки — конфиг останется рабочим.")
    _box_row()
    _box_sep()

    # ── Таблица пресетов ──────────────────────────────────────────────────────
    for (key, value, mss_int, label, detail, recommended) in _PRESETS:
        star = f" {GREEN}★ рекомендуется{NC}" if recommended else ""
        mss_str = f"MSS {mss_int}" if mss_int is not None else "без изменений"
        key_col = RED + BOLD if key == "0" else WHITE + BOLD
        header = (
            f"  {DIM}[{NC}{key_col}{key}{NC}{DIM}]{NC}  "
            f"{BOLD}{label}{NC}{star}"
        )
        _box_row(header)
        # Первая строка detail: метка MSS
        _box_row(f"       {DIM}{mss_str}{NC}")
        # Полный текст detail с переносом по словам
        _box_wrap(detail, indent="       ")
        _box_row()

    _box_sep()
    _box_row(f"  {DIM}[{NC}{WHITE}{BOLD}C{NC}{DIM}]{NC}  ✏️   Ввести своё значение MSS (88–4096)")
    _box_bot()
    print()

    valid_keys = {p[0] for p in _PRESETS} | {"c", "C"}

    while True:
        raw = _ask(
            f"{CYAN}Выбор MSS-пресета [0-9/C] (Enter=1): {NC}",
            default="1",
            c=True,
        ).strip()

        if raw == "":
            raw = "1"

        if raw.lower() == "c":
            # ── Ручной ввод ───────────────────────────────────────────────────
            try:
                print(f"  {CYAN}Значение MSS (88–4096): {NC}", end="", flush=True)
                custom = input().strip()
            except KeyboardInterrupt:
                print(); continue
            try:
                v = int(custom)
                if 88 <= v <= 4096:
                    return str(v)
                _box_warn("Значение вне диапазона 88–4096. Попробуйте ещё раз.")
            except ValueError:
                _box_warn("Нужно целое число. Попробуйте ещё раз.")
            continue

        for (key, value, mss_int, label, detail, recommended) in _PRESETS:
            if raw == key:
                return value

        _box_warn(f"Неверный выбор: '{raw}'. Введите цифру 0–9 или C.")


def mss_status_line(client_mss: str) -> str:
    """
    Возвращает читаемую строку для итогового бокса установки.
    Например: "tspu (MSS 92) — TSPU anti-JA4 ★"
    """
    if not client_mss:
        return f"{DIM}не задан (MSS ядра){NC}"

    for (key, value, mss_int, label, detail, recommended) in _PRESETS:
        if value == client_mss:
            star = f"  {GREEN}★{NC}" if recommended else ""
            mss_s = f"MSS {mss_int}" if mss_int else ""
            return f"{BOLD}{client_mss}{NC} ({mss_s})  {DIM}{label}{NC}{star}"

    # Числовое кастомное значение
    return f"{BOLD}{client_mss}{NC} (MSS {client_mss}, custom)"


# ══════════════════════════════════════════════════════════════════════════════
#  BULK MSS — двухуровневый режим (handshake-only fragmentation)
# ══════════════════════════════════════════════════════════════════════════════
# Bulk-пресеты — это высокие MSS (близкие к MTU 1500 − 40 = 1460),
# которые применяются ВРЕМЕННО — после завершения TLS-handshake.
# Цель: вернуть нормальный размер пакетов для данных, сохранив
# фрагментацию ClientHello для обхода DPI.

# Структура bulk-пресета та же: (key, value, mss_int, label, detail, recommended)
_BULK_PRESETS: list[tuple] = [
    # key   value   mss_int  label            detail                                                        recommended
    ("1",  "1400",  1400,    "Near-MTU",
     "MSS 1400 — близко к MTU 1500. Минимальный overhead, максимальная пропускная способность.",
     True),

    ("2",  "1360",  1360,    "VPN-Safe",
     "MSS 1360 — стандарт для VPN-туннелей (учитывает overhead GRE/Wireguard).",
     False),

    ("3",  "1280",  1280,    "IPv6-Min",
     "MSS 1280 — минимальный MTU для IPv6 (RFC 8200). Безопасный выбор для dual-stack.",
     False),

    ("4",  "1200",  1200,    "Conservative",
     "MSS 1200 — консервативно. Подходит для мобильных клиентов с потерей пакетов.",
     False),

    ("5",  "tspu",   92,     "Mirror Handshake",
     "MSS 92 = handshake — bulk-фаза остаётся фрагментированной. Эквивалент отсутствию bulk.",
     False),

    ("0",  MSS_PRESET_NONE, None, "Без bulk (прежнее поведение)",
     "client_mss_bulk не пишется в конфиг. Низкий MSS остаётся на всё соединение.",
     False),
]


def mss_bulk_select_interactive(client_mss: str) -> str:
    """
    Интерактивный экран выбора bulk-MSS (для двухуровневого режима).

    Показывается ТОЛЬКО если выбран ненулевой client_mss — иначе нет смысла
    (bulk без handshake-MSS не имеет эффекта).

    Аргумент:
      client_mss — уже выбранное значение handshake-MSS (для отображения
                   в шапке экрана и для логики валидации).

    Возвращает строку-значение для client_mss_bulk в telemt.toml,
    либо пустую строку MSS_PRESET_NONE — параметр не добавляется в конфиг
    (прежнее поведение: низкий MSS на всё соединение).

    Бросает _Cancelled при Ctrl+C — вызывающий код должен перехватить.
    """
    # Если handshake-MSS не задан — bulk не имеет смысла.
    if not client_mss:
        return MSS_PRESET_NONE

    import os
    os.system("clear")

    _box_top("BULK MSS  •  ДВУХУРОВНЕВЫЙ РЕЖИМ (HANDSHAKE / RELAY)")
    _box_row()
    _box_info("Handshake-MSS уже выбран: " + mss_status_line(client_mss))
    _box_row()
    _box_info("Bulk-MSS применяется ПОСЛЕ TLS-handshake — в фазе relay.")
    _box_info("Сохраняется anti-DPI фрагментация ClientHello, но для данных")
    _box_info("возвращаются пакеты нормального размера. Это снижает исходящий")
    _box_info("packets-per-second в ~N раз, где N = segment multiplier")
    _box_info("handshake-MSS (для tspu это ~16x). Полезно на хостингах, где")
    _box_info("abuse-детекция считает PPS, а не полосу.")
    _box_row()
    _box_warn("Требует telemt ≥ 3.5.x (на старых версиях игнорируется без ошибки)")
    _box_row()
    _box_sep()

    # ── Таблица bulk-пресетов ─────────────────────────────────────────────────
    for (key, value, mss_int, label, detail, recommended) in _BULK_PRESETS:
        star = f" {GREEN}★ рекомендуется{NC}" if recommended else ""
        mss_str = f"MSS {mss_int}" if mss_int is not None else "без изменений"
        key_col = RED + BOLD if key == "0" else WHITE + BOLD
        header = (
            f"  {DIM}[{NC}{key_col}{key}{NC}{DIM}]{NC}  "
            f"{BOLD}{label}{NC}{star}"
        )
        _box_row(header)
        _box_row(f"       {DIM}{mss_str}{NC}")
        _box_wrap(detail, indent="       ")
        _box_row()

    _box_sep()
    _box_row(f"  {DIM}[{NC}{WHITE}{BOLD}C{NC}{DIM}]{NC}  ✏️   Ввести своё значение MSS (88–4096)")
    _box_bot()
    print()

    valid_keys = {p[0] for p in _BULK_PRESETS} | {"c", "C"}

    while True:
        raw = _ask(
            f"{CYAN}Выбор bulk-MSS [0-5/C] (Enter=1, 0=без bulk): {NC}",
            default="1",
            c=True,
        ).strip()

        if raw.lower() == "c":
            # ── Ручной ввод ───────────────────────────────────────────────────
            try:
                print(f"  {CYAN}Значение bulk-MSS (88–4096): {NC}", end="", flush=True)
                custom = input().strip()
            except KeyboardInterrupt:
                print(); continue
            try:
                v = int(custom)
                if 88 <= v <= 4096:
                    return str(v)
                _box_warn("Значение вне диапазона 88–4096. Попробуйте ещё раз.")
            except ValueError:
                _box_warn("Нужно целое число. Попробуйте ещё раз.")
            continue

        for (key, value, mss_int, label, detail, recommended) in _BULK_PRESETS:
            if raw == key:
                return value

        _box_warn(f"Неверный выбор: '{raw}'. Введите цифру 0–5 или C.")


def mss_bulk_status_line(client_mss_bulk: str, client_mss: str = "") -> str:
    """
    Возвращает читаемую строку bulk-MSS для итогового бокса установки.

    Например: "1400 (MSS 1400) — Near-MTU ★"
    Или:      "не задан (MSS handshake на всё соединение)"
    """
    if not client_mss_bulk:
        if client_mss:
            return f"{DIM}не задан (handshake-MSS на всё соединение){NC}"
        return f"{DIM}не задан{NC}"

    for (key, value, mss_int, label, detail, recommended) in _BULK_PRESETS:
        if value == client_mss_bulk:
            star = f"  {GREEN}★{NC}" if recommended else ""
            mss_s = f"MSS {mss_int}" if mss_int else ""
            return f"{BOLD}{client_mss_bulk}{NC} ({mss_s})  {DIM}{label}{NC}{star}"

    # Числовое кастомное значение
    return f"{BOLD}{client_mss_bulk}{NC} (MSS {client_mss_bulk}, custom)"


# ══════════════════════════════════════════════════════════════════════════════
#  PREFIX MSS — граница мелких чанков первого ответа (двухуровневый режим)
# ══════════════════════════════════════════════════════════════════════════════
# client_mss_prefix (Telemt ≥ 3.5.18, ТОЛЬКО вместе с client_mss_bulk —
# непустое значение без bulk Telemt отклоняет):
#   "server-hello" — только первая TLS-запись (ServerHello, ≤2048 байт)
#   "full"         — весь начальный ответ (ServerHello + CCS + сертификат)
#   N               — первые N байт (1..=65535)
# Пустое/отсутствующее значение = "full" (дефолт Telemt).

# Структура prefix-пресета: (key, value, label, detail, recommended)
_PREFIX_PRESETS: list[tuple] = [
    # key   value           label                detail                                                     recommended
    ("1",  "server-hello",  "ServerHello Only",
     "Режется только первая TLS-запись (ServerHello, ~1217 б ≈ 16 чанков по 80 б). Остаток (CCS + сертификат) — на bulk MSS. Меньше сегментов → ниже вероятность потери одного из них, быстрее выход из slow start.",
     True),

    ("2",  "full",          "Full Response",
     "Режется весь начальный ответ (ServerHello + ChangeCipherSpec + сертификат, ≈ 29 чанков). Максимум мелких сегментов — надёжнее против реассемблирующего DPI, дороже на потерях.",
     False),

    ("0",  MSS_PRESET_NONE,  "Не писать параметр",
     "Эквивалент full — значение по умолчанию Telemt. Параметр не добавляется в конфиг.",
     False),
]


def mss_prefix_select_interactive(client_mss: str, client_mss_bulk: str) -> str:
    """
    Интерактивный экран выбора client_mss_prefix (границы мелких чанков).

    Показывается ТОЛЬКО в двухуровневом режиме (заданы и client_mss, и
    client_mss_bulk) — Telemt-спецификация отклоняет непустой prefix без
    bulk. На бинарниках < 3.5.18 поле безопасно игнорируется (задел).

    Возвращает строку-значение для client_mss_prefix в telemt.toml:
      "server-hello", "full", число байт строкой,
    или пустую строку MSS_PRESET_NONE — параметр не добавляется в конфиг.

    Бросает _Cancelled при Ctrl+C — вызывающий код должен перехватить.
    """
    # Prefix без bulk невалиден (Telemt-спецификация) — не спрашиваем.
    if not (client_mss and client_mss_bulk):
        return MSS_PRESET_NONE

    import os
    os.system("clear")

    _box_top("PREFIX MSS  •  ГРАНИЦА МЕЛКИХ ЧАНКОВ ПЕРВОГО ОТВЕТА")
    _box_row()
    _box_info("Двухуровневый режим активен: handshake = " + client_mss
              + ", bulk = " + client_mss_bulk + ".")
    _box_row()
    _box_info("client_mss_prefix выбирает, какая часть начального FakeTLS-ответа")
    _box_info("режется мелкими чанками client_mss (MSG_EOR, по одному сегменту);")
    _box_info("остаток пишется одним куском на bulk MSS.")
    _box_row()
    _box_warn("Требует telemt ≥ 3.5.18. На 3.5.17 параметр безопасно игнорируется")
    _box_warn("(бинарник не знает поля) — включится после обновления бинарника.")
    _box_row()
    _box_sep()

    # ── Таблица prefix-пресетов ────────────────────────────────────────────
    for (key, value, label, detail, recommended) in _PREFIX_PRESETS:
        star = f" {GREEN}★ рекомендуется{NC}" if recommended else ""
        key_col = RED + BOLD if key == "0" else WHITE + BOLD
        header = (
            f"  {DIM}[{NC}{key_col}{key}{NC}{DIM}]{NC}  "
            f"{BOLD}{label}{NC}{star}"
        )
        _box_row(header)
        _box_wrap(detail, indent="       ")
        _box_row()

    _box_sep()
    _box_row(f"  {DIM}[{NC}{WHITE}{BOLD}C{NC}{DIM}]{NC}  ✏️   Ввести своё число байт (1–65535)")
    _box_bot()
    print()

    while True:
        raw = _ask(
            f"{CYAN}Выбор prefix-пресета [1/2/0/C] (Enter=1): {NC}",
            default="1",
            c=True,
        ).strip()

        if raw == "":
            raw = "1"

        if raw.lower() == "c":
            # ── Ручной ввод ───────────────────────────────────────────────
            try:
                print(f"  {CYAN}Число байт prefix (1–65535): {NC}", end="", flush=True)
                custom = input().strip()
            except KeyboardInterrupt:
                print(); continue
            try:
                v = int(custom)
                if 1 <= v <= 65535:
                    return str(v)
                _box_warn("Значение вне диапазона 1–65535. Попробуйте ещё раз.")
            except ValueError:
                _box_warn("Нужно целое число. Попробуйте ещё раз.")
            continue

        for (key, value, label, detail, recommended) in _PREFIX_PRESETS:
            if raw == key:
                return value

        _box_warn(f"Неверный выбор: '{raw}'. Введите 1, 2, 0 или C.")


def mss_prefix_status_line(client_mss_prefix: str,
                           client_mss_bulk: str = "") -> str:
    """
    Возвращает читаемую строку client_mss_prefix для итогового бокса.

    Например: "server-hello  ServerHello Only ★"
    Или:      "не задан (= full, весь начальный ответ)"
    """
    if not client_mss_prefix:
        if client_mss_bulk:
            return f"{DIM}не задан (= full, весь начальный ответ){NC}"
        return f"{DIM}не задан{NC}"

    for (key, value, label, detail, recommended) in _PREFIX_PRESETS:
        if value == client_mss_prefix:
            star = f"  {GREEN}★{NC}" if recommended else ""
            return f"{BOLD}{client_mss_prefix}{NC}  {DIM}{label}{NC}{star}"

    # Числовое кастомное значение (байты)
    return f"{BOLD}{client_mss_prefix}{NC} (байт, custom)"


def get_current_mss_prefix(config_file: Optional[Path] = None) -> str:
    """
    Читает текущее значение client_mss_prefix из telemt.toml.
    Возвращает строку или MSS_PRESET_NONE если параметр отсутствует.

    Regex префикс-специфичен: `^client_mss_prefix` не пересекается с
    `client_mss` / `client_mss_bulk` (там после client_mss идёт не '=').
    """
    path = config_file or _CONFIG_FILE
    if not path.exists():
        return MSS_PRESET_NONE
    try:
        m = re.search(
            r'^client_mss_prefix\s*=\s*"?([^"\s]+)"?',
            path.read_text(),
            re.MULTILINE,
        )
        return m.group(1) if m else MSS_PRESET_NONE
    except Exception:
        return MSS_PRESET_NONE


def get_current_mss(config_file: Optional[Path] = None) -> str:
    r"""
    Читает текущее значение client_mss из telemt.toml.
    Возвращает строку или MSS_PRESET_NONE если параметр отсутствует.

    Regex использует негативную заглядку (?!\w) — чтобы не сматчить
    `client_mss_bulk` (который тоже начинается на `client_mss`).
    """
    path = config_file or _CONFIG_FILE
    if not path.exists():
        return MSS_PRESET_NONE
    try:
        m = re.search(
            r'^client_mss\s*=\s*"?([^"\s]+)"?(?!\w)',
            path.read_text(),
            re.MULTILINE,
        )
        return m.group(1) if m else MSS_PRESET_NONE
    except Exception:
        return MSS_PRESET_NONE


def get_current_mss_bulk(config_file: Optional[Path] = None) -> str:
    """
    Читает текущее значение client_mss_bulk из telemt.toml.
    Возвращает строку или MSS_PRESET_NONE если параметр отсутствует.
    """
    path = config_file or _CONFIG_FILE
    if not path.exists():
        return MSS_PRESET_NONE
    try:
        m = re.search(
            r'^client_mss_bulk\s*=\s*"?([^"\s]+)"?',
            path.read_text(),
            re.MULTILINE,
        )
        return m.group(1) if m else MSS_PRESET_NONE
    except Exception:
        return MSS_PRESET_NONE
