"""
chimera/modules/telemt_ipblock.py
───────────────────────────────────────────────────────────────────────────────
Блок-лист IP-адресов и подсетей Telemt через nftables (порт lib/ipblock.sh
из MTProxyL).

Механика
────────
Таблица inet telemt_block с двумя set'ами (v4/v6: flags interval + auto-merge
+ counter — диапазоны сливаются, счётчики пишутся) и chain prerouting
(hook prerouting priority filter-10, policy accept):

    ip  saddr @v4 counter drop|reject
    ip6 saddr @v6 counter drop|reject

Переприменение — ОДНОЙ транзакцией nft -f - (delete table + create table):
лист не «мигает» и при ошибке синтаксиса старые правила не исчезают.
Действие: drop (молча отбрасывать) или reject (отвечать отказом).

Кастомизация (/var/lib/xray-installer/telemt-ipblock.json):
       enabled, action (drop|reject), entries [{value, comment}].

Точки входа:
    from chimera.modules.telemt_ipblock import (
        ipblock_menu, ipblock_status_line, ipblock_apply,
        ipblock_add, ipblock_del, ipblock_clear,
    )
───────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

# ── Цвета ─────────────────────────────────────────────────────────────────────
def _colors() -> dict:
    if sys.stdout.isatty():
        return dict(RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[0;33m',
                    CYAN='\033[0;36m', BOLD='\033[1m', DIM='\033[2m', NC='\033[0m')
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BOLD', 'DIM', 'NC')}

_C = _colors()
RED, GREEN, YELLOW, CYAN, BOLD, DIM, NC = (
    _C['RED'], _C['GREEN'], _C['YELLOW'], _C['CYAN'], _C['BOLD'], _C['DIM'], _C['NC'],
)

# ── Пути (патчатся в тестах) ──────────────────────────────────────────────────
IPBLOCK_CONFIG = Path("/var/lib/xray-installer/telemt-ipblock.json")
IPBLOCK_TABLE = "telemt_block"

DEFAULTS: dict = {
    "enabled": False,
    "action": "drop",          # drop | reject
    "entries": [],             # [{value: "1.2.3.4" | "10.0.0.0/8", comment: ""}]
}


# ── Хелперы ───────────────────────────────────────────────────────────────────
def _sh(cmd: list, timeout: int = 30, stdin: str | None = None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, input=stdin)
    except Exception as e:
        return subprocess.CompletedProcess(args=cmd, returncode=124,
                                           stdout="", stderr=str(e))


def _ok(m):    print(f"  {GREEN}✓{NC} {m}")
def _warn(m): print(f"  {YELLOW}⚠{NC}  {m}")
def _err(m):  print(f"  {RED}✗{NC} {m}")


def _load_cfg() -> dict:
    cfg = json.loads(json.dumps(DEFAULTS))  # deep default
    try:
        raw = json.loads(IPBLOCK_CONFIG.read_text())
        if isinstance(raw, dict):
            for k in DEFAULTS:
                if k in raw:
                    cfg[k] = raw[k]
    except Exception:
        pass
    return _validate_cfg(cfg)


def _save_cfg(cfg: dict) -> None:
    IPBLOCK_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    tmp = IPBLOCK_CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps(_validate_cfg(cfg), indent=2, ensure_ascii=False))
    tmp.chmod(0o640)
    tmp.replace(IPBLOCK_CONFIG)


def _validate_cfg(cfg: dict) -> dict:
    c = dict(cfg)
    if c.get("action") not in ("drop", "reject"):
        c["action"] = "drop"
    c["enabled"] = bool(c.get("enabled"))
    seen, clean = set(), []
    for e in (c.get("entries") or []):
        if isinstance(e, str):
            e = {"value": e, "comment": ""}
        if not isinstance(e, dict):
            continue
        v = str(e.get("value", "")).strip()
        if not _family(v):
            continue
        key = v
        if key in seen:
            continue
        seen.add(key)
        clean.append({"value": v, "comment": str(e.get("comment", ""))[:64]})
    c["entries"] = clean
    return c


def _family(entry: str) -> Optional[int]:
    """4 / 6 для валидной записи `IP` или `IP/len`, иначе None."""
    try:
        net = ipaddress.ip_network(entry if "/" in entry else entry + "/32"
                                   if ":" not in entry else entry + "/128",
                                   strict=False)
        return net.version
    except Exception:
        return None


# ══════════════════════════════════════════════════════════════════════════════
#  NFT-СКРИПТ + ПРИМЕНЕНИЕ
# ══════════════════════════════════════════════════════════════════════════════
def build_nft_script(cfg: dict, table: str = IPBLOCK_TABLE) -> str:
    """Транзакция nft -f - : delete (если стоит) + create table. Порт ipblock_apply()."""
    verdict = "reject" if cfg.get("action") == "reject" else "drop"
    v4 = [e["value"] for e in cfg.get("entries", []) if _family(e["value"]) == 4]
    v6 = [e["value"] for e in cfg.get("entries", []) if _family(e["value"]) == 6]
    rules = ""
    if nft_table_active(table):
        rules += f"delete table inet {table}\n"
    rules += f"table inet {table} {{\n"
    rules += "  set v4 {\n    type ipv4_addr\n    flags interval\n    auto-merge\n    counter\n"
    if v4:
        rules += "    elements = { " + ", ".join(v4) + " }\n"
    rules += "  }\n"
    rules += "  set v6 {\n    type ipv6_addr\n    flags interval\n    auto-merge\n    counter\n"
    if v6:
        rules += "    elements = { " + ", ".join(v6) + " }\n"
    rules += "  }\n"
    rules += "  chain prerouting {\n"
    rules += "    type filter hook prerouting priority filter - 10; policy accept;\n"
    rules += f"    ip saddr @v4 counter {verdict}\n"
    rules += f"    ip6 saddr @v6 counter {verdict}\n"
    rules += "  }\n"
    rules += "}\n"
    return rules


def nft_table_active(table: str = IPBLOCK_TABLE) -> bool:
    return _sh(["nft", "list", "table", "inet", table]).returncode == 0


def ipblock_apply(cfg: dict | None = None) -> tuple[bool, str]:
    """Применить (или снять, если enabled=false). Одна транзакция nft -f -."""
    cfg = cfg or _load_cfg()
    if _sh(["which", "nft"]).returncode != 0:
        return False, "nftables не установлен"
    if not cfg["enabled"]:
        _sh(["nft", "delete", "table", "inet", IPBLOCK_TABLE])
        return True, "правила сняты"
    script = build_nft_script(cfg)
    r = _sh(["nft", "-f", "-"], stdin=script)
    if r.returncode != 0:
        m = re.search(r"Error: *(.+)", r.stderr or "")
        return False, f"правила не изменены: {(m.group(1) if m else (r.stderr or 'ошибка nftables'))[:160]}"
    n = len(cfg["entries"])
    return True, f"блок-лист применён: {n} запис(ей), действие {cfg['action']}"


def ipblock_remove() -> tuple[bool, str]:
    _sh(["nft", "delete", "table", "inet", IPBLOCK_TABLE])
    return True, f"таблица inet {IPBLOCK_TABLE} удалена"


# ══════════════════════════════════════════════════════════════════════════════
#  СПИСОК: add / del / clear / import / export
# ══════════════════════════════════════════════════════════════════════════════
def ipblock_add(entry: str, comment: str = "",
                apply: bool = True) -> tuple[bool, str]:
    entry = entry.strip()
    if not _family(entry):
        return False, f"не похоже на адрес или подсеть: {entry}"
    cfg = _load_cfg()
    if any(e["value"] == entry for e in cfg["entries"]):
        return False, f"{entry} уже в списке"
    cfg["entries"].append({"value": entry, "comment": comment[:64]})
    _save_cfg(cfg)
    if apply and cfg["enabled"]:
        ok, msg = ipblock_apply(cfg)
        if not ok:
            return False, msg
    return True, f"{entry} добавлен ({comment})" if comment else f"{entry} добавлен"


def ipblock_del(entry: str, apply: bool = True) -> tuple[bool, str]:
    cfg = _load_cfg()
    before = len(cfg["entries"])
    cfg["entries"] = [e for e in cfg["entries"] if e["value"] != entry.strip()]
    if len(cfg["entries"]) == before:
        return False, f"{entry} в списке нет"
    _save_cfg(cfg)
    if apply and cfg["enabled"]:
        ipblock_apply(cfg)
    return True, f"{entry} удалён"


def ipblock_clear(apply: bool = True) -> tuple[bool, str]:
    cfg = _load_cfg()
    n = len(cfg["entries"])
    cfg["entries"] = []
    _save_cfg(cfg)
    if apply and cfg["enabled"]:
        ipblock_apply(cfg)
    return True, f"список очищен ({n} запис.)"


def ipblock_import_text(text: str, replace: bool = False) -> tuple[bool, str]:
    """Импорт: строки `IP[/len]  # комментарий` (или `IP комментарий`)."""
    cfg = _load_cfg()
    if replace:
        cfg["entries"] = []
    added = skipped = 0
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        comment = ""
        if "#" in s:
            s, _, comment = s.partition("#")
            s, comment = s.strip(), comment.strip()
        elif " " in s:
            s, _, comment = s.partition(" ")
            s, comment = s.strip(), comment.strip()
        if not _family(s):
            skipped += 1
            continue
        if any(e["value"] == s for e in cfg["entries"]):
            skipped += 1
            continue
        cfg["entries"].append({"value": s, "comment": comment[:64]})
        added += 1
    _save_cfg(cfg)
    if cfg["enabled"]:
        ipblock_apply(cfg)
    return True, f"импорт: +{added}, пропущено {skipped}"


def ipblock_export_text() -> str:
    cfg = _load_cfg()
    return "\n".join(
        (e["value"] + (f"  # {e['comment']}" if e.get("comment") else ""))
        for e in cfg["entries"]
    ) + ("\n" if cfg["entries"] else "")


# ══════════════════════════════════════════════════════════════════════════════
#  СЧЁТЧИКИ (hits) — из вывода nft list table
# ══════════════════════════════════════════════════════════════════════════════
def ipblock_hits() -> dict:
    """{v4: (packets, bytes), v6: (...)}. Счётчики chain-правил."""
    out = {"v4": (0, 0), "v6": (0, 0)}
    r = _sh(["nft", "list", "table", "inet", IPBLOCK_TABLE])
    text = r.stdout or ""
    for fam, needle in (("v4", "ip saddr @v4"), ("v6", "ip6 saddr @v6")):
        idx = text.find(needle)
        if idx < 0:
            continue
        window = text[idx: idx + 160]
        m = re.search(r"counter packets (\d+) bytes (\d+)", window)
        if m:
            out[fam] = (int(m.group(1)), int(m.group(2)))
    return out


# ══════════════════════════════════════════════════════════════════════════════
#  СТАТУС + TUI
# ══════════════════════════════════════════════════════════════════════════════
def ipblock_status_line() -> str:
    cfg = _load_cfg()
    if not cfg["enabled"]:
        return f"{DIM}выключен{NC}"
    n = len(cfg["entries"])
    h = ipblock_hits()
    p = h["v4"][0] + h["v6"][0]
    return f"{BOLD}{n}{NC} запис., {cfg['action']}, отбито {p} пак."


def ipblock_menu() -> None:
    """Точка входа [C] из mtproto_menu. Рамки — box_renderer."""
    from chimera.modules.box_renderer import (
        _box_top, _box_sep, _box_bottom, _box_row, _box_item, _box_item_exit,
        GREEN as _GREEN, YELLOW as _YELLOW, CYAN as _CYAN, DIM as _DIM,
        BOLD as _BOLD, NC as _NC,
    )
    from chimera.modules.proto_common import ProtoCancelled, proto_ask
    from chimera.modules.box_renderer import paginate
    _Cancelled = ProtoCancelled

    def _pause():
        try:
            input(f"\n{_CYAN}Enter — продолжить...{_NC}")
        except EOFError:
            print()

    _PAGE = 18  # записей на странице (пагинация 03.12.2026)
    page = 0
    while True:
        import os as _os
        _os.system("clear")
        cfg = _load_cfg()
        active = nft_table_active()

        _box_top("БЛОК-ЛИСТ IP  •  TELEMT (nftables)")
        _box_row()
        state = f"{_GREEN}вкл, таблица активна{_NC}" if active and cfg["enabled"] \
            else (f"{_YELLOW}вкл (конфиг), таблицы нет — примените{_NC}"
                  if cfg["enabled"] else f"{_DIM}выключен{_NC}")
        _box_row(f"  Состояние:    {state}")
        _box_row(f"  Действие:     {cfg['action']} "
                 f"{_DIM}({'отказ' if cfg['action'] == 'reject' else 'молча'}){_NC}")
        _box_row(f"  Записей:      {len(cfg['entries'])}")
        h = ipblock_hits()
        if active:
            _box_row(f"  Отбито:       v4 {h['v4'][0]} пак. {h['v4'][1]} б / "
                     f"v6 {h['v6'][0]} пак. {h['v6'][1]} б")
        _box_row()
        start, end, total_pages = paginate(len(cfg["entries"]), page, _PAGE)
        page = start // _PAGE
        page_entries = cfg["entries"][start:end]
        if cfg["entries"]:
            pg_s = f"  •  страница {page + 1}/{total_pages}" if total_pages > 1 else ""
            _box_row(f"  {_DIM}{'№':<4}{'адрес':<21} комментарий{pg_s}{_NC}")
            for i, e in enumerate(page_entries, start=1):
                cmt = e.get("comment") or "—"
                _box_row(f"  {_DIM}{i:>2}{_NC}  {e['value']:<20} "
                         f"{_DIM}{cmt[:40]}{_NC}")
            rest = len(cfg["entries"]) - end
            if rest > 0:
                _box_row(f"  {_DIM}… и ещё {rest} (страница "
                         f"{page + 1}/{total_pages}){_NC}")
        _box_row()
        _box_sep()
        if total_pages > 1:
            _box_item("+", "→   Следующая страница")
            _box_item("-", "←   Предыдущая страница")
        _box_item("1", "⚡  Применить (перечитать правила из конфига)")
        _box_item("2", "➕  Добавить адрес/подсеть")
        _box_item("3", "🗑️   Удалить запись (номер на странице или адрес)")
        _box_item("4", "🧹  Очистить список")
        _box_item("5", "🔁  Действие drop ↔ reject")
        _box_item("6", "📥  Импорт списка (ввод строк)")
        _box_item("7", "📤  Экспорт списка (печать)")
        _box_item("8", "🚫  Выключить (снять таблицу)")
        _box_item_exit("Q", "← Назад в меню Telemt")
        _box_bottom()
        print()
        try:
            ch = proto_ask(f"{_CYAN}Выбор: {_NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "q":
            return
        if ch in ("+", "="):
            if page + 1 < total_pages:
                page += 1
        elif ch in ("-", "_"):
            if page > 0:
                page -= 1
        if ch == "1":
            cfg["enabled"] = True
            _save_cfg(cfg)
            ok, msg = ipblock_apply(cfg)
            (_ok if ok else _err)(msg)
            _pause()
        elif ch == "2":
            entry = proto_ask(f"{_CYAN}IP или CIDR (1.2.3.4, 10.0.0.0/8): {_NC}",
                             c=True).strip()
            if entry:
                cmt = proto_ask(f"{_CYAN}Комментарий (необязательно): {_NC}",
                                c=True).strip()
                ok, msg = ipblock_add(entry, cmt, apply=cfg["enabled"])
                (_ok if ok else _err)(msg)
                _pause()
        elif ch == "3":
            if not cfg["entries"]:
                _warn("Список пуст — удалять нечего.")
                _pause()
            else:
                sel = proto_ask(
                    f"{_CYAN}Номер записи на странице (1-{len(page_entries)}) "
                    f"или адрес/CIDR: {_NC}", c=True).strip()
                if not sel:
                    pass
                elif sel.isdigit():
                    n = int(sel)
                    if 1 <= n <= len(page_entries):
                        ok, msg = ipblock_del(page_entries[n - 1]["value"],
                                              apply=cfg["enabled"])
                        (_ok if ok else _err)(msg)
                    else:
                        _err(f"Нет номера {n} на этой странице "
                             f"(1-{len(page_entries)}).")
                    _pause()
                else:
                    ok, msg = ipblock_del(sel, apply=cfg["enabled"])
                    (_ok if ok else _err)(msg)
                    _pause()
        elif ch == "4":
            ans = proto_ask(f"{_RED}Очистить ВЕСЬ список? [y/N]: {_NC}",
                            default="N", c=True)
            if ans.strip().lower() in ("y", "yes", "д", "да"):
                ok, msg = ipblock_clear(apply=cfg["enabled"])
                (_ok if ok else _err)(msg)
                _pause()
        elif ch == "5":
            cfg["action"] = "reject" if cfg["action"] == "drop" else "drop"
            _save_cfg(cfg)
            if cfg["enabled"]:
                ok, msg = ipblock_apply(cfg)
                (_ok if ok else _warn)(msg)
            else:
                _ok(f"действие теперь {cfg['action']} (применится при включении)")
            _pause()
        elif ch == "6":
            print(f"\n{_CYAN}Строки вида `1.2.3.4 # спамер` — по одной, "
                  f"пустая строка завершает:{_NC}")
            lines = []
            try:
                while True:
                    line = input().strip()
                    if not line:
                        break
                    lines.append(line)
            except EOFError:
                pass
            if lines:
                ok, msg = ipblock_import_text("\n".join(lines))
                (_ok if ok else _err)(msg)
                _pause()
        elif ch == "7":
            print(f"\n{_BOLD}— экспорт telemt-ipblock —{_NC}")
            print(ipblock_export_text() or "(пусто)")
            _pause()
        elif ch == "8":
            cfg["enabled"] = False
            _save_cfg(cfg)
            ok, msg = ipblock_remove()
            (_ok if ok else _err)(msg)
            _pause()
