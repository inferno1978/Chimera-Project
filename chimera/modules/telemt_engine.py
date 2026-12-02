"""
chimera/modules/telemt_engine.py
───────────────────────────────────────────────────────────────────────────────
Управление движком Telemt: свой бинарник, откат, лимиты CPU/RAM.

Порт из MTProxyL (README «Свой бинарник telemt» + «Лимиты CPU и памяти»):
  • Свой бинарник по https-ссылке (сам файл или .tar.gz с ним), с
    необязательным sha256; перед установкой бинарник проверяется
    (запускается и отвечает `telemt X.Y.Z` на --version — заодно ловит
    несовместимость arch/libc: x86-64-v3 без AVX2 и glibc-сборка на musl
    стартовать откажутся). Прежний бинарник сохраняется в telemt.prev —
    откат не требует сети.
  • Источник сборки фиксируется в state-файле («Источник» в статусе):
    release (официальный, ставится через меню Telemt → «Обновить»)
    или custom (url + sha256). engine rebuild — перекачать свою сборку
    по той же ссылке; engine rollback — вернуть прошлый бинарник
    вместе с его источником.
  • Лимиты: у контейнерных движков это --cpus/--memory, у бинарника —
    systemd CPUQuota/MemoryMax (drop-in /etc/systemd/system/telemt.
    service.d/50-chimera-limits.conf). Больше числа ядер машины не
    примем — спросим заранее.

Кастомизация (/var/lib/xray-installer/telemt-engine.json):
       source (release|custom), url, sha256, version, prev_version,
       prev_source, prev_url; лимиты — cpus (float|0), memory ("512M"|"").

Точки входа:
    from chimera.modules.telemt_engine import (
        engine_menu, engine_status_line, engine_custom_install,
        engine_rollback, engine_rebuild,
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
from pathlib import Path
from typing import Optional

from chimera.modules.proto_common import ProtoCancelled, proto_ask

_Cancelled = ProtoCancelled

# ── Пути (патчатся в тестах) ──────────────────────────────────────────────────
BIN_PATH     = Path("/usr/local/bin/telemt")
BIN_PREV     = Path("/usr/local/bin/telemt.prev")
SERVICE_NAME = "telemt"
DROPIN_DIR   = Path("/etc/systemd/system/telemt.service.d")
DROPIN_FILE  = DROPIN_DIR / "50-chimera-limits.conf"
STATE_FILE   = Path("/var/lib/xray-installer/telemt-engine.json")

# ── Цвета ─────────────────────────────────────────────────────────────────────
def _colors() -> dict:
    if sys.stdout.isatty():
        return dict(RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[0;33m',
                    CYAN='\033[0;36m', BOLD='\033[1m', DIM='\033[2m', WHITE='\033[1;37m', NC='\033[0m')
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BOLD', 'DIM', 'WHITE', 'NC')}

_C = _colors()
RED, GREEN, YELLOW, CYAN, BOLD, DIM, WHITE, NC = (
    _C['RED'], _C['GREEN'], _C['YELLOW'], _C['CYAN'],
    _C['BOLD'], _C['DIM'], _C['WHITE'], _C['NC'],
)

_BOX_W = 66


def _wlen_t(s: str) -> int:
    from chimera.modules.text_width import wlen
    return wlen(s)


def _box_top(title: str = "") -> None:
    print(f"{CYAN}╔{'═' * _BOX_W}╗{NC}")
    if title:
        pad = _BOX_W - _wlen_t(title)
        lpad = pad // 2
        rpad = pad - lpad
        print(f"{CYAN}║{NC}{' ' * lpad}{BOLD}{WHITE}{title}{NC}{' ' * rpad}{CYAN}║{NC}")
        print(f"{CYAN}╠{'═' * _BOX_W}║{NC}")


def _box_sep() -> None:
    print(f"{CYAN}╠{'═' * _BOX_W}║{NC}")


def _box_bot() -> None:
    print(f"{CYAN}╚{'═' * _BOX_W}╝{NC}")


def _box_row(text: str = "") -> None:
    """Строка в рамке (width 66). Длинные — ANSI-безопасный word-wrap
    (box_renderer._box_row_fit) — инцидент 02.12.2026: прежняя срезка
    str(text)[:_BOX_W-1] резала ANSI-коды посередине."""
    from chimera.modules.box_renderer import _box_row_fit
    from chimera.modules.text_width import wlen as _wlen2
    for ln in _box_row_fit(text, _BOX_W):
        pad = max(0, _BOX_W - _wlen2(ln))
        print(f"{CYAN}║{NC}{ln}{chr(32) * pad}{CYAN}║{NC}")


def _box_info(m): _box_row(f"  {CYAN}→{NC}  {m}")
def _box_ok(m):   _box_row(f"  {GREEN}✓{NC}  {m}")
def _box_warn(m): _box_row(f"  {YELLOW}⚠{NC}  {m}")
def _box_err(m):  _box_row(f"  {RED}✗{NC}  {m}")
def _box_item(k, l): _box_row(f"  {DIM}[{NC}{WHITE}{BOLD}{k}{NC}{DIM}]{NC}  {l}")
def _pause() -> None:
    try:
        input(f"\n{CYAN}Enter — продолжить...{NC}")
    except EOFError:
        print()


# ══════════════════════════════════════════════════════════════════════════════
#  STATE (источник движка)
# ══════════════════════════════════════════════════════════════════════════════
def engine_state_load() -> dict:
    try:
        raw = json.loads(STATE_FILE.read_text())
        if isinstance(raw, dict):
            return raw
    except Exception:
        pass
    return {}


def engine_state_save(st: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(st, indent=2, ensure_ascii=False))
    try:
        STATE_FILE.chmod(0o640)
    except Exception:
        pass


def _installed_version(bin_path: Optional[Path] = None) -> str:
    # Path-константа НЕ в дефолт-аргументе (класс багов const-default):
    # дефолт резолвится в теле — тесты патчат BIN_PATH свободно.
    if bin_path is None:
        bin_path = BIN_PATH
    try:
        r = subprocess.run([str(bin_path), "--version"], capture_output=True,
                           text=True, timeout=10)
        m = re.search(r"(\d+\.\d+\.\d+(?:[-+]\S*)?)", (r.stdout or r.stderr or ""))
        return m.group(1) if m else ""
    except Exception:
        return ""


def _sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _cpu_cores() -> int:
    try:
        return max(1, int(subprocess.run(["nproc"], capture_output=True, text=True,
                                          timeout=5).stdout.strip()))
    except Exception:
        return 1


# ══════════════════════════════════════════════════════════════════════════════
#  СВОЙ БИНАРНИК (порт «mtproxyl engine custom»)
# ══════════════════════════════════════════════════════════════════════════════
def engine_custom_install(url: str, sha256: str = "",
                          restart: bool = True) -> tuple[bool, str]:
    """
    Поставить свой бинарник telemt по ссылке (файл или .tar.gz).

    Схема MTProxyL: скачали → сверили sha256 (если задан) → распаковали →
    бинарник ОБЯЗАТЕЛЬНО запустили и получили `telemt X.Y.Z` (ловит чужую
    arch/libc) → прежний → .prev → новый на место → restart → проверка
    active → при провале откат .prev.
    """
    if not re.match(r"^https://", url):
        return False, "Ссылка должна начинаться с https://"
    if sha256 and not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        return False, "sha256 должен быть 64 hex-символа (или пусто)"
    if not BIN_PATH.exists():
        return False, f"{BIN_PATH} не найден — сначала установите Telemt."

    tmpdir = Path(tempfile.mkdtemp(prefix="telemt-custom-"))
    try:
        dst = tmpdir / "download.bin"
        r = subprocess.run(["curl", "-fsSL", "-o", str(dst), url],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0 or not dst.exists() or dst.stat().st_size == 0:
            return False, f"скачивание не удалось: {(r.stderr or '')[:160]}"

        digest = _sha256_of(dst)
        if sha256 and digest != sha256:
            return False, (f"sha256 не совпал: got {digest[:16]}…, "
                           f"want {sha256[:16]}…")

        # tar.gz с бинарником внутри или сам бинарник
        cand = dst
        if dst.read_bytes()[:2] == b"\x1f\x8b":
            try:
                with tarfile.open(dst, "r:gz") as tf:
                    members = [m for m in tf.getmembers()
                               if m.isfile() and "telemt" in Path(m.name).name]
                    if not members:
                        return False, "в архиве нет файла с именем *telemt*"
                    # предпочитаем просто «telemt», иначе первый подходящий
                    pick = next((m for m in members
                                 if Path(m.name).name == "telemt"), members[0])
                    cand = tmpdir / "telemt"
                    with open(cand, "wb") as f:
                        f.write(tf.extractfile(pick).read())
            except Exception as e:
                return False, f"распаковка архива не удалась: {e}"
        cand.chmod(0o755)

        # обязательный smoke-test: --version должен ответить telemt X.Y.Z
        ver = ""
        try:
            rr = subprocess.run([str(cand), "--version"], capture_output=True,
                                text=True, timeout=10)
            out = (rr.stdout or rr.stderr or "").strip()
            m = re.search(r"(\d+\.\d+\.\d+(?:[-+]\S*)?)", out)
            ver = m.group(1) if m else ""
        except OSError:
            return False, ("бинарник не запускается (чужая архитектура или "
                           "libc?) — на сервере он работать не будет")
        if not ver:
            return False, "бинарник не ответил `telemt X.Y.Z` на --version"

        # установка: прежний → .prev, новый → BIN_PATH
        prev_ver = _installed_version()
        shutil.copy2(BIN_PATH, BIN_PREV)
        shutil.copy2(cand, BIN_PATH)
        BIN_PATH.chmod(0o755)

        if restart:
            subprocess.run(["systemctl", "restart", SERVICE_NAME],
                           capture_output=True, timeout=90)
            try:
                active = subprocess.run(["systemctl", "is-active", SERVICE_NAME],
                                         capture_output=True, text=True,
                                         timeout=10).stdout.strip()
            except Exception:
                active = ""
            if active != "active":
                # честный откат: прежний бинарник возвращаем целиком
                shutil.copy2(BIN_PREV, BIN_PATH)
                subprocess.run(["systemctl", "restart", SERVICE_NAME],
                               capture_output=True, timeout=90)
                return False, "движок не поднялся на новой сборке — возвращён прежний бинарник"

        st = engine_state_load()
        st.update({
            "source": "custom", "url": url, "sha256": sha256 or digest,
            "version": f"{ver}-custom",
            "prev_version": prev_ver, "prev_source": st.get("source", "release"),
            "prev_url": st.get("url", ""),
        })
        engine_state_save(st)
        return True, f"своя сборка {ver}-custom установлена (sha256 {digest[:16]}…)"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def engine_rollback() -> tuple[bool, str]:
    """Вернуть прошлый бинарник вместе с его источником (сеть не нужна)."""
    if not BIN_PREV.exists():
        return False, f"{BIN_PREV} нет — откатывать нечего"
    st = engine_state_load()
    cur_ver = _installed_version()
    shutil.copy2(BIN_PREV, BIN_PATH)
    BIN_PATH.chmod(0o755)
    subprocess.run(["systemctl", "restart", SERVICE_NAME],
                   capture_output=True, timeout=90)
    st.update({
        "source": st.get("prev_source", "release"),
        "url": st.get("prev_url", ""),
        "version": _installed_version() or cur_ver,
        "prev_version": cur_ver, "prev_source": st.get("source", "custom"),
        "prev_url": st.get("url", ""),
    })
    engine_state_save(st)
    return True, f"откат выполнен: теперь {_installed_version() or '—'}"


def engine_rebuild() -> tuple[bool, str]:
    """Перекачать свою сборку по той же ссылке (mtproxyl engine rebuild)."""
    st = engine_state_load()
    if st.get("source") != "custom" or not st.get("url"):
        return False, "текущий движок не custom — перекачивать нечего"
    return engine_custom_install(st["url"], st.get("sha256", ""))


def engine_reset_source_release() -> None:
    """Официальный релиз поставлен через меню Telemt — источник сбрасываем."""
    st = engine_state_load()
    st["source"] = "release"
    st["url"] = ""
    st["sha256"] = ""
    st["version"] = _installed_version()
    engine_state_save(st)


# ══════════════════════════════════════════════════════════════════════════════
#  ЛИМИТЫ CPU / ПАМЯТИ (порт --cpus/--memory бинарного движка MTProxyL)
# ══════════════════════════════════════════════════════════════════════════════
def limits_current() -> dict:
    """{cpus: float|0, memory: str|''} из drop-in'а. 0/'' = без лимита."""
    out = {"cpus": 0.0, "memory": ""}
    if not DROPIN_FILE.exists():
        return out
    try:
        for line in DROPIN_FILE.read_text().splitlines():
            m = re.match(r"^\s*CPUQuota\s*=\s*([\d.]+)%", line)
            if m:
                out["cpus"] = round(float(m.group(1)) / 100.0, 2)
            m = re.match(r"^\s*MemoryMax\s*=\s*(\S+)", line)
            if m:
                out["memory"] = m.group(1)
    except Exception:
        pass
    return out


def limits_apply(cpus: float, memory: str, restart: bool = True) -> tuple[bool, str]:
    """CPUQuota (1 ядро = 100%) + MemoryMax (512M/1G/…). 0/'' = не пишем."""
    if cpus < 0 or cpus > _cpu_cores():
        return False, f"CPU: 0..{_cpu_cores()} ядер (на машине {_cpu_cores()})"
    if memory and not re.fullmatch(r"\d+[KMG]?", memory):
        return False, "Память: 512M, 1G, 2048K или пусто"
    if cpus == 0 and not memory:
        return limits_remove(restart)
    DROPIN_DIR.mkdir(parents=True, exist_ok=True)
    lines = ["# Telemt resource limits — Chimera Project (drop-in)",
             "[Service]"]
    if cpus > 0:
        lines.append(f"CPUQuota={int(round(cpus * 100))}%")
    if memory:
        lines.append(f"MemoryMax={memory}")
    DROPIN_FILE.write_text("\n".join(lines) + "\n")
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    if restart:
        subprocess.run(["systemctl", "restart", SERVICE_NAME],
                       capture_output=True, timeout=90)
    return True, f"лимиты применены: CPU {cpus or '—'} яд., RAM {memory or '—'}"


def limits_remove(restart: bool = True) -> tuple[bool, str]:
    if not DROPIN_FILE.exists():
        return True, "лимитов и так нет"
    try:
        DROPIN_FILE.unlink()
    except Exception as e:
        return False, f"не удалось удалить drop-in: {e}"
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    if restart:
        subprocess.run(["systemctl", "restart", SERVICE_NAME],
                       capture_output=True, timeout=90)
    return True, "лимиты сняты"


# ══════════════════════════════════════════════════════════════════════════════
#  СТАТУС + МЕНЮ
# ══════════════════════════════════════════════════════════════════════════════
def engine_status_line() -> str:
    if not BIN_PATH.exists():
        return f"{DIM}движок не установлен{NC}"
    st = engine_state_load()
    ver = _installed_version() or "?"
    lim = limits_current()
    lim_s = ""
    if lim["cpus"] or lim["memory"]:
        parts = []
        if lim["cpus"]:
            parts.append(f"CPU {lim['cpus']:g}")
        if lim["memory"]:
            parts.append(f"RAM {lim['memory']}")
        lim_s = f"  {YELLOW}[{' / '.join(parts)}]{NC}"
    if st.get("source") == "custom":
        return f"{BOLD}{ver}{NC} {CYAN}(своя сборка){NC}{lim_s}"
    return f"{BOLD}{ver}{lim_s}{NC}"


def engine_menu() -> None:
    """Точка входа [A] из mtproto_menu: движок — сборка, откат, лимиты."""
    import os as _os
    while True:
        _os.system("clear")
        st = engine_state_load()
        lim = limits_current()
        has_prev = BIN_PREV.exists()

        _box_top("ДВИЖОК TELEMT  •  СБОРКА И РЕСУРСЫ")
        _box_row()
        ver = _installed_version() or "—"
        _box_row(f"  Бинарник:        {BOLD}{BIN_PATH}{NC}")
        _box_row(f"  Версия:          {BOLD}{ver}{NC}")
        if st.get("source") == "custom":
            _box_row(f"  Источник:        {CYAN}своя сборка{NC}")
            _box_row(f"  Ссылка:          {DIM}{str(st.get('url', ''))[:46]}{NC}")
            if st.get("sha256"):
                _box_row(f"  sha256:          {DIM}{str(st.get('sha256'))[:46]}…{NC}")
        else:
            _box_row(f"  Источник:        {GREEN}официальный релиз{NC}")
        if has_prev:
            _box_row(f"  Прежний:         {DIM}{BIN_PREV} "
                     f"({st.get('prev_version') or '—'}){NC}")
        if lim["cpus"] or lim["memory"]:
            _box_row(f"  Лимиты:          CPU {lim['cpus'] or '—'} яд. / "
                     f"RAM {lim['memory'] or '—'}")
        else:
            _box_row(f"  Лимиты:          {DIM}без ограничений{NC}")
        _box_row()
        _box_sep()
        _box_item("1", "📦  Свой бинарник по ссылке (url + sha256)")
        _box_item("2", "♻️   Перекачать свою сборку (rebuild по той же ссылке)")
        _box_item("3", "⏪   Откат к прежнему бинарнику (.prev, без сети)")
        _box_item("4", "⚙️   Лимиты CPU / памяти (CPUQuota + MemoryMax)")
        _box_item("5", "🧹   Снять лимиты")
        _box_item("0", "← Назад в меню Telemt")
        _box_bot(); print()
        try:
            ch = proto_ask(f"{CYAN}Выбор: {NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "0":
            return
        if ch == "1":
            _install_custom_dialog()
        elif ch == "2":
            ok, msg = engine_rebuild()
            _box_row(); (_box_ok if ok else _box_err)(msg); _pause()
        elif ch == "3":
            ok, msg = engine_rollback()
            _box_row(); (_box_ok if ok else _box_err)(msg); _pause()
        elif ch == "4":
            _limits_dialog()
        elif ch == "5":
            ok, msg = limits_remove()
            _box_row(); (_box_ok if ok else _box_err)(msg); _pause()


def _install_custom_dialog() -> None:
    _box_row()
    _box_info("Ссылка https на сам бинарник или .tar.gz с ним (релиз telemt,")
    _box_info("собственный GitHub-артефакт, MTProxyL-сборка с патчами ME).")
    _box_row()
    url = proto_ask(f"{CYAN}URL: {NC}", c=True).strip()
    if not url:
        return
    sha = proto_ask(f"{CYAN}sha256 (64 hex, Enter — без проверки): {NC}", c=True).strip()
    _box_row()
    _box_warn("Бинарник запускается от root: ставьте только сборки, которым доверяете.")
    _box_row()
    ok, msg = engine_custom_install(url, sha)
    (_box_ok if ok else _box_err)(msg)
    if ok:
        _box_info("Версия движка помечена '-custom'; откат — пункт [3] меню.")
    _pause()


def _limits_dialog() -> None:
    cores = _cpu_cores()
    lim = limits_current()
    _box_row()
    _box_info(f"Ядер на машине: {cores}. 1 ядро = CPUQuota 100%.")
    _box_info("Память — как у docker: 512M, 1G (пусто = без лимита).")
    _box_row()
    raw = proto_ask(f"{CYAN}CPU, ядер (0 = без лимита) [{lim['cpus'] or 0:g}]: {NC}",
                    c=True).strip()
    cpus = lim["cpus"]
    if raw:
        if re.fullmatch(r"[\d.]+", raw) and 0 <= float(raw) <= cores:
            cpus = float(raw)
        else:
            _box_err(f"CPU: число 0..{cores}"); _pause(); return
    mem = proto_ask(f"{CYAN}Память, напр. 512M / 1G (Enter = без лимита) "
                    f"[{lim['memory'] or 'без'}]: {NC}", c=True).strip()
    ok, msg = limits_apply(cpus, mem)
    _box_row(); (_box_ok if ok else _box_err)(msg); _pause()
