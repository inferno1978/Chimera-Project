"""
chimera/modules/awg_block_ru.py
───────────────────────────────────────────────────────────────────────────────
block-ru: клиентам AmneziaWG закрыт выход на российские IPv4-адреса.

ПОРТ bivlked/amneziawg-installer v6.3.10–v6.3.13 (D#418, manage block-ru),
волна синка до v6.6.0. Оригинал — bash-помощник awg-block-ru.sh; Химера
переписывает его в Python по своим канонам (state + TUI + systemd + cron),
сохраняя МЕХАНИКУ и гарантии апстрима:

  • REJECT первым правилом FORWARD (-i awg0) — awg-quick при старте
    ставит наверх ACCEPT для туннеля, наш запрет обязан стоять выше;
    переживает перезапуск сервиса, смену порта, ufw reload и ребут
    (юнит PartOf=awg-quick@awg0, WantedBy тем же юнитом).
  • Список РФ-сетей в ipset awg_block_ru (hash:net), атомарная подмена
    через _new + swap — окна без набора нет; сбой загрузки старый не
    трогает («отказ не снимает запрет» — держится на прежнем наборе).
  • Источники (v6.3.11): ipdeny.com → ipverse/country-ip-blocks →
    статический снимок из репозитория (последний — только в отсутствие
    живых). Цепочка URL — из awg_cascade_mirrors.get_ru_zone_mirrors()
    (те же источники + GH-прокси для РФ-доступности).
  • ГВАРД /8 (v6.3.11): список с сетью короче /8 не принимается НИ ОТ
    ОДНОГО источника (0.0.0.0/1 закрыл бы почти весь интернет; в
    настоящих списках самая короткая — /13). Минимум 1000 сетей.
  • Кэш block-ru.zone с строкой «# source: <url>» (v6.3.12): update
    не заменяет живой кэш (ipdeny/ipverse) СТАРЫМ снимком релиза;
    rc=3 «свежего нет, действует прежний».
  • Свои адреса — /root/awg/block-ru.extra (по строке; сеть шире /8
    или мусор — пропуск с причиной в лог, не срыв загрузки).
  • apt ipset с таймаутом 300 с и DEBIAN_FRONTEND=noninteractive
    (v6.3.11: apt с терминалом на stdin уходил в raw и вешался на
    5 минут; повтор не делаем, подсказка dpkg --configure -a).
  • Docker-aware статус (v6.3.13): правила ВЫШЕ нашего судятся по
    содержимому, не по имени цепочки: переходы dockerd на верх FORWARD
    касаются только мостов docker0/br-<hex> и клиентов не пропускают;
    ACCEPT/своё/отрицание — предупреждение.
  • off: юнит disable --now (ExecStop снимает правило), файлы юнита/
    cron/wrapper/кэша удаляются; block-ru.extra и lock-файл остаются
    (данные пользователя / блокировка целостности).

Коды выхода cli(): 0 — готово; 1 — ошибка; 3 — свежего списка нет,
действует прежний или снимок (v6.3.12); 4 — запрет выключен.

Точки входа:
    awgs_block_ru_on() / awgs_block_ru_off() / awgs_block_ru_update()
    awgs_block_ru_status() -> dict;   do_manage_awg_block_ru() (TUI)
    cli("apply"|"update"|"stop"|"status")  (wrapper systemd/cron)
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import fcntl
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

from .awg_constants import (
    AWGS_AWG_DIR, AWGS_LOG_FILE,
    AWGS_BLOCK_RU_SET, AWGS_BLOCK_RU_ZONE, AWGS_BLOCK_RU_EXTRA,
    AWGS_BLOCK_RU_LOCK, AWGS_BLOCK_RU_UNIT, AWGS_BLOCK_RU_CRON,
    AWGS_BLOCK_RU_SCRIPT,
)
from .awg_state import awgs_state_load, awgs_state_save

# Правило запрета. -w 10: на iptables-legacy занятая блокировка xtables
# без него читается как «правила нет» (глазом апстрима).
_BR_RULE = [
    "iptables", "-w", "10",
    "-I", "FORWARD", "1", "-i", "awg0",
    "-m", "set", "--match-set", AWGS_BLOCK_RU_SET, "dst",
    "-j", "REJECT", "--reject-with", "icmp-admin-prohibited",
]
_BR_RULE_DEL = [
    "iptables", "-w", "10",
    "-D", "FORWARD", "-i", "awg0",
    "-m", "set", "--match-set", AWGS_BLOCK_RU_SET, "dst",
    "-j", "REJECT", "--reject-with", "icmp-admin-prohibited",
]
_BR_UNIT_NAME = AWGS_BLOCK_RU_UNIT.stem + ".service"

# Минимум сетей в списке (upstream list_ok: >= 1000; в настоящих
# агрегатах РФ 8000+). Меньше — файл битый/неполный.
_BR_MIN_NETS = 1000

_IPV4_CIDR = re.compile(
    r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$")
_IPV4_ONE = re.compile(
    r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(/\d{1,2})?$")

# Снимок релиза в URL — опознаём по репозиторию автора (как cache_snap
# апстрима: raw bivlked .../cascade/ru.zone).
_SNAPSHOT_MARK = "bivlked/amneziawg-installer"


def _core_module():
    import importlib
    return importlib.import_module("chimera._core")


def _log(level: str, msg: str) -> None:
    try:
        _core_module().log_to_file(level, f"block-ru: {msg}")
    except Exception:
        pass


# ============================================================================
#  Валидация списка (порт list_ok/strict, v6.3.11)
# ============================================================================

def _net_ok(line: str) -> bool:
    """Строка — IPv4-сеть, которую примет ipset: октеты 0-255, префикс
    8-32 (короче /8 — в настоящих списках не бывает; /0-/7 закрыли бы
    клиентам почти весь интернет — v6.3.11)."""
    m = _IPV4_CIDR.match(line)
    if not m:
        return False
    if any(int(m.group(i)) > 255 for i in (1, 2, 3, 4)):
        return False
    return 8 <= int(m.group(5)) <= 32


def block_ru_list_ok(text: str) -> tuple:
    """Кэш/скачанный список годен: >= _BR_MIN_NETS сетей, каждая
    непустая строка без '#' — валидная IPv4-сеть (мусорная строка
    бракует список целиком — он не должен попадать в ipset и после
    перезагрузки не загрузился бы никогда). Возвращает (ok, n, bad)."""
    n, bad = 0, 0
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if _net_ok(s):
            n += 1
        else:
            bad += 1
    return (bad == 0 and n >= _BR_MIN_NETS, n, bad)


def _cache_ok() -> bool:
    try:
        if not AWGS_BLOCK_RU_ZONE.is_file():
            return False
        ok, _, _ = block_ru_list_ok(AWGS_BLOCK_RU_ZONE.read_text(
            errors="replace"))
        return ok
    except Exception:
        return False


def _cache_is_snapshot() -> bool:
    """Кэш взят из снимка релиза (v6.3.12: строка '# source: <url>')."""
    try:
        first = AWGS_BLOCK_RU_ZONE.read_text(
            errors="replace").splitlines()[:1]
        return bool(first) and _SNAPSHOT_MARK in first[0]
    except Exception:
        return False


# ============================================================================
#  extra-файл (свои адреса; v6.3.11: шире /8 — пропуск с причиной)
# ============================================================================

def block_ru_extra_lines() -> list:
    """Валидные записи из block-ru.extra: голый IP → IP/32; сеть с
    префиксом 8..32. Негодная строка — пропуск + причина в лог
    (как upstream extra_lines: «в журнал, а не срыв загрузки»)."""
    out: list = []
    if not AWGS_BLOCK_RU_EXTRA.is_file():
        return out
    try:
        lines = AWGS_BLOCK_RU_EXTRA.read_text(errors="replace").splitlines()
    except Exception:
        return out
    for raw in lines:
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        net = s if "/" in s else f"{s}/32"
        m = _IPV4_CIDR.match(net)
        if m and all(int(m.group(i)) <= 255 for i in (1, 2, 3, 4)) \
                and 8 <= int(m.group(5)) <= 32:
            out.append(s)
        else:
            _log("WARN", f"{AWGS_BLOCK_RU_EXTRA.name}: пропущена строка — "
                         f"не адрес IPv4 и не сеть с префиксом /8../32: {s}")
    return out


# ============================================================================
#  Скачивание списка (источники ipdeny → ipverse → снимок + GH-прокси)
# ============================================================================

def block_ru_fetch() -> tuple:
    """Качает свежий список по цепочке зеркал каскада (те же источники
    + РФ-прокси; у апстрима — те же три URL без прокси).

    Кэш НЕ пишет: скачанный список становится кэшем, только когда
    ipset его принял (keep в вызывающем; зеркало upstream-модели
    «годный прежний кэш негодным не затирается»).

    Возвращает (ok, text, source_url, is_snapshot): ok=False — все
    источники молчат/отдают мусор.
    """
    from .awg_cascade_mirrors import get_ru_zone_mirrors
    for url in get_ru_zone_mirrors():
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "Chimera-block-ru"})
            with urllib.request.urlopen(req, timeout=30) as r:
                data = r.read()
        except Exception as e:
            _log("WARN", f"не скачалось: {url}: {e}")
            continue
        try:
            text = data.decode("utf-8", "strict").replace("\r\n", "\n")
        except UnicodeDecodeError:
            _log("WARN", f"ответ {url} не UTF-8 — пропуск")
            continue
        ok, n, bad = block_ru_list_ok(text)
        if not ok:
            _log("WARN", f"ответ {url} не похож на список сетей "
                         f"({n} годных, {bad} мусорных) — пропуск")
            continue
        return True, text, url, (_SNAPSHOT_MARK in url)
    return False, "", "", False


def _br_cache_write(text: str, source_url: str) -> None:
    """Кэш со строкой источника (v6.3.12: без неё кэш из снимка
    считался бы живым и держался бы против новых снимков)."""
    AWGS_AWG_DIR.mkdir(parents=True, exist_ok=True)
    AWGS_BLOCK_RU_ZONE.write_text(f"# source: {source_url}\n{text}")
    AWGS_BLOCK_RU_ZONE.chmod(0o600)


# ============================================================================
#  ipset + правило
# ============================================================================

def _br_count() -> int:
    """Число записей в set (0 — если отсутствует/пуст)."""
    r = _core_module()._run(["ipset", "list", AWGS_BLOCK_RU_SET],
                            capture=True, check=False, quiet=True)
    for line in (r.stdout or "").splitlines():
        if line.startswith("Number of entries:"):
            try:
                return int(line.split(":", 1)[1].strip())
            except (ValueError, IndexError):
                return 0
    return 0


def _br_rule_present() -> bool:
    r = _core_module()._run(
        ["iptables", "-w", "10", "-C"] + _BR_RULE_DEL[4:],
        capture=True, check=False, quiet=True)
    return r.returncode == 0


def _br_rule_off() -> bool:
    """Снимает все копии правила (drain, идемпотентно)."""
    core = _core_module()
    n = 0
    while _br_rule_present():
        n += 1
        if n > 16:
            _log("ERROR", "правило block-ru не снимается из FORWARD")
            return False
        core._run(_BR_RULE_DEL, check=False, quiet=True)
    return True


def _br_rule_on() -> bool:
    """Правило первым в FORWARD (awg-quick ставит свой ACCEPT наверх —
    запрет ниже него не действует; v6.3.10). Идемпотентно: если первое
    правило уже наше — ничего не делаем."""
    core = _core_module()
    r = core._run(["iptables", "-S", "FORWARD"], capture=True,
                  check=False, quiet=True)
    lines = [l for l in (r.stdout or "").splitlines() if l.startswith("-A ")]
    ours = ("-A " + " ".join(_BR_RULE_DEL[4:]))
    if lines and lines[0] == ours:
        return True
    if not _br_rule_off():
        return False
    rc = core._run(_BR_RULE, capture=True, check=False, quiet=True)
    if rc.returncode != 0:
        _log("ERROR", f"правило в FORWARD не встало: "
                      f"{(rc.stderr or '')[:200]}")
        return False
    return True


def _br_load(new_text: str = "") -> bool:
    """Грузит список (new_text — свежескачанный; пусто — из кэша) +
    extra в set атомарно (_new + swap): пока грузится, действует
    прежний; сбой загрузки старый не трогает. Негодные строки extra
    пропускаются по одной (не срывают загрузку)."""
    core = _core_module()
    tmp_set = f"{AWGS_BLOCK_RU_SET}_new"
    core._run(["ipset", "create", AWGS_BLOCK_RU_SET, "hash:net",
               "family", "inet", "maxelem", "262144", "-exist"],
              check=False, quiet=True)
    core._run(["ipset", "destroy", tmp_set], check=False, quiet=True)
    core._run(["ipset", "create", tmp_set, "hash:net", "family", "inet",
               "maxelem", "262144"], check=False, quiet=True)
    if not new_text:
        try:
            new_text = AWGS_BLOCK_RU_ZONE.read_text(errors="replace")
        except Exception:
            return False
    adds = []
    for ln in new_text.splitlines():
        s = ln.strip()
        if s and not s.startswith("#") and not s.startswith(";") \
                and _net_ok(s):
            adds.append(f"add {tmp_set} {s}")
    for s in block_ru_extra_lines():
        adds.append(f"add {tmp_set} {s}")
    r = core._run(["ipset", "restore", "-exist"],
                  input_text="\n".join(adds),
                  capture=True, check=False, quiet=True)
    if r.returncode != 0:
        _log("ERROR", f"ipset restore не принял список: "
                      f"{(r.stderr or '')[:200]}")
        core._run(["ipset", "destroy", tmp_set], check=False, quiet=True)
        return False
    core._run(["ipset", "swap", tmp_set, AWGS_BLOCK_RU_SET],
              check=False, quiet=True)
    core._run(["ipset", "destroy", tmp_set], check=False, quiet=True)
    return True


# ============================================================================
#  apt ipset (v6.3.11: таймаут + noninteractive + подсказки)
# ============================================================================

def _br_need_ipset() -> bool:
    """ipset есть/ставится. stdin=/dev/null и DEBIAN_FRONTEND — apt с
    терминалом на stdin переводит его в raw и виснет до таймаута
    (5 минут и сбитый терминал, D#418). 124 (убит по таймауту, возможно
    посреди dpkg): повтор НЕ делаем — решает наличие ipset, подсказка
    dpkg --configure -a."""
    core = _core_module()
    r = core._run(["which", "ipset"], capture=True, check=False, quiet=True)
    if r.returncode == 0:
        return True
    info = core.info
    info("Ставлю пакет ipset...")
    env = "env DEBIAN_FRONTEND=noninteractive"
    opts = ("-o Dpkg::Options::=--force-confdef "
            "-o Dpkg::Options::=--force-confold")
    timed_out = False

    def _apt(cmd: str) -> int:
        nonlocal timed_out
        r2 = subprocess.run(
            ["bash", "-c",
             f"timeout 300 {env} apt-get {cmd} < /dev/null "
             f">> {AWGS_LOG_FILE} 2>&1"],
            timeout=320, check=False)
        if r2.returncode in (124, 137):
            timed_out = True
        return r2.returncode

    rc = _apt(f"{opts} install -y ipset")
    if rc != 0 and not timed_out:
        _apt("update")
        rc = _apt(f"{opts} install -y ipset")
    r = core._run(["which", "ipset"], capture=True, check=False, quiet=True)
    if r.returncode == 0:
        if timed_out:
            core.warn("apt прерван по таймауту, но ipset на месте. "
                      "Доделайте прерванную установку: dpkg --configure -a")
        return True
    if timed_out:
        core.warn("Пакет ipset не поставился за 300 с (подробности в "
                  f"{AWGS_LOG_FILE}). Проверьте, не занят ли apt, и "
                  "доделайте: dpkg --configure -a && apt update && "
                  "apt install -y ipset, затем повторите")
    else:
        core.warn("Пакет ipset не поставился (подробности в "
                  f"{AWGS_LOG_FILE}). Поставьте вручную: apt update && "
                  "apt install -y ipset")
    return False


# ============================================================================
#  Блокировка (flock; зеркало _br lock-модели апстрима)
# ============================================================================

class _BrLock:
    """flock на /root/awg/.block-ru.lock, ожидание до 120 с (как
    upstream: другой запуск block-ru не завершился — ошибка, не ждать)."""

    def __init__(self):
        self._fd = None

    def __enter__(self):
        AWGS_AWG_DIR.mkdir(parents=True, exist_ok=True)
        self._fd = AWGS_BLOCK_RU_LOCK.open("a")
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            import time
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                try:
                    fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return self
                except BlockingIOError:
                    time.sleep(1)
            raise TimeoutError(
                "другой запуск block-ru не завершился за 120 с")
        return self

    def __exit__(self, *exc):
        if self._fd is not None:
            fcntl.flock(self._fd, fcntl.LOCK_UN)
            self._fd.close()
        return False


# ============================================================================
#  apply / update / stop (модель rc: 0 ok, 1 ошибка, 3 «свежего нет»)
# ============================================================================

def block_ru_apply(update: bool = False) -> int:
    """apply: список из кэша (качать, только если кэша нет/негоден) +
    правило наверх FORWARD. update: скачать свежий список и применить.

    Кэш переписывается только ПОСЛЕ успешного load (upstream-модель
    keep: годный прежний не затирается). Отказ не снимает запрет
    (fail()): при непустом наборе правило держится на прежнем списке.
    Коды: 0 — готово; 1 — ошибка; 3 — свежего нет, действует прежний
    или снимок релиза (v6.3.12).
    """
    core = _core_module()

    def _fail(why: str) -> int:
        if _br_count() > 0 and _br_rule_on():
            core.warn(f"{why} — запрет держится на прежнем наборе")
        else:
            core.warn(f"{why} — запрет НЕ действует")
        return 1

    try:
        with _BrLock():
            new_text = ""        # непусто — свежескачанный список
            src_url = ""
            snap = False
            fetched = False
            rc3 = False

            if update:
                # v6.3.12: ответил только снимок релиза — он старше кэша,
                # взятого с ipdeny/ipverse: годный ЖИВОЙ кэш остаётся,
                # rc=3. Кэш-снимок (или кэш без строки источника)
                # уступает новому снимку.
                ok, text, src_url, snap = block_ru_fetch()
                if ok and (not snap or not _cache_ok()
                           or _cache_is_snapshot()):
                    new_text, fetched, rc3 = text, True, snap
                    if snap:
                        core.info("С ipdeny.com и ipverse свежего списка "
                                  "не получено, взят снимок из релиза")
                else:
                    if not _cache_ok():
                        return _fail("свежий список не скачался, "
                                     "а прежнего нет")
                    core.info("Свежий список не скачался — действует "
                              "прежний (живой, свежее снимка)")
                    if not _br_rule_on():
                        return _fail("правило в FORWARD не встало")
                    return 3
            else:
                # apply: набор ещё в памяти (рестарт awg0) — правило
                # сразу, до проверки списка: окно без запрета после
                # старта awg0 как можно короче (upstream apply)
                if _br_count() > 0:
                    _br_rule_on()
                if not _cache_ok():
                    ok, text, src_url, snap = block_ru_fetch()
                    if not ok:
                        return _fail("списка российских сетей нет и он "
                                     "не скачался")
                    new_text, fetched = text, True

            # список прошёл проверку, но ipset его не принял — один раз
            # взять свежий (как upstream-ветка в apply/update)
            if not _br_load(new_text):
                if not fetched:
                    ok, text, src_url, snap = block_ru_fetch()
                    if ok:
                        new_text, fetched = text, True
                        if not _br_load(new_text):
                            return _fail("набор не загрузился")
                    else:
                        return _fail("набор не загрузился")
                else:
                    return _fail("набор не загрузился")

            # кэш — только после принятия ipset (keep)
            if fetched and new_text:
                _br_cache_write(new_text, src_url)

            if not _br_rule_on():
                core.warn("Правило в FORWARD не встало — запрет НЕ действует")
                return 1
            n = _br_count()
            core.success(f"Запрет выхода на российские адреса действует, "
                         f"сетей в наборе: {n}")
            return 3 if (update and rc3) else 0
    except TimeoutError as e:
        core.warn(f"Блокировку block-ru не удалось взять: {e}")
        return 1
def block_ru_stop() -> int:
    """Снимает правило (ExecStop юнита; off вызывает через disable --now).
    После off файлов помощника нет: запуск, дождавшийся блокировки уже
    после off, ничего не возвращает (upstream-гард «exit 4»)."""
    core = _core_module()
    if not AWGS_BLOCK_RU_SCRIPT.exists() and not AWGS_BLOCK_RU_UNIT.exists():
        core.info("Запрет выключен (block-ru off) — ничего не делаю")
        return 4
    try:
        with _BrLock():
            if not _br_rule_off():
                return 1
    except TimeoutError:
        return 1
    return 0


# ============================================================================
#  Файлы: юнит + cron + wrapper (атомарно: tmp + mv; v6.3.10 модель)
# ============================================================================

def _br_unit_text() -> str:
    return f"""[Unit]
Description=AmneziaWG: block-ru — клиентам закрыт выход на российские IPv4 (chimera)
After=awg-quick@awg0.service network-online.target
Wants=network-online.target
PartOf=awg-quick@awg0.service
Requisite=awg-quick@awg0.service

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=300
TimeoutStopSec=150
ExecStart={AWGS_BLOCK_RU_SCRIPT} apply
ExecReload={AWGS_BLOCK_RU_SCRIPT} update
ExecStop={AWGS_BLOCK_RU_SCRIPT} stop

[Install]
WantedBy=awg-quick@awg0.service
"""


def _br_wrapper_text() -> str:
    """Wrapper по канону AWGS_CRON_RU_UPDATE_SCRIPT (PYTHONPATH-safe):
    bare python3 -c в systemd/cron не видит пакет chimera."""
    try:
        import chimera as _ch
        installer_path = str(Path(_ch.__file__).resolve().parent.parent)
    except Exception:
        installer_path = "/opt/chimera"
    return (
        "#!/bin/bash\n"
        "# block-ru helper (chimera; генерируется awg_block_ru.py)\n"
        f"export PYTHONPATH=\"{installer_path}:$PYTHONPATH\"\n"
        f"/usr/bin/python3 -c \"\n"
        "import sys\n"
        f"sys.path.insert(0, '{installer_path}')\n"
        "from chimera.modules.awg_block_ru import cli\n"
        "exit(cli(sys.argv[1] if len(sys.argv) > 1 else 'apply'))\n"
        "\" \"$1\" >> /root/awg/awg_standalone.log 2>&1\n"
    )


def _br_install_files() -> bool:
    """Юнит + cron + wrapper, атомарно (tmp + mv). Cron — reload-or-
    restart (v6.3.11): юнит с неудавшимся прошлым стартом (сети не было)
    поднимется, а не откажет, как откажет reload неактивного."""
    import random
    import tempfile
    core = _core_module()
    try:
        AWGS_AWG_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", delete=False,
                                         dir="/tmp") as t:
            t.write(_br_wrapper_text())
            tmp = Path(t.name)
        tmp.chmod(0o755)
        tmp.replace(AWGS_BLOCK_RU_SCRIPT)

        with tempfile.NamedTemporaryFile(mode="w", delete=False,
                                         dir="/tmp") as t:
            t.write(_br_unit_text())
            tmp = Path(t.name)
        tmp.chmod(0o644)
        tmp.replace(AWGS_BLOCK_RU_UNIT)

        # Минута случайная (v6.3.11): серверы не идут за списком
        # в одну и ту же секунду. Понедельник 04:00 — как upstream.
        minute = random.randrange(60)
        cron = (
            "# chimera block-ru: свежий список российских сетей раз в "
            "неделю\n"
            f"{minute} 4 * * 1 root systemctl is-active --quiet "
            "awg-quick@awg0 && systemctl reload-or-restart "
            f"{_BR_UNIT_NAME}\n")
        with tempfile.NamedTemporaryFile(mode="w", delete=False,
                                         dir="/tmp") as t:
            t.write(cron)
            tmp = Path(t.name)
        tmp.chmod(0o644)
        tmp.replace(AWGS_BLOCK_RU_CRON)
        return True
    except Exception as e:
        core.warn(f"Файлы block-ru не записались: {e}")
        return False


def _br_remove_files() -> bool:
    """off: юнит disable --now (ExecStop снимет правило под блокировкой),
    затем cron (сразу — не поднял выключенное через неделю), юнит,
    wrapper, кэш. extra и lock остаются (данные/целостность блокировки).
    Взять блокировку — только ПОСЛЕ disable --now: ExecStop сам её ждёт
    (upstream-порядок)."""
    core = _core_module()
    core._run(["systemctl", "disable", "--now", _BR_UNIT_NAME],
              check=False, quiet=True)
    AWGS_BLOCK_RU_CRON.unlink(missing_ok=True)
    try:
        with _BrLock():
            AWGS_BLOCK_RU_UNIT.unlink(missing_ok=True)
            AWGS_BLOCK_RU_SCRIPT.unlink(missing_ok=True)
            AWGS_BLOCK_RU_ZONE.unlink(missing_ok=True)
    except TimeoutError:
        core.warn("Блокировку block-ru не удалось взять — файлы не "
                  "удалены, правило снято. Повторите выключение")
        return False
    core._run(["systemctl", "daemon-reload"], check=False, quiet=True)
    return True


# ============================================================================
#  Публичные on/off/update/status
# ============================================================================

def awgs_block_ru_on() -> bool:
    """Включить запрет: ipset-пакет → файлы (юнит/cron/wrapper) →
    apply → enable (юнит стартует сразу; WantedBy awg-quick@awg0 —
    поднимается вместе с сервисом после ребута)."""
    core = _core_module()
    if not _br_need_ipset():
        return False
    if not _br_install_files():
        return False
    core._run(["systemctl", "daemon-reload"], check=False, quiet=True)
    # enable --now: юнит стартует сразу и запускает apply (WantedBy
    # awg-quick@awg0 — поднимается вместе с сервисом после ребута;
    # PartOf awg0 возвращает правило при рестарте сервиса)
    r = core._run(["systemctl", "enable", "--now", _BR_UNIT_NAME],
                  capture=True, check=False)
    if r.returncode != 0:
        core.warn(f"Юнит awg-block-ru не стартовал: "
                  f"{(r.stderr or '')[:300]}")
        return False
    state = awgs_state_load()
    state["block_ru_enabled"] = True
    awgs_state_save(state)
    st = awgs_block_ru_status()
    if not st["rule"]:
        core.warn("Юнит стартовал, но правила в FORWARD нет — см. "
                  "журнал: journalctl -u awg-block-ru -n 30")
        return False
    return True


def awgs_block_ru_off() -> bool:
    """Выключить запрет: disable --now (правило снимет ExecStop) + файлы.
    block-ru.extra не трогаем (свои адреса пользователя)."""
    core = _core_module()
    if not _br_remove_files():
        return False
    # правило могло остаться (юнита не было — ручные правки/сбой):
    # добиваем дрен (идемпотентен)
    _br_rule_off()
    state = awgs_state_load()
    state["block_ru_enabled"] = False
    awgs_state_save(state)
    core.success("Запрет block-ru выключен (свои адреса в "
                 f"{AWGS_BLOCK_RU_EXTRA} сохранены)")
    return True


def awgs_block_ru_update() -> int:
    """Обновить список сейчас (меню; = ExecReload юнита)."""
    return block_ru_apply(update=True)


# ============================================================================
#  Статус (v6.3.13: Docker-aware судейство правил выше нашего)
# ============================================================================

def _br_rule_inert(rule: str, depth: int = 0) -> bool:
    """Правило ВЫШЕ нашего не может пропустить клиента VPN наружу.

    Docker-переходы на верх FORWARD касаются только мостов; DROP/REJECT
    клиента не пропускают; RETURN возвращает из подцепочки; переход в
    пользовательскую цепочку безвреден, если безвредны ВСЕ её правила
    (глубина ≤ 4). Всё остальное (ACCEPT, своё правило, отрицание) —
    считается способным пропустить (консервативно, как upstream).
    Кавычки (комментарии/стринги) вырезаются до разбора: мост/цель
    внутри них не ищем. Порт _br_rule_inert из manage v6.6.0.
    """
    if depth > 4:
        return False
    core = _core_module()
    r = re.sub(r'"([^"\\]|\\.)*"', '""', rule)
    r = re.sub(r" --comment \S+", "", r)
    # -i/-o мост Docker без отрицания: касается только контейнеров
    if re.search(r"(^|[^!]) -[io] (docker0|br-[0-9a-f]{12})( |$)", r):
        return True
    # терминальные цели: не пропускают (DROP/REJECT). RETURN — только
    # в ПОДЦЕПОЧКЕ безвреден (возврат в FORWARD); в самой FORWARD
    # (depth=0) он отдаёт пакет политике цепочки — считаем способным
    # пропустить (как upstream: «RETURN в самой FORWARD — опасен»)
    if r.endswith(" -j DROP") or r.endswith(" -j REJECT"):
        return True
    if depth > 0 and r.endswith(" -j RETURN"):
        return True
    # переход в пользовательскую цепочку: рекурсивно — все правила inert?
    m = re.search(r" (-[jg]) (\S+)$", r)
    if m and m.group(2) not in (
            "ACCEPT", "DROP", "REJECT", "RETURN", "MARK", "MASQUERADE",
            "DNAT", "SNAT", "LOG", "TCPMSS", "QUEUE"):
        rc = core._run(["iptables", "-S", m.group(2)], capture=True,
                       check=False, quiet=True)
        body = [l for l in (rc.stdout or "").splitlines()
                if l.startswith("-A ")]
        if not body:
            return True  # пустая цепочка — безвредна
        return all(_br_rule_inert(l, depth + 1) for l in body)
    return False


def awgs_block_ru_status() -> dict:
    """Сводка запрета: enabled (state/юнит-файл), active, rule, rule_first
    (с Docker-aware судейством всего, что выше), networks, source."""
    core = _core_module()
    state = awgs_state_load()
    enabled = bool(state.get("block_ru_enabled")) and AWGS_BLOCK_RU_UNIT.exists()
    r = core._run(["systemctl", "is-active", _BR_UNIT_NAME],
                  capture=True, check=False, quiet=True)
    active = (r.stdout or "").strip() == "active"
    rule = _br_rule_present()
    rule_first = False
    rule_above_bad = ""
    if rule:
        rs = core._run(["iptables", "-S", "FORWARD"], capture=True,
                       check=False, quiet=True)
        lines = [l for l in (rs.stdout or "").splitlines()
                 if l.startswith("-A ")]
        ours = "-A " + " ".join(_BR_RULE_DEL[4:])
        try:
            idx = lines.index(ours)
        except ValueError:
            idx = -1
        rule_first = idx == 0
        if idx > 0:
            for l in lines[:idx]:
                if not _br_rule_inert(l):
                    rule_above_bad = l
                    break
    source = ""
    try:
        first = AWGS_BLOCK_RU_ZONE.read_text(errors="replace").splitlines()[:1]
        source = first[0].replace("# source:", "").strip() if first else ""
    except Exception:
        pass
    return {
        "enabled": enabled,
        "active": active,
        "rule": rule,
        "rule_first": rule_first,
        "rule_above_bad": rule_above_bad,
        "networks": _br_count(),
        "source": source,
        "extra": len(block_ru_extra_lines()),
    }


# ============================================================================
#  CLI для wrapper'а (systemd ExecStart/Reload/Stop, cron)
# ============================================================================

def cli(action: str) -> int:
    """Точка входа wrapper-скрипта: apply|update|stop|status.
    Коды: 0 — готово; 1 — ошибка; 3 — свежего списка нет; 4 — выключен."""
    if action == "apply":
        return block_ru_apply(update=False)
    if action == "update":
        return block_ru_apply(update=True)
    if action == "stop":
        return block_ru_stop()
    if action == "status":
        st = awgs_block_ru_status()
        print(f"enabled={st['enabled']} active={st['active']} "
              f"rule={st['rule']} rule_first={st['rule_first']} "
              f"networks={st['networks']} source={st['source']}")
        return 0
    print("Использование: cli apply|update|stop|status", file=sys.stderr)
    return 2


# ============================================================================
#  TUI-меню (пункт 10 меню standalone)
# ============================================================================

def do_manage_awg_block_ru() -> None:
    """TUI-меню block-ru (порт manage block-ru: on/off/update/status)."""
    core = _core_module()
    _box_top = core._box_top
    _box_row = core._box_row
    _box_item = core._box_item
    _box_desc = core._box_desc
    _box_bottom = core._box_bottom
    warn = core.warn
    CYAN, NC, GREEN, YELLOW, RED, DIM = (core.CYAN, core.NC, core.GREEN,
                                          core.YELLOW, core.RED, core.DIM)

    while True:
        import os
        os.system("clear")
        print()
        st = awgs_block_ru_status()
        _box_top("block-ru — запрет клиентам выхода на российские IPv4")
        _box_row()
        _box_desc("REJECT первым в FORWARD: клиент получает отказ сразу; "
                  "запрет переживает ребут/рестарт/ufw reload. Порт "
                  "bivlked v6.3.10–v6.3.13 (D#418).")
        _box_row()
        if st["enabled"]:
            _box_row(f"  {GREEN}● Включён{NC}  "
                     f"(сетей в наборе: {st['networks']}"
                     f"{', extra: ' + str(st['extra']) if st['extra'] else ''})")
            if st["source"]:
                _box_row(f"    {DIM}источник: {st['source']}{NC}")
            if not st["rule"]:
                _box_row(f"    {RED}правила НЕТ в FORWARD — запрет не "
                         f"действует{NC} (поднять: обновить/перепроверить)")
            elif not st["rule_first"] and st["rule_above_bad"]:
                _box_row(f"    {YELLOW}правило НЕ первое: выше — то, что "
                         f"может пропускать клиентов:{NC}")
                _box_row(f"    {DIM}{st['rule_above_bad'][:74]}{NC}")
            elif not st["rule_first"]:
                _box_row(f"    {YELLOW}правило не первое в FORWARD "
                         f"(выше — инертные Docker-переходы, "
                         f"запрет действует){NC}")
        else:
            _box_row(f"  {DIM}○ Выключен{NC}")
        _box_row()
        _box_item("1", "Включить (ipset + юнит + правило)")
        _box_item("2", "Выключить (правило и файлы снимаются)")
        _box_item("3", "Обновить список сейчас (ipdeny → ipverse → снимок)")
        _box_desc("Свои адреса — построчно в /root/awg/block-ru.extra "
                  "(голый IP или CIDR /8../32, '#' — комментарий).")
        _box_item("Q", "Назад")
        _box_bottom()
        ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()

        if ch == "1":
            print()
            if awgs_block_ru_on():
                core.success("block-ru включён")
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "2":
            if core._box_ask("Точно выключить запрет? [y/N]").lower() \
                    in ("y", "yes", "д", "да"):
                if awgs_block_ru_off():
                    core.success("block-ru выключен")
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "3":
            print()
            rc = awgs_block_ru_update()
            if rc == 3:
                warn("Свежего списка нет — действует прежний/снимок")
            elif rc != 0:
                warn("Обновление не удалось (см. выше)")
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch in ("q", ""):
            break
