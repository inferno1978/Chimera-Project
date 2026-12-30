"""
chimera/modules/awg_cascade.py
───────────────────────────────────────────────────────────────────────────────
Каскад AmneziaWG: RU (вход) → зарубеж (выход). МУЛЬТИ-EXIT:
несколько зарубежных выходов в одном каскаде, активен один awg1-туннель,
авто-failover переключает на следующий выход при смерти активного.

Схема (как в bivlked CASCADE.md):
  Клиент ──AWG──► AWG0 (RU, вход) ──┬──► российские сети напрямую (через host)
                                    └──► остальной трафик ──► awg1 ──► exit
                                             (exit = активный из cascade_exits:
                                              fi1 → de → nl1 → pl1 → ...)

Реализация:
  • Exit-нода: standalone AWG + спец-пир 'cascade_entry' (setup_awg1)
  • Entry-нода (RU): standalone AWG + клиентский туннель awg1 к АКТИВНОМУ
    exit + ipset RU-сетей + iptables/fwmark-маршрутизация + systemd-юнит
    + cron обновления ru.zone
  • Мульти-exit: список cascade_exits в state (порядок = приоритет
    failover), awgs_cascade_activate_exit — переключение, таймер
    awg-cascade-failover.timer (health-тик каждую минуту) — авто-failover
    с двухступенчатой проверкой (handshake → ping → перебор кандидатов)

Весь трафик к российским сетям (из ru.zone) идёт напрямую через host,
остальной трафик маркируется fwmark=0x2000 и уходит через awg1 (туннель к
активному exit).
"""
from __future__ import annotations

import re
import time
from pathlib import Path

from .awg_constants import (
    AWGS_CASCADE_DIR, AWGS_RU_ZONE_FILE, AWGS_RU_ZONE_FALLBACK_FILE,
    AWGS_ROUTING_SCRIPT,
    AWGS_IPSET_NAME, AWGS_CASCADE_FWMARK, AWGS_CASCADE_FWMARK_LEGACY,
    AWGS_B4_EXEMPT_BIT,
    AWGS_EXTRA_FOREIGN_SET, AWGS_EXTRA_FOREIGN_KEY,
    AWGS_CRON_RU_UPDATE, AWGS_CRON_RU_UPDATE_SCRIPT, AWGS_SYSTEMD_CASCADE,
    AWGS_RU_ZONE_URL, AWGS_RU_ZONE_FALLBACK_GH,
    AWGS_CASCADE_ENTRY_PEER, AWGS_DEFAULT_SUBNET,
    AWGS_CASCADE_EXIT_SUBNET, AWGS_CASCADE_ENTRY_FALLBACK_SUBNET,
    AWGS_CASCADE_EXITS_KEY, AWGS_CASCADE_ACTIVE_KEY,
    AWGS_FAILOVER_SCRIPT, AWGS_SYSTEMD_FAILOVER_SVC,
    AWGS_SYSTEMD_FAILOVER_TIMER, AWGS_FAILOVER_STALE_SEC,
    AWGS_FAILOVER_PROBE_SEC, AWGS_FAILOVER_MAX_EXITS,
    AWGS_AWG1_CONF, AWGS_LB_CHAIN,
)
from .awg_state import (
    awgs_state_load, awgs_state_save, awgs_state_set_cascade_role,
    awgs_state_is_installed,
)
from .awg_standalone import (
    awgs_install, awgs_generate_keys, awgs_build_server_conf,
    awgs_write_server_conf, awgs_check_conflicts,
)
from .awg_peers import awg_peer_add, awg_peer_rebuild_conf
from .awg_apply import awgs_apply, awgs_service_status


def _core_module():
    import importlib
    return importlib.import_module("chimera._core")


# ============================================================================
#  RU.ZONE — загрузка списка российских сетей
# ============================================================================

def awgs_cascade_download_ru_zone() -> bool:
    """
    Скачивает актуальный ru.zone через download_manager.fetch_package().

    МИГРАЦИЯ: раньше использовался subprocess curl с inline списком из 2
    URL (ipdeny.com + GitHub raw bivlked), БЕЗ проверки ручного размещения.
    Аналогично старому geo_files.py, который уже мигрирован.

    Теперь используется fetch_package(RU_ZONE_SPEC) из download_manager.py.
    fetch_package сам:
      1. Проверяет /root/ru.zone (manual_incoming_dir из spec) — если
         найден и размер >= 1 KB, использует без сети (WinSCP-friendly).
      2. Иначе — перебирает 5 зеркал (ipdeny + GitHub raw + 3 gh-proxy)
         по очереди через urllib.
      3. При успехе — post_install копирует в /etc/amneziawg/cascade/ru.zone
         + sanity check (lines_count > 100).
      4. При провале — print_manual_hint() с инструкцией.

    Fallback поведение сохранено: если все зеркала упали, создаётся пустой
    файл (будет обновлён cron'ом).
    """
    core = _core_module()
    info = core.info
    warn = core.warn

    AWGS_CASCADE_DIR.mkdir(parents=True, exist_ok=True)

    from chimera.modules.download_manager import fetch_package
    from chimera.modules.awg_cascade_packages import RU_ZONE_SPEC

    ok = fetch_package(RU_ZONE_SPEC, print_hint_on_failure=False)
    if ok:
        try:
            lines_count = sum(1 for _ in AWGS_RU_ZONE_FILE.open())
            info(f"ru.zone загружен: {lines_count} сетей")
        except Exception:
            info("ru.zone загружен")
        return True

    # Если ничего не вышло — прежний НЕПУСТОЙ ru.zone НЕ трогаем.
    # МИНА (инцидент 19.11): раньше сюда писался пустой файл — он
    # затирал рабочий список, и после ближайшего ребута boot-скрипт
    # грузил пустой ipset: '-m set ! --match-set awg_ru_networks'
    # по ПУСТОМУ множеству матчит ВСЁ → весь клиентский трафик через
    # exit (RU-сплит молча деградировал в exit-all). Пустой файл
    # создаём только при его полном отсутствии (первая установка).
    _kept = 0
    try:
        if AWGS_RU_ZONE_FILE.exists():
            _kept = sum(1 for l in AWGS_RU_ZONE_FILE.read_text().splitlines()
                        if l.strip() and not l.startswith("#"))
    except Exception:
        _kept = 0
    if _kept > 0:
        warn(f"Все источники недоступны — сохранён прежний ru.zone "
             f"({_kept} сетей); повторная попытка — cron'ом (вс 03:00) "
             f"или пунктом 3 меню каскада")
        return False
    warn("Все источники недоступны — ru.zone НЕ загружен (RU-сплит "
         "подстрахует fallback-снимок; повторная попытка — cron'ом "
         "или пунктом 3 меню каскада)")
    AWGS_RU_ZONE_FILE.write_text("")
    return False


def awgs_cascade_ipset_entries() -> int:
    """Число сетей в ipset awg_ru_networks (0 — если пуст/отсутствует)."""
    core = _core_module()
    r = core._run(["ipset", "list", AWGS_IPSET_NAME],
                  capture=True, check=False, quiet=True)
    if r.returncode != 0:
        return 0
    m = re.search(r"Number of entries:\s+(\d+)", r.stdout or "")
    return int(m.group(1)) if m else 0


def _awgs_cascade_ensure_ipset() -> None:
    """ipset awg_ru_networks обязан СУЩЕСТВОВАТЬ до установки правил.

    Два зеркальных сценария отказа (инцидент 19.11):
      • set ОТСУТСТВУЕТ → '-m set'-правила не добавляются вообще →
        весь клиентский трафик напрямую с entry (каскад молча не
        каскадирует);
      • set СУЩЕСТВУЕТ, но ПУСТ → '! --match-set' матчит ВСЁ → весь
        клиентский трафик через exit (RU-сплит ведёт себя как
        включённый пункт 7 «весь трафик через exit»).
    Здесь лечится первый (set создаётся хотя бы пустым); второй —
    awgs_cascade_ipset_seed_if_empty().
    """
    core = _core_module()
    core._run(["ipset", "create", AWGS_IPSET_NAME, "hash:net", "family", "inet",
               "hashsize", "4096", "maxelem", "65536", "-exist"],
              check=False, quiet=True)


def _awgs_cascade_restore_ipset_from(path: Path) -> bool:
    """Заливает ipset из файла-списка CIDR (атомарно через restore).

    Общий механизм для ru.zone и fallback-снимка: create -exist +
    add -exist по строкам (без '#' и пустых)."""
    core = _core_module()
    try:
        lines = [l.strip() for l in path.read_text().splitlines()
                 if l.strip() and not l.startswith("#")]
    except Exception:
        return False
    if not lines:
        return False
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".ipset", delete=False) as tmp:
        tmp.write(f"create {AWGS_IPSET_NAME} hash:net family inet "
                  f"hashsize 4096 maxelem 65536 -exist\n")
        for line in lines:
            tmp.write(f"add {AWGS_IPSET_NAME} {line} -exist\n")
        tmp_path = tmp.name
    try:
        r = core._run(["ipset", "restore", "-exist", "-file", tmp_path],
                      capture=True, check=False, quiet=True)
        return r.returncode == 0
    except Exception:
        return False
    finally:
        Path(tmp_path).unlink(missing_ok=True)


def awgs_cascade_install_fallback_snapshot() -> bool:
    """Копирует assets/awg/ru.zone.fallback → /etc/awg-cascade/ru.zone.fallback.

    Снимок ставится рядом с awg-routing.sh (детерминированный путь для
    boot-скрипта) при каждой перегенерации routing-скрипта — живые
    серверы получают его после первого же toggle/ре-сета каскада.
    """
    try:
        src = (Path(__file__).resolve().parent.parent.parent
               / "assets" / "awg" / "ru.zone.fallback")
        if not src.is_file():
            return False
        AWGS_CASCADE_DIR.mkdir(parents=True, exist_ok=True)
        dst = AWGS_RU_ZONE_FALLBACK_FILE
        if not dst.exists() or dst.read_text() != src.read_text():
            dst.write_text(src.read_text())
            dst.chmod(0o644)
        return True
    except Exception:
        return False


def awgs_cascade_ipset_seed_if_empty() -> int:
    """ГАРД пустого ipset: наполнить список RU-сетей, вернуть итог.

    Пустой ipset при выключенном пункте 7 = молчаливый exit-all:
    '-m set ! --match-set awg_ru_networks dst' по ПУСТОМУ множеству
    матчит ВСЁ, весь клиентский трафик уходит через exit (RU-сайты
    видят exit-IP; со стороны неотличимо от включённого exit-all —
    инцидент сообщества 19.11: «разделение трафика не работает, как
    будто 7-й пункт всегда включен»). Лестница: (1) перечитать
    ru.zone (файл мог появиться позже), (2) fallback-снимок из
    дистрибутива (устаревший список лучше пустого), (3) set создаётся
    хотя бы пустым (правила '-m set' обязаны ставиться) + ERROR в
    лог — молчать нельзя.
    """
    core = _core_module()
    n = awgs_cascade_ipset_entries()
    if n > 0:
        return n
    # (1) свежий ru.zone
    if (AWGS_RU_ZONE_FILE.exists()
            and AWGS_RU_ZONE_FILE.stat().st_size > 0
            and _awgs_cascade_restore_ipset_from(AWGS_RU_ZONE_FILE)):
        n = awgs_cascade_ipset_entries()
        if n > 0:
            core.log_to_file("INFO",
                             f"ru-split: ipset восстановлен из ru.zone ({n} сетей)")
            return n
    # (2) fallback-снимок (установленная копия → asset дистрибутива)
    for src in (AWGS_RU_ZONE_FALLBACK_FILE,
                Path(__file__).resolve().parent.parent.parent
                / "assets" / "awg" / "ru.zone.fallback"):
        if src.is_file() and _awgs_cascade_restore_ipset_from(src):
            n = awgs_cascade_ipset_entries()
            if n > 0:
                core.log_to_file("INFO",
                                 f"ru-split: ipset засеян fallback-снимком "
                                 f"({n} сетей, {src.name}) — обновите ru.zone "
                                 f"пунктом 3, снимок устареет")
                return n
    # (3) set обязан существовать (сценарий «missing set») + громкий ERROR
    _awgs_cascade_ensure_ipset()
    core.log_to_file(
        "ERROR",
        f"ru-split: ipset {AWGS_IPSET_NAME} ПУСТ — весь клиентский трафик "
        "идёт через exit: RU-сплит ведёт себя как включённый пункт 7 "
        "«весь трафик через exit», хотя он выключен. Лечение: меню "
        "каскада → пункт 3 (обновить ru.zone) или положите /root/ru.zone "
        "и повторите пункт 3")
    return 0


def awgs_cascade_load_ipset() -> bool:
    """Загружает ru.zone в ipset (атомарно через restore)."""
    core = _core_module()
    if not AWGS_RU_ZONE_FILE.exists() or AWGS_RU_ZONE_FILE.stat().st_size == 0:
        # set создаём даже при пустом файле — '-m set'-правила каскада
        # обязаны ставиться (иначе сценарий «missing set»: весь
        # клиентский трафик напрямую с entry, каскад молча обходится)
        _awgs_cascade_ensure_ipset()
        core.log_to_file("WARN", "awgs_cascade_load_ipset: ru.zone пуст")
        return False
    if _awgs_cascade_restore_ipset_from(AWGS_RU_ZONE_FILE):
        core.log_to_file("INFO", f"ipset {AWGS_IPSET_NAME} загружен")
        return True
    core.log_to_file("WARN", "awgs_cascade_load_ipset: restore провалился")
    return False


# ============================================================================
#  EXTRA_FOREIGN_NETS (порт bivlked v6.6.0, #440)
# ============================================================================
# Адреса/сети, которые надо вести через зарубежный выход ВОПРЕКИ
# российскому списку: кэши YouTube/Google стоят в сетях российских
# операторов, по адресу это Россия → без этого списка идут напрямую с
# entry (Google видит RU-IP: реклама, RU-выдача). Пара к обратному
# случаю B4-сплита (домены напрямую). Попадание адреса в ОБА списка
# (ru.zone и extra_foreign) — побеждает extra_foreign: mark-правило
# ставится РАНЬШЕ прямого плеча; при пересечении с awg_b4_direct
# extra_foreign тоже сильнее (осознанное исключение).
# Только IPv4 (как весь каскад). Только однотуннельный режим: в LB
# решает диспетчер awg_lb — пункт меню честно предупреждает.

def awgs_cascade_extra_foreign_load() -> list:
    """Список CIDR из state (ключ AWGS_EXTRA_FOREIGN_KEY)."""
    return list(awgs_state_load().get(AWGS_EXTRA_FOREIGN_KEY) or [])


def awgs_cascade_extra_foreign_save(entries: list) -> bool:
    """Сохраняет список CIDR в state (валидацию делает вызывающий)."""
    state = awgs_state_load()
    state[AWGS_EXTRA_FOREIGN_KEY] = list(entries)
    return awgs_state_save(state)


def awgs_cascade_extra_foreign_parse(value: str):
    """Нормализует запись extra_foreign: '1.2.3.4' → '1.2.3.4/32',
    '10.0.0.0/8' → как есть. None — не адрес/не сеть: октет > 255,
    префикс вне 8..32 (как strict() апстрима: /0 и /1 закрыли бы
    половину интернета; /7 и короче — не бывает в осмысленных списках),
    мусор. V6 — None (каскад v4-only)."""
    import ipaddress
    v = (value or "").strip()
    if not v:
        return None
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        return None
    if net.version != 4:
        return None
    if net.prefixlen < 8:
        return None
    return str(net)


def awgs_cascade_extra_foreign_rule() -> str:
    """Mark-правило extra_foreign (одна форма для apply и скрипта)."""
    return (f"iptables -t mangle -A PREROUTING -i awg0 "
            f"-m set --match-set {AWGS_EXTRA_FOREIGN_SET} dst "
            f"-j MARK --set-mark {AWGS_CASCADE_FWMARK}")


def awgs_cascade_extra_foreign_drain() -> None:
    """Снимает все копии mark-правила extra_foreign (идемпотентно)."""
    core = _core_module()
    core._run(
        ["bash", "-c",
         f"while iptables -t mangle -D PREROUTING -i awg0 "
         f"-m set --match-set {AWGS_EXTRA_FOREIGN_SET} dst "
         f"-j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done"],
        check=False, quiet=True)


def awgs_cascade_extra_foreign_apply() -> tuple:
    """Наполняет ipset extra_foreign из state и ставит mark-правило.

    Возвращает (ok, n_bad): n_bad — записей из state, которые не
    прошли валидацию (они НЕ попадают в set; «OK С ОГОВОРКОЙ» —
    зеркало апстрима: каскад применён, непринятые адреса пойдут по
    общему списку). Пустой список — правило снимается, set
    уничтожается (чистый состояние «фичи нет»).
    """
    core = _core_module()
    entries = awgs_cascade_extra_foreign_load()
    if not entries:
        awgs_cascade_extra_foreign_drain()
        core._run(["ipset", "destroy", AWGS_EXTRA_FOREIGN_SET],
                  check=False, quiet=True)
        return True, 0

    valid, bad = [], []
    for e in entries:
        norm = awgs_cascade_extra_foreign_parse(e)
        if norm is None:
            bad.append(e)
        elif norm not in valid:
            valid.append(norm)

    # атомарная подмена через _new + swap (окна без набора нет):
    # прямой ipset restore с input (канон awg_block_ru._br_load)
    core._run(["ipset", "create", AWGS_EXTRA_FOREIGN_SET, "hash:net",
               "family", "inet", "maxelem", "1024", "-exist"],
              check=False, quiet=True)
    tmp_set = f"{AWGS_EXTRA_FOREIGN_SET}_new"
    core._run(["bash", "-c",
               f"ipset create {tmp_set} hash:net family inet "
               f"maxelem 1024 -exist; ipset flush {tmp_set}"],
              check=False, quiet=True)
    adds = "\n".join(f"add {tmp_set} {net}" for net in valid)
    core._run(["ipset", "restore", "-exist"], input_text=adds,
              capture=True, check=False, quiet=True)
    core._run(["ipset", "swap", tmp_set, AWGS_EXTRA_FOREIGN_SET],
              check=False, quiet=True)
    core._run(["ipset", "destroy", tmp_set], check=False, quiet=True)

    # mark-правило: идемпотентно (снимаем все копии → ставим одну)
    awgs_cascade_extra_foreign_drain()
    core._run(["bash", "-c",
               f"{awgs_cascade_extra_foreign_rule().replace(' -A ', ' -I ', 1)}"],
              check=False, quiet=True)
    return True, len(bad)


# ============================================================================
#  AWG0 (вход) — клиентский туннель к AWG1 + маршрутизация
# ============================================================================

def awgs_cascade_setup_awg0(
    exit_host: str,
    exit_port: int,
    exit_pubkey: str,
    exit_subnet: str = "172.16.61.0/24",
    exit_peer_privkey: str = "",
    exit_peer_psk: str = "",
    exit_peer_ip: str = "",
    exit_params: dict = None,
    exit_protocol_version: str = "",
    exit_name: str = "",
) -> bool:
    """
    Настраивает AWG0 (вход каскада):
      • Создаёт туннель awg1 к AWG1 (через awg-quick@awg1)
      • Загружает ru.zone в ipset
      • Применяет iptables-маршрутизацию
      • Создаёт awg-routing.sh + systemd-юнит
      • Cron для обновления ru.zone

    • exit_peer_ip — IP пира cascade_entry на стороне AWG1 (из бокса
        «Cascade peer IP»). Раньше хардкодился base.2 — если у exit уже
        были пиры (например VLESS-юзеры), cascade_entry получал .3+ →
        address mismatch → handshake никогда не сходился.
      • exit_params — параметры обфускации AWG1 (Jc/Jmin/Jmax/S1-S4/
        H1-H4/I1-I5 из бокса «Obfuscation»). КРИТИЧНО: обфускация
        должна совпадать на обеих сторонах — раньше awg1.conf брал
        параметры из СОБСТВЕННОГО state entry (случайные значения
        пресета) → handshake никогда не сходился (E2E 2026-10-03:
        transfer 0 B received при живом туннеле с обеих сторон).
      • Валидация: exit_subnet не должен совпадать с подсетью awg0 entry
        и exit_host не должен быть собственным IP (self-loop).

    AWG 3.1:
      • exit_protocol_version — версия протокола exit-ноды ("2.0"/"3.1"
        из бокса AWG1). Версии ОБЯЗАНЫ совпадать на обеих сторонах
        туннеля awg1 — при расхождении handshake не сойдётся (3.1-
        директивы обязаны быть на обоих концах или ни на одном).
        Пусто/отсутствие = "2.0" (совместимость со старыми боксами).
      • При 3.1 обфускация awg1.conf включает 9 транспортных директив
        из exit_params (HeaderProtectionKey и т.д. — полный JSON из
        бокса AWG1 уже содержит расширенный набор).
    """
    from .awg_protocol import (
        awg_is_31, awg_normalize_version, awg_protocol_label,
    )
    core = _core_module()
    info = core.info
    success = core.success
    warn = core.warn

    exit_protocol_version = awg_normalize_version(exit_protocol_version)

    # версионная валидация — версии протокола entry и exit обязаны
    # совпадать (3.1-директивы синхронны на обоих концах или отсутствуют
    # на обоих). Расхождение = гарантированно мёртвый handshake.
    _own_protocol = awgs_state_load().get("protocol_version", "2.0")
    if awg_normalize_version(_own_protocol) != exit_protocol_version:
        warn(f"Версии протокола не совпадают: этот сервер — "
             f"{awg_protocol_label(_own_protocol)}, AWG1 — "
             f"{awg_protocol_label(exit_protocol_version)}.")
        warn("Обфускация awg1 обязана совпадать с exit — переустановите "
             "standalone AWG на этом сервере с той же версией протокола "
             "(меню установки → выбор версии).")
        return False

    # валидация подсети и self-loop (E2E: у юзера exit_subnet
    # мог совпасть с 10.66.66.0/24 entry — маршрутная каша)
    _own_state = awgs_state_load()
    _own_subnet = _own_state.get("subnet", "")
    if _own_subnet and _own_subnet == exit_subnet:
        warn(f"Подсеть AWG1 ({exit_subnet}) совпадает с подсетью awg0 на "
             f"этом сервере ({_own_subnet}) — маршруты конфликтуют!")
        warn("Установите standalone AWG на AWG1 с ДРУГОЙ подсетью "
             "(например 172.16.61.0/24) и повторите.")
        return False
    try:
        _own_ip = core.get_server_ip("4")
    except Exception:
        _own_ip = ""
    if _own_ip and _own_ip == exit_host:
        warn("exit_host указывает на этот же сервер (self-loop) — каскад "
             "не имеет смысла")
        return False

    if not exit_peer_privkey:
        # Генерируем клиентский ключ для подключения к AWG1
        info("Генерация клиентского ключа для туннеля к AWG1...")
        exit_peer_privkey, exit_peer_pubkey = awgs_generate_keys()
        if not exit_peer_privkey:
            warn("Не удалось сгенерировать ключ туннеля")
            return False
    else:
        # Считаем pubkey из переданного privkey (fallback awg → wg)
        awg_path = core._run(["which", "awg"], capture=True, check=False).stdout.strip()
        wg_path = core._run(["which", "wg"], capture=True, check=False).stdout.strip()
        bin_for_pubkey = awg_path or wg_path
        if not bin_for_pubkey:
            warn("Ни awg, ни wg не найдены — не могу вычислить pubkey")
            return False
        r = core._run(["bash", "-c", f"echo '{exit_peer_privkey}' | {bin_for_pubkey} pubkey"],
                      capture=True, check=False)
        exit_peer_pubkey = r.stdout.strip() if r.returncode == 0 else ""

    # Сохраняем в state
    awgs_state_set_cascade_role(
        "entry",
        cascade_peer_host=exit_host,
        cascade_peer_port=exit_port,
        cascade_peer_pubkey=exit_pubkey,
        cascade_peer_privkey=exit_peer_privkey,
        cascade_subnet=exit_subnet,
    )

    # IPv6-зеркало каскада — если v6 включён в standalone state
    # ЭТОЙ entry (allow_ipv6_tunnel), awg1 получает v6-адрес + ::/0,
    # весь клиентский v6 уходит через awg1 на exit (NAT66 на exit → GUA).
    from .awg_net_common import awg_v6_ula_from_subnet
    _own_v6 = bool(awgs_state_load().get("allow_ipv6_tunnel"))
    _cascade_v6 = awg_v6_ula_from_subnet(exit_subnet) if _own_v6 else ""

    # 1. Создаём конфиг awg1 (туннель к AWG1)
    info("Создание конфига awg1 (туннель к AWG1)...")
    if exit_params:
        info(f"Обфускация: используются параметры AWG1 (синхронизация, "
             f"{awg_protocol_label(exit_protocol_version)})")
    else:
        warn("Параметры обфускации AWG1 не переданы — используются "
             "параметры ЭТОГО сервера. Если пресет AWG1 отличается, "
             "handshake не сойдётся!")
    awg1_conf = _awgs_cascade_build_awg1_conf(
        exit_host, exit_port, exit_pubkey,
        exit_peer_privkey, exit_peer_psk, exit_subnet,
        exit_peer_ip=exit_peer_ip,
        exit_params=exit_params,
        exit_protocol_version=exit_protocol_version,
        allow_ipv6=bool(_cascade_v6),
    )
    awg1_path = AWGS_AWG1_CONF
    awg1_path.parent.mkdir(parents=True, exist_ok=True)
    awg1_path.write_text(awg1_conf)
    awg1_path.chmod(0o600)

    # 2. Запускаем awg1 (отдельный сервис awg-quick@awg1)
    # RESTART, а не start — при повторной настройке каскада юнит
    # уже активен и start = no-op: интерфейс продолжал жить со СТАРЫМ
    # конфигом (E2E: перезаписали awg1.conf с правильной обфускацией, но
    # handshake так и не появился — параметры не перечитались).
    info("Запуск awg-quick@awg1 (restart для перечитывания конфига)...")
    core._run(["systemctl", "enable", "awg-quick@awg1"], check=False, quiet=True)
    r = core._run(["systemctl", "restart", "awg-quick@awg1"],
                  capture=True, check=False)
    if r.returncode != 0:
        warn(f"awg1 не запустился: {r.stderr}")
        return False

    # 3. Загружаем ru.zone в ipset
    info("Загрузка ru.zone в ipset...")
    awgs_cascade_download_ru_zone()
    awgs_cascade_load_ipset()
    # ГАРД пустого ipset (инцидент сообщества 19.11: «разделение
    # трафика не работает, как будто 7-й пункт всегда включен»).
    # Два зеркальных сценария — прежний комментарий описывал только
    # первый и вводил в заблуждение:
    #   • set ОТСУТСТВУЕТ → '-m set'-правила не добавляются → весь
    #     клиентский трафик НАПРЯМУЮ с entry (каскад молча не
    #     каскадирует; E2E: у юзера именно так и было);
    #   • set СУЩЕСТВУЕТ, но ПУСТ → '! --match-set' по пустому
    #     множеству матчит ВСЁ → весь клиентский трафик ЧЕРЕЗ EXIT,
    #     RU-IP нигде не светится — неотличимо от включённого пункта 7.
    # Лечим оба: seed (ru.zone → fallback-снимок) + set существует.
    _entries = awgs_cascade_ipset_seed_if_empty()
    if _entries == 0:
        warn(f"ipset {AWGS_IPSET_NAME} ПУСТ — RU-сплит работать НЕ БУДЕТ:")
        warn("  весь клиентский трафик пойдёт через exit (RU-сайты увидят")
        warn("  exit-IP, Ozon/2ip поднимут флаг «включён VPN») — это")
        warn("  выглядит как включённый пункт 7, хотя он выключен.")
        warn("  Лечение: меню каскада → пункт 3 (обновить ru.zone) или")
        warn("  положите файл /root/ru.zone и повторите пункт 3.")
    else:
        info(f"ipset {AWGS_IPSET_NAME}: {_entries} сетей")

    # 4. Применяем iptables-маршрутизацию
    info("Применение iptables-маршрутизации...")
    _awgs_cascade_apply_iptables(exit_subnet, subnet_v6=_cascade_v6)

    # 5. Создаём awg-routing.sh (для пересоздания правил при ребуте)
    info("Создание awg-routing.sh + systemd-юнита...")
    _awgs_cascade_create_routing_script(exit_subnet, subnet_v6=_cascade_v6)
    _awgs_cascade_create_systemd_unit()

    # 6. Cron для обновления ru.zone
    info("Создание cron для обновления ru.zone...")
    _awgs_cascade_setup_cron()

    # 7. Запуск routing-юнита (restart — при повторной настройке
    # юнит уже активен, start = no-op, скрипт не перезапускался)
    core._run(["systemctl", "daemon-reload"], check=False, quiet=True)
    core._run(["systemctl", "enable", "awg-cascade-routing"],
              check=False, quiet=True)
    r = core._run(["systemctl", "restart", "awg-cascade-routing"],
                  capture=True, check=False)
    if r.returncode != 0:
        warn(f"awg-cascade-routing не запустился: {r.stderr}")

    # 8. регистрируем exit в мульти-exit списке каскада
    #    (переключение/авто-failover). Дедуп — по имени и endpoint:port.
    _name = _awgs_cascade_slug_name(exit_name or exit_host)
    _exits = [e for e in awgs_state_load().get(AWGS_CASCADE_EXITS_KEY) or []
              if e.get("name") != _name
              and not (str(e.get("endpoint")) == exit_host
                       and int(e.get("port") or 0) == exit_port)]
    _exits.append({
        "name": _name,
        "endpoint": exit_host,
        "port": exit_port,
        "server_pubkey": exit_pubkey,
        "peer_privkey": exit_peer_privkey,
        "peer_psk": exit_peer_psk or "",
        "peer_ip": exit_peer_ip or "",
        "subnet": exit_subnet,
        "protocol_version": exit_protocol_version,
        "params": exit_params or {},
        "mtu": awgs_state_load().get("mtu", 1280),
        "added_at": _now_iso(),
    })
    _st = awgs_state_load()
    _st[AWGS_CASCADE_EXITS_KEY] = _exits
    _st[AWGS_CASCADE_ACTIVE_KEY] = _name
    # FIX 16.11.2026: честный результат сохранения. При потерянном state
    # гард awgs_state_save отказывает (стаб не пишется) — раньше success
    # врал, а стаб {"cascade_exits":[...]} без installed/peers хоронил
    # потерю (живой каскад-2 10.11: добавление exit'а поверх потери создало
    # 535-байтный стаб с фиктивным 1.2.3.4 и скрыло пропажу на 6 дней).
    if not awgs_state_save(_st):
        warn("State НЕ сохранён (потерян? восстановление: AWG-меню → "
             "пункт 9) — exit НЕ зарегистрирован в списке каскада")
        return False

    success("Каскад AWG0 (вход) настроен")
    return True


def _awgs_cascade_build_awg1_conf(
    exit_host: str,
    exit_port: int,
    exit_pubkey: str,
    client_privkey: str,
    psk: str,
    exit_subnet: str,
    exit_peer_ip: str = "",
    exit_params: dict = None,
    exit_protocol_version: str = "",
    allow_ipv6: bool = False,
    exit_peer_ipv6: str = "",
) -> str:
    """Генерирует awg1.conf — клиентский туннель к AWG1.

    • exit_peer_ip — фактический IP пира cascade_entry на AWG1
        (раньше хардкод base.2 — при занятых IP на exit получали mismatch).
      • exit_params — параметры обфускации AWG1 (dict с ключами
        jc/jmin/jmax/s1-s4/h1-h4/i1-i5). Обфускация ОБЯЗАНА совпадать
        на обеих сторонах туннеля: раньше брались из state entry →
        случайные значения пресета не совпадали с exit → handshake
        никогда не сходился (E2E: 0 B received).
      • I1-I5 добавлены (правило непустые как есть, пустые
        комментируются) — раньше отсутствовали полностью, что ломало
        handshake с exit-серверами, использующими I1 (default preset).

    AWG 3.1: exit_protocol_version="3.1" → после I1-I5 добавляются
    9 транспортных директив (HeaderProtectionKey/ContentPaddingAddition/
    Rekey*/... — из exit_params, тот же расширенный JSON из бокса AWG1).
    Пусто/"2.0" — конфиг байт-в-байт как раньше.
    """
    from .awg_protocol import awg_is_31, awg_render_31_lines
    base = exit_subnet.split("/")[0].rsplit(".", 1)[0]
    # приоритет — явно переданный peer IP, fallback — base.2
    peer_addr = exit_peer_ip if exit_peer_ip else f"{base}.2"
    client_ip = f"{peer_addr}/32"

    # (IPv6): v6-зеркало адреса awg1 в каскадной ULA-подсети
    # (fd66:66:<okt3>::/64 от exit_subnet). Тот же host-id, что у v4 —
    # гарантия совпадения с AllowedIPs пира cascade_entry_* на exit.
    client_ipv6 = ""
    if allow_ipv6:
        from .awg_net_common import awg_v6_ula_from_subnet, awg_v6_host_from_v4
        cascade_v6 = awg_v6_ula_from_subnet(exit_subnet)
        client_ipv6 = exit_peer_ipv6 or awg_v6_host_from_v4(peer_addr, cascade_v6)

    # Параметры AWG 2.0: приоритет — exit_params (синхронизация с AWG1),
    # fallback — собственный state (legacy, НЕ гарантирует handshake)
    state = awgs_state_load()
    params = exit_params if exit_params else state.get("params", {})

    def _p(key, default):
        return params.get(key, default)

    lines = [
        "[Interface]",
        f"PrivateKey = {client_privkey}",
        f"Address = {client_ip}",
    ]
    if allow_ipv6 and client_ipv6:
        # v6-адрес awg1 (зеркало host-id) — нужен как source для
        # MASQUERADE v6 -o awg1 (NAT66 подставляет адрес интерфейса).
        lines.append(f"Address = {client_ipv6}/128")
    lines += [
        f"MTU = {state.get('mtu', 1280)}",
        # Table = off — КРИТИЧЕСКИ важно для каскада: awg-quick НЕ должен
        # автоматически создавать маршрут 0.0.0.0/0 dev awg1, иначе весь
        # трафик сервера (включая SSH-ответы) уходит через туннель и
        # сессия обрывается. Маршрутизация управляется через iptables +
        # policy routing (table 2000, fwmark) в _awgs_cascade_apply_iptables.
        "Table = off",
        # Параметры обфускации — ДОЛЖНЫ совпадать с сервером AWG1
        # (берём из exit_params)
        f"Jc = {_p('jc', 4)}",
        f"Jmin = {_p('jmin', 40)}",
        f"Jmax = {_p('jmax', 70)}",
        f"S1 = {_p('s1', 0)}",
        f"S2 = {_p('s2', 0)}",
        f"S3 = {_p('s3', 0)}",
        f"S4 = {_p('s4', 0)}",
        f"H1 = {_p('h1', 1)}",
        f"H2 = {_p('h2', 2)}",
        f"H3 = {_p('h3', 3)}",
        f"H4 = {_p('h4', 4)}",
    ]
    # I1-I5 — по единому правилу (непустые как есть, пустые #)
    for key in ("i1", "i2", "i3", "i4", "i5"):
        val = _p(key, "")
        if val:
            lines.append(f"{key.upper()} = {val}")
        else:
            lines.append(f"# {key.upper()} = ")
    # AWG 3.1: 9 транспортных директив из exit_params (тот же
    # расширенный JSON обфускации из бокса AWG1). Правило —
    # непустые «Key = value», пустые «# Key = ».
    if awg_is_31(exit_protocol_version):
        lines.append(awg_render_31_lines(params))
    # при включённом v6 — ::/0 в AllowedIPs (cryptokey routing
    # пускает v6-пакеты в туннель; сами маршруты — через ip -6 rule)
    allowed_ips = "0.0.0.0/0, ::/0" if (allow_ipv6 and client_ipv6) else "0.0.0.0/0"
    lines += [
        "",
        "[Peer]",
        f"PublicKey = {exit_pubkey}",
        f"Endpoint = {exit_host}:{exit_port}",
        f"AllowedIPs = {allowed_ips}",   # весь трафик (маршрутизация через iptables)
        "PersistentKeepalive = 25",
    ]
    if psk:
        lines.append(f"PresharedKey = {psk}")
    return "\n".join(lines) + "\n"


def _awgs_cascade_b4_split_excl() -> str:
    """доп. матч '-m set ! --match-set awg_b4_direct dst' для
    каскадного mark-правила, когда активен B4-сплит (awg_b4_split).
    Пустая строка — сплит выключен/модуля нет (blanket-форма правила)."""
    try:
        from . import awg_b4_split
        return awg_b4_split.mark_rule_exclusion()
    except Exception:
        return ""


def awgs_cascade_exit_all(state: Optional[dict] = None) -> bool:
    """Режим «весь трафик через exit»: RU-сети ТОЖЕ каскадом на exit.

    state['cascade_exit_all'] (bool, default False = прежний RU-split).
    Запрос владельца 14.11: «сейчас каскад настроен так, что ру-трафик
    идет напрямую с ру-ноды, а зарубежный - через exit ноду. надо так,
    чтобы все шло через exit». В exit-all mark-правило теряет RU-
    исключение (blanket-форма, зеркало v6-ветки, которая и так вся
    идёт через exit), RU-FORWARD-ACCEPT не ставится. ipset awg_ru_networks
    и cron ru.zone НЕ трогаем — переключение обратно мгновенное.
    B4-сплит остаётся отдельным исключением (его direct-плечо —
    самостоятельный переключатель, осознанная семантика «exit-all не
    ломает b4-сплит»: домены сплита идут через b4 даже в exit-all).
    """
    if state is None:
        try:
            state = awgs_state_load()
        except Exception:
            state = {}
    return bool((state or {}).get("cascade_exit_all"))


def _awgs_cascade_ru_excl(state: Optional[dict] = None) -> str:
    """RU-исключение каскадного mark-правила (строка с ведущим пробелом).

    Обычный режим: ' -m set ! --match-set awg_ru_networks dst' — RU-сети
    не маркируются → main → напрямую с entry. Режим exit-all: '' — весь
    клиентский v4 маркируется → table 2000 → awg1 → exit (RU тоже).
    Единая точка формы для apply_iptables, routing-скрипта и LB-хука."""
    if awgs_cascade_exit_all(state):
        return ""
    return f" -m set ! --match-set {AWGS_IPSET_NAME} dst"


def _awgs_cascade_apply_iptables(exit_subnet: str, subnet_v6: str = "") -> bool:
    """Применяет iptables-правила для каскада.

    ГЛАВНЫЙ ФИКС: MARK переносится из mangle FORWARD в mangle
    PREROUTING. Раньше (-A FORWARD ... -j MARK) метка ставилась ПОСЛЕ
    route decision: транзитный пакет клиента уже был маршрутизирован по
    main-таблице (oif=ens3), не попадал под FORWARD -i awg0 -o awg1 и
    дропался policy DROP — Е2Е 2026-10-03: счётчик MARK 236 пакетов при
    FORWARD awg0→awg1 = 0. fwmark-policy-routing работает для транзита
    ТОЛЬКО из PREROUTING (метка должна стоять ДО route decision).
    Метка в OUTPUT (первоначальный вариант) маркировала серверный
    трафик вместо клиентского (SSH-lockout, см. фикс 33970c2).

    Основная идея:
    1. Трафик клиентов awg0 к RU-сетям → напрямую через host (без mark)
    2. Весь остальной клиентский → mark 0x2000 (PREROUTING!) → table 2000 → awg1

    (exit-all, 14.11): режим state['cascade_exit_all'] снимает RU-исключение —
    весь клиентский v4 маркируется и уходит через awg1 (RU-сети тоже);
    blanket-форма mark-правила (зеркало v6-ветки ниже), RU-FORWARD-ACCEPT
    не ставится. B4-сплит-исключение работает в обоих режимах.

    (IPv6): при непустом subnet_v6 — v6-зеркало каскада:
    ВЕСЬ клиентский v6 (без RU-ipset — v6-ру-сетей в ru.zone нет, а
    весь v6 из РФ под TSPU-риском) → mark 0x2000 → ip -6 rule → table 2000
    → awg1 → exit, где NAT66 (MASQUERADE v6) выпускает в GUA exit-ноды.
    На entry MASQUERADE v6 -o awg1 переписывает src на v6-адрес awg1
    (fd66:66:<okt3>::X) — зеркало v4-дизайна каскада.
    """
    # ГАРД «missing set» (инцидент 19.11): set обязан существовать ДО
    # установки '-m set'-правил — без него mark-правило не добавится
    # вообще, весь клиентский трафик уйдёт напрямую с entry (каскад
    # молча не каскадирует; сценарий, обратный пустому ipset). До ветки
    # LB: диспетчер awg_lb матчит по тому же awg_ru_networks.
    _awgs_cascade_ensure_ipset()

    # LB-режим: каскадный MARK-путь не ставим — трафик идёт через
    # диспетчер awg_lb (awg_cascade_lb.lb_dispatcher_install)
    try:
        from . import awg_cascade_lb as _lbm
        if _lbm.lb_is_on():
            # EXTRA_FOREIGN_NETS (порт v6.6.0): в LB решает диспетчер,
            # каскадное mark-правило extra_foreign снимаем + set убираем
            # (иначе правилом гнало бы трафик в table 2000 мимо слотов LB)
            awgs_cascade_extra_foreign_drain()
            _lbc = _core_module()
            _lbc._run(["ipset", "destroy", AWGS_EXTRA_FOREIGN_SET],
                      check=False, quiet=True)
            return _lbm.lb_dispatcher_install()
    except Exception:
        pass
    core = _core_module()

    # EXTRA_FOREIGN_NETS (порт bivlked v6.6.0): наполняет ipset из state
    # и ставит mark-правило -I ПЕРВЫМ в PREROUTING (выше прямого плеча:
    # адрес в ru.zone ∩ extra_foreign — побеждает extra_foreign; при
    # пересечении с awg_b4_direct — тоже extra_foreign, осознанно).
    # Пустой список — дрен правила + set уничтожен (чистое «фичи нет»).
    # «OK С ОГОВОРКОЙ»: негодные записи state не попадают в set — они
    # пойдут по общему списку (зеркало семантики апстрима).
    _ef_ok, _ef_bad = awgs_cascade_extra_foreign_apply()
    if not _ef_ok:
        core.log_to_file(
            "WARN", "extra_foreign: применить список не удалось "
                    "(ipset/mark — см. команды выше)")
    if _ef_bad:
        core.log_to_file(
            "WARN",
            f"extra_foreign: {_ef_bad} записей из state не прошли "
            f"валидацию (IPv4-CIDR, префикс 8..32) — эти адреса идут по "
            f"общему списку (OK С ОГОВОРКОЙ)")

    # B4-сплит — mark-правило получает исключение direct-плеча
    # (dst ∈ awg_b4_direct НЕ маркируется → main → WAN → b4 → RU-IP)
    _b4x = _awgs_cascade_b4_split_excl()
    # exit-all — RU-исключение снимается (весь клиентский v4 → awg1)
    _exit_all = awgs_cascade_exit_all()
    _rux = _awgs_cascade_ru_excl()

    rules = [
        # PREROUTING — ДО route decision (иначе транзит не
        # попадает в table 2000; см. докстринг). -i awg0 — только
        # клиентский трафик, серверный (ens3 in) не трогаем.
        # _rux: ' -m set ! --match-set awg_ru_networks dst' обычно,
        # '' в режиме exit-all (blanket — RU тоже через awg1).
        f"iptables -t mangle -A PREROUTING -i awg0{_rux}{_b4x} -j MARK --set-mark {AWGS_CASCADE_FWMARK}",

        # NAT для выхода через awg1
        f"iptables -t nat -A POSTROUTING -o awg1 -j MASQUERADE",

        # Разрешаем forward
        "iptables -A FORWARD -i awg0 -o awg1 -j ACCEPT",
        "iptables -A FORWARD -i awg1 -o awg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",

        # Для RU-сетей — forward напрямую через host-интерфейс
        # (НЕ в режиме exit-all: немаркированного RU-плеча больше нет)
    ]
    if not _exit_all:
        rules.append(
            f"iptables -A FORWARD -i awg0 -m set --match-set {AWGS_IPSET_NAME} dst -j ACCEPT")

    rules += [
        # TCPMSS clamp — двойное туннелирование (awg0 MTU 1280 внутри
        # awg1 MTU 1280 + оверхед обфускации снаружи). значение поднято
        # с 1140 до 1240/1220 (точное попадание в MTU 1280: 1240+40=1280 v4,
        # 1220+60=1280 v6 — клиентские конфиги ставят MTU=1280 и MSS и так
        # равен этим значениям; кламп остаётся страховкой для клиентов с
        # MTU 1500. E2E 2026-10-05: 1220/1240 — YouTube 200 OK + 2.8MB/s).
        "iptables -t mangle -A FORWARD -i awg0 -o awg1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240",
        "iptables -t mangle -A FORWARD -i awg1 -o awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240",
    ]

    # подчистить дубли от старых прогонов (голые -A до идемпотентного
    # фикса + MARK из FORWARD от бажных версий) перед применением
    # + cleanup легаси-марки 0x2000 (без b4-exempt
    # бита; если её не убрать, обе MARK-правила конкурируют и последняя
    # затирает fwmark — каскадный трафик теряет b4-exempt)
    # + обе формы mark-правила (с b4-сплит-исключением и без)
    core._run(["bash", "-c",
               f"while iptables -t mangle -D FORWARD -i awg0 -m set ! --match-set {AWGS_IPSET_NAME} dst -j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done; "
               f"while iptables -t mangle -D PREROUTING -i awg0 -m set ! --match-set {AWGS_IPSET_NAME} dst -j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done; "
               f"while iptables -t mangle -D PREROUTING -i awg0 -m set ! --match-set {AWGS_IPSET_NAME} dst -m set ! --match-set awg_b4_direct dst -j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done; "
               f"while iptables -t mangle -D PREROUTING -i awg0 -m set ! --match-set {AWGS_IPSET_NAME} dst -j MARK --set-mark {AWGS_CASCADE_FWMARK_LEGACY} 2>/dev/null; do :; done; "
               f"while iptables -t mangle -D FORWARD -i awg0 -m set ! --match-set {AWGS_IPSET_NAME} dst -j MARK --set-mark {AWGS_CASCADE_FWMARK_LEGACY} 2>/dev/null; do :; done; "
               # exit-all-формы (blanket, ±b4) — чистим всегда: переключение
               # режима не должно оставлять конкурирующую марку (последний
               # MARK в цепочке затирает fwmark — тот же класс урока, что и
               # легаси-марка выше)
               f"while iptables -t mangle -D PREROUTING -i awg0 -j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done; "
               f"while iptables -t mangle -D PREROUTING -i awg0{_b4x} -j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done; "
               f"while iptables -t nat -D POSTROUTING -o awg1 -j MASQUERADE 2>/dev/null; do :; done; "
               f"while iptables -D FORWARD -i awg0 -o awg1 -j ACCEPT 2>/dev/null; do :; done; "
               f"while iptables -D FORWARD -i awg1 -o awg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; do :; done; "
               f"while iptables -D FORWARD -i awg0 -m set --match-set {AWGS_IPSET_NAME} dst -j ACCEPT 2>/dev/null; do :; done"],
              check=False, quiet=True)

    # Применяем правила — ИДЕМПОТЕНТНО (-C || -A)
    for rule in rules:
        check = rule.replace(" -A ", " -C ", 1)
        r = core._run(["bash", "-c", f"{check} 2>/dev/null || {rule}"],
                      capture=True, check=False, quiet=True)
        if r.returncode != 0:
            core.log_to_file("WARN", f"iptables rule failed: {rule}: {r.stderr}")

    if _exit_all:
        core.log_to_file("INFO",
                         "cascade: exit-all — весь клиентский v4 через exit "
                         "(RU-сети тоже, blanket mark-форма)")
    else:
        # ГАРД пустого ipset (инцидент 19.11): пустое множество в
        # '! --match-set' матчит ВСЁ — RU-сплит ведёт себя как
        # включённый пункт 7. Сеем (ru.zone → fallback-снимок) и
        # громко логируем; при наполнении set'а та же форма правила
        # оживает БЕЗ переустановки правил (самолечение).
        if awgs_cascade_ipset_entries() == 0:
            awgs_cascade_ipset_seed_if_empty()

    # Policy routing: marked-трафик → через awg1
    # КРИТИЧЕСКИЙ фикс — `ip route add default via {gw} dev awg1
    # table 2000` молча падал с "Nexthop has invalid gateway" при
    # Address=base.2/32 + Table=off (gateway НЕ on-link). Таблица 2000
    # оставалась ПУСТОЙ → fwmark-трафик падал в main → весь не-RU
    # клиентский трафик выходил НАПРЯМУЮ с entry-сервера, каскад молча
    # не каскадировал (подтверждено E2E 2026-10-03 на живой установке
    # юзера: table 2000 пустая при активном fwmark-правиле).
    # Фикс: сначала on-link маршрут подсети exit, затем default.
    # `replace` вместо `add` — идемпотентность при повторном запуске.
    exit_base = exit_subnet.split("/")[0].rsplit(".", 1)[0]
    exit_gw = f"{exit_base}.1"
    core._run(["ip", "route", "replace", f"{exit_base}.0/24", "dev", "awg1",
               "table", "2000"], check=False, quiet=True)
    core._run(["ip", "route", "replace", "default", "via", exit_gw, "dev", "awg1",
               "table", "2000"], check=False, quiet=True)
    # Проверяем что default-маршрут реально встал (иначе — громкий warn)
    r = core._run(["ip", "route", "show", "table", "2000"], capture=True, check=False)
    if "default" not in (r.stdout or ""):
        core.log_to_file("ERROR", "cascade: table 2000 has no default route!")
        core.warn("Маршрут default в table 2000 НЕ установлен — не-RU "
                  "трафик будет уходить напрямую! Проверьте awg1.")

    # Правило policy routing по fwmark — ИДЕМПОТЕНТНО (ядро НЕ
    # отклоняет дубли «fwmark→table» — оно добавляет их с разными
    # автоприоритетами; E2E: после setup+boot-скрипта висело 2 правила).
    # Сначала удаляем все существующие fwmark-правила (включая легаси
    # 0x2000 — легаси), затем добавляем одно.
    core._run(["bash", "-c",
               f"while ip rule del fwmark {AWGS_CASCADE_FWMARK} lookup 2000 2>/dev/null; do :; done; "
               f"while ip rule del fwmark {AWGS_CASCADE_FWMARK_LEGACY} lookup 2000 2>/dev/null; do :; done; "
               f"ip rule add fwmark {AWGS_CASCADE_FWMARK} lookup 2000"],
              check=False, quiet=True)

    # b4-exempt — ранний nft-коннтрек-марк для awg0/awg1.
    # DPI-bypass b4 на entry-нодах проверяет ct mark (prerouting) и
    # meta mark (b4_chain) на бит 0x8000 — помеченные флоу пропускаются
    # мимо nfqueue-перехвата. Идемпотентно; на системах без nft/b4 — no-op.
    # при активном B4-сплите форму таблицы управляет модуль
    # awg_b4_split (условный exempt: awg0+@awg_b4direct → return, т.е.
    # b4 ОБРАБАТЫВАЕТ direct-плечо; + output-защита AGH-ответов) —
    # минутный тик таймера сплита её же и поддерживает (self-heal).
    if _b4x:
        try:
            from . import awg_b4_split
            awg_b4_split.nft_apply_split()
        except Exception:
            pass
    else:
        core._run(["bash", "-c",
                   f"nft add table inet awg_b4exempt 2>/dev/null; "
                   f"nft add chain inet awg_b4exempt prerouting '{{ type filter hook prerouting priority mangle - 10; policy accept; }}' 2>/dev/null; "
                   f"nft list table inet awg_b4exempt 2>/dev/null | grep -q 'iifname \"awg0\"' || "
                   f"nft add rule inet awg_b4exempt prerouting iifname 'awg0' meta mark set meta mark or {AWGS_B4_EXEMPT_BIT} ct mark set ct mark or {AWGS_B4_EXEMPT_BIT}; "
                   f"nft list table inet awg_b4exempt 2>/dev/null | grep -q 'iifname \"awg1\"' || "
                   f"nft add rule inet awg_b4exempt prerouting iifname 'awg1' meta mark set meta mark or {AWGS_B4_EXEMPT_BIT} ct mark set ct mark or {AWGS_B4_EXEMPT_BIT}; true"],
                  check=False, quiet=True)

    # IPv6-зеркало каскада — весь клиентский v6 через exit
    if subnet_v6:
        from .awg_net_common import apply_ipv6_forward
        apply_ipv6_forward(core)
        rules6 = [
            # Весь v6 из awg0 → mark 0x2000 (PREROUTING, до route decision —
            # тот же фикс, но для v6; RU-ipset для v6 не применяется:
            # в ru.zone v6-сетей нет, весь v6 из РФ под TSPU-риском → через exit)
            f"ip6tables -t mangle -A PREROUTING -i awg0 -j MARK --set-mark {AWGS_CASCADE_FWMARK}",
            # NAT66 на выходе в awg1: src → v6-адрес awg1 (зеркало v4-MASQUERADE)
            "ip6tables -t nat -A POSTROUTING -o awg1 -j MASQUERADE",
            # FORWARD: клиенты → awg1 и обратно
            "ip6tables -A FORWARD -i awg0 -o awg1 -j ACCEPT",
            "ip6tables -A FORWARD -i awg1 -o awg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            # TCPMSS clamp (1220 = точное попадание в awg1 MTU 1280
            # для v6: 1220+60=1280; см. комментарий в v4-блоке)
            "ip6tables -t mangle -A FORWARD -i awg0 -o awg1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220",
            "ip6tables -t mangle -A FORWARD -i awg1 -o awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220",
        ]
        for rule in rules6:
            check = rule.replace(" -A ", " -C ", 1)
            r = core._run(["bash", "-c", f"{check} 2>/dev/null || {rule}"],
                          capture=True, check=False, quiet=True)
            if r.returncode != 0:
                core.log_to_file("WARN", f"ip6tables rule failed: {rule}: {r.stderr}")
        # v6 policy routing: fwmark → table 2000 → awg1 (default без via —
        # WG p2p onlink; v6-адрес подсети exit на awg1 не нужен для транзита)
        core._run(["ip", "-6", "route", "replace", "default", "dev", "awg1",
                   "table", "2000"], check=False, quiet=True)
        core._run(["bash", "-c",
                   f"while ip -6 rule del fwmark {AWGS_CASCADE_FWMARK} lookup 2000 2>/dev/null; do :; done; "
                   f"while ip -6 rule del fwmark {AWGS_CASCADE_FWMARK_LEGACY} lookup 2000 2>/dev/null; do :; done; "
                   f"ip -6 rule add fwmark {AWGS_CASCADE_FWMARK} lookup 2000"],
                  check=False, quiet=True)
        # Контроль: default v6-маршрут в table 2000 реально встал
        r = core._run(["ip", "-6", "route", "show", "table", "2000"],
                      capture=True, check=False)
        if "default" not in (r.stdout or ""):
            core.log_to_file("ERROR", "cascade: table 2000 has no IPv6 default route!")
            core.warn("IPv6 default в table 2000 НЕ установлен — клиентский v6 "
                      "не уйдёт через awg1! Проверьте awg1 (Address v6).")

    return True


def _awgs_cascade_create_routing_script(exit_subnet: str,
                                        subnet_v6: str = "") -> None:
    """Создаёт awg-routing.sh для пересоздания правил при ребуте.

    Скрипт приводит правила В ТОЧНОСТИ к live-набору из
    _awgs_cascade_apply_iptables. Раньше скрипт маркировал OUTPUT
    (серверный трафик!) вместо FORWARD -i awg0 (клиентский) и ставил
    conntrack-ACCEPT в OUTPUT — после ребута разметка молча меняла
    область действия (подтверждено E2E 2026-10-03: на живой установке
    юзера в mangle висело OUTPUT-правило от бут-скрипта вместо
    FORWARD-правила инсталлера). Также добавлены идемпотентность
    (-C || -A) и on-link маршрут для table 2000 (см. apply_iptables).
    """
    AWGS_CASCADE_DIR.mkdir(parents=True, exist_ok=True)
    # fallback-снимок — рядом со скриптом (детерминированный путь для
    # гарда 1.5 ниже); живые серверы получают его при каждой
    # перегенерации скрипта (setup/toggle/смена exit)
    awgs_cascade_install_fallback_snapshot()
    exit_base = exit_subnet.split("/")[0].rsplit(".", 1)[0]
    exit_gw = f"{exit_base}.1"

    # 1.5 ГАРД пустого ipset (инцидент сообщества 19.11: «разделение
    # трафика не работает, как будто 7-й пункт всегда включен»):
    # '-m set ! --match-set' по ПУСТОМУ множеству матчит ВСЁ → весь
    # клиентский трафик через exit. Сеем fallback-снимок; не помогло —
    # громкий warning в журнал (молчать нельзя: со стороны это
    # неотличимо от включённого exit-all).
    _IPSET_GUARD = f"""# 1.5 ГАРД пустого ipset: пустое множество в '! --match-set'
# матчит ВСЁ → весь клиентский трафик через exit (инцидент 19.11).
# Сеем fallback-снимок; не помогло — warning в журнал.
_n=$(ipset list {AWGS_IPSET_NAME} 2>/dev/null | sed -n 's/^Number of entries: //p')
[ -z "$_n" ] && _n=0
if [ "$_n" -eq 0 ] && [ -s "{AWGS_RU_ZONE_FALLBACK_FILE}" ]; then
    grep -vE '^#|^$|;' "{AWGS_RU_ZONE_FALLBACK_FILE}" | sed "s/^/add {AWGS_IPSET_NAME} /" | ipset restore -exist 2>/dev/null || true
    _n=$(ipset list {AWGS_IPSET_NAME} 2>/dev/null | sed -n 's/^Number of entries: //p')
    [ -z "$_n" ] && _n=0
fi
if [ "$_n" -eq 0 ]; then
    echo "awg-cascade: WARNING: ipset {AWGS_IPSET_NAME} пуст — RU-сплит не работает:" >&2
    echo "awg-cascade: весь клиентский трафик идёт через exit (выглядит как включённый пункт 7)." >&2
    echo "awg-cascade: Лечение: меню каскада → пункт 3 (обновить ru.zone) или /root/ru.zone." >&2
    logger -p daemon.warning -t awg-cascade "ru-split degraded: ipset {AWGS_IPSET_NAME} empty — all client traffic via exit" 2>/dev/null || true
fi

"""

    # B4-сплит — форма mark-правила/nft-таблицы зависит от его
    # состояния (скрипт перегенерируется при вкл/выкл сплита и смене exit)
    _b4x = _awgs_cascade_b4_split_excl()
    _split_on = bool(_b4x)
    # exit-all — RU-исключение снимается (запрос владельца 14.11:
    # «все должно идти через exit»); форма зеркалит apply_iptables
    _exit_all = awgs_cascade_exit_all()
    _rux = _awgs_cascade_ru_excl()

    # «ДРУГИЕ формы» mark-правила для подчистки в boot-скрипте (ФИКС
    # 2026-10-05 + exit-all 14.11): актуальная форма ставится разделом
    # 2.1 выше; циклы ниже должны удалять все ОСТАЛЬНЫЕ комбинации
    # (RU±b4, blanket±b4 — режим exit-all и сплит вкл/выкл), а не
    # актуальную. Раньше цикл безусловно содержал b4-исключение — при
    # сплите ВКЛ он удалял ТО ЖЕ правило, что 2.1 только что добавил:
    # после каждого запуска скрипта (бут/рестарт routing/смена exit)
    # MARK-правило исчезало, весь клиентский трафик уходил без марки
    # → main → WAN напрямую, каскад молча обходился (E2E 2026-10-05:
    # live mangle PREROUTING без awg0-правила на 138/91/45 при живом
    # table-2000). Генерация: все 4 комбинации (ru_excl/blanket ×
    # b4x/'') минус актуальная (_rux+_b4x).
    # хардкод-форма b4-исключения (сплит мог быть выключен ПОСЛЕ того,
    # как iptables-persist сохранил сплит-форму — бут обязан её убирать;
    # при сплите ВКЛ дубль с _b4x безвреден)
    _B4X_HARD = " -m set ! --match-set awg_b4_direct dst"
    _other_forms_del = ""
    for _ru_form in (f" -m set ! --match-set {AWGS_IPSET_NAME} dst", ""):
        for _b4_form in (_b4x, _B4X_HARD, ""):
            _cur = f"{_ru_form}{_b4_form}"
            if _cur == f"{_rux}{_b4x}":
                continue  # актуальная форма — её ставит 2.1, не трогаем
            _other_forms_del += (
                f"while iptables -t mangle -D PREROUTING -i awg0{_cur} "
                f"-j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done\n")
    if not _other_forms_del:
        _other_forms_del = "true\n"

    # 2.4 RU-сети: forward-исключение (обычный режим) или его зачистка
    # (exit-all: немаркированного RU-плеча нет — ставить нечего, но
    # хвост от прежнего режима убрать: FORWARD policy может быть DROP,
    # мёртвое правило безвредно, но чистый набор — канон)
    if _exit_all:
        _RU_FORWARD_BLOCK = (
            "# exit-all: немаркированного RU-плеча нет — forward-исключение\n"
            "# не нужно; подчистка на случай переключения режима\n"
            f"while iptables -D FORWARD -i awg0 -m set --match-set {AWGS_IPSET_NAME} dst -j ACCEPT 2>/dev/null; do :; done")
    else:
        _RU_FORWARD_BLOCK = (
            f"iptables -C FORWARD -i awg0 -m set --match-set {AWGS_IPSET_NAME} dst -j ACCEPT 2>/dev/null || \\\n"
            f"    iptables -A FORWARD -i awg0 -m set --match-set {AWGS_IPSET_NAME} dst -j ACCEPT")

    if _split_on:
        _B4_SPLIT_IPSET_BLOCK = (
            "# B4-сплит — ipset direct-плеча (b4 дурит ТСПУ, RU-IP)\n"
            "ipset create awg_b4_direct hash:ip hashsize 1024 maxelem 65536 -exist\n"
            "ipset create awg_b4_direct_new hash:ip hashsize 1024 maxelem 65536 -exist\n"
            "if [ -f \"/etc/awg-cascade/awg_b4_direct.snapshot\" ]; then\n"
            "    grep -vE '^create|^swap|^flush' /etc/awg-cascade/awg_b4_direct.snapshot | ipset restore -exist 2>/dev/null || true\n"
            "fi\n"
        )
        _B4_SPLIT_RULE_NOTE = (
            "B4-сплит ВКЛЮЧЁН — dst ∈ awg_b4_direct НЕ маркируется "
            "(main → WAN → b4 → RU-IP), остальное → каскад")
        _B4_SPLIT_NFT_BLOCK = (
            "# сплит-форма awg_b4exempt — ПОРЯДОК КРИТИЧЕН:\n"
            "# @awg_b4direct-return ДО blanket-awg0 (b4 обрабатывает direct-плечо)\n"
            f"nft add set inet awg_b4exempt awg_b4direct '{{ type ipv4_addr; }}' 2>/dev/null\n"
            f"nft add chain inet awg_b4exempt output '{{ type filter hook output priority mangle - 10; policy accept; }}' 2>/dev/null\n"
            f"nft list table inet awg_b4exempt 2>/dev/null | grep -q 'daddr @awg_b4direct' || {{\n"
            f"    nft add rule inet awg_b4exempt prerouting iifname 'awg1' meta mark set meta mark or {AWGS_B4_EXEMPT_BIT:#x} ct mark set ct mark or {AWGS_B4_EXEMPT_BIT:#x}\n"
            f"    nft add rule inet awg_b4exempt prerouting iifname 'awg0' ip daddr @awg_b4direct return\n"
            f"    nft add rule inet awg_b4exempt prerouting iifname 'awg0' meta mark set meta mark or {AWGS_B4_EXEMPT_BIT:#x} ct mark set ct mark or {AWGS_B4_EXEMPT_BIT:#x}\n"
            f"}}\n"
            f"nft list chain inet awg_b4exempt output 2>/dev/null | grep -q 'sport 53' || {{\n"
            f"    nft add rule inet awg_b4exempt output oifname 'awg0' udp sport 53 meta mark set meta mark or {AWGS_B4_EXEMPT_BIT:#x}\n"
            f"    nft add rule inet awg_b4exempt output oifname 'awg0' tcp sport 53 meta mark set meta mark or {AWGS_B4_EXEMPT_BIT:#x}\n"
            f"}}\n"
        )
    else:
        _B4_SPLIT_IPSET_BLOCK = ""
        _B4_SPLIT_RULE_NOTE = (
            "B4-сплит выключен — вся не-RU destination → каскад")
        _B4_SPLIT_NFT_BLOCK = ""

    # LB-режим: вся маршрутизация — lb-блоком (диспетчер awg_lb +
    # пер-слот); голова ipset общая, разделы 2-4 обычной формы не нужны
    try:
        from . import awg_cascade_lb as _lbm
        if _lbm.lb_is_on():
            from . import awg_b4_split as _b4s
            # EXTRA_FOREIGN в LB не применяется (решает диспетчер):
            # в boot-скрипте — только дрен правила, вдруг осталось от
            # однотуннельной эпохи
            _EF_LB_GUARD = (
                "# EXTRA_FOREIGN_NETS: LB-режим — каскадное правило снято\n"
                f"while iptables -t mangle -D PREROUTING -i awg0 "
                f"-m set --match-set {AWGS_EXTRA_FOREIGN_SET} dst "
                f"-j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done\n")
            head = f"""#!/bin/bash
# AWG Cascade routing (LB-ФОРМА — балансировка) — пересоздаёт правила при старте
# Автоматически сгенерировано chimera/modules/awg_cascade.py
# Идемпотентно: безопасен при многократном запуске.

# 1. ipset из ru.zone (один pipe — построчный add грузил минуты)
ipset create {AWGS_IPSET_NAME} hash:net family inet hashsize 4096 maxelem 65536 -exist
if [ -f "{AWGS_RU_ZONE_FILE}" ]; then
    grep -vE '^#|^$|;' "{AWGS_RU_ZONE_FILE}" | sed "s/^/add {AWGS_IPSET_NAME} /" | ipset restore -exist 2>/dev/null || true
fi
{_EF_LB_GUARD}{_B4_SPLIT_IPSET_BLOCK}{_IPSET_GUARD}"""
            script = (head + _b4s.routing_nft_block()
                      + _lbm.lb_routing_script_text()
                      + '\necho "AWG Cascade routing (LB) started"\n')
            AWGS_ROUTING_SCRIPT.write_text(script)
            AWGS_ROUTING_SCRIPT.chmod(0o755)
            return
    except Exception:
        pass

    # EXTRA_FOREIGN_NETS-блок boot-скрипта (порт v6.6.0): список
    # вшивается литералом в момент генерации (скрипт самодостаточен,
    # state на раннем буте не читает — как EXTRA_*_NETS у апстрима).
    # Изменение списка через меню → перегенерация скрипта (reapply).
    _ef_entries = awgs_cascade_extra_foreign_load()
    _ef_valid = [n for n in (awgs_cascade_extra_foreign_parse(e)
                             for e in _ef_entries) if n]
    if _ef_valid:
        _ef_adds = "\n".join(
            f"ipset add {AWGS_EXTRA_FOREIGN_SET} {n} -exist"
            for n in _ef_valid)
        _EXTRA_FOREIGN_BLOCK = f"""
# 1.7 EXTRA_FOREIGN_NETS (порт bivlked v6.6.0, #440): адреса/сети —
# через зарубежный выход ВОПРЕКИ РФ-списку (кэши YouTube/Google в сетях
# РФ-операторов). Set + mark-правило ПЕРВЫМ в PREROUTING (выше прямого
# плеча RU): адрес в обоих списках — побеждает extra_foreign.
ipset create {AWGS_EXTRA_FOREIGN_SET} hash:net family inet maxelem 1024 -exist
ipset flush {AWGS_EXTRA_FOREIGN_SET}
{_ef_adds}
while iptables -t mangle -D PREROUTING -i awg0 -m set --match-set {AWGS_EXTRA_FOREIGN_SET} dst -j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done
iptables -t mangle -I PREROUTING 1 -i awg0 -m set --match-set {AWGS_EXTRA_FOREIGN_SET} dst -j MARK --set-mark {AWGS_CASCADE_FWMARK}

"""
    else:
        _EXTRA_FOREIGN_BLOCK = f"""
# 1.7 EXTRA_FOREIGN_NETS: список пуст — правило снято, set убран
while iptables -t mangle -D PREROUTING -i awg0 -m set --match-set {AWGS_EXTRA_FOREIGN_SET} dst -j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done
ipset destroy {AWGS_EXTRA_FOREIGN_SET} 2>/dev/null

"""

    script = f"""#!/bin/bash
# AWG Cascade routing — пересоздаёт правила при старте системы
# Автоматически сгенерировано chimera/modules/awg_cascade.py
# Идемпотентно: безопасен при многократном запуске (-C || -A, replace).

# 1. Загрузить ipset из ru.zone
# через `ipset restore` (один pipe) — построчный `ipset add`
# грузил 12k+ сетей МИНУТЫ; юнит теперь рестартует по PartOf и не
# должен подвешивать systemd надолго.
ipset create {AWGS_IPSET_NAME} hash:net family inet hashsize 4096 maxelem 65536 -exist
if [ -f "{AWGS_RU_ZONE_FILE}" ]; then
    grep -vE '^#|^$|;' "{AWGS_RU_ZONE_FILE}" | sed "s/^/add {AWGS_IPSET_NAME} /" | ipset restore -exist 2>/dev/null || true
fi
{_B4_SPLIT_IPSET_BLOCK}{_IPSET_GUARD}{_EXTRA_FOREIGN_BLOCK}# 2. iptables правила (идентичны live-набору _awgs_cascade_apply_iptables)
# 2.1 ГЛАВНЫЙ ФИКС: маркируем КЛИЕНТСКИЙ трафик в PREROUTING
#     (ДО route decision — метка в FORWARD ставилась ПОСЛЕ маршрутизации,
#     транзит уходил в main → DROP; метка в OUTPUT маркировала серверный
#     трафик — SSH-lockout). -i awg0 — только клиентский трафик.
#     {_B4_SPLIT_RULE_NOTE}
#     {'EXIT-ALL: RU-исключения НЕТ — весь клиентский v4 через awg1 (RU-сети тоже).' if _exit_all else 'RU-сети (ipset) не маркируются → напрямую с entry.'}
iptables -t mangle -C PREROUTING -i awg0{_rux}{_b4x} -j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null || \
    iptables -t mangle -A PREROUTING -i awg0{_rux}{_b4x} -j MARK --set-mark {AWGS_CASCADE_FWMARK}
# подчистка старых FORWARD-MARK правил от предыдущих версий chimera
while iptables -t mangle -D FORWARD -i awg0 -m set ! --match-set {AWGS_IPSET_NAME} dst -j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null; do :; done
# легаси-марка 0x2000 (без b4-exempt бита) — убрать, чтобы не
# конкурировала с актуальной (последняя MARK в цепочке затирает fwmark)
# + ДРУГИЕ формы mark-правила (режим exit-all × сплит вкл/выкл —
# актуальную из 2.1 не трогаем)
{_other_forms_del}while iptables -t mangle -D PREROUTING -i awg0 -m set ! --match-set {AWGS_IPSET_NAME} dst -j MARK --set-mark {AWGS_CASCADE_FWMARK_LEGACY} 2>/dev/null; do :; done
while iptables -t mangle -D FORWARD -i awg0 -m set ! --match-set {AWGS_IPSET_NAME} dst -j MARK --set-mark {AWGS_CASCADE_FWMARK_LEGACY} 2>/dev/null; do :; done
# 2.2 NAT для выхода через awg1
iptables -t nat -C POSTROUTING -o awg1 -j MASQUERADE 2>/dev/null || \
    iptables -t nat -A POSTROUTING -o awg1 -j MASQUERADE
# 2.3 FORWARD: клиенты → awg1 и обратно
iptables -C FORWARD -i awg0 -o awg1 -j ACCEPT 2>/dev/null || \
    iptables -A FORWARD -i awg0 -o awg1 -j ACCEPT
iptables -C FORWARD -i awg1 -o awg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || \
    iptables -A FORWARD -i awg1 -o awg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# 2.4 RU-сети — напрямую через host{' (exit-all: раздел-зачистка)' if _exit_all else ''}
{_RU_FORWARD_BLOCK}
# 2.5 TCPMSS clamp (точное попадание в awg1 MTU 1280: v4 1240+40,
# v6 1220+60; клиентские конфиги ставят MTU=1280 — кламп как страховка
# для клиентов с MTU 1500; E2E 2026-10-05)
iptables -t mangle -C FORWARD -i awg0 -o awg1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240 2>/dev/null || \
    iptables -t mangle -A FORWARD -i awg0 -o awg1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240
iptables -t mangle -C FORWARD -i awg1 -o awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240 2>/dev/null || \
    iptables -t mangle -A FORWARD -i awg1 -o awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240
# 2.6 b4-exempt — ранний nft-марк (бит {AWGS_B4_EXEMPT_BIT:#x}) для
#     awg0/awg1: DPI-bypass b4 (nft inet b4_mangle → nfqueue) пропускает
#     помеченные флоу — иначе его пере-инжектированные пакеты теряют fwmark
#     и уходят raw с WAN (TSPU/Google убивают по SNI — E2E 2026-10-05).
#     Каскад шифруется до exit — DPI-bypass ему не нужен. Без b4 — no-op.
#     при активном B4-сплите — условная форма (direct-плечо
#     НЕ exempt → b4 обрабатывает его ClientHello/ответы) + output-цепь
#     (AGH-ответы sport 53 мимо b4). Форму поддерживает таймер сплита.
{_B4_SPLIT_NFT_BLOCK}nft add table inet awg_b4exempt 2>/dev/null
nft add chain inet awg_b4exempt prerouting '{{ type filter hook prerouting priority mangle - 10; policy accept; }}' 2>/dev/null
nft list table inet awg_b4exempt 2>/dev/null | grep -q 'iifname "awg0"' || \
    nft add rule inet awg_b4exempt prerouting iifname 'awg0' meta mark set meta mark or {AWGS_B4_EXEMPT_BIT} ct mark set ct mark or {AWGS_B4_EXEMPT_BIT}
nft list table inet awg_b4exempt 2>/dev/null | grep -q 'iifname "awg1"' || \
    nft add rule inet awg_b4exempt prerouting iifname 'awg1' meta mark set meta mark or {AWGS_B4_EXEMPT_BIT} ct mark set ct mark or {AWGS_B4_EXEMPT_BIT}

# 3. Policy routing (on-link подсеть перед default — иначе
#    "Nexthop has invalid gateway" при Address=base.N/32 + Table=off)
ip route replace {exit_base}.0/24 dev awg1 table 2000
ip route replace default via {exit_gw} dev awg1 table 2000
# дедуп fwmark-правил (ядро не отклоняет дубли — они висят
# с разными автоприоритетами; E2E: после setup+reboot — 2 правила)
while ip rule del fwmark {AWGS_CASCADE_FWMARK} lookup 2000 2>/dev/null; do :; done
while ip rule del fwmark {AWGS_CASCADE_FWMARK_LEGACY} lookup 2000 2>/dev/null; do :; done
ip rule add fwmark {AWGS_CASCADE_FWMARK} lookup 2000
"""
    if subnet_v6:
        script += f"""
# 4. IPv6-зеркало каскада — весь клиентский v6 → awg1 → exit
# (idempotent, идентично live-набору _awgs_cascade_apply_iptables)
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true
ip6tables -t mangle -C PREROUTING -i awg0 -j MARK --set-mark {AWGS_CASCADE_FWMARK} 2>/dev/null || \
    ip6tables -t mangle -A PREROUTING -i awg0 -j MARK --set-mark {AWGS_CASCADE_FWMARK}
ip6tables -t nat -C POSTROUTING -o awg1 -j MASQUERADE 2>/dev/null || \
    ip6tables -t nat -A POSTROUTING -o awg1 -j MASQUERADE
ip6tables -C FORWARD -i awg0 -o awg1 -j ACCEPT 2>/dev/null || \
    ip6tables -A FORWARD -i awg0 -o awg1 -j ACCEPT
ip6tables -C FORWARD -i awg1 -o awg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || \
    ip6tables -A FORWARD -i awg1 -o awg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ip6tables -t mangle -C FORWARD -i awg0 -o awg1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220 2>/dev/null || \
    ip6tables -t mangle -A FORWARD -i awg0 -o awg1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220
ip6tables -t mangle -C FORWARD -i awg1 -o awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220 2>/dev/null || \
    ip6tables -t mangle -A FORWARD -i awg1 -o awg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220
ip -6 route replace default dev awg1 table 2000
while ip -6 rule del fwmark {AWGS_CASCADE_FWMARK} lookup 2000 2>/dev/null; do :; done
while ip -6 rule del fwmark {AWGS_CASCADE_FWMARK_LEGACY} lookup 2000 2>/dev/null; do :; done
ip -6 rule add fwmark {AWGS_CASCADE_FWMARK} lookup 2000
"""
    script += """
echo "AWG Cascade routing started"
"""
    AWGS_ROUTING_SCRIPT.write_text(script)
    AWGS_ROUTING_SCRIPT.chmod(0o755)


def _awgs_cascade_create_systemd_unit() -> None:
    """Создаёт systemd-юнит awg-cascade-routing.service.

    PartOf=awg-quick@awg0/@awg1 — при рестарте/стопе этих юнитов
    routing-юнит рестартует вместе с ними и восстанавливает правила и
    table 2000. Иначе после `systemctl restart awg-quick@awg1` ядро
    удаляло маршруты удалённого dev awg1 из table 2000 (default via
    ... dev awg1 исчезал!) — каскад молча умирал: fwmark-трафик падал
    в main и уходил напрямую (E2E 2026-10-03 — корневая причина
    «неработающего» каскада у юзера после любого рестарта).
    """
    unit = f"""[Unit]
Description=AWG Cascade Routing (RU split-tunnel)
After=awg-quick@awg0.service awg-quick@awg1.service network.target
Wants=awg-quick@awg0.service awg-quick@awg1.service
PartOf=awg-quick@awg0.service awg-quick@awg1.service

[Service]
Type=oneshot
ExecStart={AWGS_ROUTING_SCRIPT}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
"""
    AWGS_SYSTEMD_CASCADE.write_text(unit)


def _awgs_cascade_setup_cron() -> None:
    """Создаёт cron для еженедельного обновления ru.zone.

    v5.1: bare ``python3 -c "from chimera.modules.awg_cascade import
    awgs_cascade_update_ru_zone; ..."`` в cron НЕ работает — cron
    запускается с произвольной cwd и без PYTHONPATH, поэтому
    ``from chimera...`` падает с ``ModuleNotFoundError: No module named
    'chimera'``. Тот же класс бага, что и в awgs_setup_expires_cron()
    и mtproto_stats.setup_iptables_accounting().

    Паттерн исправления — wrapper bash-скрипт (как в
    ``node_health_monitor.py::install_health_monitor`` и
    ``geo_files.py::setup_geo_autoupdate``): находим путь установки
    chimera, экспорим PYTHONPATH, вызываем python -c с
    ``sys.path.insert(0, ...)``. Cron-файл просто вызывает wrapper.
    """
    # Находим путь установки chimera (тот же способ, что в
    # node_health_monitor.py::install_health_monitor).
    try:
        import importlib.util
        spec = importlib.util.find_spec("chimera")
        if spec and spec.submodule_search_locations:
            installer_path = str(
                Path(list(spec.submodule_search_locations)[0]).parent
            )
        else:
            installer_path = "/opt/chimera"
    except Exception:
        installer_path = "/opt/chimera"

    # Wrapper bash-скрипт: export PYTHONPATH + sys.path.insert + python -c
    script_content = (
        "#!/bin/bash\n"
        "# AWG cascade: еженедельное обновление ru.zone "
        "(wrapper для cron; v5.1: PYTHONPATH-safe).\n"
        f"export PYTHONPATH=\"{installer_path}:$PYTHONPATH\"\n"
        f"/usr/bin/python3 -c \"\n"
        f"import sys\n"
        f"sys.path.insert(0, '{installer_path}')\n"
        f"from chimera.modules.awg_cascade import awgs_cascade_update_ru_zone\n"
        f"awgs_cascade_update_ru_zone()\n"
        f"\" >> /root/awg/awg_standalone.log 2>&1\n"
    )
    AWGS_CRON_RU_UPDATE_SCRIPT.write_text(script_content)
    AWGS_CRON_RU_UPDATE_SCRIPT.chmod(0o755)

    # Cron-файл — вызывает wrapper-скрипт.
    cron = (
        "# AWG cascade: еженедельное обновление ru.zone\n"
        f"0 3 * * 0 root {AWGS_CRON_RU_UPDATE_SCRIPT}\n"
    )
    AWGS_CRON_RU_UPDATE.write_text(cron)
    AWGS_CRON_RU_UPDATE.chmod(0o644)


def awgs_cascade_update_ru_zone() -> bool:
    """Cron-задача: обновляет ru.zone и перезагружает ipset."""
    core = _core_module()
    core.log_to_file("INFO", "awgs_cascade_update_ru_zone: started")
    if not awgs_cascade_download_ru_zone():
        return False
    # Пересоздаём ipset
    core._run(["ipset", "destroy", AWGS_IPSET_NAME],
              check=False, quiet=True)
    ok = awgs_cascade_load_ipset()
    # ГАРД пустого ipset (инцидент 19.11): после обновления set
    # обязан быть непустым — пустое множество в '! --match-set'
    # матчит ВСЁ (молчаливый exit-all). Сеем fallback-снимком.
    n = awgs_cascade_ipset_entries()
    if n == 0:
        n = awgs_cascade_ipset_seed_if_empty()
    if n == 0:
        core.log_to_file("ERROR",
                         "ru-split: ipset пуст после обновления — весь "
                         "клиентский трафик через exit (см. пункт 3 "
                         "меню каскада)")
    else:
        core.log_to_file("INFO",
                         f"ru-split: ipset {AWGS_IPSET_NAME}: {n} сетей")
    return ok


# ============================================================================
#  МУЛЬТИ-EXIT КАСКАД
#  RU (вход) → НЕСКОЛЬКО зарубежных выходов. Активен один awg1-туннель;
#  порядок cascade_exits = приоритет failover. Таймер раз в минуту
#  проверяет handshake активного exit и при его смерти переключает awg1
#  на следующий живой выход (awgs_cascade_failover_check).
# ============================================================================

def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def _awgs_cascade_slug_name(name: str) -> str:
    """Имя exit-ноды → slug [A-Za-z0-9._-] (для state/меню/логов)."""
    slug = re.sub(r"[^A-Za-z0-9._-]", "-", (name or "").strip()).strip("-.")
    return slug or "exit-1"


def _awgs_cascade_exits_load() -> list:
    """Список exit-боксов из state + ленивая миграция legacy-каскада.

    Legacy (старый формат): единственный exit хранился в плоских полях
    cascade_peer_*. При первом обращении синтезируем из них бокс и
    сохраняем в cascade_exits. Плоские поля остаются зеркалом активного
    exit (обратная совместимость чтения).
    """
    state = awgs_state_load()
    exits = state.get(AWGS_CASCADE_EXITS_KEY) or []
    if exits:
        return exits
    if state.get("cascade_role") == "entry" and state.get("cascade_peer_host"):
        box = {
            "name": _awgs_cascade_slug_name(state.get("cascade_peer_host")),
            "endpoint": state.get("cascade_peer_host", ""),
            "port": int(state.get("cascade_peer_port") or 51820),
            "server_pubkey": state.get("cascade_peer_pubkey", ""),
            "peer_privkey": state.get("cascade_peer_privkey", ""),
            "peer_psk": "",
            "peer_ip": "",
            "subnet": state.get("cascade_subnet", AWGS_DEFAULT_SUBNET),
            "protocol_version": state.get("protocol_version", "2.0"),
            "params": state.get("params", {}),
            "mtu": state.get("mtu", 1280),
            "added_at": _now_iso(),
        }
        exits = [box]
        state[AWGS_CASCADE_EXITS_KEY] = exits
        state[AWGS_CASCADE_ACTIVE_KEY] = box["name"]
        awgs_state_save(state)
    return exits


def _awgs_cascade_active_name(exits: list, state: dict) -> str:
    """Имя активного exit (с фолбэком на первый в списке)."""
    name = state.get(AWGS_CASCADE_ACTIVE_KEY, "")
    if name and any(e.get("name") == name for e in exits):
        return name
    return exits[0].get("name", "") if exits else ""


def awgs_cascade_register_exit(
    name: str = "",
    endpoint: str = "",
    port: int = 51820,
    server_pubkey: str = "",
    peer_privkey: str = "",
    peer_psk: str = "",
    peer_ip: str = "",
    subnet: str = "",
    protocol_version: str = "2.0",
    params: dict = None,
    mtu: int = 1280,
    activate: bool = False,
) -> bool:
    """Регистрирует exit-ноду в мульти-exit каскаде.

    Бокс данных берётся с exit-ноды (awgs_cascade_setup_awg1 / меню
    «Настроить как AWG1»). Валидации те же, что в awgs_cascade_setup_awg0
    (версия протокола/подсеть/self-loop) — до записи в state. Дубликат
    по имени ИЛИ endpoint:port заменяется (обновление), а не плодится.
    Первый зарегистрированный exit становится активным автоматически.
    """
    from .awg_protocol import awg_normalize_version, awg_protocol_label
    core = _core_module()
    info = core.info
    warn = core.warn

    endpoint = (endpoint or "").strip()
    if not endpoint:
        warn("Endpoint host обязателен")
        return False
    name = _awgs_cascade_slug_name(name or endpoint)
    try:
        port = int(port)
    except (TypeError, ValueError):
        warn(f"Некорректный порт: {port!r}")
        return False
    if not (1 <= port <= 65535):
        warn(f"Порт вне диапазона 1-65535: {port}")
        return False
    if not (server_pubkey or "").strip():
        warn("Server pubkey exit-ноды обязателен")
        return False
    if not (peer_privkey or "").strip():
        warn("Cascade peer privkey обязателен (без него handshake "
             "невозможен: exit ждёт pubkey этого ключа)")
        return False

    protocol_version = awg_normalize_version(protocol_version)
    state = awgs_state_load()

    # Версии протокола entry и exit обязаны совпадать (3.1-директивы
    # синхронны на обоих концах или отсутствуют на обоих).
    _own_pv = awg_normalize_version(state.get("protocol_version", "2.0"))
    if _own_pv != protocol_version:
        warn(f"Версии протокола не совпадают: этот сервер — "
             f"{awg_protocol_label(_own_pv)}, exit '{name}' — "
             f"{awg_protocol_label(protocol_version)}.")
        return False

    # Self-loop
    try:
        _own_ip = core.get_server_ip("4")
    except Exception:
        _own_ip = ""
    if _own_ip and _own_ip == endpoint:
        warn(f"exit '{name}' указывает на этот же сервер (self-loop)")
        return False

    # Подсеть exit не должна совпадать с подсетью awg0 entry.
    # FIX 03.11: дефолт для пустой подсети — каскадный 172.16.61.0/24, а не
    # клиентский AWGS_DEFAULT_SUBNET (10.66.66.0/24 — мгновенная коллизия
    # с awg0 на entry при Enter по умолчанию).
    subnet = (subnet or "").strip() or AWGS_CASCADE_EXIT_SUBNET
    _own_subnet = state.get("subnet", "")
    if _own_subnet and _own_subnet == subnet:
        warn(f"Подсеть exit ({subnet}) совпадает с подсетью awg0 ({_own_subnet})")
        return False

    if not params:
        warn("Параметры обфускации exit не переданы — awg1 возьмёт "
             "параметры ЭТОГО сервера (handshake может не сойтись!)")

    exits = _awgs_cascade_exits_load()
    # Дедуп по имени И по endpoint:port — обновление бокса, а не клон
    exits = [e for e in exits
             if e.get("name") != name
             and not (str(e.get("endpoint")) == endpoint
                      and int(e.get("port") or 0) == port)]
    if len(exits) + 1 > AWGS_FAILOVER_MAX_EXITS:
        warn(f"Слишком много exit-нод (максимум {AWGS_FAILOVER_MAX_EXITS})")
        return False

    box = {
        "name": name,
        "endpoint": endpoint,
        "port": port,
        "server_pubkey": server_pubkey.strip(),
        "peer_privkey": peer_privkey.strip(),
        "peer_psk": (peer_psk or "").strip(),
        "peer_ip": (peer_ip or "").strip(),
        "subnet": subnet,
        "protocol_version": protocol_version,
        "params": params or {},
        "mtu": int(mtu or 1280),
        "added_at": _now_iso(),
    }
    exits.append(box)
    state = awgs_state_load()
    state[AWGS_CASCADE_EXITS_KEY] = exits
    if not state.get(AWGS_CASCADE_ACTIVE_KEY):
        state[AWGS_CASCADE_ACTIVE_KEY] = name
    # FIX 09.11.2026 (репорт «добавляю exit — штатно, а толку 0»): раньше
    # результат save игнорировался — при сбое записи success-сообщение
    # врало, exit жил только в памяти до перерисовки меню.
    if not awgs_state_save(state):
        warn(f"НЕ УДАЛОСЬ СОХРАНИТЬ state — exit '{name}' НЕ добавлен "
             f"на диск (см. лог). Изменения не переживут рестарт.")
        return False
    info(f"Exit-нода '{name}' ({endpoint}:{port}, "
         f"{awg_protocol_label(protocol_version)}) добавлена в каскад "
         f"(всего exit: {len(exits)})")

    # LB: новый слот — пересборка туннелей/диспетчера (resync); активация
    # отдельного exit'а в LB не имеет смысла
    _lb_on = False
    try:
        from . import awg_cascade_lb as _lbm
        _lb_on = _lbm.lb_is_on()
        if _lb_on:
            _lbm.lb_resync()
    except Exception:
        pass
    if not _lb_on and (activate or len(exits) == 1):
        return awgs_cascade_activate_exit(name)
    return True


def awgs_cascade_activate_exit(name: str, probe_timeout: int = 0) -> bool:
    """Переключает awg1-туннель на exit-ноду `name` из cascade_exits.

    Меняется только [Interface]-ключ + [Peer]-секция awg1.conf (Endpoint/
    PublicKey/обфускация) — маршрутизация (fwmark 0x2000 → table 2000 →
    awg1) не меняется. routing-скрипт перегенерируется под подсеть exit
    (все exit обычно в одной подсети 172.16.91.0/24 — тогда no-op).

    probe_timeout > 0 — ждать handshake/ping после переключения (используется
    failover-пробой кандидатов).
    """
    core = _core_module()
    info = core.info
    warn = core.warn

    # LB: активация отдельного exit'а недоступна (диспетчер рулит;
    # юзеру — мульти-exit → [6] Балансировка)
    try:
        from . import awg_cascade_lb as _lbm
        if _lbm.lb_is_on():
            warn("Каскад в режиме балансировки — переключение отдельного "
                 "exit'а недоступно (мульти-exit → [6] Балансировка)")
            return False
    except Exception:
        pass

    exits = _awgs_cascade_exits_load()
    box = next((e for e in exits if e.get("name") == name), None)
    if box is None:
        warn(f"Exit-нода '{name}' не найдена в списке каскада")
        return False

    # Split-direction: плечи настроены на endpoint конкретного exit —
    # переключение активного exit'а в split-режиме разорвёт связку
    # (транзит уйдёт на другой exit, а плечи смотрят на старый).
    # Честный отказ с путём решения (канон LB-ветки выше).
    try:
        from .awg_split_direction import split_is_on
        if split_is_on():
            warn("Каскад в режиме split-direction — переключение exit "
                 "недоступно (плечи привязаны к текущему exit). Сначала "
                 "меню 8 → 4 (выключить split), затем переключайте exit")
            return False
    except Exception:
        pass

    # FIX 11.11 (дрейф после утери state, живой кейс каскад-2 — эхо инцидента
    # 08.11): LB в state ВЫКЛ (state перестроен recovery-ом), но живая
    # система несёт leftover LB-диспетчер — mangle-цепочка awg_lb всё
    # ещё маркирует слоты 0x8201..N, а таблицы слотов уже не
    # обслуживаются: помеченный трафик уходит в main → WAN напрямую
    # (деанон) либо в чёрную дыру. Активация exit в failover-режиме —
    # явное утверждение «работаем через ОДИН туннель awg1»: снимаем
    # leftover ЦЕЛИКОМ (хук/хвосты/цепочки/пер-exit правила/таблицы
    # слотов); штатный каскадный MARK-путь ниже (routing-скрипт)
    # перестроит маршрутизацию 0x8200 → table 2000 → awg1.
    try:
        from . import awg_cascade_lb as _lbm
        _r = _lbm._run(["iptables", "-t", "mangle", "-L", AWGS_LB_CHAIN],
                       capture=True)
        if _r.returncode == 0:
            _lbm.lb_dispatcher_remove()
            core.log_to_file(
                "WARN",
                "awg-cascade: найден leftover LB-диспетчер (цепочка "
                f"{AWGS_LB_CHAIN}) при выключенном LB — утерянный state? "
                "Снят при активации exit; система приведена к "
                "failover-консистентности")
    except Exception:
        pass

    subnet = box.get("subnet", AWGS_DEFAULT_SUBNET)

    # v6-зеркало каскада — пробросляем флаг из standalone state
    # (переключение exit не должно молча выключать IPv6-туннель)
    from .awg_net_common import awg_v6_ula_from_subnet
    _v6_on = bool(awgs_state_load().get("allow_ipv6_tunnel"))
    _cascade_v6 = awg_v6_ula_from_subnet(subnet) if _v6_on else ""

    # 1. awg1.conf из бокса exit (обфускация/версия — синхронно с exit)
    conf = _awgs_cascade_build_awg1_conf(
        exit_host=box.get("endpoint", ""),
        exit_port=int(box.get("port", 51820)),
        exit_pubkey=box.get("server_pubkey", ""),
        client_privkey=box.get("peer_privkey", ""),
        psk=box.get("peer_psk", "") or "",
        exit_subnet=subnet,
        exit_peer_ip=box.get("peer_ip", ""),
        exit_params=box.get("params") or None,
        exit_protocol_version=box.get("protocol_version", "2.0"),
        allow_ipv6=bool(_cascade_v6),
    )
    awg1_path = AWGS_AWG1_CONF
    awg1_path.parent.mkdir(parents=True, exist_ok=True)
    awg1_path.write_text(conf)
    awg1_path.chmod(0o600)

    # 2. Routing-скрипт под подсеть exit + рестарт туннеля
    #    (PartOf=awg-quick@awg1 перезапустит routing-юнит и пересоздаст
    #    table 2000; явный restart — страховка для старых юнит-файлов)
    _awgs_cascade_create_routing_script(subnet, subnet_v6=_cascade_v6)
    core._run(["systemctl", "enable", "awg-quick@awg1"], check=False, quiet=True)
    r = core._run(["systemctl", "restart", "awg-quick@awg1"],
                  capture=True, check=False)
    if r.returncode != 0:
        warn(f"awg1 не перезапустился: {r.stderr}")
        return False
    core._run(["systemctl", "restart", "awg-cascade-routing"],
              check=False, quiet=True)

    # 3. state: активный exit + зеркало legacy-полей (обратная совместимость)
    #    FIX 09.11.2026: state перезагружается СВЕЖИМ (выше), а cascade_exits
    #    больше НЕ затирается списком, снятым до restart'а awg1 — за секунды
    #    рестарта юзер в TUI мог добавить/удалить exit (ежеминутный
    #    failover-тик тоже пишет state). Штампуем только если ключа нет
    #    (легаси-migration в _awgs_cascade_exits_load уже позаботилась бы).
    state = awgs_state_load()
    if AWGS_CASCADE_EXITS_KEY not in state:
        state[AWGS_CASCADE_EXITS_KEY] = exits
    state[AWGS_CASCADE_ACTIVE_KEY] = name
    state["cascade_peer_host"] = box.get("endpoint", "")
    state["cascade_peer_port"] = int(box.get("port", 51820))
    state["cascade_peer_pubkey"] = box.get("server_pubkey", "")
    state["cascade_peer_privkey"] = box.get("peer_privkey", "")
    state["cascade_subnet"] = subnet
    if not awgs_state_save(state):
        warn(f"НЕ УДАЛОСЬ СОХРАНИТЬ state — активация exit '{name}' НЕ "
             f"зафиксирована на диске (см. лог)")
        return False
    info(f"Активный exit каскада: {name} ({box.get('endpoint')}:{box.get('port')})")

    # 4. Проба живости (failover-кандидаты): ждём свежий handshake или ping
    if probe_timeout and probe_timeout > 0:
        deadline = time.time() + probe_timeout
        while time.time() < deadline:
            time.sleep(3)
            age = awgs_cascade_handshake_age()
            if age is not None and age <= 30:
                return True
            if _awgs_cascade_probe_alive(subnet):
                return True
        return False
    return True


def awgs_cascade_remove_exit(name: str) -> bool:
    """Удаляет exit-ноду из списка каскада.

    Если удаляли активную — активируется первая оставшаяся (awg1
    переключается немедленно, чтобы каскад не смотрел в пустоту).
    """
    core = _core_module()
    warn = core.warn
    exits = _awgs_cascade_exits_load()
    if not any(e.get("name") == name for e in exits):
        warn(f"Exit-нода '{name}' не найдена")
        return False
    was_active = _awgs_cascade_active_name(exits, awgs_state_load()) == name
    exits = [e for e in exits if e.get("name") != name]
    state = awgs_state_load()
    state[AWGS_CASCADE_EXITS_KEY] = exits
    if state.get(AWGS_CASCADE_ACTIVE_KEY) == name:
        state[AWGS_CASCADE_ACTIVE_KEY] = exits[0].get("name", "") if exits else ""
    # FIX 09.11.2026: честный результат сохранения (как в register_exit)
    if not awgs_state_save(state):
        warn(f"НЕ УДАЛОСЬ СОХРАНИТЬ state — удаление exit '{name}' НЕ "
             f"зафиксировано на диске (см. лог)")
        return False
    _lb_on = False
    try:
        from . import awg_cascade_lb as _lbm
        _lb_on = _lbm.lb_is_on()
    except Exception:
        pass
    if _lb_on:
        # LB: слоты сдвинулись — пересборка (resync при <2 exit сам
        # выключит LB через deactivate)
        from . import awg_cascade_lb as _lbm
        return _lbm.lb_resync()
    if was_active and exits:
        return awgs_cascade_activate_exit(exits[0].get("name", ""))
    return True


def _awgs_cascade_parse_handshake_age(text: str):
    """Парсит вывод `awg show` → возраст handshake в секундах.

    "latest handshake: 1 minute, 25 seconds ago" → 85
    Нет строки handshake (туннель свежий/мёртвый) → None.
    Чистая функция (тестируется без сервера).
    """
    m = re.search(r"latest handshake:\s*(.+?)\s+ago", text or "")
    if not m:
        return None
    total, found = 0, False
    for part in m.group(1).split(","):
        pm = re.match(r"(\d+)\s+(second|minute|hour|day|week)s?",
                      part.strip())
        if pm:
            found = True
            mult = {"second": 1, "minute": 60, "hour": 3600,
                    "day": 86400, "week": 604800}[pm.group(2)]
            total += int(pm.group(1)) * mult
    return total if found else None


def awgs_cascade_handshake_age():
    """Возраст последнего handshake awg1 (сек) или None (не было/нет awg1)."""
    core = _core_module()
    r = core._run(["awg", "show", "awg1"], capture=True, check=False)
    if r.returncode != 0:
        return None
    return _awgs_cascade_parse_handshake_age(r.stdout or "")


def _awgs_cascade_probe_alive(subnet: str) -> bool:
    """Пинг-проба шлюза exit через awg1 (ICMP отвечает ядро exit-ноды)."""
    core = _core_module()
    base = (subnet or AWGS_DEFAULT_SUBNET).split("/")[0].rsplit(".", 1)[0]
    gw = f"{base}.1"
    r = core._run(["ping", "-n", "-I", "awg1", "-c", "2", "-W", "2", gw],
                  capture=True, check=False)
    return r.returncode == 0


def _awgs_cascade_failover_notify(detail: str) -> None:
    """Best-effort TG-уведомление о failover-событии (не бросает исключений)."""
    try:
        from .tg_bot import tg_notify_event
        tg_notify_event("awg_failover", detail)
    except Exception:
        pass


def _awgs_exit_label(name: str, endpoint, port=0) -> str:
    """Человекочитаемая метка exit-ноды AWG-каскада: «de · домен [IP]» /
    «de · 1.2.3.4:52831» (node_identity.node_label: DNS-резолв с
    файловым кэшем best-effort, дефолтный :443 не пишется; алиас
    совпадает с хостом — без дубля). Без endpoint — голое имя
    (активный exit без бокса в exits). Чистая функция, не бросает."""
    host = str(endpoint or "").strip()
    if not host:
        return str(name or "")
    try:
        from .node_identity import node_label
        return node_label(name, host, port) or str(name or "")
    except Exception:
        return f"{name} · {host}:{port}" if port else f"{name} · {host}"


def awgs_cascade_failover_check() -> str:
    """Health-тик мульти-exit каскада (таймер раз в минуту).

    Логика (двухступенчатая защита от ложных срабатываний):
      1. handshake свежий (<= AWGS_FAILOVER_STALE_SEC) → "ok"
      2. handshake несвежий, но ping шлюза через awg1 жив → "ok-probe"
      3. туннель мёртв → перебор exit-кандидатов ПО ПОРЯДКУ СПИСКА
         (после активного); первый давший handshake → "failover:<name>"
      4. никто не ответил → восстановить исходный → "all-dead"

    Возвращает строку-действие (для логов/тестов): not-entry |
    single-exit | ok | ok-probe | failover:<name> | all-dead.
    """
    core = _core_module()
    state = awgs_state_load()
    if state.get("cascade_role") != "entry":
        return "not-entry"
    exits = _awgs_cascade_exits_load()

    # Self-heal policy-routing правил (урок msk 22-26.12.2026: потеря
    # fwmark→table правил НЕВИДИМА для handshake/mangle-чеков — трафик
    # молча падает в main: v4 прямой выход (RU-IP, deanon), v6 drop в
    # WARP; на проблемной ноде каскад так молчал днями). До LB-ветки:
    # покрывает оба режима (LB per-slot / single-exit). Идемпотентно,
    # добавляет только отсутствующие.
    try:
        from .awg_cascade_lb import lb_policy_rules_ensure
        lb_policy_rules_ensure(state)
    except Exception:
        pass

    # LB-режим: вместо single-exit failover — health-тик диспетчера
    try:
        from . import awg_cascade_lb as _lbm
        if _lbm.lb_is_on(state):
            return _lbm.lb_health_tick()
    except Exception:
        pass

    if len(exits) < 2:
        return "single-exit"

    active = _awgs_cascade_active_name(exits, state)

    age = awgs_cascade_handshake_age()
    if age is not None and age <= AWGS_FAILOVER_STALE_SEC:
        return "ok"

    active_box = next((e for e in exits if e.get("name") == active), exits[0])
    if _awgs_cascade_probe_alive(active_box.get("subnet", AWGS_DEFAULT_SUBNET)):
        return "ok-probe"

    core.log_to_file(
        "WARN",
        f"awg-cascade-failover: активный exit '{active}' не отвечает "
        f"(handshake age={age}s, ping fail) — перебор кандидатов")
    # бокс активного для метки from→to (активный без бокса — голое имя)
    _abox = next((e for e in exits
                  if isinstance(e, dict) and e.get("name") == active), None)
    _active_lbl = (_awgs_exit_label(
                       active, _abox.get("endpoint") if _abox else "",
                       _abox.get("port") if _abox else 0)
                   if active else "—")
    for cand in [e for e in exits if e.get("name") != active]:
        _name = cand.get("name", "?")
        if awgs_cascade_activate_exit(_name, probe_timeout=AWGS_FAILOVER_PROBE_SEC):
            core.log_to_file(
                "INFO",
                f"awg-cascade-failover: переключение на '{_name}' успешно")
            _awgs_cascade_failover_notify(
                f"AWG-каскад: авто-failover <b>{_active_lbl}</b> → "
                f"<b>{_awgs_exit_label(_name, cand.get('endpoint'), cand.get('port'))}</b>")
            return f"failover:{_name}"

    # Все кандидаты молчат — возвращаем исходный (стабильность приоритетов)
    awgs_cascade_activate_exit(active, probe_timeout=0)
    core.log_to_file(
        "ERROR",
        "awg-cascade-failover: все exit-ноды недоступны — восстановлен "
        "исходный exit, ждём восстановления сети")
    # состав каскада с адресами («имя · домен [IP]»/«имя · IP:порт») —
    # читается без открытия state
    _comp = ", ".join(
        _awgs_exit_label(e.get("name"), e.get("endpoint"), e.get("port"))
        for e in exits if isinstance(e, dict))
    _awgs_cascade_failover_notify(
        "AWG-каскад: failover не удался — все exit-ноды недоступны "
        f"({_comp}), восстановлен исходный <b>{_active_lbl}</b>")
    return "all-dead"


def awgs_cascade_failover_setup() -> bool:
    """Создаёт и запускает failover-таймер (ежеминутный health-тик).

    Wrapper-скрипт PYTHONPATH-safe (тот же паттерн, что
    _awgs_cascade_setup_cron — bare python3 -c из-под systemd падает с
    ModuleNotFoundError). Лог — в /root/awg/awg_standalone.log.
    """
    core = _core_module()
    try:
        import importlib.util
        spec = importlib.util.find_spec("chimera")
        if spec and spec.submodule_search_locations:
            installer_path = str(
                Path(list(spec.submodule_search_locations)[0]).parent)
        else:
            installer_path = "/opt/chimera"
    except Exception:
        installer_path = "/opt/chimera"

    wrapper = (
        "#!/bin/bash\n"
        "# AWG cascade multi-exit failover — health-тик.\n"
        "mkdir -p /root/awg\n"
        f"export PYTHONPATH=\"{installer_path}:$PYTHONPATH\"\n"
        f"/usr/bin/python3 -c \"\n"
        f"import sys\n"
        f"sys.path.insert(0, '{installer_path}')\n"
        f"from chimera.modules.awg_cascade import awgs_cascade_failover_check\n"
        f"awgs_cascade_failover_check()\n"
        f"\" >> /root/awg/awg_standalone.log 2>&1\n"
    )
    AWGS_FAILOVER_SCRIPT.write_text(wrapper)
    AWGS_FAILOVER_SCRIPT.chmod(0o755)

    _cores = __import__("os").cpu_count() or 4
    _cpu_quota = "50%" if _cores <= 2 else "400%"
    AWGS_SYSTEMD_FAILOVER_SVC.write_text(
        "[Unit]\n"
        "Description=AWG Cascade failover check (multi-exit health)\n"
        "After=awg-quick@awg1.service\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"# 2026-12-30: CPU-приглушение (инцидент 2-ядерной entry RU1 —\n"
        f"# пик 92-100% в :01 при совпадении с mieru-тиком и cron-штормом;\n"
        f"# см. mieru_cascade._write_units)\n"
        f"CPUQuota={_cpu_quota}\n"
        "CPUWeight=20\n"
        f"ExecStart={AWGS_FAILOVER_SCRIPT}\n"
    )
    AWGS_SYSTEMD_FAILOVER_TIMER.write_text(
        "[Unit]\n"
        "Description=AWG Cascade multi-exit failover (health-тик каждую минуту)\n"
        "\n"
        "[Timer]\n"
        "# 2026-12-30: старт на :45-й секунде — разнос с cron-волной :00\n"
        "# и mieru-тиком :15\n"
        "OnCalendar=*-*-* *:0/1:45\n"
        "AccuracySec=10s\n"
        "Persistent=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )

    core._run(["systemctl", "daemon-reload"], check=False, quiet=True)
    core._run(["systemctl", "enable", "--now", "awg-cascade-failover.timer"],
              capture=True, check=False)
    r = core._run(["systemctl", "is-active", "awg-cascade-failover.timer"],
                  capture=True, check=False)
    return (r.stdout or "").strip() == "active"


def awgs_cascade_failover_teardown() -> bool:
    """Останавливает и удаляет failover-таймер/сервис/wrapper."""
    core = _core_module()
    for unit in ("awg-cascade-failover.timer", "awg-cascade-failover.service"):
        core._run(["systemctl", "stop", unit], check=False, quiet=True)
        core._run(["systemctl", "disable", unit], check=False, quiet=True)
    AWGS_SYSTEMD_FAILOVER_TIMER.unlink(missing_ok=True)
    AWGS_SYSTEMD_FAILOVER_SVC.unlink(missing_ok=True)
    AWGS_FAILOVER_SCRIPT.unlink(missing_ok=True)
    core._run(["systemctl", "daemon-reload"], check=False, quiet=True)
    return True


# ============================================================================
#  AWG1 (выход) — спец-пир для AWG0
# ============================================================================

def awgs_cascade_enable_ipv6() -> bool:
    """
    включает v6-зеркало каскада на УЖЕ настроенной entry-ноде —
    без переустановки каскада (upgrade-путь для живых установок).

    Что делает:
      1. Патчит awg1.conf: добавляет Address v6/128 (зеркало host-id
         из текущего v4-адреса awg1 в каскадной ULA fd66:66:<okt3>::/64)
         и ::/0 в AllowedIPs пира.
      2. Рестарт awg-quick@awg1 — интерфейс получает v6-адрес (source
         для MASQUERADE v6 -o awg1).
      3. Применяет ip6tables-зеркало (MARK 0x2000 в PREROUTING для всего
         клиентского v6 + FORWARD + TCPMSS + NAT66 -o awg1) и
         ip -6 rule fwmark → table 2000 → default dev awg1.
      4. Перегенерирует awg-routing.sh с v6-частью (переживает ребут).

    Вызывается из awg_standalone.awgs_enable_ipv6() при cascade_role == "entry".
    """
    core = _core_module()
    info = core.info
    warn = core.warn
    success = core.success

    from .awg_net_common import awg_v6_ula_from_subnet, awg_v6_host_from_v4

    if not AWGS_AWG1_CONF.exists():
        warn("awg1.conf не найден — каскад не настроен на этой ноде")
        return False

    state = awgs_state_load()
    exit_subnet = state.get("cascade_subnet", "")
    if not exit_subnet:
        warn("cascade_subnet не найден в state — перенастройте каскад")
        return False

    cascade_v6 = awg_v6_ula_from_subnet(exit_subnet)

    # 1. Патчим awg1.conf: Address v6 + AllowedIPs ::/0 (idempotent)
    conf_lines = AWGS_AWG1_CONF.read_text().splitlines()
    v4_addr = next((l.split("=", 1)[1].strip().split("/")[0]
                    for l in conf_lines if l.startswith("Address = ")), "")
    v6_addr = awg_v6_host_from_v4(v4_addr, cascade_v6)
    if not v6_addr:
        warn(f"Не удалось вычислить v6-адрес awg1 (v4={v4_addr!r}, "
             f"подсеть={cascade_v6})")
        return False

    out, v6_added = [], False
    for line in conf_lines:
        if line.startswith(f"Address = {v6_addr}/128"):
            v6_added = True  # уже есть (повторный запуск)
            out.append(line)
            continue
        if line.startswith("Address = ") and not v6_added:
            out.append(line)
            out.append(f"Address = {v6_addr}/128")
            v6_added = True
            continue
        if line.strip() == "AllowedIPs = 0.0.0.0/0":
            out.append("AllowedIPs = 0.0.0.0/0, ::/0")
            continue
        out.append(line)
    if not v6_added:
        warn("Не найден Address в awg1.conf — каскад повреждён")
        return False
    AWGS_AWG1_CONF.write_text("\n".join(out) + "\n")
    AWGS_AWG1_CONF.chmod(0o600)
    info(f"awg1.conf: Address {v6_addr}/128 + AllowedIPs ::/0")

    # 2. Рестарт awg1 — перечитывает Address (краткий блэкаут каскада ~1с)
    r = core._run(["systemctl", "restart", "awg-quick@awg1"],
                  capture=True, check=False)
    if r.returncode != 0:
        warn(f"awg1 не перезапустился: {r.stderr}")
        return False

    # 3. ip6tables-зеркало + policy routing v6
    _awgs_cascade_apply_iptables(exit_subnet, subnet_v6=cascade_v6)

    # 4. Перманентность: routing-скрипт с v6-частью
    _awgs_cascade_create_routing_script(exit_subnet, subnet_v6=cascade_v6)
    core._run(["systemctl", "restart", "awg-cascade-routing"],
              check=False, quiet=True)

    success(f"Каскадный IPv6 включён: awg1 = {v6_addr}/128, "
            f"весь клиентский v6 → exit ({exit_subnet} → {cascade_v6})")
    return True


def awgs_cascade_setup_awg1(protocol_version: str = "2.0") -> bool:
    """
    Настраивает AWG1 (выход каскада):
      • Стандартная установка standalone AWG (если ещё не установлен)
      • Создаёт спец-пир 'cascade_entry' для подключения AWG0
      • Возвращает данные для настройки AWG0 (host/port/pubkey)

    protocol_version="3.1" — установка exit на AWG 3.1 (полный
    3.1-набор обфускации + директивы в awg0.conf). Бокс данных для AWG0
    теперь содержит строку Protocol version + расширенный JSON обфускации
    (включая HeaderProtectionKey и таймеры для 3.1).
    """
    from .awg_protocol import awg_normalize_version, awg_protocol_label
    core = _core_module()
    info = core.info
    success = core.success
    warn = core.warn

    protocol_version = awg_normalize_version(protocol_version)

    # Если standalone AWG не установлен — устанавливаем (с выбранной версией)
    if not awgs_state_is_installed():
        info(f"Установка standalone {awg_protocol_label(protocol_version)} "
             f"на этом сервере (AWG1, выход)...")
        # FIX 03.11 (репорт пользователя): подсеть exit при fresh-установке
        # из меню каскада — AWGS_CASCADE_EXIT_SUBNET (172.16.61.0/24), а не
        # дефолтный 10.66.66.0/24 (клиентская подсеть awg0 на AWG0). Раньше
        # exit наследовал 10.66.66.0/24, entry — ту же → совпадение подсетей
        # = «маршрутная каша», валидация setup_awg0 отказывала ПОСЛЕ установки.
        if not awgs_install(protocol_version=protocol_version,
                            subnet=AWGS_CASCADE_EXIT_SUBNET):
            warn("Установка standalone AWG не удалась")
            return False
    else:
        # если уже установлен — проверяем совпадение версий
        _installed_v = awgs_state_load().get("protocol_version", "2.0")
        if awg_normalize_version(_installed_v) != protocol_version:
            warn(f"Standalone AWG на этом сервере — {awg_protocol_label(_installed_v)}, "
                 f"а запрошено {awg_protocol_label(protocol_version)} для каскада.")
            warn("Каскад требует одинаковой версии на обоих концах. "
                 "Переустановите standalone AWG с нужной версией или "
                 "используйте текущую.")
            # Продолжаем с ФАКТИЧЕСКОЙ версией установки — бокс данных
            # должен отражать реальность (иначе AWG0 получит неверные
            # параметры для синхронизации).
            protocol_version = awg_normalize_version(_installed_v)
            info(f"Бокс данных будет сформирован для "
                 f"{awg_protocol_label(protocol_version)} (фактическая версия)")

    # Создаём спец-пир cascade_entry
    info("Создание пира 'cascade_entry' для подключения AWG0...")
    # Удаляем если уже есть
    from .awg_state import awgs_state_peer_find, awgs_state_peer_remove
    if awgs_state_peer_find(AWGS_CASCADE_ENTRY_PEER):
        awgs_state_peer_remove(AWGS_CASCADE_ENTRY_PEER)

    # Добавляем нового пира
    if not awg_peer_add(AWGS_CASCADE_ENTRY_PEER, apply=True, show_qr=False):
        warn("Не удалось создать cascade_entry peer")
        return False

    # Помечаем роль
    awgs_state_set_cascade_role("exit")

    # Получаем данные для AWG0
    state = awgs_state_load()
    peer = awgs_state_peer_find(AWGS_CASCADE_ENTRY_PEER)

    print()
    success("AWG1 (выход каскада) настроен!")
    print()
    core._box_top(f"Данные для настройки AWG0 (вход каскада)")
    core._box_row(f"  {core.GREEN}Endpoint host:{core.NC}  {state.get('endpoint', '?')}")
    core._box_row(f"  {core.GREEN}Port:{core.NC}           {state.get('port', 51820)}")
    core._box_row(f"  {core.GREEN}Server pubkey:{core.NC}  {state.get('server_pubkey', '?')}")
    core._box_row(f"  {core.GREEN}Cascade peer IP:{core.NC} {peer.get('client_ip', '?')}")
    # v6-зеркало пира (если v6 включён на ЭТОМ exit) — передаётся
    # на AWG0 для сверки с Address v6 в awg1.conf (host-id совпадает с v4)
    if peer.get("client_ipv6"):
        core._box_row(f"  {core.GREEN}Cascade peer IPv6:{core.NC} {peer['client_ipv6']}")
    core._box_row(f"  {core.GREEN}Cascade subnet:{core.NC}  {state.get('subnet', '?')}")
    # FIX-E: privkey пира cascade_entry — ОБЯЗАТЕЛЬНАЯ часть бокса.
    # AWG0 подставляет его в [Interface] awg1.conf; без него exit ждёт
    # чужой pubkey и handshake никогда не сойдётся (TUI-флоу был сломан —
    # ключ генерировался заново на entry, см. _awgs_cascade_menu_awg0).
    core._box_row(f"  {core.GREEN}Cascade peer privkey:{core.NC}")
    core._box_row(f"  {peer.get('client_privkey', '?')}")
    # версия протокола — ОБЯЗАТЕЛЬНА для передачи на AWG0 (при
    # расхождении версий handshake не сойдётся)
    core._box_row(f"  {core.GREEN}Protocol version:{core.NC} {protocol_version}")
    # параметры обфускации — КРИТИЧНО для handshake awg1
    # (должны совпадать на обеих сторонах; раньше не передавались).
    # Для 3.1 JSON содержит и 9 транспортных параметров.
    import json as _json
    _params_json = _json.dumps(state.get("params", {}), ensure_ascii=False)
    core._box_row(f"  {core.GREEN}Obfuscation (JSON):{core.NC}")
    core._box_row(f"  {_params_json}")
    core._box_bottom()
    print()
    info("Передайте эти данные на AWG0 (вход каскада) при настройке.")

    return True


# ============================================================================
#  TUI-МЕНЮ
# ============================================================================

def do_manage_awg_cascade() -> None:
    """TUI-меню настройки каскада."""
    core = _core_module()
    _box_top = core._box_top
    _box_row = core._box_row
    _box_bottom = core._box_bottom
    _box_item = core._box_item
    _box_desc = core._box_desc
    info = core.info
    warn = core.warn
    CYAN, NC, GREEN, YELLOW, DIM = core.CYAN, core.NC, core.GREEN, core.YELLOW, core.DIM

    while True:
        import os
        os.system("clear")
        print()
        _box_top(f"Каскад из 2 серверов (RU → зарубеж)")
        _box_row()
        state = awgs_state_load()
        if awgs_cascade_exit_all(state):
            _box_desc("Клиент ──► AWG0 (вход, РФ) ────► AWG1 (выход, зарубеж) ──► мир")
            _box_desc("                     режим exit-all: весь трафик через exit, RU-сети тоже")
        else:
            _box_desc("Клиент ──► AWG0 (вход, РФ) ──┬──► RU-сети напрямую")
            _box_desc("                              └──► AWG1 (выход, зарубеж) ──► мир")
        _box_row()
        role = state.get("cascade_role", "")
        if role:
            from .awg_protocol import awg_protocol_label
            _pv = state.get("protocol_version", "2.0")
            _box_row(f"  {GREEN}● Текущая роль:{NC} {role} "
                     f"({awg_protocol_label(_pv)})")
        else:
            _box_row(f"  {DIM}○ Каскад не настроен{NC}")
        _box_row()
        _box_item("1", f"Настроить как AWG0 (вход, РФ)")
        _box_desc("Этот сервер принимает клиентов и делит трафик: RU напрямую, остальное через AWG1.")
        _box_item("2", f"Настроить как AWG1 (выход, зарубеж) — 2.0 / 3.1")
        _box_desc("Этот сервер — зарубежный exit. Создаст спец-пир для AWG0. "
                  "Версия протокола выбирается перед настройкой.")
        _box_item("3", f"Обновить ru.zone вручную")
        _box_desc("Принудительное обновление списка российских сетей с ipdeny.com.")
        _box_item("4", f"Проверить состояние каскада")
        _box_item("5", f"Мульти-exit: все выходы + авто-failover")
        _box_desc("Несколько зарубежных exit в одном каскаде: активен один, "
                  "при смерти активного таймер переключает на следующий. "
                  "Порядок списка = приоритет.")
        _box_item("6", f"B4-сплит: домены (YouTube и др.) напрямую с каскадные ноды")
        _box_desc("выбранные сеты b4 → напрямую через DPI-bypass "
                  "(цель видит RU-IP — YouTube без рекламы), остальное — "
                  "каскадом на exit. Требует b4 (меню 3 → Y → B).")
        _exit_all = awgs_cascade_exit_all(state)
        _box_item("7", f"Весь трафик через exit (RU-сети тоже): "
                 f"{'ВКЛЮЧЁН' if _exit_all else 'выключен'}")
        _box_desc("exit-all: весь клиентский трафик уходит через зарубежный "
                  "exit, включая российские сайты (RU-IP не светится с этой "
                  "ноды). Выключено — RU-сети идут напрямую (split-tunnel). "
                  "Переключение мгновенное, без переустановки каскада.")
        try:
            from .awg_split_direction import split_is_on
            _split_on = split_is_on(state)
        except Exception:
            _split_on = False
        _box_item("8", f"Split-direction: пара однонаправленных туннелей "
                 f"{'ВКЛЮЧЁН' if _split_on else 'выключен'}")
        _box_desc("Кейс «отправить можем — принять нет»: исходящий транзит "
                  "через одно плечо, входящий — через другое, раздельный "
                  "health-плечей, e2e-верификация, авто-откат на штатный "
                  "awg1. Внутри: зонд плеча (портрет поля + вердикт).")
        _box_item("9", "AWG-релей: один туннель + UDP-релей (обход 16к)")
        _box_desc("Кейс Виталия: ДВУСТОРОННИЙ кат 16к режет даже handshake'ы "
                  "двух туннелей — split-direction бессилен. Релей НЕ добавляет "
                  "второй туннель: kernel AWG говорит с релеем на localhost, "
                  "релей сеет каждый флоу DNS-датаграммой (белый список DPI). "
                  "Ставится на ОБЕИХ нодах линка awg1.")
        _ef = awgs_cascade_extra_foreign_load()
        _box_item("10", f"EXTRA_FOREIGN_NETS: адреса через exit вопреки "
                 f"РФ-списку {'(' + str(len(_ef)) + ' записей)' if _ef else '(пуст)'}")
        _box_desc("Кэши YouTube/Google стоят в сетях РФ-операторов: по адресу "
                  "это Россия → идут напрямую с entry (Google видит RU-IP). "
                  "Впишите их адреса/сети — пойдут через зарубежный выход, "
                  "даже если они в ru.zone. Порт bivlked v6.6.0 (#440).")
        _box_item("Q", f"Назад")
        _box_bottom()
        ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()

        if ch == "1":
            _awgs_cascade_menu_awg0()
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "2":
            # выбор версии протокола перед настройкой exit
            _pv = _awgs_cascade_prompt_exit_version()
            awgs_cascade_setup_awg1(protocol_version=_pv)
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "3":
            info("Обновление ru.zone...")
            if awgs_cascade_update_ru_zone():
                core.success("ru.zone обновлён")
            else:
                warn("Не удалось обновить ru.zone")
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "4":
            _awgs_cascade_status()
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "5":
            _awgs_cascade_menu_multiexit()
        elif ch == "6":
            # B4-сплит — подменю awg_b4_split
            from .awg_b4_split import do_manage_awg_b4_split
            do_manage_awg_b4_split()
        elif ch == "7":
            # exit-all — весь клиентский трафик через exit (RU-сети тоже)
            _new = not _exit_all
            _mode = "ВКЛЮЧИТЬ весь трафик через exit (RU-сети тоже)" \
                if _new else "ВЫКЛЮЧИТЬ exit-all (RU-сети — напрямую с этой ноды)"
            try:
                ok = input(f"\n  {_mode}? [y/N]: ").strip().lower()
            except EOFError:
                ok = ""
            if ok in ("y", "yes", "д", "да"):
                if awgs_cascade_set_exit_all(_new):
                    core.success("Режим exit-all: "
                                 + ("включён — весь трафик через exit"
                                    if _new else
                                    "выключен — RU-сети напрямую"))
                else:
                    warn("Не переключилось (см. выше)")
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "8":
            # split-direction — пара однонаправленных туннелей
            from .awg_split_direction import do_manage_awg_split_direction
            do_manage_awg_split_direction()
        elif ch == "9":
            # kernel-relay — один туннель + UDP-релей (кейс Виталия, 16к)
            from .awg_kernel_relay import do_manage_awg_kernel_relay
            do_manage_awg_kernel_relay()
        elif ch == "10":
            # EXTRA_FOREIGN_NETS — адреса через exit вопреки РФ-списку
            _awgs_cascade_menu_extra_foreign()
        elif ch in ("q", ""):
            break


def _awgs_cascade_menu_extra_foreign() -> None:
    """Подменю EXTRA_FOREIGN_NETS (порт bivlked v6.6.0, #440).

    Список адресов/сетей, которые обязаны идти через зарубежный выход,
    даже если они в ru.zone (кэши YouTube/Google в сетях РФ-операторов).
    Как найти адреса кэшей — conntrack-метод из CASCADE.md апстрима
    (учёт байт, видео минуту, крупные объёмы сверху) — подсказка в шапке.
    """
    core = _core_module()
    _box_top = core._box_top
    _box_row = core._box_row
    _box_item = core._box_item
    _box_desc = core._box_desc
    _box_bottom = core._box_bottom
    info = core.info
    warn = core.warn
    CYAN, NC, GREEN, YELLOW, DIM, RED = (core.CYAN, core.NC, core.GREEN,
                                         core.YELLOW, core.DIM, core.RED)

    state = awgs_state_load()
    if state.get("cascade_role") != "entry":
        print()
        _box_top("EXTRA_FOREIGN_NETS")
        _box_row()
        _box_row(f"  {RED}Применим только к entry-ноде каскада{NC} — этот сервер")
        _box_row(f"  должен принимать клиентов и делить трафик (пункт 1).")
        _box_bottom()
        return
    try:
        from . import awg_cascade_lb as _lbm
        _lb_on = _lbm.lb_is_on()
    except Exception:
        _lb_on = False

    while True:
        import os
        os.system("clear")
        print()
        entries = awgs_cascade_extra_foreign_load()
        _box_top(f"EXTRA_FOREIGN_NETS — через зарубежный выход вопреки РФ-списку")
        _box_row()
        _box_row(f"  Кэши YouTube/Google в сетях РФ-операторов по адресу — Россия:")
        _box_row(f"  без списка идут напрямую с entry (Google видит RU-IP).")
        _box_row(f"  Адреса кэшей: {DIM}conntrack-учёт байт на awg0 во время видео{NC}")
        _box_row(f"  {DIM}(net.netfilter.nf_conntrack_acct=1) — крупные объёмы сверху.{NC}")
        _box_row()
        if entries:
            _box_row(f"  {GREEN}Записей: {len(entries)}{NC} (правило активно, set "
                     f"{AWGS_EXTRA_FOREIGN_SET})")
            _box_row()
            # длинные списки — с прокруткой (UI-стандарт: max-h + скролл)
            shown = entries[:14]
            for i, e in enumerate(shown, 1):
                _box_row(f"    {i:2}. {e}")
            if len(entries) > 14:
                _box_row(f"    {DIM}… и ещё {len(entries) - 14} (удаление — по номеру){NC}")
            _box_row()
        else:
            _box_row(f"  {DIM}Список пуст — правило не ставится (каскад как был).{NC}")
            _box_row()
        if _lb_on:
            _box_row(f"  {YELLOW}LB-режим активен: список НЕ применяется{NC} — "
                     f"маршрутизацию решает диспетчер")
            _box_row(f"  балансировки. Выключите LB (пункт 5), чтобы использовать.")
            _box_row()
        _box_item("1", "Добавить адрес/сеть (IPv4; голый IP → /32)")
        _box_item("2", "Удалить по номеру")
        _box_item("3", "Очистить список (снять правило)")
        _box_item("4", "Применить сейчас (live + boot-скрипт)")
        _box_item("Q", "Назад")
        _box_bottom()
        ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()

        if ch == "1":
            val = core._box_ask("Адрес или сеть (1.2.3.4 или 10.0.0.0/24)")
            if val:
                norm = awgs_cascade_extra_foreign_parse(val)
                if norm is None:
                    warn(f"'{val}' — не IPv4-адрес/сеть с префиксом 8..32")
                elif norm in entries:
                    warn(f"'{norm}' уже в списке")
                else:
                    entries.append(norm)
                    if awgs_cascade_extra_foreign_save(entries):
                        core.success(f"Добавлено: {norm} (не забыть "
                                     f"«Применить» — пункт 4)")
                    else:
                        warn("Не удалось сохранить state")
        elif ch == "2":
            if not entries:
                warn("Список пуст")
            else:
                num = core._box_ask("Номер записи (последние 14 — в списке)")
                try:
                    idx = int(num) - 1
                    if 0 <= idx < len(entries):
                        removed = entries.pop(idx)
                        if awgs_cascade_extra_foreign_save(entries):
                            core.success(f"Удалено: {removed}")
                        else:
                            warn("Не удалось сохранить state")
                    else:
                        warn("Номер вне списка")
                except ValueError:
                    warn("Введите число")
        elif ch == "3":
            if entries and core._box_ask("Точно очистить весь список? "
                                         "[y/N]").lower() in ("y", "yes", "д", "да"):
                if awgs_cascade_extra_foreign_save([]):
                    core.success("Список очищен — примените (пункт 4), "
                                 "чтобы снять правило")
        elif ch == "4":
            if _lb_on:
                warn("LB-режим: список не применяется (см. выше)")
            else:
                info("Применение EXTRA_FOREIGN_NETS (live + boot-скрипт)...")
                if awgs_cascade_extra_foreign_reapply():
                    core.success("Применено: ipset + mark-правило + "
                                 "awg-routing.sh перегенерирован")
                else:
                    warn("Не применилось (см. выше)")
        elif ch in ("q", ""):
            break


def awgs_cascade_extra_foreign_reapply() -> bool:
    """Live-применение списка extra_foreign + перегенерация boot-скрипта.

    Канон awgs_cascade_set_exit_all: state → apply_iptables (внутри —
    extra_foreign_apply: set + mark-правило) → create_routing_script
    (вшивает список литералом) → restart awg-cascade-routing.
    """
    core = _core_module()
    state = awgs_state_load()
    if state.get("cascade_role") != "entry":
        return False
    from .awg_net_common import awg_v6_ula_from_subnet
    subnet = state.get("cascade_subnet") or AWGS_DEFAULT_SUBNET
    v6 = (awg_v6_ula_from_subnet(subnet)
          if state.get("allow_ipv6_tunnel") else "")
    _awgs_cascade_apply_iptables(subnet, subnet_v6=v6)
    _awgs_cascade_create_routing_script(subnet, subnet_v6=v6)
    core._run(["systemctl", "restart", "awg-cascade-routing"],
              check=False, quiet=True)
    return True


def _awgs_cascade_prompt_exit_version() -> str:
    """выбор версии протокола exit-ноды (AWG1) перед настройкой.

    Возвращает "2.0" или "3.1".
    """
    from .awg_protocol import AWG_VERSION_20, AWG_VERSION_31
    core = _core_module()
    _box_top = core._box_top
    _box_row = core._box_row
    _box_item = core._box_item
    _box_desc = core._box_desc
    _box_bottom = core._box_bottom
    CYAN, NC, GREEN, YELLOW, DIM = core.CYAN, core.NC, core.GREEN, core.YELLOW, core.DIM

    print()
    _box_top(f"Версия протокола AWG1 (выход каскада)")
    _box_row()
    _box_item("1", f"AmneziaWG 2.0 {GREEN}(Enter — по умолчанию){NC}")
    _box_desc("Каскад на 2.0 — максимальная совместимость инструментов.")
    _box_item("2", f"AmneziaWG 3.1 {YELLOW}(transport protection){NC}")
    _box_desc("Каскад на 3.1 — шифрование заголовков + паддинг + "
              "рандомизация таймеров на транзитном канале. "
              "AWG0 (вход) должен быть переустановлен с той же версией!")
    _box_row()
    _box_bottom()
    while True:
        ch = core._box_ask("Версия протокола AWG1 [1/2, Enter=1]")
        if ch in ("", "1"):
            return AWG_VERSION_20
        if ch == "2":
            return AWG_VERSION_31
        core.warn("Введите 1 или 2")


def _awgs_cascade_entry_subnet(exit_subnet: str) -> str:
    """Клиентская подсеть awg0 на entry под линком каскада.

    Дефолт — AWGS_DEFAULT_SUBNET (10.66.66.0/24). Если она совпадает
    с подсетью exit (линк каскада), берём соседний кандидат
    AWGS_CASCADE_ENTRY_FALLBACK_SUBNET — анти-коллизия (E2E 03.11:
    обе стороны на 10.66.66.0/24 → маршрутная каша).
    """
    _exit_net = (exit_subnet or "").strip()
    if _exit_net and _exit_net == AWGS_DEFAULT_SUBNET:
        return AWGS_CASCADE_ENTRY_FALLBACK_SUBNET
    return AWGS_DEFAULT_SUBNET


def _awgs_cascade_menu_awg0() -> None:
    """Подменю настройки AWG0 (вход каскада)."""
    from .awg_protocol import awg_normalize_version, awg_protocol_label
    core = _core_module()
    _box_top = core._box_top
    _box_row = core._box_row
    _box_kv = core._box_kv
    _box_bottom = core._box_bottom
    info = core.info
    warn = core.warn
    DIM, NC = core.DIM, core.NC

    # Рамочный конфиг-диалог (канон icmp_gate): подсказки-поля в рамке +
    # EOF-безопасные промпты; до кейса стилизации — плоский input().
    print()
    _box_top("НАСТРОЙКА AWG0 • ВХОД КАСКАДА")
    _box_row()
    _box_row(f"  {DIM}Сначала настройте AWG1 (выход) на зарубежном сервере —{NC}")
    _box_row(f"  {DIM}меню каскада → «Настроить как AWG1» даст бокс со всеми{NC}")
    _box_row(f"  {DIM}строками ниже. Обфускация и версия протокола обязаны{NC}")
    _box_row(f"  {DIM}совпадать на обеих сторонах — иначе handshake не сойдётся.{NC}")
    _box_row()
    _box_kv("Endpoint host AWG1", "зарубежный IP/домен")
    _box_kv("UDP-порт AWG1", "51820")
    _box_kv("Cascade peer privkey", "строка из бокса AWG1")
    _box_kv("Server pubkey AWG1", "строка из бокса AWG1")
    _box_kv("Подсеть AWG1", "172.16.61.0/24")
    _box_kv("Cascade peer IP", "база.2 (из бокса AWG1)")
    _box_kv("Obfuscation JSON", "Enter = как на этом сервере")
    _box_kv("Версия протокола", "1=2.0, 2=3.1 (как на AWG1)")
    _box_bottom()

    # FIX 03.11 (репорт пользователя): СНАЧАЛА опрашиваем весь бокс AWG1 —
    # версия протокола и подсеть линка определяют параметры standalone на
    # ЭТОМ сервере. Раньше standalone ставился ДО вопросов о версии
    # (awgs_install() без аргументов → всегда 2.0 + 10.66.66.0/24) — при
    # exit на 3.1 валидация awgs_cascade_setup_awg0 отказывала уже ПОСЛЕ
    # установки: «ставлю awg0 — автоматом ставится 2.0 и та же подсеть».

    # Запрашиваем данные от AWG1
    exit_host = core._box_ask("Endpoint host AWG1 (зарубежный IP/домен)")
    if not exit_host:
        warn("Endpoint обязателен")
        return

    exit_port_str = core._box_ask("UDP-порт AWG1", "51820")
    exit_port = int(exit_port_str) if exit_port_str.isdigit() else 51820

    # FIX-E: privkey пира cascade_entry (строка «Cascade peer
    # privkey» из бокса AWG1). КРИТИЧНО: exit ждёт pubkey именно этого
    # ключа в своём [Peer]. Раньше промпта не было и setup_awg0 молча
    # генерировал НОВЫЙ ключ — handshake никогда не сходился в TUI-флоу.
    exit_peer_privkey = core._box_ask("Cascade peer privkey с AWG1 (строка из бокса)")
    if not exit_peer_privkey:
        warn("Без peer privkey с AWG1 handshake НЕ сойдётся (exit ждёт "
             "pubkey этого ключа). Будет сгенерирован новый ключ — "
             "потребуется пересоздать cascade_entry на AWG1 с ним.")

    exit_pubkey = core._box_ask("Server pubkey AWG1")
    if not exit_pubkey:
        warn("Server pubkey обязателен")
        return

    exit_subnet = core._box_ask("Подсеть AWG1", "172.16.61.0/24") or "172.16.61.0/24"

    # IP пира cascade_entry на AWG1 (из бокса "Cascade peer IP").
    # Enter = base.2 (для чистого exit без других пиров).
    _base = exit_subnet.split("/")[0].rsplit(".", 1)[0]
    exit_peer_ip = core._box_ask("Cascade peer IP на AWG1", f"{_base}.2") or f"{_base}.2"

    # параметры обфускации AWG1 (строка Obfuscation из бокса AWG1).
    # Обфускация обязана совпадать на обеих сторонах — иначе handshake
    # никогда не сойдётся. Enter = параметры этого сервера (только если
    # вы УВЕРЕНЫ, что пресеты совпадают).
    exit_params = None
    _params_raw = core._box_ask("Obfuscation JSON с AWG1 (Enter = как на этом сервере)")
    if _params_raw:
        import json as _json
        try:
            exit_params = _json.loads(_params_raw)
        except Exception as e:
            warn(f"Некорректный JSON обфускации ({e}) — будут использованы "
                 "параметры этого сервера (handshake может не сойлись!)")
            exit_params = None

    # версия протокола AWG1 (строка Protocol version из бокса AWG1).
    # Обязательна для 3.1-каскада — версии должны совпадать на обоих концах.
    _pv_raw = core._box_ask("Версия протокола AWG1 [1=2.0, 2=3.1, Enter=2.0]")
    exit_protocol_version = "3.1" if _pv_raw == "2" else "2.0"

    confirm = core._box_ask(f"Настроить каскад с {exit_host}:{exit_port}? [y/N]").lower()
    if confirm not in ("y", "yes", "д", "да"):
        return

    # ── standalone на ЭТОМ сервере: установить / сверить ДО setup_awg0 ─────
    if not awgs_state_is_installed():
        _entry_subnet = _awgs_cascade_entry_subnet(exit_subnet)
        if _entry_subnet != AWGS_DEFAULT_SUBNET:
            info(f"Подсеть {AWGS_DEFAULT_SUBNET} занята линком каскада — "
                 f"клиентская подсеть awg0: {_entry_subnet}")
        info(f"Standalone AWG не установлен. Устанавливаем "
             f"{awg_protocol_label(exit_protocol_version)} "
             f"(подсеть {_entry_subnet})...")
        if not awgs_install(protocol_version=exit_protocol_version,
                            subnet=_entry_subnet):
            warn("Установка standalone AWG не удалась — каскад не настроен")
            return
    else:
        _own = awgs_state_load()
        _own_pv = awg_normalize_version(_own.get("protocol_version", "2.0"))
        _own_subnet = (_own.get("subnet") or "").strip()
        _mismatch = []
        if _own_pv != awg_normalize_version(exit_protocol_version):
            _mismatch.append(
                f"версия — установлен {awg_protocol_label(_own_pv)}, "
                f"AWG1 {awg_protocol_label(exit_protocol_version)}")
        if _own_subnet and _own_subnet == exit_subnet:
            _mismatch.append(
                f"подсеть {_own_subnet} совпадает с линком каскада")
        if _mismatch:
            warn("Standalone AWG на этом сервере не совместим с AWG1: "
                 + "; ".join(_mismatch) + ".")
            warn("Каскад требует одинаковой версии протокола на обоих "
                 "концах и непересекающиеся подсети.")
            _re = core._box_ask(
                "Переустановить standalone AWG под AWG1? "
                "(пиры будут пересозданы) [y/N]").lower()
            if _re not in ("y", "yes", "д", "да"):
                warn("Без переустановки каскад не настроить — выход")
                return
            _entry_subnet = (
                _own_subnet
                if _own_subnet and _own_subnet != exit_subnet
                else _awgs_cascade_entry_subnet(exit_subnet))
            info(f"Переустановка standalone "
                 f"{awg_protocol_label(exit_protocol_version)} "
                 f"(подсеть {_entry_subnet})...")
            if not awgs_install(protocol_version=exit_protocol_version,
                                subnet=_entry_subnet, force=True):
                warn("Переустановка standalone AWG не удалась — "
                     "каскад не настроен")
                return

    awgs_cascade_setup_awg0(
        exit_host=exit_host,
        exit_port=exit_port,
        exit_pubkey=exit_pubkey,
        exit_subnet=exit_subnet,
        exit_peer_privkey=exit_peer_privkey,
        exit_peer_ip=exit_peer_ip,
        exit_params=exit_params,
        exit_protocol_version=exit_protocol_version,
    )


def _awgs_cascade_menu_multiexit() -> None:
    """управление мульти-exit каскадом (список выходов + failover)."""
    core = _core_module()
    _box_top = core._box_top
    _box_row = core._box_row
    _box_sep = core._box_sep
    _box_bottom = core._box_bottom
    _box_item = core._box_item
    _box_desc = core._box_desc
    info = core.info
    warn = core.warn
    success = core.success
    CYAN, NC, GREEN, YELLOW, DIM = core.CYAN, core.NC, core.GREEN, core.YELLOW, core.DIM

    while True:
        import os
        os.system("clear")
        print()
        exits = _awgs_cascade_exits_load()
        state = awgs_state_load()
        active = _awgs_cascade_active_name(exits, state)

        _box_top(f"Мульти-exit каскад — все выходы + авто-failover")
        _box_row()
        _box_desc("RU (вход) ──awg1──► активный exit; при его смерти таймер")
        _box_desc("переключает туннель на следующий по списку (1 раз/мин).")
        _box_row()
        if exits:
            _box_row(f"  Exit-ноды ({len(exits)}), активный: "
                     f"{GREEN}{active or '—'}{NC}")
            for e in exits:
                mark = f"{GREEN}●{NC}" if e.get("name") == active else f"{DIM}○{NC}"
                _box_row(f"    {mark} {e.get('name')} — {e.get('endpoint')}:"
                         f"{e.get('port')} ({e.get('protocol_version', '2.0')})")
        else:
            _box_row(f"  {DIM}Exit-ноды не заданы — добавьте первый{NC}")
        r = core._run(["systemctl", "is-active", "awg-cascade-failover.timer"],
                      capture=True, check=False)
        timer_on = (r.stdout or "").strip() == "active"
        _box_row(f"  Авто-failover: "
                 f"{GREEN}включён{NC}" if timer_on else f"  Авто-failover: {DIM}выключен{NC}")
        _box_row()
        _box_item("1", "Добавить/обновить exit (бокс данных с AWG1)")
        _box_item("2", "Переключить активный exit")
        _box_item("3", "Удалить exit")
        _box_item("4", "Авто-failover: включить (health-тик каждую минуту)")
        _box_item("5", "Авто-failover: выключить")
        _box_item("6", "Балансировка: все exit'ы одновременно (LB)")
        _box_item("Q", "Назад")
        _box_bottom()
        ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()

        if ch == "1":
            _awgs_cascade_menu_exit_add(active)
        elif ch == "2":
            if not exits:
                warn("Список exit пуст")
                input(f"{core.BLUE}Нажмите Enter...{NC}")
                continue
            # Рамочный пикер активации (раньше — плоский print-список)
            print()
            _box_top("АКТИВАЦИЯ EXIT-НОДЫ")
            _box_row()
            for i, e in enumerate(exits, 1):
                mark = "●" if e.get("name") == active else "○"
                _box_item(str(i) if i < 10 else "0",
                          f"{mark} {e.get('name')} — {e.get('endpoint')}:"
                          f"{e.get('port')}")
            _box_item("Q", "Отмена")
            _box_bottom()
            pick = core._box_ask("Номер exit для активации")
            if pick.isdigit() and 1 <= int(pick) <= len(exits):
                name = exits[int(pick) - 1].get("name", "")
                if awgs_cascade_activate_exit(name):
                    success(f"Активный exit: {name}")
                else:
                    warn(f"Не удалось переключиться на {name} (см. лог)")
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "3":
            if not exits:
                warn("Список exit пуст")
                input(f"{core.BLUE}Нажмите Enter...{NC}")
                continue
            print()
            _box_top("УДАЛЕНИЕ EXIT-НОДЫ")
            _box_row()
            _box_row(f"  {DIM}Имя — как в списке выше (например de/nl1/pl1).{NC}")
            _box_bottom()
            name = core._box_ask("Имя exit для удаления")
            if name:
                if awgs_cascade_remove_exit(name):
                    success(f"Exit '{name}' удалён")
                else:
                    warn(f"Не удалось удалить '{name}'")
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "4":
            if awgs_cascade_failover_setup():
                success("Авто-failover включён (таймер каждую минуту)")
            else:
                warn("Не удалось включить failover-таймер (см. лог)")
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "5":
            awgs_cascade_failover_teardown()
            info("Авто-failover выключен, юниты удалены")
            input(f"{core.BLUE}Нажмите Enter...{NC}")
        elif ch == "6":
            from .awg_cascade_lb import lb_menu
            lb_menu()
        elif ch in ("q", ""):
            break


def _awgs_cascade_menu_exit_add(active: str) -> None:
    """Промпты добавления/обновления exit-ноды в мульти-exit каскад."""
    core = _core_module()
    info = core.info
    warn = core.warn
    _box_top = core._box_top
    _box_row = core._box_row
    _box_kv = core._box_kv
    _box_bottom = core._box_bottom
    DIM, NC = core.DIM, core.NC

    # Рамочный конфиг-диалог (канон icmp_gate); раньше — плоские input().
    print()
    _box_top("ДОБАВЛЕНИЕ / ОБНОВЛЕНИЕ EXIT-НОДЫ")
    _box_row()
    _box_row(f"  {DIM}Все данные — из бокса «Данные для настройки AWG0» на{NC}")
    _box_row(f"  {DIM}exit-ноде (меню каскада → «Настроить как AWG1»).{NC}")
    _box_row()
    _box_kv("Имя exit", "de / nl1 / pl1 / fi1")
    _box_kv("Endpoint host", "IP или домен exit-ноды")
    _box_kv("UDP-порт", "52831")
    _box_kv("Server pubkey", "строка из бокса AWG1")
    _box_kv("Cascade peer privkey", "строка из бокса AWG1")
    _box_kv("Cascade peer IP / subnet", "172.16.91.2 / 172.16.91.0/24")
    _box_kv("Obfuscation JSON", "обязателен (совпадает с exit)")
    _box_bottom()
    name = core._box_ask("Имя exit (например de/nl1/pl1/fi1)")
    endpoint = core._box_ask("Endpoint host")
    if not endpoint:
        warn("Endpoint обязателен")
        return
    port_str = core._box_ask("UDP-порт", "52831")
    port = int(port_str) if port_str.isdigit() else 52831
    server_pubkey = core._box_ask("Server pubkey")
    peer_privkey = core._box_ask("Cascade peer privkey")
    peer_ip = core._box_ask("Cascade peer IP", "172.16.91.2") or "172.16.91.2"
    subnet = core._box_ask("Cascade subnet", "172.16.91.0/24") or "172.16.91.0/24"

    import json as _json
    params = None
    _params_raw = core._box_ask("Obfuscation JSON с exit (обязателен)")
    if _params_raw:
        try:
            params = _json.loads(_params_raw)
        except Exception as e:
            warn(f"Некорректный JSON ({e})")
            return
    else:
        warn("Obfuscation JSON обязателен — параметры обязаны совпадать с exit")

    _pv_raw = core._box_ask("Версия протокола exit [1=2.0, 2=3.1, Enter=3.1]")
    protocol_version = "2.0" if _pv_raw == "1" else "3.1"

    first = not _awgs_cascade_exits_load()
    activate_default = "n" if (not first and active) else "y"
    act = core._box_ask("Активировать сразу? [Y/n]").lower()
    activate = (act not in ("n", "no", "н", "нет")) if act else (activate_default == "y")

    print()
    if awgs_cascade_register_exit(
        name=name, endpoint=endpoint, port=port,
        server_pubkey=server_pubkey, peer_privkey=peer_privkey,
        peer_ip=peer_ip, subnet=subnet, protocol_version=protocol_version,
        params=params, activate=activate,
    ):
        core.success(f"Exit '{name or endpoint}' добавлен")


def _awgs_cascade_status() -> None:
    """Показывает статус каскада."""
    core = _core_module()
    _box_top = core._box_top
    _box_row = core._box_row
    _box_sep = core._box_sep
    _box_bottom = core._box_bottom
    GREEN, NC, RED, DIM, CYAN, YELLOW = (core.GREEN, core.NC, core.RED,
                                         core.DIM, core.CYAN, core.YELLOW)

    state = awgs_state_load()
    role = state.get("cascade_role", "")

    print()
    _box_top(f"Статус каскада")
    _box_row()
    if not role:
        _box_row(f"  {DIM}Каскад не настроен{NC}")
        _box_bottom()
        return

    _box_row(f"  Роль: {CYAN}{role}{NC}")
    _box_sep()

    if role == "entry":
        from .awg_protocol import awg_protocol_label
        _pv = state.get("protocol_version", "2.0")
        _box_row(f"  Протокол: {CYAN}{awg_protocol_label(_pv)}{NC}")

        # Режим маршрутизации: exit-all (весь трафик через exit) или
        # обычный RU-split (RU-сети напрямую с entry)
        if awgs_cascade_exit_all(state):
            _box_row(f"  Режим: {GREEN}весь трафик через exit{NC} (RU-сети тоже)")
        else:
            _box_row(f"  Режим: RU-напрямую / зарубеж — exit (split-tunnel)")

        # Проверяем awg1 (туннель к AWG1)
        r = core._run(["systemctl", "is-active", "awg-quick@awg1"],
                      capture=True, check=False)
        awg1_active = r.stdout.strip() == "active"
        status_str = f"{GREEN}active{NC}" if awg1_active else f"{RED}inactive{NC}"
        _box_row(f"  awg-quick@awg1:      {status_str}")

        # Проверяем routing-юнит
        r = core._run(["systemctl", "is-active", "awg-cascade-routing"],
                      capture=True, check=False)
        rt_active = r.stdout.strip() == "active"
        status_str = f"{GREEN}active{NC}" if rt_active else f"{RED}inactive{NC}"
        _box_row(f"  awg-cascade-routing: {status_str}")

        # Проверяем ipset (в exit-all не участвует в маршрутизации, но
        # остаётся загруженным — мгновенный откат режима)
        _ipset_note = (f" {DIM}(не участвует в маршрутизации — exit-all){NC}"
                       if awgs_cascade_exit_all(state) else "")
        _n = awgs_cascade_ipset_entries()
        if _n > 0:
            _col = GREEN if _n >= 100 else YELLOW
            _box_row(f"  ipset {AWGS_IPSET_NAME}: {_col}{_n} сетей{NC}{_ipset_note}")
            if _n < 100:
                _box_row(f"  {YELLOW}⚠ подозрительно мало сетей (<100) — "
                         f"ru.zone неполный, обновите (пункт 3){NC}")
        else:
            _box_row(f"  ipset {AWGS_IPSET_NAME}: {RED}ПУСТ / не загружен{NC}")
            if not awgs_cascade_exit_all(state):
                # Инцидент 19.11: пустое множество в '! --match-set'
                # матчит ВСЁ — весь клиентский трафик через exit,
                # неотличимо от включённого пункта 7. Говорим прямо.
                _box_row(f"  {RED}⚠ RU-сплит ФАКТИЧЕСКИ НЕ РАБОТАЕТ: весь клиентский{NC}")
                _box_row(f"  {RED}трафик идёт через exit (RU-сайты видят exit-IP) —{NC}")
                _box_row(f"  {RED}выглядит, как будто пункт 7 включён, хотя он выключен.{NC}")
                _box_row(f"  {RED}Причина: ipset пуст (ru.zone не загружен). Лечение:{NC}")
                _box_row(f"  {RED}пункт 3 — обновить ru.zone, или положите /root/ru.zone.{NC}")

        # Диагностика формы mark-правила (split-режим, без LB): в mangle
        # PREROUTING awg0-марка обязана нести '! --match-set
        # awg_ru_networks'; blanket-хвост (конкурирующая марка от
        # прежнего режима/версии) = весь трафик через exit (инцидент 19.11)
        if not awgs_cascade_exit_all(state):
            try:
                from .awg_cascade_lb import lb_is_on
                _lb_on = lb_is_on()
            except Exception:
                _lb_on = False
            if not _lb_on:
                r = core._run(["iptables", "-t", "mangle", "-S", "PREROUTING"],
                              capture=True, check=False)
                _bad = [l for l in (r.stdout or "").splitlines()
                        if "-i awg0" in l and "-j MARK" in l
                        and AWGS_IPSET_NAME not in l]
                if _bad:
                    _box_row(f"  {RED}⚠ mark-правило НЕ в split-форме (без RU-исключения):{NC}")
                    _box_row(f"  {RED}{' '.join(_bad[0].split())}{NC}")
                    _box_row(f"  {RED}→ весь клиентский трафик маркируется → exit. Лечение:{NC}")
                    _box_row(f"  {RED}systemctl restart awg-cascade-routing{NC}")

        # Выход к AWG1
        _box_row(f"  Exit host: {state.get('cascade_peer_host', '?')}")
        _box_row(f"  Exit port: {state.get('cascade_peer_port', '?')}")
        _box_row(f"  Exit subnet: {state.get('cascade_subnet', '?')}")

        # мульти-exit каскад
        exits = _awgs_cascade_exits_load()
        if len(exits) > 1 or state.get(AWGS_CASCADE_ACTIVE_KEY):
            _active = _awgs_cascade_active_name(exits, state)
            _box_sep()
            _box_row(f"  Exit-ноды ({len(exits)}), активный: "
                     f"{CYAN}{_active or '—'}{NC}")
            for e in exits:
                mark = f"{GREEN}●{NC}" if e.get("name") == _active else f"{DIM}○{NC}"
                _box_row(f"    {mark} {e.get('name')} — {e.get('endpoint')}:"
                         f"{e.get('port')} ({e.get('protocol_version', '2.0')})")
            age = awgs_cascade_handshake_age()
            if age is not None:
                _box_row(f"    handshake awg1: {age} сек назад")
            r = core._run(["systemctl", "is-active",
                           "awg-cascade-failover.timer"],
                          capture=True, check=False)
            timer_on = (r.stdout or "").strip() == "active"
            _box_row(f"    failover-таймер: "
                     f"{GREEN}active{NC}" if timer_on
                     else f"{DIM}off{NC}")

        # B4-сплит (краткая строка статуса)
        try:
            from . import awg_b4_split
            _sp = awg_b4_split.status_info()
            _box_sep()
            if _sp["enabled"]:
                _box_row(f"  B4-сплит:    {GREEN}ВКЛЮЧЁН{NC} — "
                         f"{_sp['sets_selected']} сетов / "
                         f"{_sp['domains']} доменов → "
                         f"{GREEN}{_sp['ipset']}{NC} IP (b4 напрямую)")
            else:
                _box_row(f"  B4-сплит:    {DIM}выключен{NC}")
        except Exception:
            pass

        # Split-direction (краткая строка статуса; полная — меню 8 → 5)
        try:
            from .awg_split_direction import split_state_get
            _sbox = split_state_get(state)
            if _sbox.get("endpoint"):
                _on = "ВКЛЮЧЁН" if _sbox.get("enabled") else "выключен"
                _col = GREEN if _sbox.get("enabled") else DIM
                _box_row(f"  Split-direction: {_col}{_on}{NC} — "
                         f"out:{_sbox.get('port_out', '?')} / "
                         f"in:{_sbox.get('port_in', '?')} "
                         f"({_sbox.get('endpoint')})")
        except Exception:
            pass

    elif role == "exit":
        from .awg_protocol import awg_protocol_label
        _pv = state.get("protocol_version", "2.0")
        _box_row(f"  Протокол: {CYAN}{awg_protocol_label(_pv)}{NC}")

        # Просто проверяем, что standalone AWG активен
        from .awg_apply import awgs_service_status
        status = awgs_service_status()
        status_str = f"{GREEN}active{NC}" if status["active"] else f"{RED}inactive{NC}"
        _box_row(f"  awg-quick@awg0: {status_str}")

        # Показываем cascade_entry пира
        from .awg_state import awgs_state_peer_find
        peer = awgs_state_peer_find(AWGS_CASCADE_ENTRY_PEER)
        if peer:
            _box_row(f"  Cascade entry peer: {GREEN}создан{NC} ({peer.get('client_ip', '?')})")
        else:
            _box_row(f"  Cascade entry peer: {RED}не найден{NC}")

    _box_bottom()


def awgs_cascade_routing_regen_lb() -> bool:
    """Перегенерировать awg-routing.sh с учётом LB-режима.

    Обёртка для awg_cascade_lb (activate/resync): create_routing_script
    сам ветвится — lb on → LB-форма (диспетчер + пер-слот), off →
    обычная каскадная форма.
    """
    # локальный импорт (паттерн routing_script_regen в awg_b4_split):
    # на уровне модуля имени нет — NameError проявлялся только на живой
    # ноде с allow_ipv6_tunnel=True (короткое замыкание скрывало от теста)
    from .awg_net_common import awg_v6_ula_from_subnet
    st = awgs_state_load()
    subnet = st.get("cascade_subnet") or AWGS_DEFAULT_SUBNET
    v6 = awg_v6_ula_from_subnet(subnet) if st.get("allow_ipv6_tunnel") else ""
    _awgs_cascade_create_routing_script(subnet, subnet_v6=v6)
    return True


def awgs_cascade_set_exit_all(enabled: bool) -> bool:
    """Включить/выключить режим «весь трафик через exit» (RU-сети тоже).

    Запрос владельца 14.11: «сейчас каскад настроен так, что ру-трафик
    идет напрямую с ру-ноды, а зарубежный - через exit ноду. надо так,
    чтобы все шло через exit». Мгновенный переключатель (без переезда
    туннелей): state['cascade_exit_all'] → apply_iptables (сам ветвится
    в LB-диспетчер при lb on) → перегенерация awg-routing.sh → рестарт
    awg-cascade-routing. ipset/cron ru.zone не трогаем — обратное
    переключение тоже мгновенное.

    Возвращает True при успехе. Роль обязана быть entry (переключать
    маршрутизацию клиентов можно только на входной ноде).
    """
    core = _core_module()
    state = awgs_state_load()
    if state.get("cascade_role") != "entry":
        core.warn("Режим «весь трафик через exit» применим только к "
                  "entry-ноде каскада (этот сервер принимает клиентов)")
        return False

    state["cascade_exit_all"] = bool(enabled)
    if not awgs_state_save(state):
        core.warn("Не удалось сохранить state — режим не переключён")
        return False

    # параметры каскада из state (канон routing_script_regen в b4_split)
    from .awg_net_common import awg_v6_ula_from_subnet
    subnet = state.get("cascade_subnet") or AWGS_DEFAULT_SUBNET
    v6 = awg_v6_ula_from_subnet(subnet) if state.get("allow_ipv6_tunnel") else ""

    # apply сам ветвится: LB on → lb_dispatcher_install (хук с учётом
    # exit_all), off → обычный каскадный MARK-путь; create_script
    # аналогично (LB-форма/обычная, RU-исключение по режиму)
    _awgs_cascade_apply_iptables(subnet, subnet_v6=v6)
    _awgs_cascade_create_routing_script(subnet, subnet_v6=v6)
    core._run(["systemctl", "restart", "awg-cascade-routing"],
              check=False, quiet=True)

    # Split-direction жив поверх каскадных правил: его mark-правило
    # зеркалит форму RU-исключения (вкл/выкл exit-all меняет её) —
    # перегенерируем split-скрипт, чтобы формы не разъехались (две
    # конкурирующие MARK-цепи = последняя затирает fwmark).
    try:
        from .awg_split_direction import split_is_on, split_apply_entry
        if split_is_on():
            split_apply_entry()
    except Exception:
        pass
    return True
