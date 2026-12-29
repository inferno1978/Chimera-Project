"""
chimera/modules/warp.py
───────────────────────────────────────────────────────────────────────────────
Cloudflare WARP — нативная связка WireGuard + wgcf (без официального warp-cli).

  • Режимы маршрутизации: full (весь трафик), selective (выбранные IP/домены),
    runet (только заблокированные в РФ ресурсы).
  • Переключение режимов — исключительно через `ip route`, БЕЗ перезапуска
    wg-quick (интерфейс поднимается один раз, конфиг использует Table = off,
    поэтому wg-quick никогда не трогает основную таблицу маршрутизации сам).
  • SSH-сессия пользователя и сам Cloudflare-эндпоинт всегда вне туннеля
    (защита через явные маршруты к реальному, захваченному до WARP, шлюзу;
    перед FULL набор защищаемых IP пересобирается по ЖИВЫМ SSH-сессиям
    — ss/who/env, см. _refresh_ssh_protection_set; on-link дефолтный
    маршрут без via тоже поддерживается — см. _capture_original_route).
  • Фоновый ререзолв доменов в режиме selective — cron */5 мин,
    атомарная синхронизация state.json через fcntl.flock с перечитыванием
    файла перед записью (не затирает UUID пользователей Xray и прочие ключи
    ядра, изменённые конкурентно).
  • ПРОВЕРКА/ПРИМЕНЕНИЕ ENDPOINT (bug 1.4): WireGuard-эндпоинты WARP
    работают ТОЛЬКО по UDP, поэтому TCP-connect ничего не говорит об их
    живости (на части хостингов TCP к портам WARP молча дропается при
    полностью рабочем UDP). Авторитетная проба — свежий WireGuard-handshake:
    `wg set` кандидата на живом интерфейсе wg-warp (runtime-only, конфиг и
    маршруты не трогаются, исходный endpoint гарантированно
    восстанавливается), см. _probe_endpoint_handshake. Массовый RTT-скан
    (_tcp_probe) остаётся дешёвым ПРЕДФИЛЬТРОМ для ранжирования кандидатов,
    а не вердиктом. При недоступности wg-утилит/ключей проба честно
    деградирует в «не можем проверить», а не в ложное «эндпоинт не отвечает».
  • ДИАГНОСТИКА SELECTIVE-ЦЕЛЕЙ (Google AI / Gemini, bug 1.4): два
    принципиально разных класса отказа разделяются явно — «эндпоинт
    недоступен: WireGuard handshake не проходит» (UDP-путь мёртв → другой
    эндпоинт/порт из пула) и «туннель жив (warp=on), но целевой сервис
    отвергает выходной IP Cloudflare» (антифрод/гео-блок Anycast-пула →
    смена выхода, а для Google AI — часто непригодность WARP в принципе,
    обход через DNS-решения AdGuard Home). См. _diagnose_selective_target.
    Резолв доменов SELECTIVE — DoH-первым (свежие A-записи мимо локального
    кэша, критично для ротируемых IP Google), отказ резолва — явное
    предупреждение, а не тихая установка пустых правил.

Точка входа из _core.py (НЕ ИЗМЕНЯТЬ — единственная точка интеграции с ядром):
    from chimera.modules.warp import do_manage_warp

───────────────────────────────────────────────────────────────────────────────
АРХИТЕКТУРНОЕ ЗАМЕЧАНИЕ (циклический импорт, важно для любого, кто будет
править этот файл):

_core.py импортирует `do_manage_warp` из этого модуля на верхнем уровне —
ДО того, как в _core.py определены command_exists(), log_to_file(),
_pkg_install(), STATE_FILE и сами глобали WARP_*. Поэтому ЛЮБОЙ top-level
`from chimera._core import ...` в этом файле гарантированно упадёт
с ImportError (partially initialized module) уже на старте инсталлятора.
Решение — отложенное (lazy) разрешение имён ядра в момент фактического
вызова через `_core_module()`, а не в момент импорта.

ПОЛНАЯ АВТОНОМНОСТЬ: модуль НЕ требует никаких изменений в _core.py.
Используются только то, что там уже реально есть и так: STATE_FILE,
log_to_file(), command_exists(), _pkg_install(). Чтение/запись WARP_*
состояния в state.json модуль выполняет полностью сам — см.
_warp_state_load_autonomously() / _warp_state_save_autonomously() ниже —
через явный маппинг JSON-ключ ⇄ имя глобали ядра (_WARP_STATE_MAP), а НЕ
слепым сканированием vars(core): под префиксом WARP_ в _core.py помимо
шести нужных ключей лежат WARP_MDM_FILE / WARP_SERVICE_FILE (Path-объекты,
не сериализуются в JSON) и унаследованные от старого warp-cli SSH-namespace
константы (WARP_SSH_NAMESPACE и т.п.) — слепой сбор всех WARP_*-атрибутов
уронил бы json.dumps() и тихо проглотил ошибку сохранения на каждом вызове.
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import platform
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

# При запуске файла НАПРЯМУЮ (`python3 .../warp.py --sync` из cron,
# `python3 .../warp.py --auto-rollback` из нашего systemd-run watchdog)
# Python кладёт в sys.path[0] каталог самого файла
# (.../chimera/modules), а НЕ корень проекта — относительный
# импорт пакета chimera ниже падает с ModuleNotFoundError ДО
# того, как успевает выполниться даже блок `if __name__ == "__main__":`
# в конце файла (этот импорт — на верхнем уровне модуля, выполняется при
# любом способе запуска, а не только при `import warp`). Подтверждено
# трассировкой из journalctl у Ивана: ровно эта строка импорта и падала.
# Вычисляем корень проекта от пути самого файла (а не хардкодим
# конкретную инсталляцию типа /opt/chimera — как сделано в
# fragment_watchdog.py, что ломается при другом пути установки): warp.py
# лежит в <root>/chimera/modules/warp.py, поэтому
# parent.parent.parent — это <root> при любой инсталляции.
if __name__ == "__main__":
    _project_root = Path(__file__).resolve().parent.parent.parent
    if str(_project_root) not in sys.path:
        sys.path.insert(0, str(_project_root))

from chimera.modules.box_renderer import (
    _box_top, _box_row, _box_sep, _box_bottom, _get_box_width,
    RED, GREEN, BLUE, CYAN, YELLOW, DIM, NC,
)

# Курируемые auto-update списки доменов (itdoginfo/allow-domains) — модуль
# полностью автономен (собственный кэш, собственный cron), warp.py только
# подмешивает его домены в SELECTIVE-режим через get_enabled_curated_domains().
# См. chimera/modules/warp_curated_lists.py — там же вся логика
# скачивания/кэширования и подменю управления (do_manage_curated_lists).
from chimera.modules.warp_curated_lists import (
    get_enabled_curated_domains,
    get_enabled_list_domains,
    do_manage_curated_lists,
)

# Пулы сканирования /24 с автообновлением из апстрима vernette/warpscout
# (pools.go → кэш → cron 04:23): модуль автономен, как и курируемые списки.
# WARP_SCAN_RANGES ниже — алиас статического офлайн-базиса из него; скан
# берёт ЭФФЕКТИВНЫЙ набор через get_scan_ranges() (живые пулы warpscout +
# статические CF), ensure_pools_ready() дергается перед интерактивными
# сканами. См. chimera/modules/warp_scan_pools.py.
from chimera.modules.warp_scan_pools import (
    STATIC_SCAN_RANGES as WARP_SCAN_RANGES,
    get_scan_ranges,
    get_scan_ranges_v6,
    ensure_pools_ready,
    scan_pools_auto,
    do_manage_scan_pools,
)


# =============================================================================
#  ОТЛОЖЕННАЯ ПРИВЯЗКА К ЯДРУ (_core.py) — см. архитектурное замечание выше
# =============================================================================
def _core_module():
    """Возвращает модуль chimera._core, импортируя его лениво.

    При запуске через cron (`python warp.py --sync`) этот файл выполняется
    как `__main__`, и импорт `chimera._core` отрабатывает как
    обычный, без всякой цикличности (это другой процесс, другой граф
    импортов). При вызове из самого инсталлятора (do_manage_warp() уже
    вызван из полностью загруженного _core.py) модуль уже находится в
    sys.modules, и импорт — это просто бесплатный lookup.
    """
    import importlib
    return importlib.import_module("chimera._core")


# Ленивая загрузка state.json — один раз на процесс (см. ниже).
_STATE_LAZY_LOADED = False


def _ensure_state_loaded_once() -> None:
    """Гарантирует, что глобали ядра WARP_* подняты с диска ДО первой
    мутации/чтения состояния в ЭТОМ процессе.

    ЗАЧЕМ (инцидент 29.12.2026, класс «save без load»): cron-процессы
    (страж туннеля, exit-toggle, пул) стартуют с дефолтами ядра; их потоки
    завершаются _warp_state_save_autonomously(), который пишет ВСЕ ключи
    _WARP_STATE_MAP из глобалей — и без загрузки на диск попадали ДЕФОЛТЫ:
    warp_ssh_ip / warp_protect_ips владельца затирались пустыми значениями
    после каждого heal/apply, сделанного стражем (ядро-маршруты при этом
    переживали всё — «самовосстановление» доступа владельца). Явный load
    вызывали только do_manage_warp() / --sync / --auto-rollback; страж —
    НЕТ. Теперь ЛЮБОЙ процесс видит дисковые значения до первой мутации:
    _state_set поверх поднятого состояния меняет ровно свой ключ, save
    пишет корректный слепок. Явные load в TUI/--sync/--auto-rollback не
    ломаются (повторный load идемпотентен: те же значения с диска в те же
    глобали). Битый/нечитаемый state не ломает мутацию — молча пропускаем
    (канон модуля: сбой state — не причина падать)."""
    global _STATE_LAZY_LOADED
    if _STATE_LAZY_LOADED:
        return
    _STATE_LAZY_LOADED = True
    try:
        _warp_state_load_autonomously()
    except Exception:  # noqa: BLE001 — state — зеркало, не источник истины
        pass


def _state_get(name: str, default=None):
    """Читает глобаль WARP_* из _core.py (единственное реальное хранилище).
    Первый вызов в процессе поднимает state.json с диска (см.
    _ensure_state_loaded_once)."""
    _ensure_state_loaded_once()
    return getattr(_core_module(), name, default)


def _state_set(name: str, value) -> None:
    """Пишет глобаль WARP_* в _core.py (единственное реальное хранилище).
    Первый вызов в процессе поднимает state.json с диска (см.
    _ensure_state_loaded_once) — мутация ложится ПОВЕРХ дисковых значений,
    а не поверх дефолтов свежего импорта."""
    _ensure_state_loaded_once()
    setattr(_core_module(), name, value)


def info(msg: str) -> None:
    print(f"{CYAN}[INFO]{NC}  {msg}")
    _core_module().log_to_file("INFO", msg)


def success(msg: str) -> None:
    print(f"{GREEN}[OK]{NC}    {msg}")
    _core_module().log_to_file("SUCCESS", msg)


def warn(msg: str) -> None:
    print(f"{YELLOW}[WARN]{NC}  {msg}")
    _core_module().log_to_file("WARN", msg)


def command_exists(cmd: str) -> bool:
    return _core_module().command_exists(cmd)


def _pkg_install(*pkgs: str) -> None:
    _core_module()._pkg_install(*pkgs)


# =============================================================================
#  АВТОНОМНАЯ ПЕРСИСТЕНТНОСТЬ WARP_* СОСТОЯНИЯ — без изменений в _core.py
# =============================================================================
# Явный маппинг JSON-ключ (state.json) ⇄ имя глобали ядра. НЕ простой
# .upper()/.lower(): исторически "warp_ssh_ip" ⇄ "WARP_SSH_CLIENT_IP" (а не
# "WARP_SSH_IP"). Маппинг также служит белым списком — иначе пришлось бы
# слепо собирать все атрибуты ядра с префиксом WARP_, среди которых есть
# несериализуемые Path-объекты (WARP_MDM_FILE, WARP_SERVICE_FILE) и мусор
# от старого warp-cli SSH-namespace подхода (WARP_SSH_NAMESPACE и т.п.) —
# см. подробности в шапке файла.
_WARP_STATE_MAP: tuple[tuple[str, str], ...] = (
    ("warp_installed",      "WARP_INSTALLED"),
    ("warp_connected",      "WARP_CONNECTED"),
    ("warp_mode",           "WARP_MODE"),
    ("warp_ssh_ip",         "WARP_SSH_CLIENT_IP"),
    ("warp_custom_ips",     "WARP_CUSTOM_IPS"),
    ("warp_custom_domains", "WARP_CUSTOM_DOMAINS"),
    ("warp_active_routes",  "WARP_ACTIVE_ROUTES"),
    # Дополнительные IP для host-маршрутной защиты при FULL (кейс «этот
    # сервер — Exit-нода каскада»: IP Entry-ноды должен уходить мимо
    # wg-warp, иначе split-default уведёт связь Entry↔Exit в туннель и
    # разорвёт каскад). Персистентно: при следующем FULL из меню WARP
    # (без явного аргумента protect_ips) защита Entry-IP сохраняется.
    ("warp_protect_ips",    "WARP_PROTECT_IPS"),
    # PersistentKeepalive (меню WARP → 13): без этой пары пункт меню делал
    # _state_set + save, но маппинг молча выкидывал ключ — после рестарта
    # процесса persistent_keepalive() возвращался к дефолту 25, а
    # warp_pool._build_conf_from_account ребилдил конфиги ротации с дефолтом
    # вместо пользовательского значения (сам wg-warp.conf значение хранил,
    # но любой НОВЫЙ конфиг — установщик/ротация — брал дефолт).
    ("warp_keepalive",      "WARP_KEEPALIVE"),
)


def _ensure_state_file() -> bool:
    """Создаёт core.STATE_FILE (и родительский каталог), если он ещё не
    существует — с пустым {}.

    НАЙДЕННЫЙ БАГ (не внесён этой правкой, но обнаружен и исправлен ею):
    _warp_state_save_autonomously() и обе новые функции
    _endpoint_cache_save()/_endpoint_history_add() проверяли
    `core.STATE_FILE.exists()` и просто молча выходили, если файла нет —
    то есть на сервере, где state.json ещё не создан какой-то другой
    частью установщика (например, при изолированном запуске/тестировании
    одного модуля WARP без полного прохождения установки Xray), ЛЮБАЯ
    персистентность WARP молча отключалась: ни режим, ни SSH IP, ни
    кастомные списки, ни кэш/история Endpoint никогда не попадали на диск,
    без единой ошибки — `warn()` даже не вызывался, потому что код просто
    возвращался раньше любой проверки. Подтверждено логом
    /var/log/chimera.log: «state.json не найден — кэш Endpoint не
    сохранён» повторялось при каждом сканировании.

    Возвращает True, если файл существует или был успешно создан."""
    core = _core_module()
    if core.STATE_FILE.exists():
        return True
    try:
        core.STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        core.STATE_FILE.write_text("{}")
        core.STATE_FILE.chmod(0o600)
        warn(f"{core.STATE_FILE} не существовал — создан пустой ({{}}).")
        return True
    except Exception as e:
        warn(f"Не удалось создать {core.STATE_FILE}: {type(e).__name__}: {e}")
        return False


def _warp_state_load_autonomously() -> None:
    """Читает core.STATE_FILE напрямую и раскладывает известные warp_*
    ключи по глобалям ядра (setattr). Не требует НИЧЕГО, кроме уже
    существующего в _core.py STATE_FILE."""
    core = _core_module()
    if not core.STATE_FILE.exists():
        return
    try:
        state = json.loads(core.STATE_FILE.read_text())
    except Exception:
        return
    for json_key, attr_name in _WARP_STATE_MAP:
        if json_key in state:
            setattr(core, attr_name, state[json_key])


def _warp_state_save_autonomously() -> None:
    """Атомарно сохраняет текущие WARP_*-глобали ядра в core.STATE_FILE.

    Сама открывает файл в 'r+', блокирует через fcntl.flock(LOCK_EX),
    перечитывает содержимое непосредственно перед записью (чтобы не
    затереть UUID пользователей Xray или другие ключи ядра, изменённые
    конкурентно), обновляет только свои warp_*-ключи и пишет обратно.
    Никакой логики в _core.py для этого не требуется."""
    core = _core_module()
    if not _ensure_state_file():
        return
    import fcntl
    try:
        with core.STATE_FILE.open("r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                content = f.read()
                state = json.loads(content) if content else {}
                for json_key, attr_name in _WARP_STATE_MAP:
                    state[json_key] = getattr(core, attr_name, None)
                f.seek(0)
                f.truncate()
                f.write(json.dumps(state, indent=2, ensure_ascii=False))
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
    except Exception as e:
        warn(f"Не удалось сохранить WARP state: {e}")


# =============================================================================
#  КОНСТАНТЫ
# =============================================================================
WG_INTERFACE        = "wg-warp"
WG_SERVICE          = f"wg-quick@{WG_INTERFACE}"
WG_CONFIG           = Path("/etc/wireguard/wg-warp.conf")
# Транспорт WARP-over-AmneziaWG (warp_awg.py): маскировка ТОГО ЖЕ wg-warp
# под AmneziaWG-обфускацию — интерфейс/конфиг/ключи не меняются, меняется
# бинарь (awg), тип kernel-link (amneziaawg) и systemd-юнит. Юнит —
# ОТДЕЛЬНЫЙ, с ЯВНЫМ путём к конфигу: пакетный awg-quick@.service ищет
# конфиги только в /etc/amnezia/amneziawg/ (паттерн Mode B awg_transport),
# наш конфиг живёт в /etc/wireguard/ — шаблонный юнит его не найдёт.
AWG_WARP_SERVICE    = "chimera-warp-awg.service"
TRANSPORT_LABEL_WG  = "WARP (kernel WG)"
TRANSPORT_LABEL_AWG = "WARP-over-AmneziaWG"
# Аккаунт wgcf, переживший удаление: Cloudflare жёстко лимитирует число
# РЕГИСТРАЦИЙ с одного IP (429 Too Many Requests — анонимный POST /reg,
# окно от минут до часов, датацентровые IP делят лимит с соседями), а
# `wgcf generate` работает от существующего account.toml через
# авторизованный GET — без лимита. Пока файл на месте, переустановка
# вообще не регистрируется заново (install_warp, uninstall_warp).
WGCF_ACCOUNT_FILE   = Path("/etc/wireguard/wgcf-account.toml")
CRON_FILE           = Path("/etc/cron.d/warp-selective-sync")
ORIG_ROUTE_FILE     = Path("/etc/warp-original-route.conf")
MODULE_PATH         = Path(__file__).resolve()
CRON_SYNC_INTERVAL  = "*/5 * * * *"

MODE_FULL           = "full"
MODE_SELECTIVE      = "selective"
MODE_RUNET          = "runet"
VALID_MODES         = (MODE_FULL, MODE_SELECTIVE, MODE_RUNET)

# Commit-confirm для режима FULL (см. блок ниже "COMMIT-CONFIRM"): единственный
# режим, который трогает дефолтный маршрут и поэтому единственный, способный
# оборвать текущую SSH-сессию. Таймаут — компромисс между "успеть набрать y"
# по живому каналу и "не сидеть полпути к разрыву дольше необходимого".
COMMIT_CONFIRM_TIMEOUT = 45  # секунд на подтверждение после применения FULL
ROLLBACK_UNIT          = "warp-commit-confirm"  # имя transient systemd-юнита

# Версия wgcf без буквы 'v' — именно так называется бинарник в релизе
# (тег v2.2.31 → файл wgcf_2.2.31_linux_amd64, БЕЗ расширения .tar.gz и
# БЕЗ буквы 'v' в имени файла — подтверждено напрямую по странице релизов
# ViRb3/wgcf; оба прототипа ошибались в этом по-разному).
WGCF_FALLBACK_VERSION = "2.2.31"
WGCF_API_TIMEOUT      = 3  # секунд
# Ретраи регистрации при 429: Cloudflare редко отпускает лимит быстрее
# пары минут, но короткий автоповтор ловит «мягкие» окна и соседние
# всплески — ждать дольше 90 с внутри TUI не осмысленно (см. бокс
# _show_register_error: ждать 30–60 минут надёжнее руками).
WGCF_429_RETRIES = 2      # доп. попытки сверх первой
WGCF_429_WAITS   = (30, 60)  # паузы перед доп. попытками, сек

# Подсети Telegram + Meta для режима RUNET (runetfreedom / публичные RIPE-данные)
RUNET_CIDRS = [
    "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22",
    "91.108.56.0/22", "149.154.160.0/20", "31.13.24.0/21", "31.13.32.0/17",
    "157.240.0.0/16", "103.4.96.0/22",
]


# =============================================================================
#  ENDPOINT WARP — МЕНЕДЖЕР УЗЛА ПОДКЛЮЧЕНИЯ (Anycast Cloudflare)
# =============================================================================
# Термин "Endpoint" / "узел подключения" умышленно НЕ называется "регионом":
# Cloudflare WARP работает через Anycast — один и тот же физический узел
# может обслуживать разные географии, и наоборот.
WG_CONFIG_ENDPOINT_BACKUP = Path("/etc/wireguard/wg-warp.conf.endpoint-backup")

# УТ-12: единый список портов — используется и при массовом сканировании,
# и при точечном зонде конкретного (текущего/ручного/исторического) Endpoint.
# Багрепорт 16.12.2026 («сканировать по всем портам»): полный официальный
# список UDP-портов Cloudflare WARP из документации Cloudflare One (59, по
# возрастанию) —
# https://developers.cloudflare.com/cloudflare-one/connections/connect-devices/warp/warp-modes/
# Прежние 27 портов (2408 + чередные + 500/1701/4500) покрывали не все
# хостинги: CF держит WARP и на 8886, и на 6666, и на 1010 — скан обязан
# видеть их все. 1701 (L2TP) и 4500 (IPsec NAT-T) — legacy, входят в
# официальный список и остаются на хостингах, где WARP ходит через них.
WARP_SCAN_PORTS: tuple[int, ...] = (
    500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934,
    939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018,
    1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506, 3138, 3476,
    3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 6107, 6526, 6666,
    7156, 7493, 7600, 8262, 8530, 8552, 8600, 8601, 8662, 8854, 8886,
)

# Диапазоны для автоматического поиска (п.2 ТЗ). Определение ВЫНЕСЕНО в
# chimera/modules/warp_scan_pools.py (STATIC_SCAN_RANGES — офлайн-базис):
# эффективный набор скана теперь live-набор — get_scan_ranges() (пулы
# warpscout, автообновляемые cron'ом, + статические CF, которых у апстрима
# нет). Алиас выше сохраняет имя для старых ссылок/тестов.
# Охват v4 поднят 2–4 → 3–6 хостов на /24 (багрепорт 16.12.2026 «наверняка»):
# Anycast — весь /24 не нужен, но на потеристых хостингах зонд 2 адресов
# иногда не встречал ни одного отвечающего.
WARP_HOSTS_PER_SUBNET = (3, 6)  # случайно 3–6 хостов на /24 (Anycast — весь /24 не нужен)
# v6-цели: случайные адреса внутри каждого пула /48 (блок poolsV6 warpscout
# + статика CF, см. get_scan_ranges_v6). /48 — anycast, весь /48 не нужен.
WARP_V6_HOSTS_PER_POOL = (3, 6)  # случайных адресов в каждом v6-пуле (/48 — anycast, весь /48 не нужен)


def _build_fallback_endpoints() -> tuple[str, ...]:
    """Fallback-список (п.1 ТЗ): фиксированные адрес:порт + .1/.10/.100 из
    каждого дополнительного диапазона. Вычисляется один раз при импорте
    модуля через ipaddress (stdlib) — не хардкодим расчётные адреса."""
    import ipaddress
    fixed = (
        "engage.cloudflareclient.com:2408",
        "162.159.192.1:2408", "162.159.193.1:500", "162.159.195.1:1701",
        "162.159.204.1:894", "162.159.239.1:4500",
    )
    extra_ranges = (
        "188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
        "188.114.100.0/24", "188.114.101.0/24", "188.114.102.0/24", "188.114.103.0/24",
        "188.114.104.0/24", "188.114.105.0/24", "188.114.106.0/24", "188.114.107.0/24",
        "172.65.4.0/24", "172.65.32.0/24",
        "104.16.10.0/24", "104.17.10.0/24",
    )
    generated: list[str] = []
    for cidr in extra_ranges:
        net = ipaddress.ip_network(cidr, strict=False)
        base = int(net.network_address)
        for suffix, port in ((1, 2408), (10, 500), (100, 2408)):
            generated.append(f"{ipaddress.ip_address(base + suffix)}:{port}")
    return fixed + tuple(generated)


WARP_FALLBACK_ENDPOINTS: tuple[str, ...] = _build_fallback_endpoints()

ENDPOINT_TCP_TIMEOUT          = 1.5   # сек, уровень 1 (массовый TCP-connect, УТ-3)
ENDPOINT_ICMP_TIMEOUT         = 1.0   # сек, уровень 2 (ICMP ping, если разрешён)
ENDPOINT_SWITCH_THRESHOLD_MS  = 30    # УТ-4: переключать, если RTT нового ≤ RTT текущего − 30мс
ENDPOINT_HISTORY_MAX          = 10    # УТ-6: не более 10 записей
HANDSHAKE_WAIT_ACTIVE_SEC     = 15    # УТ-2, этап 1: дождаться active ( 5→15, для ТСПУ)
HANDSHAKE_SETTLE_SEC          = 5     # УТ-2, этап 3: пауза перед проверкой ( 3→5)
HANDSHAKE_CURL_TIMEOUT        = 12    # УТ-2, этап 2: таймаут генерации трафика ( 5→12, для ТСПУ)
HANDSHAKE_VERIFY_RETRIES      = 3     #  кол-во попыток генерации трафика

# ── Авторитетная handshake-проба Endpoint (bug 1.4) ──────────────────────
# Эндпоинты WARP — UDP-only WireGuard; TCP-connect ничего не доказывает
# (см. докстринг _probe_endpoint_handshake). Проба ставит кандидата через
# `wg set` на ЖИВОМ интерфейсе wg-warp и ждёт свежий latest-handshake.
# Окно ≥2×REKEY_TIMEOUT WireGuard (5 с): ретрансмит initiation уходит
# РОВНО на 5-й секунде — окно 5 с закрывалось ДО него, и живые эндпоинты
# на lossy-путях систематически получали «dead» (корень кейса «везде
# одинаковый варнинг»). 12 с покрывает два ретрансмита — тот же канон,
# что у движка здоровья (warp_endpoint_health.HANDSHAKE_WINDOW_SEC).
ENDPOINT_HANDSHAKE_WAIT_SEC   = 12.0  # сек, bounded-ожидание handshake с кандидатом (≥2×REKEY)
ENDPOINT_HANDSHAKE_RETRIES    = 2     # попыток (между ними пир пересоздаётся —
                                    # свежий initiation, не ждём REKEY_AFTER_TIME)
ENDPOINT_HANDSHAKE_POLL_SEC   = 0.5   # сек, интервал опроса latest-handshakes
ENDPOINT_RESTORE_WAIT_SEC     = 5.0   # сек, bounded-ожидание handshake ИСХОДНОГО endpoint при восстановлении
WG_IFACE_WAIT_SEC             = 10.0  # сек, ожидание появления интерфейса после systemctl start
WG_HANDSHAKE_FRESH_SEC        = 180   # handshake свежее 3 мин → туннель жив (REKEY_AFTER_TIME ~120 с)

# ── Резолв доменов SELECTIVE (bug 1.4): DoH-первым, честные отказы ───────
DOH_RESOLVE_TIMEOUT           = 4     # сек на каждый DoH-запрос (curl)
SELECTIVE_PROBE_HTTP_TIMEOUT  = 10    # сек, HTTPS-проба SELECTIVE-цели через туннель


# =============================================================================
#  ЕДИНАЯ ОБЁРТКА ДЛЯ SHELL-КОМАНД
# =============================================================================
def _run(
    cmd: list[str],
    capture: bool = False,
    check: bool = False,
    quiet: bool = False,
    cwd: Optional[str] = None,
    env: Optional[dict] = None,
) -> subprocess.CompletedProcess:
    """Единственная точка выполнения внешних команд в модуле.

    check=False по умолчанию (в отличие от _core._run, где check=True) —
    осознанно: большинство вызовов здесь — идемпотентные операции с `ip
    route` / systemctl, где ненулевой код возврата (маршрут уже существует,
    юнит уже остановлен) — норма, а не повод бросать исключение."""
    kw: dict = {"check": check, "cwd": cwd}
    if env:
        merged = os.environ.copy()
        merged.update(env)
        kw["env"] = merged
    if capture:
        kw.update(capture_output=True, text=True, encoding="utf-8", errors="replace")
    elif quiet:
        kw.update(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        return subprocess.run(cmd, **kw)
    except FileNotFoundError:
        if check:
            raise
        return subprocess.CompletedProcess(cmd, 127, stdout="", stderr=f"command not found: {cmd[0]}")


# =============================================================================
#  WGCF: ДИНАМИЧЕСКОЕ ОПРЕДЕЛЕНИЕ ВЕРСИИ + АРХИТЕКТУРА
# =============================================================================
def _wgcf_arch() -> str:
    arch_map = {
        "x86_64": "amd64", "amd64": "amd64",
        "aarch64": "arm64", "arm64": "arm64",
        "armv7l": "arm", "armv6l": "arm",
        "i386": "386", "i686": "386",
    }
    return arch_map.get(platform.machine().lower(), "amd64")


def _get_latest_wgcf_url() -> str:
    """Определяет URL последнего релиза wgcf через GitHub API (таймаут 3с).
    При любой ошибке — фиксированный fallback на WGCF_FALLBACK_VERSION."""
    arch = _wgcf_arch()
    fallback_tag = f"v{WGCF_FALLBACK_VERSION}"
    fallback_url = (
        f"https://github.com/ViRb3/wgcf/releases/download/"
        f"{fallback_tag}/wgcf_{WGCF_FALLBACK_VERSION}_linux_{arch}"
    )

    r = _run(
        ["curl", "-s", "--max-time", str(WGCF_API_TIMEOUT),
         "https://api.github.com/repos/ViRb3/wgcf/releases/latest"],
        capture=True, check=False,
    )
    if r.returncode == 0 and r.stdout:
        m = re.search(r'"tag_name"\s*:\s*"([^"]+)"', r.stdout)
        if m:
            tag = m.group(1)
            ver = tag[1:] if tag.startswith("v") else tag
            return f"https://github.com/ViRb3/wgcf/releases/download/{tag}/wgcf_{ver}_linux_{arch}"

    warn(f"GitHub API недоступен — используется фиксированная версия wgcf {fallback_tag}")
    return fallback_url


def _inject_table_off(raw_conf: str) -> str:
    """Добавляет `Table = off` в секцию [Interface] и убирает строки DNS =,
    чтобы wg-quick никогда не трогал основную таблицу маршрутизации сам —
    весь приём трафика в туннель выполняется явными `ip route add`."""
    lines: list[str] = []
    in_interface = False
    table_added = False
    for line in raw_conf.splitlines():
        stripped = line.strip()
        if stripped == "[Interface]":
            in_interface = True
            lines.append(line)
            continue
        if in_interface and not table_added and (stripped.startswith("[") or stripped == ""):
            lines.append("Table = off")
            table_added = True
        if stripped.startswith("DNS"):
            continue
        lines.append(line)
    if not table_added:
        lines.append("Table = off")
    return "\n".join(lines) + "\n"


# PersistentKeepalive серверного wg-warp.conf (сек; 0 = выкл).
# state-ключ WARP_KEEPALIVE, дефолт 25 — критично для stateful-фаерволов
# и NAT64-эндпоинтов: без keepalive их mapping умирает между сессиями и
# handshake виснет до первого входящего (баг-репорт 26.12.2026, пр. 3).
WARP_KEEPALIVE_DEFAULT = 25
_KEEPALIVE_LINE_RE = re.compile(r"^\s*PersistentKeepalive\s*=.*$", re.MULTILINE)


def persistent_keepalive() -> int:
    """Эффективный интервал PersistentKeepalive серверного wg-warp.conf:
    state WARP_KEEPALIVE, кламп 0..65535 (0 = выкл), мусор → дефолт.
    НИКОГДА не бросает (канон модуля: сбой state/ядра — не причина
    ломать установку/ротацию, берём дефолт)."""
    try:
        n = int(_state_get("WARP_KEEPALIVE", WARP_KEEPALIVE_DEFAULT))
    except Exception:  # noqa: BLE001 — битый state/недоступное ядро
        return WARP_KEEPALIVE_DEFAULT
    return max(0, min(65535, n))


def _ensure_persistent_keepalive(conf_text: str,
                                  interval: Optional[int] = None) -> str:
    """Идемпотентная вставка PersistentKeepalive в [Peer] серверного
    wg-конфига: interval>0 → строка с этим значением (существующая
    заменяется), 0 → строка вычищается. wg-конфиг Chimera кончается
    секцией [Peer] — дописываем в конец файла, он попадает в [Peer].

    Вызывается из install_warp и warp_pool._build_conf_from_account
    (ротация пересобирает конфиг с нуля — без этого keepalive терялся бы
    на каждом аккаунте)."""
    if interval is None:
        interval = persistent_keepalive()
    interval = max(0, min(65535, int(interval)))
    if _KEEPALIVE_LINE_RE.search(conf_text):
        conf_text = _KEEPALIVE_LINE_RE.sub(
            f"PersistentKeepalive = {interval}" if interval else "",
            conf_text)
    elif interval:
        conf_text = conf_text.rstrip("\n") + \
            f"\nPersistentKeepalive = {interval}\n"
    # вычищаем возможные пустые хвосты после удаления строки
    return conf_text.replace("\n\n\n", "\n\n")


# =============================================================================
#  ЗАХВАТ РЕАЛЬНОГО (НЕ-WARP) ДЕФОЛТНОГО МАРШРУТА — защита SSH/Endpoint
# =============================================================================
# Сохранённый на диск шлюз/интерфейс, зафиксированные ДО подключения WARP.
# Все функции, защищающие SSH и Cloudflare-эндпоинт от закольцовывания,
# ОБЯЗАНЫ читать шлюз отсюда (см. _ensure_original_route), а не пересчитывать
# `ip route show default` заново в произвольный момент — иначе после
# применения режима FULL результат такого пересчёта неотличим от случая,
# когда WARP уже перехватил маршрутизацию, и "защита" начнёт сама
# маршрутизировать защищаемый трафик обратно в туннель.
def _capture_original_route() -> Optional[tuple[Optional[str], str]]:
    """Захватывает реальный (не-WARP) дефолтный маршрут ДО подъёма туннеля.

    Поддерживает два вида дефолта (живой кейс окт.2026 №12):
      • `default via GW dev IF ...` — шлюз известен, в файл уходит MAIN_GW=GW;
      • `default dev IF ...` (on-link, БЕЗ via — так отдают часть провайдеров)
        — шлюз не выделен, пакеты уходят напрямую в линк; сохраняется только
        интерфейс (MAIN_GW пустой), защитные маршруты строятся как
        `ip route add X dev IF` без via (см. _protective_route_cmd).

    Строки с wg-warp ПРОПУСКАЮТСЯ, а не прерывают разбор: при нескольких
    дефолтных маршрутах (метрики) живой via-default может стоять после
    wg-warp-строки. Файл ORIG_ROUTE_FILE перезаписывается ТОЛЬКО при
    успешном захвате — чтобы не затирать ранее сохранённый маршрут
    показанием `ip route` из состояния, уже проглоченного туннелем.
    Возвращает (gw, dev), (None, dev) для on-link или None, если годного
    дефолта нет вовсе."""
    r = _run(["ip", "route", "show", "default"], capture=True, check=False)
    if r.returncode != 0 or not (r.stdout or "").strip():
        return None
    for line in r.stdout.splitlines():
        if WG_INTERFACE in line.lower():
            continue
        parts = line.split()
        if "dev" not in parts or parts.index("dev") + 1 >= len(parts):
            continue
        dev = parts[parts.index("dev") + 1]
        if "via" in parts and parts.index("via") + 1 < len(parts):
            gw = parts[parts.index("via") + 1]
            ORIG_ROUTE_FILE.write_text(f"MAIN_GW={gw}\nMAIN_IF={dev}\n")
            return gw, dev
        # on-link default: шлюза нет, но интерфейс известен — этого достаточно
        ORIG_ROUTE_FILE.write_text(f"MAIN_GW=\nMAIN_IF={dev}\n")
        return None, dev
    return None


def _load_original_route() -> Optional[tuple[Optional[str], str]]:
    """Читает сохранённый маршрут. gw=None — on-link дефолт (MAIN_GW пустой);
    файлы старого формата (оба ключа заполнены) читаются как раньше."""
    if not ORIG_ROUTE_FILE.exists():
        return None
    gw: Optional[str] = None
    dev: Optional[str] = None
    for line in ORIG_ROUTE_FILE.read_text().splitlines():
        if line.startswith("MAIN_GW="):
            gw = line.split("=", 1)[1].strip() or None
        elif line.startswith("MAIN_IF="):
            dev = line.split("=", 1)[1].strip()
    return (gw, dev) if dev else None


def _protective_route_cmd(cidr: str, orig_gw: Optional[str], orig_if: str,
                          family: int = 4) -> list[str]:
    """argv для `ip route add` защитного маршрута (семейно-осознанно:
    family=6 → `ip -6 route add`; вызов сам подставляет /32 для v4-хоста
    и /128 для v6 — см. _ensure_endpoint_route): через реальный шлюз
    (с onlink — почему флаг безусловен, см. докстринг _warp_apply_full_mode)
    либо, для on-link дефолта без via, напрямую в интерфейс
    (`ip route add X dev IF` — воспроизводит семантику исходного дефолта,
    просто более конкретным префиксом, поэтому гарантированно выигрывает
    у split-default через wg-warp по longest-prefix-match)."""
    ip_cmd = ["ip", "-6"] if family == 6 else ["ip"]
    if orig_gw:
        return ip_cmd + ["route", "add", cidr, "via", orig_gw, "dev", orig_if, "onlink"]
    return ip_cmd + ["route", "add", cidr, "dev", orig_if]


def _route_get(ip: str) -> str:
    """Текущее решение ядра о маршруте к IP (stdout `ip route get`, пустая
    строка при ошибке — вызывающий код трактует это как «не подтверждено»)."""
    r = _run(["ip", "route", "get", ip], capture=True, quiet=True, check=False)
    return r.stdout or ""


def _ensure_original_route() -> Optional[tuple[Optional[str], str]]:
    """Сначала пробует захватить маршрут заново (первый запуск / смена сети
    провайдера), иначе откатывается на ранее сохранённое значение —
    актуально, когда вызов происходит уже ПОСЛЕ подъёма wg-warp.
    gw=None в кортеже — валидный on-link вариант (защита строится через
    `dev IF` без via)."""
    fresh = _capture_original_route()
    return fresh if fresh else _load_original_route()


def _ensure_original_route_v6() -> Optional[tuple[Optional[str], str]]:
    """v6-зеркало _ensure_original_route для защитного маршрута к
    v6-эндпоинту: живой `ip -6 route show default` → (gw, dev); нет
    default-маршрута v6 → None. gw может быть None (on-link — часть
    провайдеров раздаёт v6 без явного шлюза).

    В отличие от v4, НЕ читает/пишет ORIG_ROUTE_FILE: тот хранит
    MAIN_GW/MAIN_IF v4-дефолта; v6-дефолт читается живьём каждый раз —
    v6-транзит появляется/исчезает на живом сервере чаще, чем меняется
    v4-провайдер (тоннели, ULA-острова awg), а захват «на будущее» до
    подъёма туннеля здесь не критичен: нет v6-дефолта → нет и v6-петли."""
    r = _run(["ip", "-6", "route", "show", "default"],
             capture=True, quiet=True, check=False)
    if r.returncode != 0 or not (r.stdout or "").strip():
        return None
    for line in r.stdout.splitlines():
        if WG_INTERFACE in line.lower():
            continue
        parts = line.split()
        if "dev" not in parts or parts.index("dev") + 1 >= len(parts):
            continue
        dev = parts[parts.index("dev") + 1]
        if "via" in parts and parts.index("via") + 1 < len(parts):
            return parts[parts.index("via") + 1], dev
        return None, dev  # on-link v6-дефолт: шлюза нет, интерфейс известен
    return None


def _get_warp_endpoint() -> Optional[str]:
    """Извлекает IP эндпоинта Cloudflare из сгенерированного конфига — для
    построения защитного маршрута в ядре (см. _ensure_endpoint_route()).

    ВАЖНО: `wgcf generate` по умолчанию пишет в Endpoint ДОМЕН
    (engage.cloudflareclient.com:2408), а не IP — это поведение самого
    wgcf, не баг установки. Старая версия этой функции матчила только
    IP-литерал и тихо возвращала None на любой свежей установке, из-за
    чего защитный маршрут к эндпоинту в _warp_apply_full_mode() не
    добавлялся вообще: после split-default (0.0.0.0/1 + 128.0.0.0/1)
    UDP-пакеты хендшейка WireGuard к самому эндпоинту Cloudflare
    заворачивались в туннель wg-warp, который этот хендшейк должен был
    сначала установить — маршрутная петля, handshake = 0.

    DNS-резолв используется ИСКЛЮЧИТЕЛЬНО для построения маршрута в ядре:
    результат никогда не записывается обратно в Endpoint конфига и не
    кешируется в state.json — живёт только в памяти на время вызова."""
    import ipaddress
    if not WG_CONFIG.exists():
        return None
    m = re.search(r"^Endpoint\s*=\s*(\S+)", WG_CONFIG.read_text(), re.MULTILINE)
    if not m:
        return None
    host = m.group(1).rsplit(":", 1)[0].strip().strip("[]")
    if not host:
        return None
    try:
        ipaddress.ip_address(host)  # литерал v4/v6 — как есть (без скобок)
        return host
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host)
    except OSError as e:
        warn(f"Не удалось разрешить домен эндпоинта WARP ({host}): {e}")
        return None


def _get_warp_endpoint_full() -> Optional[str]:
    """Извлекает текущий Endpoint из КОНФИГА как записан — 'host:port'
    (комплементарно к _get_warp_endpoint(), который отдаёт только IP для
    защитного маршрута в _warp_apply_full_mode — та функция не меняется).

    Инцидент 16.12.2026: регулярка [\\d.]+:\\d+ матчила только IP-литерал,
    а wgcf по умолчанию пишет в Endpoint ДОМЕН (engage.cloudflareclient.
    com:2408 — см. докстринг _get_warp_endpoint). На свежих установках
    Endpoint Manager показывал «Текущий Endpoint: не задан» при живом
    туннеле. Теперь принимается и домен:порт, и [IPv6]:порт, и ip:port —
    как записано в конфиге."""
    if not WG_CONFIG.exists():
        return None
    m = re.search(r"^Endpoint\s*=\s*(\[?[^\s\]]+\]?):(\d+)\s*$",
                 WG_CONFIG.read_text(), re.MULTILINE)
    return f"{m.group(1)}:{m.group(2)}" if m else None


def _ensure_endpoint_route() -> None:
    """Единая точка добавления/поддержания защитного маршрута к эндпоинту
    Cloudflare через РЕАЛЬНЫЙ (не wg-warp) шлюз.

    Инвариант: маршрут к эндпоинту WARP никогда не должен идти через сам
    интерфейс wg-warp — иначе UDP-пакеты хендшейка WireGuard к этому же
    эндпоинту заворачиваются в туннель, который они сами должны сначала
    установить (маршрутная петля → handshake = 0, см. докстринг
    _get_warp_endpoint()).

    Идемпотентна: безопасно вызывать повторно — в т.ч. из
    _change_warp_endpoint() после смены Endpoint и из
    _warp_apply_full_mode() при каждом применении режима FULL. Не создаёт
    дублирующихся маршрутов, не использует time.sleep(), не проверяет
    handshake WireGuard (это вне её ответственности — только таблица
    маршрутизации ядра).

    Семейная осознанность (багрепорт 16.12.2026, v6-эндпоинты): для v6
    endpoint_ip все операции идут через `ip -6` (get/del/add), исходный
    маршрут — v6-дефолт (_ensure_original_route_v6), хост-префикс — /128
    вместо /32. Инвариант тот же: v6-хендшейк не должен заворачиваться
    в wg-warp, который он сам устанавливает."""
    endpoint_raw = _get_warp_endpoint_full()  # "ip:port" как в конфиге, для диагностики
    endpoint_ip = _get_warp_endpoint()
    if not endpoint_ip:
        host_part = endpoint_raw.rsplit(":", 1)[0] if endpoint_raw else "?"
        warn(f"Эндпоинт WARP ({host_part}) не определён — домен не "
             f"резолвится или строка Endpoint не найдена в конфиге. "
             f"Защитный маршрут не добавлен, риск маршрутной петли через "
             f"{WG_INTERFACE} сохраняется.")
        return

    is_v6 = ":" in endpoint_ip
    ip_cmd = ["ip", "-6"] if is_v6 else ["ip"]
    if is_v6:
        orig = _ensure_original_route_v6()
        if not orig or not orig[1]:
            warn(f"Нет default-маршрута IPv6 — защитный маршрут к "
                 f"v6-эндпоинту ({endpoint_ip}) не добавлен.")
            return
    else:
        orig = _ensure_original_route()
        if not orig or not orig[1]:
            warn(f"Не удалось определить реальный маршрут сервера (ни via-default, "
                 f"ни on-link default) — защитный маршрут к эндпоинту WARP "
                 f"({endpoint_ip}) не добавлен.")
            return
    orig_gw, orig_if = orig  # orig_gw может быть None (on-link) — это валидно
    host_prefix = f"{endpoint_ip}/128" if is_v6 else f"{endpoint_ip}/32"

    def _current_route_via_kernel() -> str:
        r = _run(ip_cmd + ["route", "get", endpoint_ip],
                 capture=True, quiet=True, check=False)
        return r.stdout or ""

    # Если маршрут к эндпоинту уже существует, но идёт через сам туннель —
    # ip route add ниже просто откажет с "File exists", и петля останется.
    # Сначала убираем неправильный маршрут.
    if WG_INTERFACE in _current_route_via_kernel():
        _run(ip_cmd + ["route", "del", host_prefix],
             capture=True, quiet=True, check=False)

    def _try_add() -> tuple[bool, str]:
        r = _run(_protective_route_cmd(host_prefix, orig_gw, orig_if,
                                       family=6 if is_v6 else 4),
                 capture=True, quiet=True, check=False)
        ok = r.returncode == 0 or "File exists" in (r.stderr or "")
        return ok, (r.stderr or "").strip()

    add_ok, add_err = _try_add()
    check = _current_route_via_kernel()
    route_ok = add_ok and orig_if in check and WG_INTERFACE not in check

    if not route_ok:
        # Один повтор без паузы (например, гонка с параллельным
        # применением split-default 0.0.0.0/1 + 128.0.0.0/1).
        add_ok, add_err = _try_add()
        check = _current_route_via_kernel()
        route_ok = add_ok and orig_if in check and WG_INTERFACE not in check

    if not route_ok:
        via_str = f"{orig_if}/{orig_gw}" if orig_gw else f"{orig_if} (on-link)"
        warn(f"Не удалось гарантировать защитный маршрут к эндпоинту WARP "
             f"({endpoint_ip}, в конфиге задан как {endpoint_raw or '?'}) "
             f"через {via_str}. ip route add: "
             f"{'ok' if add_ok else (add_err or 'ошибка')}; "
             f"ip route get сейчас: {check.strip()[:200] or 'пусто'}.")


# =============================================================================
#  ЗАЩИТА SSH: ЖИВОЕ ОПРЕДЕЛЕНИЕ IP СЕССИЙ (env → ss → who)
# =============================================================================
# Живой кейс окт.2026 №12: FULL-режим стабильно обрывал SSH-сессию юзера.
# Причина — сохранённый в state.json SSH IP к моменту запуска FULL уже не
# совпадал с реальным адресом клиента (динамический IP / CGNAT / вход из
# другой сети; автоопределение $SSH_CLIENT под sudo/su не работает, а IP
# вводился руками при установке), а обновить его можно было только полным
# циклом удаления/установки WARP. Теперь перед каждым применением FULL
# набор защищаемых IP пересобирается по ЖИВЫМ SSH-сессиям, state
# обновляется сам, плюс пункт меню [10] меняет IP руками без переустановки.
def _is_valid_ipv4(s: str) -> bool:
    """Строгая валидация IPv4-литерала (без CIDR-суффикса): не loopback
    (127/8 — ssh через localhost-проброс защиты не требует) и не
    unspecified (0.0.0.0 из LISTEN-подобных строк ss)."""
    import ipaddress
    try:
        addr = ipaddress.IPv4Address(s)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_unspecified)


def _live_ssh_peer_ips() -> list[str]:
    """IPv4-адреса пиров всех живых SSH-сессий сервера, в порядке
    приоритета источника: env текущего процесса → ss → who.

    • env ($SSH_CLIENT/$SSH_CONNECTION) — работает без root, но не
      наследуется под sudo/su (см. commit-confirm блок ниже) — поэтому
      только первый источник, не единственный;
    • `ss -tnp state established` — установленные соединения, принадлежащие
      процессу sshd: кастомные порты sshd покрыты по имени процесса, а не
      по :22. Колонка Process видна только под root — без неё строки без
      sshd-маркера молча пропускаются (штатный фолбэк на env/who);
    • `who` — root не нужен, показывает IP в скобках у удалённых сессий.

    Только IPv4 — осознанно: split-default FULL (0.0.0.0/1 + 128.0.0.0/1)
    не затрагивает IPv6-маршрутизацию, SSH-сессии по v6 туннель не глотает
    и в защите не нуждаются. Дедуп с сохранением порядка; loopback и
    unspecified отбрасываются (0.0.0.0 попадает в парсинг LISTEN-строк)."""
    found: list[str] = []

    def _add(candidate: str) -> None:
        if candidate and _is_valid_ipv4(candidate) and candidate not in found:
            found.append(candidate)

    env_ip = _detect_ssh_client_ip()
    if env_ip:
        _add(env_ip)

    r = _run(["ss", "-tnp", "state", "established"], capture=True, check=False)
    if r.returncode == 0:
        for line in (r.stdout or "").splitlines():
            if "sshd" not in line:
                continue
            # Пир — последняя пара addr:port ПЕРЕД колонкой Process
            # (users:...). IPv6-пиры [v6]:port тоже распарсятся, но
            # отфильтруются _is_valid_ipv4 ниже.
            peer = ""
            for tok in line.split():
                if tok.startswith("users:"):
                    break
                if ":" in tok:
                    peer = tok
            if peer:
                _add(peer.rsplit(":", 1)[0].strip("[]"))

    r = _run(["who"], capture=True, check=False)
    if r.returncode == 0:
        for line in (r.stdout or "").splitlines():
            # 'user pts/0 2026-10-20 10:00 (203.0.113.9)' / '(1.2.3.4:0)';
            # локальные/X-сессии '(:0)' матчемся не должны.
            m = re.search(r"\(([\d.]+)(?::[\d.]+)?\)\s*$", line)
            if m:
                _add(m.group(1))

    return found


def _refresh_ssh_protection_set(ssh_client_ip: str) -> list[str]:
    """Пересобирает набор IP для защиты перед применением FULL (а также в
    диагностике и меню смены IP).

    Источники: переданный/state IP (защищаем всегда — вдруг это вторая
    живая сессия админа с другого адреса) + все живые SSH-сессии. Если
    живая сессия найдена и её IP отличается от сохранённого в state —
    state обновляется на месте (кейс: IP введён руками при установке и с
    тех пор протух). Возвращает уникальный список голых IPv4 (без /32)."""
    live = _live_ssh_peer_ips()
    current = (ssh_client_ip or "").strip()
    if "/" in current:
        current = current.split("/", 1)[0].strip()

    protect: list[str] = []
    if current:
        if _is_valid_ipv4(current):
            protect.append(current)
        else:
            warn(f"Сохранённый SSH IP ({current!r}) не похож на IPv4 — "
                 f"защитный маршрут для него не строится.")

    for ip in live:
        if ip not in protect:
            protect.append(ip)

    if live and live[0] != current:
        info(f"SSH IP обновлён из живой сессии: "
             f"{current or 'не задано'} → {live[0]}"
             + (f" (живые сессии: {', '.join(live)})" if len(live) > 1 else ""))
        _state_set("WARP_SSH_CLIENT_IP", live[0])
        _warp_state_save_autonomously()
    elif live:
        info(f"SSH IP подтверждён живой сессией: {live[0]}")
    elif not protect:
        warn("SSH client IP не задан (state пуст, живые сессии ss/who/env "
             "не найдены) — защитный маршрут к SSH не создаётся.")

    return protect


def _ensure_ssh_route(ip: str, orig_gw: Optional[str], orig_if: str) -> bool:
    """Гарантирует защитный /32-маршрут до IP SSH-клиента мимо wg-warp.

    Зеркалит _ensure_endpoint_route(): если ядро сейчас маршрутизирует на
    этот IP через туннель — сначала убираем неправильный маршрут, затем
    добавляем правильный (через шлюз с onlink или dev-only для on-link
    дефолта) и проверяем итог по `ip route get`. True — только когда ядро
    подтверждает, что трафик до IP уйдёт мимо wg-warp через orig_if."""
    if WG_INTERFACE in _route_get(ip):
        _run(["ip", "route", "del", f"{ip}/32"], capture=True, quiet=True, check=False)
    r = _run(_protective_route_cmd(f"{ip}/32", orig_gw, orig_if),
             capture=True, quiet=False, check=False)
    ok = r.returncode == 0 or "File exists" in (r.stderr or "")
    if ok:
        chk = _route_get(ip)
        ok = WG_INTERFACE not in chk and orig_if in chk
    if not ok:
        warn(f"Не удалось добавить защитный маршрут к SSH-клиенту ({ip}): "
             f"{(r.stderr or '').strip()[:200] or 'ядро не подтверждает маршрут мимо ' + WG_INTERFACE}")
    return ok


# =============================================================================
#  УЧЁТ АКТИВНЫХ МАРШРУТОВ (warp_active_routes)
# =============================================================================
def _clear_active_routes() -> None:
    routes = _state_get("WARP_ACTIVE_ROUTES", [])
    if not routes:
        return
    for cidr in routes:
        _run(["ip", "route", "del", cidr, "dev", WG_INTERFACE], capture=True, quiet=True)
    _state_set("WARP_ACTIVE_ROUTES", [])
    _warp_state_save_autonomously()


def _add_route(cidr: str) -> None:
    if not cidr:
        return
    r = _run(["ip", "route", "add", cidr, "dev", WG_INTERFACE], capture=True, quiet=True)
    if r.returncode == 0 or "File exists" in (r.stderr or ""):
        routes = _state_get("WARP_ACTIVE_ROUTES", [])
        if cidr not in routes:
            routes.append(cidr)
            _state_set("WARP_ACTIVE_ROUTES", routes)


def _doh_resolve_domain(domain: str) -> Optional[list[str]]:
    """ВСЕ A-записи домена через публичные DoH-резолверы (Cloudflare 1.1.1.1,
    затем Google 8.8.8.8 — оба JSON API, как _resolve_host_fresh в
    chain_nodes.py, но здесь нужен ПОЛНЫЙ список IPv4, а не первый).

    Зачем DoH-первым для SELECTIVE (bug 1.4): системный резолвер
    (socket.getaddrinfo → systemd-resolved/dnsmasq/AGH) может отдавать
    УСТАРЕВШИЕ или ЧАСТИЧНЫЕ A-записи для ротируемых IP (типично Google
    AI/Gemini), а то и вовсе отказывать — при этом SELECTIVE-правила
    молча строились по пустому/неполному набору. DoH идёт к авторитетному
    рекурсиву мимо локального кэша; при FULL он же честно резолвит ЧЕРЕЗ
    туннель (маршрут по умолчанию).

    Возвращает список IPv4 (может быть пустым при NOERROR без A-записей)
    или None — оба DoH недоступны (вызывающий код откатывается на
    системный резолвер)."""
    endpoints = [
        ("https://1.1.1.1/dns-query", {"name": domain, "type": "A"},
         ["-H", "Accept: application/dns-json"]),
        ("https://8.8.8.8/resolve", {"name": domain, "type": "A"}, []),
    ]
    for url, params, extra in endpoints:
        query = "&".join(f"{k}={v}" for k, v in params.items())
        r = _run(["curl", "-s", "--noproxy", "*", "--max-time", str(DOH_RESOLVE_TIMEOUT)]
                 + extra + [f"{url}?{query}"],
                 capture=True, check=False)
        if r.returncode != 0 or not (r.stdout or "").strip():
            continue
        try:
            data = json.loads(r.stdout.strip())
        except json.JSONDecodeError:
            continue
        if data.get("Status", 0) != 0:  # 0 = NOERROR
            continue
        ips: list[str] = []
        for ans in data.get("Answer", []):
            if ans.get("type") == 1:  # A-запись
                ip = str(ans.get("data", ""))
                try:
                    socket.inet_aton(ip)
                except OSError:
                    continue
                if ip not in ips:
                    ips.append(ip)
        if ips:
            return ips
    return None


def _resolve_domain_ipv4(domain: str) -> tuple[list[str], Optional[str]]:
    """IPv4-адреса домена для SELECTIVE-маршрутов: ОБЪЕДИНЕНИЕ ответов DoH
    и системного резолвера.

    Раньше ответ DoH полностью ЗАМЕНЯЛ системный (DoH-первым, bug 1.4 —
    против устаревшего локального кэша). На Google Anycast это создало
    обратный баг (баг-репорт 26.12.2026): DoH 1.1.1.1 и локальный
    127.0.0.1:53 — которым РЕАЛЬНО резолвит Xray (dns.servers из
    config.json) — получили РАЗНЫЕ подсети у 7 из 30 доменов google_ai →
    Xray звонил по адресам локального резолвера, а /32-маршруты
    строились по ответам DoH → трафик тихо уходил мимо wg-warp в ens18
    (REGION: RU → REFUSED 1060). Union покрывает оба множества:
    /32-маршрут существует для любого адреса, который может вернуть
    любой из резолверов; лишние маршруты безвредны.

    Возвращает (ips, err): err=None — резолв удался (пусть даже только
    одним источником); иначе ips=[] и err — компактная причина отказа
    (для явного предупреждения, а не тихой установки пустых правил)."""
    ips: list[str] = []
    doh = _doh_resolve_domain(domain)
    if doh:
        ips.extend(doh)
    sys_err: Optional[str] = None
    try:
        sys_ips = [item[4][0] for item in
                   socket.getaddrinfo(domain, None, socket.AF_INET)]
    except OSError as e:
        # OSError шире socket.gaierror (gaierror — подкласс): системный
        # резолвер на некоторых стеках поднимает голый OSError — любая
        # ошибка резолва обязана попасть в отчёт, а не упасть в трейсбек
        # (bug 1.4: честная причина отказа вместо тихой пустой установки)
        sys_ips, sys_err = [], f"{type(e).__name__}: {e}"
    for ip in sys_ips:
        if ip not in ips:                     # дедуп с сохранением порядка
            ips.append(ip)
    if ips:
        return ips, None
    # оба источника пусты: DoH не возвращает [] (только None при полном
    # отказе/отсутствии A-записей), системный — либо gaierror, либо пуст
    parts: list[str] = ["DoH: недоступны или без A-записей"]
    if sys_err:
        parts.append(f"системный резолвер: {sys_err}")
    else:
        parts.append("системный резолвер: пустой ответ (нет A-записей IPv4)")
    return [], "; ".join(parts)


def _resolve_domains_detailed(domains: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Сортированный список уникальных IPv4 '/32' для доменов + список
    (домен, ошибка) для НЕ разрешавшихся. Каждая ошибка видна вызывающему
    коду — _warp_apply_selective_mode()/_standalone_sync() обязаны явно
    предупредить о неудаче, а не молча поставить пустой/неполный набор
    маршрутов (bug 1.4: ротируемые IP Google + системный резолвер)."""
    result: set[str] = set()
    failed: list[tuple[str, str]] = []
    for domain in domains:
        domain = (domain or "").strip()
        if not domain:
            continue
        ips, err = _resolve_domain_ipv4(domain)
        if err is not None:
            failed.append((domain, err))
            continue
        for ip in ips:
            result.add(f"{ip}/32")
    return sorted(result), failed


def _resolve_domains(domains: list[str]) -> list[str]:
    """Совместимая обёртка (раньше — единственная точка резолва): только
    список '/32', без диагностики отказов. Новые точки входа используют
    _resolve_domains_detailed()."""
    cidrs, _failed = _resolve_domains_detailed(domains)
    for domain, err in _failed:
        warn(f"Не удалось разрешить домен: {domain} ({err})")
    return cidrs


# =============================================================================
#  УСТАНОВКА / УДАЛЕНИЕ
# =============================================================================
def _warp_is_installed() -> bool:
    return WG_CONFIG.exists()


def _warp_service_active() -> bool:
    """Активен ли systemd-юнит прод-туннеля. Юнит — транспорт-aware
    (_warp_service_name): при WARP-over-AmneziaWG прод живёт в
    chimera-warp-awg.service, и проверка hardcoded wg-quick@wg-warp ложно
    отвечала бы «туннель лежит» (гейты rehandshake_prod таблицы подсетей,
    откаты Endpoint и статусы ломались бы под AWG-транспортом)."""
    r = _run(["systemctl", "is-active", _warp_service_name()],
             capture=True, check=False)
    return (r.stdout or "").strip() == "active"


def _wireguard_ready() -> bool:
    """И бинарник wg-quick, И сам systemd-шаблон wg-quick@.service должны
    быть на месте. Встречаются образы VPS с частичной/битой установкой
    пакета, где одно есть, а другого нет — именно так выглядела ошибка
    'Unit wg-quick@wg-warp.service not found' при наличии самого wg-quick."""
    if not command_exists("wg-quick"):
        return False
    r = _run(["systemctl", "list-unit-files", "wg-quick@.service"], capture=True, check=False)
    return "wg-quick@.service" in (r.stdout or "")


def _ensure_wireguard_installed() -> bool:
    """Устанавливает wireguard-tools и ЯВНО проверяет результат.

    core._pkg_install() вызывает apt-get с check=False, quiet=True
    (stdout/stderr в DEVNULL) и никогда не сообщает об ошибке — если
    install молча не сработал (типичная причина на свежих образах VPS —
    протухший кэш пакетов, apt-get update никогда не вызывался), скрипт
    раньше тихо шёл дальше: скачивал wgcf, регистрировал аккаунт
    Cloudflare, генерировал конфиг — и только на systemctl start падал с
    нечитаемым 'Unit wg-quick@wg-warp.service not found', без единой
    зацепки за реальную причину. Здесь — свой explicit apt/dnf вызов с
    захватом stderr и обязательный re-check после установки (бинарник И
    systemd-юнит отдельно), до того как тратится регистрация WARP-аккаунта."""
    if _wireguard_ready():
        return True

    info("Установка пакета wireguard-tools...")
    pkg_mgr = getattr(_core_module(), "PKG_MGR", "apt")

    if pkg_mgr == "apt":
        # Свежие образы VPS нередко имеют устаревший кэш пакетов — без
        # update install иногда молча не находит актуальный пакет.
        _run(["apt-get", "update", "-q"], capture=True, check=False)
        r = _run(["apt-get", "install", "-y", "-q", "wireguard", "wireguard-tools"],
                  capture=True, check=False, env={"DEBIAN_FRONTEND": "noninteractive"})
    else:
        r = _run(["dnf", "install", "-y", "-q", "wireguard-tools"], capture=True, check=False)

    if not command_exists("wg-quick"):
        detail = (r.stderr or r.stdout or "").strip()[:300] or "(пустой вывод apt/dnf)"
        warn(f"Не удалось установить wireguard-tools: {detail}")
        warn("Установите пакет вручную (apt-get install wireguard-tools) и повторите.")
        return False

    if not _wireguard_ready():
        warn("Бинарник wg-quick найден, но systemd-юнит wg-quick@.service отсутствует "
             "— установка пакета частично повреждена.")
        warn("Проверьте: dpkg -L wireguard-tools | grep systemd; "
             "при необходимости — apt-get install --reinstall wireguard-tools.")
        return False
    return True


def _wgcf_register(tmp_bin: Path) -> tuple[bool, str]:
    """wgcf register --accept-tos с автоповторами при 429: Cloudflare
    лимитирует число РЕГИСТРАЦИЙ с одного IP (анонимный POST /reg;
    датацентровые IP делят лимит с соседями — живой кейс: uninstall →
    install ловит 429, потому что аккаунт с прошлой установки удалился).
    Паузы WGCF_429_WAITS сек с сообщением (TUI не молчит). Не-429 ошибки
    не ретраятся. Возвращает (успех, текст последней ошибки)."""
    total = 1 + WGCF_429_RETRIES
    err_text = ""
    for attempt in range(1, total + 1):
        r = _run([str(tmp_bin), "register", "--accept-tos"],
                 capture=True, check=False, cwd="/tmp")
        if r.returncode == 0:
            return True, ""
        err_text = (r.stderr or r.stdout or "").strip()
        if "429" not in err_text or attempt == total:
            return False, err_text
        wait_s = WGCF_429_WAITS[min(attempt - 1, len(WGCF_429_WAITS) - 1)]
        info(f"Регистрация отбита лимитом Cloudflare (429 Too Many "
             f"Requests) — жду {wait_s} с и пробую ещё раз "
             f"(попытка {attempt + 1}/{total})...")
        time.sleep(wait_s)
    return False, err_text


def _show_register_error(err_text: str) -> None:
    """Детализированное сообщение при неудачной регистрации wgcf:
    429-лимит / TLS-таймаут / нет соединения."""
    _err_lower = err_text.lower()
    if "429" in _err_lower or "too many requests" in _err_lower:
        print()
        _box_top("⚠️  Не удалось зарегистрировать WARP")
        _box_row()
        _box_row(f"  {RED}Причина: 429 Too Many Requests — Cloudflare{NC}")
        _box_row(f"  {RED}ограничил число регистраций с IP этого сервера.{NC}")
        _box_row()
        _box_row(f"  {DIM}Регистрация — анонимный POST /reg, лимит общий{NC}")
        _box_row(f"  {DIM}на IP/подсеть; окно — от минут до часов, у DC-IP{NC}")
        _box_row(f"  {DIM}его делят соседи по стойке. Автоповторы уже{NC}")
        _box_row(f"  {DIM}сделаны выше (3 попытки с паузами).{NC}")
        _box_row()
        _box_row(f"  {DIM}Что можно сделать:{NC}")
        _box_row(f"  {DIM}1. Подождать 30–60 минут и повторить (меню WARP → 1){NC}")
        _box_row(f"  {DIM}2. Скопировать wgcf-account.toml с любого другого{NC}")
        _box_row(f"  {DIM}   WARP-сервера в {WGCF_ACCOUNT_FILE} — установка{NC}")
        _box_row(f"  {DIM}   подхватит его и пропустит регистрацию совсем{NC}")
        _box_bottom()
    elif "tls handshake timeout" in _err_lower or "timeout" in _err_lower:
        print()
        _box_top("⚠️  Не удалось зарегистрировать WARP")
        _box_row()
        _box_row(f"  {RED}Причина: TLS handshake timeout к api.cloudflareclient.com{NC}")
        _box_row()
        _box_row(f"  {DIM}Возможные причины:{NC}")
        _box_row(f"  {DIM}• IP сервера заблокирован Cloudflare (datacenter IP){NC}")
        _box_row(f"  {DIM}• ТСПУ режет TLS к api.cloudflareclient.com{NC}")
        _box_row(f"  {DIM}• Временный сетевой сбой{NC}")
        _box_row()
        _box_row(f"  {DIM}Что можно сделать:{NC}")
        _box_row(f"  {DIM}1. Проверить: curl -v https://api.cloudflareclient.com{NC}")
        _box_row(f"  {DIM}2. Попробовать позже (если временный сбой){NC}")
        _box_row(f"  {DIM}3. Зарегистрировать WARP на другой машине и{NC}")
        _box_row(f"  {DIM}   скопировать wgcf-account.toml на этот сервер:{NC}")
        _box_row(f"  {DIM}   {WGCF_ACCOUNT_FILE}{NC}")
        _box_bottom()
    elif "connection refused" in _err_lower or "no such host" in _err_lower:
        print()
        _box_top("⚠️  Не удалось зарегистрировать WARP")
        _box_row()
        _box_row(f"  {RED}Причина: нет соединения с api.cloudflareclient.com{NC}")
        _box_row()
        _box_row(f"  {DIM}Проверьте DNS и интернет-соединение:{NC}")
        _box_row(f"  {DIM}• dig api.cloudflareclient.com{NC}")
        _box_row(f"  {DIM}• curl -v https://api.cloudflareclient.com{NC}")
        _box_bottom()


def install_warp() -> bool:
    """Устанавливает WireGuard + wgcf, генерирует конфиг с Table = off и
    поднимает туннель РОВНО ОДИН РАЗ. Идемпотентна: при уже существующем
    конфиге — no-op. При любой ошибке гарантированно зачищает временные
    файлы и не оставляет битый конфиг или незавершённую регистрацию wgcf.
    Сохранённый аккаунт (WGCF_ACCOUNT_FILE) переиспользуется — без новой
    регистрации (профилактика 429 при переустановках)."""
    if WG_CONFIG.exists():
        info("Конфигурация WireGuard (wg-warp) уже существует — установка пропущена.")
        # keepalive мог отсутствовать в конфигах до предложения 3
        # (баг-репорт 26.12.2026): докидываем идемпотентно, без рестарта —
        # PersistentKeepalive переносится живым `wg syncconf` (это peer-
        # настройка wg, Address/маршруты не трогаются)
        try:
            if persistent_keepalive() > 0:
                text = WG_CONFIG.read_text()
                patched = _ensure_persistent_keepalive(text)
                if patched != text:
                    WG_CONFIG.write_text(patched)
                    WG_CONFIG.chmod(0o600)
                    # транспорт-aware (баг-репорт 27.12.2026): при активном
                    # WARP-over-AmneziaWG нужны awg/awg-quick — vanilla
                    # wg-quick strip спотыкается о Jc/S1/…
                    _run(["bash", "-c",
                          f"{_wg_bin()} syncconf {WG_INTERFACE} "
                          f"<({_wg_quick_bin()} strip '{WG_CONFIG}')"],
                         capture=True, quiet=True, check=False)
                    info(f"PersistentKeepalive = {persistent_keepalive()} "
                         "добавлен в существующий конфиг (без рестарта).")
        except OSError:
            pass
        _state_set("WARP_INSTALLED", True)
        return True

    info("Установка WireGuard и wgcf...")
    if not _ensure_wireguard_installed():
        return False
    if not command_exists("curl"):
        _pkg_install("curl")

    tmp_bin     = Path("/tmp/wgcf")
    tmp_profile = Path("/tmp/wgcf-profile.conf")
    tmp_account = Path("/tmp/wgcf-account.toml")

    try:
        url = _get_latest_wgcf_url()
        info(f"Скачивание wgcf ({url.rsplit('/', 1)[-1]})...")
        r = _run(["curl", "-fsSL", "-o", str(tmp_bin), url], capture=True, check=False)
        if r.returncode != 0 or not tmp_bin.exists() or tmp_bin.stat().st_size == 0:
            warn(f"Не удалось скачать wgcf: {(r.stderr or '').strip() or 'файл не получен'}")
            return False
        tmp_bin.chmod(0o755)

        # Аккаунт с прошлой установки: register при существующем
        # wgcf-account.toml не нужен вообще (и 429-лимит не задевается),
        # поэтому сначала — восстановление, и только если его нет —
        # свежая регистрация.
        restored_account = False
        if WGCF_ACCOUNT_FILE.exists():
            try:
                tmp_account.write_text(WGCF_ACCOUNT_FILE.read_text())
                tmp_account.chmod(0o600)
                restored_account = True
                info(f"Найден сохранённый аккаунт wgcf — регистрация не нужна.")
            except OSError as e:
                warn(f"Не удалось прочитать {WGCF_ACCOUNT_FILE}: {e} — "
                     f"попробую свежую регистрацию.")
        if not restored_account:
            info("Регистрация аккаунта Cloudflare WARP...")
            ok, err_text = _wgcf_register(tmp_bin)
            if not ok:
                warn(f"Ошибка регистрации wgcf: {err_text}")
                #  детализированное сообщение для пользователя.
                _show_register_error(err_text)
                return False

        info("Генерация профиля WireGuard...")
        r3 = _run([str(tmp_bin), "generate"], capture=True, check=False, cwd="/tmp")
        if r3.returncode != 0 or not tmp_profile.exists():
            gen_err = (r3.stderr or r3.stdout or "").strip()
            if restored_account:
                # Аккаунт мог протухнуть (401/403) — wgcf register
                # отказывается работать при существующем account.toml
                # (EnsureNoExistingAccount), поэтому файл убираем и
                # пробуем зарегистрироваться заново.
                warn(f"Сохранённый аккаунт не сработал ({gen_err}) — "
                     f"регистрирую новый...")
                tmp_account.unlink(missing_ok=True)
                ok, err_text = _wgcf_register(tmp_bin)
                if not ok:
                    warn(f"Ошибка регистрации wgcf: {err_text}")
                    _show_register_error(err_text)
                    return False
                info("Генерация профиля WireGuard...")
                r3 = _run([str(tmp_bin), "generate"], capture=True,
                          check=False, cwd="/tmp")
            if r3.returncode != 0 or not tmp_profile.exists():
                warn(f"Ошибка генерации конфига wgcf: {(r3.stderr or r3.stdout or '').strip()}")
                return False

        # Успех — аккаунт в надёжное место (после finally /tmp зачищается):
        # следующая переустановка пройдёт без регистрации и без 429.
        if tmp_account.exists():
            try:
                WGCF_ACCOUNT_FILE.parent.mkdir(parents=True, exist_ok=True)
                WGCF_ACCOUNT_FILE.write_text(tmp_account.read_text())
                WGCF_ACCOUNT_FILE.chmod(0o600)
            except OSError as e:
                warn(f"Не удалось сохранить аккаунт wgcf в {WGCF_ACCOUNT_FILE}: {e}")

        WG_CONFIG.parent.mkdir(parents=True, exist_ok=True)
        # PersistentKeepalive: без него stateful-фаерволы и NAT64-эндпоинты
        # рвут mapping между сессиями (баг-репорт 26.12.2026, пр. 3)
        WG_CONFIG.write_text(_ensure_persistent_keepalive(
            _inject_table_off(tmp_profile.read_text())))
        WG_CONFIG.chmod(0o600)

        # Свежий конфиг — ВСЕГДА vanilla (установка не поднимает AWG-юнит —
        # спец. warp-health). Если opinion транспорта уцелело от прошлой
        # установки (uninstall вычищает его, но конфиг могли удалить руками),
        # сбрасываем: иначе транспорт-хелперы (_warp_service_name и др.)
        # повели бы тумблер/пробы на chimera-warp-awg.service над конфигом
        # БЕЗ AWG-директив. transport_uninstall делает ровно это (оба юнита
        # выключены, директивы вычищены, state удалён) и не трогает vanilla
        # (сервис ещё не запущен — рестарт-ветка внутри него молчит).
        try:
            from chimera.modules import warp_awg
            if warp_awg.awg_transport_enabled():
                _awg_ok, _awg_note = warp_awg.transport_uninstall()
                info(f"Остатки транспорта AmneziaWG вычищены ({_awg_note}) — "
                     "свежая установка стартует vanilla; нужен транспорт — "
                     "меню WARP → 14.")
        except Exception as e:  # noqa: BLE001 — свежая установка не зависит от него
            info(f"Проверка остатков транспорта AmneziaWG пропущена: "
                 f"{type(e).__name__}: {e}")
    finally:
        tmp_bin.unlink(missing_ok=True)
        tmp_profile.unlink(missing_ok=True)
        tmp_account.unlink(missing_ok=True)

    if not WG_CONFIG.exists():
        return False

    _run(["systemctl", "daemon-reload"], check=False, quiet=True)
    _ensure_wg_dns_bootfix()  # After=DNS-сервисы + ExecStartPre-ожидание
    _run(["systemctl", "enable", WG_SERVICE], check=False, quiet=True)
    _run(["systemctl", "start", WG_SERVICE], check=False)
    time.sleep(2)

    if not _warp_service_active():
        warn(f"Не удалось запустить {WG_SERVICE} — проверьте: systemctl status {WG_SERVICE}")
        WG_CONFIG.unlink(missing_ok=True)
        return False

    _state_set("WARP_INSTALLED", True)
    success("WireGuard (wg-warp) установлен, конфиг сгенерирован, туннель поднят.")
    return True


def uninstall_warp() -> bool:
    """Полностью удаляет WARP: останавливает сервис, очищает cron, конфиг,
    маршруты и сбрасывает состояние. Идемпотентна при повторном вызове.
    Аккаунт wgcf (WGCF_ACCOUNT_FILE) СОЗНАТЕЛЬНО сохраняется: Cloudflare
    лимитирует регистрации с IP (429), а переустановка с готовым
    account.toml регистрации не требует. Для полной зачистки — удалить
    файл руками (путь — в сообщении после удаления).

    Транспорт WARP-over-AmneziaWG (спец. warp-health): вычищается ПЕРВЫМ,
    пока конфиг ещё существует — останавливаются/выключаются ОБА юнита
    (chimera-warp-awg и wg-quick@wg-warp), удаляется awg-юнит-файл,
    AWG-директивы вычищаются из конфига, state/бэкапы транспорта
    удаляются (warp_awg.transport_uninstall — полный контракт). Отказ
    очистки не блокирует удаление WARP (модуля может не быть в старых
    установках) — тогда оба юнита останавливаем руками по константе."""
    info("Удаление WireGuard (WARP) из системы...")
    _manage_cron(False)
    _clear_active_routes()
    # 1) Транспорт WARP-over-AmneziaWG: ОБА юнита + AWG-директивы + state.
    #    Конфиг ещё на месте — transport_uninstall успеет вычистить директивы
    #    ДО того, как конфиг будет удалён целиком (переустановка поверх не
    #    поднимет awg-юнит над vanilla-конфигом).
    try:
        from chimera.modules import warp_awg
        _awg_ok, _awg_note = warp_awg.transport_uninstall()
        info(f"Транспорт WARP-over-AmneziaWG: {_awg_note}")
    except Exception as e:  # noqa: BLE001 — старые установки без модуля транспорта
        warn(f"Полная очистка транспорта AmneziaWG недоступна ({type(e).__name__}: "
             f"{e}) — останавливаю оба юнита напрямую.")
        _run(["systemctl", "stop", AWG_WARP_SERVICE], check=False, quiet=True)
        _run(["systemctl", "disable", AWG_WARP_SERVICE], check=False, quiet=True)
    # 2) Vanilla-юнит + cron монитора движка здоровья + конфиг + маршруты.
    _run(["systemctl", "stop", WG_SERVICE], check=False, quiet=True)
    _run(["systemctl", "disable", WG_SERVICE], check=False, quiet=True)
    try:
        from chimera.modules import warp_endpoint_health as _engine
        _engine.uninstall_cron()
    except Exception:  # noqa: BLE001 — движка может не быть (старая установка)
        pass
    # 3) Автономные кроны курируемых списков и пулов сканирования
    #    (багрепорт 16.12.2026): после удаления WARP оба cron-файла
    #    (/etc/cron.d/warp-curated-lists-sync 04:17 и
    #    /etc/cron.d/warp-scan-pools-sync 04:23) продолжали ежедневно
    #    дёргать GitHub за кэшами, которые больше некому потреблять.
    #    Кэши СОХНАНЯЕМ — переустановка не будет качать заново (как с
    #    wgcf-account.toml); модулей может не быть в старых установках.
    for _mod_name in ("warp_curated_lists", "warp_scan_pools"):
        try:
            _mod = __import__(f"chimera.modules.{_mod_name}",
                              fromlist=["_manage_cron"])
            _mod._manage_cron(False)
        except Exception:  # noqa: BLE001
            pass
    WG_CONFIG.unlink(missing_ok=True)
    ORIG_ROUTE_FILE.unlink(missing_ok=True)

    _state_set("WARP_INSTALLED", False)
    _state_set("WARP_CONNECTED", False)
    _state_set("WARP_MODE", "")
    _state_set("WARP_ACTIVE_ROUTES", [])
    _warp_state_save_autonomously()
    success("WARP (WireGuard) полностью удалён из системы.")
    if WGCF_ACCOUNT_FILE.exists():
        info(f"Аккаунт wgcf сохранён: {WGCF_ACCOUNT_FILE} — переустановка "
             f"пройдёт без новой регистрации (мгновенно, без 429). "
             f"Не нужен — удалите файл.")
    return True


# =============================================================================
#  РЕЖИМЫ МАРШРУТИЗАЦИИ — переключение исключительно через `ip route`
# =============================================================================
def _sanitize_extra_protect_ips(extra: Optional[list[str]]) -> list[str]:
    """Чистит список дополнительных защищаемых IP: голые валидные IPv4
    (без /32), без дублей, в исходном порядке. Ничего из себя не добавляет —
    это чистая функция над переданным списком (state-объединение делает
    вызывающий код)."""
    result: list[str] = []
    for raw in (extra or []):
        ip = (raw or "").strip()
        if "/" in ip:
            ip = ip.split("/", 1)[0].strip()
        if not ip:
            continue
        if not _is_valid_ipv4(ip):
            warn(f"Дополнительный защищаемый IP ({ip!r}) не похож на IPv4 — "
                 f"host-маршрут для него не строится.")
            continue
        if ip not in result:
            result.append(ip)
    return result


def _warp_apply_full_mode(ssh_client_ip: str, extra_protect_ips: Optional[list[str]] = None) -> None:
    """FULL: весь трафик через WARP. SSH-клиент и сам Cloudflare-эндпоинт
    явно маршрутизируются через реальный (захваченный до WARP) шлюз —
    иначе полный туннель неизбежно оборвёт текущую SSH-сессию.

    ВАЖНО про `onlink`: у многих провайдеров (видно по `ip route show
    default` — `... via 10.0.0.1 dev ens3 onlink`) шлюз физически НЕ входит
    в адресный диапазон, выданный интерфейсу (типичная /32-адресация). Раз
    оригинальный default-маршрут потребовал `onlink`, чтобы ядро согласилось
    его принять, ЛЮБОЙ другой маршрут через тот же шлюз/интерфейс — в том
    числе наши защитные host-маршруты — требует ровно того же флага. Без
    него `ip route add ... via <gw> dev <if>` падает с "Network is
    unreachable" — а поскольку вызов идёт через _run(quiet=True,
    check=False), ошибка проглатывается молча: маршрут не добавляется, но
    выполнение продолжается как ни в чём не бывало, и split-default ниже
    всё равно встаёт. `onlink` добавляем безусловно (не только когда
    оригинальный маршрут был с этим флагом) — если шлюз и так лежит в
    локальной подсети, флаг просто не делает ничего ("on-link" и так
    верно), а если не лежит — без него маршрут не добавится вовсе.
    Так что `onlink` тут строго безопасен в обоих случаях."""
    info("Применение режима FULL (весь трафик через WARP)...")
    _manage_cron(False)
    _clear_active_routes()

    orig = _ensure_original_route()
    orig_gw, orig_if = orig if orig else (None, None)
    if not orig_if:
        warn("Не удалось определить реальный маршрут сервера (ни via-default, "
             "ни on-link default) — защита SSH/Endpoint может не сработать.")
    elif not orig_gw:
        info(f"Дефолтный маршрут без шлюза (on-link, {orig_if}) — защитные "
             f"маршруты пойдут напрямую через {orig_if}.")

    _ensure_endpoint_route()

    # Защита SSH: state IP + все ЖИВЫЕ сессии (ss/who/env); протухший
    # state обновляется на месте — кейс окт.2026 №12,
    # см. _refresh_ssh_protection_set.
    protect_ips = _refresh_ssh_protection_set(ssh_client_ip)

    # Дополнительные защищаемые IP (кейс Exit-нода каскада): объединяем
    # ПЕРЕДАННЫЙ список с персистентным из state.json — при следующем FULL
    # из меню WARP (без аргумента) защита Entry-IP обязана сохраниться,
    # иначе каскад Entry↔Exit умрёт без всякого предупреждения.
    _persisted_extra = _sanitize_extra_protect_ips(_state_get("WARP_PROTECT_IPS", []))
    for _extra_ip in _sanitize_extra_protect_ips(extra_protect_ips) + _persisted_extra:
        if _extra_ip not in protect_ips:
            protect_ips.append(_extra_ip)
    ssh_route_ok = False
    if protect_ips and orig_if:
        ssh_route_ok = True
        for ip in protect_ips:
            if not _ensure_ssh_route(ip, orig_gw, orig_if):
                ssh_route_ok = False

    _add_route("0.0.0.0/1")
    _add_route("128.0.0.0/1")
    _warp_state_save_autonomously()

    if ssh_route_ok:
        success(f"Режим FULL активирован — SSH ({', '.join(protect_ips)}) "
                f"и Cloudflare Endpoint защищены.")
    else:
        warn("Режим FULL активирован, НО защитный маршрут к SSH не подтверждён — "
             "продолжайте полагаться на commit-confirm автооткат.")


def _warp_apply_selective_mode(ips: list[str], domains: list[str]) -> None:
    """SELECTIVE: в туннель идут только заданные IP/CIDR и резолвленные
    домены. Включает фоновый cron-ререзолв для доменов.

    Резолв — DoH-первым (см. _doh_resolve_domain): системный резолвер на
    ротируемых IP (Google AI) отдаёт устаревшие/неполные ответы, а отказ
    резолва раньше молча приводил к пустому набору маршрутов при
    «успешном» применении режима (bug 1.4). Теперь полный отказ резолва —
    ЯВНОЕ предупреждение вместо сообщения об успехе; частичный —
    предупреждение со списком неразрешённых доменов."""
    info("Применение режима SELECTIVE (выборочный трафик)...")
    _clear_active_routes()
    for ip in ips:
        _add_route(ip if "/" in ip else f"{ip}/32")

    # Курируемые списки (RU/GeoBlock/Google AI) подмешиваются к собственным
    # доменам пользователя — см. warp_curated_lists.py. Если ни один список
    # не включён, get_enabled_curated_domains() вернёт [] и поведение не
    # отличается от того, что было до этой правки.
    curated = get_enabled_curated_domains()
    all_domains = sorted(set(domains) | set(curated))
    resolved_cidrs, failed = _resolve_domains_detailed(all_domains)
    for cidr in resolved_cidrs:
        _add_route(cidr)

    _manage_cron(True)
    _warp_state_save_autonomously()

    if all_domains and not resolved_cidrs and failed:
        # Полный отказ резолва: маршруты для доменов НЕ стоят — честно
        # говорим об этом, «успехом» это считаться не может.
        warn(f"Ни один из {len(all_domains)} доменов SELECTIVE не разрешён "
             f"({failed[0][1]}) — маршруты для доменов НЕ установлены, их "
             f"трафик пойдёт МИМО туннеля. Cron повторит резолв через 5 мин; "
             f"проверьте доступность DoH/DNS и корректность доменов.")
        return
    if failed:
        names = ", ".join(d for d, _ in failed[:5]) \
                + ("…" if len(failed) > 5 else "")
        warn(f"Не разрешены {len(failed)} из {len(all_domains)} доменов "
             f"({names}) — их маршруты в этой итерации не установлены; "
             f"cron повторит резолв через 5 мин.")

    success(
        f"Режим SELECTIVE активирован (IP: {len(ips)}, доменов: {len(domains)} свои"
        + (f" + {len(curated)} курируемых" if curated else "")
        + ")."
    )


def _warp_apply_runet_mode() -> None:
    """RUNET: в туннель идут только заблокированные в РФ подсети
    (Telegram/Meta). Дефолтный маршрут не трогается вовсе, поэтому SSH
    в этом режиме в дополнительной защите не нуждается."""
    info("Применение режима RUNET (заблокированные ресурсы)...")
    _manage_cron(False)
    _clear_active_routes()
    for cidr in RUNET_CIDRS:
        _add_route(cidr)
    _warp_state_save_autonomously()
    success(f"Режим RUNET активирован. Добавлено {len(RUNET_CIDRS)} подсетей.")


def _apply_mode(mode: str, ssh_client_ip: str, custom_ips: list[str], custom_domains: list[str],
                protect_ips: Optional[list[str]] = None) -> None:
    if mode == MODE_FULL:
        _apply_full_mode_with_commit_confirm(ssh_client_ip, protect_ips)
    elif mode == MODE_SELECTIVE:
        _warp_apply_selective_mode(custom_ips, custom_domains)
    elif mode == MODE_RUNET:
        _warp_apply_runet_mode()


# =============================================================================
#  COMMIT-CONFIRM ДЛЯ FULL-РЕЖИМА (Juniper/Cisco-style auto-rollback)
# =============================================================================
# Единственный режим, ломающий маршрут к собственной SSH-сессии — FULL (он
# единственный трогает дефолтный маршрут через split-default 0.0.0.0/1 +
# 128.0.0.0/1). Защитные host-маршруты к SSH-клиенту/эндпоинту в
# _warp_apply_full_mode() — best-effort. Две известные причины срыва защиты
# закрыты адресно (кейс окт.2026 №12): _capture_original_route() понимает и
# on-link дефолт (`default dev eth0` без via), а набор защищаемых IP перед
# каждым FULL пересобирается по живым SSH-сессиям с автообновлением state
# (_refresh_ssh_protection_set: ss/who/env). Но сколько угодно ещё НЕ
# предусмотренных причин может остаться — и ни одна из них не должна
# требовать ручного вмешательства через консоль провайдера. Поэтому
# страховка уровня "что бы ни случилось — через N секунд откатится само"
# остаётся без изменений: независимый transient systemd-таймер планируется
# ДО применения маршрутов
# (учли совет Ивана и сделали именно так, а не "после", иначе при разрыве
# SSH прямо во время _warp_apply_full_mode таймер просто не успел бы встать)
# и выполняет _rollback_full_mode() — БЕЗУСЛОВНУЮ остановку туннеля — если
# подтверждение не пришло вовремя. Подтверждение в свою очередь работает в
# той же самой SSH-сессии, что применяла режим: если она жива — человек
# успевает набрать "y" и таймер отменяется; если сессия упала — input()
# получает EOFError почти сразу (закрылся stdin), мы тихо выходим, а таймер
# срабатывает сам и восстанавливает доступ без участия человека.
def _schedule_rollback_watchdog(timeout_sec: int) -> bool:
    """Планирует безусловный автооткат через systemd-run --on-active.
    Намеренно простая команда без вычисления "почему откатываем" — сам
    _rollback_full_mode() ничего не диагностирует, просто гарантированно
    останавливает туннель и снимает все добавленные нами маршруты."""
    _cancel_rollback_watchdog()  # на случай висящего таймера с прошлого раза
    r = _run(
        [
            "systemd-run",
            f"--unit={ROLLBACK_UNIT}",
            f"--on-active={timeout_sec}s",
            "--description=WARP commit-confirm: автооткат FULL-режима",
            sys.executable, str(MODULE_PATH), "--auto-rollback",
        ],
        capture=True, check=False,
    )
    if r.returncode != 0:
        warn(f"Не удалось запланировать сторожевой автооткат (systemd-run): "
             f"{(r.stderr or '').strip()[:200] or 'неизвестная ошибка'}")
        return False
    return True


def _cancel_rollback_watchdog() -> None:
    """Отменяет ещё не сработавший таймер автооткат — вызывается и при
    успешном подтверждении, и превентивно перед постановкой нового."""
    _run(["systemctl", "stop", f"{ROLLBACK_UNIT}.timer"], capture=True, quiet=True, check=False)
    _run(["systemctl", "reset-failed", f"{ROLLBACK_UNIT}.service"], capture=True, quiet=True, check=False)


class _ConfirmTimeout(Exception):
    """Внутренний сигнал истечения окна подтверждения (см. _confirm_with_timeout)."""


def _confirm_with_timeout(prompt: str, timeout_sec: int) -> bool:
    """input() с жёстким wall-clock таймаутом через signal.alarm — НЕ через
    select/termios, чтобы не тянуть платформенные ограничения (Windows тут
    не актуален, модуль исполняется только на Linux-сервере, но alarm()
    проще и надёжнее прерывает блокирующий read под SIGALRM, чем опрос
    дескриптора). Если SSH-сессия порвалась, stdin закрывается и input()
    кидает EOFError даже раньше, чем долетит alarm — оба случая трактуются
    одинаково: подтверждения не было."""
    def _on_alarm(signum, frame):
        raise _ConfirmTimeout()

    old_handler = signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(timeout_sec)
    try:
        ans = input(prompt).strip().lower()
        return ans in ("y", "yes", "да", "д")
    except (_ConfirmTimeout, EOFError, KeyboardInterrupt, ValueError, OSError):
        # EOFError — обычный "чистый" обрыв канала при чтении.
        # ValueError/OSError — на случай, если stdin успел закрыться как
        # файловый объект ДО вызова input() (а не просто отдать EOF при
        # чтении) — оба исхода трактуем одинаково: подтверждения не было.
        return False
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)


def _rollback_full_mode() -> None:
    """Безусловный аварийный откат: останавливает туннель и снимает ВСЕ
    маршруты, учтённые в WARP_ACTIVE_ROUTES (split-default 0.0.0.0/1 +
    128.0.0.0/1, и всё, что было добавлено в SELECTIVE/RUNET до переключения
    в FULL). Намеренно не пытается восстановить orig_gw/orig_if и не читает
    ORIG_ROUTE_FILE — основной дефолтный маршрут мы никогда не трогали
    (только накладывали на него более точные split-default маршруты), так
    что простого снятия наших оверлеев достаточно для возврата к
    маршрутизации в точности как до включения WARP. Это и есть причина,
    по которой откат надёжен даже если ровно та же причина, что сломала
    SSH, мешала бы восстановить orig_gw.

    РАСШИРЕНИЕ (Endpoint-менеджер, аддитивно, не меняет логику ниже):
    _change_warp_endpoint() переиспользует ровно этот же watchdog-юнит
    (УТ-9) для смены Endpoint в FULL-режиме. Если на момент срабатывания
    watchdog существует /etc/wireguard/wg-warp.conf.endpoint-backup —
    значит откат вызван неподтверждённой сменой Endpoint, а не обычным
    включением FULL. В этом случае ПЕРЕД остановкой туннеля возвращаем
    старый конфиг — иначе при следующем запуске туннель поднялся бы уже с
    новым, непроверенным Endpoint."""
    core = _core_module()
    if WG_CONFIG_ENDPOINT_BACKUP.exists():
        core.log_to_file("WARN", "WARP commit-confirm: откат смены Endpoint — восстанавливается предыдущий конфиг.")
        try:
            WG_CONFIG.write_text(WG_CONFIG_ENDPOINT_BACKUP.read_text())
            WG_CONFIG.chmod(0o600)
        except Exception as e:
            core.log_to_file("ERROR", f"WARP commit-confirm: не удалось восстановить endpoint-backup: {e}")
        WG_CONFIG_ENDPOINT_BACKUP.unlink(missing_ok=True)

    core.log_to_file(
        "WARN",
        "WARP commit-confirm: подтверждение не получено за "
        f"{COMMIT_CONFIRM_TIMEOUT} сек — выполняется автоматический откат FULL-режима.",
    )
    _manage_cron(False)
    _clear_active_routes()
    # Юнит — транспорт-aware (_warp_service_name): watchdog срабатывает и на
    # неподтверждённой смене Endpoint в FULL — под AWG остановка hardcoded
    # vanilla-юнита оставила бы AWG-туннель поднятым при снятых маршрутах.
    _run(["systemctl", "stop", _warp_service_name()], capture=True, quiet=True, check=False)
    _state_set("WARP_CONNECTED", False)
    _warp_state_save_autonomously()


def _apply_full_mode_with_commit_confirm(ssh_client_ip: str,
                                         protect_ips: Optional[list[str]] = None) -> None:
    """Обёртка над _warp_apply_full_mode() с commit-confirm защитой.

    Порядок принципиален: таймер ставится ДО применения маршрутов — если
    процесс оборвётся (вместе с SSH) прямо посреди _warp_apply_full_mode(),
    откат всё равно сработает по расписанию независимо от живости текущего
    процесса/сессии."""
    watchdog_armed = _schedule_rollback_watchdog(COMMIT_CONFIRM_TIMEOUT)
    if not watchdog_armed:
        warn("Защитная сетка commit-confirm недоступна (нет systemd-run?) — "
             "применяем FULL без страховки, как раньше.")

    _warp_apply_full_mode(ssh_client_ip, protect_ips)

    if not watchdog_armed:
        return

    info(f"Изменения применены. Если связь жива — подтвердите в течение "
         f"{COMMIT_CONFIRM_TIMEOUT} сек. Если нет (или вы не успели) — "
         f"автооткат восстановит доступ сам, без вашего участия.")
    confirmed = _confirm_with_timeout(
        f"{YELLOW}SSH работает? Подтвердите [y/N]:{NC} ",
        COMMIT_CONFIRM_TIMEOUT,
    )
    if confirmed:
        _cancel_rollback_watchdog()
        success("Подтверждено — автооткат отменён, режим FULL закреплён.")
    else:
        warn(f"Подтверждение не получено — через несколько секунд (до "
             f"{COMMIT_CONFIRM_TIMEOUT} сек. с момента применения) сработает "
             f"автоматический откат и SSH будет восстановлен.")


# =============================================================================
#  CRON: ФОНОВЫЙ РЕРЕЗОЛВ ДОМЕНОВ ДЛЯ SELECTIVE (--sync)
# =============================================================================
def _manage_cron(enable: bool) -> None:
    CRON_FILE.unlink(missing_ok=True)
    if enable:
        content = f"{CRON_SYNC_INTERVAL} root {sys.executable} {MODULE_PATH} --sync >/dev/null 2>&1\n"
        CRON_FILE.write_text(content)
        CRON_FILE.chmod(0o644)


def _standalone_sync() -> None:
    """Точка входа для cron (`warp.py --sync`). Атомарно перечитывает
    state.json под эксклюзивной fcntl-блокировкой и перечитывает файл ещё
    раз непосредственно перед записью — чтобы никогда не затереть UUID
    пользователей Xray или другие ключи ядра, изменённые конкурентно
    (например, активной SSH-сессией с открытым меню инсталлятора).

    Отчётность (bug 1.4): раньше синк молчал при любых исходах — теперь
    каждое содержательное событие пишется в /var/log/chimera.log через
    core.log_to_file() (stdout крона уходит в /dev/null, но лог-файл
    остаётся): отказ резолва (полный/частичный), фактические изменения
    маршрутов (+N/−M). Полный отказ резолва — маршруты вообще не трогаем
    (лучше чуть устаревшие маршруты, чем никакого туннеля для доменов);
    частичный — старые маршруты НЕ снимаем (атрибутировать их к доменам
    нельзя), только добавляем новые."""
    core = _core_module()
    if not core.STATE_FILE.exists():
        return

    import fcntl
    try:
        with core.STATE_FILE.open("r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                content = f.read()
                if not content:
                    return
                try:
                    state = json.loads(content)
                except json.JSONDecodeError:
                    return

                if state.get("warp_mode") != MODE_SELECTIVE:
                    return
                # Гейт «туннель поднят» — транспорт-aware (_warp_service_active
                # → _warp_service_name): под AWG vanilla-проверка ложно
                # возвращала бы cron-синк молча, маршруты selective протухали.
                if not _warp_service_active():
                    return

                custom_ips     = state.get("warp_custom_ips", [])
                custom_domains = state.get("warp_custom_domains", [])
                old_routes     = state.get("warp_active_routes", [])

                # Курируемые списки (RU/GeoBlock/Google AI, warp_curated_lists.py)
                # ререзолвятся здесь наравне с собственными доменами пользователя —
                # у них свой суточный cron на ОБНОВЛЕНИЕ списка доменов, а этот,
                # 5-минутный, как и раньше просто резолвит текущий набор доменов в IP.
                all_domains = list(custom_domains) + get_enabled_curated_domains()

                resolved_cidrs, failed = _resolve_domains_detailed(all_domains)
                if all_domains and not resolved_cidrs and failed:
                    # Полный отказ резолва: старые маршруты — последний
                    # известный рабочий набор, снимать их нельзя.
                    core.log_to_file(
                        "WARN",
                        f"WARP --sync: резолв не удался ни для одного из "
                        f"{len(all_domains)} доменов ({failed[0][1]}) — "
                        f"маршруты не трогаю, прежние ({len(old_routes)}) "
                        f"сохранены.")
                    return

                desired = {ip if "/" in ip else f"{ip}/32" for ip in custom_ips}
                desired |= set(resolved_cidrs)
                desired = sorted(desired)

                if desired == sorted(old_routes) and not failed:
                    return  # ничего не изменилось — не трогаем ядро Linux

                # Частичный отказ резолва: старые маршруты НЕ снимаем —
                # атрибутировать маршрут к конкретному домену нельзя, а
                # снять маршрут неразрешившегося домена = разорвать его
                # туннель до восстановления DNS. Только добавляем новые.
                if failed:
                    names = ", ".join(d for d, _ in failed[:5]) \
                            + ("…" if len(failed) > 5 else "")
                    core.log_to_file(
                        "WARN",
                        f"WARP --sync: {len(failed)} из {len(all_domains)} "
                        f"доменов не разрешаются ({names}) — существующие "
                        f"маршруты сохранены, снятие отключено до восстановления "
                        f"резолва.")
                    routes_to_del: list[str] = []
                else:
                    routes_to_del = [c for c in old_routes if c not in desired]

                routes_to_add = [c for c in desired if c not in old_routes]

                for cidr in routes_to_del:
                    _run(["ip", "route", "del", cidr, "dev", WG_INTERFACE], capture=True, quiet=True)
                for cidr in routes_to_add:
                    _run(["ip", "route", "add", cidr, "dev", WG_INTERFACE], capture=True, quiet=True)

                if routes_to_del or routes_to_add:
                    core.log_to_file(
                        "INFO",
                        f"WARP --sync: маршруты обновлены "
                        f"(+{len(routes_to_add)}, −{len(routes_to_del)}; "
                        f"всего {len(desired)}).")

                # ВАЖНО: запись делается напрямую в fresh_state, а НЕ через
                # _warp_state_save_autonomously(). Та функция берёт значения
                # из in-memory глобалей core.WARP_*, которых в свежем
                # процессе крона (`python warp.py --sync`) просто не
                # существует (core.WARP_ACTIVE_ROUTES никогда не был
                # установлен в этом процессе) — вызов автономной save-
                # функции здесь затёр бы только что посчитанные маршруты
                # пустым списком. Поэтому old_routes/desired читаются и
                # пишутся напрямую из/в тот же JSON, под тем же flock.
                f.seek(0)
                fresh_content = f.read()
                fresh_state = json.loads(fresh_content) if fresh_content else {}
                fresh_state["warp_active_routes"] = desired
                f.seek(0)
                f.truncate()
                f.write(json.dumps(fresh_state, indent=2, ensure_ascii=False))
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
    except Exception as e:
        core.log_to_file("ERROR", f"WARP --sync: {e}")


# =============================================================================
#  ENDPOINT WARP — ХРАНЕНИЕ КЭША/ИСТОРИИ (мимо _WARP_STATE_MAP, п.5/УТ-6)
# =============================================================================
# _WARP_STATE_MAP — явный белый список core-глобалей (см. шапку файла), и
# расширять его не нужно: warp_endpoint_cache/warp_endpoint_history — это
# собственные данные эндпоинт-менеджера, а не состояние ядра core.WARP_*.
# Поэтому, как и _standalone_sync(), эти функции читают/пишут core.STATE_FILE
# напрямую под fcntl.flock, перечитывая файл непосредственно перед записью —
# чтобы не затереть конкурентные изменения (cron --sync, параллельная
# SSH-сессия с открытым меню).
_ENDPOINT_CACHE_KEY   = "warp_endpoint_cache"
_ENDPOINT_HISTORY_KEY = "warp_endpoint_history"


def _endpoint_cache_load() -> dict:
    core = _core_module()
    default = {"endpoints": [], "scanned_at": None, "valid": False}
    if not core.STATE_FILE.exists():
        return default
    try:
        state = json.loads(core.STATE_FILE.read_text())
    except Exception:
        return default
    cache = state.get(_ENDPOINT_CACHE_KEY)
    if not isinstance(cache, dict):
        return default
    cache.setdefault("endpoints", [])
    cache.setdefault("scanned_at", None)
    cache.setdefault("valid", False)
    return cache


def _endpoint_cache_save(endpoints: list[dict], valid: bool) -> bool:
    """УТ-14: при пустой выборке сканирования (endpoints=[]) сохраняется
    valid=False — попытка использовать такой кэш в меню даёт предупреждение
    и предложение пересканировать/взять fallback.

    Список ограничен 100 записями (багрепорт 16.12.2026: п.2 сканирует
    полный список v4+IPv6 — без лимита state.json распухал бы на каждый
    скан; записи уже отсортированы по score, обрезка — хвост).

    Возвращает True/False — вызывающий код в меню (ветка сканирования)
    обязан проверить результат и сделать паузу перед os.system("clear"),
    иначе сообщение об ошибке физически не видно на экране (warn() в этом
    модуле и так пишет в core.log_to_file() при каждом вызове — см. шапку
    файла, строки 112–124 — поэтому в /var/log/chimera.log сообщение
    остаётся в любом случае, даже если экран его стёр)."""
    core = _core_module()
    if not _ensure_state_file():
        return False
    import fcntl
    try:
        with core.STATE_FILE.open("r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                content = f.read()
                state = json.loads(content) if content else {}
                state[_ENDPOINT_CACHE_KEY] = {
                    "endpoints": endpoints[:100],
                    "scanned_at": time.time(),
                    "valid": valid,
                }
                f.seek(0)
                f.truncate()
                f.write(json.dumps(state, indent=2, ensure_ascii=False))
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        return True
    except Exception as e:
        warn(f"Не удалось сохранить кэш Endpoint: {type(e).__name__}: {e}")
        return False


def _merge_engine_verified_rows(candidates: list[dict]) -> list[dict]:
    """Список выбора п.2/п.3 = TCP-находки ⊕ верифицированные движком
    (working, <24 ч) ⊕ текущий runtime-эндпоинт (багрепорт 16.12.2026:
    на хостингах, где CF не отвечает по TCP, рабочие UDP-эндпоинты в
    TCP-список не попадают вовсе — теперь строки движка приходят из его
    отчёта). Порядок: текущий runtime (метка «текущий») → движковые
    working (по score движка) → TCP-находки (как отсканированы). Дубликаты
    по endpoint убираются; движковые строки несут rtt_ms/score движка."""
    current = _get_warp_endpoint_full()
    engine_rows: list[dict] = []
    try:
        import chimera.modules.warp_endpoint_health as engine
        st = engine.state_load()
        now = time.time()
        for row in st.get("report") or []:
            if not isinstance(row, dict) or row.get("verdict") != "working":
                continue
            ts = int(row.get("ts") or 0)
            if not ts or now - ts >= 24 * 3600:
                continue
            ep = str(row.get("endpoint") or "")
            if not ep or ep == current:
                continue
            engine_rows.append({
                "endpoint": ep,
                "rtt_ms": row.get("rtt_ms"),
                "score": row.get("score"),
                "icmp_ok": None,
                "engine": True,
            })
    except Exception:  # noqa: BLE001 — нет движка/отчёта — только TCP-находки
        engine_rows = []

    def _score_key(r: dict) -> tuple[bool, float]:
        s = r.get("score")
        return (not isinstance(s, (int, float)),
                -float(s) if isinstance(s, (int, float)) else 0.0)

    engine_rows.sort(key=_score_key)  # score desc, None — в конец
    out: list[dict] = []
    seen: set[str] = set()
    if current:
        out.append({"endpoint": current, "rtt_ms": None, "score": None,
                    "icmp_ok": None, "current": True})
        seen.add(current)
    for row in engine_rows:
        if row["endpoint"] not in seen:
            out.append(row)
            seen.add(row["endpoint"])
    for c in candidates or []:
        ep = c.get("endpoint")
        if ep and ep not in seen:
            out.append(c)
            seen.add(ep)
    return out


def _endpoint_history_load() -> list[dict]:
    core = _core_module()
    if not core.STATE_FILE.exists():
        return []
    try:
        state = json.loads(core.STATE_FILE.read_text())
    except Exception:
        return []
    history = state.get(_ENDPOINT_HISTORY_KEY, [])
    return history if isinstance(history, list) else []


def _endpoint_history_add(endpoint: str, metrics: Optional[dict] = None) -> None:
    """УТ-6: не более 10 записей; повторное использование — обновляет
    used_at и поднимает запись в начало, без дублей.

    metrics (спец. warp-health) — метрики смены (rtt_ms/loss_pct/colo/
    reason — реальные потери и нода от движка L0-L4, не TCP-RTT сканера):
    сохраняются в запись и показываются списком выбора из истории."""
    core = _core_module()
    if not _ensure_state_file():
        return
    import fcntl
    try:
        with core.STATE_FILE.open("r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                content = f.read()
                state = json.loads(content) if content else {}
                history = state.get(_ENDPOINT_HISTORY_KEY, [])
                if not isinstance(history, list):
                    history = []
                history = [h for h in history if h.get("endpoint") != endpoint]
                entry = {"endpoint": endpoint, "used_at": time.time()}
                if isinstance(metrics, dict):
                    entry.update({k: metrics[k] for k in
                                  ("rtt_ms", "loss_pct", "colo", "reason")
                                  if metrics.get(k) is not None})
                history.insert(0, entry)
                state[_ENDPOINT_HISTORY_KEY] = history[:ENDPOINT_HISTORY_MAX]
                f.seek(0)
                f.truncate()
                f.write(json.dumps(state, indent=2, ensure_ascii=False))
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
    except Exception as e:
        warn(f"Не удалось обновить историю Endpoint: {type(e).__name__}: {e}")


# =============================================================================
#  ENDPOINT WARP — ЗОНДИРОВАНИЕ (уровни 1–2, п.3 ТЗ)
# =============================================================================
def _tcp_probe(host: str, port: int, timeout: float = ENDPOINT_TCP_TIMEOUT) -> Optional[float]:
    """Уровень 1: TCP-connect зонд, RTT в мс или None.
    УТ-3: UDP-зонд для WireGuard не работает (сервер молча дропает любой
    пакет, не являющийся валидным handshake-init) — поэтому используем
    TCP-connect как массовый фильтр 'узел отвечает / не отвечает'.
    Достоверное подтверждение реального WARP-трафика на конкретном Endpoint
    даёт только сам handshake-чек в _verify_warp_handshake(), выполняемый
    один раз — на этапе применения, а не на этапе массового сканирования."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return (time.perf_counter() - start) * 1000.0
    except OSError:
        return None


def _icmp_probe(host: str, timeout: float = ENDPOINT_ICMP_TIMEOUT) -> bool:
    """Уровень 2: ICMP ping через системный бинарь — как и весь остальной
    модуль (curl/wg/ip/systemctl), внешние проверки идут через _run().
    Если ping недоступен или ICMP блокирован — просто False, без ошибки
    (п.3 ТЗ: 'ICMP ping, если разрешён')."""
    if not command_exists("ping"):
        return False
    r = _run(
        ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), host],
        capture=True, check=False,
    )
    return r.returncode == 0


def _select_scan_targets(hosts_per_subnet: Optional[tuple[int, int]] = None) -> list[str]:
    """Из каждой /24 берёт 3–6 случайных хостов (Anycast — сканировать все
    254 адреса избыточно: весь /24 отвечает с одной логической точки входа
    Cloudflare). .hosts() уже исключает адрес сети и broadcast.

    hosts_per_subnet — переопределение диапазона «хостов на /24» (спец.
    warp-health: параметры сканера; дефолт — WARP_HOSTS_PER_SUBNET).

    IPv6 (багрепорт 16.12.2026): если у сервера есть v6-транзит
    (_server_has_ipv6), добавляются случайные адреса из каждого v6-пула
    /48 (get_scan_ranges_v6 — блок poolsV6 warpscout + статика CF).
    /48 нельзя .hosts() (2^80 адресов) — случайный сэмплинг, как у
    warpscout; Anycast — весь /48 не нужен."""
    import ipaddress
    import random
    lo, hi = hosts_per_subnet or WARP_HOSTS_PER_SUBNET
    targets: list[str] = []
    for cidr in get_scan_ranges():
        net = ipaddress.ip_network(cidr, strict=False)
        hosts = list(net.hosts())
        if not hosts:
            continue
        k = min(len(hosts), random.randint(lo, hi))
        targets.extend(str(h) for h in random.sample(hosts, k))
    if _server_has_ipv6():
        for cidr in get_scan_ranges_v6():
            net = ipaddress.ip_network(cidr, strict=False)
            host_bits = net.max_prefixlen - net.prefixlen
            if host_bits <= 0:
                continue
            k = random.randint(*WARP_V6_HOSTS_PER_POOL)
            for _ in range(k):
                offset = random.getrandbits(host_bits)
                targets.append(str(ipaddress.ip_address(int(net.network_address) + offset)))
    return targets


_WARP_V6_AVAIL: Optional[bool] = None


def _server_has_ipv6() -> bool:
    """Есть ли у сервера реальный IPv6-транзит: default-маршрут v6 И хотя бы
    один GUA-адрес (fd00::/8 ULA — не считается: ULA-острова awg не дают
    интернет-транзита). Результат кэшируется на процесс — маршрут меняется
    редко, а зовётся из каждого скана/пробы.

    Реализация: `ip -6 route show default` (непустой stdout) + `ip -6 addr
    show scope global` (строки inet6; fe80 link-local и fd00::/8 ULA
    отсеиваются; блок адресов wg-warp пропускается целиком — туннельный
    GUA 2606:4700:… не транзит, реальный транзит = внешний интерфейс).
    Нет утилиты ip / нет v6 — тихо False (v4-скан не страдает)."""
    global _WARP_V6_AVAIL
    if _WARP_V6_AVAIL is not None:
        return _WARP_V6_AVAIL
    import ipaddress
    avail = False
    try:
        r_route = _run(["ip", "-6", "route", "show", "default"],
                       capture=True, quiet=True, check=False)
        if r_route.returncode == 0 and (r_route.stdout or "").strip():
            r_addr = _run(["ip", "-6", "addr", "show", "scope", "global"],
                          capture=True, quiet=True, check=False)
            # Блок адресов wg-warp пропускаем целиком: туннельный GUA
            # (2606:4700:…) — не транзит. Заголовок «N: <iface>: <flags>»
            # задаёт интерфейс для inet6-строк ниже него.
            on_warp_iface = False
            for line in (r_addr.stdout or "").splitlines():
                parts = line.strip().split()
                if parts and parts[0].endswith(":") and parts[0][:-1].isdigit():
                    on_warp_iface = WG_INTERFACE in line
                    continue
                if on_warp_iface:
                    continue
                if len(parts) < 2 or parts[0] != "inet6":
                    continue
                try:
                    addr = ipaddress.ip_address(parts[1].split("/")[0])
                except ValueError:
                    continue
                if addr.is_link_local or addr.is_private:
                    continue  # fe80::/10 и fd00::/8 ULA — не транзит
                avail = True
                break
    except Exception:  # noqa: BLE001 — определение среды, не даём упасть скану
        avail = False
    _WARP_V6_AVAIL = avail
    return avail


def _probe_host_all_ports(host: str, ports: tuple[int, ...] = (),
                          tcp_timeout: Optional[float] = None) -> Optional[dict]:
    """УТ-12: проверяет ОДИН хост по ВСЕМ портам (WARP_SCAN_PORTS или свой
    список `ports` — спец. warp-health), возвращает лучший (минимальный RTT)
    сработавший порт + результат ICMP. `tcp_timeout` — свой таймаут TCP-зонда
    (дефолт ENDPOINT_TCP_TIMEOUT). None, если ни один порт не ответил."""
    best_port: Optional[int] = None
    best_rtt: Optional[float] = None
    scan_ports: tuple[int, ...] = tuple(ports) or WARP_SCAN_PORTS
    timeout = ENDPOINT_TCP_TIMEOUT if tcp_timeout is None else tcp_timeout
    for port in scan_ports:
        rtt = _tcp_probe(host, port, timeout=timeout)
        if rtt is not None and (best_rtt is None or rtt < best_rtt):
            best_port, best_rtt = port, rtt
    if best_port is None:
        return None
    return {
        "host": host,
        "port": best_port,
        "rtt_ms": round(best_rtt, 1),
        "tcp_ok": True,
        "icmp_ok": _icmp_probe(host),
    }


def _score_probe(result: dict) -> float:
    """score = (tcp_ok?50:0) + (icmp_ok?30:0) + max(0, 20 − rtt_ms/10) — формула из п.3 ТЗ."""
    tcp_part = 50.0 if result.get("tcp_ok") else 0.0
    icmp_part = 30.0 if result.get("icmp_ok") else 0.0
    rtt_ms = result.get("rtt_ms")
    rtt_part = max(0.0, 20.0 - (rtt_ms / 10.0)) if rtt_ms is not None else 0.0
    return tcp_part + icmp_part + rtt_part


def _scan_warp_endpoints(top: Optional[int] = 5,
                         ports: Optional[tuple[int, ...]] = None,
                         early_stop: Optional[int] = None,
                         hosts_per_subnet: Optional[tuple[int, int]] = None,
                         tcp_timeout: Optional[float] = None) -> list[dict]:
    """Параллельное сканирование WARP_SCAN_RANGES (п.2 ТЗ). Только Python +
    stdlib (socket, concurrent.futures, ipaddress, random) + системные
    ping/curl, уже используемые в остальном модуле.
    top=None — вернуть ВСЕ результаты (режим «таблица подсетей» из
    chimera/modules/warp_subnet_table.py группирует их по /24 сам;
    дефолт 5 — прежнее поведение топ-5 для выбора эндпоинта).

    Параметры спец. warp-health (сканер настраивается из настроек движка
    здоровья/глубокого скана — идея soroushse7o/warp-endpoint-scanner):
      • ports — свои порты TCP-разведки (дефолт WARP_SCAN_PORTS);
      • early_stop — остановить скан после N отвечающих хостов (0/None —
        сканировать всё; топ уже набран — не жечь время);
      • hosts_per_subnet — (min, max) хостов на /24 (дефолт
        WARP_HOSTS_PER_SUBNET);
      • tcp_timeout — таймаут TCP-зонда, с (дефолт ENDPOINT_TCP_TIMEOUT).
    УТ-7: ThreadPoolExecutor(max_workers=min(100,len(targets))); на
    KeyboardInterrupt — немедленный cancel_futures=True, без ожидания
    зависших проверек."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    targets = _select_scan_targets(hosts_per_subnet)
    if not targets:
        warn("Не удалось сформировать список адресов для сканирования.")
        return []

    scan_ports: tuple[int, ...] = tuple(ports) if ports else WARP_SCAN_PORTS
    timeout = ENDPOINT_TCP_TIMEOUT if tcp_timeout is None else tcp_timeout
    v6_targets = sum(1 for t in targets if ":" in t)
    info(f"Сканирование {len(targets)} адресов CF (v4: {len(targets) - v6_targets}, "
         f"IPv6: {v6_targets}; до {len(scan_ports)} портов на хост, "
         f"таймаут {timeout}с"
         + (f", early-stop после {early_stop}" if early_stop else "")
         + ")... Ctrl+C — прервать."
         + ("  IPv6-пулы подключены." if v6_targets else ""))

    # Доп. аргументы пробе — ТОЛЬКО когда отличаются от дефолта: патчи
    # _probe_host_all_ports в тестах (test_warp_subnet_table) ждут вызов
    # ровно с одним позиционным аргументом.
    probe_kwargs: dict = {}
    if ports:
        probe_kwargs["ports"] = tuple(ports)
    if tcp_timeout is not None:
        probe_kwargs["tcp_timeout"] = float(tcp_timeout)

    results: list[dict] = []
    max_workers = min(100, max(1, len(targets)))
    executor = ThreadPoolExecutor(max_workers=max_workers)
    futures = {executor.submit(_probe_host_all_ports, h, **probe_kwargs): h for h in targets}
    try:
        for future in as_completed(futures):
            res = future.result()
            if res:
                results.append(res)
                if early_stop and len(results) >= early_stop:
                    info(f"Early-stop: набрано {len(results)} отвечающих хостов — "
                         "оставшиеся проверки отменяются (идея soroushse7o).")
                    for other in futures:
                        other.cancel()
                    break
    except KeyboardInterrupt:
        warn("Сканирование прервано пользователем — отменяю незавершённые проверки...")
        executor.shutdown(wait=False, cancel_futures=True)
        return []
    executor.shutdown(wait=True)

    for r in results:
        r["score"] = round(_score_probe(r), 1)
        r["endpoint"] = (f"[{r['host']}]:{r['port']}" if ":" in r["host"]
                          else f"{r['host']}:{r['port']}")
    results.sort(key=lambda x: x["score"], reverse=True)
    if top is not None:
        results = results[:top]
    top_res = results[:5] if top is None else results

    if top_res:
        # Разбивка по семьям (багрепорт 16.12.2026): v6-кандидаты в списке
        # видны по скобочному адресу, отдельно не помечаются.
        v4_cnt = sum(1 for r in results if ":" not in r["host"])
        v6_cnt = len(results) - v4_cnt
        success(f"Найдено {len(results)} отвечающих узлов (v4: {v4_cnt}, "
                 f"IPv6: {v6_cnt})"
                 + (f", лучший score {top_res[0]['score']}–{top_res[-1]['score']}."
                    if top is not None else "."))
    else:
        warn("Сканирование не нашло ни одного отвечающего узла.")
    return results


def _probe_single_endpoint(endpoint: str) -> dict:
    """Дешёвый ПРЕДФИЛЬТР одного 'ip:port'/'[v6]:port' (текущий / из
    истории / fallback): TCP-RTT на указанный порт + ICMP (п.7 ТЗ). С bug 1.4
    НЕ является вердиктом о живости WireGuard-эндпоинта: WARP работает по
    UDP, и TCP-connect может молча дропаться на полностью рабочем
    эндпоинте (и наоборот — edge Cloudflare отвечает SYN на почти любой
    порт, не гарантируя UDP-WireGuard). Авторитетная проверка —
    _probe_endpoint_handshake(); здесь — только ранжирование по RTT."""
    try:
        host, port_s = endpoint.rsplit(":", 1)
        port = int(port_s)
    except ValueError:
        return {"endpoint": endpoint, "tcp_ok": False, "icmp_ok": False, "rtt_ms": None}
    host = host.strip().strip("[]")  # [v6]:порт — сокетам нужен голый адрес
    rtt = _tcp_probe(host, port)
    icmp_ok = _icmp_probe(host) if rtt is not None else False
    return {
        "endpoint": endpoint,
        "tcp_ok": rtt is not None,
        "icmp_ok": icmp_ok,
        "rtt_ms": round(rtt, 1) if rtt is not None else None,
    }


# =============================================================================
#  ТРАНСПОРТ-АБСТРАКЦИЯ WARP (wg ↔ awg)
# =============================================================================
# Транспорт WARP-over-AmneziaWG (warp_awg.py) маскирует тот же wg-warp под
# AmneziaWG-обфускацию (DPI режет vanilla-WireGuard UDP — ветка wg_udp_blocked
# движка здоровья): интерфейс/конфиг/ключи НЕ меняются, меняются бинарь
# (wg → awg), тип kernel-link (wireguard → amneziaawg) и systemd-юнит.
# Все четыре хелпера ниже — ЕДИНСТВЕННАЯ точка правды о транспорте; движок
# здоровья (warp_endpoint_health) и таблица подсетей (warp_subnet_table)
# резолвят их ЛЕНИВО через getattr-фолбэки (см. _warp_mod() в движке), а
# пробы этого модуля ходят через них напрямую — переключение wg↔awg
# прозрачное, без правок вызывающего кода.
def _awg_transport_state() -> Optional[bool]:
    """Активен ли транспорт WARP-over-AmneziaWG: True/False; None — не
    удалось определить (конфиг не читается И state warp_awg недоступен).

    Источник правды — КОНФИГ прода: warp_awg.enable/disable пишет/вычищает
    AWG-директивы (Jc = …) в /etc/wireguard/wg-warp.conf, и именно их
    прочитает awg-quick при следующем up — state-файл только кэш мнения.
    Конфиг недоступен (нет root/нет файла) → state warp_awg; нет и его →
    None (вызывающие деградируют честно: vanilla-wg с пометкой unknown)."""
    try:
        if WG_CONFIG.exists():
            text = WG_CONFIG.read_text(encoding="utf-8", errors="replace")
            # Jc — первичная AWG-директива: пишется всегда при включении
            # обфускации и никогда не встречается в vanilla-wg конфиге.
            return re.search(r"^\s*Jc\s*=", text, flags=re.MULTILINE) is not None
    except OSError:
        pass
    try:
        from chimera.modules import warp_awg
        enabled = warp_awg.awg_transport_enabled()
        if isinstance(enabled, bool):
            return enabled
    except Exception:  # noqa: BLE001 — модуля нет/битый state → честный None
        pass
    return None


def _tool_on_path(cmd: str) -> bool:
    """Есть ли бинарь в PATH: command_exists ядра; если ядро недоступно
    (unit-тесты без _core, cron-окружение с обрезанным импортом) — прямой
    shutil.which. Транспорт-хелперы обязаны жить БЕЗ ядра: движок здоровья
    и таблица подсетей зовут их в окружениях, куда _core не грузится."""
    try:
        return command_exists(cmd)
    except Exception:  # noqa: BLE001 — ядро не импортируется → which напрямую
        import shutil
        return shutil.which(cmd) is not None


def _wg_bin() -> str:
    """Бинарь WireGuard-утилит для show/set: 'awg' при активном
    WARP-over-AmneziaWG (vanilla wg не управляет amneziaawg-линками),
    иначе 'wg'; кандидаты ищутся в PATH (wg-quick-варианты установки —
    amneziawg-tools кладут рядом и awg, и awg-quick). Фолбэк 'wg' даже
    при отсутствии бинаря: вызывающий код честно деградирует по rc."""
    if _awg_transport_state() is True:
        return "awg" if _tool_on_path("awg") else "wg"
    for cand in ("wg", "awg"):  # awg-quick-пакет: awg управляет и vanilla-линками
        if _tool_on_path(cand):
            return cand
    return "wg"


def _wg_quick_bin() -> str:
    """Бинарь wg-quick для strip (syncconf/setconf живой конфиг без
    wg-quick-ключей): 'awg-quick' при активном WARP-over-AmneziaWG —
    vanilla wg-quick strip спотыкается о параметры обфускации (Jc/S1/…),
    а vanilla wg syncconf не управляет amneziaawg-линками (баг-репорт
    27.12.2026). Фолбэк 'wg-quick': вызывающий код деградирует по rc —
    keepalive просто не применится до рестарта туннеля."""
    if _awg_transport_state() is True:
        return "awg-quick" if _tool_on_path("awg-quick") else "wg-quick"
    for cand in ("wg-quick", "awg-quick"):
        if _tool_on_path(cand):
            return cand
    return "wg-quick"


def _wg_link_type(iface: Optional[str] = None) -> str:
    """Тип kernel-link для `ip link add <iface> type <X>`: 'amneziaawg'
    при активном WARP-over-AmneziaWG, иначе 'wireguard'. 'unknown' —
    транспорт не определён (конфиг и state недоступны): проба с таким
    типом не поднимается, вызывающий обязан деградировать честно, а не
    угадывать. iface — имя интерфейса (прод wg-warp, wg-scout, wg-probe):
    транспорт у WARP-связки один, параметр оставлен для пер-iface
    расширений и единого вызова из движка/таблицы подсетей."""
    state = _awg_transport_state()
    if state is True:
        return "amneziaawg"
    if state is False:
        return "wireguard"
    return "unknown"


def _warp_service_name() -> str:
    """Имя systemd-юнита прод-туннеля: chimera-warp-awg.service при
    активном WARP-over-AmneziaWG (warp_awg ставит ОТДЕЛЬНЫЙ юнит с ЯВНЫМ
    путём к /etc/wireguard/wg-warp.conf — пакетный awg-quick@.service
    ищет конфиги только в /etc/amnezia/amneziawg/), иначе штатный
    wg-quick@wg-warp. Официальный warp-svc (warp-cli) здесь НЕ используется
    в принципе (см. шапку модуля) — имени быть не может, выбор бинарный."""
    if _awg_transport_state() is True:
        return AWG_WARP_SERVICE
    return WG_SERVICE


def _transport_label(iface: Optional[str] = None) -> str:
    """Человекочитаемый транспорт для статусов/таблиц: 'WARP-over-AmneziaWG'
    при активном AWG-транспорте, иначе 'WARP (kernel WG)' (в т.ч. при
    неопределённом транспорте — vanilla-wg остаётся дефолтом мира)."""
    if _awg_transport_state() is True:
        return TRANSPORT_LABEL_AWG
    return TRANSPORT_LABEL_WG


def _awg_scout_junk_args() -> tuple:
    """Junk-аргументы (jc/jmin/jmax + i1-i5) для `awg set` ВРЕМЕННОГО
    scout/probe-интерфейса (wg-scout/wg-probe) при AWG-транспорте: свежий
    amneziaawg-линк получает дефолтную обфускацию — проба обязана
    хендшейкаться ТЕМИ ЖЕ junk-параметрами, что и прод, иначе её вердикт
    ничего не говорит о проде. S1-S4/H1-H4 НЕ передаются принципиально:
    vanilla-WG пир Cloudflare их не поймёт (ground truth — warpscout -p
    awg против CF: ровно jc/jmin/jmax+i1). Vanilla-wg → пусто (аргументы
    несовместимы с wg set). Пустые I2-I5 не передаются (I1 — якорь цепочки)."""
    if _awg_transport_state() is not True:
        return ()
    try:
        from chimera.modules import warp_awg
        params = warp_awg.awg_params_current()
    except Exception:  # noqa: BLE001 — нет модуля/параметров → проба без junk
        return ()
    if not params:
        return ()
    args: list = [
        "jc", str(params.get("jc", 4)),
        "jmin", str(params.get("jmin", 40)),
        "jmax", str(params.get("jmax", 70)),
    ]
    for key in ("i1", "i2", "i3", "i4", "i5"):
        val = str(params.get(key) or "").strip()
        if val:
            args += [key, val]
    return tuple(args)


# Псевдоним для движка здоровья: его ленивый слой (warp_endpoint_health.
# _awg_probe_junk_args) исторически зовёт «probe»-имя, спека — «scout»;
# оба обязаны резолвиться в ОДНУ реализацию (см. test_warp_awg).
_awg_probe_junk_args = _awg_scout_junk_args


# =============================================================================
#  APPARMOR-ПРОФИЛЬ wg: временные ключ-файлы wg-probe/wg-scout в /tmp
# =============================================================================
def ensure_wg_apparmor_tmp_keys() -> bool:
    """Ubuntu ≥ 26.04 поставляет AppArmor-профиль «wg» (пакет apparmor) в
    enforce-режиме: wg разрешено читать ТОЛЬКО /etc/wireguard/** — включая
    приватные ключи. Временные ключ-файлы сессий wg-probe/wg-scout
    (tempfile.mkstemp в /tmp) при этом дают «wg set ...: fopen: Permission
    denied» — все тест-драйвы L2 движка здоровья становятся unverified на
    ровном месте (инцидент 15.12.2026 «forken: Permission denied» и
    16.12.2026, скрины Endpoint Manager).

    Лечение — ШТАТНАЯ точка расширения профиля: «include if exists
    <local/wg>» в самом профиле → /etc/apparmor.d/local/wg. Идемпотентна:
    правила уже на месте → no-op; профиль wg не установлен → True (wg не
    confined, лечить нечего). Возвращает True, если wg может читать
    /tmp/wgprobe-*.key и /tmp/wgscout-*.key."""
    profile = Path("/etc/apparmor.d/wg")
    if not profile.exists():
        return True  # профиля нет — wg не confined (старые Ubuntu/Debian)
    local_dir = Path("/etc/apparmor.d/local")
    local = local_dir / "wg"
    try:
        have = local.read_text() if local.exists() else ""
        if "/tmp/wgprobe-*.key" in have and "/tmp/wgscout-*.key" in have:
            return True  # уже лечили — идемпотентность
        block = (
            "# Chimera (WARP Endpoint Manager / движок здоровья): временные\n"
            "# ключ-файлы wg-probe / wg-scout (tempfile.mkstemp в /tmp).\n"
            "# Профиль wg разрешает читать только /etc/wireguard/** — без этих\n"
            "# правил тест-драйв L2 падает с «wg set ... fopen: Permission\n"
            "# denied» (инциденты 15.12 и 16.12.2026).\n"
            "  owner /tmp/wgprobe-*.key r,\n"
            "  owner /tmp/wgscout-*.key r,\n"
        )
        local_dir.mkdir(parents=True, exist_ok=True)
        with open(local, "a", encoding="utf-8") as f:
            if have and not have.endswith("\n"):
                f.write("\n")
            f.write(block)
        r = _run(["apparmor_parser", "-r", str(profile)],
                 capture=True, quiet=True, check=False)
        if r.returncode != 0:
            warn(f"AppArmor: не удалось перезагрузить профиль wg "
                 f"({_stderr_one_line(r.stderr) or 'rc=' + str(r.returncode)}) — "
                 f"тест-драйвы wg-probe/wg-scout будут падать с "
                 f"«fopen: Permission denied» (лечится вручную: "
                 f"apparmor_parser -r /etc/apparmor.d/wg).")
            return False
        info("AppArmor: профиль wg дополнен (local/wg) — временные "
             "ключ-файлы wg-probe/wg-scout в /tmp снова читаемы.")
        return True
    except OSError as e:
        warn(f"AppArmor: не удалось дополнить профиль wg "
             f"({type(e).__name__}: {e}) — тест-драйвы wg-probe/wg-scout "
             f"могут падать с «fopen: Permission denied».")
        return False


# =============================================================================
#  DNS-ГОНКА НА БУТЕ wg-quick@wg-warp (инцидент 16.12.2026)
# =============================================================================
# На раннем буте resolv.conf смотрит на локальный резолвер (AdGuardHome →
# dnscrypt-proxy), который поднимается ПОЗЖЕ wg-quick@wg-warp (юнит ждёт
# network-online/nss-lookup, но не готовность САМОГО резолвера): wg setconf
# после ретраев резолва МОЛЧА оставляет пир без endpoint — юнит
# «active (exited)», туннель мёртв с рождения, transfer 0/0, Endpoint
# Manager видит runtime «не задан». wgcf по умолчанию пишет в Endpoint
# ДОМЕН, поэтому каждый бут без готового DNS воспроизводит это.
WG_DNS_WAIT_SCRIPT = Path("/usr/local/bin/chimera-wg-endpoint-dns-wait")
WG_UNIT_DROPIN = Path("/etc/systemd/system/wg-quick@wg-warp.service.d/"
                      "chimera-dns-wait.conf")


def _wg_dns_wait_script_content() -> str:
    """Bounded-ожидание готовности DNS перед wg-quick up: 30×1 с на резолв
    endpoint-хоста из /etc/wireguard/wg-warp.conf. IP-литералы (v4/[v6])
    DNS не требуют → мгновенный exit 0. Никогда не фейлит юнит: DNS так и
    не поднялся → продолжаем как раньше (поведение до фикса, но с 30 с
    форы и честной строкой в журнал юнита)."""
    return """#!/bin/bash
# Chimera: bounded-ожидание готовности DNS перед wg-quick up wg-warp.
# Причина: wg setconf молча оставляет пир без endpoint, если домен
# эндпоинта не резолвится (локальный резолвер поднимается позже юнита) —
# туннель «active (exited)», но мёртв с рождения (инцидент 16.12.2026).
CONF=/etc/wireguard/wg-warp.conf
[ -r "$CONF" ] || exit 0
ep=$(grep -E '^[[:space:]]*Endpoint[[:space:]]*=' "$CONF" | head -1 \\
    | cut -d= -f2 | tr -d '[:space:]')
[ -n "$ep" ] || exit 0
host="${ep%:*}"; host="${host#[}"; host="${host%]}"
# IP-литералы (v4/v6) DNS не требуют — выходим сразу
case "$host" in
  *[!0-9a-fA-F.:]*) ;;      # есть не-IP символы → домен → ждём ниже
  *) exit 0 ;;
esac
i=0
while [ "$i" -lt 30 ]; do
  getent hosts "$host" >/dev/null 2>&1 && exit 0
  i=$((i+1)); sleep 1
done
echo "chimera: DNS не готов за 30 с ($host) — wg-quick продолжит как есть" >&2
exit 0
"""


def _ensure_wg_dns_bootfix() -> bool:
    """Ставит/обновляет защиту от DNS-гонки на буте (идемпотентна, меняет
    файлы только при изменении содержания):
      • /usr/local/bin/chimera-wg-endpoint-dns-wait — скрипт ожидания;
      • drop-in к wg-quick@wg-warp (ТОЛЬКО к инстансу wg-warp): After= на
        DNS-сервисы + ExecStartPre=ожидание.
    Возвращает True, если обе части на месте."""
    dropin = (
        "# Chimera — DNS-гонка на буте wg-warp (инцидент 16.12.2026):\n"
        "# wg setconf молча оставляет пир без endpoint, если домен не\n"
        "# резолвится на раннем буте (резолвер поднимается позже юнита).\n"
        "[Unit]\n"
        "After=AdGuardHome.service dnscrypt-proxy.service\n"
        "\n"
        "[Service]\n"
        "ExecStartPre=/usr/local/bin/chimera-wg-endpoint-dns-wait\n"
    )
    changed = False
    try:
        script = _wg_dns_wait_script_content()
        have = (WG_DNS_WAIT_SCRIPT.read_text()
                if WG_DNS_WAIT_SCRIPT.exists() else "")
        if have != script:
            WG_DNS_WAIT_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
            WG_DNS_WAIT_SCRIPT.write_text(script)
            WG_DNS_WAIT_SCRIPT.chmod(0o755)
            changed = True
        have_dropin = (WG_UNIT_DROPIN.read_text()
                       if WG_UNIT_DROPIN.exists() else "")
        if have_dropin != dropin:
            WG_UNIT_DROPIN.parent.mkdir(parents=True, exist_ok=True)
            WG_UNIT_DROPIN.write_text(dropin)
            changed = True
        if changed:
            _run(["systemctl", "daemon-reload"],
                 capture=True, quiet=True, check=False)
            info("DNS-гонка на буте: drop-in wg-quick@wg-warp обновлён "
                 "(After=DNS-сервисы + ExecStartPre-ожидание резолва).")
        return True
    except OSError as e:
        warn(f"Не удалось поставить защиту от DNS-гонки на буте "
             f"({type(e).__name__}: {e}) — туннель может подниматься без "
             f"endpoint до готовности резолвера (см. Экран здоровья).")
        return False


# =============================================================================
#  ENDPOINT WARP — АВТОРИТЕТНАЯ HANDSHAKE-ПРОБА ЧЕРЕЗ wg set (bug 1.4)
# =============================================================================
# Корень бага 1.4: эндпоинты WARP — UDP-only WireGuard, а гейт применения
# проверял их TCP-коннектом (_probe_single_endpoint(...)["tcp_ok"] в
# _change_warp_endpoint и меню ручного ввода). На хостингах, где TCP к
# портам WARP дропается (при живом UDP), ЛЮБОЙ эндпоинт — из сканера, из
# WARP_FALLBACK_ENDPOINTS или введённый вручную — отбрасывался с ложной
# ошибкой «TCP-коннект не прошёл», и единственным путём было ручное
# редактирование
# /etc/wireguard/wg-warp.conf. Единственный честный признак жизни
# UDP-эндпоинта — свежий WireGuard-handshake: ставим кандидата через
# `wg set` на ЖИВОМ интерфейсе wg-warp (runtime-only, конфиг не трогается),
# инициируем handshake, ждём latest-handshakes > 0 (bounded), затем
# гарантированно восстанавливаем исходный runtime-endpoint пира.
def _wg_show_field(field: str, iface: str = WG_INTERFACE) -> str:
    """stdout `wg/awg show <iface> <field>` ('' при любой ошибке — вызывающий
    код трактует как «нет данных»). Бинарь — транспорт-aware (_wg_bin:
    awg при WARP-over-AmneziaWG)."""
    r = _run([_wg_bin(), "show", iface, field], capture=True, quiet=True, check=False)
    return r.stdout or ""


def _wg_latest_handshake(iface: str = WG_INTERFACE) -> int:
    """Epoch ПОСЛЕДНЕГО handshake пиров интерфейса (max по всем пирам;
    0 — handshake не было / wg недоступен / интерфейса нет)."""
    best = 0
    for line in _wg_show_field("latest-handshakes", iface).splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip("-").isdigit():
            best = max(best, int(parts[-1]))
    return best


def _wg_runtime_endpoint(iface: str = WG_INTERFACE) -> Optional[str]:
    """Runtime-endpoint пира ('host:port') из `wg show <iface> endpoints` —
    то, КУДА интерфейс реально шлёт пакеты сейчас (может отличаться от
    конфига после наших же wg set). None — endpoint не задан/(none).

    Инцидент 16.12.2026: регулярка [\\d.]+:\\d+ не матчила IPv6-эндпоинты
    («[2606:4700:...]:2408» — wg-quick выбирает AAAA-ответ резолвера
    первым, см. журнал юнита) — _probe_endpoint_handshake считала
    orig_endpoint=None и «восстанавливала» пира БЕЗ endpoint, убивая
    живой туннель. Теперь берётся последний токен строки, содержащий
    ':' (канон _wg_runtime_endpoint_iface движка здоровья)."""
    for line in _wg_show_field("endpoints", iface).splitlines():
        parts = line.split()
        if len(parts) >= 2 and ":" in parts[-1] and parts[-1] != "(none)":
            return parts[-1]
    return None


def _wg_transfer(iface: str = WG_INTERFACE) -> tuple[int, int]:
    """(rx_bytes, tx_bytes) суммарного трафика пиров интерфейса из
    `wg/awg show <iface> transfer` (транспорт-aware: бинарь _wg_bin —
    vanilla-wg не видит amneziaawg-линки). (0, 0) — нет данных/интерфейса.
    Статус-экран «Статус и диагностика» показывает RX/TX именно отсюда."""
    rx = tx = 0
    for line in _wg_show_field("transfer", iface).splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[-1].isdigit() and parts[-2].isdigit():
            rx += int(parts[-2])
            tx += int(parts[-1])
    return rx, tx


def _fmt_bytes(n: int) -> str:
    """Байты → человекочитаемо (статус-экран RX/TX): 1536 → '1.5 КиБ'."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        return "—"
    for unit in ("Б", "КиБ", "МиБ", "ГиБ", "ТиБ"):
        if abs(n) < 1024 or unit == "ТиБ":
            return f"{n:d} {unit}" if unit == "Б" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} ТиБ"


def _wg_runtime_allowed_ips(iface: str = WG_INTERFACE) -> list[str]:
    """AllowedIPs пира из `wg show <iface> allowed-ips` — обязательная часть
    восстановления пира после пробы (без allowed-ips ядро не знает, какие
    пакеты отдавать пиру, и туннель молча умирает). [] — если '(none)'."""
    for line in _wg_show_field("allowed-ips", iface).splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] != "(none)":
            return parts[1:]
    return []


def _wg_iface_exists(iface: str = WG_INTERFACE) -> bool:
    """Существует ли интерфейс (по `wg show interfaces` — rc не зависит от
    наличия конкретного интерфейса, в отличие от `wg show <iface>`).
    Бинарь — транспорт-aware (_wg_bin)."""
    r = _run([_wg_bin(), "show", "interfaces"], capture=True, quiet=True, check=False)
    return iface in (r.stdout or "").split()


def _tunnel_handshake_fresh(iface: str = WG_INTERFACE) -> bool:
    """Жив ли туннель по runtime-признаку: свежий handshake
    (моложе WG_HANDSHAKE_FRESH_SEC; WireGuard переустанавливает сессию
    REKEY_AFTER_TIME ~120 с, поэтому живой туннель handshak'ается
    регулярно). Это дешевле и честнее TCP-зонда — bug 1.4."""
    hs = _wg_latest_handshake(iface)
    return hs > 0 and (time.time() - hs) < WG_HANDSHAKE_FRESH_SEC


def _parse_endpoint_host_port(endpoint: str) -> tuple[Optional[str], Optional[int]]:
    """'host:port' / '[v6]:port' → (host, port) — host БЕЗ скобок (сокетам
    и маршрутам нужен голый адрес; скобки нужны только в конфиге/wg set
    endpoint, см. _normalize_endpoint_str). Литералы v4/v6
    возвращаются как есть; домен резолвится в IPv4 (для `wg set`).
    (None, None) — некорректный формат/нерезолвящийся домен."""
    import ipaddress
    try:
        host, port_s = endpoint.rsplit(":", 1)
        port = int(port_s)
    except ValueError:
        return None, None
    host = host.strip().strip("[]")
    if not host or not (1 <= port <= 65535):
        return None, None
    try:
        ipaddress.ip_address(host)  # валидный литерал v4/v6 — как есть
        return host, port
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host), port
    except OSError:
        return None, None


def _normalize_endpoint_str(raw: str) -> Optional[str]:
    """'ip:port' | '[v6]:port' | 'домен:порт' → канонический вид для
    конфига/wg set: v6 — ТОЛЬКО в скобках. None при кривом формате.

    Единая точка нормализации ручного ввода (Endpoint Manager п.5) и
    применения (_change_warp_endpoint): голый 'v6:порт' неоднозначен
    (где заканчивается адрес, где порт), поэтому канон для v6 —
    '[v6]:порт' в скобках, как требует wg-quick/wg set."""
    import ipaddress
    if not raw:
        return None
    s = raw.strip()
    try:
        host, port_s = s.rsplit(":", 1)
    except ValueError:
        return None
    host = host.strip().strip("[]")
    if not host or any(ch.isspace() for ch in host):
        return None
    if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
        return None
    port = int(port_s)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return f"{host}:{port}"  # домен:порт — как ввели (резолвит wg set/проба)
    if ":" in host:
        return f"[{host}]:{port}"  # v6-литерал — только в скобках
    return f"{host}:{port}"


def _stderr_one_line(err, limit: int = 200) -> str:
    """stderr → ОДНА строка (инцидент 15.12.2026, скрин юзера:
    многострочный stderr «forken: Permission denied\\n» уезжал в reason
    пробы → сообщение «wg-probe не смог проверить (…)» разъезжалось на
    две строки и ломало разметку меню). Непустые строки схлопываются
    через ' | ', пробелы нормализуются, обрезка до limit от начала.
    Пустой/None → ''."""
    if not err:
        return ""
    lines = [" ".join(ln.split()) for ln in str(err).splitlines()
             if ln.strip()]
    return " | ".join(lines)[:limit]


def _probe_endpoint_handshake(endpoint: str, fields: Optional[dict] = None,
                             wait_sec: float = ENDPOINT_HANDSHAKE_WAIT_SEC) -> dict:
    """АВТОРИТЕТНАЯ проба живости Endpoint WARP — настоящий WireGuard
    handshake, а не TCP-коннект (bug 1.4; коренная причина ложных
    «эндпоинт не отвечает» — UDP-only WireGuard нельзя проверять TCP).

    wait_sec — bounded-окно ожидания handshake (дефолт
    ENDPOINT_HANDSHAKE_WAIT_SEC = 12 с ≥ 2×REKEY_TIMEOUT: ретрансмит
    initiation уходит на 5-й секунде и ДОЛЖЕН попасть в окно, иначе живые
    эндпоинты на lossy-путях систематически «dead» — корень кейса
    «везде один и тот же варнинг»).

    Как работает (на ЖИВОМ интерфейсе wg-warp, конфиг не трогается;
    бинарь wg/awg и юнит — транспорт-aware, см. _wg_bin/_warp_service_name):
      1. Читает ключи из /etc/wireguard/wg-warp.conf
         (_parse_wg_config_fields: private_key/public_key/keepalive).
      2. Если интерфейса нет — поднимает юнит прод-туннеля
         (на текущем конфиге) и запоминает, что опустил его обратно в
         конце. Если интерфейс есть — работает на нём (runtime-only).
      3. Запоминает исходное runtime-состояние пира: endpoint (wg show
         endpoints), allowed-ips (wg show allowed-ips).
      4. Пересоздаёт пира на КАНДИДАТЕ: `wg set ... peer <pub> remove` +
         повторное добавление с endpoint=<кандидат> и
         persistent-keepalive=1. Зачем remove+re-add: у живой сессии
         WireGuard НЕ переустанавливает handshake при смене endpoint
         (пакеты с прежними ключами просто уходят на новый адрес — CF
         принимает это как «роуминг»), rekey случится только через
         REKEY_AFTER_TIME ~120 с. Пересоздание пира сбрасывает сессию, и
         keepalive=1с форсирует initiation в пределах секунды — поэтому
         bounded-ожидание wait_sec реально работает.
      5. Опрашивает latest-handshakes до появления значения СВЕЖЕЕ старта
         попытки (t0-гард: старый handshake исходного пира не считается);
         до ENDPOINT_HANDSHAKE_RETRIES попыток, между ними пир
         пересоздаётся (свежий initiation).
      6. В finally ГАРАНТИРОВАННО восстанавливает пир: исходный endpoint,
         исходные allowed-ips, keepalive из конфига; при живом до пробы
         туннеле — ждёт восстановления handshake (bounded) с keepalive=1
         перед возвратом штатного keepalive, чтобы прод вернулся быстро.

    Влияние на прод: кратковременная (≈5–15 с) пересборка WG-сессии. SSH
    не затрагивается ВООБЩЕ (защитные host-маршруты вне wg-warp, таблица
    маршрутизации не трогается). Файл конфига не меняется.

    Возвращает {"endpoint", "status", "reason"}:
      status="alive"      — handshake с кандидатом подтверждён;
      status="dead"       — кандидат установлен и инициирован, handshake
                            не прошёл за все попытки (ENDPOINT_HANDSHAKE_RETRIES×
                            wait_sec; UDP-путь до эндпоинта недоступен /
                            порт закрыт);
      status="unverified" — проверить невозможно (нет wg-утилиты, нет
                            ключей, интерфейс не поднимается, wg set
                            отклонил аргументы ИЛИ не смог пересоздать
                            пира — тогда «dead» был бы ложным, домен
                            не резолвится) — ЧЕСТНАЯ деградация, а не
                            ложный «не отвечает».
    """
    out: dict = {"endpoint": endpoint, "status": "unverified", "reason": ""}

    def _unverified(reason: str) -> dict:
        out["reason"] = reason
        return out

    wg_bin = _wg_bin()
    service = _warp_service_name()
    if not command_exists(wg_bin):
        return _unverified(f"утилита {wg_bin} не найдена (установите wireguard-tools / amneziaawg-tools)")

    fields = fields if fields is not None else _parse_wg_config_fields()
    if not fields or not fields.get("public_key"):
        return _unverified(
            f"нет ключей WireGuard (конфиг {WG_CONFIG} не читается или без PublicKey)")

    host, port = _parse_endpoint_host_port(endpoint)
    if host is None or port is None:
        return _unverified(
            f"некорректный endpoint {endpoint!r} (ожидается ip:port или домен:порт, домен должен резолвиться)")
    # wg set требует скобки для v6 (канон _normalize_endpoint_str); host
    # из _parse_endpoint_host_port — БЕЗ скобок (для сокетов/маршрутов).
    candidate = (f"[{host}]:{port}" if ":" in host else f"{host}:{port}")
    pub = fields["public_key"]
    keepalive = str(fields.get("keepalive") or 25)

    started_by_probe = False
    if not _wg_iface_exists():
        # Туннель лежит — пробуем свободно: поднимаем интерфейс на ТЕКУЩЕМ
        # конфиге (то же самое сделала бы и смена Endpoint), пробуем,
        # затем останавливаем обратно, чтобы не менять состояние системы.
        info(f"Интерфейс {WG_INTERFACE} не поднят — поднимаю на время пробы...")
        _run(["systemctl", "start", service], capture=True, quiet=True, check=False)
        started_by_probe = True
        deadline = time.time() + WG_IFACE_WAIT_SEC
        while time.time() < deadline and not _wg_iface_exists():
            time.sleep(0.5)
        if not _wg_iface_exists():
            # Не поднялся — вернуть систему в исходное (опущенное) состояние.
            _run(["systemctl", "stop", service], capture=True, quiet=True, check=False)
            return _unverified(
                f"интерфейс {WG_INTERFACE} не поднимается (systemctl start {service}) — не могу проверить handshake")

    orig_endpoint = _wg_runtime_endpoint()
    orig_allowed = _wg_runtime_allowed_ips()
    orig_fresh = _tunnel_handshake_fresh()  # был ли прод жив до пробы
    # Пир до пробы (для восстановления «пир был, но без endpoint» — редко,
    # но remove без re-add оставил бы интерфейс без пира вовсе).
    peer_existed = pub in _wg_show_field("peers").split()

    try:
        # Форсируем initiation на кандидате (см. докстринг, шаг 4).
        # Оба wg set обязаны сработать — rc проверяется, а не глотается
        # (инцидент 15.12.2026 «forken: Permission denied»): тихий отказ
        # `peer remove` оставляет СТАРУЮ сессию пира — WireGuard трактует
        # смену endpoint как «роуминг» и не инициирует новый handshake
        # (REKEY_AFTER_TIME ~120 с ≫ окно пробы) → ложный «dead» для
        # живого эндпоинта с обвинением «UDP-путь недоступен».
        r_rm = _run([wg_bin, "set", WG_INTERFACE, "peer", pub, "remove"],
                    capture=True, quiet=True, check=False)
        if r_rm.returncode != 0 and peer_existed:
            return _unverified(
                f"wg set не смог удалить пира для пересоздания сессии "
                f"({_stderr_one_line(r_rm.stderr) or 'неизвестная ошибка'}) — "
                f"вердикт по handshake невозможен, endpoint не тронут")
        set_args = [wg_bin, "set", WG_INTERFACE, "peer", pub,
                    "endpoint", candidate, "persistent-keepalive", "1"]
        if orig_allowed:
            # wg set принимает allowed-ips одной запятой-разделённой строкой
            set_args += ["allowed-ips", ",".join(orig_allowed)]
        r_set = _run(set_args, capture=True, check=False)
        if r_set.returncode != 0:
            return _unverified(
                f"{wg_bin} set отклонил endpoint {candidate}: "
                f"{_stderr_one_line(r_set.stderr) or 'неизвестная ошибка'}")

        # t0-гард: handshake должен быть НОВЕЕ старта пробы. Без него
        # тихо несработавший `peer remove` оставлял живой handshake
        # исходного пира → мгновенный ложный «alive» для любого кандидата.
        # Ретраи: между попытками пир пересоздаётся (свежий initiation).
        for attempt in range(1, ENDPOINT_HANDSHAKE_RETRIES + 1):
            t0 = time.time()
            deadline = t0 + wait_sec
            while time.time() < deadline:
                hs = _wg_latest_handshake()
                if hs > 0 and hs >= int(t0) - 1:
                    out["status"] = "alive"
                    out["reason"] = (f"handshake с {candidate} подтверждён "
                                     f"(попытка {attempt}, latest-handshakes свежее старта пробы)")
                    return out
                time.sleep(ENDPOINT_HANDSHAKE_POLL_SEC)
            if attempt < ENDPOINT_HANDSHAKE_RETRIES:
                _run([wg_bin, "set", WG_INTERFACE, "peer", pub, "remove"],
                     capture=True, quiet=True, check=False)
                retry_args = [wg_bin, "set", WG_INTERFACE, "peer", pub,
                              "endpoint", candidate, "persistent-keepalive", "1"]
                if orig_allowed:
                    retry_args += ["allowed-ips", ",".join(orig_allowed)]
                r_retry = _run(retry_args, capture=True, check=False)
                if r_retry.returncode != 0:
                    # Пир удалён и НЕ пересоздан: initiation больше нечему
                    # уходить — «dead» был бы ложным (это мы не смогли, а не
                    # эндпоинт). Честный unverified, пир вернёт finally.
                    return _unverified(
                        f"wg set отклонил повторное создание пира: "
                        f"{_stderr_one_line(r_retry.stderr) or 'неизвестная ошибка'}")

        out["status"] = "dead"
        out["reason"] = (f"handshake с {candidate} не проходит "
                         f"{ENDPOINT_HANDSHAKE_RETRIES}×{wait_sec:.0f} с — "
                         f"UDP-путь до эндпоинта недоступен или порт не обслуживает WireGuard")
        return out
    finally:
        # ВОССТАНОВЛЕНИЕ исходного runtime-состояния — безусловно, при любом
        # исходе пробы (включая исключения): пир пересоздаётся с исходным
        # endpoint, исходными allowed-ips и keepalive из конфига. Без
        # allowed-ips туннель бы молча умер — это обязательная часть.
        try:
            _run([wg_bin, "set", WG_INTERFACE, "peer", pub, "remove"],
                 capture=True, quiet=True, check=False)
            if orig_endpoint or orig_allowed or peer_existed:
                # Инцидент 16.12.2026: пир существовал БЕЗ runtime-endpoint
                # (DNS-гонка на буте: wg setconf молча оставляет пир без
                # endpoint, если домен не резолвится на раннем буте) —
                # «восстановление как было» навсегда фиксировало мёртвый
                # туннель. Если исходного runtime-endpoint не было, пир
                # восстанавливается с endpoint ИЗ КОНФИГА (домен резолвится
                # как в _parse_endpoint_host_port; ip/[v6]-литерал — как
                # написан). Неразрешимый конфиг → прежнее поведение.
                restore_endpoint = orig_endpoint
                if not restore_endpoint:
                    cfg_ep = _get_warp_endpoint_full()
                    if cfg_ep:
                        _h, _p = _parse_endpoint_host_port(cfg_ep)
                        if _h and _p:
                            # v6 — в скобках (wg set; канон _normalize_endpoint_str)
                            restore_endpoint = (f"[{_h}]:{_p}" if ":" in _h
                                                 else f"{_h}:{_p}")
                restore_args = [wg_bin, "set", WG_INTERFACE, "peer", pub]
                if restore_endpoint:
                    restore_args += ["endpoint", restore_endpoint]
                if orig_allowed:
                    restore_args += ["allowed-ips", ",".join(orig_allowed)]
                # keepalive=1 на время восстановления: handshake с исходным
                # endpoint инициируется в пределах секунды, а не 25.
                restore_args += ["persistent-keepalive", "1"]
                _run(restore_args, capture=True, quiet=True, check=False)
                if orig_fresh:
                    # Прод был жив — ждём его handshake (bounded), чтобы
                    # вернуть пользователю туннель сразу, а не через 25 с.
                    deadline = time.time() + ENDPOINT_RESTORE_WAIT_SEC
                    while time.time() < deadline:
                        if _wg_latest_handshake() > 0:
                            break
                        time.sleep(ENDPOINT_HANDSHAKE_POLL_SEC)
                # Штатный keepalive из конфига — runtime-состояние пира
                # полностью соответствует конфигу.
                tail_args = [wg_bin, "set", WG_INTERFACE, "peer", pub,
                             "persistent-keepalive", keepalive]
                if restore_endpoint:
                    tail_args += ["endpoint", restore_endpoint]
                _run(tail_args, capture=True, quiet=True, check=False)
        except Exception as e:  # noqa: BLE001 — восстановление не должно падать
            warn(f"Не удалось восстановить исходный endpoint после пробы: "
                 f"{type(e).__name__}: {e} — проверьте wg show {WG_INTERFACE} endpoints")
        if started_by_probe:
            # Вернуть систему в исходное состояние: туннель был опущен.
            # Юнит — тот же, что поднимала проба (service из
            # _warp_service_name: wg-quick@wg-warp | chimera-warp-awg);
            # hardcoded WG_SERVICE оставил бы AWG-юнит поднятым.
            _run(["systemctl", "stop", service],
                 capture=True, quiet=True, check=False)


def _pick_best_endpoint(candidates: list[dict]) -> tuple[Optional[str], str]:
    """Интеллектуальный подбор (п.4 ТЗ, УТ-4): переключать ТОЛЬКО если
    текущий туннель мёртв ИЛИ RTT нового ≤ RTT текущего − 30мс.

    bug 1.4: живость ТЕКУЩЕГО эндпоинта больше не определяется TCP-зондом
    (UDP-only WireGuard — TCP молча дропается на части хостингов, и «умный»
    подбор вечно считал рабочий туннель мёртвым). Теперь текущий мёртв
    <=> нет свежего runtime-handshake (_tunnel_handshake_fresh). TCP
    остаётся только для ИЗМЕРЕНИЯ RTT (предфильтр-ранжирование), а ICMP
    больше не обязателен для кандидата — авторитетная проверка перед
    применением всё равно handshake (_probe_endpoint_handshake), и
    требование ICMP лишь отклоняло рабочие кандидаты на ICMP-блокированных
    хостингах (тот же класс ложных отказов, что и сам баг)."""
    if not candidates:
        return None, "Список кандидатов пуст — пересканируйте или используйте fallback."

    current = _get_warp_endpoint_full()
    current_alive = bool(current) and _tunnel_handshake_fresh()

    best = candidates[0]
    if not current_alive:
        return best["endpoint"], (
            f"Текущий Endpoint ({current or 'не задан'}) не подтверждён живым "
            f"WireGuard-handshake — рекомендуется кандидат {best['endpoint']} "
            f"(перед применением — handshake-проверка).")

    if not best.get("tcp_ok"):
        return None, (f"Лучший найденный кандидат {best['endpoint']} не прошёл "
                      f"RTT-предфильтр сканера (TCP) — текущий ({current}) сохраняется.")

    # RTT-предфильтр: TCP-RTT только для СРАВНЕНИЯ скорости (живость уже
    # подтверждена свежим handshake). Если RTT текущего не измеряется —
    # переключение не рекомендуется, но и «мёртвым» он не объявляется.
    current_probe = _probe_single_endpoint(current)
    cur_rtt, new_rtt = current_probe["rtt_ms"], best.get("rtt_ms")
    if cur_rtt is None or new_rtt is None:
        return None, ("RTT текущего Endpoint не измеряется TCP-зондом (частая "
                      "ситуация — WARP работает по UDP) — переключение не требуется, "
                      f"текущий ({current}) сохраняется.")

    if new_rtt <= cur_rtt - ENDPOINT_SWITCH_THRESHOLD_MS:
        return best["endpoint"], (f"Новый узел {best['endpoint']} быстрее текущего на "
                                   f"{cur_rtt - new_rtt:.0f} мс — рекомендуется переключение.")
    return None, (f"Текущий Endpoint ({current}, {cur_rtt:.0f} мс) не хуже найденных "
                  f"(порог {ENDPOINT_SWITCH_THRESHOLD_MS} мс) — переключение не требуется.")


# =============================================================================
#  ENDPOINT WARP — ПРОВЕРКА HANDSHAKE (уровень 3, п.3/УТ-2)
# =============================================================================
def _verify_warp_handshake() -> tuple[bool, bool]:
    """Трёхэтапная проверка (УТ-2): (1) дождаться active, (2) сгенерировать
    трафик curl'ом через интерфейс wg-warp на cdn-cgi/trace, (3) подождать
    HANDSHAKE_SETTLE_SEC и проверить latest-handshakes>0 И warp=on.
    Возвращает (handshake_ok, warp_on) — rollback в вызывающем коде
    выполняется только если ОБА условия не выполнены.

     FIX: критически важно для ТСПУ-блокировок.
    ПРОБЛЕМА: раньше curl шёл на https://www.cloudflare.com (hostname) с
    таймаутом 5 сек. Если DNS резолвил Cloudflare IP, заблокированный
    ТСПУ — curl падал за 5 сек, НЕ генерировал трафик через туннель,
    WireGuard handshake НЕ происходил → оба условия False → откат
    рабочего endpoint'а.

    ФИКС:
      1. Используем https://1.1.1.1/cdn-cgi/trace (прямой IP, без DNS).
         1.1.1.1 имеет валидный TLS-сертификат.
      2. Таймаут 12 сек (вместо 5).
      3. RETRY LOOP: до 3 попыток генерации трафика с паузой между ними.
         WireGuard handshake может требовать нескольких пакетов.
      4. Ждём active 15 сек (вместо 5).
    """
    deadline = time.time() + HANDSHAKE_WAIT_ACTIVE_SEC
    active = False
    while time.time() < deadline:
        if _warp_service_active():
            active = True
            break
        time.sleep(0.5)
    if not active:
        return False, False

    #  генерируем трафик через ПРЯМОЙ IP (1.1.1.1), без DNS.
    # Retry loop — WireGuard может требовать нескольких попыток.
    warp_on = False
    for attempt in range(HANDSHAKE_VERIFY_RETRIES):
        r_trace = _run(
            ["curl", "-sS", "--noproxy", "*",
             "--interface", WG_INTERFACE,
             "--max-time", str(HANDSHAKE_CURL_TIMEOUT),
             "https://1.1.1.1/cdn-cgi/trace"],
            capture=True, check=False,
        )
        if r_trace.returncode == 0 and "warp=" in (r_trace.stdout or ""):
            warp_on = "warp=on" in (r_trace.stdout or "")
            break
        # Пауза между попытками
        if attempt < HANDSHAKE_VERIFY_RETRIES - 1:
            time.sleep(2)

    time.sleep(HANDSHAKE_SETTLE_SEC)

    # Транспорт-aware: vanilla `wg` не управляет amneziaawg-линками — под
    # WARP-over-AmneziaWG handshake читается `awg show` (_wg_show_field).
    handshake_ok = False
    for line in _wg_show_field("latest-handshakes").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[-1].lstrip("-").isdigit() and int(parts[-1]) > 0:
            handshake_ok = True
            break

    return handshake_ok, warp_on


# =============================================================================
#  POST-APPLY ВЕРИФИКАЦИЯ: НОДА ВЫХОДА (colo) + TELEGRAM (MTProto-проба)
# =============================================================================
# Идеи портированы из vernette/warpscout (MIT): trace внутри туннеля отдаёт
# ноду выхода (colo IATA / loc); нода DME (Москва) с апреля 2026 фильтруется
# DPI — быстрый по RTT эндпоинт с exit в DME бесполезен. MTProto-проба — из
# niklzz/warpscout-tg (MIT): см. chimera/modules/warp_telegram_probe.py.
#
# Дополнительные ключи state.json (warp_exit_colo / warp_exit_loc /
# warp_colo_blacklist / warp_last_tg_status) пишутся отдельным
# read-modify-write под flock — БЕЗ маппинга в глобали _core.py (модуль
# остаётся полностью автономным, см. докстринг файла).
WARP_COLO_BLACKLIST_DEFAULT: tuple[str, ...] = ("DME",)  # DPI-фильтрация с 04.2026
TRACE_CURL_TIMEOUT = 8  # сек
WARP_EXPORT_DIR = Path("/root/warp-client-configs")
WARP_EXPORT_MTU_DEFAULT = 1280  # безопасный MTU WARP-туннеля (tunnelMTU warpscout)


def _ext_state_load() -> dict:
    """Читает state.json целиком (свои ключи извлекает вызывающий код).
    Ошибки молча → {} — пост-верификация не должна ломать основной флоу."""
    core = _core_module()
    if not _ensure_state_file():
        return {}
    try:
        return json.loads(core.STATE_FILE.read_text())
    except Exception:
        return {}


def _ext_state_save(updates: dict) -> None:
    """Read-modify-write ТОЛЬКО переданных ключей в state.json под flock
    (паттерн _warp_state_save_autonomously: чужие ключи — UUID Xray и т.п. —
    не затираются). Значения None пропускаются."""
    core = _core_module()
    if not _ensure_state_file() or not updates:
        return
    import fcntl
    try:
        with core.STATE_FILE.open("r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                content = f.read()
                state = json.loads(content) if content else {}
                for k, v in updates.items():
                    if v is not None:
                        state[k] = v
                f.seek(0)
                f.truncate()
                f.write(json.dumps(state, indent=2, ensure_ascii=False))
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
    except Exception as e:
        warn(f"Не удалось сохранить доп. WARP state: {e}")


def _colo_blacklist() -> list[str]:
    """Текущий чёрный список нод выхода (IATA-коды, верхний регистр).
    Пустой список [] в state — осознанное отключение фильтра."""
    v = _ext_state_load().get("warp_colo_blacklist")
    if isinstance(v, list):
        return [str(x).strip().upper() for x in v if str(x).strip()]
    return list(WARP_COLO_BLACKLIST_DEFAULT)


def _fetch_trace_meta() -> tuple[Optional[str], Optional[str], bool]:
    """trace через интерфейс wg-warp (тот же URL, что в
    _verify_warp_handshake — прямой IP 1.1.1.1, без DNS, ТСПУ-безопасно).
    Возвращает (colo, loc, warp_on). colo/loc = None, если trace не отдал."""
    r = _run(
        ["curl", "-sS", "--noproxy", "*",
         "--interface", WG_INTERFACE,
         "--max-time", str(TRACE_CURL_TIMEOUT),
         "https://1.1.1.1/cdn-cgi/trace"],
        capture=True, check=False,
    )
    body = r.stdout or ""
    warp_on = "warp=on" in body
    if r.returncode != 0 or "colo=" not in body:
        return None, None, warp_on
    m_colo = re.search(r"^colo=(\w+)", body, flags=re.MULTILINE)
    m_loc = re.search(r"^loc=(\w+)", body, flags=re.MULTILINE)
    return (
        m_colo.group(1) if m_colo else None,
        m_loc.group(1) if m_loc else None,
        warp_on,
    )


def _menu_colo_blacklist() -> None:
    """Подменю управления чёрным списком нод выхода WARP."""
    while True:
        os.system("clear")
        bl = _colo_blacklist()
        bl_str = ", ".join(bl) if bl else f"{YELLOW}пуст (фильтр выключен){NC}"
        default_str = ", ".join(WARP_COLO_BLACKLIST_DEFAULT)

        _box_top("ЧЁРНЫЙ СПИСОК НОД ВЫХОДА WARP (colo)")
        _box_row()
        _box_row("  Нода выхода (colo) определяется по trace из туннеля")
        _box_row("  ПОСЛЕ применения Endpoint. Эндпоинт, чья нода выхода")
        _box_row("  в списке, отклоняется с автооткатом на предыдущий.")
        _box_row()
        _box_row(f"  Текущий список:  {CYAN}{bl_str}{NC}")
        _box_row(f"  Дефолт:          {default_str} (Москва, DPI-фильтрация)")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  Добавить код ноды (IATA, напр. DME, AMS, FRA)")
        _box_row(f"  {GREEN}2{NC}  Удалить код ноды из списка")
        _box_row(f"  {GREEN}3{NC}  Сбросить к дефолту ({default_str})")
        _box_row(f"  {GREEN}4{NC}  Выключить фильтр (пустой список)")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            return

        if ch in ("0", "q", "Q", ""):
            return

        if ch == "1":
            code = input("  Код ноды (IATA, 3 буквы): ").strip().upper()
            if not re.fullmatch(r"[A-Z]{3}", code):
                warn("Ожидается 3-буквенный IATA-код (DME, AMS, FRA...).")
            elif code in (bl := _colo_blacklist()):
                info(f"{code} уже в списке.")
            else:
                _ext_state_save({"warp_colo_blacklist": bl + [code]})
                success(f"{code} добавлен в чёрный список.")
        elif ch == "2":
            code = input("  Код ноды для удаления: ").strip().upper()
            bl = _colo_blacklist()
            if code not in bl:
                info(f"{code} в списке нет.")
            else:
                _ext_state_save({"warp_colo_blacklist": [c for c in bl if c != code]})
                success(f"{code} удалён из списка.")
        elif ch == "3":
            _ext_state_save({"warp_colo_blacklist": list(WARP_COLO_BLACKLIST_DEFAULT)})
            success(f"Список сброшен к дефолту ({default_str}).")
        elif ch == "4":
            if input(f"{YELLOW}Отключить фильтр нод выхода совсем? [y/N]:{NC} ").strip().lower() == "y":
                _ext_state_save({"warp_colo_blacklist": []})
                success("Фильтр выключен (пустой список).")
        else:
            warn("Неверный выбор.")
            time.sleep(1)


def _restore_endpoint_backup() -> bool:
    """Восстанавливает /etc/wireguard/wg-warp.conf из endpoint-backup и
    перезапускает юнит прод-туннеля (транспорт-aware: wg-quick@wg-warp /
    chimera-warp-awg, см. _warp_service_name). Используется и синхронным rollback'ом
    внутри _change_warp_endpoint() (Selective/Runet и преждевременный фейл
    в Full — до переприменения маршрутов), и (отдельно, см. выше)
    расширённым _rollback_full_mode() при срабатывании watchdog."""
    if not WG_CONFIG_ENDPOINT_BACKUP.exists():
        return _warp_service_active()
    WG_CONFIG.write_text(WG_CONFIG_ENDPOINT_BACKUP.read_text())
    WG_CONFIG.chmod(0o600)
    WG_CONFIG_ENDPOINT_BACKUP.unlink(missing_ok=True)
    _run(["systemctl", "restart", _warp_service_name()],  # транспорт-aware
         capture=True, quiet=True, check=False)
    time.sleep(2)
    return _warp_service_active()


def _ssh_routes_bypass_tunnel() -> bool:
    """True, если маршруты всех живых SSH-сессий НЕ проходят через wg-warp
    (или живых SSH-сессий нет вовсе). Гейт авто-подтверждения commit-confirm
    в неинтерактивном пути _change_warp_endpoint(interactive=False):
    человек в cron-процессе подтвердить не может, поэтому критерий «SSH не
    оборвёт» проверяется машиной — по тем же peer-IP, что собирает
    _live_ssh_peer_ips() (env → ss → who, только IPv4: split-default не
    трогает v6-маршрутизацию)."""
    peers = _live_ssh_peer_ips()
    if not peers:
        return True
    for ip in peers:
        r = _run(["ip", "route", "get", ip], capture=True, quiet=True, check=False)
        if WG_INTERFACE in (r.stdout or ""):
            return False
    return True


# =============================================================================
#  ENDPOINT WARP — СМЕНА ENDPOINT (п.8 ТЗ)
# =============================================================================
# ── Движок-first (ENGINE-B1): до применения смена Endpoint консультируется
# с движком слоёных вердиктов (warp_endpoint_health) — его тест-драйв
# проверяет кандидата ПОЛНЫМ конвейером L1-L4 через ВРЕМЕННЫЙ wg-probe
# (прод не трогается): dead/torn_down отклоняются с точной причиной ДО
# любых изменений, working применяется без повторной wg-set-пробы,
# unverified/недоступен — честный fallback на этап 3 (legacy-проба).
# РЕКУРСИЯ исключена двумя независимыми механизмами: (1) движок не зовёт
# _change_warp_endpoint из test_drive/evaluate_endpoint (только монитор
# _maybe_auto_switch — и тот с FULL-отказом и анти-флапом); (2) гард
# _ENGINE_CONSULT_ACTIVE: если движок всё же вызовет смену Endpoint
# ИЗНУТРИ консультации, вложенная консультация молча деградирует в legacy.
_ENGINE_CONSULT_ACTIVE = False
# None = авто: в unit-тестах (pytest в sys.modules) консультация выключена
# — тесты управляют цепочкой сами (этот флаг они патчат явно); в бою —
# включена. True/False — явное управление (монитор/CLI).
_ENGINE_CONSULT_ENABLED: Optional[bool] = None


def _engine_endpoint_verdict(endpoint: str) -> Optional[dict]:
    """Вердикт кандидата от движка здоровья ДО применения (движок-first).

    Возвращает {"verdict": working|dead|torn_down|unverified, "reason": str,
    "loss_pct"/"rtt_ms"/"colo"/"score": метрики} или None — движок
    недоступен/не может пробить (нет модуля, нет root/утилит, сбой) →
    вызывающий обязан честно уйти в legacy wg-set-пробу, а не выдумывать
    вердикт. Быстрый путь: кандидат уже ЛУЧШИЙ рабочий в отчёте движка
    (best_from_report — реальные потери, не TCP-RTT) — повторная проба не
    нужна; иначе — полный тест-драйв (handshake + потери + нода, прод не
    трогается). Любое исключение глотается: консультация не имеет права
    уронить смену Endpoint."""
    global _ENGINE_CONSULT_ACTIVE
    if _ENGINE_CONSULT_ACTIVE:
        # Вложенный вызов изнутри консультации (движок позвал смену Endpoint
        # из своей пробы) — уходим в legacy, рекурсии быть не должно.
        return None
    flag = _ENGINE_CONSULT_ENABLED
    if flag is None and "pytest" in sys.modules:
        return None  # unit-тесты: цепочку проверяют тесты test_warp_awg сами
    if flag is False:
        return None
    try:
        from chimera.modules import warp_endpoint_health as engine
    except Exception:  # noqa: BLE001 — движка нет (старая установка) → legacy
        return None
    try:
        # Движок способен пробить кандидата только с root (L2 поднимает
        # ВРЕМЕННЫЙ wg-probe) и утилитами ip/<wg|awg>; без них его вердикт
        # заведомо unverified — консультация бессмысленна.
        if getattr(os, "geteuid", lambda: -1)() != 0:
            return None
        if not engine._command_exists("ip") or not engine._command_exists(engine._wg_bin()):
            return None
        _ENGINE_CONSULT_ACTIVE = True
        try:
            # Быстрый путь: кандидат — лучший рабочий из отчёта движка
            # (свежие реальные потери/RTT/нода), повторный тест-драйв не нужен.
            try:
                best = engine.best_from_report(exclude=_get_warp_endpoint_full())
            except Exception:  # noqa: BLE001 — отчёт недоступен → полная проба
                best = None
            if best and best.get("endpoint") == endpoint:
                return {
                    "verdict": "working",
                    "reason": (f"лучший рабочий в отчёте движка "
                               f"(score {best.get('score', '?')}, потери "
                               f"{best.get('loss_pct', '?')}%)"),
                    "loss_pct": best.get("loss_pct"),
                    "rtt_ms": best.get("rtt_ms"),
                    "colo": best.get("colo"),
                    "score": best.get("score"),
                }
            res = engine.test_drive(endpoint)
            verdict = getattr(getattr(res, "verdict", None), "value", None) \
                or str(getattr(res, "verdict", "") or "")
            return {
                "verdict": verdict,
                "reason": str(getattr(res, "reason", "") or ""),
                "loss_pct": getattr(res, "loss_pct", None),
                "rtt_ms": getattr(res, "rtt_ms", None),
                "colo": getattr(res, "colo", None),
                "score": getattr(res, "score", None),
            }
        finally:
            _ENGINE_CONSULT_ACTIVE = False
    except Exception:  # noqa: BLE001 — сбой консультации не рвёт смену Endpoint
        return None
    return None


def _engine_journal(kind: str, msg: str) -> None:
    """Запись в журнал движка здоровья (warp_endpoint_health: switch/probe/
    transport/monitor — виден на экране здоровья и в меню движка). Ручные
    смены Endpoint пишут 'switch' с метриками — иначе журнал отражал бы
    только авто-смены монитора. Любой сбой глотается: журнал не имеет права
    уронить смену Endpoint.

    В unit-тестах (pytest в sys.modules — тот же канон, что у
    _ENGINE_CONSULT_ENABLED) запись отключена: state-файл движка — реальный
    путь /var/lib/chimera, тесты его не патчат."""
    if "pytest" in sys.modules:
        return
    try:
        from chimera.modules import warp_endpoint_health as engine
        state = engine.state_load()
        engine._journal_add(state, kind, msg)
        engine.state_save(state)
    except Exception:  # noqa: BLE001 — журнал — луч-эффорт, не гейт
        pass


def _change_warp_endpoint(new_endpoint: str, rtt_ms: Optional[float] = None,
                          interactive: bool = True) -> bool:
    """Меняет активный Endpoint WARP ('ip:port'). Рестарт юнита прод-туннеля
    (wg-quick@wg-warp / chimera-warp-awg — транспорт-aware, см.
    _warp_service_name) — единственное разрешённое исключение из правила
    "переключение без рестарта" (УТ-1). Идемпотентна: повторное применение
    того же Endpoint — no-op с True. interactive=False — вызов из фонового
    контура (монитор движка / warp_guard): без вопросов в input().
    Режим FULL при interactive=False разрешён ТОЛЬКО стражу туннеля
    (warp_guard, решение владельца 28.12.2026 об автоматической гигиене
    при деградации): подтверждение человека заменяют commit-confirm
    watchdog (встаёт ДО применения маршрутов) + машина-проверка
    _ssh_routes_bypass_tunnel; при любом сомнении watchdog доживает и
    откатывает Endpoint и маршруты сам.

    bug 1.4 + движок-first (ENGINE-B1) — семантика проверки ДО применения:
      • Этап 1 (дёшево): RTT-кандидат из сканера/кэша (если известен) —
        только ранжирование, не вердикт.
      • Этап 2 (движок-first): слоёная проба L1-L4 кандидата через
        ВРЕМЕННЫЙ wg-probe движка здоровья (warp_endpoint_health.test_drive
        — прод не трогается): dead/torn_down отклоняются с точной причиной
        (torn_down — тот самый «подключается, но рвёт данные», невидимый
        чистой handshake-пробе), working — применение без повторной пробы,
        unverified/движок недоступен — честный fallback на этап 3.
      • Этап 3 (авторитетно, fallback): handshake-проба
        _probe_endpoint_handshake() — НАСТОЯЩИЙ WireGuard-handshake через
        `wg set` на живом интерфейсе (runtime-only, с гарантированным
        восстановлением исходного endpoint). Мёртвый кандидат отклоняется
        ДО любых изменений конфига/сервиса с классом «Эндпоинт недоступен:
        WireGuard handshake не проходит»; недоступность самой пробы (нет
        wg/ключей) — честное «не можем проверить», применение продолжается
        (страховка — пост-примен верификация ниже). Прежний TCP-гейт
        отбрасывал рабочие UDP-эндпоинты (TCP к портам WARP дропается на
        части хостингов).

    Точная причина неудачи применения (config write / wg-quick /
    handshake timeout) различается в сообщениях — не безликое «не
    подтверждено».

    interactive=True (по умолчанию) — прежнее поведение меню: подтверждение
    перед сменой FULL + commit-confirm подтверждение SSH человеком.
    interactive=False — неинтерактивный путь для cron/стража (warp_guard):
    подтверждения человеком НЕТ, его заменяют (а) безусловный commit-confirm
    watchdog, который при любой беде сам откатит Endpoint и маршруты, и
    (б) автоматическое снятие watchdog'а — только если handshake через новый
    endpoint подтверждён (проверен ниже по прежнему пути) и маршруты живых
    SSH-сессий не проходят через wg-warp (_ssh_routes_bypass_tunnel).

    ЗАЩИТА SSH (приоритет №1): SSH-клиент защищён отдельным host-маршрутом
    через orig_gw/orig_if (см. _warp_apply_full_mode) — этот маршрут НЕ
    привязан к интерфейсу wg-warp и переживает его рестарт без изменений.
    Default-маршрутизация (split-default 0.0.0.0/1+128.0.0.0/1, единственное,
    что реально способно оборвать SSH) переприменяется ТОЛЬКО ПОСЛЕ того,
    как новый Endpoint уже подтверждён живым handshake'ом — до этого момента
    при любой ошибке откатываемся синхронно сами, риска для SSH не возникает
    вовсе. Сам момент переприменения (и при успехе, и при восстановлении
    после ошибки) — защищён ровно тем же commit-confirm watchdog'ом, что и
    обычное включение FULL-режима (УТ-9: используется тот же
    `warp-commit-confirm` юнит) — никакого отдельного, менее надёжного
    механизма для Endpoint-менеджера не вводится."""
    if not WG_CONFIG.exists():
        warn("WARP не установлен — менять Endpoint нечего.")
        return False

    # Каноническая форма ДО всего (багрепорт 16.12.2026): v6 — только в
    # скобках '[v6]:порт' (иначе рsplit по ':' в глубине конвейера режет
    # адрес неверно), домен/ip — как введены.
    new_endpoint = _normalize_endpoint_str(new_endpoint)
    if not new_endpoint:
        warn("Некорректный формат Endpoint — ожидается ip:port или [ipv6]:port.")
        return False

    current = _get_warp_endpoint_full()
    if current == new_endpoint:
        info(f"Endpoint {new_endpoint} уже используется — изменений не требуется.")
        return True

    # ── Этап 1: RTT-кандидат (дёшево, из сканера/кэша — только ранжирование) ──
    if rtt_ms is not None:
        info(f"RTT-кандидат найден: {new_endpoint} ({rtt_ms} мс по TCP-зонду сканера).")
    else:
        info(f"Кандидат Endpoint: {new_endpoint}.")

    # ── Этап 2 (движок-first): слоёная проба L1-L4 кандидата ДО применения ──
    engine_verdict = _engine_endpoint_verdict(new_endpoint)
    engine_ok = bool(engine_verdict) and engine_verdict.get("verdict") == "working"
    if engine_verdict is not None and not engine_ok:
        verdict = engine_verdict.get("verdict")
        if verdict in ("dead", "torn_down"):
            kind = ("мёртв (dead): handshake не проходит" if verdict == "dead"
                    else "рвёт данные (torn_down): подключается, но туннель "
                         "мёртв для трафика")
            warn(f"Движок здоровья L0-L4 отклонил кандидата {new_endpoint} — "
                 f"{kind}.")
            warn(f"Причина: {engine_verdict.get('reason') or 'без причины'}. "
                 "Смена отклонена ДО применения — прод не тронут. Возьмите "
                 "другой эндпоинт (Endpoint Manager → глубокий скан) или "
                 "запустите диагностику (меню WARP → движок здоровья).")
            _engine_journal(
                "switch",
                f"кандидат {new_endpoint} отклонён движком: {verdict} "
                f"({engine_verdict.get('reason') or 'без причины'}) — прод не тронут")
            return False
        info(f"Движок не смог проверить кандидата "
             f"({engine_verdict.get('reason') or 'unverified'}) — "
             f"fallback на wg-set-пробу.")
    elif engine_ok:
        details = []
        if engine_verdict.get("loss_pct") is not None:
            details.append(f"потери {engine_verdict['loss_pct']:.0f}%")
        if engine_verdict.get("rtt_ms") is not None:
            details.append(f"RTT {engine_verdict['rtt_ms']:.0f} мс")
        if engine_verdict.get("colo"):
            details.append(f"нода {engine_verdict['colo']}")
        success(f"Движок здоровья: {new_endpoint} рабочий"
                + (f" ({', '.join(details)})" if details else "")
                + " — wg-set-проба не нужна, применяю.")

    if not engine_ok:
        # ── Этап 3 (fallback): авторитетная handshake-проверка (bug 1.4) ──
        info(f"handshake-проверка {new_endpoint} (wg set на {WG_INTERFACE}, "
             f"до {ENDPOINT_HANDSHAKE_WAIT_SEC:.0f} с)...")
        probe = _probe_endpoint_handshake(new_endpoint)
        if probe["status"] == "dead":
            warn(f"Эндпоинт недоступен: WireGuard handshake не проходит "
                 f"({probe['reason']}).")
            warn("Рекомендация: возьмите другой эндпоинт/порт из пула — "
                 "Endpoint Manager → «Сканировать заново» (2) или «Таблица "
                 "подсетей» (8). Если мёртв и второй кандидат — «Здоровье "
                 "Endpoint» → диагностика «ничего не работает» (5): отличит "
                 "мёртвые ключи и блокировку UDP от мёртвого эндпоинта.")
            return False
        if probe["status"] == "unverified":
            info(f"Предварительная handshake-проверка недоступна: {probe['reason']} — "
                 f"применяю без неё; живость проверит пост-примен верификация.")
        else:
            success(f"Handshake с {new_endpoint} подтверждён — эндпоинт жив (UDP).")

    mode = _state_get("WARP_MODE", MODE_FULL) or MODE_FULL
    ssh_ip = _state_get("WARP_SSH_CLIENT_IP", "")
    custom_ips = _state_get("WARP_CUSTOM_IPS", [])
    custom_domains = _state_get("WARP_CUSTOM_DOMAINS", [])

    if mode == MODE_FULL:
        if interactive:
            warn("Активен режим FULL — смена Endpoint меняет точку выхода ВСЕГО трафика "
                 "и может вызвать кратковременное прерывание связи на несколько секунд.")
            if input(f"{YELLOW}Продолжить смену Endpoint? [y/N]:{NC} ").strip().lower() != "y":
                info("Смена Endpoint отменена.")
                return False
        else:
            # Неинтерактивный FULL разрешён ТОЛЬКО стражу туннеля (warp_guard):
            # решение владельца 28.12.2026 об автоматической гигиене при
            # деградации. Подтверждение человека заменяют commit-confirm
            # watchdog + машина-проверка SSH (см. докстринг).
            info("Неинтерактивный режим (cron/страж): подтверждение FULL заменяет "
                 f"commit-confirm автооткат ({COMMIT_CONFIRM_TIMEOUT} сек).")

    old_conf = WG_CONFIG.read_text()
    new_conf = re.sub(r"^Endpoint\s*=\s*\S+", f"Endpoint = {new_endpoint}", old_conf, flags=re.MULTILINE)
    if new_conf == old_conf:
        warn("Не удалось найти строку Endpoint в конфиге — смена отменена.")
        return False

    WG_CONFIG_ENDPOINT_BACKUP.write_text(old_conf)   # УТ-11
    WG_CONFIG_ENDPOINT_BACKUP.chmod(0o600)

    watchdog_armed = False
    if mode == MODE_FULL:
        watchdog_armed = _schedule_rollback_watchdog(COMMIT_CONFIRM_TIMEOUT)
        if not watchdog_armed:
            warn("Защитная сетка commit-confirm недоступна (нет systemd-run?) — "
                 "продолжаем без неё, как и при первом включении FULL.")

    # ── Применение: запись конфига (с точной диагностикой отказа) ──
    try:
        WG_CONFIG.write_text(new_conf)
        WG_CONFIG.chmod(0o600)
    except OSError as e:
        warn(f"Не удалось записать конфиг {WG_CONFIG}: {type(e).__name__}: {e} — "
             f"смена отменена, прежний Endpoint сохранён.")
        WG_CONFIG_ENDPOINT_BACKUP.unlink(missing_ok=True)
        if watchdog_armed:
            _cancel_rollback_watchdog()
        return False

    service = _warp_service_name()  # wg-quick@wg-warp | chimera-warp-awg (транспорт-aware)

    # ── CPS-бёрст при AWG-транспорте (спец. warp-health): прогреваем DPI-
    # бюджет флоу junk-датаграммами (DNS/STUN/QUIC/SIP) в НОВЫЙ endpoint ДО
    # того, как awg-quick отправит handshake-initiation (идея Skiro1/
    # warp-awg-gen). Best-effort: неудача бёрста НЕ блокирует смену.
    if _awg_transport_state() is True:
        try:
            from chimera.modules import warp_awg
            sent = warp_awg.cps_burst(new_endpoint)
            if sent:
                info(f"CPS-бёрст: {sent} junk-датаграмм в {new_endpoint} "
                     "(DPI-флоу прогрет перед handshake).")
        except Exception as e:  # noqa: BLE001 — бёрст — не гейт
            info(f"CPS-бёрст пропущен: {type(e).__name__}: {e}")

    info(f"Endpoint изменён на {new_endpoint}. Перезапуск {service}...")
    r_restart = _run(["systemctl", "restart", service], capture=True, check=False)

    restart_ok = r_restart.returncode == 0
    handshake_ok = warp_on = False
    if restart_ok:
        handshake_ok, warp_on = _verify_warp_handshake()

    # УТ-2: rollback только если ОБА условия (handshake И warp=on) не выполнены.
    healthy = restart_ok and (handshake_ok or warp_on)

    if not healthy:
        if not restart_ok:
            fail_reason = (f"wg-quick не смог перезапустить {service}: "
                           f"{(r_restart.stderr or '').strip()[:300] or 'неизвестная ошибка'}")
        elif not handshake_ok:
            fail_reason = ("Эндпоинт недоступен: WireGuard handshake не проходит "
                           f"после применения {new_endpoint} (UDP-путь до эндпоинта "
                           f"мёртв или блокирован) — попробуйте другой эндпоинт/порт из пула")
        else:
            fail_reason = ("handshake проходит, но трафик через туннель не ходит "
                           "(warp=off) — вероятно, эндпоинт обслуживает WireGuard, "
                           "но не пропускает WARP-трафик")
        warn(f"Смена Endpoint не удалась: {fail_reason}.")
        warn("Откат конфигурации и восстановление предыдущего рабочего состояния...")
        if watchdog_armed:
            # Маршруты FULL-режима к НОВОМУ endpoint'у ещё не переприменялись
            # (см. ниже) — SSH всё это время был защищён прежним host-маршрутом
            # через orig_gw, не через wg-warp. Откатываемся синхронно сами,
            # не дожидаясь срабатывания таймера.
            _cancel_rollback_watchdog()
        _restore_endpoint_backup()
        _apply_mode(mode, ssh_ip, custom_ips, custom_domains)
        warn("Откат выполнен — Endpoint и маршруты возвращены к предыдущему рабочему состоянию.")
        return False

    # п.12/УТ-13: маршруты восстанавливаются строго существующими механизмами.
    if mode == MODE_FULL:
        _warp_apply_full_mode(ssh_ip)
    else:
        _apply_mode(mode, ssh_ip, custom_ips, custom_domains)

    if mode == MODE_FULL and watchdog_armed:
        if interactive:
            info(f"Маршруты переприменены. Если связь жива — подтвердите в течение "
                 f"{COMMIT_CONFIRM_TIMEOUT} сек. Если нет — автооткат восстановит и Endpoint, "
                 f"и маршруты сам, без вашего участия.")
            if _confirm_with_timeout(f"{YELLOW}SSH работает? Подтвердите [y/N]:{NC} ", COMMIT_CONFIRM_TIMEOUT):
                _cancel_rollback_watchdog()
            else:
                warn(f"Подтверждение не получено — в течение {COMMIT_CONFIRM_TIMEOUT} сек "
                     f"сработает автоматический откат (Endpoint + маршруты), SSH будет восстановлен.")
                return False
        else:
            # Неинтерактивный путь: подтверждение — автоматическое и БЫСТРОЕ,
            # пока жив таймер commit-confirm: handshake уже проверен выше
            # (healthy), здесь проверяем только маршруты живых SSH-сессий.
            # Пост-проверку качества нового endpoint'а ведёт сам вызывающий
            # (warp_guard._heal): плохой кандидат он откатит и возьмёт следующий.
            ssh_ok = _ssh_routes_bypass_tunnel()
            if ssh_ok:
                _cancel_rollback_watchdog()
                info("Неинтерактивное подтверждение: handshake жив (проверен выше), "
                     "маршруты живых SSH-сессий мимо wg-warp — watchdog снят.")
            else:
                warn("Неинтерактивное подтверждение не пройдено: маршрут живой "
                     "SSH-сессии проходит через wg-warp — в течение "
                     f"{COMMIT_CONFIRM_TIMEOUT} сек сработает автооткат "
                     "(Endpoint + маршруты).")
                return False

    # ── [POST-APPLY] нода выхода (colo) + MTProto-проверка Telegram ──
    # Порт идей warpscout/warpscout-tg: handshake жив, но где мы выходим?
    # Бэкап ещё на месте — нода в чёрном списке откатывается синхронно.
    colo, loc, _warp_flag = _fetch_trace_meta()
    if colo:
        _ext_state_save({"warp_exit_colo": colo, "warp_exit_loc": loc or ""})
        if colo in _colo_blacklist():
            warn(f"Нода выхода {colo} ({loc or 'неизвестный регион'}) входит в чёрный "
                 f"список — трафик через неё фильтруется DPI.")
            warn("Откат к предыдущему Endpoint (бэкап ещё сохранён)...")
            _restore_endpoint_backup()
            _apply_mode(mode, ssh_ip, custom_ips, custom_domains)
            success("Откат выполнен: предыдущий Endpoint восстановлен, "
                    "кандидат с плохой нодой выхода отклонён.")
            return False
        info(f"Нода выхода WARP: {CYAN}{colo}{NC}" + (f" ({loc})" if loc else ""))

    from chimera.modules.warp_telegram_probe import probe_all_dcs, telegram_status_str
    tg = probe_all_dcs()
    tg_str = telegram_status_str(tg)
    _ext_state_save({"warp_last_tg_status": re.sub(chr(27) + r"\[[0-9;]*m", "", tg_str),
                     "warp_last_tg_at": int(time.time())})
    if tg.get("warp_up"):
        if tg["ok"]:
            success(f"✓ {tg_str}")
        else:
            warn(f"✗ {tg_str}")
            warn("Endpoint работает, но Telegram через этот выход недоступен — "
                 "при активном telemt_warp_route телемт будет терять связь. "
                 "Попробуйте другой кандидат (Endpoint Manager → скан).")

    WG_CONFIG_ENDPOINT_BACKUP.unlink(missing_ok=True)  # УТ-11: удаляется после успешного подтверждения
    _state_set("WARP_CONNECTED", True)
    _warp_state_save_autonomously()
    # История с метриками (спец. warp-health): rtt/loss/colo/reason смены —
    # видны в списке «выбрать из истории» (Endpoint Manager → 4).
    hist_metrics: dict = {"rtt_ms": rtt_ms, "colo": colo}
    if engine_verdict:
        if engine_verdict.get("rtt_ms") is not None:
            hist_metrics["rtt_ms"] = engine_verdict.get("rtt_ms")
        if engine_verdict.get("loss_pct") is not None:
            hist_metrics["loss_pct"] = engine_verdict.get("loss_pct")
        if engine_verdict.get("colo"):
            hist_metrics["colo"] = engine_verdict.get("colo")
    hist_metrics["reason"] = (
        "движок L0-L4: рабочий" if engine_ok else "handshake-проба/wg-set")
    _endpoint_history_add(new_endpoint, metrics=hist_metrics)
    # Журнал движка здоровья: ручная смена — событие 'switch' с метриками
    # (журнал 100 записей виден на экране здоровья и в меню движка).
    _engine_journal(
        "switch",
        f"ручная смена Endpoint → {new_endpoint}"
        + (f" (потери {hist_metrics.get('loss_pct'):.0f}%"
           if isinstance(hist_metrics.get("loss_pct"), (int, float)) else "")
        + (f", нода {hist_metrics['colo']}" if hist_metrics.get("colo") else "")
        + f" — {hist_metrics['reason']}")
    success(f"Endpoint WARP изменён на {new_endpoint}.")

    # КОНТЕКСТ ПУЛА СМЕНИЛСЯ (баг-репорт 26.12.2026, пр. 4): прошлый
    # last_health пула и backoff ротаций описывали СТАРУЮ ноду выхода —
    # сбрасываем, чтобы cron-проверка не ориентировалась на протухший
    # отчёт, а честная ротация на новом endpoint не ждала чужой паузы.
    try:
        from chimera.modules import warp_pool
        warp_pool.notify_endpoint_changed(new_endpoint)
    except Exception as e:  # noqa: BLE001 — смена endpoint важнее сброса
        info(f"warp_pool: сброс контекста при смене endpoint пропущен: "
             f"{type(e).__name__}: {e}")
    return True


# =============================================================================
#  ПУБЛИЧНЫЙ API СОВМЕСТИМОСТИ СО СТАРЫМ МОДУЛЕМ
# =============================================================================
def configure_warp(
    mode: str,
    ssh_client_ip: str,
    custom_ips: Optional[list[str]] = None,
    custom_domains: Optional[list[str]] = None,
    protect_ips: Optional[list[str]] = None,
) -> bool:
    """Сохранена сигнатура старого публичного API: одной командой
    устанавливает WARP и применяет режим маршрутизации.

    Расширение (кейс «Exit-нода каскада», 16.12.2026): protect_ips —
    дополнительные IP (например, IP Entry-ноды), которые при FULL
    получают host-маршруты через реальный шлюз (мимо wg-warp) — иначе
    split-default уведёт связь Entry↔Exit в туннель и разорвёт каскад.
    Список персистится в state.json (warp_protect_ips) и автоматически
    применяется при любом следующем FULL из меню WARP."""
    custom_ips = custom_ips or []
    custom_domains = custom_domains or []

    if mode not in VALID_MODES:
        warn(f"Неизвестный режим WARP: {mode!r} — используется '{MODE_FULL}'")
        mode = MODE_FULL

    _state_set("WARP_SSH_CLIENT_IP", ssh_client_ip or "")
    _state_set("WARP_MODE", mode)
    _state_set("WARP_CUSTOM_IPS", custom_ips)
    _state_set("WARP_CUSTOM_DOMAINS", custom_domains)
    if protect_ips is not None:
        _state_set("WARP_PROTECT_IPS", _sanitize_extra_protect_ips(protect_ips))

    _ensure_original_route()
    if not install_warp():
        return False

    _state_set("WARP_CONNECTED", True)
    _apply_mode(mode, ssh_client_ip or "", custom_ips, custom_domains, protect_ips)
    _warp_state_save_autonomously()
    return True


# =============================================================================
#  ИНТЕРАКТИВНЫЙ ВВОД
# =============================================================================
def _detect_ssh_client_ip() -> str:
    env = os.environ.get("SSH_CLIENT", "") or os.environ.get("SSH_CONNECTION", "")
    return env.split()[0] if env else ""


def _prompt_raw_lists(action_hint: str) -> tuple[list[str], list[str]]:
    """Ввод НОВЫХ списков IP/доменов (через запятую; пусто — пропустить)."""
    _box_row(f"{BLUE}{action_hint}{NC}")
    _box_row(f"{BLUE}IP/CIDR для туннелирования через WARP:{NC}")
    _box_row("  Через запятую. Например: 1.2.3.4/32, 5.6.7.0/24")
    raw_ips = input("  IP/CIDR: ").strip()
    custom_ips = [x.strip() for x in raw_ips.split(",") if x.strip()] if raw_ips else []

    _box_row(f"{BLUE}Домены для туннелирования через WARP:{NC}")
    _box_row("  Через запятую. Например: instagram.com, t.me")
    raw_domains = input("  Домены: ").strip()
    custom_domains = [x.strip() for x in raw_domains.split(",") if x.strip()] if raw_domains else []
    return custom_ips, custom_domains


def _prompt_selective_lists() -> tuple[list[str], list[str]]:
    """Ввод списков SELECTIVE с защитой пользовательских данных.

    Баг-репорт 26.12.2026, предложение 4: прежний код на «нет» молча
    затирал введённые вручную списки. Теперь — «Добавить / Удалить /
    Заменить» (замена — с явным предупреждением), Enter — оставить
    текущие без изменений."""
    old_ips = list(_state_get("WARP_CUSTOM_IPS", []) or [])
    old_domains = list(_state_get("WARP_CUSTOM_DOMAINS", []) or [])

    if not (old_ips or old_domains):
        return _prompt_raw_lists("Списки не заданы — ввод:")

    preview = ", ".join(old_domains[:6]) + ("…" if len(old_domains) > 6 else "")
    _box_row(f"  Сохранённые списки: {len(old_ips)} IP, "
             f"{len(old_domains)} доменов"
             + (f" ({preview})" if preview else "") + ".")
    _box_row(f"  {GREEN}1{NC}  Добавить к текущим спискам")
    _box_row(f"  {GREEN}2{NC}  Удалить из текущих списков")
    _box_row(f"  {GREEN}3{NC}  {RED}Заменить{NC} — текущие списки будут перезаписаны")
    _box_row(f"  {DIM}Enter — оставить текущие без изменений{NC}")
    try:
        choice = input(f"{CYAN}Выбор:{NC} ").strip()
    except KeyboardInterrupt:
        print()
        return old_ips, old_domains

    if choice in ("", "0", "q", "Q"):
        success(f"Списки не изменились ({len(old_ips)} IP, "
                f"{len(old_domains)} доменов).")
        return old_ips, old_domains

    if choice == "3":
        warn("Текущие списки будут ПЕРЕЗАПИСАНЫ новыми.")
        if input(f"{YELLOW}Продолжить? [y/N]:{NC} ").strip().lower() != "y":
            info("Замена отменена — списки не тронуты.")
            return old_ips, old_domains
        return _prompt_raw_lists("Новые списки (замена):")

    if choice not in ("1", "2"):
        warn("Неверный выбор — списки не тронуты.")
        return old_ips, old_domains

    try:
        ips, domains = _prompt_raw_lists(
            "Добавление к текущим:" if choice == "1" else "Удаление из текущих:")
    except KeyboardInterrupt:
        print()
        return old_ips, old_domains

    if choice == "1":
        # слияние с дедупом: порядок — сохранённые сначала, новые в конце
        merged_ips = list(old_ips) + [x for x in ips if x not in old_ips]
        merged_domains = list(old_domains) + \
            [d for d in domains if d not in old_domains]
        success(f"Добавлено: IP {len(merged_ips) - len(old_ips)}, "
                f"доменов {len(merged_domains) - len(old_domains)}.")
        return merged_ips, merged_domains

    removed_ips = [x for x in old_ips if x not in ips]
    removed_domains = [d for d in old_domains if d not in domains]
    success(f"Удалено: IP {len(old_ips) - len(removed_ips)}, "
            f"доменов {len(old_domains) - len(removed_domains)}.")
    return removed_ips, removed_domains


def _check_ssh_protection() -> None:
    """Проверяет напрямую по таблице маршрутизации ядра, что трафик до
    SSH-клиента не уходит в wg-warp — для новой архитектуры (без iptables
    mangle-меток и policy routing) это прямой и более надёжный эквивалент
    старой проверки `iptables -t mangle -L OUTPUT`.

    Дополнительно (кейс окт.2026 №12) сверяет сохранённый в state SSH IP с
    IP живых сессий: протухший IP — причина, по которой FULL обрывал SSH,
    хотя «SSH IP» в шапке меню выглядел заданным."""
    state_ip = (_state_get("WARP_SSH_CLIENT_IP", "") or "").strip()
    if "/" in state_ip:
        state_ip = state_ip.split("/", 1)[0].strip()
    live = _live_ssh_peer_ips()

    if state_ip and live and state_ip not in live:
        warn(f"⚠ Сохранённый SSH IP ({state_ip}) не совпадает с IP живых "
             f"сессий ({', '.join(live)}) — при следующем FULL старый "
             f"маршрут вас не защитит. Обновите его (пункт [10] меню WARP); "
             f"при запуске FULL он также обновится автоматически.")

    targets: list[str] = []
    for ip in [state_ip] + live:
        if ip and _is_valid_ipv4(ip) and ip not in targets:
            targets.append(ip)
    if not targets:
        manual = input(f"  {YELLOW}SSH IP не задан. Введите IP клиента:{NC} ").strip()
        if manual and _is_valid_ipv4(manual):
            targets.append(manual)
        elif manual:
            warn(f"{manual!r} не похож на IPv4 — проверка пропущена.")
    if not targets:
        warn("SSH IP не определён — проверка пропущена.")
        return

    for ip in targets:
        r = _run(["ip", "route", "get", ip], capture=True, check=False)
        out = r.stdout or ""
        if WG_INTERFACE in out:
            warn(f"✗ Маршрут до {ip} проходит через {WG_INTERFACE} — SSH под угрозой разрыва!")
            warn("  Обновите SSH IP (пункт [10]) или переустановите режим FULL (пункт [2]).")
        else:
            success(f"✓ Маршрут до {ip} идёт мимо {WG_INTERFACE} — SSH защищён.")


# =============================================================================
#  МЕНЮ
# =============================================================================
def _menu_install_wizard() -> None:
    print()
    _box_top("Настройка Cloudflare WARP (wgcf + WireGuard)")
    _box_row()

    detected_ssh_ip = _detect_ssh_client_ip()
    _box_row(f"{BLUE}IP вашего SSH-клиента (будет ВСЕГДА исключён из WARP):{NC}")
    _box_row("  Без этого при полном туннеле SSH может оборваться!")
    if detected_ssh_ip:
        _box_row(f"  1  {detected_ssh_ip}  {GREEN}(определён автоматически){NC}")
    else:
        _box_row(f"  1  Ввести вручную  {YELLOW}(автоопределение не удалось){NC}")
    _box_row("  2  Ввести вручную")
    _box_row("  3  Пропустить (небезопасно!)")
    _box_bottom()

    ssh_ip = ""
    while True:
        v = input("  Выбор [1]: ").strip() or "1"
        if v == "1":
            ssh_ip = detected_ssh_ip or input("  SSH client IP: ").strip()
            break
        elif v == "2":
            ssh_ip = input("  SSH client IP: ").strip()
            break
        elif v == "3":
            ssh_ip = ""
            break

    _box_row()
    _box_row(f"{BLUE}Режим маршрутизации WARP:{NC}")
    _box_row(f"  1  🌐 Весь трафик через WARP {GREEN}({MODE_FULL}){NC}")
    _box_row(f"  2  🎯 Выборочные ресурсы {GREEN}({MODE_SELECTIVE}){NC}")
    _box_row(f"  3  🇷🇺 Заблокированные РФ ресурсы {GREEN}({MODE_RUNET}){NC}")
    _box_bottom()

    mode_map = {"1": MODE_FULL, "2": MODE_SELECTIVE, "3": MODE_RUNET}
    mode_selected = MODE_FULL
    while True:
        mv = input("  Выбор [1]: ").strip() or "1"
        if mv in mode_map:
            mode_selected = mode_map[mv]
            break

    custom_ips, custom_domains = [], []
    if mode_selected == MODE_SELECTIVE:
        custom_ips, custom_domains = _prompt_selective_lists()

    ans = input(f"{YELLOW}Установить и настроить WARP? [y/N]:{NC} ").strip().lower()
    if ans != "y":
        return

    ok = configure_warp(
        mode=mode_selected,
        ssh_client_ip=ssh_ip,
        custom_ips=custom_ips,
        custom_domains=custom_domains,
    )
    if ok:
        success("✓ WARP настроен успешно!")
    else:
        warn("WARP настроен с ошибками — см. подробное сообщение выше.")
    input(f"{BLUE}Нажмите Enter...{NC}")


def _menu_switch_mode() -> None:
    _box_top("Смена режима маршрутизации (на лету, без рестарта wg-quick)")
    _box_row()
    _box_row(f"  1  {MODE_FULL}      — весь трафик через WARP")
    _box_row(f"  2  {MODE_SELECTIVE} — выборочные ресурсы")
    _box_row(f"  3  {MODE_RUNET}     — заблокированные РФ ресурсы")
    _box_bottom()

    mode_map = {"1": MODE_FULL, "2": MODE_SELECTIVE, "3": MODE_RUNET}
    new_mode = mode_map.get(input("  Выбор: ").strip())
    if not new_mode:
        warn("Неверный выбор.")
        time.sleep(1)
        return

    custom_ips, custom_domains = [], []
    if new_mode == MODE_SELECTIVE:
        custom_ips, custom_domains = _prompt_selective_lists()

    _state_set("WARP_MODE", new_mode)
    _state_set("WARP_CUSTOM_IPS", custom_ips)
    _state_set("WARP_CUSTOM_DOMAINS", custom_domains)
    _apply_mode(new_mode, _state_get("WARP_SSH_CLIENT_IP", ""), custom_ips, custom_domains)

    success(f"Режим бесшовно изменён на: {new_mode}")
    input(f"{BLUE}Нажмите Enter...{NC}")


# =============================================================================
#  ДИАГНОСТИКА SELECTIVE-ЦЕЛЕЙ (Google AI / Gemini, bug 1.4)
# =============================================================================
# Живой кейс (Режим A, одиночный VPS): прямой IPv4 чист для всех AI-сервисов,
# кроме Google AI — для него включили SELECTIVE + список google_ai, но Gemini
# так и не заработал, а диагностика не различала причины. Здесь отказы
# разделяются на принципиально РАЗНЫЕ классы с разными рекомендациями:
#   endpoint_dead    — туннель мёртв (нет handshake / trace молчит / warp=off):
#                      лечится сменой эндпоинта/порта из пула;
#   service_blocked  — туннель ЖИВ (warp=on), но целевой сервис отвергает
#                      ВЫХОДНОЙ IP Cloudflare (антифрод/гео-блок Anycast-пула,
#                      типично для Google AI): смена выхода может помочь, но
#                      для Google AI пулы WARP часто непригодны в принципе —
#                      временный обход: DNS-решения на стороне AdGuard Home;
#   not_routed       — туннель жив, но маршрут до ТЕКУЩИХ IP цели идёт мимо
#                      wg-warp (ротация IP / резолв другим резолвером — то
#                      самое ограничение socket.getaddrinfo из бага);
#   ok               — цель отвечает через туннель.
# Апгрейд bug 1.4 (Gemini): для AI-целей классы ok/service_blocked
# уточняются анонимной пробой Gemini (chimera/modules/ai_probe) — HTTP-код
# страницы не различает «генерация работает» и «антифрод отверг выходной
# IP»; отказ с точной причиной запоминается в память отвергнутых выходов
# (chimera/modules/warp_exit_memory) для ротаций пула регистраций
# (chimera/modules/warp_pool, меню WARP → 11).
def _selective_diag_targets() -> list[str]:
    """До двух диагностических целей SELECTIVE без хардкода конкретных
    доменов: первый домен включённого списка Google AI (курируемые списки —
    там же лежат актуальные домены Gemini), иначе/затем первый собственный
    домен пользователя из state."""
    targets: list[str] = []
    try:
        google_ai = get_enabled_list_domains("google_ai")
    except Exception:
        google_ai = []
    for domain in google_ai:
        if domain not in targets:
            targets.append(domain)
            break
    for domain in (_state_get("WARP_CUSTOM_DOMAINS", []) or []):
        domain = (domain or "").strip()
        if domain and domain not in targets:
            targets.append(domain)
            break
    return targets[:2]


def _trace_exit_ip() -> Optional[str]:
    """Выходной IPv4 текущего туннеля WARP (cdn-cgi/trace через wg-warp):
    парс ip= при warp=on; warp≠on / ошибка curl / нет ip= → None.
    Сознательно НЕ импортирует warp_pool.trace_exit_ip — диагностика
    SELECTIVE не должна зависеть от пула (модуль может быть выключен)."""
    r = _run(["curl", "-4", "-sS", "--noproxy", "*",
              "--interface", WG_INTERFACE, "--max-time", "10",
              "https://www.cloudflare.com/cdn-cgi/trace"],
             capture=True, check=False)
    body = r.stdout or ""
    if r.returncode != 0 or "warp=on" not in body:
        return None
    m = re.search(r"^ip=(\S+)", body, flags=re.MULTILINE)
    return m.group(1) if m else None


def _diagnose_selective_target(target: str) -> dict:
    """Классификация «почему SELECTIVE-цель (Google AI и др.) не работает
    через WARP» — см. докстринг секции выше. Детекция по шагам:
      1. сервис активен + свежий handshake, иначе → endpoint_dead;
      2. trace через wg-warp (1.1.1.1/cdn-cgi/trace) отвечает warp=on,
         иначе → endpoint_dead (trace-курл сам не прошёл — первый класс
         отказа по правилам бага 1.4);
      3. маршрут ДО ЦЕЛИ через wg-warp (ip route get по свежим IP цели),
         иначе → not_routed;
      4. HTTPS-проба цели через туннель: 2xx/3xx/4xx-кроме-403/429 → ok
         (даже 404 доказывает, что сервис ГОВОРИТ с нами); connect/TLS-ошибка
         или 403/429 → service_blocked (выходной IP Cloudflare отвергнут);
      5. для AI-целей (список google_ai / *gemini.google.com) — анонимная
         проба Gemini (ai_probe, bug 1.4 апгрейд): SERVING → ok,
         REFUSED/CAPTCHA/DENIED → service_blocked с точной причиной из
         пробы + запоминание отвергнутого выходного IP (warp_exit_memory);
         INCONCLUSIVE/ERROR → вердикт остаётся за HTTP-кодом шага 4;
      6. verify-after: повторный trace перед вердиктом ok/service_blocked
         — туннель, умерший ВО ВРЕМЯ диагностики, не выдаёт ложного «ок».
    Возвращает {"target", "class", "detail", "colo", "gl"} (gl —
    Google-регион выхода для AI-целей, иначе None)."""
    out: dict = {"target": target, "class": "unknown", "detail": "",
                 "colo": None, "gl": None}

    def _verify_after(result: dict) -> dict:
        """Шаг 6: туннель мог умереть, пока шла диагностика (handshake был
        свежим на старте, а к моменту вердикта trace уже молчит) —
        ok/service_blocked без живого туннеля лгали бы. Ранние
        endpoint_dead-вердикты не перепроверяются: они и так про мёртвый
        туннель."""
        if result.get("class") in ("ok", "service_blocked"):
            _colo, _loc, still_on = _fetch_trace_meta()
            if not still_on:
                result.update({"class": "endpoint_dead",
                               "detail": "туннель умер во время диагностики "
                                      "(повторный trace не прошёл)"})
        return result

    target = (target or "").strip()
    if not target:
        out["detail"] = "цель не задана"
        return out

    # 1) Туннель жив? (сервис + свежий handshake)
    if not _warp_service_active():
        out.update({"class": "endpoint_dead",
                   "detail": f"сервис {_warp_service_name()} не активен"})
        return out
    hs = _wg_latest_handshake()
    if hs <= 0:
        out.update({"class": "endpoint_dead",
                   "detail": "WireGuard handshake ни разу не проходил (latest-handshakes = 0)"})
        return out
    hs_age = time.time() - hs
    if hs_age > WG_HANDSHAKE_FRESH_SEC:
        out.update({"class": "endpoint_dead",
                   "detail": f"handshake несвежий ({int(hs_age)} с назад, порог "
                          f"{WG_HANDSHAKE_FRESH_SEC} с) — туннель фактически мёртв"})
        return out

    # 2) trace через туннель: warp=on? (trace-курл сам не прошёл → 1-й класс)
    colo, _loc, warp_on = _fetch_trace_meta()
    out["colo"] = colo
    if not warp_on:
        out.update({"class": "endpoint_dead",
                   "detail": "trace через wg-warp не отвечает или warp=off — "
                          "трафик туннелем не идёт"})
        return out

    # 3) Маршрут до ТЕКУЩИХ IP цели через wg-warp? (ротация IP Google)
    ips, err = _resolve_domain_ipv4(target)
    if err is not None or not ips:
        out.update({"class": "not_routed",
                   "detail": f"цель {target} не резолвится ({err or 'пустой ответ'}) — "
                          "SELECTIVE-правила не могут её покрыть"})
        return out
    routed = any(WG_INTERFACE in _route_get(ip) for ip in ips)
    if not routed:
        more = "…" if len(ips) > 1 else ""
        out.update({"class": "not_routed",
                   "detail": f"маршрут до {ips[0]}{more} идёт мимо {WG_INTERFACE} — "
                          "SELECTIVE-правила не покрывают текущие IP цели "
                          "(ротация IP / резолв другим резолвером)"})
        return out

    # 4) HTTPS-проба цели ЧЕРЕЗ туннель (--interface wg-warp, --noproxy '*')
    r = _run(["curl", "-sS", "--noproxy", "*",
              "--interface", WG_INTERFACE,
              "-o", "/dev/null", "-w", "%{http_code}",
              "--max-time", str(SELECTIVE_PROBE_HTTP_TIMEOUT),
              f"https://{target}/"],
             capture=True, check=False)
    code = (r.stdout or "").strip()
    http_ok = (r.returncode == 0 and code[:1] in ("2", "3", "4")
               and code not in ("403", "429"))
    if r.returncode == 0:
        probe_detail = f"HTTP {code}"
    else:
        stderr_tail = (r.stderr or "").strip().splitlines()
        probe_detail = (stderr_tail[-1] if stderr_tail else f"curl rc={r.returncode}")

    # 5) Анонимная проба Gemini (bug 1.4 апгрейд): HTTP-код страницы не
    #    различает «генерация работает» и «антифрод отверг выходной IP».
    try:
        google_ai_domains = get_enabled_list_domains("google_ai") or []
    except Exception:
        google_ai_domains = []
    is_ai_target = (target in google_ai_domains
                    or target.lower().endswith("gemini.google.com"))
    ai_suffix = ""
    if is_ai_target:
        from chimera.modules.ai_probe import probe_gemini, probe_google_region
        pr = probe_gemini(iface=WG_INTERFACE)
        gl = probe_google_region(iface=WG_INTERFACE)  # информационно, не гейт
        out["gl"] = gl.get("region")
        verdict = pr.get("verdict")
        if verdict == "SERVING":
            out.update({"class": "ok",
                        "detail": f"Gemini отвечает через туннель (место: "
                               f"{pr.get('place') or '?'}, Google-регион: "
                               f"{gl.get('region') or '?'}, нода выхода "
                               f"{colo or '?'})"})
            return _verify_after(out)
        if verdict in ("REFUSED", "CAPTCHA", "DENIED"):
            # Туннель жив, но модель на этом выходе не отвечает — выходной
            # IP отвергнут антифродом. Запоминаем его (лениво, никогда не
            # бросает), чтобы пул регистраций/ротации больше не выбирали
            # этот выход (warp_exit_memory, меню WARP → 12).
            from chimera.modules.warp_exit_memory import remember_rejection
            exit_ip = _trace_exit_ip()
            if exit_ip:
                remember_rejection("gemini", exit_ip, verdict)
            out.update({"class": "service_blocked",
                        "detail": f"туннель жив (warp=on, нода {colo or '?'}), "
                               f"но Gemini отвергает выходной IP: {verdict} — "
                               f"{pr.get('reason')}"})
            return _verify_after(out)
        # INCONCLUSIVE/ERROR: проба не решила — вердикт остаётся за
        # HTTP-кодом шага 4, результат пробы только дописывается к detail.
        ai_suffix = f"; проба Gemini: {verdict} ({pr.get('reason')})"

    if http_ok:
        # 2xx/3xx/4xx-кроме-403/429: сервис реально ОТВЕЧАЕТ нам через туннель
        # (404/400 — путь жив, просто нет такого ресурса без API-ключа).
        out.update({"class": "ok",
                    "detail": f"цель отвечает через туннель (HTTP {code}, нода выхода "
                           f"{colo or '?'}){ai_suffix}"})
        return _verify_after(out)
    out.update({"class": "service_blocked",
               "detail": f"туннель жив (warp=on, нода {colo or '?'}), но цель "
                      f"отвергает запрос: {probe_detail[:120]}{ai_suffix}"})
    return _verify_after(out)


def _selective_diag_advice(diag: dict) -> tuple[str, list[str]]:
    """(заголовок, рекомендации) по классу диагностики — сообщения РАЗДЕЛЕНЫ
    по классам отказов: «эндпоинт недоступен» ≠ «сервис отвергает выходной
    IP Cloudflare» (bug 1.4). Возвращает чистые строки (без ANSI)."""
    cls = diag.get("class")
    detail = diag.get("detail") or ""
    if cls == "endpoint_dead":
        return (
            "Эндпоинт недоступен: WireGuard handshake не проходит "
            f"({detail}).",
            ["Рекомендация: возьмите другой эндпоинт/порт из пула — Endpoint "
             "Manager → «Сканировать заново» (2) или «Таблица подсетей» (8). "
             "Если мёртв и второй кандидат — «Здоровье Endpoint» → «Диагностика "
             "ничего не работает» (5): отличит мёртвые ключи и блокировку UDP "
             "от мёртвого эндпоинта (перед применением каждый кандидат "
             "проверяется настоящим WireGuard-handshake, а не TCP-зондом)."],
        )
    if cls == "not_routed":
        return (
            f"Туннель жив, но цель не маршрутизируется через {WG_INTERFACE}: "
            f"{detail}.",
            ["Рекомендация: перепримените SELECTIVE (меню WARP → 2) — резолв "
             "теперь идёт DoH-первым (свежие A-записи мимо локального кэша), "
             "а cron-синк обновляет маршруты каждые 5 мин.",
             "Если ротация IP цели быстрее синка — добавьте цели подсеть/CIDR "
             "в IP-список SELECTIVE вместо домена."],
        )
    if cls == "service_blocked":
        advice = [
            "Рекомендация: сменить эндпоинт (другой Anycast-выход) — Endpoint "
            "Manager → скан/таблица подсетей; у разных выходов разные пулы IP.",
            "Учтите: для Google AI (Gemini) пулы WARP часто непригодны в "
            "принципе — Google жёстко фильтрует выходные IP Cloudflare на "
            "Anycast-выходах.",
            "Временный обход: DNS-решения на стороне AdGuard Home "
            "(напр. GeoHide) — цель резолвится в «правильную» географию "
            "без WARP, прямой IPv4 сервера чист для остальных сервисов.",
        ]
        if any(v in detail for v in ("REFUSED", "CAPTCHA", "DENIED")):
            # Вердикт анонимной пробы Gemini: выходной IP отвергнут ТОЧНО,
            # а не «подозрителен» — теперь есть чем сменить выход без
            # ручной перерегистрации wgcf.
            advice.append("Пул регистраций WARP (меню WARP → 11): "
                          "автоматическая ротация отвергнутых выходов "
                          "с памятью IP (меню WARP → 12).")
        return (
            "Туннель жив (handshake OK, warp=on), но целевой сервис отклоняет "
            f"выходной IP Cloudflare (антифрод/гео-блок Anycast-пула): {detail}.",
            advice,
        )
    if cls == "ok":
        return (f"Цель работает через WARP: {detail}.", [])
    return (f"Диагностика не дала однозначного ответа: {detail}.", [])


def _render_selective_diag(target: str) -> None:
    """Прогоняет диагностику одной SELECTIVE-цели и печатает вердикт с
    рекомендациями (используется в меню «Статус и диагностика»)."""
    print(f"  {CYAN}[INFO]{NC}  Диагностика SELECTIVE-цели {target} через {WG_INTERFACE}...")
    diag = _diagnose_selective_target(target)
    if diag.get("gl"):
        print(f"  {CYAN}[INFO]{NC}  Google-регион выхода: {diag['gl']}")
    headline, advice = _selective_diag_advice(diag)
    if diag["class"] == "ok":
        success(headline)
    else:
        warn(headline)
    for line in advice:
        print(f"    {DIM}• {line}{NC}")


def _menu_status_and_diagnostics() -> None:
    _box_top("Статус и диагностика WARP")
    _box_row()

    # ── Транспорт + L0-сводка прода (спец. warp-health): runtime-endpoint
    # против конфига, возраст handshake, RX/TX — структурированно и
    # транспорт-aware (wg ↔ awg: vanilla wg не видит amneziaawg-линки).
    _box_row(f"  Транспорт:  {_transport_label()} (юнит {_warp_service_name()})")
    r_show = _run([_wg_bin(), "show", WG_INTERFACE], capture=True, check=False)
    if r_show.returncode == 0 and (r_show.stdout or "").strip():
        for line in r_show.stdout.strip().splitlines()[:6]:
            _box_row(f"  {line}")
    else:
        _box_row(f"  {YELLOW}Интерфейс {WG_INTERFACE} неактивен{NC}")
    runtime_ep, cfg_ep = _wg_runtime_endpoint(), _get_warp_endpoint_full()
    if runtime_ep and cfg_ep and runtime_ep != cfg_ep:
        _box_row(f"  Endpoint:   {YELLOW}{runtime_ep}{NC} ≠ конфиг {cfg_ep} "
                 "(смена применена частично/конфиг правили руками)")
    elif runtime_ep or cfg_ep:
        _box_row(f"  Endpoint:   {runtime_ep or cfg_ep}")
    _hs = _wg_latest_handshake()
    if _hs > 0:
        _age = time.time() - _hs
        _fresh = _age <= WG_HANDSHAKE_FRESH_SEC
        _tag = f"{GREEN}свежий{NC}" if _fresh else f"{RED}ПРОСРОЧЕН{NC}"
        _box_row(f"  Handshake:  {_age / 60:.1f} мин назад ({_tag})")
    _rx, _tx = _wg_transfer()
    if _rx or _tx:
        _box_row(f"  Трафик:     RX {_fmt_bytes(_rx)} / TX {_fmt_bytes(_tx)}")
    _box_row()
    _box_bottom()

    info("Проверка через Cloudflare trace...")
    r = _run(["curl", "-s", "--noproxy", "*", "--max-time", "10",
              "https://www.cloudflare.com/cdn-cgi/trace"],
             capture=True, check=False)
    trace = r.stdout or ""
    if "warp=on" in trace:
        success("✓ warp=on — трафик идёт через Cloudflare WARP.")
    elif "warp=off" in trace:
        warn("✗ warp=off — туннель неактивен либо трафик идёт мимо него.")
    else:
        warn("Не удалось получить однозначный ответ от Cloudflare trace.")

    # ── [POST-APPLY-ИНФО] нода выхода + MTProto-проба Telegram (в туннеле) ──
    if _warp_service_active():
        colo, loc, _warp_flag = _fetch_trace_meta()
        if colo:
            _ext_state_save({"warp_exit_colo": colo, "warp_exit_loc": loc or ""})
            in_bl = colo in _colo_blacklist()
            tag = f"{RED}✗ в чёрном списке!{NC}" if in_bl else f"{GREEN}✓{NC}"
            print(f"  {tag} Нода выхода: {CYAN}{colo}{NC}" + (f" ({loc})" if loc else "")
                  + ("  — через эту ноду трафик фильтруется DPI" if in_bl else ""))

        from chimera.modules.warp_telegram_probe import probe_all_dcs, telegram_status_str
        print(f"  {CYAN}[INFO]{NC}  MTProto-проба 5 датацентров Telegram через WARP...")
        tg = probe_all_dcs()
        _ext_state_save({"warp_last_tg_status": re.sub(chr(27) + r"\[[0-9;]*m", "", telegram_status_str(tg)),
                         "warp_last_tg_at": int(time.time())})
        tg_str = telegram_status_str(tg)
        if tg.get("ok"):
            print(f"  {GREEN}[OK]{NC}    {tg_str}")
        elif tg.get("warp_up"):
            print(f"  {YELLOW}[WARN]{NC}  {tg_str}")
        else:
            print(f"  {YELLOW}[WARN]{NC}  {tg_str}")

    # ── Диагностика SELECTIVE-целей (bug 1.4, Google AI/Gemini): разделяем
    # «эндпоинт мёртв (handshake)» и «туннель жив, но сервис отвергает
    # выходной IP Cloudflare» — принципиально разные причины и лечение. ──
    if _state_get("WARP_MODE", "") == MODE_SELECTIVE:
        for target in _selective_diag_targets():
            _render_selective_diag(target)

    _check_ssh_protection()


def _menu_change_ssh_ip() -> None:
    """Смена SSH IP без переустановки WARP (кейс окт.2026 №12: динамический
    IP админа протухал в state, FULL обрывал сессию, а обновить IP можно
    было только полным циклом удаления/установки)."""
    os.system("clear")
    current = (_state_get("WARP_SSH_CLIENT_IP", "") or "").strip()
    live = _live_ssh_peer_ips()
    live_str = ", ".join(live) if live else f"{YELLOW}не найдены{NC}"

    _box_top("СМЕНА SSH IP (ИСКЛЮЧЕНИЕ ИЗ WARP)")
    _box_row()
    _box_row("  Этот IP всегда маршрутизируется мимо туннеля (режим FULL),")
    _box_row("  чтобы полный туннель не оборвал вашу SSH-сессию. Если ваш")
    _box_row("  адрес поменялся (динамический IP, CGNAT, другая сеть) —")
    _box_row("  старое значение больше не защищает вас.")
    _box_row()
    _box_row(f"  Текущий IP:       {CYAN}{current or 'не задан'}{NC}")
    _box_row(f"  Живые SSH-сессии: {live_str}")
    _box_row()
    _box_sep()
    if live:
        _box_row(f"  {GREEN}1{NC}  Взять из живой сессии: {CYAN}{live[0]}{NC}"
                 + (f"  (ещё {len(live) - 1})" if len(live) > 1 else ""))
    else:
        _box_row(f"  {GREEN}1{NC}  Определить автоматически  {YELLOW}(живых сессий не найдено){NC}")
    _box_row(f"  {GREEN}2{NC}  Ввести вручную")
    _box_row(f"  {GREEN}3{NC}  Очистить (не защищать IP — небезопасно в FULL)")
    _box_row()
    _box_row(f"  {RED}0{NC}  ← Назад")
    _box_bottom()

    try:
        ch = input(f"{CYAN}Выбор [1]:{NC} ").strip() or "1"
    except KeyboardInterrupt:
        print()
        return
    if ch in ("0", "q", "Q"):
        return

    new_ip = ""
    if ch == "1":
        if live:
            new_ip = live[0]
        else:
            new_ip = (_detect_ssh_client_ip() or "").strip() or input("  SSH client IP: ").strip()
    elif ch == "2":
        new_ip = input("  SSH client IP: ").strip()
    elif ch == "3":
        if input(f"{YELLOW}Точно снять защиту SSH IP? [y/N]:{NC} ").strip().lower() == "y":
            _state_set("WARP_SSH_CLIENT_IP", "")
            _warp_state_save_autonomously()
            warn("SSH IP очищен — в режиме FULL сессия не защищена "
                 "(только автооткат).")
        return
    else:
        warn("Неверный выбор.")
        return

    if "/" in new_ip:
        new_ip = new_ip.split("/", 1)[0].strip()
    if not _is_valid_ipv4(new_ip):
        warn(f"{new_ip!r} не похож на IPv4-адрес — ничего не изменено.")
        return

    _state_set("WARP_SSH_CLIENT_IP", new_ip)
    _warp_state_save_autonomously()
    success(f"SSH IP обновлён: {current or 'не задан'} → {new_ip}")

    # Если FULL уже активен — сразу строим защитный маршрут и проверяем его
    # ядром, не дожидаясь следующего переприменения режима.
    if _state_get("WARP_MODE", "") == MODE_FULL and _warp_service_active():
        orig = _ensure_original_route()
        if orig and orig[1]:
            if _ensure_ssh_route(new_ip, orig[0], orig[1]):
                success(f"✓ Маршрут до {new_ip} идёт мимо {WG_INTERFACE}.")
        else:
            warn("Реальный маршрут сервера не определён — защитный маршрут "
                 "не проверен (пересоздастся при следующем FULL).")
    input(f"{BLUE}Нажмите Enter...{NC}")


# =============================================================================
#  ГЛАВНАЯ ТОЧКА ВХОДА (НЕ МЕНЯТЬ ИМЯ/СИГНАТУРУ — вызывается из _core.py)
# =============================================================================
def _show_endpoint_pick_list(candidates: list[dict], title: str) -> None:
    """Общий список выбора для результатов скана / кэша / fallback —
    показывает RTT/score, если они есть, и применяет выбранный Endpoint.

    Полный список с пагинацией (багрепорт 16.12.2026: п.2 больше не топ-5):
    страницы по 15 строк, нумерация СКВОЗНАЯ (абсолютная) по всему списку —
    выбрать можно любой номер из 1..len(candidates), находясь на любой
    странице; Enter листает вперёд (на последней странице — выход), b —
    назад («и» на RU-раскладке), 0 — выход.

    Маркеры вердиктов движка здоровья (ленивый импорт, один раз на вызов):
    свежие (<24 ч) записи отчёта движка подсвечивают кандидатов «✓ раб» /
    «✗ мёртв» / «◇ непров.» с возрастом — видно до применения, живой ли
    кандидат по мнению L0-L4. Нет движка/отчёта — строки без маркеров.
    Текущий runtime-эндпоинт помечается «[текущий]» — строка приходит из
    _merge_engine_verified_rows (багрепорт 16.12.2026: на TCP-слепых
    хостингах текущий рабочий эндпоинт в TCP-находки не попадает и без
    метки был бы не виден в списке вовсе).
    IPv6-кандидаты отдельной меткой не помечаются: скобочный адрес
    [2606:...]:порт самочевиден."""
    if not candidates:
        warn("Список пуст.")
        input(f"{BLUE}Нажмите Enter...{NC}")
        return

    # Текущий runtime-эндпоинт — ОДИН вызов на список (метка «[текущий]»).
    current_ep = _get_warp_endpoint_full() or ""

    # Вердикты движка из его отчёта (state-файл движка; свежесть 24 ч).
    verdicts: dict[str, tuple[str, int]] = {}
    try:
        import chimera.modules.warp_endpoint_health as engine
        st = engine.state_load()
        now = time.time()
        for row in st.get("report") or []:
            ts = int(row.get("ts") or 0)
            verdict = row.get("verdict")
            if ts and verdict and now - ts < 24 * 3600:
                verdicts[str(row.get("endpoint"))] = (str(verdict), ts)
    except Exception:  # noqa: BLE001 — маркеры не гейт: нет движка/отчёта — без них
        verdicts = {}

    def _engine_marker(ep: str) -> str:
        hit = verdicts.get(ep)
        if not hit:
            return ""
        verdict, ts = hit
        age_h = max(0, int((time.time() - ts) // 3600))
        age_s = f" ({age_h}ч)"
        if verdict == "working":
            return f"  {GREEN}✓ раб{NC}{age_s}"
        if verdict in ("dead", "torn_down"):
            return f"  {RED}✗ мёртв{NC}{age_s}"
        if verdict == "unverified":
            return f"  {DIM}◇ непров.{NC}{age_s}"
        return ""

    per_page = 15
    pages = max(1, -(-len(candidates) // per_page))
    page = 0
    while True:
        os.system("clear")
        _box_top(f"{title} — страница {page + 1}/{pages}")
        _box_row()
        start = page * per_page
        for i, c in enumerate(candidates[start:start + per_page], start=start + 1):
            extra = ""
            if c.get("rtt_ms") is not None:
                extra = f"  RTT={c['rtt_ms']}мс  score={c.get('score', '?')}" \
                        f"{'  ICMP+' if c.get('icmp_ok') else ''}"
            cur_mark = (f"  {CYAN}[текущий]{NC}"
                        if (c.get("current") or c["endpoint"] == current_ep)
                        else "")
            _box_row(f"  {GREEN}{i}{NC}  {c['endpoint']}{cur_mark}{extra}"
                     f"{_engine_marker(c['endpoint'])}")
        _box_row()
        _box_row(f"  {DIM}№=выбор · Enter=далее · b=назад · 0=выход{NC}")
        _box_row(f"  {RED}0{NC}  ← Выход")
        _box_bottom()

        choice = input("  Выбор: ").strip()
        if not choice:
            if page + 1 < pages:
                page += 1
                continue
            return  # Enter на последней странице — выход
        # «b» латиницей; «и» — та же клавиша на RU-раскладке
        if choice.lower() in ("b", "и"):
            if page > 0:
                page -= 1
            continue
        if choice == "0":
            return
        if not choice.isdigit() or not (1 <= int(choice) <= len(candidates)):
            warn("Неверный выбор.")
            time.sleep(1)
            continue  # страница перерисуется — выход только по 0/Enter

        chosen_row = candidates[int(choice) - 1]
        chosen = chosen_row["endpoint"]
        if input(f"{YELLOW}Применить Endpoint {chosen}? [y/N]:{NC} ").strip().lower() == "y":
            # rtt_ms — только для сообщения «RTT-кандидат найден (X мс)»; живость
            # проверит handshake-проба внутри _change_warp_endpoint (bug 1.4).
            _change_warp_endpoint(chosen, rtt_ms=chosen_row.get("rtt_ms"))
        input(f"{BLUE}Нажмите Enter...{NC}")
        return


def _show_history_pick_list(history: list[dict]) -> None:
    os.system("clear")
    _box_top("История использованных Endpoint")
    _box_row()
    for i, h in enumerate(history, start=1):
        used = time.strftime("%Y-%m-%d %H:%M", time.localtime(h.get("used_at", 0)))
        # Метрики смены (спец. warp-health): реальные потери/нода от движка
        # L0-L4 на момент применения — не только «когда», но и «почему».
        extra = ""
        if h.get("rtt_ms") is not None:
            extra += f"  RTT={h['rtt_ms']:.0f}мс"
        if h.get("loss_pct") is not None:
            extra += f"  потери={h['loss_pct']:.0f}%"
        if h.get("colo"):
            extra += f"  нода={h['colo']}"
        _box_row(f"  {GREEN}{i}{NC}  {h['endpoint']}  (использован: {used}){extra}")
    _box_row()
    _box_row(f"  {RED}0{NC}  ← Назад")
    _box_bottom()

    choice = input("  Выбор: ").strip()
    if not choice or choice == "0":
        return
    if not choice.isdigit() or not (1 <= int(choice) <= len(history)):
        warn("Неверный выбор.")
        time.sleep(1)
        return

    chosen = history[int(choice) - 1]["endpoint"]
    if input(f"{YELLOW}Применить Endpoint {chosen}? [y/N]:{NC} ").strip().lower() == "y":
        _change_warp_endpoint(chosen)
    input(f"{BLUE}Нажмите Enter...{NC}")


# =============================================================================
#  ЭКСПОРТ КЛИЕНТСКИХ КОНФИГОВ WARP (WG-клиенты / mihomo / proxy-providers)
# =============================================================================
# Формат mihomo-прокси — peers-синтаксис, байт-в-байт по вернии wgconf.go из
# vernette/warpscout (MIT): type: wireguard + список peers. Тот же набор полей
# уходит и в YAML (вставить в proxies: своего конфига), и в JSON (файл для
# external proxy-providers). WG-конфиг — стандартный wg-quick для импорта в
# любой WireGuard-клиент (официальный, Amnezia, Nekoray и т.п.).
def _parse_wg_config_fields() -> Optional[dict]:
    """[Interface]/[Peer] из /etc/wireguard/wg-warp.conf → словарь полей.
    None, если конфига нет или в нём нет ключей (WARP не установлен)."""
    if not WG_CONFIG.exists():
        return None
    fields: dict = {"address": [], "private_key": None, "public_key": None,
                    "endpoint": None, "keepalive": "25", "mtu": None, "dns": None}
    section = ""
    for raw in WG_CONFIG.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            section = line.lower()
            continue
        if "=" not in line:
            continue
        key, val = (x.strip() for x in line.split("=", 1))
        kl = key.lower()
        if section == "[interface]":
            if kl == "address":
                fields["address"].append(val)
            elif kl == "privatekey":
                fields["private_key"] = val
            elif kl == "dns":
                fields["dns"] = val
            elif kl == "mtu":
                fields["mtu"] = val
        elif section == "[peer]":
            if kl == "publickey":
                fields["public_key"] = val
            elif kl == "endpoint":
                fields["endpoint"] = val
            elif kl == "persistentkeepalive":
                fields["keepalive"] = val
    if not fields["private_key"] or not fields["public_key"]:
        return None
    return fields


def _warp_addr_v4_v6(fields: dict) -> tuple[Optional[str], Optional[str]]:
    """Адреса туннеля из списка Address (v4 без ':', v6 с ':').
    wg-quick допускает несколько адресов и одной строкой через запятую
    («Address = 172.16.0.2/32, 2606:.../128») — режем и список, и запятые,
    иначе v4 в comma-конфиге терялся (в т.ч. в пробе wg-scout)."""
    addrs: list[str] = []
    for a in fields.get("address") or []:
        addrs.extend(p.strip() for p in a.split(",") if p.strip())
    v4 = next((a.split("/")[0] for a in addrs if ":" not in a), None)
    v6 = next((a.split("/")[0] for a in addrs if ":" in a), None)
    return v4, v6


def _export_warp_wg_conf(fields: dict) -> str:
    """Нативный wg-конфиг для импорта в WireGuard-клиенты.
    AllowedIPs = 0.0.0.0/0 (+ ::/0 при наличии v6-адреса) — весь трафик
    клиента через WARP; режимы/сплит пользователь настраивает сам."""
    v4, v6 = _warp_addr_v4_v6(fields)
    mtu = fields.get("mtu") or str(WARP_EXPORT_MTU_DEFAULT)
    lines = [
        "# Chimera — клиентский конфиг Cloudflare WARP",
        f"# Сгенерирован {time.strftime('%Y-%m-%d %H:%M')} · нода сервера: {fields.get('endpoint')}",
        "[Interface]",
    ]
    if v4:
        lines.append(f"Address = {v4}/32")
    if v6:
        lines.append(f"Address = {v6}/128")
    lines += [
        f"PrivateKey = {fields['private_key']}",
        "DNS = 1.1.1.1, 1.0.0.1",
        f"MTU = {mtu}",
        "",
        "[Peer]",
        f"PublicKey = {fields['public_key']}",
        f"Endpoint = {fields['endpoint']}",
        "AllowedIPs = 0.0.0.0/0" + (", ::/0" if v6 else ""),
        f"PersistentKeepalive = {fields.get('keepalive') or 25}",
        "",
    ]
    return "\n".join(lines)


def _export_warp_mihomo_proxy(fields: dict, name: str = "CF-WARP") -> dict:
    """Прокси-структура (поля как у warpscout mihomoPeer, v4-семейство):
    и YAML, и JSON рендерятся из одного словаря — поля совпадают."""
    v4, _v6 = _warp_addr_v4_v6(fields)
    endpoint = fields.get("endpoint") or ""
    host, _, port_s = endpoint.rpartition(":")
    try:
        port = int(port_s)
    except ValueError:
        host, port = endpoint, 2408
    return {
        "name": name,
        "type": "wireguard",
        "private-key": fields["private_key"],
        "ip": v4 or "172.16.0.2",
        "peers": [{
            "server": host,
            "port": port,
            "public-key": fields["public_key"],
            "allowed-ips": ["0.0.0.0/0"],
            "persistent-keepalive": int(fields.get("keepalive") or 25),
        }],
        "mtu": int(fields.get("mtu") or WARP_EXPORT_MTU_DEFAULT),
        "udp": True,
        "remote-dns-resolve": True,
        "dns": ["1.1.1.1", "1.0.0.1"],
    }


def _export_warp_mihomo_yaml(proxy: dict) -> str:
    """YAML-фрагмент «proxies:» — вставляется в существующий mihomo-конфиг.
    Пишется вручную (stdlib): поле name в кавычках, список allowed-ips в
    flow-стиле ['...'] — как у warpscout writeYAML."""
    p = proxy
    peer = p["peers"][0]
    lines = [
        "proxies:",
        f"  - name: \"{p['name']}\"",
        f"    type: {p['type']}",
        f"    private-key: {p['private-key']}",
        f"    ip: {p['ip']}",
        "    peers:",
        "      - server: " + (f"\"{peer['server']}\"" if ":" in peer["server"] else str(peer["server"])),
        f"        port: {peer['port']}",
        f"        public-key: {peer['public-key']}",
        f"        allowed-ips: ['{peer['allowed-ips'][0]}']",
        f"        persistent-keepalive: {peer['persistent-keepalive']}",
        f"    mtu: {p['mtu']}",
        f"    udp: {'true' if p['udp'] else 'false'}",
        f"    remote-dns-resolve: {'true' if p['remote-dns-resolve'] else 'false'}",
        f"    dns: ['{p['dns'][0]}', '{p['dns'][1]}']",
        "",
    ]
    return "\n".join(lines)


def _export_warp_mihomo_json(proxies: list) -> str:
    """JSON-массив прокси — файл для external proxy-providers mihomo."""
    return json.dumps(proxies, indent=2, ensure_ascii=False) + "\n"


def _menu_export_warp_configs() -> None:
    """Подменю экспорта: WG-конфиг + mihomo YAML/JSON из СУЩЕСТВУЮЩЕГО
    серверного wg-warp.conf (ключи wgcf-аккаунта сервера)."""
    os.system("clear")
    fields = _parse_wg_config_fields()
    if not fields:
        warn(f"Не удалось прочитать {WG_CONFIG} (нет ключей) — сначала установите WARP.")
        input(f"{BLUE}Нажмите Enter...{NC}")
        return

    proxy = _export_warp_mihomo_proxy(fields)
    wg_conf = _export_warp_wg_conf(fields)
    yaml_frag = _export_warp_mihomo_yaml(proxy)
    json_arr = _export_warp_mihomo_json([proxy])

    WARP_EXPORT_DIR.mkdir(parents=True, exist_ok=True)
    targets = [
        (WARP_EXPORT_DIR / "warp-client-wg.conf", wg_conf),
        (WARP_EXPORT_DIR / "warp-mihomo-proxy.yaml", yaml_frag),
        (WARP_EXPORT_DIR / "warp-mihomo-proxy.json", json_arr),
    ]
    for path, content in targets:
        path.write_text(content)
        path.chmod(0o600)  # внутри private-key!

    colo = _ext_state_load().get("warp_exit_colo")
    exit_note = fields["endpoint"]
    if colo:
        exit_note += f" (нода выхода: {colo})"

    _box_top("ЭКСПОРТ КЛИЕНТСКИХ КОНФИГОВ WARP")
    _box_row()
    _box_row(f"  Источник:           {WG_CONFIG}")
    _box_row(f"  Endpoint:           {CYAN}{exit_note}{NC}")
    _box_row()
    _box_sep()
    for path, _content in targets:
        _box_row(f"  {GREEN}✓{NC} {path}  ({path.stat().st_size} байт)")
    _box_row()
    _box_row("  warp-client-wg.conf   → импорт в WireGuard/Amnezia/Nekoray")
    _box_row("  warp-mihomo-proxy.yaml→ блок proxies: в ваш mihomo-конфиг")
    _box_row("  warp-mihomo-proxy.json→ файл external proxy-providers")
    _box_row()
    _box_row(f"  {YELLOW}⚠ Конфиги используют wgcf-аккаунт СЕРВЕРА (те же ключи).{NC}")
    _box_row(f"  {YELLOW}  Для отдельного клиентского аккаунта — wgcf register.{NC}")
    _box_row(f"  {YELLOW}⚠ Файлы с private-key — права 600, не выкладывать.{NC}")
    _box_row()
    _box_bottom()

    if input(f"{BLUE}Показать mihomo-фрагмент на экране? [y/N]:{NC} ").strip().lower() == "y":
        print()
        print(yaml_frag)
        print(f"  {CYAN}↑ вставьте в proxies: вашего конфига mihomo (рядом с другими"
              f" нодами) и добавьте имя \"{proxy['name']}\" в группу/правила."
              f" Для proxy-providers используйте warp-mihomo-proxy.json.{NC}")
        print()
    input(f"{BLUE}Нажмите Enter...{NC}")


# =============================================================================
#  ДВИЖОК ЗДОРОВЬЯ ЭНДПОИНТОВ (warp_endpoint_health) — меню 9-12 Endpoint
#  Manager и 15 меню WARP: экран здоровья, тест-драйв, диагностика-развилка,
#  глубокий скан → отчёт, настройки, монитор/журнал. Ленивые импорты — канон
#  репо (движок лениво резолвит warp-хелперы → прямой import = цикл).
# =============================================================================
def _health_engine():
    """Ленивый импорт движка здоровья (см. шапку блока)."""
    from chimera.modules import warp_endpoint_health as engine
    return engine


def _health_cron_installed() -> bool:
    """Стоит ли cron монитора движка (для бейджа в меню WARP → 15).
    Никогда не бросает — неизвестность = «выкл»."""
    try:
        return bool(_health_engine().CRON_FILE.exists())
    except Exception:  # noqa: BLE001
        return False


def _health_screen_now() -> None:
    """Экран здоровья (п. 9 Endpoint Manager / п. 15 меню WARP): свежий
    L0-замер прода (CLI check — сервис/конфиг-vs-runtime/возраст handshake/
    RX-TX/trace) + персистентная сводка движка (лучший из отчёта, хвост
    журнала). Никаких смен — только чтение."""
    engine = _health_engine()
    engine.main(["check"])
    print("\n".join(engine.render_status()))


_HEALTH_VERDICT_RU = {
    # verdict движка → (короткий русский ярлык, цвет) для таблицы отчёта
    # (багрепорт 16.12.2026 «некрасиво»: сырые working/dead без цвета).
    "working":    ("рабочий", GREEN),
    "dead":       ("мёртв", RED),
    "torn_down":  ("рвётся", YELLOW),
    "unverified": ("не пров.", DIM),
}

_HEALTH_BEST_BY_RU = {
    # политика best_by → по-русски (строка «Лучший рабочий»)
    "score": "по score",
    "loss": "по потерям",
    "rtt": "по RTT",
}


def _fmt_health_num(v, suffix: str = "") -> str:
    """Число без хвостовых нулей: 84.0 → '84', 84.25 → '84.2', None → '-'.
    Один формат для таблицы и строки «Лучший рабочий» (багрепорт 16.12.2026:
    в таблице было 84, в строке — 84.2)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return "-"
    s = f"{float(v):.1f}".rstrip("0").rstrip(".")
    return (s or "0") + suffix


def _ep_compact(ep: str, cap: int) -> str:
    """Endpoint под ширину колонки: длинные IPv6 сжимаются посередине —
    голова (subnet-префикс 2606:4700:…) + … + хвост с портом. IPv4 (18
    симв.) влезает всегда: адаптивный рендер _render_health_report_rows
    при нехватке места жертвует колонками НОДА/КОГДА, а не адресом."""
    if len(ep) <= cap:
        return ep
    keep = max(6, cap - 1)          # живых символов остаётся
    head = keep * 2 // 3
    tail = keep - head
    return f"{ep[:head]}…{ep[-tail:]}"


def _render_health_report_rows(report: list, page: int = 0,
                               per_page: int = 20) -> int:
    """Таблица отчёта движка — ВНУТРИ рамки, через _box_row (единый правый
    ║ — паттерн репо; багрепорт 16.12.2026 «некрасиво»: раньше печаталась
    голым print без рамки, IPv6-строки раздували таблицу до ~106 колонок
    и терминал переносил строки — столбцы разъезжались; список обрезался
    «… и ещё N (state-файл движка)» — developer-speak в UI).

    Исправления: пагинация «+/-» (весь отчёт доступен, экран компактный);
    адаптивные колонки — при нехватке ширины сначала уходит КОГДА, затем
    НОДА, адрес сжимается _ep_compact только в самом крайнем случае;
    вердикты по-русски в цвете (рабочий/мёртв/рвётся/не пров.);
    числовые колонки прижаты вправо, score единым форматом; год в
    «КОГДА» показывается только для прошлогодних записей; текущий
    runtime-эндпоинт подсвечен цианетом (жалоба «не вижу, какой Endpoint
    вообще активен»). Возвращает число страниц."""
    if not report:
        _box_row("  отчёт пуст — запустите глубокий скан (1) или тест-драйв")
        return 1

    per_page = max(1, per_page)
    total_pages = max(1, -(-len(report) // per_page))
    page = max(0, min(page, total_pages - 1))
    rows = report[page * per_page:(page + 1) * per_page]

    current_ep = _get_warp_endpoint_full() or ""

    def _when(r) -> str:
        ts = r.get("ts") or 0
        try:
            t = time.localtime(ts)
            now = time.localtime()
            fmt = "%d.%m %H:%M" if t.tm_year == now.tm_year \
                else "%d.%m.%y %H:%M"
            return time.strftime(fmt, t)
        except Exception:  # noqa: BLE001 — битый ts не роняет экран
            return "-"

    plain = []
    for r in rows:
        ep = str(r.get("endpoint", "?"))
        verdict = str(r.get("verdict") or "?")
        label, colour = _HEALTH_VERDICT_RU.get(verdict, (verdict, ""))
        plain.append({
            "ep": ep,
            "cur": ep == current_ep,
            "vd": label,
            "vd_col": colour,
            "sc": _fmt_health_num(r.get("score")),
            "ls": _fmt_health_num(r.get("loss_pct"), "%"),
            "rt": _fmt_health_num(r.get("rtt_ms"), "мс"),
            "co": str(r.get("colo") or "-"),
            "wh": _when(r),
        })

    box_w = _get_box_width()
    w_vd = max(7, max(len(p["vd"]) for p in plain))     # «ВЕРДИКТ»
    w_sc = max(5, max(len(p["sc"]) for p in plain))    # «SCORE»
    w_ls = max(6, max(len(p["ls"]) for p in plain))    # «ПОТЕРИ»
    w_rt = max(3, max(len(p["rt"]) for p in plain))    # «RTT»
    w_co = max(4, max(len(p["co"]) for p in plain))    # «НОДА»
    w_wh = max(5, max(len(p["wh"]) for p in plain))    # «КОГДА»

    def _ep_cap(show_colo: bool, show_when: bool) -> int:
        cols = [w_vd, w_sc, w_ls, w_rt]
        if show_colo:
            cols.append(w_co)
        if show_when:
            cols.append(w_wh)
        return box_w - 2 - sum(cols) - 2 * len(cols)

    show_colo, show_when = True, True
    ep_cap = _ep_cap(show_colo, show_when)
    if ep_cap < 19:                 # IPv4-адрес обязан влезать целиком:
        show_when = False           # первым жертвуем колонкой времени
        ep_cap = _ep_cap(show_colo, show_when)
    if ep_cap < 19:
        show_colo = False           # затем — нодой; адрес сжимаем в крайнем
        ep_cap = _ep_cap(show_colo, show_when)
    ep_cap = max(12, ep_cap)

    ep_w = max(8, max(len(_ep_compact(p["ep"], ep_cap)) for p in plain))

    hdr = ["ENDPOINT".ljust(ep_w), "ВЕРДИКТ".ljust(w_vd),
           "SCORE".rjust(w_sc), "ПОТЕРИ".rjust(w_ls), "RTT".rjust(w_rt)]
    if show_colo:
        hdr.append("НОДА".ljust(w_co))
    if show_when:
        hdr.append("КОГДА".ljust(w_wh))
    hdr_line = "  " + "  ".join(hdr)
    _box_row(f"{DIM}{hdr_line}{NC}")
    # разделитель — ровно по ширине таблицы (все ячейки шапки дополнены)
    _box_row(f"{DIM}{'─' * len(hdr_line)}{NC}")
    for p in plain:
        ep = _ep_compact(p["ep"], ep_cap)
        ep_cell = (f"{CYAN}{ep}{NC}" + " " * (ep_w - len(ep))) \
            if p["cur"] else ep.ljust(ep_w)
        vd_cell = (f"{p['vd_col']}{p['vd']}{NC}"
                   + " " * (w_vd - len(p["vd"]))) \
            if p["vd_col"] else p["vd"].ljust(w_vd)
        line = (f"  {ep_cell}  {vd_cell}  {p['sc'].rjust(w_sc)}"
                f"  {p['ls'].rjust(w_ls)}  {p['rt'].rjust(w_rt)}")
        if show_colo:
            line += f"  {p['co'].ljust(w_co)}"
        if show_when:
            line += f"  {p['wh']}"
        _box_row(line)
    if total_pages > 1:
        _box_row(f"  {DIM}страница {page + 1}/{total_pages} · "
                 f"«+» дальше · «-» назад{NC}")
    return total_pages


def _menu_health_report_and_settings() -> None:
    """Подменю «Отчёт и настройки движка» (п. 12 Endpoint Manager): отчёт
    (дедуп/keep, пагинация «+/-» — багрепорт 16.12.2026 «некрасиво»: обрезка
    «… и ещё N (state-файл движка)») + глубокий скан (TCP-разведка → топ-N
    подсетей → полный L2+L3 — отчёт-таблица ENDPOINT/TCP/HS/LOSS/ТРАССА/
    НОДА/ВЫХОД/Мбит-с/ВЕРДИКТ), лучший из отчёта (best_by из настроек),
    текущий runtime-эндпоинт явной строкой (жалоба «не вижу, какой Endpoint
    вообще активен»), настройки движка."""
    engine = _health_engine()
    page = 0
    while True:
        os.system("clear")
        state = engine.state_load()
        settings = engine.settings_load(state)
        report = state.get("report") or []
        current_ep = _get_warp_endpoint_full()
        best = engine.best_from_report(exclude=current_ep, state=state)

        _box_top("ОТЧЁТ И НАСТРОЙКИ ДВИЖКА ЗДОРОВЬЯ")
        _box_row()
        _box_row(f"  Отчёт: {len(report)} эндпоинтов · по одному на адрес · "
                 f"хранение {settings.get('keep_days')} дн. "
                 f"(ёмкость {settings.get('keep_endpoints')})")
        if current_ep:
            _box_row(f"  Текущий Endpoint: {CYAN}{current_ep}{NC}")
        else:
            _box_row(f"  Текущий Endpoint: {YELLOW}не задан{NC}")
        _box_row()
        total_pages = _render_health_report_rows(report, page=page)
        page = min(page, total_pages - 1)   # отчёт мог укорачиваться
        _box_row()
        if best:
            _box_row(f"  Лучший рабочий: {GREEN}{best.get('endpoint')}{NC}")
            bits = [f"score {_fmt_health_num(best.get('score'))}"]
            if isinstance(best.get("loss_pct"), (int, float)):
                bits.append(f"потери {best['loss_pct']:.0f}%")
            if isinstance(best.get("rtt_ms"), (int, float)):
                bits.append(f"RTT {_fmt_health_num(best['rtt_ms'], 'мс')}")
            if best.get("colo"):
                bits.append(f"нода {best['colo']}")
            bits.append("политика "
                        + _HEALTH_BEST_BY_RU.get(
                            str(settings.get("best_by")),
                            str(settings.get("best_by") or "score")))
            _box_row(f"    {DIM}{' · '.join(bits)}{NC}")
        else:
            _box_row(f"  Лучший рабочий: {YELLOW}— нет кандидатов{NC} "
                     "(запустите глубокий скан)")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  Глубокий скан (TCP-разведка → топ-N подсетей"
                 f" → полный L2+L3)")
        _box_row(f"  {GREEN}2{NC}  Применить лучшего из отчёта")
        _box_row(f"  {GREEN}3{NC}  Настройки движка (порты/времена/ретраи/"
                 f"пороги/веса/фильтры)")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "q", "Q", ""):
            return
        if ch in ("+", "="):               # листание отчёта вперёд
            if page + 1 < total_pages:
                page += 1
            continue
        if ch in ("-", "_"):               # листание отчёта назад
            if page > 0:
                page -= 1
            continue

        if ch == "1":
            # Глубокий скан: свои порты + early-stop после N успехов (идея
            # soroushse7o/warp-endpoint-scanner — не сканировать всё, когда
            # топ набран) → топ-N подсетей на полный L2+L3 (wg-probe) →
            # отчёт-таблица (персистентность — лучшие идут в отчёт движка).
            try:
                ports_raw = input(f"  Порты TCP-разведки через запятую "
                                  f"[{','.join(str(p) for p in settings.get('ports', []))}]: ").strip()
                ports = [int(p) for p in ports_raw.replace(" ", "").split(",") if p.isdigit()] \
                    if ports_raw else None
                top_raw = input("  Топ-N подсетей на полный L2+L3 [10]: ").strip()
                top_n = int(top_raw) if top_raw.isdigit() and int(top_raw) > 0 else 10
                es_raw = input("  Early-stop после N успехов TCP [60, 0 — выкл]: ").strip()
                early = int(es_raw) if es_raw.isdigit() else 60
                speed = settings.get("speed_enabled", False)
                engine.deep_scan(ports=ports, early_stop_after=early or None,
                                 top_n=top_n, with_speed=speed)
            except KeyboardInterrupt:
                warn("Глубокий скан прерван — wg-probe снесён контекст-менеджером.")
            except Exception as e:  # noqa: BLE001 — TUI не падает трейсбеком
                warn(f"Глубокий скан не удался: {type(e).__name__}: {e}")
            page = 0
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "2":
            state = engine.state_load()
            best = engine.best_from_report(exclude=_get_warp_endpoint_full(),
                                           state=state)
            if not best or not best.get("endpoint"):
                warn("Рабочих кандидатов в отчёте нет — запустите глубокий скан (1).")
            else:
                ep = best["endpoint"]
                if input(f"{YELLOW}Применить {ep} (лучший из отчёта)? [y/N]:{NC} ") \
                        .strip().lower() == "y":
                    _change_warp_endpoint(ep, rtt_ms=best.get("rtt_ms"))
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "3":
            _menu_health_settings()

        else:
            warn("Неверный выбор.")
            time.sleep(1)


def _menu_health_settings() -> None:
    """Настройки движка здоровья (спец. warp-health — «всё из TUI»): порты
    TCP-разведки, времена/ретраи handshake и ICMP, trace, скорость (L4),
    TG 5 ДЦ, пороги потерь/RTT, веса скоринга, политика best_by, фильтры
    colo/стран, ёмкость отчёта, параметры монитора. Правки — через
    engine.settings_update (белый список ключей, мусор игнорируется)."""
    engine = _health_engine()
    while True:
        os.system("clear")
        s = engine.settings_load()
        ports_s = ",".join(str(p) for p in s.get("ports", []))
        on_off = lambda v: f"{GREEN}вкл{NC}" if v else f"{DIM}выкл{NC}"  # noqa: E731

        _box_top("НАСТРОЙКИ ДВИЖКА ЗДОРОВЬЯ (L0-L4)")
        _box_row()
        _box_row(f"  1  Порты TCP-разведки:        {CYAN}{ports_s}{NC}")
        _box_row(f"  2  Таймаут TCP-зонда:          {s.get('tcp_timeout_sec')} с")
        _box_row(f"  3  Окно handshake:             {s.get('handshake_window_sec')} с "
                 f"(≥2×REKEY)")
        _box_row(f"  4  Ретраи handshake:           {s.get('handshake_retries')} "
                 f"(пауза {s.get('handshake_retry_pause_sec')} с)")
        _box_row(f"  5  ICMP (L3):                  {s.get('icmp_count')} пакетов × "
                 f"{s.get('icmp_timeout_sec')} с")
        _box_row(f"  6  Trace:                      {on_off(s.get('trace_enabled'))} · "
                 f"{s.get('trace_timeout_sec')} с × {s.get('trace_retries')}")
        _box_row(f"  7  Скорость (L4):              {on_off(s.get('speed_enabled'))} · "
                 f"{s.get('speed_timeout_sec')} с")
        _box_row(f"  8  TG 5 ДЦ в тест-драйве:      {on_off(s.get('tg_enabled'))}")
        _box_row(f"  9  Пороги:                     потери OK "
                 f"{s.get('loss_ok_pct')}% · RTT-warn {s.get('rtt_warn_ms')} мс")
        w = s.get("weights") or {}
        _box_row(f"  10 Веса скоринга:              hs {w.get('handshake')} · "
                 f"data {w.get('data')} · tcp {w.get('tcp')} · speed {w.get('speed')}")
        _box_row(f"  11 Политика лучшего:           {CYAN}{s.get('best_by')}{NC} "
                 f"(score|loss|rtt) · ЧС нод "
                 f"[{', '.join(s.get('colo_blacklist') or []) or '—'}] · страны "
                 f"[{', '.join(s.get('country_whitelist') or []) or 'любая'}]")
        _box_row(f"  12 Отчёт:                      keep {s.get('keep_endpoints')} "
                 f"эндпоинтов · {s.get('keep_days')} дн.")
        _box_row(f"  13 Монитор:                    каждые {s.get('monitor_interval_min')} мин · "
                 f"авто-смена {on_off(s.get('monitor_auto_switch'))} · cooldown "
                 f"{s.get('monitor_switch_cooldown_min')} мин")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "q", "Q", ""):
            return

        updates: dict = {}
        try:
            if ch == "1":
                raw = input(f"  Порты через запятую [{ports_s}]: ").strip()
                ports = [int(p) for p in raw.replace(" ", "").split(",") if p.isdigit()]
                if ports:
                    updates["ports"] = ports
            elif ch == "2":
                raw = input(f"  Таймаут TCP, с [{s.get('tcp_timeout_sec')}]: ").strip()
                if raw.replace(".", "", 1).isdigit():
                    updates["tcp_timeout_sec"] = float(raw)
            elif ch == "3":
                raw = input(f"  Окно handshake, с (≥12 — 2×REKEY) "
                            f"[{s.get('handshake_window_sec')}]: ").strip()
                if raw.replace(".", "", 1).isdigit():
                    updates["handshake_window_sec"] = max(12.0, float(raw))
            elif ch == "4":
                raw = input(f"  Ретраи [{s.get('handshake_retries')}]: ").strip()
                if raw.isdigit():
                    updates["handshake_retries"] = int(raw)
                raw = input(f"  Пауза между ретраями, с "
                            f"[{s.get('handshake_retry_pause_sec')}]: ").strip()
                if raw.replace(".", "", 1).isdigit():
                    updates["handshake_retry_pause_sec"] = float(raw)
            elif ch == "5":
                raw = input(f"  Пакетов ICMP [{s.get('icmp_count')}]: ").strip()
                if raw.isdigit():
                    updates["icmp_count"] = int(raw)
                raw = input(f"  Таймаут ICMP, с [{s.get('icmp_timeout_sec')}]: ").strip()
                if raw.replace(".", "", 1).isdigit():
                    updates["icmp_timeout_sec"] = float(raw)
            elif ch == "6":
                raw = input(f"  Trace вкл? [y/N]: ").strip().lower()
                updates["trace_enabled"] = raw == "y"
                raw = input(f"  Таймаут trace, с [{s.get('trace_timeout_sec')}]: ").strip()
                if raw.replace(".", "", 1).isdigit():
                    updates["trace_timeout_sec"] = float(raw)
            elif ch == "7":
                raw = input(f"  Скорость (L4) вкл? [y/N]: ").strip().lower()
                updates["speed_enabled"] = raw == "y"
                raw = input(f"  Таймаут скорости, с [{s.get('speed_timeout_sec')}]: ").strip()
                if raw.replace(".", "", 1).isdigit():
                    updates["speed_timeout_sec"] = float(raw)
            elif ch == "8":
                raw = input("  Проба TG 5 ДЦ в тест-драйве вкл? [y/N]: ").strip().lower()
                updates["tg_enabled"] = raw == "y"
            elif ch == "9":
                raw = input(f"  Потери OK, % [{s.get('loss_ok_pct')}]: ").strip()
                if raw.replace(".", "", 1).isdigit():
                    updates["loss_ok_pct"] = float(raw)
                raw = input(f"  RTT-warn, мс [{s.get('rtt_warn_ms')}]: ").strip()
                if raw.replace(".", "", 1).isdigit():
                    updates["rtt_warn_ms"] = float(raw)
            elif ch == "10":
                raw = input(f"  Веса hs,data,tcp,speed [{w.get('handshake')},"
                            f"{w.get('data')},{w.get('tcp')},{w.get('speed')}]: ").strip()
                nums = [p for p in raw.replace(" ", "").split(",") if p.isdigit()]
                if len(nums) == 4:
                    updates["weights"] = {"handshake": int(nums[0]),
                                          "data": int(nums[1]),
                                          "tcp": int(nums[2]),
                                          "speed": int(nums[3])}
                elif raw:
                    warn("Ожидаются 4 числа через запятую — пропущено.")
            elif ch == "11":
                raw = input(f"  Политика best_by (score|loss|rtt) "
                            f"[{s.get('best_by')}]: ").strip().lower()
                if raw in ("score", "loss", "rtt"):
                    updates["best_by"] = raw
                raw = input(f"  ЧС нод (IATA через запятую, пусто — очистить) "
                            f"[{','.join(s.get('colo_blacklist') or [])}]: ").strip().upper()
                updates["colo_blacklist"] = [p.strip() for p in raw.split(",") if p.strip()]
                raw = input(f"  Белый список стран (пусто — любая): ").strip().upper()
                updates["country_whitelist"] = [p.strip() for p in raw.split(",") if p.strip()]
            elif ch == "12":
                raw = input(f"  Держать эндпоинтов в отчёте "
                            f"[{s.get('keep_endpoints')}]: ").strip()
                if raw.isdigit():
                    updates["keep_endpoints"] = int(raw)
                raw = input(f"  Дней хранения [{s.get('keep_days')}]: ").strip()
                if raw.isdigit():
                    updates["keep_days"] = int(raw)
            elif ch == "13":
                raw = input(f"  Интервал монитора, мин "
                            f"[{s.get('monitor_interval_min')}]: ").strip()
                if raw.isdigit():
                    updates["monitor_interval_min"] = int(raw)
                raw = input(f"  Авто-смена на лучшего из отчёта? "
                            f"[{'y' if s.get('monitor_auto_switch') else 'n'}]: ").strip().lower()
                updates["monitor_auto_switch"] = raw in ("y", "д", "yes")
                raw = input(f"  Cooldown авто-смены, мин "
                            f"[{s.get('monitor_switch_cooldown_min')}]: ").strip()
                if raw.isdigit():
                    updates["monitor_switch_cooldown_min"] = int(raw)
            else:
                warn("Неверный выбор.")
                time.sleep(1)
                continue
        except KeyboardInterrupt:
            print()
            continue

        if updates:
            engine.settings_update(updates)
            success(f"Настройки движка применены: {', '.join(sorted(updates))}.")
            time.sleep(0.8)


def _menu_health_engine() -> None:
    """Подменю «Движок здоровья» (п. 15 меню WARP): фоновый монитор (cron),
    журнал (100 записей), экран здоровья. Тест-драйв/диагностика/отчёт —
    Endpoint Manager → 10/11/12."""
    engine = _health_engine()
    while True:
        os.system("clear")
        state = engine.state_load()
        settings = engine.settings_load(state)
        journal = state.get("journal") or []
        cron_on = False
        try:
            cron_on = engine.CRON_FILE.exists()
        except Exception:  # noqa: BLE001
            pass
        cron_str = (f"{GREEN}установлен{NC} (каждые 5 мин, L0; деградация → "
                    f"журнал)" if cron_on else f"{DIM}не установлен{NC}")

        _box_top("ДВИЖОК ЗДОРОВЬЯ WARP-ЭНДПОИНТОВ — МОНИТОР/ЖУРНАЛ")
        _box_row()
        _box_row(f"  Монитор:   {cron_str}")
        _box_row(f"  Авто-смена: {'вкл' if settings.get('monitor_auto_switch') else 'выкл'}"
                 f" (cooldown {settings.get('monitor_switch_cooldown_min')} мин, "
                 f"только вне FULL)")
        _box_row(f"  Журнал:    {len(journal)}/100 записей · отчёт: "
                 f"{len(state.get('report') or [])} эндпоинтов")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  Экран здоровья сейчас (L0 + лучший из отчёта"
                 f" + журнал)")
        _box_row(f"  {GREEN}2{NC}  Журнал полностью (последние 30)")
        _box_row(f"  {GREEN}3{NC}  Установить монитор (cron "
                 f"{engine.CRON_FILE})")
        _box_row(f"  {GREEN}4{NC}  Удалить монитор")
        _box_row(f"  {GREEN}5{NC}  Один цикл монитора сейчас (без cron)")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            return
        if ch in ("0", "q", "Q", ""):
            return

        if ch == "1":
            _health_screen_now()
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "2":
            journal = (engine.state_load().get("journal") or [])[-30:]
            if not journal:
                info("Журнал пуст — события смен/монитора появятся после "
                     "первой смены Endpoint или цикла монитора.")
            else:
                print(f"\n  {CYAN}Журнал движка (последние {len(journal)}):{NC}")
                for rec in reversed(journal):
                    when = time.strftime("%Y-%m-%d %H:%M",
                                         time.localtime(rec.get("ts", 0)))
                    print(f"  [{when}] [{rec.get('kind', '?')}] "
                          f"{rec.get('msg', '')}")
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "3":
            if engine.install_cron():
                success("Монитор установлен: L0 каждые 5 мин, деградация → "
                        "журнал, авто-смена — по правилам анти-флапа.")
            else:
                warn("Не удалось установить cron монитора (см. сообщение выше).")
        elif ch == "4":
            if engine.uninstall_cron():
                success("Монитор удалён.")
            else:
                warn("Не удалось удалить cron монитора (см. сообщение выше).")
        elif ch == "5":
            rc = engine.monitor_once()
            info(f"Цикл монитора завершён (rc={rc}; 0 — ок, живой туннель "
                 "молчит, деградация — в журнале).")
            input(f"{BLUE}Нажмите Enter...{NC}")
        else:
            warn("Неверный выбор.")
            time.sleep(1)


def _menu_endpoint_manager() -> None:
    """Подменю 'Изменить Endpoint WARP' (п.15 ТЗ): текущий Endpoint, кэш,
    история, ручной ввод, fallback, интеллектуальный подбор."""
    while True:
        os.system("clear")
        _ensure_wg_dns_bootfix()  # идемпотентно: лечение DNS-гонки на буте
        current = _get_warp_endpoint_full() or "не задан"
        cache = _endpoint_cache_load()
        scanned_at = cache.get("scanned_at")
        scanned_str = (
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(scanned_at))
            if scanned_at else "никогда"
        )
        cache_status = f"{GREEN}актуален{NC}" if cache.get("valid") else f"{YELLOW}неактуален{NC}"

        _box_top("УПРАВЛЕНИЕ ENDPOINT WARP")
        _box_row()
        _box_row("  'Endpoint' ≠ регион: Cloudflare использует Anycast — один")
        _box_row("  физический узел может обслуживать разные географии.")
        _box_row()
        _box_row(f"  Текущий Endpoint:  {CYAN}{current}{NC}")
        # Инцидент 16.12.2026: пользователь не видел, какой Endpoint
        # АКТИВЕН — конфиг-строка могла быть «не задан» (домен в конфиге
        # не читался старой регуляркой), а runtime-состояние пира вообще
        # не показывалось. Теперь рядом — живой runtime-endpoint (wg show)
        # и свежесть handshake: «какой активен» видно с первого взгляда.
        rt = _wg_runtime_endpoint()
        if rt:
            _box_row(f"  Runtime-Endpoint:  {rt}")
            hs = _wg_latest_handshake()
            if hs > 0:
                age_min = (time.time() - hs) / 60
                if age_min * 60 <= WG_HANDSHAKE_FRESH_SEC:
                    _box_row(f"  Handshake:         {age_min:.1f} мин назад "
                             f"({GREEN}живой{NC})")
                else:
                    _box_row(f"  Handshake:         {age_min:.1f} мин назад "
                             f"({RED}ПРОСРОЧЕН{NC})")
            else:
                _box_row(f"  Handshake:         {RED}не было — туннель мёртв{NC}")
        else:
            _box_row(f"  Runtime-Endpoint:  {RED}не установлен{NC} — туннель мёртв")
            _box_row(f"  Лечение:           systemctl restart {_warp_service_name()}"
                     f" (endpoint вернётся из конфига)")
        _box_row(f"  Кэш сканирования:  {len(cache.get('endpoints', []))} узлов, {cache_status} "
                  f"(проверен: {scanned_str})")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  Подобрать лучший Endpoint (авто-сравнение с текущим)")
        _box_row(f"  {GREEN}2{NC}  Сканировать заново и выбрать из полного списка (v4+IPv6)")
        _box_row(f"  {GREEN}3{NC}  Выбрать из кэша последнего сканирования")
        _box_row(f"  {GREEN}4{NC}  Выбрать из истории")
        _box_row(f"  {GREEN}5{NC}  Ввести Endpoint вручную (ip:port)")
        _box_row(f"  {GREEN}6{NC}  Использовать fallback-список")
        _box_row(f"  {GREEN}7{NC}  Чёрный список нод выхода (colo)"
                 f"  {YELLOW}[{', '.join(_colo_blacklist()) or 'выключен'}]{NC}")
        _box_row(f"  {GREEN}8{NC}  Таблица подсетей (нода выхода + Telegram"
                 f"  на каждый /24)")
        _box_row(f"  {GREEN}9{NC}  Экран здоровья (L0: runtime-endpoint,"
                 f"  handshake, RX/TX, журнал)")
        _box_row(f"  {GREEN}10{NC}  Тест-драйв кандидата (handshake+потери+нода,"
                 f"  прод не трогается)")
        _box_row(f"  {GREEN}11{NC}  Диагностика «ничего не работает»"
                 f"  (5 веток вместо варнинга)")
        _box_row(f"  {GREEN}12{NC}  Отчёт и настройки движка (глубокий скан,"
                 f"  лучший из отчёта)")
        _box_row(f"  {GREEN}13{NC}  PersistentKeepalive (сек)"
                 f"  {YELLOW}[{persistent_keepalive() or 'выкл'}]"
                 f"{NC} — stateful-фаерволы/NAT64")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            return

        if ch in ("0", "q", "Q", ""):
            return

        elif ch == "13":
            try:
                raw = input(f"  PersistentKeepalive, сек (0 = выключить,"
                            f" Enter = {persistent_keepalive()}): ").strip()
                new_val = int(raw) if raw else persistent_keepalive()
            except (ValueError, KeyboardInterrupt):
                continue
            if not (0 <= new_val <= 65535):
                warn("Ожидается целое 0..65535 (0 = выкл).")
                time.sleep(0.5)
                continue
            _state_set("WARP_KEEPALIVE", new_val)
            _warp_state_save_autonomously()
            if WG_CONFIG.exists():
                try:
                    WG_CONFIG.write_text(_ensure_persistent_keepalive(
                        WG_CONFIG.read_text(), new_val))
                    WG_CONFIG.chmod(0o600)
                    # живая смена peer-настройки без рестарта туннеля;
                    # транспорт-aware (баг-репорт 27.12.2026) — см. _wg_quick_bin
                    _run(["bash", "-c",
                          f"{_wg_bin()} syncconf {WG_INTERFACE} "
                          f"<({_wg_quick_bin()} strip '{WG_CONFIG}')"],
                         capture=True, quiet=True, check=False)
                except OSError as e:
                    warn(f"Конфиг не переписан: {e}")
            if new_val:
                success(f"PersistentKeepalive = {new_val} с — применён "
                        "без рестарта (wg syncconf).")
            else:
                success("PersistentKeepalive выключен.")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "1":
            candidates = cache.get("endpoints", []) if cache.get("valid") else []
            if not candidates:
                info("Актуального кэша нет — выполняется сканирование...")
                ensure_pools_ready()
                candidates = _scan_warp_endpoints()
                _endpoint_cache_save(candidates, valid=bool(candidates))
            best, reason = _pick_best_endpoint(candidates)
            info(reason)
            if best:
                if input(f"{YELLOW}Переключиться на {best}? [y/N]:{NC} ").strip().lower() == "y":
                    best_rtt = next((c.get("rtt_ms") for c in candidates
                                     if c.get("endpoint") == best), None)
                    _change_warp_endpoint(best, rtt_ms=best_rtt)
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "2":
            # Багрепорт 16.12.2026: полный список кандидатов вместо топ-5 —
            # пользователь сам выбирает из ВСЕГО, что ответило (страницы по
            # 15 в _show_endpoint_pick_list, v6-кандидаты — со скобочным
            # адресом). Топ/срез логики скана не трогаем (п.1/таблица
            # подсетей зависят от дефолтного top=5).
            ensure_pools_ready()
            try:
                candidates = _scan_warp_endpoints(top=None)
            except KeyboardInterrupt:
                candidates = []
            if not _endpoint_cache_save(candidates, valid=bool(candidates)):
                input(f"{BLUE}Нажмите Enter, чтобы продолжить...{NC}")
            # Мерж движковых вердиктов (багрепорт 16.12.2026): TCP-находки ⊕
            # working из отчёта движка (<24 ч) ⊕ текущий runtime-эндпоинт —
            # на хостингах, где CF не отвечает по TCP, без мержа список был
            # бы пуст. В кэш пишутся ТОЛЬКО TCP-находки (чистота данных скана).
            candidates = _merge_engine_verified_rows(candidates)
            # Подсказка UDP-only: v6-пулы CF не отвечают по TCP вообще —
            # пустой v6 в находках НЕ значит, что v6-эндпоинтов нет.
            try:
                had_v6 = _server_has_ipv6() and bool(list(get_scan_ranges_v6()))
            except Exception:  # noqa: BLE001 — подсказка не гейт
                had_v6 = False
            if had_v6 and not any("[" in str(c.get("endpoint") or "")
                                  for c in candidates):
                info("IPv6-цели не отвечают по TCP (CF слушает только UDP): "
                     "v6/UDP-only кандидаты верифицируются движком — п.10 "
                     "тест-драйв или п.12 глубокий скан; их вердикты попадают "
                     "в этот список.")
            _show_endpoint_pick_list(candidates, "Результаты сканирования (полный список)")

        elif ch == "3":
            fresh_cache = _endpoint_cache_load()
            if not fresh_cache.get("valid") or not fresh_cache.get("endpoints"):
                warn("Кэш пуст или помечен неактуальным — выберите пересканирование (2) "
                     "или fallback-список (6).")
                input(f"{BLUE}Нажмите Enter...{NC}")
            else:
                # Мерж движковых вердиктов (багрепорт 16.12.2026): кэш хранит
                # только TCP-находки скана, рабочие UDP-only кандидаты и
                # текущий runtime-эндпоинт добавляются при показе.
                fresh_cache["endpoints"] = _merge_engine_verified_rows(
                    fresh_cache["endpoints"])
                _show_endpoint_pick_list(fresh_cache["endpoints"], "Узлы из кэша")

        elif ch == "4":
            history = _endpoint_history_load()
            if not history:
                warn("История пуста.")
                input(f"{BLUE}Нажмите Enter...{NC}")
            else:
                _show_history_pick_list(history)

        elif ch == "5":
            # bug 1.4: ручной ввод больше НЕ проверяется TCP-зондом и не
            # предлагает «применить принудительно» — _change_warp_endpoint
            # сам делает авторитетную handshake-пробу (wg set + ожидание
            # свежего latest-handshake с восстановлением исходного endpoint)
            # и отклоняет только действительно мёртвые кандидаты. Прежний
            # TCP-гейт отбрасывал рабочие UDP-эндпоинты на хостингах,
            # дропающих TCP к портам WARP.
            # Нормализация (багрепорт 16.12.2026): v6 — ТОЛЬКО в скобках
            # '[v6]:порт' (иначе конвейер режет адрес по последнему ':').
            raw = input("  Введите Endpoint в формате ip:port или [ipv6]:port: ").strip()
            endpoint = _normalize_endpoint_str(raw)
            if not endpoint:
                warn("Некорректный формат — ожидается ip:port или [ipv6]:port.")
            else:
                _change_warp_endpoint(endpoint)
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "6":
            _show_endpoint_pick_list(
                [{"endpoint": ep, "rtt_ms": None} for ep in WARP_FALLBACK_ENDPOINTS],
                "Fallback-список (без предварительной проверки)",
            )

        elif ch == "7":
            _menu_colo_blacklist()

        elif ch == "8":
            # warpscout-дашборд: таблица «лучший эндпоинт на подсеть» с
            # пробой ноды выхода (colo/loc) и Telegram через временный
            # интерфейс wg-scout. Ленивый импорт — как у телемта (модуль
            # импортирует warp для _change_warp_endpoint → цикл при top-level).
            from chimera.modules.warp_subnet_table import run_subnet_table_flow
            run_subnet_table_flow()

        elif ch == "9":
            # Экран здоровья движка (спец. warp-health): свежий L0 прод-
            # туннеля + персистентная сводка (runtime≠конфиг, возраст
            # handshake, RX/TX, нода+ЧС, лучший из отчёта, хвост журнала).
            _health_screen_now()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "10":
            # Тест-драйв кандидата ДО применения: полный конвейер L1-L4 через
            # ВРЕМЕННЫЙ wg-probe (таблица 304, приоритет 139) — прод не
            # трогается; dead/torn_down видны ДО смены, working — «применить?».
            # Enter — лучший рабочий из отчёта движка (реальные потери).
            from chimera.modules import warp_endpoint_health as engine
            raw = input("  Кандидат ip:port (Enter — лучший из отчёта): ").strip()
            if not raw:
                best = engine.best_from_report(exclude=_get_warp_endpoint_full())
                raw = (best or {}).get("endpoint") or ""
                if raw:
                    info(f"Лучший из отчёта: {raw}")
                else:
                    warn("В отчёте нет рабочих кандидатов — введите ip:port "
                         "или запустите глубокий скан (12).")
            if raw and ":" in raw:
                try:
                    res = engine.test_drive(raw)
                except Exception as e:  # noqa: BLE001 — TUI не падает трейсбеком
                    warn(f"Тест-драйв не удался: {type(e).__name__}: {e}")
                else:
                    verdict = getattr(getattr(res, "verdict", None), "value", "")
                    if verdict == "working":
                        if input(f"{YELLOW}Применить {raw} (прод переключится)? "
                                  f"[y/N]:{NC}").strip().lower() == "y":
                            _change_warp_endpoint(
                                raw, rtt_ms=getattr(res, "rtt_ms", None))
                    else:
                        info("Кандидат НЕ рабочий — применять не предлагаем: "
                             "смена Endpoint сама гоняет эту же пробу первой "
                             "и отклонит его с точной причиной.")
            elif raw:
                warn("Неверный формат — ожидается ip:port.")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "11":
            # Диагностика «ничего не работает» — развилка из 5 веток
            # (prod_alive/endpoint_dead/keys_dead/wg_udp_blocked/network_down)
            # вместо одинакового варнинга на всех эндпоинтах (живой кейс
            # «везде один и тот же варнинг»).
            from chimera.modules import warp_endpoint_health as engine
            try:
                diag = engine.diagnose()
            except Exception as e:  # noqa: BLE001 — TUI не падает трейсбеком
                warn(f"Диагностика не удалась: {type(e).__name__}: {e}")
            else:
                branch = getattr(getattr(diag, "branch", None), "value", "")
                if branch == "wg_udp_blocked":
                    info("Рецепт wg_udp_blocked: транспорт WARP-over-AmneziaWG "
                         "— меню WARP → 14 (маскировка handshake junk-пакетами).")
                elif branch == "keys_dead":
                    info("Рецепт keys_dead: пул регистраций WARP — меню WARP → 11 "
                         "(сменный аккаунт wgcf).")
                elif branch == "endpoint_dead":
                    info("Рецепт endpoint_dead: глубокий скан — Endpoint Manager "
                         "→ 12 (топ-N подсетей на полный L2+L3).")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "12":
            _menu_health_report_and_settings()

        else:
            warn("Неверный выбор.")
            time.sleep(1)


def do_manage_warp() -> None:
    _warp_state_load_autonomously()

    while True:
        os.system("clear")
        installed = WG_CONFIG.exists()
        active = _warp_service_active()
        mode = _state_get("WARP_MODE", "")
        ssh_ip = _state_get("WARP_SSH_CLIENT_IP", "")

        mode_labels = {
            MODE_FULL: "Весь трафик через WARP",
            MODE_SELECTIVE: "Выборочные ресурсы",
            MODE_RUNET: "Заблокированные РФ ресурсы",
            "": f"{YELLOW}не задан{NC}",
        }
        mode_str = mode_labels.get(mode, mode)
        inst_str = f"{GREEN}установлен{NC}" if installed else f"{RED}не установлен{NC}"
        svc_str  = f"{GREEN}активен{NC}" if active else f"{YELLOW}не активен{NC}"
        # Транспорт (спец. warp-health): тот же wg-warp может идти под
        # маскировкой AmneziaWG — юнит/бинарь/линк зависят от транспорта
        # (_warp_service_name), тумблер п.1 работает с ним же.
        transport_str = (f"{_transport_label()} · юнит {_warp_service_name()}"
                         if installed else "—")

        _box_top("CLOUDFLARE WARP (WireGuard + wgcf) — УПРАВЛЕНИЕ")
        _box_sep()
        _box_row(f"  WARP:      {inst_str}")
        _box_row(f"  Туннель:   {svc_str}")
        _box_row(f"  Транспорт: {transport_str}")
        _box_row(f"  Режим:     {CYAN}{mode_str}{NC}")
        _box_row(f"  SSH IP:    {ssh_ip or f'{YELLOW}не задан{NC}'}  (исключён из WARP)")
        _box_row()
        _box_sep()

        if not installed:
            _box_row(f"  {GREEN}1{NC}  Установить и настроить WARP")
        else:
            action = "Остановить туннель" if active else "Запустить туннель"
            _box_row(f"  {GREEN}1{NC}  {action}")
            _box_row(f"  {GREEN}2{NC}  Сменить режим маршрутизации (на лету)")
            if mode == MODE_SELECTIVE:
                _box_row(f"  {GREEN}3{NC}  Обновить списки IP/доменов")
            _box_row(f"  {GREEN}4{NC}  Статус, диагностика и проверка SSH")
            _box_row(f"  {GREEN}5{NC}  Отключить и удалить WARP")
            _box_row(f"  {GREEN}6{NC}  Изменить Endpoint WARP (узел подключения)")
            _box_row(f"  {GREEN}7{NC}  Курируемые списки доменов (RU/GeoBlock/Google AI)")
            if mode != MODE_SELECTIVE:
                _box_row(f"      {YELLOW}⚠ применяются только в режиме SELECTIVE{NC}")
            _box_row(f"  {GREEN}8{NC}  Экспорт клиентских конфигов WARP (WG / mihomo)")
            _box_row(f"  {GREEN}9{NC}  Пулы сканирования — автообновление из warpscout"
                     f"  {YELLOW}[{'вкл' if scan_pools_auto() else 'выкл'}]{NC}")
            _box_row(f"  {GREEN}10{NC}  Сменить SSH IP (исключение из туннеля FULL)")
            _box_row(f"  {GREEN}11{NC}  Пул регистраций WARP — сменные/параллельные выходы")
            _box_row(f"  {GREEN}12{NC}  Память выходов WARP — отвергнутые IP, лимиты ротаций")
            _box_row(f"  {GREEN}13{NC}  AI-проба — Gemini и Google-регион")
            _box_row(f"  {GREEN}14{NC}  Транспорт WARP-over-AmneziaWG (маскировка"
                     f"  handshake под DPI)")
            _box_row(f"  {GREEN}15{NC}  Движок здоровья эндпоинтов (монитор/журнал)"
                     f"  {YELLOW}[{'cron' if _health_cron_installed() else 'выкл'}]{NC}")
            guard_on = Path("/etc/cron.d/chimera-warp-guard").exists()
            _box_row(f"  {GREEN}16{NC}  Страж туннеля WARP — гигиена при деградации"
                     f"  {YELLOW}[{'вкл' if guard_on else 'выкл'}]{NC}")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            break

        if ch in ("0", "q", "Q", ""):
            break

        elif ch == "1" and not installed:
            _menu_install_wizard()

        elif ch == "1" and installed:
            # Транспорт-aware тумблер: под WARP-over-AmneziaWG прод-юнит —
            # chimera-warp-awg.service (жёсткий wg-quick@wg-warp оставил бы
            # AWG-туннель поднятым при «остановке» и наоборот).
            service = _warp_service_name()
            if active:
                _manage_cron(False)
                _clear_active_routes()
                _run(["systemctl", "stop", service], check=False)
                _state_set("WARP_CONNECTED", False)
                _warp_state_save_autonomously()
                success(f"Туннель WARP остановлен ({service}), маршруты сброшены.")
            else:
                _run(["systemctl", "start", service], check=False)
                time.sleep(2)
                _state_set("WARP_CONNECTED", True)
                cur_mode = _state_get("WARP_MODE", MODE_FULL) or MODE_FULL
                _apply_mode(cur_mode, _state_get("WARP_SSH_CLIENT_IP", ""),
                            _state_get("WARP_CUSTOM_IPS", []), _state_get("WARP_CUSTOM_DOMAINS", []))
                success(f"Туннель WARP запущен ({service}), маршруты восстановлены.")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "2" and installed:
            _menu_switch_mode()

        elif ch == "3" and installed and mode == MODE_SELECTIVE:
            ips, domains = _prompt_selective_lists()
            _state_set("WARP_CUSTOM_IPS", ips)
            _state_set("WARP_CUSTOM_DOMAINS", domains)
            _warp_apply_selective_mode(ips, domains)
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "4" and installed:
            _menu_status_and_diagnostics()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "5" and installed:
            ans = input(f"{YELLOW}Вы уверены, что хотите удалить WARP? [y/N]:{NC} ").strip().lower()
            if ans == "y":
                uninstall_warp()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "6" and installed:
            _menu_endpoint_manager()

        elif ch == "7" and installed:
            do_manage_curated_lists()
            # Если сейчас активен SELECTIVE — сразу переприменяем маршруты,
            # чтобы включение/выключение списка не ждало ближайшего тика
            # 5-минутного cron.
            if _state_get("WARP_MODE", "") == MODE_SELECTIVE and active:
                _warp_apply_selective_mode(
                    _state_get("WARP_CUSTOM_IPS", []),
                    _state_get("WARP_CUSTOM_DOMAINS", []),
                )

        elif ch == "8" and installed:
            _menu_export_warp_configs()

        elif ch == "9" and installed:
            do_manage_scan_pools()

        elif ch == "10" and installed:
            _menu_change_ssh_ip()

        elif ch == "11" and installed:
            # Пул регистраций WARP: реальное действие уже внутри подменю
            # (как у пункта 7) — дополнительно применять нечего. Ленивый
            # импорт — канон против циклических импортов (warp_pool сам
            # подтягивает warp-хелперы, см. шапку модуля).
            from chimera.modules.warp_pool import do_manage_warp_pool
            do_manage_warp_pool()

        elif ch == "12" and installed:
            from chimera.modules.warp_exit_memory import do_manage_exit_memory
            do_manage_exit_memory()

        elif ch == "13" and installed:
            from chimera.modules.ai_probe import do_manage_ai_probe
            do_manage_ai_probe()

        elif ch == "14" and installed:
            # Транспорт WARP-over-AmneziaWG (спец. warp-health): маскировка
            # ТОГО ЖЕ wg-warp junk-пакетами (Jc/Jmin/Jmax+I1-I5 — билдеры
            # DNS/STUN/QUIC/SIP) для сетей, где DPI режет vanilla-WireGuard
            # UDP. Ленивый импорт — канон (warp_awg подтягивает warp-хелперы).
            from chimera.modules.warp_awg import do_manage_warp_awg
            do_manage_warp_awg()

        elif ch == "15" and installed:
            _menu_health_engine()

        elif ch == "16" and installed:
            # Ленивый импорт по паттерну v6_adaptive/geo_guard: меню WARP не
            # должно тянуть стража при каждом рендере.
            from chimera.modules.warp_guard import do_warp_guard_menu
            do_warp_guard_menu()

        else:
            warn("Неверный выбор.")
            time.sleep(1)


# =============================================================================
#  ТОЧКА ВХОДА ДЛЯ CRON (--sync)
# =============================================================================
if __name__ == "__main__":
    if "--sync" in sys.argv:
        _standalone_sync()
    elif "--auto-rollback" in sys.argv:
        # Точка входа для transient systemd-юнита, поставленного
        # _schedule_rollback_watchdog(). Отдельный процесс, как и --sync —
        # сначала обязательно подгружаем WARP_* состояние из state.json
        # (в свежем процессе core.WARP_ACTIVE_ROUTES ещё не существует).
        _warp_state_load_autonomously()
        _rollback_full_mode()
