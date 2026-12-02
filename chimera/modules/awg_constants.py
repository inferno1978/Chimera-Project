"""
chimera/modules/awg_constants.py
───────────────────────────────────────────────────────────────────────────────
Константы и пути для AmneziaWG standalone-режима (протокол 2.0 и 3.1).

Это АВТОНОМНЫЙ модуль — он не переиспользует globals AWG_* из _core.py
(те относятся к chain Mode B transport). Все standalone-константы имеют
префикс AWGS_* (AWG Standalone), чтобы избежать любых коллизий.

Структура путей (совместима с upstream amneziawg-installer):
  /etc/amnezia/amneziawg/awg0.conf         — серверный конфиг
  /root/awg/                                — рабочая директория
  /root/awg/keys/                           — клиентские ключи и конфиги
  /root/awg/awgsetup_cfg.init               — primary state (init-файл)
  /var/lib/xray-installer/awg_standalone_state.json — state.json для нашего проекта
  /etc/cron.d/awg-standalone-expires        — cron автоудаления истёкших клиентов
  /etc/systemd/system/awg-cascade-routing.service — systemd для каскада (опционально)
"""
from __future__ import annotations

from pathlib import Path

# ── Имена и порты ────────────────────────────────────────────────────────────
AWGS_INTERFACE:        str  = "awg0"           # имя интерфейса (как в upstream)
AWGS_DEFAULT_PORT:     int  = 51820            # стандартный UDP-порт AWG
AWGS_DEFAULT_SUBNET:   str  = "10.66.66.0/24"  # /24 для клиентов (как в upstream)
AWGS_DEFAULT_SUBNET_V6: str = "fd66:66:66::/64"
AWGS_DEFAULT_MTU:      int  = 1280             # безопасный MTU для мобильных

# ── Каскад: подсети по умолчанию для связки entry↔exit ──────────────────────
# E2E 03.11.2026 (репорт пользователя): при fresh-установке обе стороны
# каскада получали AWGS_DEFAULT_SUBNET — клиентская подсеть awg0 на entry
# совпадала с подсетью линка на exit, валидация awgs_cascade_setup_awg0
# отказывала уже ПОСЛЕ установки standalone («маршрутная каша»).
# Решение: exit при fresh-установке из меню каскада получает каскадный
# дефолт 172.16.61.0/24; entry при коллизии с exit берёт соседний
# кандидат 10.66.67.0/24 (см. _awgs_cascade_entry_subnet, awg_cascade.py).
AWGS_CASCADE_EXIT_SUBNET:         str = "172.16.61.0/24"
AWGS_CASCADE_ENTRY_FALLBACK_SUBNET: str = "10.66.67.0/24"

# ── Пути ─────────────────────────────────────────────────────────────────────
AWGS_CONF_DIR:        Path = Path("/etc/amnezia/amneziawg")
AWGS_SERVER_CONF:     Path = AWGS_CONF_DIR / "awg0.conf"
# конфиг каскадного туннеля awg1 на entry-ноде (RU → активный exit).
# Константа (не литерал в коде) — тестируемость + единая точка правды.
AWGS_AWG1_CONF:       Path = AWGS_CONF_DIR / "awg1.conf"
AWGS_AWG_DIR:         Path = Path("/root/awg")
AWGS_KEYS_DIR:        Path = AWGS_AWG_DIR / "keys"
AWGS_INIT_FILE:       Path = AWGS_AWG_DIR / "awgsetup_cfg.init"
AWGS_LOG_FILE:        Path = AWGS_AWG_DIR / "awg_standalone.log"
AWGS_MANAGE_LOG:      Path = AWGS_AWG_DIR / "manage_awg.log"

# State для нашего проекта (отдельный файл, не смешиваем с основным state.json)
AWGS_STATE_FILE:      Path = Path("/var/lib/xray-installer/awg_standalone_state.json")

# Backup-директория
AWGS_BACKUP_DIR:      Path = AWGS_AWG_DIR / "backups"

# Cascade-файлы (опционально, только при установке каскада)
AWGS_CASCADE_DIR:     Path = Path("/etc/awg-cascade")
AWGS_RU_ZONE_FILE:    Path = AWGS_CASCADE_DIR / "ru.zone"
# Fallback-снимок ru.zone (assets/awg/ru.zone.fallback из дистрибутива
# копируется сюда) — аварийный seed пустого ipset: пустое множество в
# '! --match-set' матчит ВСЁ → молчаливый exit-all (инцидент 19.11)
AWGS_RU_ZONE_FALLBACK_FILE: Path = AWGS_CASCADE_DIR / "ru.zone.fallback"
AWGS_ROUTING_SCRIPT:  Path = AWGS_CASCADE_DIR / "awg-routing.sh"
AWGS_IPSET_NAME:      str  = "awg_ru_networks"

# Второй источник ru.zone — ipverse/country-ip-blocks (порт bivlked
# v6.3.11): данные региональных регистраторов, берётся, когда ipdeny.com
# недоступен; ДО статического GitHub-снимка в цепочке зеркал.
AWGS_RU_ZONE_URL_IPVERSE: str = (
    "https://raw.githubusercontent.com/ipverse/country-ip-blocks/"
    "master/country/ru/ipv4-aggregated.txt"
)

# EXTRA_FOREIGN_NETS (порт bivlked v6.6.0, #440): адреса/сети, которые
# надо вести через зарубежный выход ВОПРЕКИ российскому списку — пара к
# прямому плечу: кэши YouTube/Google стоят в сетях российских операторов,
# по адресу это Россия → без этого списка идут напрямую с entry. Отдельный
# ipset + mark-правило; список в state (ключ ниже), применяется только в
# однотуннельном каскаде (в LB-режиме пункт меню предупреждает).
AWGS_EXTRA_FOREIGN_SET:    str  = "awg_extra_foreign"
AWGS_EXTRA_FOREIGN_KEY:    str  = "cascade_extra_foreign"

# ── block-ru (порт bivlked v6.3.10–v6.3.13, D#418) ─────────────────────────
# «manage block-ru»: клиентам VPN закрывается выход на российские IPv4.
# REJECT первым правилом FORWARD (-i awg0), список РФ-сетей в ipset
# (источники ipdeny → ipverse → снимок; гварды волны v6.3.11-v6.3.13:
# /8-гард, Docker-aware статус, таймаут apt). Пути зеркалят апстрим
# (админская мышечная память), файлы — в /root/awg/.
AWGS_BLOCK_RU_SET:    str  = "awg_block_ru"
AWGS_BLOCK_RU_ZONE:   Path = AWGS_AWG_DIR / "block-ru.zone"
AWGS_BLOCK_RU_EXTRA:  Path = AWGS_AWG_DIR / "block-ru.extra"
AWGS_BLOCK_RU_LOCK:   Path = AWGS_AWG_DIR / ".block-ru.lock"
AWGS_BLOCK_RU_UNIT:   Path = Path("/etc/systemd/system/awg-block-ru.service")
AWGS_BLOCK_RU_CRON:   Path = Path("/etc/cron.d/awg-block-ru")
AWGS_BLOCK_RU_SCRIPT: Path = Path("/usr/local/sbin/awg-block-ru.sh")

# Cron-файлы
AWGS_CRON_EXPIRES:    Path = Path("/etc/cron.d/awg-standalone-expires")
AWGS_CRON_RU_UPDATE:  Path = Path("/etc/cron.d/awg-cascade-ru-update")

# Wrapper-скрипты для cron (bash with PYTHONPATH export).
# v5.1: bare `python3 -c "from chimera.modules..."` в cron НЕ работает —
# cron запускается с произвольной cwd и без PYTHONPATH, поэтому
# `from chimera...` падает с ModuleNotFoundError. Wrapper-скрипт
# экспорит PYTHONPATH перед вызовом python3 (тот же паттерн, что в
# node_health_monitor.py::install_health_monitor и geo_files.py).
AWGS_CRON_EXPIRES_SCRIPT:    Path = Path("/usr/local/sbin/awg-expires-check.sh")
AWGS_CRON_RU_UPDATE_SCRIPT:  Path = Path("/usr/local/sbin/awg-cascade-ru-update.sh")

# Systemd-юниты
AWGS_SYSTEMD_AWG_QUICK: str = "awg-quick@awg0.service"
AWGS_SYSTEMD_CASCADE:   Path = Path("/etc/systemd/system/awg-cascade-routing.service")

# ── Мульти-exit каскад + авто-failover ──────────────────────────────
# Каскад RU (вход) → несколько зарубежных выходов. Активен один awg1-туннель;
# failover-таймер раз в минуту проверяет handshake и при смерти активного
# exit переключает awg1 на следующий по списку (порядок = приоритет).
AWGS_CASCADE_EXITS_KEY:  str  = "cascade_exits"        # список exit-боксов в state
AWGS_CASCADE_ACTIVE_KEY: str  = "cascade_active_exit"  # имя активного exit
AWGS_FAILOVER_SCRIPT:     Path = Path("/usr/local/sbin/awg-cascade-failover.sh")
AWGS_SYSTEMD_FAILOVER_SVC: Path = Path("/etc/systemd/system/awg-cascade-failover.service")
AWGS_SYSTEMD_FAILOVER_TIMER: Path = Path("/etc/systemd/system/awg-cascade-failover.timer")
# handshake старше N секунд = подозрение на мёртвый туннель. Keepalive 25с +
# RejectAfterTime 161-216с (3.1) дают максимум ~4 мин между handshake при
# живом туннеле — 300с = безопасный порог без ложных срабатываний.
AWGS_FAILOVER_STALE_SEC: int = 300
# Сколько секунд ждать handshake после переключения на exit-кандидата.
AWGS_FAILOVER_PROBE_SEC: int = 18
# Разумный верхний предел списка exit-нод.
AWGS_FAILOVER_MAX_EXITS: int = 16

# ── Балансировка каскада (awg_cascade_lb): N туннелей одновременно ──────────
# Слот = позиция exit в cascade_exits (1-based): awg1..awgN. Per-exit:
# марка AWGS_CASCADE_FWMARK|slot (0x8201..0x8210), таблица 2000+slot,
# ip rule fwmark 0x8200|slot lookup 2000+slot. Диспетчер awg_lb (mangle
# PREROUTING): connmark save/restore (маска 0xFFFF — номер слота в
# младших битах) + statistic-хвост по стратегии. v6-зеркало awg_lb6.
AWGS_LB_STRATEGIES: tuple = ("prio", "rr", "random", "clienthash",
                             "leastping", "leastload", "smart")
AWGS_LB_METRIC_STRATEGIES: tuple = ("leastping", "leastload", "smart")
AWGS_LB_DEFAULT_STRATEGY: str = "prio"
AWGS_LB_MAX_SLOTS: int = 16          # = AWGS_FAILOVER_MAX_EXITS
AWGS_LB_TABLE_BASE: int = 2000       # таблица слота = 2000 + slot
AWGS_LB_CHAIN: str = "awg_lb"        # mangle-цепочка v4
AWGS_LB_CHAIN6: str = "awg_lb6"      # mangle-цепочка v6
# Веса составной оценки — зеркально smart_balancer (VLESS) и
# mieru_cascade; TTFB-плечо заменено на потери (пробы без main-маршрута
# через туннель невозможны, см. докстринг _probe_slot).
AWGS_LB_W_LATENCY: float = 0.50
AWGS_LB_W_TTFB: float = 0.30         # в smart-оценке = потери пинга, %
AWGS_LB_W_LOAD: float = 0.20
AWGS_LB_NORM_LAT_MS: int = 2000
AWGS_LB_NORM_TTFB_MS: int = 5000
AWGS_LB_NORM_LOAD: int = 5_000_000  # «худшая» скорость, B/s (tx_bytes)
AWGS_LB_NORM_LOSS_PCT: float = 100.0  # «худшие» потери, %
AWGS_LB_SHARE_FLOOR: float = 0.005   # <0.5% — слот вне ротации
AWGS_LB_SCORE_FLOOR: float = 0.002   # кап соотношения весов 500:1
AWGS_LB_EMA_ALPHA: float = 0.35      # вес свежей пробы
AWGS_LB_WEIGHTS_HYSTERESIS: float = 0.05  # п.п.; доли в пределах — джиттер

# ── Бинарники ────────────────────────────────────────────────────────────────
AWGS_BIN:       str = "awg"
AWGS_QUICK_BIN: str = "awg-quick"
AWGS_WG_BIN:    str = "wg"

# ── Применение конфига (syncconf vs restart) ────────────────────────────────
AWGS_APPLY_MODE_SYNCCONF: str = "syncconf"  # без даунтайма (по умолчанию)
AWGS_APPLY_MODE_RESTART:  str = "restart"   # fallback при kernel panic

# ── Дефолтные параметры обфускации (preset=default) ─────────────────────────
# Используются при первой установке, до применения carrier-пресета.
AWGS_DEFAULT_PARAMS: dict = {
    "jc":   4,
    "jmin": 40,
    "jmax": 70,
    "s1":   0,
    "s2":   0,
    "s3":   0,
    "s4":   0,
    "h1":   1,
    "h2":   2,
    "h3":   3,
    "h4":   4,
    "i1":   "",   # I1-I5 опциональны (пустая строка = не указывать)
    "i2":   "",
    "i3":   "",
    "i4":   "",
    "i5":   "",
}

# ── Версия протокола AmneziaWG (2.0 / 3.1) ────────────────────────────────
# Единая точка правды — chimera/modules/awg_protocol.py (awg_normalize_version).
# Здесь — только константы для standalone-мира (AWGS_*).
# Отсутствие protocol_version в state.json = старая установка = "2.0".
AWGS_PROTOCOL_VERSION_20: str = "2.0"
AWGS_PROTOCOL_VERSION_31: str = "3.1"
AWGS_PROTOCOL_VERSIONS:  tuple = (AWGS_PROTOCOL_VERSION_20, AWGS_PROTOCOL_VERSION_31)
AWGS_DEFAULT_PROTOCOL_VERSION: str = AWGS_PROTOCOL_VERSION_20

# ── Валидационные диапазоны AWG 3.1 (констрейнты GenerateObfuscation31, ─────
# те же, что в wpp_awg.py — мир WPP-профилей уже поддерживает 3.1):
# S1/S2 ≥ 12 байт (HeaderProtectionKey требует паддинга ≥ 12),
# S3 12-55, S4 12-27, Jmax ≤ 339 (Jmin ≤ 89 + delta ≤ 250).
AWGS31_S1_MIN: int = 15
AWGS31_S1_MAX: int = 150
AWGS31_S2_MIN: int = 15
AWGS31_S2_MAX: int = 150
AWGS31_S3_MIN: int = 12
AWGS31_S3_MAX: int = 55
AWGS31_S4_MIN: int = 12
AWGS31_S4_MAX: int = 27
AWGS31_JMIN_MIN: int = 40
AWGS31_JMIN_MAX: int = 89
AWGS31_JMAX_DELTA_MIN: int = 50
AWGS31_JMAX_DELTA_MAX: int = 250
AWGS31_JMAX_MAX: int = 339   # 89 + 250

# ── Валидационные диапазоны (из upstream) ───────────────────────────────────
AWGS_JC_MIN:        int = 1
AWGS_JC_MAX:        int = 128
AWGS_JMIN_MAX:      int = 1280
AWGS_JMAX_MAX:      int = 1280
AWGS_S3_MAX:        int = 64
AWGS_S4_MAX:        int = 32
AWGS_PORT_MIN:      int = 1
AWGS_PORT_MAX:      int = 65535

# ── Оптимизация sysctl (idempotent-применение) ──────────────────────────────
# Эти параметры будут применены ТОЛЬКО если текущее значение не оптимально.
AWGS_SYSCTL_TARGETS: dict = {
    "net.ipv4.ip_forward":              1,
    "net.ipv6.conf.all.forwarding":     1,   # только если IPv6 включён
    "net.core.default_qdisc":           "fq",
    "net.ipv4.tcp_congestion_control":  "bbr",
    "net.core.rmem_max":                7500000,
    "net.core.wmem_max":                7500000,
    "net.core.rmem_default":            7500000,
    "net.core.wmem_default":            7500000,
}

# Ключи-«минимумы»: соответствие = текущее ЗНАЧЕНИЕ >= цели (буферы BBR:
# больше — только лучше; 134217728 при цели 7500000 — это ОК, не WARN).
# Остальные ключи требуют точного соответствия (fq, bbr, forwarding-флаги).
# Используется и в диагностике (_diag_sysctl), и в применителе
# (awgs_sysctl_apply_idempotent — не понижает уже поднятые буферы).
AWGS_SYSCTL_MIN_KEYS: frozenset = frozenset({
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.core.rmem_default",
    "net.core.wmem_default",
})

# ── IP-аллокация для пиров ──────────────────────────────────────────────────
# В /24 доступно 254 клиента (.1 = сервер, .2..254 = клиенты)
AWGS_PEER_IP_START: int = 2
AWGS_PEER_IP_END:   int = 254

# ── Fwmark для каскада (не конфликтует с chain Mode B, который использует 1000) ─
# марка каскада = 0x2000 | 0x8000. Бит 0x8000 — «b4-exempt»: на нодах
# с DPI-bypass b4 (nft inet b4_mangle: tcp/443 ct<20 → nfqueue 537-540)
# помеченные этим битом флоу пропускаются мимо перехвата. Без бита b4
# пере-инжектирует обработанные (fragmentation/desync) пакеты БЕЗ fwmark —
# они уходят raw с WAN entry-ноды, и TSPU/Google убивают их по SNI
# (E2E 2026-10-05: YouTube через каскад не работал у юзера ровно по этой
# причине; api64/cloudflare при этом работали). Каскадный трафик
# шифруется до exit-ноды — DPI-bypass ему не нужен. На системах без b4
# бит 0x8000 безвреден (никем не проверяется).
AWGS_B4_EXEMPT_BIT: int = 0x8000
AWGS_CASCADE_FWMARK_LEGACY: int = 0x2000  # легаси-марка (без b4-exempt бита) — только для cleanup
AWGS_CASCADE_FWMARK: int = 0x8200  # 33280 = 0x8000 (b4-exempt) | 0x0200 (тег каскада)

# ── Split-direction: пара однонаправленных туннелей entry↔exit ───────────────
# Режим для сред, где штатный двунаправленный туннель живёт только в одну
# сторону (кейс «Виталий»: AWG между двумя своими VPS — «отправить можем,
# принять нет»; собрал вручную два туннеля: один отправляет, другой
# принимает). Chimera оформляет эту схему штатно: два AWG-туннеля
# awg-split-out (несёт ИСХОДЯЩИЙ транзит RU→exit) и awg-split-in (несёт
# ВХОДЯЩИЙ транзит exit→RU), каждое направление — отдельная сущность со
# своим health-check; штатный awg1 остаётся горячим fallback-путём.
#
# Имена интерфейсов НЕ awg2/awg3 — те программно заняты слотами LB
# (awg1..awg16, awg_cascade_lb), «awg-split-*» не пересекается.
AWGS_SPLIT_OUT_IFACE: str = "awg-split-out"
AWGS_SPLIT_IN_IFACE:  str = "awg-split-in"
AWGS_SPLIT_OUT_CONF:  Path = AWGS_CONF_DIR / "awg-split-out.conf"
AWGS_SPLIT_IN_CONF:   Path = AWGS_CONF_DIR / "awg-split-in.conf"

# Подсети плеч: /24 на каждое, не пересекаются ни с клиентской awg0
# (10.66.66.0/24 / 10.66.67.0/24), ни с каскадным линком (172.16.61.0/24),
# ни с multi-exit-подсетями (172.16.xx.0/24 от exit-боксов).
AWGS_SPLIT_OUT_SUBNET: str = "172.16.62.0/24"   # .1 = exit, .2 = entry
AWGS_SPLIT_IN_SUBNET:  str = "172.16.63.0/24"   # .1 = exit, .2 = entry

# UDP-порты серверных сторон на exit (ListenPort). Дефолты не пересекаются
# ни с AWGS_DEFAULT_PORT (51820), ни с каскадными 52831/528xx.
AWGS_SPLIT_PORT_OUT: int = 52840
AWGS_SPLIT_PORT_IN:  int = 52841

# Fwmark/таблицы: НЕ 0x82xx/20xx — тот блок занят каскадом (0x8200→2000) и
# слотами LB (0x8201..0x8210 → 2001..2016). Тег split = 0x0400, бит 0x8000
# (b4-exempt) сохранён в каждой марке — каскадный транзит шифруется до
# exit, DPI-bypass b4 ему не нужен (см. комментарий у AWGS_CASCADE_FWMARK).
AWGS_SPLIT_FWMARK_OUT: int = 0x8402   # транзит RU→exit через awg-split-out
AWGS_SPLIT_FWMARK_IN:  int = 0x8403   # connmark/марка возврата exit→RU
AWGS_SPLIT_TABLE_OUT:  int = 2402
AWGS_SPLIT_TABLE_IN:   int = 2403

# State-ключ режима в awg_standalone_state.json.
AWGS_SPLIT_STATE_KEY: str = "split_direction"

# Тайминги watchdog (канон AWGS_FAILOVER_*): handshake старше N сек =
# подозрение на смерть; ожидание handshake после рестарта туннеля.
AWGS_SPLIT_STALE_SEC: int = 300
AWGS_SPLIT_PROBE_SEC: int = 18
# End-to-end зонд (ping через оба плеча) — не чаще раза в N секунд
# (ежеминутный health-тик гоняет дешёвую проверку handshake; дорогой
# e2e-пробег с кулдауном, чтобы не греть канал зря).
AWGS_SPLIT_E2E_INTERVAL_SEC: int = 300
# Подряд неудачных health-тиков до аварийного отката на штатный awg1.
AWGS_SPLIT_FAIL_LIMIT: int = 3

# Зонд плеча (awg_link_probe): большой прогон через каскад fwmark-путём.
# 48 x 1200 байт ≈ 57 КБ в каждую сторону — заведомо за порогом
# антитуннеля 16–32 КБ (FAQ RU_NODE_CASCADE §3.2): живой поток доживает
# до конца, режущийся — сыплет потерями на середине.
AWGS_PROBE_PING_COUNT: int = 48
AWGS_PROBE_PING_SIZE:  int = 1200
# Потери большого зонда ≥ N% = «поток режется по объёму» (stream-cut).
AWGS_PROBE_CUT_LOSS_PCT: int = 80
# Потери < N% при живом handshake = «плечо живо в обе стороны».
AWGS_PROBE_OK_LOSS_PCT: int = 20
# Хост e2e-зонда (ICMP отвечает; НЕ хардкод в логику — параметр).
AWGS_PROBE_HOST: str = "1.1.1.1"

# Файлы watchdog (канон awg-cascade-failover: wrapper + svc + timer).
AWGS_SPLIT_SCRIPT: Path = Path("/usr/local/sbin/awg-split-direction.sh")
AWGS_SPLIT_SVC:    Path = Path("/etc/systemd/system/awg-split-direction.service")
AWGS_SPLIT_TIMER:  Path = Path("/etc/systemd/system/awg-split-direction.timer")
# Entry-скрипт правил split-режима (ставится ПОСЛЕ каскадного awg-routing.sh
# и живёт отдельно — не патчим чужой скрипт).
AWGS_SPLIT_ENTRY_SCRIPT: Path = AWGS_CASCADE_DIR / "awg-split-entry.sh"
AWGS_SPLIT_ENTRY_SVC: Path = Path("/etc/systemd/system/awg-split-entry-routing.service")
# Exit-сторона: routing-скрипт + юнит (настраиваются в меню НА exit-ноде).
AWGS_SPLIT_EXIT_SCRIPT: Path = AWGS_CASCADE_DIR / "awg-split-exit.sh"
AWGS_SPLIT_EXIT_SVC: Path = Path("/etc/systemd/system/awg-split-exit-routing.service")

# ── Kernel-relay: один туннель + userspace UDP-релей (обход 16к) ─────────────
# Кейс Виталия (FAQ AWG_KERNEL_RELAY §1): ДВУСТОРОННИЙ кат ~16к убивает даже
# handshake'ы двух туннелей — split-direction бессилен (нет двустороннего
# обмена для согласования ключей). Релей НЕ добавляет второй туннель: kernel
# AWG общается с релеем на localhost (127.0.0.1:loop), релей держит ДВА
# отдельных wire-флоу (tx/rx) и СЕЕТ каждый первой валидной DNS-датаграммой
# (прелеюдией) — DPI классифицирует флоу по первому пакету, WG-трафик едет
# по «белому» флоу. Модуль: awg_kernel_relay.py, меню каскада → п.9.
AWGS_RELAY_STATE_KEY: str = "kernel_relay"
# Runtime-каталог guarded-отката (tmpfs: живёт до ребута, как и transient-
# юниты; cfg хранится в awgs_standalone_state.json и переживает ребут —
# watchdog умеет автовосстановление по флагу restore_on_boot).
AWGS_RELAY_ROOT: Path = Path("/run/chimera-kernel-relay")
# Watchdog (канон AWGS_SPLIT_*): handshake старше N сек = флоу мёртв
# (rekey ~2 мин + keepalive 25 с рецепта пилота освежают живой линк).
AWGS_RELAY_STALE_SEC: int = 300
AWGS_RELAY_FAIL_LIMIT: int = 3
# Поведение watchdog при исчерпании relaunch-лестницы (фичареквест
# Виталия 26.11: «уведомлять, но не откатывать на прямой эндпоинт.
# Смысл: я и так знаю, что прямой не заработает, но в случае отключения
# или долгой перезагрузки одного из узлов потом ещё и режим работы
# восстанавливать надо будет»):
#   rollback    — уведомить + авто-откат на прямой endpoint (умолчание,
#                 прежнее поведение; обратная совместимость state-боксов);
#   notify_only — только уведомить (awg_relay_hold, один раз на переходе
#                 предела) БЕЗ отката: режим держится, relaunch продолжается
#                 каждую минуту, напарник вернётся — флоу оживёт сам
#                 (awg_relay_recovered).
AWGS_RELAY_FAIL_ACTIONS: tuple = ("rollback", "notify_only")
AWGS_RELAY_WATCHDOG_SEC: int = 60
# Файлы watchdog (канон awg-split-direction: wrapper + svc + timer).
AWGS_RELAY_SCRIPT: Path = Path("/usr/local/sbin/awg-kernel-relay-watchdog.sh")
AWGS_RELAY_SVC:    Path = Path("/etc/systemd/system/awg-kernel-relay-watchdog.service")
AWGS_RELAY_TIMER:  Path = Path("/etc/systemd/system/awg-kernel-relay-watchdog.timer")

# ── Источники ru.zone для каскада ───────────────────────────────────────────
AWGS_RU_ZONE_URL: str = "https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"
# Fallback — статический снимок ru.zone из репозитория АВТОРА amneziawg-installer
# (bivlked). Тег согласован с апстримом (issue автора, 10.11.2026): v6.2.2 —
# снимок ipdeny от 09.11.2026 (8664 подсети); прежний v5.18.4 — снимок от
# 06.07.2026 (8626 подсети). Старые теги автором не удаляются, но fallback
# обязан указывать на свежий снимок: при недоступности ipdeny (primary,
# обновляется ежедневно) каскад иначе неделями маршрутизирует по устаревшим
# РФ-подсетям. База нашего AWG-стека — порт его v5.18.4 (историческая запись,
# PROJECT_MAP.md); тег СНИМКА ru.zone меняется независимо от базы порта.
AWGS_RU_ZONE_FALLBACK_GH: str = (
    "https://raw.githubusercontent.com/bivlked/amneziawg-installer/"
    "v6.2.2/cascade/ru.zone"
)

# ── Синк с апстримом bivlked/amneziawg-installer ────────────────────────────
# Тег апстрима, ДО КОТОРОГО включительно перенесены изменения в AWG-стек
# Химеры (генератор обфускации, PPA-логика, dpkg-опции, QR-экспорт,
# ListenPort-парсинг, а волной до v6.6.0 ещё: block-ru, rename/expiry
# без смены ключей, ACL-маска, EXTRA_FOREIGN_NETS, ipverse-источник,
# Secure-Boot-хинт, гонки remove/cron, uninstall-гард бэкапа).
# Единая точка правды для дев-скрипта
# chimera/scripts/upstream_awg_sync.py: он сравнивает этот тег с тегами
# апстрима (git ls-remote) и репортит, что появилось нового и в какие
# модули Химеры это стоит переносить. После КАЖДОГО порта волны — бампить
# сюда последний перенесённый тег.
AWGS_UPSTREAM_SYNCED_TAG: str = "v6.6.0"

# ── Имена спец-пиров ────────────────────────────────────────────────────────
AWGS_CASCADE_ENTRY_PEER: str = "cascade_entry"   # пир на AWG0 для подключения к AWG1

# ── Timeout'ы ───────────────────────────────────────────────────────────────
AWGS_SYNC_TIMEOUT_SEC:    int = 15   # syncconf применение
AWGS_RESTART_TIMEOUT_SEC: int = 30   # restart сервиса
AWGS_PING_TIMEOUT_SEC:    int = 5    # проверка handshake
