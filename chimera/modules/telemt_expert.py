"""
chimera/modules/telemt_expert.py
───────────────────────────────────────────────────────────────────────────────
Эксперт-каталог Telemt: тонкая настройка ВСЕХ параметров движка telemt.toml.

Источник
────────
Каталог параметров перенесён из MTProxyL (github.com/Liafanx/MTProxyL,
lib/expert_catalog.sh, серия 1.8.x) — это полная грамматика telemt.toml,
которой владеет MTProxyL: ~190 параметров в 21 секции, каждый с типом,
дефолтом, маркером hot-reload (✔ — движок подхватывает по SIGHUP,
✘ — нужен рестарт), валидатором и описанием. Два ключа кастомных сборок
движка (me_direct_to_me_recovery_*) идут с пометкой «нужна кастомная сборка».

Модель
──────
• Оверрайды живут отдельно от telemt.toml: /etc/telemt/expert.conf,
  формат строки `секция|ключ|значение` (как у MTProxyL expert.conf).
• Применение = слияние: telemt.toml читается построчно, ключ заменяется/
  вставляется СТРОГО внутри своей секции, всё чужое не трогается
  (юзеры, листенеры, dc_overrides, секции, которых нет в каталоге).
• Перед записью — бэкап telemt.toml.backup-<ts>; после записи — touch mtime
  (SIGHUP-хотрелоад движка смотрит на mtime, а не на replace-событие).
• Если ВСЕ применяемые оверрайды hot-reload (✔) — достаточно SIGHUP;
  если хоть один ✘ — предлагаем рестарт (иначе в памяти движка останется
  старое значение до перезапуска).
• Редактор валидирует значение по типу из каталога (bool/range/enum/url/
  ipv4/ipport/cidr_list/domain_list/ad_tag/client_mss/…) ДО записи.
• TUI (03.12.2026): секции длиннее 24 параметров листаются страницами
  ([+] далее / [-] назад, счётчик «страница N/M» в шапке и подвале);
  параметр выбирается НОМЕРОМ строки на странице (ввод ключа руками убран);
  bool-параметры редактируются переключателями «Включить/Выключить»,
  enum и syn_limit — нумерованным выбором; свободный ввод остался только
  для путей/URL/чисел/списков, где множество значений открыто.
• Сырой параметр вне каталога (--raw-эквивалент) разрешён, но с проверкой
  формы (секция/ключ/значение без '|' и кавычек) — на страх и риск оператора.

Интеграция с mtproto.py
───────────────────────
    from chimera.modules.telemt_expert import (
        expert_menu, expert_status_line, expert_overrides_count,
        expert_apply_now,
    )
    Меню: пункт [E] в mtproto_menu(); статус-строка в шапке меню.
───────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

from chimera.modules.text_width import wlen as _wlen, plain as _plain

import os
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from chimera.modules.proto_common import ProtoCancelled, proto_ask

_Cancelled = ProtoCancelled

# ══════════════════════════════════════════════════════════════════════════════
#  ПУТИ
# ══════════════════════════════════════════════════════════════════════════════
CONFIG_FILE    = Path("/etc/telemt/telemt.toml")
OVERRIDES_FILE = Path("/etc/telemt/expert.conf")
SERVICE_NAME  = "telemt"

# ══════════════════════════════════════════════════════════════════════════════
#  ЦВЕТА (self-contained, как у остальных telemt_*-модулей)
# ══════════════════════════════════════════════════════════════════════════════
def _colors() -> dict:
    if sys.stdout.isatty():
        return dict(
            RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[0;33m',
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
#  КАТАЛОГ ПАРАМЕТРОВ TELEMT
# ══════════════════════════════════════════════════════════════════════════════
# Формат записи: (section, key, type, default, hot, validator, hint, desc)
#   hot: True  — применяется SIGHUP-хотрелоадом (в меню: «✔ hot»)
#         False — только полный перезапуск движка («✘ рестарт»)
# Типы: bool, u8, u16, u32, u64, usize, f32, string, string[], carrier_list,
#       enum, custom (см. _TYPE_ORDER ниже — порядок секций меню).

C: list[tuple] = [
    # ── general ──────────────────────────────────────────────────────────
    ("general", "config_strict", "bool", "false", False, "bool",
     "true/false", "Отклонять неизвестные TOML-ключи при загрузке конфига"),
    ("general", "prefer_ipv6", "bool", "false", False, "bool",
     "true/false (устарело, см. network.prefer)", "Устаревший флаг IPv6 (используйте network.prefer)"),
    ("general", "fast_mode", "bool", "true", False, "bool",
     "true/false", "Включает быстрые оптимизированные маршруты"),
    ("general", "use_middle_proxy", "bool", "true", False, "bool",
     "true/false", "Включает режим Middle-End; false = прямая DC-маршрутизация"),
    ("general", "proxy_secret_path", "string", "proxy-secret", False, "nonempty",
     "путь к файлу", "Путь к кэшу proxy-secret"),
    ("general", "proxy_secret_url", "string",
     "https://core.telegram.org/getProxySecret", False, "url",
     "https://...", "URL для загрузки proxy-secret (для заблокированных регионов)"),
    ("general", "proxy_config_v4_cache_path", "string", "cache/proxy-config-v4.txt", False, "nonempty",
     "путь к файлу", "Путь к кэшу getProxyConfig (IPv4)"),
    ("general", "proxy_config_v4_url", "string",
     "https://core.telegram.org/getProxyConfig", False, "url",
     "https://...", "URL для загрузки getProxyConfig (IPv4)"),
    ("general", "proxy_config_v6_cache_path", "string", "cache/proxy-config-v6.txt", False, "nonempty",
     "путь к файлу", "Путь к кэшу getProxyConfigV6 (IPv6)"),
    ("general", "proxy_config_v6_url", "string",
     "https://core.telegram.org/getProxyConfigV6", False, "url",
     "https://...", "URL для загрузки getProxyConfigV6 (IPv6)"),
    ("general", "ad_tag", "string", "", True, "custom:ad_tag",
     "32 hex-символа", "Рекламная метка от @MTProxyBot (32 hex-символа)"),
    ("general", "middle_proxy_nat_probe", "bool", "true", False, "bool",
     "true/false", "STUN-проверка NAT для обнаружения публичного IP"),
    ("general", "stun_nat_probe_concurrency", "usize", "8", False, "range:1:64",
     "1..64", "Макс. параллельных STUN-тестов"),
    ("general", "middle_proxy_pool_size", "usize", "8", False, "range:1:1024",
     "1..1024", "Размер пула ME writer"),
    ("general", "middle_proxy_warm_standby", "usize", "16", False, "range:0:1024",
     "0..1024", "Кол-во резервных ME-подключений"),
    ("general", "me_init_retry_attempts", "u32", "0", False, "range:0:1000000",
     "0 = неограничено", "Кол-во попыток инициализации ME (0 = бесконечно)"),
    ("general", "me2dc_fallback", "bool", "true", False, "bool",
     "true/false", "Разрешить fallback на прямой DC, когда ME недоступен"),
    ("general", "me2dc_fast", "bool", "false", False, "bool",
     "true/false", "Быстрый ME→Direct fallback для новых сессий"),
    ("general", "me_keepalive_enabled", "bool", "true", False, "bool",
     "true/false", "Включить ME keepalive"),
    ("general", "me_keepalive_interval_secs", "u64", "8", False, "range:1:3600",
     "секунды", "Интервал ME keepalive в секундах"),
    ("general", "me_keepalive_jitter_secs", "u64", "2", False, "range:0:300",
     "секунды", "Джиттер keepalive в секундах"),
    ("general", "me_keepalive_payload_random", "bool", "true", False, "bool",
     "true/false", "Случайный payload в keepalive-пакетах"),
    ("general", "rpc_proxy_req_every", "u64", "0", False, "custom:rpc_proxy_req",
     "0 или 10..300", "Интервал RPC_PROXY_REQ (0 = отключено, иначе 10..300)"),
    ("general", "tg_connect", "u64", "10", False, "range:1:600",
     "секунды", "Таймаут подключения к Telegram upstream"),
    ("general", "upstream_connect_retry_attempts", "u32", "2", False, "range:1:100",
     "1..100", "Кол-во попыток подключения к upstream"),
    ("general", "upstream_connect_retry_backoff_ms", "u64", "100", False, "range:0:60000",
     "миллисекунды", "Задержка между попытками подключения к upstream"),
    ("general", "upstream_connect_budget_ms", "u64", "3000", False, "range:1:60000",
     "миллисекунды", "Общий лимит времени на одну попытку upstream"),
    ("general", "upstream_unhealthy_fail_threshold", "u32", "5", False, "range:1:1000",
     "1..1000", "Кол-во неудач до пометки upstream как нездорового"),
    ("general", "upstream_connect_failfast_hard_errors", "bool", "false", False, "bool",
     "true/false", "Пропускать повторные попытки при постоянных ошибках"),
    ("general", "log_level", "enum", "silent", True, "enum:debug,verbose,normal,silent",
     "debug/verbose/normal/silent", "Уровень детализации логов"),
    ("general", "disable_colors", "bool", "false", False, "bool",
     "true/false", "Отключить ANSI-цвета в логах"),
    ("general", "rst_on_close", "enum", "off", False, "enum:off,errors,always",
     "off/errors/always", "Поведение SO_LINGER(0) при закрытии соединений"),
    ("general", "update_every", "u64", "300", True, "range:1:86400",
     "секунды", "Интервал обновления ME-updater"),
    ("general", "me_reinit_every_secs", "u64", "900", True, "range:10:86400",
     "секунды", "Интервал повторной инициализации ME"),
    ("general", "me_floor_mode", "enum", "adaptive", True, "enum:static,adaptive",
     "static/adaptive", "Режим нижнего порога ME writer"),
    ("general", "me_writer_pick_mode", "enum", "p2c", True, "enum:sorted_rr,p2c",
     "sorted_rr/p2c", "Режим выбора ME writer"),
    ("general", "me_writer_pick_sample_size", "u8", "3", True, "range:2:4",
     "2..4", "Кол-во кандидатов для выбора writer в режиме p2c"),
    ("general", "me_socks_kdf_policy", "enum", "strict", True, "enum:strict,compat",
     "strict/compat", "Политика KDF для ME-handshake"),
    ("general", "me_bind_stale_mode", "enum", "ttl", True, "enum:never,ttl,always",
     "never/ttl/always", "Политика биндов к устаревшим writer"),
    ("general", "me_bind_stale_ttl_secs", "u64", "90", True, "range:0:86400",
     "секунды", "TTL для биндов к устаревшим writer (режим ttl)"),
    ("general", "me_instadrain", "bool", "false", True, "bool",
     "true/false", "Принудительно удалять устаревшие writer сразу"),
    ("general", "me_pool_drain_threshold", "u64", "32", True, "range:0:10000",
     "0 = отключено", "Макс. устаревших writer перед принудительным закрытием"),
    ("general", "me_pool_drain_ttl_secs", "u64", "90", True, "range:0:86400",
     "секунды, 0 = отключено", "Drain-TTL для устаревших ME writer"),
    ("general", "proxy_secret_len_max", "usize", "256", True, "range:32:4096",
     "32..4096 байт", "Макс. длина proxy-secret"),
    ("general", "hardswap", "bool", "true", True, "bool",
     "true/false", "Стратегия ME-hardswap на основе генерации"),
    ("general", "me_config_stable_snapshots", "u8", "2", True, "range:1:255",
     "1..255", "Кол-во одинаковых снимков ME перед применением"),
    ("general", "me_config_apply_cooldown_secs", "u64", "300", True, "range:0:86400",
     "секунды, 0 = без cooldown", "Время восстановления между обновлениями ME endpoint map"),
    ("general", "proxy_secret_stable_snapshots", "u8", "2", True, "range:1:255",
     "1..255", "Кол-во одинаковых proxy-secret снимков для ротации"),
    ("general", "proxy_secret_rotate_runtime", "bool", "true", True, "bool",
     "true/false", "Включить runtime ротацию proxy-secret"),
    ("general", "me_reinit_singleflight", "bool", "true", True, "bool",
     "true/false", "Упорядочивать циклы повторной инициализации ME"),
    ("general", "me_reinit_coalesce_window_ms", "u64", "200", True, "range:0:60000",
     "миллисекунды", "Время объединения триггеров перед reinit"),
    ("general", "me_deterministic_writer_sort", "bool", "true", True, "bool",
     "true/false", "Детерминированная сортировка при выборе writer"),
    ("general", "me_route_backpressure_enabled", "bool", "false", True, "bool",
     "true/false", "Адаптивные таймауты при backpressure"),
    ("general", "me_route_fairshare_enabled", "bool", "false", True, "bool",
     "true/false", "Справедливое распределение нагрузки маршрутизации"),
    ("general", "me_route_no_writer_mode", "enum", "hybrid_async_persistent", False,
     "enum:async_recovery_failfast,inline_recovery_legacy,hybrid_async_persistent",
     "async_recovery_failfast/inline_recovery_legacy/hybrid_async_persistent",
     "Поведение маршрута без доступных writer"),
    ("general", "me_adaptive_floor_idle_secs", "u64", "90", True, "range:0:86400",
     "секунды", "Время простоя для снижения adaptive floor"),
    ("general", "me_adaptive_floor_writers_per_core_total", "u16", "48", True, "range:1:65535",
     "1..65535", "Лимит writer на ядро CPU в adaptive режиме"),
    ("general", "me_adaptive_floor_max_active_writers_global", "u32", "256", True, "range:1:65535",
     "1..65535", "Глобальный лимит активных ME writer"),
    ("general", "me_adaptive_floor_max_warm_writers_global", "u32", "256", True, "range:1:65535",
     "1..65535", "Глобальный лимит warm ME writer"),
    ("general", "me_pool_min_fresh_ratio", "f32", "0.8", True, "custom:f32_0_1",
     "0.0..1.0", "Мин. коэффициент свежего покрытия DC перед drain"),
    ("general", "me_single_endpoint_shadow_writers", "u8", "2", True, "range:0:32",
     "0..32", "Доп. резервные writer для DC с одним endpoint"),
    ("general", "me_single_endpoint_outage_mode_enabled", "bool", "true", True, "bool",
     "true/false", "Агрессивное восстановление при сбое единственного endpoint"),
    ("general", "me_single_endpoint_outage_disable_quarantine", "bool", "true", True, "bool",
     "true/false", "Игнорировать карантин endpoint в outage-режиме"),
    ("general", "me_single_endpoint_outage_backoff_min_ms", "u64", "250", True, "range:1:60000",
     "миллисекунды > 0", "Мин. задержка reconnect backoff в outage-режиме"),
    ("general", "me_single_endpoint_outage_backoff_max_ms", "u64", "3000", True, "range:1:300000",
     "миллисекунды > min", "Макс. задержка reconnect backoff в outage-режиме"),
    # Кастомные ключи сборок движка с патчами MTProxyL (engine/telemt, набор 3.5.7):
    # на официальном бинарнике поля игнорируются (ServerConfig без deny_unknown_fields
    # при config_strict=false), «оживают» на кастомной сборке.
    ("general", "me_direct_to_me_recovery_enabled", "bool", "true", False, "bool",
     "true/false (нужна кастомная сборка)", "Возврат сессий с Direct на ME после восстановления DC (частичная деградация)"),
    ("general", "me_direct_to_me_recovery_hysteresis_secs", "u64", "10", False, "range:1:3600",
     "секунды (нужна кастомная сборка)", "Гистерезис возврата Direct → ME после восстановления DC"),

    # ── general.modes ─────────────────────────────────────────────────────
    ("general.modes", "classic", "bool", "false", False, "bool",
     "true/false", "Классический режим MTProxy"),
    ("general.modes", "secure", "bool", "false", False, "bool",
     "true/false", "Защищённый режим (dd-ссылки)"),
    ("general.modes", "tls", "bool", "true", False, "bool",
     "true/false", "Режим TLS (ee-ссылки)"),

    # ── general.links ─────────────────────────────────────────────────────
    ("general.links", "public_host", "string", "", False, "any",
     "домен или IP", "Публичный хост для tg://-ссылок"),
    ("general.links", "public_port", "u16", "", False, "range:1:65535",
     "1..65535", "Публичный порт для tg://-ссылок"),

    # ── general.telemetry ─────────────────────────────────────────────────
    ("general.telemetry", "core_enabled", "bool", "true", True, "bool",
     "true/false", "Включить метрики ядра"),
    ("general.telemetry", "user_enabled", "bool", "true", True, "bool",
     "true/false", "Включить метрики по пользователям"),
    ("general.telemetry", "me_level", "enum", "normal", True, "enum:silent,normal,debug",
     "silent/normal/debug", "Уровень телеметрии Middle-End"),

    # ── network ───────────────────────────────────────────────────────────
    ("network", "ipv4", "bool", "true", False, "bool", "true/false", "Включить IPv4-подключения"),
    ("network", "ipv6", "bool", "false", False, "bool", "true/false", "Включить IPv6-подключения"),
    ("network", "prefer", "u8", "4", False, "enum:4,6", "4/6", "Предпочтительный IP-протокол"),
    ("network", "multipath", "bool", "false", False, "bool", "true/false", "Включить multipath сетевое поведение"),
    ("network", "stun_use", "bool", "true", False, "bool", "true/false", "Глобальный переключатель STUN"),
    ("network", "stun_tcp_fallback", "bool", "true", False, "bool", "true/false", "Резервный TCP для STUN если UDP недоступен"),
    ("network", "cache_public_ip_path", "string", "cache/public_ip.txt", False, "nonempty",
     "путь", "Путь к кэшу определённого публичного IP"),

    # ── server ────────────────────────────────────────────────────────────
    ("server", "port", "u16", "443", False, "range:1:65535", "1..65535", "Порт прослушивания прокси"),
    ("server", "listen_addr_ipv4", "string", "0.0.0.0", False, "ipv4",
     "IPv4-адрес", "Прослушиваемый IPv4-адрес"),
    ("server", "listen_addr_ipv6", "string", "::", False, "any",
     "IPv6-адрес или ::", "Прослушиваемый IPv6-адрес"),
    ("server", "listen_unix_sock", "string", "", False, "any",
     "путь к unix-сокету", "Путь к Unix-сокету для прослушивания"),
    ("server", "listen_unix_sock_perm", "string", "", False, "custom:octal_perm",
     "0666/0777/0600 и т.д.", "Права доступа для Unix-сокета (восьмеричная строка)"),
    ("server", "listen_tcp", "bool", "", False, "bool",
     "true/false (или пусто = авто)", "Явное включение/отключение TCP-прослушивания"),
    ("server", "client_mss", "string", "", False, "custom:client_mss",
     "extreme-low/tspu/2in8/88..4096", "MSS для входящих TCP-клиентов"),
    ("server", "client_mss_bulk", "string", "", False, "custom:client_mss",
     "extreme-low/tspu/2in8/88..4096", "MSS для bulk-фазы после handshake; handshake остаётся на client_mss"),
    ("server", "proxy_protocol", "bool", "false", False, "bool",
     "true/false", "Включить PROXY protocol от HAProxy"),
    ("server", "proxy_protocol_header_timeout_ms", "u64", "500", False, "range:1:60000",
     "миллисекунды > 0", "Таймаут чтения PROXY-заголовка"),
    ("server", "proxy_protocol_trusted_cidrs", "string[]", "", False, "custom:cidr_list",
     "127.0.0.1/32,10.0.0.5/32", "CIDR, которым разрешено передавать PROXY protocol"),
    ("server", "metrics_port", "u16", "", False, "range:1:65535",
     "1..65535", "Порт endpoint метрик Prometheus"),
    ("server", "metrics_listen", "string", "", False, "custom:ipport",
     "IP:PORT", "Полный адрес метрик (переопределяет metrics_port)"),
    ("server", "metrics_whitelist", "string[]", "127.0.0.1/32,::1/128", False, "custom:cidr_list",
     "127.0.0.1/32,::1/128", "CIDR, которым разрешён доступ к метрикам"),
    ("server", "max_connections", "u32", "10000", False, "range:0:10000000",
     "0 = без ограничений", "Макс. одновременных клиентских соединений"),
    ("server", "accept_permit_timeout_ms", "u64", "250", False, "range:0:60000",
     "0 = без ограничений", "Таймаут ожидания разрешения на подключение"),
    ("server", "listen_backlog", "u32", "1024", False, "range:0:65535",
     "0 = системный дефолт", "Значение backlog для listen(2)"),

    # ── server.conntrack_control ─────────────────────────────────────────
    ("server.conntrack_control", "inline_conntrack_control", "bool", "false", False, "bool",
     "true/false", "Главный переключатель conntrack-control (до telemt 3.5.12 включён по умолчанию)"),
    ("server.conntrack_control", "mode", "enum", "tracked", False, "enum:tracked,notrack,hybrid",
     "tracked/notrack/hybrid", "Режим conntrack"),
    ("server.conntrack_control", "backend", "enum", "auto", False, "enum:auto,nftables,iptables",
     "auto/nftables/iptables", "Backend для notrack-правил"),
    ("server.conntrack_control", "profile", "enum", "balanced", False, "enum:conservative,balanced,aggressive",
     "conservative/balanced/aggressive", "Профиль давления conntrack"),
    ("server.conntrack_control", "pressure_high_watermark_pct", "u8", "85", False, "range:1:100",
     "1..100", "Порог входа в pressure mode (%)"),
    ("server.conntrack_control", "pressure_low_watermark_pct", "u8", "70", False, "range:1:99",
     "1..99 < high", "Порог выхода из pressure mode (%)"),
    ("server.conntrack_control", "delete_budget_per_sec", "u64", "4096", False, "range:1:1000000",
     "1..1000000", "Макс. удалений conntrack в секунду"),

    # ── server.api ────────────────────────────────────────────────────────
    ("server.api", "enabled", "bool", "true", False, "bool", "true/false", "Включить REST API"),
    ("server.api", "listen", "string", "0.0.0.0:9091", False, "custom:ipport",
     "IP:PORT", "Адрес биндинга API"),
    ("server.api", "whitelist", "string[]", "127.0.0.0/8", False, "custom:cidr_list",
     "127.0.0.1/32,::1/128", "CIDR, которым разрешён доступ к API"),
    ("server.api", "auth_header", "string", "", False, "any",
     "Bearer TOKEN или пусто", "Ожидаемый Authorization заголовок"),
    ("server.api", "request_body_limit_bytes", "usize", "65536", False, "range:1:104857600",
     "байты > 0", "Макс. размер тела HTTP-запроса"),
    ("server.api", "minimal_runtime_enabled", "bool", "true", False, "bool",
     "true/false", "Включить minimal runtime snapshot"),
    ("server.api", "minimal_runtime_cache_ttl_ms", "u64", "1000", False, "range:0:60000",
     "0 = без кэша", "TTL minimal runtime snapshot"),
    ("server.api", "runtime_edge_enabled", "bool", "false", False, "bool",
     "true/false", "Включить runtime edge endpoint"),
    ("server.api", "runtime_edge_cache_ttl_ms", "u64", "1000", False, "range:0:60000",
     "миллисекунды", "TTL кэша runtime edge payload"),
    ("server.api", "runtime_edge_top_n", "usize", "10", False, "range:1:1000",
     "1..1000", "Top-N для edge-рейтинга"),
    ("server.api", "runtime_edge_events_capacity", "usize", "256", False, "range:16:4096",
     "16..4096", "Ёмкость кольцевого буфера edge-событий"),
    ("server.api", "read_only", "bool", "false", False, "bool",
     "true/false", "Режим только чтение для API"),
    ("server.api", "gray_action", "enum", "drop", False, "enum:drop,api,200",
     "drop/api/200", "Политика API в ограниченных состояниях"),

    # ── timeouts ──────────────────────────────────────────────────────────
    ("timeouts", "client_first_byte_idle_secs", "u64", "300", False, "range:0:86400",
     "0 = отключено", "Макс. ожидание первого байта от клиента"),
    ("timeouts", "client_handshake", "u64", "30", False, "range:1:3600",
     "секунды > 0", "Таймаут начального handshake клиента"),
    ("timeouts", "relay_idle_policy_v2_enabled", "bool", "true", False, "bool",
     "true/false", "Политика простоя клиента v2"),
    ("timeouts", "relay_client_idle_soft_secs", "u64", "120", False, "range:1:86400",
     "секунды > 0", "Мягкий порог простоя клиента в relay"),
    ("timeouts", "relay_client_idle_hard_secs", "u64", "360", False, "range:1:86400",
     "секунды >= soft", "Жёсткий порог простоя клиента в relay"),
    ("timeouts", "relay_idle_grace_after_downstream_activity_secs", "u64", "30", False, "range:0:86400",
     "секунды", "Дополнительная отсрочка простоя после downstream активности"),
    ("timeouts", "client_keepalive", "u64", "15", False, "range:0:86400",
     "секунды", "Таймаут keepalive клиента"),
    ("timeouts", "client_ack", "u64", "90", False, "range:0:86400",
     "секунды", "Таймаут ACK от клиента"),
    ("timeouts", "me_one_retry", "u8", "12", False, "range:0:255",
     "0..255", "Лимит быстрых попыток reconnect для DC с одним endpoint"),
    ("timeouts", "me_one_timeout_ms", "u64", "1200", False, "range:1:60000",
     "миллисекунды", "Таймаут одной быстрой попытки reconnect"),

    # ── censorship ────────────────────────────────────────────────────────
    ("censorship", "tls_domain", "string", "petrovich.ru", False, "custom:tls_domain",
     "домен (без пробелов и /)", "Основной FakeTLS домен"),
    ("censorship", "tls_domains", "string[]", "[]", False, "custom:domain_list",
     "домен1,домен2,домен3", "Дополнительные TLS-домены (старые ссылки, несколько ee-ссылок)"),
    ("censorship", "unknown_sni_action", "enum", "drop", False,
     "enum:drop,mask,accept,reject_handshake", "drop/mask/accept/reject_handshake",
     "Действие при неизвестном SNI"),
    ("censorship", "mask", "bool", "true", False, "bool", "true/false", "Включить маскировку трафика"),
    ("censorship", "mask_host", "string", "", False, "any",
     "хост или пусто", "Хост mask-бэкенда (по умолчанию = tls_domain)"),
    ("censorship", "mask_port", "u16", "443", False, "range:1:65535",
     "1..65535", "Порт mask-бэкенда"),
    ("censorship", "mask_unix_sock", "string", "", False, "any",
     "путь к unix-сокету", "Unix-сокет mask-бэкенда (взаимоисключает mask_host)"),
    ("censorship", "fake_cert_len", "usize", "2048", False, "range:512:65536",
     "512..65536", "Длина синтетического cert payload"),
    ("censorship", "tls_emulation", "bool", "true", False, "bool",
     "true/false", "Эмуляция TLS из кэшированных реальных сайтов"),
    ("censorship", "tls_fetch_scope", "string", "", False, "any",
     "имя области или пусто", "Область upstream для загрузки TLS-метаданных (пусто — общий маршрут)"),
    ("censorship", "tls_front_dir", "string", "tlsfront", False, "nonempty",
     "путь", "Директория кэша TLS-front"),
    ("censorship", "server_hello_delay_min_ms", "u64", "0", False, "range:0:30000",
     "миллисекунды", "Мин. задержка ServerHello"),
    ("censorship", "server_hello_delay_max_ms", "u64", "0", False, "range:0:30000",
     "миллисекунды < handshake*1000", "Макс. задержка ServerHello"),
    ("censorship", "tls_new_session_tickets", "u8", "0", False, "range:0:255",
     "0..255", "Кол-во NewSessionTicket после handshake"),
    ("censorship", "tls_full_cert_ttl_secs", "u64", "90", False, "range:0:86400",
     "секунды", "TTL отправки полного cert payload"),
    ("censorship", "serverhello_compact", "bool", "false", False, "bool",
     "true/false", "Компактный ServerHello профиль"),
    ("censorship", "alpn_enforce", "bool", "true", False, "bool",
     "true/false", "Принудительный ALPN по предпочтениям клиента"),
    ("censorship", "mask_proxy_protocol", "u8", "0", False, "range:0:2",
     "0 = откл, 1 = v1, 2 = v2", "PROXY protocol к mask-бэкенду"),
    ("censorship", "mask_shape_hardening", "bool", "true", False, "bool",
     "true/false", "Усиление shape-channel маскировки"),
    ("censorship", "mask_shape_hardening_aggressive_mode", "bool", "false", False, "bool",
     "true/false", "Агрессивный режим shape-hardening"),
    ("censorship", "mask_shape_bucket_floor_bytes", "usize", "512", False, "range:1:67108864",
     "байты > 0", "Мин. размер группы данных при shape-hardening"),
    ("censorship", "mask_shape_bucket_cap_bytes", "usize", "4096", False, "range:1:67108864",
     "байты >= floor", "Макс. размер группы данных при shape-hardening"),
    ("censorship", "mask_shape_above_cap_blur", "bool", "false", False, "bool",
     "true/false", "Добавлять random-bytes к данным выше cap"),
    ("censorship", "mask_shape_above_cap_blur_max_bytes", "usize", "512", False, "range:1:1048576",
     "1..1048576", "Макс. доп. байт при above-cap blur"),
    ("censorship", "mask_relay_max_bytes", "usize", "5242880", False, "range:1:67108864",
     "байты > 0", "Макс. байт на fallback-маскировке (per direction)"),
    ("censorship", "mask_relay_timeout_ms", "u64", "60000", False, "range:1:3600000",
     "миллисекунды >= idle_timeout", "Жёсткий лимит времени fallback-маскировки"),
    ("censorship", "mask_relay_idle_timeout_ms", "u64", "5000", False, "range:1:3600000",
     "миллисекунды <= relay_timeout", "Idle-таймаут в маскирующем прокси"),
    ("censorship", "mask_classifier_prefetch_timeout_ms", "u64", "5", False, "range:5:50",
     "5..50", "Таймаут prefetch первых данных при маскировке"),
    ("censorship", "mask_timing_normalization_enabled", "bool", "false", False, "bool",
     "true/false", "Нормализация таймингов маскировки"),
    ("censorship", "mask_timing_normalization_floor_ms", "u64", "0", False, "range:0:60000",
     "миллисекунды", "Нижняя граница нормализации таймингов"),
    ("censorship", "mask_timing_normalization_ceiling_ms", "u64", "0", False, "range:0:60000",
     "миллисекунды >= floor", "Верхняя граница нормализации таймингов"),

    # ── censorship.tls_fetch ──────────────────────────────────────────────
    ("censorship.tls_fetch", "strict_route", "bool", "true", False, "bool",
     "true/false", "Завершать TLS-запрос с ошибкой если upstream недоступен"),
    ("censorship.tls_fetch", "attempt_timeout_ms", "u64", "5000", False, "range:1:60000",
     "миллисекунды > 0", "Таймаут одной попытки получения TLS-профиля"),
    ("censorship.tls_fetch", "total_budget_ms", "u64", "15000", False, "range:1:300000",
     "миллисекунды > 0", "Общий бюджет на все попытки получения TLS-данных"),
    ("censorship.tls_fetch", "grease_enabled", "bool", "false", False, "bool",
     "true/false", "GREASE-значения в ClientHello"),
    ("censorship.tls_fetch", "deterministic", "bool", "false", False, "bool",
     "true/false", "Детерминированная случайность ClientHello (для отладки)"),
    ("censorship.tls_fetch", "profile_cache_ttl_secs", "u64", "600", False, "range:0:86400",
     "0 = без кэша", "TTL кэша победившего TLS-профиля"),

    # ── access ────────────────────────────────────────────────────────────
    ("access", "user_max_tcp_conns_global_each", "usize", "0", True, "range:0:1000000",
     "0 = отключено", "Глобальный лимит TCP соединений на пользователя"),
    ("access", "user_max_unique_ips_global_each", "usize", "0", True, "range:0:1000000",
     "0 = отключено", "Глобальный лимит уникальных IP на пользователя"),
    ("access", "user_max_unique_ips_mode", "enum", "active_window", True,
     "enum:active_window,time_window,combined", "active_window/time_window/combined",
     "Режим учёта уникальных IP"),
    ("access", "user_max_unique_ips_window_secs", "u64", "30", True, "range:1:86400",
     "секунды > 0", "Размер временного окна уникальных IP"),
    ("access", "replay_check_len", "usize", "65536", False, "range:0:10000000",
     "0 = отключено", "Кол-во запоминаемых сообщений для защиты от replay"),
    ("access", "replay_window_secs", "u64", "120", False, "range:0:86400",
     "секунды", "Окно памяти replay-защиты"),
    ("access", "ignore_time_skew", "bool", "false", False, "bool",
     "true/false", "Отключить проверку временного смещения для replay"),

    # ── logging ───────────────────────────────────────────────────────────
    ("logging", "destination", "enum", "stderr", False, "enum:stderr,syslog,file",
     "stderr/syslog/file", "Назначение runtime-логов"),
    ("logging", "path", "string", "", False, "nonempty",
     "путь к файлу", "Путь к лог-файлу (обязателен при destination=file)"),
    ("logging", "rotation", "enum", "never", False, "enum:never,minutely,hourly,daily,weekly",
     "never/minutely/hourly/daily/weekly", "Интервал time-based rotation"),
    ("logging", "max_size_bytes", "u64", "0", False, "range:0:1099511627776",
     "0 = отключено", "Ротация по размеру"),
    ("logging", "max_files", "usize", "0", False, "range:0:1000000",
     "0 = отключено", "Максимум файлов логов"),
    ("logging", "max_age_secs", "u64", "0", False, "range:0:315360000",
     "0 = отключено", "Макс. возраст файлов логов"),

    # ── server.listeners ──────────────────────────────────────────────────
    # применяется к ПЕРВОМУ [[server.listeners]]-блоку (как у MTProxyL)
    ("server.listeners", "ip", "string", "", False, "any", "IPv4/IPv6-адрес",
     "Адрес для listener'а (обязательный)"),
    ("server.listeners", "port", "u16", "", False, "range:1:65535",
     "1..65535 или пусто = server.port", "TCP-порт для listener'а (если не задан — server.port)"),
    ("server.listeners", "client_mss", "string", "", False, "custom:client_mss",
     "extreme-low/tspu/2in8/88..4096", "Per-listener MSS override (пусто = наследует [server].client_mss)"),
    ("server.listeners", "synlimit", "string", "false", True, "custom:synlimit",
     "false/iptables/nftables", "Per-listener SYN limiter через netfilter (false = выкл)"),
    ("server.listeners", "synlimit_seconds", "u32", "60", True, "range:1:86400",
     "1..86400", "Generic SYN-fix token-bucket interval (секунды)"),
    ("server.listeners", "synlimit_hitcount", "u32", "48", True, "range:1:1000000",
     "1..1000000", "Generic SYN-fix token-bucket rate amount"),
    ("server.listeners", "synlimit_burst", "u32", "1", True, "range:1:100000",
     "1..100000", "Generic SYN-fix token-bucket burst size"),
    ("server.listeners", "synlimit_ios_seconds", "u32", "1", True, "range:1:86400",
     "1..86400", "iOS-like SYN classifier token-bucket interval (секунды)"),
    ("server.listeners", "synlimit_ios_hitcount", "u32", "12", True, "range:1:1000000",
     "1..1000000", "iOS-like SYN classifier token-bucket rate amount"),
    ("server.listeners", "synlimit_ios_burst", "u32", "24", True, "range:1:100000",
     "1..100000", "iOS-like SYN classifier token-bucket burst size"),
    ("server.listeners", "synlimit_hashlimit_expire_ms", "u32", "60000", True, "range:1:3600000",
     "1..3600000 мс", "Entry expiration для iptables hashlimit buckets (мс)"),
    ("server.listeners", "synlimit_hashlimit_size", "u32", "32768", True, "range:1:1048576",
     "1..1048576", "Hash table size для iptables hashlimit buckets"),
    ("server.listeners", "announce", "string", "", False, "any",
     "домен или IP", "Публичный адрес/домен для proxy-ссылок listener'а"),
    ("server.listeners", "announce_ip", "string", "", False, "any",
     "IP-адрес (устарел, см. announce)", "Устаревший — используйте announce"),
    ("server.listeners", "proxy_protocol", "bool", "", False, "bool",
     "true/false или пусто = server.*", "Override PROXY protocol для listener'а"),
    ("server.listeners", "reuse_allow", "bool", "false", False, "bool",
     "true/false", "SO_REUSEPORT для совместного использования порта"),
    ("server.listeners", "transport", "enum", "mtproxy", False, "enum:mtproxy,web",
     "mtproxy/web", "Транспорт listener'а"),
    ("server.listeners", "web_client_ip_source", "enum", "x_forwarded_for", False,
     "enum:x_forwarded_for", "x_forwarded_for", "Источник IP WEB-клиента; применяется к WEB-listener'у"),
    ("server.listeners", "web_trusted_proxy_cidrs", "string[]", "", False, "custom:cidr_list",
     "127.0.0.1/32,10.0.0.5/32", "Доверенные прямые nginx/HAProxy для WEB-listener'а; непусто, /0 запрещён"),

    # ── web ───────────────────────────────────────────────────────────────
    ("web", "carrier_learning", "bool", "true", True, "bool",
     "true/false", "Обучение carrier по успешным сессиям (нужен carriers)"),
    ("web", "carrier_negotiation_aggressiveness", "enum", "conservative", True,
     "enum:conservative,balanced,aggressive", "conservative/balanced/aggressive",
     "Насколько рано обучение доверяет выборке"),
    ("web", "carriers", "carrier_list", "false", True, "custom:web_carriers",
     "false или список через запятую", "Порядок перебора carrier при автосогласовании"),
    ("web", "carrier_method", "enum", "post", True, "enum:post,put",
     "post/put", "HTTP-метод carrier в bridge-странице; put — переиспользование соединений в WebKitGTK (telemt 3.5.12+)"),
    ("web", "conveyor", "bool", "true", True, "bool",
     "true/false", "Конвейер HTTP-запросов uplink для новых WEB-сессий (telemt 3.5.13+)"),
    ("web", "allow_wildcard_hosts", "bool", "false", False, "bool",
     "true/false; нужен перезапуск", "Разрешить *.example.org и * в WEB_HOSTS (telemt 3.5.15+)"),

    # ── web.timeouts ──────────────────────────────────────────────────────
    ("web.timeouts", "header_secs", "u64", "10", True, "range:1:3600",
     "1..3600", "Получение полного заголовка запроса"),
    ("web.timeouts", "body_secs", "u64", "30", True, "range:1:3600",
     "1..3600", "Сбор одного carrier body"),
    ("web.timeouts", "stream_handshake_secs", "u64", "10", True, "range:1:3600",
     "1..3600", "Внутреннее MTProxy-рукопожатие"),
    ("web.timeouts", "stream_first_byte_secs", "u64", "30", True, "range:1:300",
     "1..300", "Первый внутренний байт после OPEN"),
    ("web.timeouts", "long_poll_secs", "u64", "25", True, "range:1:3600",
     "таймауты nginx должны быть выше", "Максимальная длительность пустого long poll"),
    ("web.timeouts", "bridge_request_secs", "u64", "10", True, "range:1:60",
     "1..60", "Дедлайн одной HTTP-попытки bridge"),
    ("web.timeouts", "bridge_retry_secs", "u64", "90", True, "range:1:300",
     "не меньше bridge_request_secs", "Окно повторов bridge целиком"),
    ("web.timeouts", "carrier_probe_coalesce_ms", "u64", "0", True, "range:0:10",
     "миллисекунды, 0..10", "Ожидание DATA после OPEN перед пробой"),
    ("web.timeouts", "lane_open_wait_secs", "u64", "2", True, "range:1:3600",
     "не больше long_poll_secs", "Ожидание downlink, обогнавшего свой OPEN"),
    ("web.timeouts", "carrier_health_secs", "u64", "30", True, "range:1:3600",
     "1..3600", "Наблюдение после commit до записи в обучение"),
    ("web.timeouts", "websocket_upgrade_secs", "u64", "5", True, "range:1:60",
     "1..60", "Ожидание превращения Upgrade в WebSocket"),
    ("web.timeouts", "websocket_open_secs", "u64", "15", True, "range:1:300",
     "1..300", "Первое carrier-сообщение после Upgrade"),
    ("web.timeouts", "websocket_write_secs", "u64", "30", True, "range:1:3600",
     "1..3600", "Ожидание одной операции записи WebSocket"),
    ("web.timeouts", "websocket_eviction_secs", "u64", "1", True, "range:1:3600",
     "1..3600", "Отсрочка вытесняемому WebSocket на освобождение"),
    ("web.timeouts", "carrier_learning_secs", "u64", "600", True, "range:2:86400",
     "2..86400", "Срок двух окон обучения carrier"),
    ("web.timeouts", "websocket_backpressure_secs", "u64", "30", True, "range:1:3600",
     "1..3600", "Ожидание прогресса при заполненных очередях"),
    ("web.timeouts", "bootstrap_lifetime_secs", "u64", "120", True, "range:1:3600",
     "1..3600", "Срок жизни неиспользованного bootstrap"),
    ("web.timeouts", "reconnect_grace_secs", "u64", "120", True, "range:1:3600",
     "1..3600", "Неактивность carrier до закрытия сессии"),
    ("web.timeouts", "http_idle_secs", "u64", "75", True, "range:1:3600",
     "больше самого долгого запроса", "Idle keep-alive HTTP-соединения WEB"),
    ("web.timeouts", "shutdown_secs", "u64", "15", True, "range:1:3600",
     "1..3600", "Дедлайн корректного завершения WEB"),
    ("web.timeouts", "decoy_header_secs", "u64", "30", True, "range:1:3600",
     "1..3600", "Дедлайн ответа HTTP-заглушки"),
    ("web.timeouts", "decoy_resolve_secs", "u64", "5", True, "range:1:3600",
     "1..3600 секунд", "DNS-таймаут одной пары имя/порт origin при resolve=startup (telemt 3.5.14+)"),

    # ── web.retry_jitter ──────────────────────────────────────────────────
    ("web.retry_jitter", "enabled", "bool", "false", True, "bool",
     "true/false", "Добавочная случайная задержка HTTP-повторов WEB; успешный трафик не задерживается"),
    ("web.retry_jitter", "min_ms", "u32", "0", True, "range:0:30000",
     "не больше max_ms", "Минимальная добавка к паузе HTTP-повтора, мс"),
    ("web.retry_jitter", "max_ms", "u32", "250", True, "range:0:30000",
     "не меньше min_ms", "Максимальная добавка к паузе HTTP-повтора, мс"),
    ("web.retry_jitter", "distribution", "enum", "uniform", True, "enum:uniform,triangular",
     "uniform/triangular", "Равномерное или треугольное распределение задержки"),
    ("web.retry_jitter", "peak_ms", "u32", "", True, "range:0:30000",
     "только triangular; по умолчанию середина", "Пик треугольного распределения внутри min_ms..max_ms"),

    # ── web.debug ─────────────────────────────────────────────────────────
    ("web.debug", "capture_lifecycle", "bool", "true", True, "bool",
     "true/false", "Записывать события bridge, сессий и потоков"),
    ("web.debug", "decoy_body_prefix_bytes", "usize", "4096", True, "range:0:1048576",
     "0..1048576", "Префикс тела заглушки, сохраняемый в prefix и full"),
    ("web.debug", "capture_headers", "bool", "true", True, "bool",
     "true/false", "Сохранять имена заголовков без учётных данных"),
    ("web.debug", "capture_timings", "bool", "true", True, "bool",
     "true/false", "Сохранять тайминги обработки"),
    ("web.debug", "capture_frames", "bool", "true", True, "bool",
     "true/false", "Разбирать carrier body на frames"),
    ("web.debug", "body_capture", "enum", "metadata", True, "enum:off,metadata,prefix,full",
     "off/metadata/prefix/full", "Что сохранять от тел запросов и ответов"),
    ("web.debug", "body_prefix_bytes", "usize", "4096", True, "range:0:1048576",
     "0..1048576", "Префикс тела, сохраняемый в режиме prefix"),
    ("web.debug", "default_window_secs", "u64", "180", True, "range:1:86400",
     "1..86400", "Окно наблюдения /web-status по умолчанию"),
    ("web.debug", "max_window_secs", "u64", "3600", True, "range:1:86400",
     "1..86400", "Максимальное окно наблюдения /web-status"),

    # ── web.limits ────────────────────────────────────────────────────────
    # Вся таблица process-owned: применяется только перезапуском движка.
    ("web.limits", "max_header_bytes", "usize", "16384", False, "range:1024:1048576",
     "1024..1048576", "Макс. размер заголовка одного HTTP-запроса"),
    ("web.limits", "max_body_bytes", "usize", "2097152", False, "range:1024:67108864",
     "не меньше client_max_body_size у nginx", "Макс. размер собранного carrier body"),
    ("web.limits", "max_frame_payload_bytes", "usize", "1048576", False, "range:1024:16777216",
     "1024..16777216", "Макс. payload одного WEB frame"),
    ("web.limits", "carrier_batch_bytes", "usize", "2097152", False, "range:1024:33554432",
     "1024..33554432", "Макс. закодированный downlink batch"),
    ("web.limits", "max_frames_per_body", "usize", "4096", False, "range:1:65536",
     "1..65536", "Макс. число frames в одном carrier body"),
    ("web.limits", "max_http_connections", "usize", "1024", False, "range:1:1048576",
     "1..1048576", "Принятые WEB HTTP-соединения на процесс"),
    ("web.limits", "max_http_handlers", "usize", "512", False, "range:2:262144",
     "для https-lanes минимум 2", "Одновременно выполняемые HTTP handlers"),
    ("web.limits", "websocket_bytes_global", "usize", "268435456", False, "range:65536:4294967296",
     "подбюджет внутри pending_bytes_global", "Байты WebSocket codec и staging на процесс"),
    ("web.limits", "websocket_http_connection_reserve", "usize", "64", False, "range:0:65536",
     "0..65536", "Соединения, недоступные WebSocket upgrade"),
    ("web.limits", "max_sessions_global", "usize", "128", False, "range:1:1048576",
     "1..1048576", "Активные WEB-сессии на процесс"),
    ("web.limits", "max_sessions_per_ip", "usize", "16", False, "range:1:65536",
     "1..65536", "Активные сессии одного адреса клиента"),
    ("web.limits", "max_streams_per_session", "usize", "128", False, "range:1:65536",
     "1..65536", "Logical streams на одну сессию"),
    ("web.limits", "max_streams_global", "usize", "4096", False, "range:1:1048576",
     "1..1048576", "Logical streams на процесс"),
    ("web.limits", "pending_bytes_per_session", "usize", "33554432", False, "range:65536:4294967296",
     "не больше глобального", "Байты в очередях одной сессии"),
    ("web.limits", "pending_bytes_global", "usize", "536870912", False, "range:65536:4294967296",
     "укладывается в memory_envelope_bytes", "Байты в очередях всего процесса"),
    ("web.limits", "max_bootstraps_global", "usize", "512", False, "range:1:1048576",
     "1..1048576", "Активные bootstrap-учётки на процесс"),
    ("web.limits", "max_bootstraps_per_ip", "usize", "64", False, "range:1:65536",
     "1..65536", "Активные bootstrap-учётки на адрес"),
    ("web.limits", "memory_envelope_bytes", "usize", "1342177280", False, "range:1048576:4294967296",
     "максимум 4 ГиБ", "Заявленный envelope памяти WEB"),
    ("web.limits", "new_sessions_per_minute", "u32", "600", False, "range:1:1000000",
     "1..1000000", "Устойчивая скорость создания сессий"),
    ("web.limits", "new_streams_per_minute", "u32", "6000", False, "range:1:10000000",
     "1..10000000", "Устойчивая скорость создания streams"),
    ("web.limits", "debug_records_capacity", "usize", "65536", False, "range:1:1048576",
     "1..1048576", "Сколько debug-записей хранит /web-status"),
    ("web.limits", "debug_bytes_global", "usize", "67108864", False, "range:4096:4294967296",
     "минимум 4096", "Байтовая граница debug-данных WEB"),
    ("web.limits", "max_profiles", "usize", "32", False, "range:1:65536",
     "профиль на каждого пользователя", "Профили WEB всех vhosts — их столько же, сколько пользователей"),
    ("web.limits", "max_vhosts", "usize", "8", False, "range:1:1024",
     "1..1024", "Сколько виртуальных хостов WEB разрешено"),
    ("web.limits", "max_lane_open_waits_per_session", "usize", "16", False, "range:1:65536",
     "1..65536", "Downlink-poll'ов, ждущих OPEN своей lane"),
    ("web.limits", "pending_bytes_per_lane", "usize", "8388608", False, "range:65536:4294967296",
     "не больше сессионного", "Байты очереди одной независимой lane"),
    ("web.limits", "pending_items_per_lane", "usize", "1024", False, "range:1:1048576",
     "1..1048576", "Элементы очереди одной независимой lane"),
    ("web.limits", "websocket_admission_watermark_pct", "u8", "75", False, "range:1:100",
     "1..100", "Порог бюджета WebSocket для новых сессий (%)"),
    ("web.limits", "websocket_eviction_watermark_pct", "u8", "90", False, "range:1:100",
     "выше admission", "Порог, после которого WebSocket вытесняются (%)"),
    ("web.limits", "max_websocket_evictions_in_flight", "usize", "8", False, "range:1:65536",
     "1..65536", "Одновременных вытеснений WebSocket"),
    ("web.limits", "max_carrier_learning_entries", "usize", "4096", False, "range:1:1048576",
     "1..1048576", "Записей обучения carrier на процесс"),
    ("web.limits", "max_body_readers", "usize", "32", False, "range:1:65536",
     "1..65536", "Одновременно собираемых тел запросов"),
    ("web.limits", "max_body_bytes_global", "usize", "67108864", False, "range:65536:4294967296",
     "укладывается в envelope", "Общий байтовый резерв собранных тел"),
    ("web.limits", "max_stream_handshakes", "usize", "256", False, "range:1:1048576",
     "1..1048576", "Одновременных внутренних MTProxy-рукопожатий"),
    ("web.limits", "max_tombstones_per_session", "usize", "4096", False, "range:1:1048576",
     "1..1048576", "Закрытых stream ID, помнимых сессией"),
    ("web.limits", "pending_items_per_session", "usize", "16384", False, "range:1:1048576",
     "не больше глобального", "Элементы в очередях одной сессии"),
    ("web.limits", "pending_items_global", "usize", "262144", False, "range:1:16777216",
     "1..16777216", "Элементы в очередях всего процесса"),
    ("web.limits", "control_bytes_per_session", "usize", "262144", False, "range:4096:1073741824",
     "не больше глобального", "Резерв сессии только под control frames"),
    ("web.limits", "control_bytes_global", "usize", "16777216", False, "range:4096:4294967296",
     "4096..4 ГиБ", "Резерв процесса только под control frames"),
    ("web.limits", "max_static_files", "usize", "4096", False, "range:1:1048576",
     "1..1048576", "Файлов в снимке сайта-заглушки"),
    ("web.limits", "max_static_file_bytes", "usize", "8388608", False, "range:1024:1073741824",
     "1 КиБ..1 ГиБ", "Максимальный размер одного файла заглушки"),
    ("web.limits", "max_static_bytes", "usize", "67108864", False, "range:1024:4294967296",
     "укладывается в envelope", "Размер снимков заглушки всех vhosts"),
    ("web.limits", "new_bootstraps_per_minute", "u32", "1200", False, "range:1:10000000",
     "1..10000000", "Устойчивая скорость выдачи bootstrap"),
    ("web.limits", "new_bootstraps_burst", "u32", "256", False, "range:1:1000000",
     "1..1000000", "Всплеск выдачи bootstrap"),
    ("web.limits", "new_sessions_burst", "u32", "128", False, "range:1:1000000",
     "1..1000000", "Всплеск создания сессий"),
    ("web.limits", "new_streams_burst", "u32", "512", False, "range:1:1000000",
     "1..1000000", "Всплеск создания logical streams"),

    # ── web.limits.wildcard ───────────────────────────────────────────────
    ("web.limits.wildcard", "max_rules", "usize", "32", False, "range:1:65536",
     "положительное число", "Максимум суффиксных селекторов и catch-all"),
    ("web.limits.wildcard", "max_profiles_per_request", "usize", "256", False, "range:1:65536",
     "не больше cold_hmac_burst", "Максимум профилей для холодного запроса wildcard"),
    ("web.limits.wildcard", "cache_hosts", "usize", "256", False, "range:0:1048576",
     "0 — без хранения", "Размер положительного кэша доменов wildcard"),
    ("web.limits.wildcard", "cache_bytes", "usize", "8388608", False, "range:1:4294967296",
     "байты", "Бюджет памяти кэша wildcard, включая вытесненные записи в работе"),
    ("web.limits.wildcard", "cold_hmac_per_minute", "u32", "1000000", False, "range:1:4294967295",
     "вычисления в минуту", "Устойчивый бюджет холодных HMAC для wildcard"),
    ("web.limits.wildcard", "cold_hmac_burst", "u32", "65536", False, "range:1:4294967295",
     "не меньше max_profiles_per_request", "Допустимый всплеск холодных HMAC"),
]

CATALOG = C

# Порядок секций в меню (как _EXPERT_SECTIONS у MTProxyL)
EXPERT_SECTIONS = [
    "general", "general.modes", "general.links", "general.telemetry",
    "network", "server", "server.listeners", "server.conntrack_control",
    "server.api", "timeouts", "censorship", "censorship.tls_fetch",
    "access", "logging", "web", "web.limits", "web.limits.wildcard",
    "web.timeouts", "web.retry_jitter", "web.debug",
]

# ══════════════════════════════════════════════════════════════════════════════
#  ВАЛИДАТОРЫ (порт bash-валидаторов MTProxyL)
# ══════════════════════════════════════════════════════════════════════════════
_IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")

def _v_bool(v: str) -> Optional[str]:
    if v in ("true", "false"):
        return None
    return "Допустимо: true или false"

def _v_range(v: str, lo: int, hi: int) -> Optional[str]:
    if not re.fullmatch(r"-?\d+", v or ""):
        return "Должно быть целым числом"
    if not (lo <= int(v) <= hi):
        return f"Диапазон: {lo}..{hi}"
    return None

def _v_url(v: str) -> Optional[str]:
    if not re.match(r"^https?://", v or ""):
        return "Должно начинаться с http:// или https://"
    return None

def _v_ipv4(v: str) -> Optional[str]:
    if _IPV4_RE.match(v or "") and all(0 <= int(o) <= 255 for o in v.split(".")):
        return None
    return "Некорректный IPv4-адрес"

def _v_ipport(v: str) -> Optional[str]:
    if ":" not in (v or ""):
        return "Формат: HOST:PORT (порт 1..65535)"
    host, _, port = v.rpartition(":")
    if not host:
        return "Хост не может быть пустым"
    if not re.fullmatch(r"\d+", port) or not (1 <= int(port) <= 65535):
        return "Формат: HOST:PORT (порт 1..65535)"
    return None

def _v_nonempty(v: str) -> Optional[str]:
    return None if (v or "").strip() else "Значение не может быть пустым"

def _v_cidr_list(v: str) -> Optional[str]:
    inner = re.sub(r"\s", "", v or "")
    if not inner:
        return None
    if inner.startswith("[") or inner.endswith("]") or '"' in inner:
        return "Без скобок и кавычек: 127.0.0.1/32,::1/128"
    for item in inner.split(","):
        if not item:
            return "Пустой элемент списка"
        if "/" not in item:
            return f"Нужна длина префикса: {item}/32"
        addr, _, ln = item.rpartition("/")
        if not re.fullmatch(r"\d+", ln):
            return f"Некорректная длина префикса: {item}"
        ln_i = int(ln)
        if ":" in addr:
            if ln_i > 128:
                return f"Для IPv6 префикс не больше 128: {item}"
            if not re.fullmatch(r"[0-9a-fA-F:]+", addr):
                return f"Некорректный IPv6: {item}"
        else:
            if ln_i > 32:
                return f"Для IPv4 префикс не больше 32: {item}"
            err = _v_ipv4(addr)
            if err:
                return f"Некорректный IPv4: {item}"
    return None

def _v_octal_perm(v: str) -> Optional[str]:
    if re.fullmatch(r"0[0-7]{3}", v or ""):
        return None
    return "Формат: 0666, 0777, 0600 и т.д."

def _v_ad_tag(v: str) -> Optional[str]:
    if not v:
        return None
    if re.fullmatch(r"[0-9a-fA-F]{32}", v or ""):
        return None
    return "Должно быть ровно 32 hex-символа или пустым"

def _v_client_mss(v: str) -> Optional[str]:
    if v in ("", "extreme-low", "tspu", "2in8"):
        return None
    if re.fullmatch(r"\d+", v or "") and 88 <= int(v) <= 4096:
        return None
    return "Допустимо: extreme-low, tspu, 2in8 или число 88..4096"

def _v_web_carriers(v: str) -> Optional[str]:
    if v == "false":
        return None
    if not (v or "").strip():
        return "Допустимо: false или список carrier через запятую"
    seen: list[str] = []
    for c in re.split(r"[,\s]+", v.strip()):
        if not c:
            continue
        if c not in ("https", "https-lanes", "websocket", "websocket-lanes"):
            return f"Неизвестный carrier: {c}"
        if c in seen:
            return f"Повтор carrier: {c}"
        seen.append(c)
    return None

def _v_tls_domain(v: str) -> Optional[str]:
    if not v:
        return "Домен не может быть пустым"
    if re.search(r"\s", v):
        return "Домен не может содержать пробелы"
    if "/" in v:
        return "Домен не может содержать /"
    if "." not in v:
        return "Домен должен содержать точку"
    return None

def _v_domain_list(v: str) -> Optional[str]:
    if not (v or "").strip():
        return "Список доменов не может быть пустым"
    for d in (v or "").split(","):
        d = d.strip()
        if not d:
            return "Пустой элемент списка"
        err = _v_tls_domain(d)
        if err:
            return f"{d}: {err}"
    return None

def _v_synlimit(v: str) -> Optional[str]:
    if v in ("false", "iptables", "nftables"):
        return None
    return "Допустимо: false, iptables или nftables"

def _v_rpc_proxy_req(v: str) -> Optional[str]:
    if v == "0":
        return None
    if re.fullmatch(r"\d+", v or "") and 10 <= int(v) <= 300:
        return None
    return "Допустимо: 0 или 10..300"

def _v_f32_0_1(v: str) -> Optional[str]:
    try:
        f = float(v)
    except ValueError:
        return "Должно быть числом 0.0..1.0"
    if 0.0 <= f <= 1.0:
        return None
    return "Диапазон: 0.0..1.0"


def validate_value(validator: str, value: str) -> Optional[str]:
    """Прогнать значение через валидатор каталога. None = Ok."""
    if not validator:
        return None
    if validator == "bool":
        return _v_bool(value)
    if validator == "url":
        return _v_url(value)
    if validator == "ipv4":
        return _v_ipv4(value)
    if validator == "ipport":
        return _v_ipport(value)
    if validator in ("path", "nonempty"):
        return _v_nonempty(value)
    if validator == "any":
        return None
    if validator == "range:1:65535" and value == "":
        # u16 с пустым дефолтом (general.links.public_port) — пропускаем
        return None
    if validator.startswith("range:"):
        parts = validator.split(":")
        try:
            lo, hi = int(parts[1]), int(parts[2])
        except (ValueError, IndexError):
            return None
        return _v_range(value, lo, hi)
    if validator.startswith("enum:"):
        opts = validator[len("enum:"):].split(",")
        if value in opts:
            return None
        return "Допустимые значения: " + " ".join(opts)
    if validator.startswith("custom:"):
        fn = {
            "ad_tag": _v_ad_tag,
            "client_mss": _v_client_mss,
            "web_carriers": _v_web_carriers,
            "tls_domain": _v_tls_domain,
            "domain_list": _v_domain_list,
            "cidr_list": _v_cidr_list,
            "synlimit": _v_synlimit,
            "rpc_proxy_req": _v_rpc_proxy_req,
            "f32_0_1": _v_f32_0_1,
            "octal_perm": _v_octal_perm,
            "ipport": _v_ipport,
        }.get(validator[len("custom:"):])
        return fn(value) if fn else None
    return None

# ══════════════════════════════════════════════════════════════════════════════
#  ПОИСК ПО КАТАЛОГУ
# ══════════════════════════════════════════════════════════════════════════════
def expert_find(section: str, key: str) -> Optional[tuple]:
    """Найти запись каталога: (section, key, type, default, hot, validator, hint, desc)."""
    for e in CATALOG:
        if e[0] == section and e[1] == key:
            return e
    return None

def expert_keys_of_section(section: str) -> list[str]:
    return [e[1] for e in CATALOG if e[0] == section]

def expert_entries_of_section(section: str) -> list[tuple]:
    return [e for e in CATALOG if e[0] == section]

# ══════════════════════════════════════════════════════════════════════════════
#  ЗНАЧЕНИЕ В ФОРМЕ TOML
# ══════════════════════════════════════════════════════════════════════════════
def expert_toml_value(entry: Optional[tuple], value: str) -> str:
    """Значение оверрайда в виде TOML-литерала — по типу из каталога."""
    if entry is None:
        # параметр вне каталога: bool/число как есть, остальное в кавычки
        if value in ("true", "false") or re.fullmatch(r"-?\d+(\.\d+)?", value):
            return value
        return '"' + value.replace('"', '\\"') + '"'
    typ = entry[2]
    if typ in ("bool", "u8", "u16", "u32", "u64", "usize", "f32"):
        return value
    if typ == "string":
        return '"' + value.replace('"', '\\"') + '"'
    if typ in ("string[]",):
        items = [x.strip() for x in value.split(",") if x.strip()]
        return "[" + ", ".join('"' + x.replace('"', '\\"') + '"' for x in items) + "]"
    if typ == "carrier_list":
        if value == "false":
            return "false"
        items = [x.strip() for x in value.split(",") if x.strip()]
        return "[" + ", ".join('"' + x + '"' for x in items) + "]"
    # enum и прочее — строка в кавычках (unknown_sni_action = "drop")
    return '"' + value.replace('"', '\\"') + '"'

# ══════════════════════════════════════════════════════════════════════════════
#  ХРАНИЛИЩЕ ОВЕРРАЙДОВ (секция|ключ|значение)
# ══════════════════════════════════════════════════════════════════════════════
def expert_overrides_load() -> list[tuple[str, str, str]]:
    if not OVERRIDES_FILE.exists():
        return []
    out: list[tuple[str, str, str]] = []
    for line in OVERRIDES_FILE.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("|")
        if len(parts) < 3:
            continue
        out.append((parts[0], parts[1], "|".join(parts[2:])))
    return out

def expert_overrides_count() -> int:
    return len(expert_overrides_load())

def expert_override_value(section: str, key: str) -> Optional[str]:
    for s, k, v in expert_overrides_load():
        if s == section and k == key:
            return v
    return None

def expert_override_save(section: str, key: str, value: str) -> None:
    """Сохранить/заменить оверрайд (атомарно, рядом с целевым файлом)."""
    OVERRIDES_FILE.parent.mkdir(parents=True, exist_ok=True)
    rows = [(s, k, v) for (s, k, v) in expert_overrides_load()
            if not (s == section and k == key)]
    rows.append((section, key, value))
    tmp = OVERRIDES_FILE.with_suffix(".tmp")
    tmp.write_text("".join(f"{s}|{k}|{v}\n" for s, k, v in rows))
    tmp.chmod(0o600)
    tmp.replace(OVERRIDES_FILE)

def expert_override_delete(section: str, key: str) -> None:
    if not OVERRIDES_FILE.exists():
        return
    rows = [(s, k, v) for (s, k, v) in expert_overrides_load()
             if not (s == section and k == key)]
    tmp = OVERRIDES_FILE.with_suffix(".tmp")
    tmp.write_text("".join(f"{s}|{k}|{v}\n" for s, k, v in rows))
    tmp.chmod(0o600)
    tmp.replace(OVERRIDES_FILE)

def expert_overrides_clear() -> None:
    OVERRIDES_FILE.unlink(missing_ok=True)

# ══════════════════════════════════════════════════════════════════════════════
#  ПРИМЕНЕНИЕ: СЛИЯНИЕ ОВЕРРАЙДОВ В TELEMT.TOML
# ══════════════════════════════════════════════════════════════════════════════
_RE_KEY_LINE = re.compile(r"^(\s*)([^=]+?)\s*=\s*(.*)$")

def _section_header(line: str) -> str:
    """'[general.modes]' → 'general.modes'; '[[server.listeners]]' → '[[server.listeners]]'."""
    s = line.strip()
    if s.startswith("[[") and s.endswith("]]"):
        return s
    if s.startswith("[") and s.endswith("]"):
        return s[1:-1]
    return ""

def _merge_key_into_lines(lines: list[str], section: str, key: str,
                          toml_value: str) -> list[str]:
    """
    Заменить/вставить `key = toml_value` строго внутри секции section.
    [[server.listeners]] — первый блок массива. Секции нет — дописать в конец.
    Всё прочее (чужие ключи, юзеры, dc_overrides) не трогается.
    """
    want_array = (section == "server.listeners")
    key_quoted = key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else '"' + key + '"'

    def _hdr_of(s: str):
        # '[general.modes]' → ('general.modes', False);
        # '[[server.listeners]]' → ('server.listeners', True)
        if s.startswith("[[") and s.endswith("]]"):
            return (s[2:-2], True)
        if s.startswith("[") and s.endswith("]"):
            return (s[1:-1], False)
        return None

    out: list[str] = []
    in_target = False        # мы внутри целевой секции (или её массива)
    seen_header = False      # целевая секция вообще встретилась
    done = False             # ключ уже записан
    used_array_block = False # первый [[...]]-блок уже закрыт ключом

    for line in lines:
        stripped = line.strip()
        hdr = _hdr_of(stripped) if stripped.startswith("[") else None
        if hdr is not None:
            if in_target and not done:
                # выходим из секции без ключа — вставляем в хвост секции
                out.append(f"{key_quoted} = {toml_value}")
                done = True
                if want_array:
                    used_array_block = True
            in_target = (hdr[0] == section and hdr[1] == want_array) \
                and not (want_array and used_array_block)
            if in_target:
                seen_header = True
            out.append(line)
            continue
        if in_target and not done:
            m = _RE_KEY_LINE.match(line)
            if m and m.group(2).strip().strip('"') == key:
                # заменяем существующий ключ (первое вхождение в секции)
                out.append(f"{m.group(1)}{key_quoted} = {toml_value}")
                done = True
                if want_array:
                    used_array_block = True
                continue
        out.append(line)

    if not done:
        if seen_header:
            # секция дошла до конца файла — дописываем ключ в хвост
            out.append(f"{key_quoted} = {toml_value}")
        else:
            # секции нет — дописать [section] (или [[...]]) в конец файла
            if out and out[-1].strip() != "":
                out.append("")
            out.append(f"[[{section}]]" if want_array else f"[{section}]")
            out.append(f"{key_quoted} = {toml_value}")
    return out

def expert_apply(apply_service: bool = True) -> tuple[bool, str]:
    """
    Применить все оверрайды из expert.conf к telemt.toml.

    Возвращает (ok, сообщение). Перед записью — бэкап; после — touch mtime
    (хотрелоад движка смотрит на mtime). Если все оверрайды hot-reload →
    SIGHUP; если хоть один ✘ и apply_service — предлагаем перезапуск
    (без вопроса не перезапускаем — функцию вызывают и из cron/тестов).
    """
    overrides = expert_overrides_load()
    if not overrides:
        return True, "Оверрайдов нет — применять нечего."
    if not CONFIG_FILE.exists():
        return False, f"Не найден {CONFIG_FILE} — Telemt не установлен?"

    needs_restart = False
    unknown: list[str] = []
    merged = CONFIG_FILE.read_text().splitlines()
    for section, key, value in overrides:
        entry = expert_find(section, key)
        if entry is None:
            unknown.append(f"[{section}] {key}")
            if not (value in ("true", "false") or re.fullmatch(r"-?\d+(\.\d+)?", value)):
                pass  # строка — ок, дальше только форма
            if "|" in value:
                return False, f"[{section}] {key}: значение не может содержать '|'"
            needs_restart = True  # вне каталога — ручаться за hot-reload нечем
        else:
            if not entry[4]:
                needs_restart = True
        toml_value = expert_toml_value(entry, value)
        merged = _merge_key_into_lines(merged, section, key, toml_value)

    # бэкап + атомарная запись + touch (SIGHUP-хотрелоад смотрит mtime)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = CONFIG_FILE.with_name(CONFIG_FILE.name + f".backup-{ts}")
    backup.write_text(CONFIG_FILE.read_text())
    backup.chmod(0o640)
    tmp = CONFIG_FILE.with_suffix(".toml.tmp")
    tmp.write_text("\n".join(merged) + "\n")
    tmp.chmod(0o640)
    tmp.replace(CONFIG_FILE)
    now = time.time()
    os.utime(CONFIG_FILE, (now, now))

    note = ""
    if unknown:
        note = " Вне каталога (применены как есть): " + ", ".join(unknown)

    tail = " Нужен перезапуск движка (есть параметры без hot-reload)." \
        if needs_restart else ""

    if not apply_service:
        return True, f"Записано {len(overrides)} оверрайд(ов).{tail}{note}"

    # сервисная часть: hot-reload или рестарт
    if needs_restart:
        return True, f"Записано {len(overrides)} оверрайд(ов), нужен перезапуск \
движка (есть параметры без hot-reload).{note}"
    try:
        subprocess.run(["systemctl", "kill", "-s", "HUP", SERVICE_NAME],
                       capture_output=True, timeout=15)
        return True, f"Записано {len(overrides)} оверрайд(ов), движку отправлен SIGHUP.{note}"
    except Exception as e:
        return True, f"Записано {len(overrides)} оверрайд(ов), SIGHUP не удался: {e}{note}"

def expert_apply_now(ask_user: bool = True) -> None:
    """Применить с диалогом: при необходимости рестарта — спросить."""
    ok, msg = expert_apply(apply_service=False)
    if ok:
        _box_row(); _box_ok(msg)
    else:
        _box_row(); _box_err(msg)
    if not CONFIG_FILE.exists():
        return
    # нужен ли рестарт — спрашиваем только при ask_user
    needs_restart = any(
        (e is None or not e[4]) for e in (
            expert_find(s, k) for (s, k, _) in expert_overrides_load()
        )
    )
    if needs_restart and ask_user:
        _box_row()
        _box_warn("Есть параметры без hot-reload: в памяти движка останутся старые")
        _box_warn("значения до полного перезапуска.")
        ans = proto_ask(f"{CYAN}Перезапустить telemt сейчас? [y/N]: {NC}", default="N", c=True)
        if ans.strip().lower() in ("y", "yes", "д", "да"):
            r = subprocess.run(["systemctl", "restart", SERVICE_NAME],
                                capture_output=True, text=True, timeout=60)
            if r.returncode == 0:
                _box_ok("Движок перезапущен.")
            else:
                _box_err(f"Перезапуск не удался: {r.stderr.strip()[:200]}")
    else:
        try:
            subprocess.run(["systemctl", "kill", "-s", "HUP", SERVICE_NAME],
                           capture_output=True, timeout=15)
            _box_info("SIGHUP отправлен (все оверрайды hot-reload).")
        except Exception:
            pass

# ══════════════════════════════════════════════════════════════════════════════
#  РАМКИ (идиомы telemt_*-модулей)
# ══════════════════════════════════════════════════════════════════════════════
_BOX_W = 66

def _box_top(title: str = "") -> None:
    print(f"{CYAN}╔{'═' * _BOX_W}╗{NC}")
    if title:
        pad = _BOX_W - _wlen(title)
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
    (box_renderer._box_row_fit): срезка text[:cut] по plain-индексу резала
    ANSI-коды — инцидент 02.12.2026."""
    from chimera.modules.box_renderer import _box_row_fit
    for ln in _box_row_fit(text, _BOX_W):
        pad = max(0, _BOX_W - _wlen(ln))
        print(f"{CYAN}║{NC}{ln}{chr(32) * pad}{CYAN}║{NC}")


def _box_wrap(text: str, indent: str = "  ") -> None:
    max_w = _BOX_W
    words = _plain(text).split()
    line, line_w = indent, _wlen(indent)
    indent_w = _wlen(indent)
    for word in words:
        ww = _wlen(word)
        sep_w = 1 if line_w > indent_w else 0
        if line_w + sep_w + ww > max_w:
            pad = max(0, max_w - line_w)
            print(f"{CYAN}║{NC}{line}{chr(32) * pad}{CYAN}║{NC}")
            line, line_w = indent + word, indent_w + ww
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

def _box_err(msg: str) -> None:
    _box_row(f"  {RED}✗{NC}  {msg}")

def _box_item(key: str, label: str) -> None:
    kc = RED + BOLD if key == "0" else WHITE + BOLD
    _box_row(f"  {DIM}[{NC}{kc}{key}{NC}{DIM}]{NC}  {label}")

def _pause() -> None:
    try:
        input(f"\n{CYAN}Enter — продолжить...{NC}")
    except EOFError:
        print()

# ══════════════════════════════════════════════════════════════════════════════
#  ПУБЛИЧНЫЙ API: СТАТУС-СТРОКА + МЕНЮ
# ══════════════════════════════════════════════════════════════════════════════
def expert_status_line() -> str:
    n = expert_overrides_count()
    if n == 0:
        return f"{DIM}каталог {len(CATALOG)} параметров, оверрайдов нет{NC}"
    hot = sum(1 for (s, k, _) in expert_overrides_load()
              if (e := expert_find(s, k)) is not None and e[4])
    cold = n - hot
    if cold:
        return f"{BOLD}{n}{NC} оверрайд(ов)  {YELLOW}({cold} без hot-reload){NC}"
    return f"{BOLD}{n}{NC} оверрайд(ов), все hot-reload ✔"


def _current_value_from_config(section: str, key: str) -> Optional[str]:
    """Текущее значение ключа из telemt.toml (сырое, после '='), None если нет."""
    if not CONFIG_FILE.exists():
        return None
    want_header = f"[{section}]"
    in_sec = False
    for line in CONFIG_FILE.read_text().splitlines():
        s = line.strip()
        if s.startswith("["):
            in_sec = s == want_header
            continue
        if in_sec:
            m = _RE_KEY_LINE.match(line)
            if m and m.group(2).strip().strip('"') == key:
                return m.group(3).strip()
    return None


# ══════════════════════════════════════════════════════════════════════════════
#  ПАГИНАЦИЯ + ПЕРЕКЛЮЧАТЕЛИ (инцидент 03.12.2026: «как перейти на следующую
#  страницу?» / «не понятно, как задаются параметры»). Секции длиннее 24 строк
#  листаются клавишами [+]/[-]; параметр выбирается НОМЕРОМ строки (ввод ключа
#  с клавиатуры убран); bool/enum/synlimit редактируются переключателями
#  «Включить/Выключить» и нумерованным выбором — без свободного ввода.
# ══════════════════════════════════════════════════════════════════════════════
_PAGE = 24  # параметров на странице (бокс ~30 строк с шапкой и меню)


def _choice_options(entry: Optional[tuple]) -> Optional[list]:
    """Закрытое множество значений параметра → [(value, label), …].

    bool → переключатели Включить/Выключить; enum:* и custom:synlimit →
    нумерованный выбор. None — свободный ввод (пути/URL/числа/списки).
    """
    if entry is None:
        return None
    typ, validator = entry[2], entry[5]
    if typ == "bool" or validator == "bool":
        return [("true", "Включить"), ("false", "Выключить")]
    if validator.startswith("enum:"):
        opts = validator[len("enum:"):].split(",")
        return [(o, o) for o in opts]
    if validator == "custom:synlimit":
        return [("false", "Выключить"),
                ("iptables", "iptables"), ("nftables", "nftables")]
    return None


def _bool_state(value: Optional[str]) -> str:
    """"true"/"false" → «вкл»/«выкл»; иное — как есть (мусор из конфига виден)."""
    v = str(value).strip().lower() if value is not None else ""
    if v == "true":
        return "вкл"
    if v == "false":
        return "выкл"
    return str(value) if value is not None else ""


def _menu_section(section: str) -> None:
    """Браузер параметров одной секции каталога: страницы по _PAGE
    ([+] / [-]), выбор параметра номером строки, bool/enum — переключатели."""
    import os as _os
    from chimera.modules.box_renderer import paginate
    page = 0
    while True:
        _os.system("clear")
        entries = expert_entries_of_section(section)
        over = {k: v for (s, k, v) in expert_overrides_load() if s == section}
        hot_cnt = sum(1 for e in entries if e[4])
        start, end, total_pages = paginate(len(entries), page, _PAGE)
        page_rows = entries[start:end]
        page = start // _PAGE  # зажать после укоротившегося списка

        _box_top(f"ЭКСПЕРТ  •  [{section}]")
        _box_row()
        pg_s = f",  страница {page + 1}/{total_pages}" if total_pages > 1 else ""
        _box_info(f"{len(entries)} параметров, hot-reload: {hot_cnt}, "
                  f"оверрайдов секции: {len(over)}{pg_s}")
        _box_row()
        _box_row(f"  {DIM}{'№':<3}{'ключ':<34} значение (конфиг | оверрайд){NC}")
        _box_row(f"  {DIM}{'─' * 62}{NC}")
        for i, e in enumerate(page_rows, start=1):
            key, typ, dflt, hot = e[1], e[2], e[3], e[4]
            mark = f"{GREEN}✔{NC}" if hot else f"{RED}✘{NC}"
            cur = over.get(key)
            if cur is None:
                cur = _current_value_from_config(section, key)
            is_bool = typ == "bool" or e[5] == "bool"
            if is_bool:
                shown_val = _bool_state(cur if cur is not None else dflt)
            else:
                shown_val = cur if cur is not None else dflt
            val = f"{BOLD}{shown_val}{NC}" if cur is not None else f"{DIM}{shown_val}{NC}"
            src = "ovr" if key in over else "cfg" if cur is not None else "def"
            kshort = key if len(key) <= 32 else key[:29] + "…"
            _box_row(f"  {DIM}{i:>2}{NC}  {kshort:<32} {val} {DIM}[{src}]{NC} {mark}")
        rest = len(entries) - end
        if rest > 0:
            _box_row(f"  {DIM}… и ещё {rest} (страница {page + 1}/{total_pages}){NC}")
        _box_row()
        _box_sep()
        n_rows = len(page_rows)
        if total_pages > 1:
            _box_item("+", "→   Следующая страница")
            _box_item("-", "←   Предыдущая страница")
        _box_row(f"  {DIM}[{NC}{WHITE}{BOLD}1-{n_rows}{NC}{DIM}]"
                 f"{NC}  ✏️  Выбрать параметр (переключатели вкл/выкл)")
        _box_item("A", "⚡  Применить оверрайды к telemt.toml")
        _box_item("D", "🗑️   Удалить оверрайд секции (номер параметра)")
        _box_item("0", "← Назад к списку секций")
        _box_bot(); print()
        try:
            ch = proto_ask(f"{CYAN}Выбор: {NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "0":
            return
        if ch in ("+", "="):          # '=' — та же клавиша без Shift
            if page + 1 < total_pages:
                page += 1
        elif ch in ("-", "_"):
            if page > 0:
                page -= 1
        elif ch == "a":
            expert_apply_now()
            _pause()
        elif ch == "d":
            if not over:
                _box_row(); _box_info("В секции нет оверрайдов."); _pause()
            else:
                n = proto_ask(f"{CYAN}Номер параметра (1-{n_rows}): {NC}",
                              c=True).strip()
                if n.isdigit() and 1 <= int(n) <= n_rows:
                    key = page_rows[int(n) - 1][1]
                    if key in over:
                        expert_override_delete(section, key)
                        _box_row()
                        _box_ok(f"Оверрайд [{section}] {key} удалён "
                                f"(конфиг не тронут).")
                    else:
                        _box_row()
                        _box_warn(f"У параметра №{n} ({key}) нет оверрайда.")
                    _pause()
                elif n:
                    _box_row()
                    _box_warn(f"Нужно число 1-{n_rows} — номер строки на странице.")
                    _pause()
        elif ch.isdigit() and 1 <= int(ch) <= n_rows:
            _edit_param(section, page_rows[int(ch) - 1][1])


def _edit_param(section: str, key: str) -> None:
    entry = expert_find(section, key)
    if entry is None:
        _box_row(); _box_warn(f"[{section}] {key} — вне каталога.")
        _box_info("Сырой параметр: применим с проверкой формы, hot-reload не гарантируется.")
        ans = proto_ask(f"{CYAN}Продолжить? [y/N]: {NC}", default="N", c=True)
        if ans.strip().lower() not in ("y", "yes", "д", "да"):
            return
    _box_row()
    cur_over = cur_cfg = None
    if entry is not None:
        cur_over = expert_override_value(section, key)
        cur_cfg = _current_value_from_config(section, key)
        _box_row(f"  {BOLD}{section}.{key}{NC}")
        _box_wrap(entry[7], indent="  ")
        _box_row()
        _box_kv_row("Тип:", entry[2])
        _box_kv_row("Дефолт:", entry[3])
        _box_kv_row("Hot-reload:", ("✔ SIGHUP" if entry[4] else "✘ только рестарт"))
        _box_kv_row("Формат:", entry[6])
        if cur_cfg is not None:
            _box_kv_row("В конфиге:", cur_cfg)
        if cur_over is not None:
            _box_kv_row("Оверрайд:", f"{BOLD}{cur_over}{NC}")
        _box_row()

    opts = _choice_options(entry) if entry is not None else None
    if opts:
        # ── переключатели: закрытое множество — без ввода с клавиатуры ──────
        eff = cur_over if cur_over is not None else (
            cur_cfg if cur_cfg is not None else entry[3])
        eff_norm = str(eff).strip().lower()
        if entry[2] == "bool" or entry[5] == "bool":
            state = _bool_state(eff)
            state_col = GREEN if state == "вкл" else YELLOW
            _box_row(f"  Текущее:  {BOLD}{state_col}"
                     f"{'ВКЛЮЧЕН' if state == 'вкл' else 'ВЫКЛЮЧЕН'}{NC} "
                     f"{DIM}({eff_norm}){NC}")
        else:
            _box_row(f"  Текущее:  {BOLD}{eff}{NC}")
        _box_row()
        for n, (val, label) in enumerate(opts, start=1):
            active = "● " if val == eff_norm else "  "
            _box_row(f"  {DIM}[{NC}{WHITE}{BOLD}{n}{NC}{DIM}]{NC} "
                     f"{GREEN if val == eff_norm else ''}{active}{label}{NC}"
                     f"  {DIM}({val}){NC}")
        if cur_over is not None:
            _box_item("X", "↩   Сбросить к дефолту (удалить оверрайд)")
        _box_item("0", "← Отмена")
        _box_bot(); print()
        try:
            ch = proto_ask(f"{CYAN}Выбор: {NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if not ch or ch == "0":
            return
        if ch == "x" and cur_over is not None:
            expert_override_delete(section, key)
            _box_row()
            _box_ok(f"Оверрайд [{section}] {key} удалён — вернётся "
                    f"значение из telemt.toml (или дефолт).")
            _pause()
            return
        if ch.isdigit() and 1 <= int(ch) <= len(opts):
            value = opts[int(ch) - 1][0]
            expert_override_save(section, key, value)
            _box_row()
            _box_ok(f"Оверрайд сохранён: [{section}] {key} = {value}")
            _box_info("В telemt.toml попадает при «Применить оверрайды».")
            _pause()
        elif ch.isdigit():
            _box_row()
            _box_warn(f"Нужно число 1-{len(opts)}.")
            _pause()
        return

    # ── свободный ввод: пути/URL/числа/списки (валидатор каталога) ──────────
    value = proto_ask(f"{CYAN}Новое значение (пусто = отмена): {NC}", c=True).strip()
    if not value:
        return
    entry_full = entry
    validator = entry_full[5] if entry_full else ""
    err = validate_value(validator, value)
    if err:
        _box_row(); _box_err(f"Значение отклонено: {err}")
        _pause()
        return
    expert_override_save(section, key, value)
    _box_row(); _box_ok(f"Оверрайд сохранён: [{section}] {key} = {value}")
    _box_info("В telemt.toml попадает при «Применить оверрайды».")
    _pause()

def _box_kv_row(key: str, val: str, kw: int = 14) -> None:
    _box_row(f"  {DIM}{key:<{kw}}{NC} {val}")


def expert_menu() -> None:
    """Точка входа: список секций каталога. Ctrl+C — назад."""
    while True:
        import os as _os
        _os.system("clear")
        n_over = expert_overrides_count()
        _box_top("ЭКСПЕРТ-КАТАЛОГ TELEMT")
        _box_row()
        _box_info(f"{len(CATALOG)} параметров в {len(EXPERT_SECTIONS)} секциях "
                  f"(порт каталога MTProxyL). Оверрайдов: {n_over}.")
        _box_row()
        if n_over:
            _box_warn("Оверрайды применяются к telemt.toml кнопкой [A] — не забудьте.")
            _box_row()
        # Две колонки (10 строк вместо 20): меню с закрывающей ╚══╝
        # помещается в ~30-строчный терминал (инцидент 02.12.2026 — список
        # в одну колонку выталкивал низ рамки за экран: «нет закрывающего
        # бокса»). Длинные имена секций усекаются до 19 символов.
        _secs = [(sec, len(expert_keys_of_section(sec)),
                  sum(1 for (s, _, _) in expert_overrides_load() if s == sec))
                 for sec in EXPERT_SECTIONS]
        _half = (len(_secs) + 1) // 2
        for r in range(_half):
            cells = []
            for idx in (r, r + _half):
                if idx >= len(_secs):
                    continue
                sec, cnt, ovr = _secs[idx]
                key = f"{idx + 1:>2}"
                ov_s = f" {YELLOW}[{ovr}]{NC}" if ovr else ""
                cells.append(f"  {DIM}[{NC}{WHITE}{BOLD}{key}{NC}{DIM}]{NC} "
                             f"{sec[:19]:<19} {DIM}{cnt:>3}п{NC}{ov_s}")
            _box_row("  ".join(cells))
        _box_row()
        _box_sep()
        _box_item("A", "⚡  Применить все оверрайды к telemt.toml")
        _box_item("R", "📝  Сырой параметр вне каталога (секция/ключ/значение)")
        _box_item("L", "📋  Показать активные оверрайды")
        _box_item("C", "🗑️   Снести ВСЕ оверрайды (с подтверждением)")
        _box_item("0", "← Назад в меню Telemt")
        _box_bot(); print()
        try:
            ch = proto_ask(f"{CYAN}Выбор [1-20/A/R/L/C/0]: {NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "0":
            return
        if ch == "a":
            expert_apply_now()
            _pause()
        elif ch == "r":
            _raw_param()
        elif ch == "l":
            _list_overrides()
        elif ch == "c":
            ans = proto_ask(f"{RED}Снести ВСЕ оверрайды? [y/N]: {NC}", default="N", c=True)
            if ans.strip().lower() in ("y", "yes", "д", "да"):
                expert_overrides_clear()
                _box_row(); _box_ok("Все оверрайды удалены (конфиг не тронут).")
                _pause()
        elif ch.isdigit() and 1 <= int(ch) <= len(EXPERT_SECTIONS):
            _menu_section(EXPERT_SECTIONS[int(ch) - 1])


def _raw_param() -> None:
    """Сырой параметр вне каталога — форма проверяется, семантика на страхе оператора."""
    _box_row()
    section = proto_ask(f"{CYAN}Секция (напр. my.feature): {NC}", c=True).strip()
    if not section:
        return
    key = proto_ask(f"{CYAN}Ключ (без точек-путей, напр. my_key): {NC}", c=True).strip()
    if not key:
        return
    value = proto_ask(f"{CYAN}Значение: {NC}", c=True).strip()
    if not value:
        return
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", section):
        _box_err("Секция: буквы, цифры, точка, дефис и подчёркивание"); _pause(); return
    if "|" in key or "'" in key or '"' in key or not key or re.search(r"\s", key):
        _box_err("Ключ не может содержать пробелы, кавычки или '|'"); _pause(); return
    if "|" in value:
        _box_err("Значение не может содержать '|' — разделитель в файле оверрайдов"); _pause(); return
    expert_override_save(section, key, value)
    _box_row(); _box_ok(f"Сохранён сырой оверрайд [{section}] {key} = {value}")
    _box_warn("Параметр вне каталога: движок может его не знать — проверьте лог после применения.")
    _pause()


def _list_overrides() -> None:
    import os as _os
    from chimera.modules.box_renderer import paginate
    overrides = expert_overrides_load()
    page = 0
    while True:
        _os.system("clear")
        _box_top("АКТИВНЫЕ ОВЕРРАЙДЫ  •  expert.conf")
        _box_row()
        if not overrides:
            _box_info("Оверрайдов нет — telemt.toml полностью под управлением Chimera.")
            _box_row(); _box_bot(); _pause(); return
        start, end, total_pages = paginate(len(overrides), page, _PAGE)
        page = start // _PAGE
        if total_pages > 1:
            _box_info(f"Всего: {len(overrides)}  •  страница {page + 1}/{total_pages}")
        for s, k, v in overrides[start:end]:
            entry = expert_find(s, k)
            mark = ""
            if entry is None:
                mark = f"  {YELLOW}(вне каталога){NC}"
            elif not entry[4]:
                mark = f"  {RED}(✘ рестарт){NC}"
            else:
                mark = f"  {GREEN}(✔ hot){NC}"
            vshort = v if len(v) <= 28 else v[:25] + "…"
            _box_row(f"  {DIM}[{s}]{NC} {BOLD}{k}{NC} = {CYAN}{vshort}{NC}{mark}")
        rest = len(overrides) - end
        if rest > 0:
            _box_row(f"  {DIM}… и ещё {rest} (страница {page + 1}/{total_pages}){NC}")
        _box_row()
        _box_sep()
        if page + 1 < total_pages:
            _box_info("Enter — следующая страница, Q — выход.")
        else:
            _box_info(f"Всего: {len(overrides)}. Применение — кнопка [A] в меню каталога.")
        _box_bot()
        if page + 1 >= total_pages:
            _pause(); return
        try:
            ans = input(f"{CYAN}Enter — далее / Q — выход: {NC}").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if ans == "q":
            return
        page += 1
