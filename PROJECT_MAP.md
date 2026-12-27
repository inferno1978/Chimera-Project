# Chimera Project — Карта проекта

Полная карта всех модулей `chimera/modules/` (147 файлов) + `_core.py`.

`_core.py` (8 093 строк) — ядро установщика: глобальное состояние, главный orchestrator `main_menu()`, `_load_state_into_globals()`, функции которые мутируют много globals (AWG, chain multi-node, install orchestration). Все модули ниже обращаются к ядру через `_core_module()` lazy binding.

---

> 🗺️ **Объём:** строки с описанием длиннее одного предложения сокращены
> (маркер ↴) — полные описания в [`docs/map/MODULE_DETAILS.md`](docs/map/MODULE_DETAILS.md);
> история фич — в [`docs/HISTORY.md`](docs/HISTORY.md), архивы changelog — в
> [`docs/changelog/`](docs/changelog/).


## 1. Ядро и системные утилиты

| Файл | За что отвечает |
|---|---|
| `box_renderer.py` | Отрисовка рамок/меню в TUI — `_box_top/_box_row/_box_sep/_box_bottom/_box_item` |
| `resources.py` | Базовые генераторы и хелперы — `gen_uuid/gen_hex/gen_spiderx/get_server_ip/country_flag_emoji/get_server_country_cached/get_adaptive_value/get_net_stack_values/generate_self_signed_cert` |
| `system_deps.py` | Определение пакетного менеджера (apt/dnf) + `ensure_startup_dependencies` (загрузка всех системных пакетов) |
| `tui.py` | TUI-виджеты без сторонних зависимостей — `tui_input/tui_confirm/tui_select/tui_progress/tui_form` |
| `scheduler.py` | Cron-планировщик для меню |
| `updater.py` | Самообновление проекта из TUI: git fetch/pull --ff-only из origin (Раздел 1 → U) + АВТОЛЕЧЕНИЕ через updater_heal (пункты H/D/R, hint «требует внимания»); ночное авто-применение (cron, расписание — из update_scheduler) с TG-статусом каждого запуска (applied/failed/noop) и TG-отчётом о ручном обновлении; дневные периодические проверки — update_scheduler; фоновая проверка при старте, подсказка в меню. ↴
| `update_scheduler.py` | Авто-апдейтер: кастомное расписание авто-применения (время/дни, ключ "schedule" в update_check.json) + дневные периодические проверки /etc/cron.d/chimera-update-check (fetch без pull) + TG-предложения «скачать свежий код» (события chimera_update_offer/applied/failed/noop, анти-спам по волнам; applied — авто и ручной путь) + меню 1 → U → S (пресеты и ручной ввод) |
| `updater_heal.py` | Автолечение git-состояния апдейтера (L1 санитизация: stale-lock/зависшие merge-rebase-cherry-revert-bisect; L2 выравнивание: stash/карантин/detached-rebranch/целевая-ветка/dead-upstream-retrack/tag-force; L3 дивергенция: backup-reset/rebase/merge + -X-политики; L4 reclone: rescue-tar → clone → подмена .git, untracked живы, зеркальные ремоуты github/gitlab переносятся в новый конфиг — синк зеркал не умирает). ↴
| `smoke_test.py` | Smoke-тест Xray после применения конфига |
| `xray_safe_apply.py` | Безопасное применение конфига с автоматическим rollback при ошибке |

---

## 2. Установка и конфигурация Xray

| Файл | За что отвечает |
|---|---|
| `xray_install.py` | Скачивание/установка Xray, генерация config.json (REALITY/xHTTP), `generate_reality_keys`, обновление, geo-файлы, автообновление — апгрейд только «вверх» (сравнение «старше») (27 функций) |
| `xray_flat.py` | **Flat-формат outbound-ов Xray ≥ v26.12.22** (релиз удалил vnext/servers-обёртки; инцидент 23.12.2026 «ТЕСТ КОНФИГА НЕ ПРОШЁЛ» при обновлении ядра): FLAT_MIN_VERSION/version_needs_flat, идемпотентная outbound_to_flat/is_flat, чтение peer в ЛЮБОМ формате (outbound_peer/set_outbound_peer_address/set_outbound_peer_host_port — парсеры живых конфигов при поочерёдной миграции нод флота), migrate_config_file с бэкапом .bak-flatmig-TS + restore_config_file (шаг 3.5 updater-а xray_install: миграция ДО теста, откат конфига ПЕРЕД откатом бинарника); генераторы серверных конфигов (chain_nodes/chain_relay/custom_outbounds) — сразу flat, клиентские экспорты (fragment_*, entry_balancer) НЕ тронуты |
| `xray_downgrade.py` | Даунгрейд ядра Xray под эпоху совместимости (пункт 5c): эпохи/матрица клиентов, цели 26.7.28/26.6.27/26.3.27, авто-подгонка minClientVer (state.json + живые конфиги), гард автапдейта |
| `install_prompts.py` | Интерактивные запросы параметров установки — `prompt_parameters/prompt_install_mode/prompt_protocol_mode/prompt_awg_exit_mode` |
| `nginx_setup.py` | Настройка Nginx: `create_website` (6 шаблонов), `setup_nginx_temp/final` (xHTTP TLS / AWG / REALITY+Unix-сокет), `setup_nginx_systemd_override` |
| `ssl_certbot.py` | Получение SSL-сертификата через certbot, `fix_letsencrypt_permissions`, `setup_cert_renewal`, мониторинг certbot renew (cron 2×/день) |
| `network_setup.py` | Настройка файрвола (ufw/iptables), sysctl-оптимизации (BBR+fq, conntrack, RAM-тиры буферов/предохранителей через `get_net_stack_values`, notsent_lowat, retries2), `apply_sysctl_and_limits` |
| `dnscrypt_setup.py` | Установка DNSCrypt-proxy (бинарник + конфиг + systemd-юнит + пользователь dnscrypt), `apply_dnscrypt_tuning` |
| `dnscrypt_selector.py` | Меню выбора резолверов DNSCrypt |
| `dnscrypt_advanced.py` | [RA] расширенный пресет DNSCrypt: пул 245/51 страна, анонимизация, RTT-замер (синк с живым списком, кладбище, экстренный фолбэк, тест цепочки) |
| `dnscrypt_update.py` | обновление/авто-обновление бинарника (timer 04:10), синк пула cron 6 ч, проверка цепочки xray→AGH→dnscrypt, общий state для всех DNS-меню |
| `geo_files.py` | Загрузка geosite.dat/geoip.dat (8 зеркал + wget fallback + ручное размещение), `setup_geo_autoupdate` (cron Sunday 03:00) |
| `backup_rollback.py` | `create_backup`/`perform_rollback` + 14 unit-тестов + `verify_connectivity` |
| `emergency_repair.py` | `do_emergency_repair` — восстановление сервера из state.json (858 строк, оркестратор полной переустановки) |
| `uninstall.py` | Полное удаление VLESS: Xray + Nginx + DNSCrypt + сертификаты + директории |

---

## 3. Пользователи и доступ

| Файл | За что отвечает |
|---|---|
| `users_manager.py` | CRUD пользователей (basic + unified manager), генерация VLESS-ссылок, QR-коды, stats screen v2 (16 функций) |
| `ttl_users.py` | Временные пользователи с TTL + blocked users, cron каждые 30 мин, авто-блокировка по истечении |
| `credential_rotation.py` | Ротация UUID (cron) + REALITY-ключей (x25519 + ShortID) + меню `_menu_rotation` |
| `user_fp_manager.py` | Управление TLS fingerprint'ами: смена FP без переустановки из меню «Управление Пользователями» (пункт F (2026-09-10): подключён к do_unified_user_manager — раньше модуль. ↴
| `fingerprint_manager.py` | Список поддерживаемых fingerprint'ов + `prompt_fingerprint` + REALITY-guard: `REALITY_INCOMPATIBLE_FP`/`reality_fp_warning` для random/randomized (auth-proof в session_id. ↴
| `subscription.py` | Генерация подписок (subscription links) для клиентов + единый HTTP-сервер на 0.0.0.0:8443 (свой TLS от LE). ↴
| `subscription_multinode.py` | Мульти-нодовые клиентские конфиги подписки (Mode B): реестр нод (entry + chain_nodes exits + entry mirrors) с GeoIP-флагами (ip-api, кеш 7 суток в subscription.json), `build_mihomo_config` — полный mihomo/Clash Meta YAML по эталону проекта v9 (client-configs, 2026-09-05: geodata-mode:false — .dat не качается, geox-url mmdb+asn; DNS fake-ip (fake-ip-range6 осознанно НЕ задаётся — урок v9.3/v9.4: пин /126 ронял FlClash на Android при живом IPv6 «ipnet don't have valid ip»; честная проверка IPv6-пути — SKIP_SYSTEM_IPV6_CHECK=true) + эшелоны `_AGH_DOH` (личные AGH 1-й эшелон) → Quad9/AdGuard/CF/Google + Яндекс-бутстрап; nameserver-policy на rule-set:; private.mrs; дашборд external-controller:9097 + zashboard, per-user secret из UUID; 16 групп: «📍 Выбор ноды»/Auto/Fallback/Balance-RR/Hash/Sticky/Weighted/«🇷🇺 RU-Auto»/YouTube/Streaming(+Auto)/Telegram(+Auto, по умолчанию каскад)/AI(+Auto); правила adblock+ASN-рулинг+QUIC-block+RU-direct+cncidr+GEOIP RU; Mode A — MATCH,Proxy), `build_singbox_config` — все ноды как outbounds + selector «🎯 Chimera» + urltest «auto», route.final→selector + RU-сплит rulesets, `get_multinode_uris` — vless:// exit-нод (chain-UUID) в base64-подписку. ↴
| `satellite_bindings.py` | Per-user привязка сателлитных протоколов (Mieru/NaiveProxy/Telemt/TrustTunnel/sing-box) к VLESS UUID. ↴

---

## 4. Маршрутизация и split-tunnel

| Файл | За что отвечает |
|---|---|
| `split_tunnel.py` | Раздельное туннелирование: РФ → direct, остальное → proxy; custom domains/IPs; меню управления |
| `routing_rules.py` | Кастомные routing-правила Xray (пункт меню «Кастомные routing-правила»): домены/IP/порты → любой outbound, priority/placement, чанки по 500, импорт RIPE-подсетей, ГОТОВЫЕ ПРЕСЕТЫ — двухуровневый каталог 12 групп / 48 пресетов (игры+загрузки / видео / соцсети / музыка / AI / медиа / РФ-банки-магазины / dev+наука / торренты / блокировки / звонки / диагностика) с рекомендуемым outbound (chain/direct/block), предпросмотром доменов и пометкой «куцых» категорий; сборщик «свой набор» (tui_multi_select) — одно правило из отмеченных категорий; отмена ЛЮБОГО шага flow и результат apply — ЯВНЫЕ сообщения (кейс 04.12: правило молча терялось на Esc в пикере), apply пропускает правила с несуществующим outboundTag (guard от мёртвого Xray, включая ночной restore), запись конфигов атомарная (tmp + os.replace) |
| `geosite_codes.py` | Точные теги категорий живого geosite.dat (protobuf-парсер без зависимостей, mtime-кэш, пересечение при нескольких копиях): гвард для routing-пресетов и geosite:-правил — ссылка на отсутствующий код = мёртвый Xray («code not found», exit 23); geosite_samples() — первые домены категории для предпросмотра в UI пресетов; grep-проверка split_tunnel для коротких кодов (vk/ok/x) ложноположительна |
| `ru_subnets.py` | РФ-подсети из RIPE NCC → direct routing в Xray (защита от цензора) + cron обновления |
| `as_direct.py` | AS-маршрутизация по ASN хостера/провайдера (RIPE Stat API) + cron обновления |
| `geoip_block.py` | GeoIP-блокировка через routing rules Xray: allowlist/blocklist/сканеры — source-правила (`"source": ["geoip:cc"]`, IP ИСТОЧНИКА клиента; bugreport 17.12.2026: ключ "geoip" невалиден в Xray, "ip" резал доступ К сайтам) с маркером comment="geoip_block" (паттерн ru_subnets_ripe), вставка ПЕРЕД catch-all/balancer-терминалом (после системных/пользовательских), валидация кандидата `xray run -test` ДО записи + geoip.dat-гард, полный бэкап-и-откат при неподнятии Xray; вход на порт — фаервол [G]/[RG] |
| `dns_rules.py` | Правила DNS для Xray |
| `smartdns.py` | **SmartDNS-нода — оркестратор (Python-порт bash-установщика smartdns-installer v3.0.0, паттерн B4).** DoH/DoT stealth + SNI-прокси в двух режимах: standalone (отдельный VPS, полный стек, порты wildcard) и companion (тот же VPS с Химерой + второй IP: NAT-редиректы и DROP-правила скоуплены `-d <bind_ip>`, ufw только per-IP, движок oxidns). Установка (визард в боксах / CLI `install --mode companion --bind-ip … --non-interactive`), транзакция с бэкапом и откатом, port_registry (SERVICE_SMARTDNS_*, IP-осознанные записи), версии/обновления как у B4 (GitHub releases/latest + TTL-кэш 6ч/30мин + header row меню «доступно новое → [3]»), preflight, status/backup/rollback/uninstall, whitelist-меню. Точка входа: Настройки сети → SD. |
| `smartdns_stack.py` | **SmartDNS — компонентный слой:** загрузки через download_manager (xray/oxidns/AGH, авто-latest release + фолбэк-теги, зеркала release+gh-proxy), конфиги xray (dokodemo 8444/853, bind по режиму) + routing-правила GeoHide, конфиги движков (oxidns/AGH, loopback 5353/8053), nginx full/drop-in (companion: conf.d + stream-conf.d + идемпотентный stream-include-хук, основной конфиг Химеры не трогается), процедурный cover-site генератор (seed-детерминизм), Cloudflare A/AAAA sync + wildcard-сертификат acme.sh DNS-01 + TLS-верификация, systemd-юниты smartdns-* (полный неймспейс), geo-таймеры (PYTHONPATH-safe, `python3 -m chimera.modules.smartdns_stack update-geosite|update-geohide`), dig-верификация бэкенда. |
| `smartdns_firewall.py` | **SmartDNS — firewall-слой:** чистые билдеры iptables/ip6tables (SMARTDNS_*-цепочки; companion — `-d <bind_ip>` на 443-редиректах и DROP-правилах: порты 9443/9444 Химеры на основном IP живут) и ufw (companion — per-IP allow без --force enable и без 443), ipset-наборы + restore/save, self-contained runtime-скрипты (firewall-apply с пререндеренными правилами, DoH/DoT-ватчеры авторизации — tail логов → ipset add TTL 24ч), whitelist-операции (add/remove/flush/toggle/mode separate↔shared с копированием активных IP). |
| `ingress_geoip.py` | Блокировка входящих соединений по GeoIP через ipset/iptables |
| `ripe_file_age.py` | Проверка актуальности RIPE-файла перед включением блокировки |

---

## 5. Безопасность и баны

| Файл | За что отвечает |
|---|---|
| `autoban.py` | Авто-бан IP по ошибкам TLS handshake в access.log + embedded cron + TG-уведомления |
| `fail2ban_setup.py` | Конфигурация Fail2ban (jail для xray-reality/sshd/nginx) + Xray watchdog (systemd timer каждые 2 мин) |
| `fail2ban_manager.py` | Управление fail2ban jail'ами через меню |
| `ipban.py` | Ручной ban/unban IP-адресов через меню + allowlist-исключения (`[6]`): ACCEPT `<cidr> [tcp|udp] [порт]` ПЕРВОЙ строкой INPUT — ВЫШЕ ban-DROP (релей с другой ноды переживает бан своей ASN и flush банов); state + снапшот `/var/lib/xray-installer/ipban.allowlist` + allow-секция в AUTOGENERATED boot-скрипте — регенерация исключения НЕ теряет (кейс ручной вставки accept в автоген-скрипт, 12.2026) |
| `rkn_guard.py` | rkn-guard — DROP входящих от подсетей РКН/ТСПУ/СКИПА/сканеров (порт Flecksis/rkn-guard v4.0.x в TUI): iptables+ipset/UFW-интеграция (дефолт) либо nftables/firewalld; списки (5 базовых + доп. источники), расписание (таймер → main.py --rkn-update), ручные баны, исключения, статистика дропов, панель rkn-guard-panel (issue/revoke), обновление бинарника (релизы/исходники), слияние /etc/ipset.conf (защита химерных секций от затирания) |
| `icmp_gate.py` | ICMP Gate — маскировка пинга: echo-запросы только доверенным (роли exit/entry), остальным DROP «хоста нет»; ufw-блок в before.rules или raw-правила с тегом + rules.v4/v6; PMTUD-типы защищены валидатором |
| `ipset_persist.py` | Сохранение ipset правил после ребута (systemd unit) |
| `fw_guard.py` | FW Guard — авто-восстановление правил ufw/ipset/iptables (systemd timer, снапшот «как до сбоя») |
| `ssh_hardening.py` | SSH hardening: смена порта, отключение паролей, AllowUsers, 2FA (TOTP через google-authenticator) |
| `honeypot.py` | Honeypot для сканеров (имитация сервисов) |

---

## 6. Мониторинг и диагностика

| Файл | За что отвечает |
|---|---|
| `diagnostics.py` | Мастер полной диагностики (14 шагов) + 31 `_diag_*` хелпер (+ `_diag_sni_port`: порт SNI-цели — свой домен → server_port, чужой → 443) + `do_live_traffic_dashboard` + `run_split_tunnel_diagnostics` |
| `connection_audit.py` | Аудит access.log: сводка по пользователям, последние подключения, подозрительная активность, активные соединения |
| `health.py` | Health checks: xray/nginx/ssl/ports (используется другими модулями) |
| `health_report.py` | Ежедневный health-отчёт (cron 08:00) с отправкой в Telegram |
| `traffic_tracking.py` | Лимиты трафика пользователей + auto-disable при превышении (cron) |
| `traffic_history.py` | История трафика по дням (ASCII-гистограмма, снимки каждые N мин) |
| `node_health_monitor.py` | Мониторинг состояния exit-нод |
| `exit_switch_watcher.py` | **Наблюдатель переключений exit-нод (кейс окт.2026 №8).** Эффективный состав ротации (selector живого Xray-конфига ∩ chain_nodes, минус карантин SB и DOWN-вердикты HM) + режимы. События: 🔄 состав (нода выпала/вернулась), 🔀 режимные переключения (single-pick/стратегия/pin — с контекстом «активная нода»), 🌐 смена exit-IP (зонды), 📊 дайджест ротации. Кейс 02.12.2026: дайджест 📊 получает СТРОКУ «Активная нода: X (NN%)» и пометки долей у нод — данные из состояния наблюдателя трафика (`_ew_traffic_view`: дельта его счётчиков с прошлого прогона, копия `tw_counters` в __state__; TW не установлен — честное «нет данных»); маркер строки лидера — 👑, прочие ноды — ✅ (05.12.2026: одинаковые галочки не выделяли активную); cron + меню TUI |
| `exit_traffic_watcher.py` | **Наблюдатель трафика exit-нод (кейс №8-продолжение).** Фактическое распределение трафика по нодам через счётчики Stats API (`outbound>>>chain-exit-N>>>traffic>>>uplink/downlink`, дельты между прогонами) — режим-агностично: roundRobin / leastPing / leastLoad / random / smartBalancer / pinned; мультитранспортно: AWG (ip -s link слотов), Mieru (IPAccounting/соединения), Naive (проба upstream). События: 🧭 смена/ПЕРВАЯ фиксация доминирующей ноды (пороги доли/объёма; доминанта переживает границу окна дайджеста — смена сразу после него не теряется), 📈 дайджест (ПЕРВАЯ строка — «Активная нода: X» — лидер окна без порога, при roundRobin честная пометка «распределён по N нодам», строка лидера помечена 👑 — ★ до 05.12.2026, корона заметнее), 💤 нода в selector без трафика, ⚠️ Stats API недоступен, 📴🐌🔌 пробы нод. Кастомизация (exit_traffic_watcher.json): шаблоны, тихие часы, анти-спам, алиасы нод, chat_id override; cron + меню TUI (`[6] Безопасность → TW`, меню TG-уведомлений [7]) |
| `steal_monitor.py` | **CPU Steal-монитор (оверселл гипервизора).** Периодический замер %steal по /proc/stat (агрегат + per-core, дельты между тиками + boot-avg с бута) локальной ноды и peers по SSH (cascade_peers из tg_bot.json + extra_peers, BatchMode). ↴
| `network_bench.py` | Бенчмарк сети (скорость/латентность до разных хостов) |
| `status_panel.py` | Статусная панель (сводка системы) |
| `standalone_screens.py` | 4 автономных экрана: `check_exit_geo` / `do_view_logs` / `do_check_domain_external` / `do_system_dashboard` |

---

## 7. Статус, скорость, реконфигурация

| Файл | За что отвечает |
|---|---|
| `quick_status.py` | CLI `--status` (быстрый статус без меню) + `do_connection_quality_test` (TTFB до Cloudflare/Google/Yandex/GitHub) |
| `speed_test.py` | Тест скорости через Cloudflare/ipinfo — Mode A (прямой) или Mode B (через exit-ноды) |
| `reconfigure.py` | Смена домена/порта без полной переустановки |
| `switch_mode.py` | Переключение Mode A↔B без переустановки (CLI `--switch-mode-a/B`) |
| `migration.py` | Полная миграция: экспорт в tar.gz.enc (AES-256-CBC) + импорт с патчем socket-пути |
| `backup_manager.py` | Плановый бэкап (cron) + CLI `--scheduled-backup` |
| `failover.py` | Failover exit-нод (watchdog каждую минуту) + auto-fallback Mode B→A при отказе всех нод |
| `mtu_tuning.py` | MTU/MSS тюнинг (бинарный ICMP DF-probe) + `do_mtu_tracepath_diag` (tracepath + ping sweep) |
| `logrotate.py` | Ротация логов Xray/nginx через logrotate |
| `config_backup.py` | Резервное копирование конфига Xray (backup_xray_config + меню) |
| `cold_boot_restore.py` | Восстановление сервисов после cold boot |

---

## 8. Telegram и уведомления

| Файл | За что отвечает |
|---|---|
| `tg_bot.py` | Telegram-бот: `_tg_notify_event`/`_tg_load`/`tg_send` + менеджер Telegram; standalone админ-бот (шаблон внутри `_generate_bot_script`): /menu — только клавиатура; статус-борд exit-нод (✅ up/🚫 down, TCP-ping мс `_tcp_ping_ms`, 👑 лидер по трафику `_active_node_key` из наблюдателей каскада TW/EW с SB-фолбэком) — по кнопке «🔗 Ноды» и /nodes |
| `tg_nets.py` | TG-уведомления о сетевых событиях |

---

## 9. Фрагментация (TLS fragmentation)

| Файл | За что отвечает |
|---|---|
| `fragment_config.py` | Конфигурация параметров фрагментации TLS Client Hello |
| `fragment_fuzzer.py` | Фаззинг параметров фрагментации (поиск рабочих значений) |
| `fragment_guide.py` | Руководство по фрагментации для пользователя |
| `fragment_link.py` | Генерация VLESS-ссылок с фрагментацией |
| `fragment_log_viewer.py` | Просмотр логов фрагментации |
| `fragment_mux.py` | Мультиплексирование фрагментов |
| `fragment_noise.py` | Добавление шума в фрагментацию |
| `fragment_presets.py` | Пресеты фрагментации (готовые наборы) |
| `fragment_share.py` | Обмен настройками фрагментации |
| `fragment_stats.py` | Статистика фрагментации |
| `fragment_watchdog.py` | Watchdog фрагментации |

---

## 10. Hysteria2 (протокол)

| Файл | За что отвечает |
|---|---|
| `hysteria2_menu.py` | Главное меню Hysteria2 |
| `hysteria2_common.py` | Общие функции Hysteria2 (state, хелперы) |
| `hysteria2_exit_mgr.py` | Управление exit-нодой Hysteria2 |
| `hysteria2_transport.py` | Транспорт Hysteria2 поверх AWG |
| `hysteria2_balancer.py` | Балансировщик между нодами Hysteria2 |
| `hysteria2_cluster.py` | Кластерные операции Hysteria2 |
| `hysteria2_health.py` | Health-check Hysteria2 (cron) |
| `hysteria2_watchdog.py` | Watchdog Hysteria2 (cron каждые 2 мин) |
| `hysteria2_auto_update.py` | Автообновление бинарника Hysteria2 (cron ежесуточно) |
| `hysteria2_cert_mgr.py` | Менеджер сертификатов Hysteria2 (cron еженедельно) |
| `hysteria2_dpi.py` | DPI-обход Hysteria2 (авто-фолбэк) |
| `hysteria2_quality.py` | Отчёт качества Hysteria2 (с TG-отправкой) |
| `hysteria2_smoke_test.py` | Smoke-тест Hysteria2 |
| `hysteria2_traffic.py` | Статистика трафика Hysteria2 |
| `hysteria2_backup.py` | Бэкап конфигурации Hysteria2 |

---

## 11. Альтернативные протоколы

| Файл | За что отвечает |
|---|---|
| `proto_common.py` | Общие хелперы для протокольных модулей — proto_load_state/save_state, proto_ask, proto_gen_password, proto_ipt_persist, proto_get_latest/installed_version, proto_install_service, proto_show_status, proto_full_uninstall |
| `mtproto.py` | MTProto proxy (Telegram) — установка/управление |
| `mtproto_stats.py` | Статистика MTProto |
| `naiveproxy.py` | NaiveProxy — установка/управление |
| `naiveproxy_stats.py` | Статистика NaiveProxy |
| `mieru.py` | Mieru protocol — установка/управление (меню [C] → mieru_cascade) |
| `mieru_stats.py` | Статистика Mieru |
| `mieru_cascade.py` | **Каскад standalone-Mieru Entry→Exit — ДИСПЕТЧЕР РЕЖИМОВ (mode-aware).** hop (легаси, исходная схема из докстринга mieru.py): исходящий трафик mita (Entry) матчится по процессу (cgroup, fallback owner uid=mita) → REDIRECT → redsocks → mieru-hop → mita Exit → Интернет; режимы realm/egress делегируются в mieru_cascade_realm/egress, health_tick/deactivate/_full_uninstall/get_backup_paths — mode-aware; меню [M] — выбор режима под уровень блокировок, переключение транзакционно (_teardown_other_modes: прежний сервис гасится systemctl disable --now ДО старта нового — конфликт listen-портов 2012 исключён); запись routing.sh — только через _write_routing_sh (mkdir каталога + chmod 0755, self-healing: каталог /etc/mieru-cascade создают deploy-пути, а пишут его и health-тик, и меню [S]/[E]/[P] — инцидент 08.12.2026: FileNotFoundError ронял TUI) |
| `mieru_cascade_realm.py` | **БАЗОВЫЙ режим каскада (L4): realm.** zhboner/realm (musl-статик, PackageSpec в mieru_cascade_packages, зеркала github_mirrors) пробрасывает listen-порты TCP/UDP zero-copy на mita Exit; mita на Entry НЕ нужен; [[endpoints]] на порт диапазона + extra_remotes+balance roundrobin (штатный LB realm); юнит mieru-cascade-realm.service; порты — port_register_range+ufw (конфликт с mita на этой же ноде → предложение disable --now mita); health — TCP-пробы Exit-ов с гистерезисом hop-режима, смена живого состава → регенерация realm.toml+restart; юзеры ссылок обязаны существовать в mita на Exit; выдача — генераторы mieru.py с адресом Entry+listen-портами и blob пресета |
| `mieru_cascade_egress.py` | **УСИЛЕННЫЙ режим каскада (L7): mita egress → SOCKS5 → Xray.** штатный egress в server.json mita (формат hybrid_addon, mieru._build_server_config(egress=...)) → отдельный Xray-инстанс mieru-cascade-xray.service (socks-in 127.0.0.1 udp=true + vless-out Reality/xHTTP по vless://-ссылке ИЛИ freedom+sockopt.mark в awg1 AWG-каскада); fwmark — только из живых ip rule (awg_preflight, сверка с константой awg_cascade), расхождение/отсутствие → блок ДО применения; selftest SOCKS5-CONNECT через туннель до mita-egress; откат server.json из бэкапа .pre-egress при падении mita; NTP-гейт перед apply: offset > 2 мин — блок, 30с–2мин — warn (chrony ставится авто) |
| `fptn.py` | FPTN — L3 VPN с honeypot anti-probing (свой TUN, Protobuf поверх TLS) |
| `pq_vless.py` | Post-Quantum VLESS |
| `vk_bypass_menu.py` | Единое меню VK Whitelist Bypass (4 модуля) |
| `vkturn_menu.py` | (устарело) Меню VKTurn — теперь часть vk_bypass_menu |

---

## 12. TURN/STUN и туннели

| Файл | За что отвечает |
|---|---|
| `turntunnel.py` | FreeTurn — vk-turn-proxy + FreeTurn Android |
| `turntunnel_links.py` | Менеджер VK-call ссылок (для FreeTurn) |
| `turnable.py` | WireTurn — Turnable + WireTurn Android |
| `olcrtc.py` | OLC RTC v2.0 (WebRTC-туннель): core из ghostlane-project/olcrtc (proofkit, OLC2/OLVC v5) + панель lucx-ui (протокол-инбаунд «olcrtc», супервизит сайдкары, подписки, квоты) — Химера = REST-API-оркестратор; провайдеры 6 (WB/Jitsi/Телемост/SaluteJazz/VK Calls/МТС Линк); URI v1 + sub v1 (контракты ghostlane); миграция BigDaddy-manager с сохранением sub-URL |
| `wdtt.py` | qWDTT — WireGuard-over-TURN (Android + Go server) |
| `wdtt_packages.py` | PackageSpec для qWDTT (Go source) |
| `wdtt_mirrors.py` | Зеркала qWDTT source |
| `csqtt.py` | CSQTT — RTP/TURN Tunnel (Android + Rust server) |
| `csqtt_packages.py` | PackageSpec для CSQTT (Rust + Zig + cargo-zigbuild) |
| `csqtt_mirrors.py` | Зеркала CSQTT source |
| `turn_packages.py` | PackageSpec для FreeTurn/WireTurn binaries |
| `turn_mirrors.py` | Зеркала для FreeTurn/WireTurn |
| `webdav_tunnel.py` | WebDAV-туннель |
| `slipgate.py` | Slipgate (обход DPI через mux) |
| `hybrid_addon.py` | Гибридный аддон (комбинация протоколов) |

---

## 13. WARP и зеркала

| Файл | За что отвечает |
|---|---|
| `warp.py` | Cloudflare WARP — 3 режима маршрутизации (full/selective/SSH-namespace), Endpoint Manager (полный список v4+IPv6 с пагинацией, кэш, история, fallback, чёрный список colo, пункт 8 — таблица подсетей, 9–12 — здоровье/тест-драйв/диагностика «ничего не работает»/отчёт+настройки движка; экран отчёта движка — таблица ВНУТРИ рамки, адаптивные колонки под ширину терминала (IPv6 сжимается посередине, v4 не режется), вердикты по-русски в цвете, пагинация «+/-», «Текущий Endpoint» явной строкой), WARP 14/15 — транспорт и движок здоровья; транспорт-абстракция wg↔awg (весь модуль и пробы прозрачно переключаются); handshake-проба окно 12с×2 + t0-гард +. ↴
| `warp_endpoint_health.py` | Движок слоёных вердиктов L0-L4 (Endpoint Manager → 9–12): baseline прода → TCP-разведка (НЕ вердикт) → НАСТОЯЩИЙ handshake через временный wg-probe (таблица 304, прод не трогается, ретраи с пересозданием пира, t0-гард) → ДАННЫЕ через туннель кандидата (ICMP-потери/туннель-RTT, trace → нода/страна/warp=on — ловит torn_down) → опциональная скорость; вердикты working/torn_down/dead/unverified; тест-драйв кандидата ДО применения; диагностика развилки prod_alive/endpoint_dead/keys_dead/wg_udp_blocked (рецепт AWG)/network_down; глубокий скан (TCP → топ-N подсетей → отчёт-таблица); фоновый монитор (cron --monitor, анти-флап 30 мин, FULL — только человек); персистентные отчёт/журнал/настройки; авто-подбор Endpoint консультируется с отчётом (реальные потери, не TCP-RTT); донор идей — vernette/warpscout (MIT), свёрено с Skiro1/warp-awg-gen и soroushse7o/warp-endpoint-scanner |
| `warp_awg.py` | Транспорт WARP-over-AmneziaWG (меню WARP → 14): маскировка того же wg-warp — Jc/Jmin/Jmax + I1-I5 билдерами DNS/STUN/QUIC/SIP (stdlib; S1-S4/H1-H4 НЕ пишутся — vanilla-WG пир CF не поймёт); тот же конфиг /etc/wireguard/wg-warp.conf + AWG-директивы; юнит chimera-warp-awg.service с явным путём; пресеты light/standard/quic/paranoid + custom (hex I1-I5 из дампа Wireshark); перегенерация параметров (анти-фингерпринт); CPS-бёрст (DNS/STUN-пакеты в эндпоинт перед handshake — приём warp-awg-gen); enable/disable с полной верификацией (handshake + warp=on) и полным откатом |
| `warp_pool.py` | Пул регистраций WARP (меню WARP → 11): N независимых wgcf-аккаунтов в vault, sequential-смена активного «на лету» через `wg syncconf` (без рестарта сервиса и маршрутов), экспериментальный parallel-режим (слоты wg-warp2..N: fwmark → ip rule → своя таблица → свой туннель → freedom-outbound в Xray), health-check cron `--health` (trace-выход + GL-регион + анонимная проба Gemini) с автоматической ротацией отвергнутых выходов (память warp_exit_memory); легаси-аккаунт хоста не трогается |
| `warp_exit_memory.py` | Память выходов WARP (меню WARP → 12): отвергнутые сервисами выходные IP с TTL, часовые лимиты ротаций + экспоненциальный backoff, generation-счётчик гонок (наблюдение аннулируется сделанной поверх ротацией), policy-fingerprint (смена политики честно сбрасывает память); flock + атомарная замена, IO-ошибка → деградация в памяти процесса; анти-флаппер пула/ротаций — перерегистрация часто даёт тот же IP Anycast-пула |
| `warp_exit_guard.py` | Exit-WARP Guard — автопилот туннеля «Exit за Cloudflare WARP» на Exit-нодах (Настройки сети → G, 23.12.2026; инцидент-мотиватор: 2.26.х — FULL-сплиты при мёртвом хендшейке 2ч14м, чёрная дыра, снято вручную). Cron-цикл (flock + разнос минут) одной командой собирает факты WGF_* (конфиг/сервис транспорт-aware wg-quick|chimera-warp-awg/FULL v4+v6/хендшейк/awg0/rule-30000) → чистый решатель decide_cycle: armed (FULL+живой) → покой; чёрная дыра (FULL+мёртвый × fail_threshold, cooldown анти-флаппер) → fallback — снятие сплитов v4+v6 + транзит AWG-каскада wg-warp→WAN ДО снятия (окно каскада = 0, WAN-правила дизъюнктны и не удаляются при restore), таблица 1000/rule 30000 НЕ трогаются (защита SSH), верификация с эскалацией systemctl stop («связь дороже фичи»); degraded → хендшейк свежий × recover_threshold → restore: идемпотентные postup-сегменты FULL v2 из warp_remote + commit-confirm trace warp=on (провал → мгновенный повторный fallback + restore_failed); fallback_action=stop/stop_disable — scout-проба wg-guard-probe (тот же конфиг, Table=off, без PostUp/PostDown, /etc/wireguard — AppArmor-профиль wg); внешний FULL → resync armed; сервис остановлен юзером → idle (ручные решения приоритетнее). Персист warp-guard.json (config+runtime, sanitize-клампы, atomic tmp→rename); TG-уведы fallback/restore/ремайндеры (tg_bot.tg_send + node_identity); dry-run; журнал событий+лог; максимум кастомизации в TUI (пороги/интервал/действия/верификация/транзит/уведомления); CLI --status/--check/--install/--uninstall/--enable/--disable/--selftest. Интеграции: Сеть → G (_core, паттерн v6_adaptive), строка «Guard: …» в статус-панели, guard-строка в шапке W (guarded lazy import) |
| `warp_exit_toggle.py` | Тумблер фичи «Exit за Cloudflare WARP» на уже установленном сервере (Настройки сети → W, 17.12.2026): шапка «Exit за CF WARP: On/Off» в статус-панели; Режим A — живой вердикт egress (конфиг+сервис+split-default+хендшейк → on/selective/stalled/broken/stopped/off), мастер включения как во Flow (гео/ТСПУ, обязательный Entry-IP, режим, configure_warp с commit-confirm), быстрый пуск, мягкое выключение/uninstall, кастомизация (режим, редактор warp_protect_ips, SSH IP, Endpoint); Режим B — сбор нод (VLESS/AWG/H2) + живая SSH-проба одной командой (маркеры WEX_*), per-node включение warp_remote_install (FULL v2, 17.12.2026: host-маршруты только эндпоинтам CF, защита — генерический from-rule, v6 зеркально в туннеле), быстрый пуск enable --now + идемпотентные postup-сегменты FULL v2 (+WEX_FULL6 в статус-пробах), мягкое/полное выключение с верификацией и автооткатом при мёртвом хендшейке; кэш статусов в state.json (warp_exit.nodes) для шапки + синхронизация с Flow (record_flow_result); пароли SSH runtime-only (getpass → env SSHPASS), персистятся только порт/метод ; AWG-каскад транзит (18.12.2026): probe awg0 при пуске/остановке, транзит awg0↔wg-warp в postup + проверка AWGC_TR_OK после пуска с откатом (каскад важнее фичи), явная зачистка транзита при выключении |
| `ai_probe.py` | Анонимные AI/Google-пробы (меню WARP → 13): «отвечает ли Gemini с этого выхода» — сессия-поля публичной страницы → один анонимный вопрос StreamGenerate, вердикты SERVING/REFUSED/CAPTCHA/DENIED/INCONCLUSIVE/ERROR (слепая зона /sorry решается страной из Google Search), опциональный curl-impersonate; проба фактического Google GL-региона (все «GL»:«XX» в теле YouTube: ровно один уникальный → регион); идея и логика адаптированы из Chara-Freedom/vps-psiphon (MIT), пере-реализованы в стиле Chimera; конфиг в state.json, привязка к любому интерфейсу |
| `warp_curated_lists.py` | Курируемые списки доменов для WARP (itdoginfo/allow-domains) |
| `warp_scan_pools.py` | Пулы сканирования WARP /24 с автообновлением из vernette/warpscout@master (pools.go, блок poolsV4, 3 зеркала, строгий парсер /20–/24, layout-probe отказ при смене). ↴
| `warp_telegram_probe.py` | MTProto-проба 5 ДЦ Telegram через WARP (порт warpscout-tg: req_pq_multi, все 5 обязательны, worst-RTT; probe_dc(bind_to=…) для проб через wg-scout; временная to-маршрутизация table 302 priority 155 если ДЦ не в туннеле) |
| `warp_subnet_table.py` | Таблица подсетей warpscout-стиля (Endpoint Manager → 8): лучший эндпоинт на /24 + полная проба через временный wg-scout (те же ключи wgcf) — trace colo/loc/warp + MTProto 5 ДЦ ДО. ↴
| `entry_mirrors.py` | Зеркала точки входа (entry mirrors) |
| `entry_balancer.py` | Балансир входов — мульти-нодовые клиентские конфиги с автовыбором (Настройки сети → EB, 18.12.2026): реестр входов × протоколы (VLESS REALITY / Mieru / AWG / Hysteria2) с полными клиентскими параметрами; источники нод — эта нода (авто из state.json), SSH-сбор с удалённой entry (sshpass -e, пароль только через env, snippet читает state/users/mita/awg одной командой), вручную, импорт JSON; группы select/urltest/fallback/loadbalance (URL/интервал/tolerance/lazy/timeout/max-fail/lb-стратегия); генераторы — sing-box JSON (urltest/selector/master + mieru/wireguard-AWG с amnezia-параметрами верхним уровнем для Tachyon/Karing/h2; fallback/loadbalance → selector с честным warning), mihomo YAML (select/url-test/fallback/load-balance rr/consistent-hashing/sticky-sessions; REALITY-рецепт B с support-x25519mlkem768; amnezia-option), Xray JSON (routing.balancers leastPing/leastLoad/random, vless-only — mieru/awg/h2 исключаются с предупреждением), base64-подписка (vless:// + mierus:// + hysteria2://); экспорт в /var/lib/xray-installer/entry_balancer_export/ + печать ссылок; пробы TCP по протоколам; TUI в стиле проекта |
| `port_hopping.py` | Port hopping (сменa портов для обхода DPI) |
| `scripts/warp-tls/` | TLS-мост для WARP через TCP-только транзит (пара standalone-скриптов + README): `warp-tls-server.py` (мост: фреймованный TLS → UDP до WARP-апстрима; хендшейк в потоке соединения, backlog 256, лимит сессий, полный cleanup сессий в try/finally, таймауты handshake/idle — фикс инцидента 12.2026 «мост умирал от одного сканера» + ~3 fd/реконнект утекало) и `warp-tls-client.py` (локальный udp → TLS → мост; явный close старого сокета при реконнекте, READ_TIMEOUT-детект мёртвого пути); весь конфиг — `/etc/warp-tls/*.conf`, хардкодов адресов/токенов нет; на мосту с chimera ipban — исключение allowlist для IP WARP-ноды (см. `ipban.py`) |

---

## 14. Кластер и балансировка

| Файл | За что отвечает |
|---|---|
| `cluster_ops.py` | Операции кластера (управление несколькими exit-нодами через SSH) |
| `smart_balancer.py` | Умный балансировщик (roundRobin/LeastPing/LeastLoad/Random) + auto-fallback cron; + LB-состав (chain_lb_nodes, 2026-10-06): `_sb_lb_selection`/`_sb_probe_plan` — cron зондирует и выбирает лучшую ноду только из состава (индексы полного chain_nodes сохраняются — active_node_idx стабилен), `_sb_patch_xray_active_node` патчит первый outbound ИЗ selector chain-balancer (иначе патч вне ротации); пусто = все (обратная совместимость). ↴

---

## 15. Telemt (телеметрия)

| Файл | За что отвечает |
|---|---|
| `telemt_panel.py` | Веб-панель телеметрии (real-time статистика) |
| `telemt_expert.py` | Эксперт-каталог движка (порт MTProxyL): ~190 параметров telemt.toml в 21 секции — валидация по типам, hot-reload-маркеры, оверрайды /etc/telemt/expert.conf, секционный TOML-merge с бэкапом (юзеры не трогаются) |
| `telemt_runtime.py` | REST-API-клиент движка (порт обзора MTProxyL): DC-таблица /v1/stats/dcs, гейты, соединения, сводки — в рамочных боксах; вердикты ok/degraded/down/warmup/off |
| `telemt_dc_watch.py` | DC-watchdog (порт lib/dc.sh): покрытие писателей по DC, TG-уведы об изменении вердикта, авторестарт-лестница (подтверждение замерами + охлаждение с удвоением), systemd-таймер |
| `telemt_engine.py` | Движок: свой бинарник по url+sha256 (smoke-тест --version, откат через .prev, rebuild) + CPU/RAM-лимиты systemd drop-in (CPUQuota/MemoryMax) |
| `telemt_shaping.py` | Шейпинг отдачи per-IPv4 (порт lib/shaping.sh): дерево tc htb a11:, режимы manual/fixed/dynamic, exempt'ы (IP + профили), tick-таймер, boot-restore |
| `telemt_ipblock.py` | Блок-лист IP/подсетей (порт lib/ipblock.sh): nft-таблица inet, set'ы v4/v6 interval/auto-merge/counter, drop/reject, одна транзакция nft -f - |
| `telemt_pq_check.py` | PQ/SNI-маркер-чекер (порт proxy_checker.py из MTPROTO_FIX_By_MEKO): X25519MLKEM768-проба + маркер по Temp Key, tg://ссылки с ee-secret SNI, вердикты ok/no_pq/danger/partial, тротлинг 1.3 с против syn-limiter |
| `telemt_geoip_bypass.py` | GEOIP-обход SYN-лимита (порт data/rules.sh MEKO): xt_geoip `! --src-cc RU,CN,IR…` → INPUT 1 ACCEPT, xtables-addons + база GeoLite2 + cron.daily, кастомный список стран |
| `telemt_caddy_pq.py` | Caddy PQ-заглушка SelfSteal (порт proxys/caddy_pq.sh MEKO): Caddy 2.10+ из официального репо с верификацией PQ, LE-серт + копии 0640 + хук продления, атомарный Caddyfile с защитой чужого конфига |
| `telemt_zapret2.py` | Zapret2 MTProto-fix v4 (порт zapret2_fix.sh MEKO + механика MTProxyL): nfqws2 bol-van v1.0.7, профили v1 lets_resend/v2 window/v3 paws (lua-шаблоны дословно), NFQUEUE-менеджмент, nft-таблица, tcp_tw_reuse, exclude-лист, wscale-проверка; волна MTProxyL v1.8.10–v1.8.12 (v3: iOS bypass, v3_other_fragment, conntrack-modprobe, V3_RULES_REV=4) |
| `telemt_fallback.py` | Fallback телеметрии (Middle Proxy → Direct Mode, гибрид ME) — **НЕ путать** с nginx-fallback для маскировки (тот в `mtproto.py:_setup_own_site`) |
| `telemt_self_route.py` | Self-route телеметрии |
| `telemt_warp_route.py` | WARP-route телеметрии + MTProto-проба в watchdog (раз в 10 мин, WARN при падении <5/5 ДЦ) |
| `telemt_syn_limiter.py` | SYN-лимитер телеметрии (защита от SYN-flood) |
| `telemt_mss_selector.py` | Селектор MSS телеметрии |
| `telemt_ios_fix.py` | iOS-фикс телеметрии |
| `telemt_constants.py` | Маркеры апстрим-синка telemt-стека: TELEMT_MTPROXYL_SYNCED_TAG / TELEMT_MEKO_SYNCED_TAG (точка правды для upstream_telemt_sync.py) |

> **v4.20.1 NEW** — Telemt nginx-fallback (свой домен + свой сайт): новые функции в `mtproto.py` — `OwnSiteConfig`, `_pick_local_nginx_port`, `_check_mask_backend_ready`, `_select_own_domain_submenu`, `_setup_own_site`. Параметры `mask_host`/`mask_port`/`tls_emulation` в `_write_config()`. Рефакторинг сигнатур в `nginx_setup.py` (`create_website`, `setup_nginx_final`) и `ssl_certbot.py` (`obtain_ssl_cert`) — опциональные `domain`/`port`/`socket_path` перекрывают `core.PARAM_*` без мутации глобального state. Тесты: `tests/test_telemt_nginx_fallback.py` (24 теста). См. CHANGELOG v4.20.1.

> **v34 NEW (кейс 03.12.2026)** — fix «настройка telemt сбрасывает настройки домена»: `mtproto.py` — `OwnSiteConfig.preserved` (сохранение текущей own-site установки при переустановке поверх, пункт «0» — дефолт Enter в `_select_domain(current_domain=…, current_mask_port=…)`), `_get_mask_settings` (чтение текущих mask-настроек из telemt.toml), `_migrate_old_domain_to_tls_domains` (смена домена → прежний в `censorship.tls_domains` — старые ee-ссылки живы), `_rollback_own_site` (снапшот vhost в `_setup_own_site`, восстановление байт-в-байт вместо удаления), `_select_own_domain_submenu` — переспрос вместо молчаливого ivi.ru. Тесты: `tests/test_telemt_domain_preserve.py` (21). См. CHANGELOG (05 Dec 2026).

**Синк с апстримами:** база портов — Liafanx/MTProxyL `v1.8.9` (эксперт-каталог,
DC-watchdog, шейпинг, блок-лист, движок, Zapret2-механика) и
Mekotofeuka/MTPROTO_FIX_By_MEKO `v2.2` (PQ/SNI-чекер, GEOIP-обход, Caddy PQ,
Zapret2 v4-профили, SYN-пресеты). Порты НЕ-нативные (bash/python → Python в
стиле Химеры) — git-merge невозможен, волны фиксов переносятся вручную по отчёту
дев-скрипта `chimera/scripts/upstream_telemt_sync.py` (git ls-remote против
маркеров в `telemt_constants.py`, секции CHANGELOG / subjects коммитов,
классификация изменённых файлов по модулям-целям; коды: 0 — синкается, 1 — есть
новые версии, 2 — ошибка). После переноса — бамп маркера.

---

## 16. DPI-детекторы и гейты маскировки

| Файл | За что отвечает |
|---|---|
| `dpi_detector.py` | Детектор DPI-зондирования (анализ error.log на паттерны зондов) + меню-хаб: пункты R (dpi_response) и G (mask_gate/dpi_gate) |
| `dpi_censor_check.py` | Проверка цензора DPI (внешние тесты, автообновление апстрима Runnin4ik/dpi-detector в runtime-копию /var/lib/xray-installer/dpi-detector/) |
| `dpi_gate.py` | ML-гейт «похож ли UDP-трафик на маску» (идея AIVPN dpi_gate): 23 признака окна 24 пакета (арифметика f32 бит-в-бит AIVPN-совместима, schema v2), GBDT-инференс из JSON-модели (плоские деревья как в aivpn model.rs), свой PCAP-парсер (EN10MB/RAW, LE/BE) без зависимостей, синтетический baseline, отчёты без адресов (flow-теги SHA-256). ↴
| `mask_gate.py` | Гейт маскировки (идея AIVPN make mask-gate, адаптация под REALITY/xHTTP): live-захват tcpdump на порт Xray + тест-зонд → классификация ndpiReader (clean/fail-списки TCP+UDP) + tshark-структура + builtin-фолбэк (свой парсер TLS-записей/QUIC-формы, работает без инструментов). ↴
| `dpi_response.py` | Авто-реакция на DPI-атаку (треугольник dpi_detector → fragment_fuzzer → credential_rotation; идея «rotate without disconnect» AIVPN): уровни notify/fuzz/rotate c градацией 1/2 (lvl2 = score ≥ probe_threshold_2 или скачок ×4 против скользящей базы или mask_gate FAIL), анти-спам TG (события: старт эпизода/эскалация/напоминание при удержании lvl2 > кулдауна, нормализация после 2 тихих прогонов), кулдаун фаззера, ночное окно ротации 03-06, cooldown 6ч, ≤2 ротаций/сутки, деградация в notify-only при сбоях, авто-возврат в auto после 6ч тишины, deepcopy-state (фикс мутируемых дефолтов), cron каждые 5 мин. ↴

---

## 17. Клиентские конфиги

| Файл | За что отвечает |
|---|---|
| `client_config_export.py` | Генерация Clash Meta YAML + Sing-box JSON + VLESS-ссылки + SFTP push + one-time HTTP share с QR-кодами; 2026-09-10: clash-meta.yaml REALITY — support-x25519mlkem768 + client-fingerprint: chrome (рецепт B) |
| `subscription_multinode.py` | Мульти-нод конфиги подписки (см. секцию 3) — mihomo YAML / sing-box selector/urltest / exit-URI в base64 |
| `singbox_client_rulesets.py` | Готовые `.srs` ruleset'ы для sing-box клиентских конфигов (Podkop/OpenWrt). ↴

---

## 18. Кэш ASN

| Файл | За что отвечает |
|---|---|
| `asn_cache.py` | SQLite-кэш префиксов ASN (RIPE Stat API) + IP→ASN lookup (ip-api.com) |

---

## 19. Вендорные модули

| Файл | За что отвечает |
|---|---|
| `_vendor/dpi_detector/` | Встроенный DPI-детектор (сторонний, MIT license) |

---

## 20. Mode B — AWG Transport

| Файл | За что отвечает |
|---|---|
| `awg_transport.py` | AWG transport (Mode B): 45 функций — install/keys/config/policy-routing/tunnel-verify, single-node + multi-node + watchdog |

---

## 21. Mode B — Chain/Nodes

| Файл | За что отвечает |
|---|---|
| `chain_nodes.py` | Chain/Nodes management (Mode B): 22 функции — chain config builders, node CRUD, health/speed tests; + LB-состав нод балансировки (chain_lb_nodes, 2026-10-06 — зеркало lb_exits AWG/Mieru): чистые хелперы `_normalize_lb_nodes`/`_lb_effective_nodes` (пусто=все, <2 валидных=фолбэк на все)/`_lb_selector_tags`/`_lb_nodes_summary`; selector+observatory только по выбранным в `generate_xray_config_chain_entry_multi` (outbounds — superset); `set_lb_nodes(hosts)` headless (state + хирургический патч живого config.json + graceful-рестарт xray/nginx + TG); меню [E] мультивыбором в do_manage_nodes + строка состава в шапке/сводке/health-матрице (роль «вне состава»); гигиена при удалении ноды; пиннинг ортогонален составу. ↴

---

## 22. Веб-панель, Admin Panel и User Portal

| Файл | За что отвечает |
|---|---|
| `rest_api.py` | REST API + Admin Panel + User Portal — единый HTTP-сервер (ThreadingHTTPServer, bind 127.0.0.1). ↴
| `awg_rest_api.py` | **REST API хендлеры для AmneziaWG-пиров** — встраивается в `rest_api.py` через `awg_handle_get/post/delete/patch`. ↴
| `admin_panel.py` | HTML/CSS/JS Admin Panel — glassmorphism дизайн. Управление юзерами (создание/удаление/блокировка/пароль), ротация UUID/REALITY, бэкап. ↴
| `user_portal.py` | HTML/CSS/JS User Portal — анимированный интерфейс для юзеров. ↴
| `triple_panel.py` | **Triple Panel (порт Panel-Naive-Mieru-by-RIXXX) — TUI-модуль жизненного цикла.** Отдельный сервис `triple-web.service` (loopback, порт выбирает юзер, port_registry + ufw), фронт апстрима вендорится через download_manager (tarball → atomic swap в /var/lib/xray-installer/triple_panel_www, LICENSE-кредит MIT), версии/обновления по паттерну dpi_bypass (GitHub API releases/latest + TTL-кэш 5 мин + header row + смоук с откатом), доступ по эталону b4 через panel_nginx_front (SSH-туннель / self-signed IP / Let's Encrypt домен + ufw deny прямого порта). ↴
| `triple_panel_web.py` | **Triple Panel — веб-бэкенд (API-контракт панели поверх примитивов Chimera).** stdlib ThreadingHTTPServer (как rest_api), сессии cookie tp_session 24ч, SHA-256(соль+пароль) hmac.compare_digest. ↴
| `librechat.py` | **LibreChat — AI-чат панель (docker compose стек LibreChat-AI/LibreChat) — TUI-модуль жизненного цикла по образцу B4.** Compose-файл апстрима@иммутабельный тег качается через download_manager (лестница зеркал raw/jsDelivr/gh-прокси + ручное размещение) и патчится: пин релизного образа `librechat/librechat:<tag>` (Docker Hub), loopback-привязка портов (SSH-туннель по умолчанию), profiles rag/admin (тяжёлые опциональные сервисы), depends_on без rag; `.env` с секретами (JWT/CREDS/MEILI — создаются один раз, переживают обновления), systemd `librechat.service` (compose up/down, профили вшиты), Docker Engine авто-установка (apt → get.docker.com), версии/обновления release+pre-release (GitHub API + TTL-кэш 6ч/30мин, смоук GET /api/status с откатом compose), смена порта (port_registry перерегистрация + пере-установка nginx front vhost), доступ по эталону b4 через panel_nginx_front (SSH-туннель / self-signed IP / Let's Encrypt домен, long_timeouts для LLM-SSE; при toggle патчит DOMAIN_CLIENT/SERVER в .env). Точка входа: раздел 1 → W → 9. |

---

## 23. Hysteria2 (15 модулей)

| Файл | За что отвечает |
|---|---|
| `hysteria2_transport.py` | Hysteria2 как транспорт exit-ноды в Mode B (QUIC/UDP туннель) |
| `hysteria2_common.py` | Общие хелперы для Hysteria2 (state, конфиг, бинарник) |
| `hysteria2_menu.py` | Меню управления Hysteria2 (установка, настройка, удаление) |
| `hysteria2_exit_mgr.py` | Управление exit-нодой Hysteria2 (сервер + клиент) |
| `hysteria2_cert_mgr.py` | Управление сертификатами для Hysteria2 (self-signed + Let's Encrypt) |
| `hysteria2_traffic.py` | Учёт трафика Hysteria2 |
| `hysteria2_health.py` | Health-чеки Hysteria2 (проверка туннеля, latency) |
| `hysteria2_watchdog.py` | Watchdog — мониторинг и авто-восстановление Hysteria2 туннеля |
| `hysteria2_auto_update.py` | Автообновление бинарника Hysteria2 |
| `hysteria2_smoke_test.py` | Smoke-тест Hysteria2 после установки |
| `hysteria2_balancer.py` | Балансировщик между несколькими Hysteria2 exit-нодами |
| `hysteria2_cluster.py` | Кластер Hysteria2 нод (multi-node) |
| `hysteria2_quality.py` | Quality-метрики Hysteria2 (packet loss, jitter) |
| `hysteria2_dpi.py` | Настройка Hysteria2 для обхода DPI (port hopping, обфускация) |
| `hysteria2_backup.py` | Бэкап/восстановление конфигурации Hysteria2 |

---

## 24. Мониторинг и watchdog

| Файл | За что отвечает |
|---|---|
| `nginx_watchdog.py` | Watchdog для Nginx — мониторинг и авто-перезапуск при падении |
| `fail2ban_manager.py` | Управление fail2ban (меню, просмотр логов, разбан) |
| `fail2ban_setup.py` | Установка и настройка fail2ban для защиты SSH/Xray |

---

## 25. AmneziaWG 2.0 Standalone (14 модулей)

Standalone AmneziaWG 2.0 — отдельный VPN-протокол (не зависит от VLESS-инфраструктуры), полный порт bivlked/amneziawg-installer v5.18.4. Доступен как пункт меню 16. Все константы имеют префикс `AWGS_*` (не конфликтуют с chain Mode B `AWG_*`). State в отдельном файле `/var/lib/xray-installer/awg_standalone_state.json`.

| Файл | За что отвечает |
|---|---|
| `awg_constants.py` | Константы, пути, defaults (префикс AWGS_* — не конфликтует с chain Mode B) |
| `awg_state.py` | State management (отдельный `awg_standalone_state.json`) — load/save/peer CRUD/owner_email миграция/find_peer_by_owner |
| `awg_presets.py` | 9 carrier-пресетов (default/mobile/Yota/Tele2 MSK+Krasnoyarsk/Таттелеком/Мегафон/Билайн/T-Mobile US) |
| `awg_hw_tuning.py` | Hardware-aware tuning (sysctl/swap/NIC) — idempotent |
| `awg_apply.py` | Apply config (syncconf без даунтайма / restart fallback), `awgs_service_status`, `awgs_show_dump` |
| `awg_standalone.py` | Главный модуль: install/uninstall/menu, конфликт-чек (chain Mode B, кросс-протокольная проверка портов через `check_port_used_by_other_protocol`); NAT-helper awg-nat-rules.sh зеркалит MASQUERADE в wg-warp (18.12.2026: транзит каскада при WARP FULL, правила спят до подъёма интерфейса — boot-order-proof) |
| `awg_peers.py` | CRUD пиров + TUI меню (add/remove/list/stats/regen/modify), `owner_email` параметр, `_validate_email` |
| `awg_qr.py` | QR-коды (terminal + PNG) + `vpn://` URI для Amnezia Client. `awgs_qr_export_peer(show_terminal=True)` — API-режим передаёт False (не печатает ключ в journal). PNG chmod 0o600, AWGS_KEYS_DIR chmod 0o700. |
| `awg_expires.py` | Временные клиенты (`--expires=1h\|7d\|30d\|4w`) + cron автоудаления |
| `awg_backup.py` | Backup/Restore с rollback при ошибке |
| `awg_cascade.py` | Каскад AWG0 (вход, РФ) ↔ AWG1 (выход, зарубеж) + split-routing по RU-сетям |
| `awg_cascade_lb.py` | **LB-балансировка мульти-exit каскада (меню [6]):** все туннели awg1..awgN одновременно + диспетчер awg_lb (mangle PREROUTING, connmark save/restore — устоявшиеся соединения не мигрируют). ↴
| `awg_kernel_relay.py` | **Kernel-relay — один туннель + userspace UDP-релей (кейс Виталия, обход двустороннего кат 16к; меню каскада → п.9):** kernel AWG endpoint → 127.0.0.1:loop, релей держит два wire-флоу и сеет каждый первой DNS-датаграммой (прелеюдия — пресеты dns-fixed/dns-rand/custom-domain/custom-hex/none + refresh). Guarded-откат endpoint, атомарная публикация билета os.link, EPERM-семантика, watchdog-лестница (relaunch → авто-откат) + restore_on_boot опцией, TG awg_relay_on/dir_dead/off. FAQ AWG_KERNEL_RELAY |
| `awg_diagnose.py` | Diagnostic + carrier-compare (kernel/sysctl/UFW/service/tunnel) + **секция «Коллизии длин (S1-S4)»** (синк bivlked v6.3.1+): живые параметры против совпадения длин пакетов данных с init/response/cookie-рукопожатиями (молчаная потеря части трафика, доля по ширине H-диапазона), S4=16 (признак голого WireGuard), S1-S4=12 при H1 от нуля; wg-quick-парсер `_awgs_parse_listen_port` (комментарий/регистр/последняя строка) |
| `awg_block_ru.py` | **block-ru — запрет клиентам выхода на российские IPv4 (меню standalone → п.10;** порт bivlked v6.3.10–v6.3.13): REJECT первым в FORWARD + ipset awg_block_ru (ipdeny → ipverse → снимок; /8-гард, кэш с source-строкой, rc=3 «свежего нет»), systemd-юнит PartOf awg-quick@awg0 + еженедельный cron, block-ru.extra, Docker-aware статус (правила выше — по содержимому) |
| `awg_uninstall.py` | Полное удаление (с сохранением backup'ов опционально) |
| `awg_net_common.py` | Общий сетевой слой для AWG-модулей: NAT/MASQUERADE + sysctl + iptables-idempotency. ↴

**Синк с апстримом:** база порта — bivlked/amneziawg-installer v5.18.4; волны фиксов
переносятся вручную (порт bash→Python, не форк) с маркером `AWGS_UPSTREAM_SYNCED_TAG` в
`awg_constants.py` (текущий: v6.6.0 — волна v6.3.10–v6.6.0: block-ru-модуль, rename/expiry
без смены ключей, ACL-маска файлов клиента, EXTRA_FOREIGN_NETS каскада, ipverse-источник
ru.zone, Secure-Boot-хинт, гонки remove/cron, гард бэкапа при uninstall). Автотрекинг новых
релизов — дев-скрипт `chimera/scripts/upstream_awg_sync.py` (git ls-remote против маркера,
секции CHANGELOG — нормализация v-префикса, классификация изменённых файлов по
модулям-целям Химеры, `--apply-ru-zone` для механического обновления ru.zone-снимка).
Тег fallback-снимка ru.zone согласован с автором (v6.2.2, 8664 подсети — diff v6.2.2..v6.6.0
по cascade/ пуст, снимок не менялся).

**Дополнительно:** `awg_rest_api.py` (REST API хендлеры для веб-панели) — см. секцию 22.

---

## Структура каталогов

```
chimera/
├── _core.py              (8 093 строки — ядро, главный orchestrator)
├── __init__.py           (version = "5.0.0")
├── __all_exports.py      (реэкспорт API для программного доступа)
└── modules/              (144 модуля)
    ├── __init__.py
    ├── _vendor/          (вендорные модули)
    │   └── dpi_detector/
    └── *.py              (144 файла, см. группы выше)

vendor/                   (вендор внешних проектов — вне python-пакета)
└── b4/                   (исходники b4 v1.81.0, апстрим DanielLavrushin/b4)
    ├── src/              (Go-исходники: 561 файл, 248 тестов — engine,
    │                      nfq/tun/tproxy, discovery, mcp-сервер в src/http)
    ├── installer/        (установщик ОС-пакетов)
    ├── toolkit/          (утилиты)
    └── set-artifacts/    (готовые сеты — 6 пар Fat+Heavy: NNM, GitHub,
                           XHamster, XVideos, Meta, YT-Nocookie (4 пары
                           добавлены 06.09 вечером, эскалация-only Heavy
                           с пустыми targets) + vps-prodcdn/ — 8 сетов
                           VPS cdn-vps: Heavy-схема с эскалацией
                           всем сетам, DNS не тронут (этап 1, 06.09) +
                           vps-vpn/ — 8 сетов VPS vpn-node (то же,
                           вторая нода, 06.09 ночью) + JSON-верификации
                           MCP-кейсов; dns-блоки роутерных на своих DoH —
                           см. OWN_DOH_FAQ.md)
```

## Паттерн доступа к ядру

Все модули получают доступ к `_core.py` через `_core_module()` lazy binding:

```python
def _core_module():
    import importlib
    return importlib.import_module("chimera._core")

def some_function():
    core = _core_module()
    info = core.info
    _run = core._run
    # ...
```

Это позволяет избежать циклических импортов и работать как из интерактивного режима, так и из cron.

## CLI entry points (в main.py)

| Флаг | Что вызывает |
|---|---|
| `--status` | `do_quick_status()` |
| `--switch-mode-a` / `--switch-mode-b` | `switch_mode_ab()` |
| `--scheduled-backup` | `_scheduled_backup_run()` |
| `--update-ru-subnets` | `_ru_subnets_cli_update()` |
| `--update-as-direct` | `_as_direct_cli_update()` |
| `--autoban` | `_autoban_run_once()` |
| `--ttl-check` | `_ttl_check_and_expire()` |
| `--clear-asn-cache` | `_asn_cache_delete()` / `ASN_CACHE_DB` |
| `--tg-event` | `_tg_notify_event()` |
| `--dpi-check` | `_dpi_run_once()` |
| `--smart-balance` | `_smart_balancer_run_once()` |
| `--pinned-fallback-check` | `_pinned_node_check_and_fallback()` |
| `--h2-*` | Hysteria2 CLI entry points (12 шт.) |
| `--ingress-geoip-update` | ingress geoip update |
| `--telemt-panel-geoip-update` | telemt panel geoip update |
