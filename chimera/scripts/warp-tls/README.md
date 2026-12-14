# warp-tls: TLS-мост для WireGuard/WARP через TCP-только транзит

Пара скриптов для топологии, где WARP-клиенту (b4-target) недоступен
прямой UDP до Cloudflare WARP, но доступен TLS/TCP до моста:

```
[нода с wg-warp]                     [мост]                    [WARP]
  wg-warp ──► 127.0.0.1:9301 (udp)     warp-tls-server.py        CF endpoint
             │                       ◄──── TLS :9443 ────►  (v6/v4, udp)
             └─ warp-tls-client.py ─────┘
```

Клиент несёт WG-датаграммы в TLS-стриме (2-байтовый big-endian length +
payload, первый фрейм — общий токен), мост раскладывает их в UDP до
WARP-апстрима и возвращает эгресс тем же стримом.

## Файлы

| Файл | Где живёт | Что делает |
|---|---|---|
| `warp-tls-server.py` | нода-мост | слушает TLS :9443, релеит в WARP-апстрим |
| `warp-tls-client.py` | WARP-нода | локальный udp 127.0.0.1:9301 → TLS → мост |

Оба — только stdlib, без pip-зависимостей. Все параметры — в конфигах,
никаких хардкодов адресов/токенов в коде.

## Конфиги

Мост — `/etc/warp-tls/bridge.conf`:

```ini
[bridge]
LISTEN_HOST       = 0.0.0.0
LISTEN_PORT       = 9443
UPSTREAM_HOST     = 2606:4700:d0::a29f:c001   # пример: WARP endpoint v6
UPSTREAM_PORT     = 2408
TOKEN             = замените-на-свою-строку
CERT              = /etc/ssl/warpbridge.crt
KEY               = /etc/ssl/warpbridge.key
HANDSHAKE_TIMEOUT = 15
IDLE_TIMEOUT      = 300
MAX_SESSIONS      = 4
BACKLOG           = 256
```

Клиент — `/etc/warp-tls/bridge-client.conf`:

```ini
[client]
SERVER_HOST     = 203.0.113.10        # адрес моста
SERVER_PORT     = 9443
TOKEN           = замените-на-свою-строку
LOCAL_UDP_HOST  = 127.0.0.1
LOCAL_UDP_PORT  = 9301
CONNECT_TIMEOUT = 15
READ_TIMEOUT    = 60
RETRY_DELAY     = 2
```

На WARP-ноде wg-warp указывает endpoint `127.0.0.1:9301` (маскируется
адрес из `/etc/wireguard/warp.conf`).

## systemd

Мост (юнит `/etc/systemd/system/warp-tls-bridge.service`):

```ini
[Unit]
Description=TLS bridge for b4-target WARP (WARP egress over TCP transit)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/bin/warp-tls-server.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Клиент — аналогично (`warp-tls-client.py`, `Restart=always`).

## Установка

```bash
# мост
install -m 0755 warp-tls-server.py /usr/local/bin/
$EDITOR /etc/warp-tls/bridge.conf        # см. выше
systemctl daemon-reload && systemctl enable --now warp-tls-bridge

# клиент
install -m 0755 warp-tls-client.py /usr/local/bin/
$EDITOR /etc/warp-tls/bridge-client.conf
systemctl daemon-reload && systemctl enable --now warp-tls-client
```

Сертификат моста — обычный self-signed/san: клиент работает с
`check_hostname=False` (секрет — токен, не сертификат).

## Файрвол

1. На мосту открыть TCP-порт наружу (ufw allow <port>/tcp).
2. Если на мосту работает chimera ipban — добавить IP WARP-ноды в
   allowlist-исключения, чтобы бан чужой ASN не резал релей:

   ```
   Меню Chimera → Безопасность → IP-БАН → [6] Исключения (allowlist)
   → Добавить: <ip-ноды-warp> tcp <порт-моста>
   ```

   Исключение встаёт ПЕРВОЙ строкой INPUT (выше ban-DROP) и переживает
   reboot/регенерации — см. модуль `chimera/modules/ipban.py`.

## Почему так (инцидент 12.2026)

Первая версия моста умирала от одного сканера: `listen(2)` +
блокирующий `wrap_socket` в главном accept-цикле — зависший клиент
навсегда останавливал accept, очередь переполнялась, ядро молча рвало
SYN (маркер: рост `nstat TcpExtListenOverflows`). Плюс утечки
fd/потоков (~3 fd на каждую реконнект-волну клиента; 4506 fd за
неделю). Текущая версия: хендшейк в потоке соединения, backlog 256,
лимит сессий, полный cleanup в try/finally, таймауты на штиль.
Симптом рецидива — рост ListenOverflows при живом процессе; лечение —
`systemctl restart warp-tls-bridge`.
