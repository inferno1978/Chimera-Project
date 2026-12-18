#!/usr/bin/env python3
"""
chimera/modules/warp_remote.py
───────────────────────────────────────────────────────────────────────────────
Удалённая установка Cloudflare WARP на Exit-ноду по SSH (Flow-интеграция,
баглог 16.12.2026: «в установочном Flow нет запроса на установку CF WARP
при каскадной схеме»).

Зачем: схема unswitch-style — Entry (РФ) → Exit (зарубежный VPS) →
Cloudflare WARP → Интернет. Exit-нода с WARP не светит свой реальный IP:
интернет видит egress Cloudflare (104.28.x.x), гео egress следует за
страной Exit-ноды. На Entry WARP НЕ ставится (он не выпускает клиентский
трафик в интернет — см. WARP_FAQ.md).

Механика (зеркалит warp.py install_warp(), но по SSH и без python-стека
на удалённой стороне — только bash). Доводка по результатам реального
деплоя на 5 Exit-нодах (16.12.2026):
  1. SSH-проверка (sshpass -e для пароля, пароль только через env, как в
     awg_transport.awg_setup_remote_server)
  2. Захват реального шлюза/интерфейса Exit-ноды ДО любых изменений +
     $SSH_CONNECTION → собственный IP ноды (для policy-rule 30000)
  3. apt/dnf install wireguard wireguard-tools
  4. Скачивание wgcf (GitHub, 3 зеркала — github/ghproxy — паттерн
     hysteria2_exit_mgr). Прод: все зеркала МЕРТВЫ с хостингов нод →
     SFTP-фолбэк — заливка локального бинаря wgcf с машины-менеджера
     (scp той же sshpass/BatchMode-машинерией, WGCF_LOCAL_CANDIDATES)
  5. Пиннинг CF-хостов в /etc/hosts (прод: DNS-стек нод флэйкается —
     AdGuardHome на 127.0.0.1 + resolv.conf «timeout:1 attempts:1»
     роняли wgcf register/generate) + регистрация CF-аккаунта с
     анти-429 ретраями (3 попытки, паузы 30/60 сек — как _wgcf_register)
  6. wgcf generate → Table = off (ядро Exit-ноды не трогает основную
     таблицу маршрутизации) + вырезаем DNS-строки (как _inject_table_off);
     аккаунт в /etc/wireguard/ (переживает удаление — анти-429)
  7. systemctl enable --now wg-quick@wg-warp
  8. ЗАЩИТА маршрутов ДО FULL (иначе каскад и SSH отвалятся):
       - IP нашего SSH-подключения (= IP Entry, если ставим с Entry)
       - protect_ips (аргумент — например, IP Entry-ноды)
       - established-пиры :443 ноды (борд/панель — прод-деплой)
       - все IPv4 Endpoint'а (engage.cloudflareclient.com — anycast)
  9. Watchdog (systemd-run --on-active=120s): если за 120 сек маркер
     /etc/warp-remote-confirmed не создан — снять split-default
     (связь восстановится сама). Паттерн warp.py commit-confirm.
     FULL: split-default 0.0.0.0/1 + 128.0.0.0/1 + таблица 1000
     (default via gw dev iface) + policy-rule pref 30000 from <IP ноды>
     lookup 1000 — трафик от собственного IP ноды (SSH/борд) мимо WARP
 10. Верификация с нашей стороны: SSH жив + trace warp=on; ПЕРВАЯ проба —
     https://1.1.1.1/cdn-cgi/trace (без DNS-зависимости), фолбэк —
     www.cloudflare.com. Провал → диагностика ДО отката: свежесть
     хендшейка; мёртв (>120 с — DE-инцидент: хостинг резал UDP 2408,
     рабочий порт нашли свипом — 162.159.192.1:894) → sweep
     Endpoint-портов CF (WARP_ENDPOINT_RETRY_IPS × 57 портов, триггер
     ping -I wg-warp, критерий — свежий latest-handshakes <60 с), HIT
     фиксируется в конфиг + репроверка trace; хендшейк жив → MTU 1280
     + репроверка. Не помогло → немедленный откат split-default.
 11. Успех → маркер + отмена watchdog + ПЕРСИСТЕНТНОСТЬ: PostUp/PostDown
     в wg-warp.conf — КАЖДЫЙ сегмент с «|| true» (wg-quick исполняет
     хуки под set -e, а при wg-quick down интерфейс УЖЕ удалён —
     «; true» в конце цепочки не спасает, DE-инцидент: рестарт помечал
     сервис failed и WARP лежал) + таблица 1000 + rule 30000 +
     PersistentKeepalive = 25. Затем РЕСТАРТ-ПРУФ: systemctl restart
     wg-quick@wg-warp + повторная верификация (SSH/маршруты/trace);
     провал → восстановление конфига из бэкапа + полный откат. Сбой
     записи персистентности НЕ валит живой WARP (только warn — не
     переживёт рестарт, но сейчас работает).

Точки вызова:
  • install_prompts.prompt_warp_choice() + _core.do_full_install() (B:
    VLESS/AWG-транспорты, по каждой ноде)
  • hysteria2_exit_mgr.h2_exit_remote_install(install_warp=...) (H2)

Автономность: модуль не импортирует chimera._core на верхнем уровне
(ленивая привязка, паттерн warp.py), box_renderer — только для вывода.
"""
from __future__ import annotations

# ── Стандартная библиотека ───────────────────────────────────────────────────
import os
import subprocess
import sys
import time
from pathlib import Path

# Standalone-запуск (python warp_remote.py) — паттерн warp.py: добавляем
# корень проекта в sys.path ДО локальных импортов.
if __name__ == "__main__":
    _project_root = Path(__file__).resolve().parent.parent.parent
    if str(_project_root) not in sys.path:
        sys.path.insert(0, str(_project_root))

# ── Локальные импорты (вывод в стиле проекта: рамки, боксы) ───────────────────
from chimera.modules.box_renderer import (
    _box_top, _box_row, _box_sep, _box_bottom,
    RED, GREEN, YELLOW, CYAN, DIM, NC, BOLD,
)


# =============================================================================
#  ЛЕНИВАЯ ПРИВЯЗКА К ЯДРУ (_core.py) — паттерн warp.py
# =============================================================================
def _core_module():
    """Возвращает модуль chimera._core, импортируя его лениво."""
    import importlib
    return importlib.import_module("chimera._core")


def _info(msg: str) -> None:
    print(f"{CYAN}[INFO]{NC}  {msg}")
    _core_module().log_to_file("INFO", f"warp_remote: {msg}")


def _success(msg: str) -> None:
    print(f"{GREEN}[OK]{NC}    {msg}")
    _core_module().log_to_file("SUCCESS", f"warp_remote: {msg}")


def _warn(msg: str) -> None:
    print(f"{YELLOW}[WARN]{NC}  {msg}")
    _core_module().log_to_file("WARN", f"warp_remote: {msg}")


# =============================================================================
#  КОНСТАНТЫ
# =============================================================================
WGCF_FALLBACK_TAG = "v2.2.31"
WGCF_GH_API = "https://api.github.com/repos/ViRb3/wgcf/releases/latest"
REMOTE_WORKDIR = "/root/warp-wgcf"
REMOTE_CONF = "/etc/wireguard/wg-warp.conf"
REMOTE_ACCOUNT = "/etc/wireguard/wgcf-account.toml"
REMOTE_CONFIRM_MARKER = "/etc/warp-remote-confirmed"
WATCHDOG_UNIT = "warp-remote-confirm"
WATCHDOG_TIMEOUT_SEC = 120
# Анти-429: паузы между попытками регистрации (как warp.py _wgcf_register)
REGISTER_RETRY_SLEEPS = (30, 60)
SSH_TIMEOUT_SEC = 120
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
# Прод-деплой 16.12.2026: ПЕРВАЯ trace-проба — 1.1.1.1 (без DNS-зависимости:
# DNS-стек нод флэйкается), www.cloudflare.com — фолбэк (он же запиннен в hosts)
TRACE_PRIMARY = "https://1.1.1.1/cdn-cgi/trace"
# Пиннинг CF-хостов в /etc/hosts ноды: DNS-резолв с нод падал (AdGuardHome
# на 127.0.0.1, resolv.conf «timeout:1 attempts:1») — wgcf register/generate
# не доходили до API. Пары прод-деплоя (anycast Cloudflare — публичные).
CF_HOSTS_PIN_IPS = (
    ("api.cloudflareclient.com", "162.159.143.174"),
    ("engage.cloudflareclient.com", "162.159.192.1"),
    ("www.cloudflare.com", "104.16.124.96"),
)
# SFTP-фолбэк wgcf: все GitHub-зеркала мертвы с хостингов нод (прод) —
# бинарь заливается с машины-менеджера (на Entry, где стоит Химера,
# wgcf обычно уже есть в /usr/local/bin/wgcf)
WGCF_LOCAL_CANDIDATES = ("/usr/local/bin/wgcf", "/tmp/wgcf")
# Endpoint-retry (DE-инцидент: хостинг резал UDP 2408 к CF — туннель
# поднимался, хендшейк мёртв; свип нашёл рабочий 162.159.192.1:894).
# Порядок портов — прод-свип: 2408 первый (дефолт), 894 — выживший на DE.
WARP_ENDPOINT_RETRY_IPS = ("162.159.192.1", "162.159.193.10", "162.159.192.2")

# Host-маршруты эндпоинтов CF для PostUp/PostDown (FULL v2, 17.12.2026).
# Анти-петля: без них шифропакеты wg-warp ныряют в 0.0.0.0/1 → self-loop
# → хендшейк умирает. 162.159.143.174 = api.cloudflareclient.com
# (резолв engage на нодах даёт эти же адреса — динамический getent в
# установке добавляет свежие сверх констант).
# ВНИМАНИЕ (FULL v2): флот/Entry/SSH-клиенты БОЛЬШЕ не получают host-
# маршрутов — весь их трафик (включая mtr до любых целей) идёт за CF,
# а защита входящих — генерический policy-rule from <node_ip> (просьба
# владельца 17.12.2026: «по mtr -rwzbc нигде не было никаких узлов
# провайдера» — host-маршруты флота показывали провайдера в трейсах).
WARP_ENDPOINT_ROUTE_IPS = ("162.159.192.1", "162.159.192.2",
                           "162.159.193.10", "162.159.143.174")
# AWG-каскад транзит (инцидент 18.12.2026, «хендшейки ходят — данные
# нет»): FULL уводит эгресс ноды в wg-warp (0.0.0.0/1+128.0.0.0/1,
# ::/1+8000::/1), а транзит AWG-каскада на exit-нодах был привязан к
# физическому WAN (FORWARD -i awg0 -o $WAN + MASQUERADE -o $WAN от
# awg_standalone/каскада): пакеты каскада выходят в wg-warp, старые
# правила не матчатся → FORWARD policy DROP при живых хендшейках
# (прод-деградация AWG-групп на 4 exit-нодах, 17-18.12.2026). Лечение:
# зеркальные правила транзита в wg-warp по ПОДСЕТЯМ, ОБНАРУЖЕННЫМ на awg0
# (детект, не хардкод), вставкой ДО ufw-цепочек (-I FORWARD 1/2) — иначе
# ufw «deny (routed)» роняет/логирует каскад раньше append-правил.
WARP_AWG_CASCADE_IFACE = "awg0"
WARP_ENDPOINT_RETRY_PORTS = (2408, 894, 500, 1701, 4500, 943, 928, 1002, 2506, 854, 859, 864, 878, 880, 890, 891, 903, 908, 934, 939, 942, 945, 946, 955, 968, 987, 988, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 6106, 6107, 6335, 6461, 7914, 7942, 7963, 8974, 9001, 9008, 9059, 9436)

_ARCH_MAP = {
    "x86_64": "amd64", "amd64": "amd64",
    "aarch64": "arm64", "arm64": "arm64",
    "armv7l": "arm", "armv6l": "arm", "arm": "arm",
    "i686": "386", "i386": "386", "386": "386",
}


# =============================================================================
#  ЧИСТЫЕ ФУНКЦИИ (тестируемые без SSH)
# =============================================================================
def _is_ipv4(s: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address((s or "").strip())
        return ":" not in (s or "")
    except ValueError:
        return False


def parse_global_v6(addr_out: str) -> str:
    """Глобальный IPv6-адрес из вывода `ip -6 addr show dev IF scope global`
    (первый inet6 без fe80). Пустая строка = глобального v6 нет → FULL v2
    работает в v4-only (v6-сегменты не генерируются)."""
    for ln in (addr_out or "").splitlines():
        ln = ln.strip()
        if ln.startswith("inet6 "):
            tok = ln.split()[1] if len(ln.split()) > 1 else ""
            addr = tok.split("/")[0]
            if addr and not addr.lower().startswith("fe80"):
                return addr
    return ""


def sanitize_protect_ips(ips) -> list:
    """Голые валидные IPv4 без дублей (в исходном порядке). Чистая функция."""
    result: list = []
    for raw in (ips or []):
        ip = (raw or "").strip()
        if "/" in ip:
            ip = ip.split("/", 1)[0].strip()
        if ip and _is_ipv4(ip) and ip not in result:
            result.append(ip)
    return result


def parse_default_route(route_line: str) -> tuple:
    """`default via 10.0.0.1 dev ens3 onlink` → ("10.0.0.1", "ens3").
    `default dev eth0` → (None, "eth0"). Возвращает (None, None), если
    строку разобрать не удалось. Зеркалит логику warp.py
    _capture_original_route() — но для удалённого парсинга bash-вывода."""
    line = (route_line or "").strip().splitlines()
    if not line:
        return (None, None)
    parts = line[0].split()
    if not parts or parts[0] != "default":
        return (None, None)
    gw = None
    iface = None
    for i, p in enumerate(parts):
        if p == "via" and i + 1 < len(parts):
            gw = parts[i + 1]
        if p == "dev" and i + 1 < len(parts):
            iface = parts[i + 1]
    if iface is None:
        return (None, None)
    return (gw, iface)


def protective_route_cmd(ip: str, gw, iface: str) -> str:
    """host-маршрут /32 мимо wg-warp. `onlink` безусловно (типичная
    /32-адресация VPS — без флага ядро отвергнет via-маршрут; на on-link
    дефолте флаг безвреден). Дословно та же логика, что
    warp.py _protective_route_cmd / _ensure_ssh_route."""
    if gw:
        return f"ip route replace {ip}/32 via {gw} dev {iface} onlink"
    return f"ip route replace {ip}/32 dev {iface}"


def wgcf_download_urls(arch: str, tag: str) -> list:
    """Три зеркала скачивания wgcf (github → ghproxy × 2) — паттерн
    hysteria2_exit_mgr._h2_latest_url()."""
    base = (f"https://github.com/ViRb3/wgcf/releases/download/"
            f"{tag}/wgcf_{tag.lstrip('v')}_linux_{arch}")
    return [
        base,
        base.replace("https://github.com/", "https://ghproxy.net/https://github.com/"),
        base.replace("https://github.com/", "https://mirror.ghproxy.com/https://github.com/"),
    ]


def rollback_cmd() -> str:
    """Снятие split-default (связь восстанавливается мгновенно: основной
    default-маршрут мы не трогали никогда). Туннель не останавливаем —
    diagnóstico доступен оператору через WARP manager на Exit-ноде."""
    return ("ip route del 0.0.0.0/1 dev wg-warp 2>/dev/null; "
            "ip route del 128.0.0.0/1 dev wg-warp 2>/dev/null; true")


def watchdog_cmd(timeout_sec: int = WATCHDOG_TIMEOUT_SEC) -> str:
    """systemd-run --on-active: если маркер подтверждения не появился за
    timeout_sec — снять split-default. Паттерн warp.py
    _schedule_rollback_watchdog(), но bash-only для удалённой ноды."""
    return (
        f"systemd-run --unit={WATCHDOG_UNIT} --on-active={timeout_sec}s "
        f"--description='WARP remote commit-confirm' "
        f"/bin/bash -c 'test -f {REMOTE_CONFIRM_MARKER} || ( {rollback_cmd()} )'"
    )


def cancel_watchdog_cmds() -> str:
    return (f"systemctl stop {WATCHDOG_UNIT}.timer 2>/dev/null; "
            f"systemctl reset-failed {WATCHDOG_UNIT}.service 2>/dev/null; true")


def cf_hosts_pin_cmd() -> str:
    """Пиннинг CF-хостов в /etc/hosts ноды (идемпотентно: grep -qE уже
    запинненных не трогает). Лечит флэйкающийся DNS-стек нод — прод
    16.12.2026: wgcf register/generate падали на резолве api/engage.
    Точка в имени хоста заэкранирована для grep -E ('.' → '\\.', без re)."""
    segs = []
    for host, ip in CF_HOSTS_PIN_IPS:
        host_esc = host.replace(".", "\\.")
        segs.append(
            f"grep -qE '^[0-9.]+ +{host_esc}' /etc/hosts "
            f"|| echo '{ip} {host}' >> /etc/hosts"
        )
    return " ; ".join(segs) + " ; echo HOSTS_OK"


def awg_cascade_probe_cmd() -> str:
    """Одна SSH-команда: детект AWG-каскад-exit на ноде (инцидент
    18.12.2026). awg0 отсутствует/без каскадных подсетей → AWGC_NONE;
    иначе AWGC_V4=<subnet|-> AWGC_V6=<subnet|-> (первая подключённая
    подсеть семейства — транзит каскада живёт /24+/64). 172.16/12 —
    chimera-диапазон v4 (awg_standalone: «широкая MASQUERADE
    172.16.0.0/12 — каскад-exit получает транзит с любой
    chimera-подсети»), fd66:/8 — ULA AWG. На каскадных головах awg0
    тоже существует, но подсети клиентов (172.16.8x/fd66:66:8x)
    отличаются от exit-диапазона — probe матчит и их: транзит-правила
    на голове безвредны (wg-warp на голове не поднимается Flow —
    Entry WARP не ставится, см. WARP_FAQ)."""
    ifc = WARP_AWG_CASCADE_IFACE
    return (
        "if ! ip link show " + ifc + " >/dev/null 2>&1; "
        "then echo AWGC_NONE; exit 0; fi; "
        "V4=$(ip -4 route show dev " + ifc + " 2>/dev/null | "
        "awk '$1 ~ /^172[.]16[.]/ {print $1; exit}'); "
        "V6=$(ip -6 route show dev " + ifc + " 2>/dev/null | "
        "awk '$1 ~ /^fd66:/ {print $1; exit}'); "
        'if [ -z "$V4" ] && [ -z "$V6" ]; then echo AWGC_NONE; exit 0; fi; '
        'echo "AWGC_V4=${V4:--}"; echo "AWGC_V6=${V6:--}"'
    )


def parse_awg_cascade_probe(out: str) -> tuple:
    """(v4_subnet, v6_subnet) из вывода awg_cascade_probe_cmd —
    ('172.16.91.0/24', 'fd66:66:91::/64'). AWGC_NONE/мусор/невалидные
    подсети/чужое семейство → ('', ''). ip_network(strict=False)
    нормализует host-биты; валидация обязательна: строка уходит в
    iptables-команды (инъекция через подсеть исключена по белому списку
    синтаксиса)."""
    import ipaddress
    v4 = v6 = ""
    for ln in (out or "").splitlines():
        ln = ln.strip()
        if "=" not in ln:
            continue
        key, _, val = ln.partition("=")
        val = val.strip()
        if not val or val == "-":
            continue
        if key in ("AWGC_V4", "AWGC_V6"):
            try:
                net = ipaddress.ip_network(val, strict=False)
            except ValueError:
                continue
            if key == "AWGC_V4" and net.version == 4:
                v4 = str(net)
            elif key == "AWGC_V6" and net.version == 6:
                v6 = str(net)
    return (v4, v6)


def awg_cascade_transit_segments(v4nets=None, v6nets=None) -> list:
    """Идемпотентные сегменты транзита AWG-каскада в wg-warp (v4+v6).

    Инцидент 18.12.2026: FULL уводит эгресс в wg-warp, транзит каскада
    был привязан к физическому WAN → чёрная дыра при живых хендшейках.
    Вставка -I FORWARD 1/2 — ДО ufw-цепочек (default ufw «deny (routed)»
    роняет/логирует каскад раньше append-правил: прод-шум [UFW BLOCK]
    IN=awg0 + drop-счётчики). MASQUERADE — по подсети: каскадный транзит
    после SNAT головы лежит в подсети awg0 самой ноды. Дисциплина
    «|| true» на каждом сегменте — PostUp wg-quick под set -e (DE-инцидент)."""
    segs = []
    v4 = [n for n in (v4nets or []) if n]
    v6 = [n for n in (v6nets or []) if n]
    ifc = WARP_AWG_CASCADE_IFACE
    if v4:
        segs.append(
            "iptables -C FORWARD -i " + ifc + " -o wg-warp -j ACCEPT "
            "2>/dev/null || iptables -I FORWARD 1 -i " + ifc +
            " -o wg-warp -j ACCEPT || true")
        segs.append(
            "iptables -C FORWARD -i wg-warp -o " + ifc + " -m conntrack "
            "--ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || "
            "iptables -I FORWARD 2 -i wg-warp -o " + ifc + " -m conntrack "
            "--ctstate RELATED,ESTABLISHED -j ACCEPT || true")
        for net in v4:
            segs.append(
                "iptables -t nat -C POSTROUTING -s " + net +
                " -o wg-warp -j MASQUERADE 2>/dev/null || "
                "iptables -t nat -A POSTROUTING -s " + net +
                " -o wg-warp -j MASQUERADE || true")
    if v6:
        segs.append(
            "ip6tables -C FORWARD -i " + ifc + " -o wg-warp -j ACCEPT "
            "2>/dev/null || ip6tables -I FORWARD 1 -i " + ifc +
            " -o wg-warp -j ACCEPT || true")
        segs.append(
            "ip6tables -C FORWARD -i wg-warp -o " + ifc + " -m conntrack "
            "--ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || "
            "ip6tables -I FORWARD 2 -i wg-warp -o " + ifc + " -m conntrack "
            "--ctstate RELATED,ESTABLISHED -j ACCEPT || true")
        for net in v6:
            segs.append(
                "ip6tables -t nat -C POSTROUTING -s " + net +
                " -o wg-warp -j MASQUERADE 2>/dev/null || "
                "ip6tables -t nat -A POSTROUTING -s " + net +
                " -o wg-warp -j MASQUERADE || true")
    return segs


def awg_cascade_transit_cleanup_segments(v4nets=None, v6nets=None) -> list:
    """Сегменты снятия транзита awg0↔wg-warp (PostDown/выключение WARP):
    правила мертвы без интерфейса wg-warp. Каждое удаление «|| true» —
    PostDown исполняется уже после удаления интерфейса (DE-инцидент:
    без || true падал весь wg-quick down → restart помечал failed)."""
    segs = []
    v4 = [n for n in (v4nets or []) if n]
    v6 = [n for n in (v6nets or []) if n]
    ifc = WARP_AWG_CASCADE_IFACE
    if v4:
        segs.append("iptables -D FORWARD -i " + ifc +
                    " -o wg-warp -j ACCEPT 2>/dev/null || true")
        segs.append("iptables -D FORWARD -i wg-warp -o " + ifc +
                    " -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT "
                    "2>/dev/null || true")
        for net in v4:
            segs.append("iptables -t nat -D POSTROUTING -s " + net +
                        " -o wg-warp -j MASQUERADE 2>/dev/null || true")
    if v6:
        segs.append("ip6tables -D FORWARD -i " + ifc +
                    " -o wg-warp -j ACCEPT 2>/dev/null || true")
        segs.append("ip6tables -D FORWARD -i wg-warp -o " + ifc +
                    " -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT "
                    "2>/dev/null || true")
        for net in v6:
            segs.append("ip6tables -t nat -D POSTROUTING -s " + net +
                        " -o wg-warp -j MASQUERADE 2>/dev/null || true")
    return segs


def awg_cascade_transit_check_cmd(v4nets=None, v6nets=None) -> str:
    """Проверка «транзит стоит»: iptables -C по каждому семейству с
    подсетями → echo AWGC_TR_OK | AWGC_TR_NO (решение принимает вызывающий:
    для каскадной ноды отсутствие транзита при FULL = чёрная дыра —
    останавливаем установку/откатываемся, связь дороже фичи)."""
    checks = []
    if [n for n in (v4nets or []) if n]:
        checks.append("iptables -C FORWARD -i " + WARP_AWG_CASCADE_IFACE +
                      " -o wg-warp -j ACCEPT")
    if [n for n in (v6nets or []) if n]:
        checks.append("ip6tables -C FORWARD -i " + WARP_AWG_CASCADE_IFACE +
                      " -o wg-warp -j ACCEPT")
    if not checks:
        return "echo AWGC_TR_OK"
    return ("( " + " && ".join(checks) + " ) 2>/dev/null "
            "&& echo AWGC_TR_OK || echo AWGC_TR_NO")


def postup_cmd(endpoint_ips=None, gw=None, iface: str = "",
               node_ip: str = "", v6: str = "", v6gw: str = "",
               awg_v4nets=None, awg_v6nets=None) -> str:
    """PostUp-хук wg-quick (персистентность FULL v2, 17.12.2026).
    КАЖДЫЙ сегмент оканчивается «|| true» — КРИТИЧНО: wg-quick исполняется
    под set -e, хуки идут через (eval "...") в сабшелле (set -e
    наследуется), и при wg-quick down интерфейс уже удалён (del_if ДО
    PostDown) — без «|| true» на КАЖДОЙ команде падение первой же роняло
    весь wg-quick down → systemctl restart помечал сервис failed → WARP
    лежал (DE-инцидент 16.12.2026; «; true» в конце цепочки НЕ спасает —
    set -e прерывает на первой упавшей).

    Схема FULL v2 («весь трафик за Cloudflare», просьба владельца
    17.12.2026 — mtr -rwzbc с нод нигде не должен показывать узлы
    провайдера):
      • host-маршруты ТОЛЬКО для эндпоинтов CF (анти-петля); флот/Entry/
        SSH-клиенты host-маршрутов НЕ получают — их трафик (включая
        mtr) идёт через туннель;
      • защита SSH/каскада — генерический policy-rule pref 30000 «from
        <node_ip> → table 1000»: ОТВЕТЫ на все входящие (SSH, VLESS от
        Entry, борд) всегда напрямую через физический шлюз, а новые
        исходящие (mtr/curl/freedom Xray) — в туннель;
      • IPv6 зеркально (без этого v6 утекал через провайдера при
        domainStrategy UseIPv6v4): при глобальном v6 на ноде —
        table 1000 v6 default + rule «from <v6>» + ::/1 + 8000::/1.
      • AWG-каскад транзит (awg_v4nets/awg_v6nets, инцидент 18.12.2026):
        идемпотентные awg0↔wg-warp правила ДО split-дефолтов — окно
        нулевое: пока сплиты не встали, каскад продолжает идти старыми
        (WAN) правилами; после сплитов сразу матчится новый транзит.
    Порядок сегментов: эндпоинты → таблицы → rules → каскад-транзит →
    split-дефолты (rules ДО сплитов — живые SSH/каскад не ныряют в
    туннель на мгновение применения)."""
    via = f"via {gw} " if gw else ""
    ips = [i for i in (endpoint_ips or []) if i] or list(WARP_ENDPOINT_ROUTE_IPS)
    segs = []
    for ip in ips:
        segs.append(f"ip route replace {ip}/32 {via}dev {iface} onlink || true")
    segs.append(f"ip route replace table 1000 default {via}dev {iface} onlink || true")
    if v6 and v6gw:
        segs.append(f"ip -6 route replace table 1000 default via {v6gw} "
                    f"dev {iface} onlink || true")
    if node_ip:
        segs.append(f"ip rule add pref 30000 from {node_ip} lookup 1000 "
                    "2>/dev/null || true")
    if v6:
        segs.append(f"ip -6 rule add pref 30000 from {v6} lookup 1000 "
                    "2>/dev/null || true")
    segs.extend(awg_cascade_transit_segments(awg_v4nets, awg_v6nets))
    segs.append("ip route add 0.0.0.0/1 dev wg-warp 2>/dev/null || true")
    segs.append("ip route add 128.0.0.0/1 dev wg-warp 2>/dev/null || true")
    if v6:
        segs.append("ip -6 route add ::/1 dev wg-warp 2>/dev/null || true")
        segs.append("ip -6 route add 8000::/1 dev wg-warp 2>/dev/null || true")
    segs.append("true")
    return "; ".join(segs)


def postdown_cmd(node_ip: str = "", v6: str = "",
                 awg_v4nets=None, awg_v6nets=None) -> str:
    """PostDown-хук wg-quick — зеркален postup_cmd FULL v2 (каждый сегмент
    с «|| true»: на момент PostDown интерфейс wg-warp УЖЕ удалён —
    «ip route del ... dev wg-warp» даёт non-zero, без «|| true» set -e
    ронял цепочку и wg-quick down падал — DE-инцидент). Чистит v4+v6:
    split-дефолты, rules 30000, таблицы 1000 + транзит AWG-каскада
    (awg_v4nets/awg_v6nets — правила к несуществующему wg-warp мертвы)."""
    segs = list(awg_cascade_transit_cleanup_segments(awg_v4nets, awg_v6nets))
    segs += [
        "ip route del 0.0.0.0/1 dev wg-warp 2>/dev/null || true",
        "ip route del 128.0.0.0/1 dev wg-warp 2>/dev/null || true",
    ]
    if v6:
        segs.append("ip -6 route del ::/1 dev wg-warp 2>/dev/null || true")
        segs.append("ip -6 route del 8000::/1 dev wg-warp 2>/dev/null || true")
    if node_ip:
        segs.append(f"ip rule del pref 30000 from {node_ip} 2>/dev/null || true")
    if v6:
        segs.append(f"ip -6 rule del pref 30000 from {v6} 2>/dev/null || true")
    segs.append("ip route del table 1000 default 2>/dev/null || true")
    if v6:
        segs.append("ip -6 route del table 1000 default 2>/dev/null || true")
    segs.append("true")
    return "; ".join(segs)


def persist_wg_conf_cmd(postup: str, postdown: str) -> str:
    """Запись персистентности в /etc/wireguard/wg-warp.conf: бэкап с
    таймстампом → PostUp/PostDown после [Interface] (через printf во
    временный файл + sed 'r' — без sed-разделителей, пути с '/' не
    конфликтуют) → PersistentKeepalive = 25 под [Peer] (NAT-keepalive,
    прод: без него хендшейк протухал за молчания) → валидация
    wg-quick strip (парсер wg-quick обязан принять конфиг) → PERSIST_OK.
    Одинарные кавычки в хуках экранированы '\'\'' (хуки их не несут,
    защита от будущих правок)."""
    esc_up = (postup or "").replace("'", "'\\''")
    esc_down = (postdown or "").replace("'", "'\\''")
    return (
        f"cp {REMOTE_CONF} {REMOTE_CONF}.bak.$(date +%Y%m%d%H%M%S) 2>/dev/null ; "
        f"printf '%s\\n' 'PostUp = {esc_up}' 'PostDown = {esc_down}' > /tmp/.warp-persist ; "
        f"sed -i '/^PostUp =/d;/^PostDown =/d' {REMOTE_CONF} ; "
        f"sed -i '/^\\[Interface\\]$/r /tmp/.warp-persist' {REMOTE_CONF} ; "
        f"rm -f /tmp/.warp-persist ; "
        f"grep -q '^PersistentKeepalive' {REMOTE_CONF} || "
        f"sed -i '/^\\[Peer\\]$/a PersistentKeepalive = 25' {REMOTE_CONF} ; "
        f"wg-quick strip wg-warp >/dev/null 2>&1 && echo PERSIST_OK"
    )


def handshake_age_cmd() -> str:
    """Возраст последнего хендшейка wg-warp (сек; 999999 = хендшейка
    нет/мёртв). Разделитель веток диагностики верификации: >120 —
    хендшейк мёртв (DE-кейс: хостинг режет UDP-порт) → endpoint-sweep;
    <=120 — жив, но trace пуст → MTU-кейс."""
    return ("H=$(wg show wg-warp latest-handshakes 2>/dev/null | awk '{print $2}') ; "
            "NOW=$(date +%s) ; "
            'if [ -n "$H" ] && [ "$H" -gt 0 ]; then echo $((NOW-H)) ; '
            "else echo 999999 ; fi")


def endpoint_sweep_cmd(ip: str) -> str:
    """Серверный sweep Endpoint-портов CF на ОДНОМ IP: весь цикл живёт
    на ноде (57 портов × (ping-триггер 4с + пауза 3с)), наружу — только
    итог: WARP_ENDPOINT_HIT <ip>:<port> / SWEEP_EXHAUSTED /
    SWEEP_NO_PEER. Критерий HIT — свежий latest-handshakes (<60 сек)
    после ping -I wg-warp (только трафик В туннеле двигает хендшейк).
    DE-инцидент 16.12.2026: хостинг резал UDP 2408 к CF — свип в порядке
    WARP_ENDPOINT_RETRY_PORTS (2408 первый, 894 — выживший на DE) нашёл
    рабочий 162.159.192.1:894."""
    ports = " ".join(str(p) for p in WARP_ENDPOINT_RETRY_PORTS)
    return (
        "PK=$(wg show wg-warp peers | head -1) ; "
        '[ -n "$PK" ] || { echo SWEEP_NO_PEER ; exit 1 ; } ; '
        "for P in " + ports + " ; do "
        "wg set wg-warp peer \"$PK\" endpoint " + ip + ":$P 2>/dev/null ; "
        "ping -I wg-warp -c 1 -W 4 1.0.0.1 >/dev/null 2>&1 ; sleep 3 ; "
        "H=$(wg show wg-warp latest-handshakes 2>/dev/null | awk '{print $2}') ; "
        "NOW=$(date +%s) ; "
        'if [ -n "$H" ] && [ "$H" -gt 0 ] && [ $((NOW-H)) -lt 60 ]; then '
        'echo "WARP_ENDPOINT_HIT ' + ip + ':$P" ; exit 0 ; fi ; done ; '
        "echo SWEEP_EXHAUSTED ; exit 1"
    )


# =============================================================================
#  SSH-ИНФРАСТРУКТУРА (паттерн awg_transport.awg_setup_remote_server)
# =============================================================================
def _ensure_sshpass() -> bool:
    """Проверяет sshpass, при отсутствии ставит через apt (паттерн
    awg_transport._awg_ensure_sshpass / hysteria2_exit_mgr._h2_ensure_sshpass).
    Парольная SSH-аутентификация без него невозможна."""
    core = _core_module()
    if core.command_exists("sshpass"):
        return True
    _warn("sshpass не найден — устанавливаю (нужен для SSH по паролю)...")
    r = core._run(["apt-get", "install", "-y", "-q", "sshpass"],
                  capture=True, check=False)
    if r.returncode == 0 and core.command_exists("sshpass"):
        _success("sshpass установлен")
        return True
    _warn("Не удалось установить sshpass автоматически "
          "(apt-get install -y sshpass вручную)")
    return False


def _build_ssh_base(host: str, auth_method: str, ssh_password: str,
                    ssh_port: int = 22):
    """Строит (ssh_base_argv, env) — sshpass -e (пароль ТОЛЬКО через env
    SSHPASS — никогда в cmdline/логах) либо BatchMode-ключ. Возвращает
    (None, None) при недоступном sshpass для парольного метода."""
    user = "root"
    common = [
        "-o", "StrictHostKeyChecking=no",
        "-o", f"ConnectTimeout=15",
        "-o", "LogLevel=ERROR",
        "-o", "UserKnownHostsFile=/dev/null",
        "-p", str(ssh_port or 22),
    ]
    if auth_method == "password" and ssh_password:
        if not _ensure_sshpass():
            return (None, None)
        env = {**os.environ, "SSHPASS": ssh_password}
        base = ["sshpass", "-e", "ssh", *common,
                "-o", "PasswordAuthentication=yes", "-o", "BatchMode=no"]
        return (base, env)
    # key (дефолт): BatchMode + первый доступный ключ
    key = None
    for cand in ("~/.ssh/id_ed25519", "~/.ssh/id_rsa",
                 "~/.ssh/id_ecdsa", "~/.ssh/id_dsa"):
        kp = Path(cand).expanduser()
        if kp.exists():
            key = str(kp)
            break
    k_extra = (["-i", key] if key else []) + ["-o", "BatchMode=yes"]
    return (["ssh", *common, *k_extra], None)


def _manual_guide_box(host: str) -> None:
    """Бокс-инструкция при недоступном SSH (паттерн
    awg_transport._awg_print_manual_guide): не валить установку, а дать
    оператору короткий путь руками через WARP manager на Exit-ноде."""
    _box_top("WARP на Exit-ноду — SSH недоступен")
    _box_row(f"  Хост: {BOLD}{host}{NC}")
    _box_sep()
    _box_row(f"  Установите WARP вручную на Exit-ноде:")
    _box_row(f"  1. Зайдите на {BOLD}{host}{NC} по SSH")
    _box_row(f"  2. Запустите там chimera → Настройки сети → [4] Cloudflare WARP")
    _box_row(f"  3. Режим FULL — весь исходящий трафик уйдёт за Cloudflare")
    _box_row(f"{YELLOW}  4. Обязательно защитите IP Entry-ноды (пункт меню смены SSH IP"
             f" в WARP manager){NC}")
    _box_bottom()


# =============================================================================
#  ОСНОВНАЯ ФУНКЦИЯ — УДАЛЁННАЯ УСТАНОВКА WARP
# =============================================================================
def warp_remote_install(
    host: str,
    auth_method: str = "key",
    ssh_password: str = "",
    ssh_port: int = 22,
    protect_ips=None,
    quiet: bool = False,
) -> bool:
    """Устанавливает Cloudflare WARP (wgcf + wireguard + FULL) на удалённый
    VPS по SSH. Верифицирует связность ДО и ПОСЛЕ FULL, при провале
    откатывает split-default автоматически (watchdog 120 сек + мгновенный
    откат при неудачной верификации).

    Доводка прод-деплоя 16.12.2026 (5 Exit-нод): SFTP-фолбэк wgcf с
    машины-менеджера (зеркала GitHub мертвы с хостингов); пиннинг
    CF-хостов в /etc/hosts (флэйкающийся DNS нод); trace 1.1.1.1-first
    (без DNS-зависимости); endpoint-retry — sweep портов CF при мёртвом
    хендшейке (DE: UDP 2408 резался хостингом, рабочий 894); MTU 1280
    при живом хендшейке и пустом trace; established-пиры :443 в защите;
    персистентность PostUp/PostDown (каждый сегмент «|| true» — wg-quick
    под set -e) + таблица 1000 + rule 30000 + PersistentKeepalive 25;
    рестарт-пруф после записи персистентности (провал → бэкап + откат);
    сбой записи персистентности не валит живой WARP.

    Параметры:
      host          — IP/хост Exit-ноды (SSH как root)
      auth_method   — "key" (BatchMode, ~/.ssh/id_*) | "password"
      ssh_password  — пароль root (только через env SSHPASS, никогда в cmdline)
      ssh_port      — нестандартный SSH-порт
      protect_ips   — СОВМЕСТИМОСТЬ (FULL v2, 17.12.2026): больше НЕ
                      получают host-маршрутов — весь трафик ноды (включая
                      mtr до любых целей) идёт за CF; защита входящих —
                      генерический policy-rule from <node_ip> → table 1000.
                      Аргумент сохранён для совместимости вызовов Flow/TUI.
      quiet         — без боксов (для вызовов из авто-Flow без TTY)

    Возвращает True при успехе (туннель поднят, FULL применён,
    верифицирован; персистентность записана и доказана рестартом — либо,
    при сбое записи, живой WARP без гарантии рестарта).
    """
    core = _core_module()
    _run = core._run

    host = (host or "").strip()
    if not host:
        _warn("warp_remote_install: пустой host — пропуск")
        return False

    def banner(msg: str) -> None:
        if not quiet:
            _box_row(f"  {msg}")

    ssh_base, env = _build_ssh_base(host, auth_method, ssh_password, ssh_port)
    if ssh_base is None:
        _manual_guide_box(host)
        return False

    def ssh(cmd: str, timeout: int = SSH_TIMEOUT_SEC) -> subprocess.CompletedProcess:
        """SSH к Exit-ноде. В cmdline — только команда (паролей нет)."""
        try:
            return _run([*ssh_base, f"root@{host}", cmd],
                        capture=True, check=False, env=env, timeout=timeout)
        except subprocess.TimeoutExpired:
            core.log_to_file("WARN", f"warp_remote: ssh timeout ({timeout}s) → {host}")
            return subprocess.CompletedProcess([], 124, stdout="", stderr="timeout")

    def scp_to_remote(local_path: str, remote_path: str,
                      timeout: int = 300) -> subprocess.CompletedProcess:
        """scp по той же auth-машинерии, что ssh (sshpass -e с паролем в env /
        BatchMode-ключ): argv строится из ssh_base заменой «ssh» на «scp»,
        -o-опции и -p порт наследуются. Прод: заливка бинаря wgcf на ноду,
        когда GitHub-зеркала с её хостинга мертвы."""
        if ssh_base[0] == "sshpass":
            argv = [*ssh_base[:2], "scp", *ssh_base[3:],
                    local_path, f"root@{host}:{remote_path}"]
        else:
            argv = ["scp", *ssh_base[1:],
                    local_path, f"root@{host}:{remote_path}"]
        try:
            return _run(argv, capture=True, check=False, env=env, timeout=timeout)
        except subprocess.TimeoutExpired:
            core.log_to_file("WARN", f"warp_remote: scp timeout ({timeout}s) → {host}")
            return subprocess.CompletedProcess([], 124, stdout="", stderr="timeout")

    if not quiet:
        print()
        _box_top("Cloudflare WARP — Exit-нода (удалённая установка)")
        _box_row(f"  Хост: {BOLD}{host}{NC}  (SSH auth: {auth_method})")
        _box_sep()

    # ── Шаг 1: проверка SSH-доступа ──────────────────────────────────────────
    banner("Проверка SSH-соединения...")
    r = ssh("echo WARP_REMOTE_OK")
    if "WARP_REMOTE_OK" not in (r.stdout or ""):
        _warn(f"SSH к {host} не ответил (rc={r.returncode}): "
              f"{(r.stderr or '').strip()[:200]}")
        _manual_guide_box(host)
        return False
    _success(f"SSH доступен: {host}")

    # ── Шаг 2: захват шлюза/интерфейса ДО любых изменений + наш IP ───────────
    r = ssh("ip route show default")
    gw, iface = parse_default_route(r.stdout or "")
    if not iface:
        _warn(f"Не удалось разобрать default-маршрут Exit-ноды: "
              f"{(r.stdout or '').strip()[:120]!r} — установка прервана (безопасно).")
        return False
    r = ssh("echo $SSH_CLIENT")
    our_ip = (r.stdout or "").split()[0] if (r.stdout or "").split() else ""
    # Собственный IP ноды ($SSH_CONNECTION: client-ip client-port SERVER-IP
    # server-port — третий токен) — для policy-rule pref 30000: трафик от
    # своего IP (SSH/борд ноды) уходит мимо WARP через таблицу 1000.
    r = ssh("echo $SSH_CONNECTION")
    _tok = (r.stdout or "").split()
    node_ip = _tok[2] if len(_tok) >= 3 and _is_ipv4(_tok[2]) else ""
    if not node_ip and _is_ipv4(host):
        node_ip = host
    # Глобальный v6 ноды + v6-шлюз (FULL v2: v6 тоже за CF, иначе утекал
    # через провайдера при domainStrategy UseIPv6v4). Нет v6 — v4-only.
    r = ssh(f"ip -6 addr show dev {iface} scope global")
    node_v6 = parse_global_v6(r.stdout or "")
    node_v6gw = ""
    if node_v6:
        r = ssh("ip -6 route show default")
        node_v6gw, _v6iface = parse_default_route(r.stdout or "")
    banner(f"Шлюз Exit-ноды: {gw or 'on-link ' + iface}; наш IP (виден ноде): "
           f"{our_ip or '?'}; IP самой ноды: {node_ip or '?'}; "
           f"v6: {node_v6 or 'нет'}")

    # ── Шаг 3: пакеты wireguard ───────────────────────────────────────────────
    banner("Установка wireguard/wireguard-tools на Exit-ноде...")
    r = ssh(
        "if command -v apt-get >/dev/null 2>&1; then "
        "  apt-get update -qq >/dev/null 2>&1; "
        "  DEBIAN_FRONTEND=noninteractive apt-get install -y -q wireguard wireguard-tools; "
        "elif command -v dnf >/dev/null 2>&1; then "
        "  dnf install -y wireguard-tools; "
        "else echo WARP_NO_PKG_MGR; fi"
    )
    out = (r.stdout or "")
    if "WARP_NO_PKG_MGR" in out:
        _warn("На Exit-ноде нет apt/dnf — пакет wireguard не установлен. "
              "Установка WARP прервана (связь не тронута).")
        return False
    if r.returncode != 0:
        _warn(f"Установка wireguard завершилась rc={r.returncode} — продолжаем, "
              f"проверим бинарники ниже.")
    r = ssh("command -v wg-quick >/dev/null 2>&1 && echo WG_OK || echo WG_MISSING")
    if "WG_OK" not in (r.stdout or ""):
        _warn("wg-quick недоступен на Exit-ноде — установка WARP прервана (связь не тронута).")
        return False
    _success("wireguard готов")

    # ── Шаг 4: скачивание wgcf (3 зеркала) ───────────────────────────────────
    banner("Скачивание wgcf (GitHub / зеркала)...")
    r = ssh("uname -m")
    arch = _ARCH_MAP.get((r.stdout or "").strip(), "amd64")
    r = ssh(f"curl -s --max-time 10 {WGCF_GH_API} 2>/dev/null | grep -o '\"tag_name\": *\"[^\"]*\"' | head -1")
    tag = WGCF_FALLBACK_TAG
    if r.returncode == 0 and "tag_name" in (r.stdout or ""):
        tag = r.stdout.split('"')[-2]
    urls = wgcf_download_urls(arch, tag)
    dl = " ; ".join(
        f"curl -fsSL --connect-timeout 15 --max-time 180 -o /usr/local/bin/wgcf '{u}'"
        for u in urls
    )
    r = ssh(
        f"command -v wgcf >/dev/null 2>&1 && echo WGCF_EXISTS || "
        f"( ( {dl} ) && chmod +x /usr/local/bin/wgcf && echo WGCF_DOWNLOADED ) || echo WGCF_FAIL"
    )
    out = (r.stdout or "")
    if "WGCF_DOWNLOADED" not in out and "WGCF_EXISTS" not in out:
        # Прод-деплой 16.12.2026: ВСЕ зеркала GitHub мертвы с хостингов
        # нод — бинарь заливается по scp с машины-менеджера (на Entry,
        # где стоит Химера, wgcf уже есть в /usr/local/bin/wgcf).
        _warn("Зеркала wgcf недоступны с хостинга ноды (GitHub/ghproxy "
              "мертвы с хостингов нод — прод-инцидент 16.12.2026)")
        local_wgcf = ""
        for cand in WGCF_LOCAL_CANDIDATES:
            if os.path.isfile(cand):
                local_wgcf = cand
                break
        if not local_wgcf:
            _warn(f"Локальный бинарь wgcf не найден ({', '.join(WGCF_LOCAL_CANDIDATES)}) "
                  "— положите wgcf на машину-менеджер и повторите. "
                  "Установка WARP прервана (связь не тронута).")
            return False
        _info(f"Заливаю wgcf с машины-менеджера по scp: {local_wgcf}")
        scp_to_remote(local_wgcf, "/usr/local/bin/wgcf")
        r = ssh("chmod 755 /usr/local/bin/wgcf && "
                "command -v wgcf >/dev/null 2>&1 && echo WGCF_LOCAL_OK")
        if "WGCF_LOCAL_OK" not in (r.stdout or ""):
            _warn("scp-заливка wgcf с машины-менеджера не удалась — "
                  "установка WARP прервана (связь не тронута).")
            return False
        _success(f"wgcf залит с машины-менеджера: {local_wgcf}")
    _success(f"wgcf готов ({tag}, {arch})")

    # ── Шаг 5: регистрация CF-аккаунта (анти-429 ретраи) ──────────────────────
    banner("Регистрация WARP-аккаунта Cloudflare...")
    ssh(f"mkdir -p {REMOTE_WORKDIR} && chmod 700 {REMOTE_WORKDIR}")
    # Пиннинг CF-хостов в /etc/hosts ДО register/generate: DNS-стек нод
    # флэйкается (AdGuardHome на 127.0.0.1, resolv.conf «timeout:1
    # attempts:1») — прод-деплой: wgcf падал на резолве API (прод-фикс).
    r = ssh(cf_hosts_pin_cmd(), timeout=30)
    if "HOSTS_OK" not in (r.stdout or ""):
        _warn("Пиннинг CF-хостов в /etc/hosts не подтверждён (HOSTS_OK) — "
              "продолжаю, регистрация может споткнуться о DNS ноды")
    r = ssh(f"test -f {REMOTE_WORKDIR}/wgcf-account.toml || "
            f"( test -f {REMOTE_ACCOUNT} && cp {REMOTE_ACCOUNT} {REMOTE_WORKDIR}/ ) && echo ACC_OK")
    if "ACC_OK" not in (r.stdout or ""):
        # первого test нет и копировать нечего → регистрируем
        ok_registered = False
        for attempt, sleep_s in enumerate((0,) + REGISTER_RETRY_SLEEPS, 1):
            if sleep_s:
                _warn(f"429/ошибка регистрации — пауза {sleep_s} сек "
                      f"(попытка {attempt + 1}/{len(REGISTER_RETRY_SLEEPS) + 1})...")
                time.sleep(sleep_s)
            r = ssh(f"cd {REMOTE_WORKDIR} && wgcf register --accept-tos "
                    f"2>&1 | tail -1; test -f {REMOTE_WORKDIR}/wgcf-account.toml && echo REG_OK")
            if "REG_OK" in (r.stdout or ""):
                ok_registered = True
                break
        if not ok_registered:
            _warn("Регистрация Cloudflare не удалась (вероятен 429 — лимит "
                  "регистраций с IP). Установка WARP пропущена, связь не тронута. "
                  "Повторите позже через WARP manager на этой ноде.")
            return False
        _success("Аккаунт зарегистрирован")
    else:
        _success("Найден сохранённый аккаунт (перезапуск без 429)")

    # ── Шаг 6: генерация конфига + Table = off ────────────────────────────────
    banner("Генерация wg-warp.conf (Table = off)...")
    r = ssh(
        f"cd {REMOTE_WORKDIR} && wgcf generate --config wgcf-account.toml "
        f"--profile wg-warp.conf 2>&1 | tail -1 && "
        f"grep -q '^Table' wg-warp.conf || sed -i '/^\\[Interface\\]$/a Table = off' wg-warp.conf; "
        f"sed -i '/^DNS *=/d' wg-warp.conf && "
        f"mkdir -p /etc/wireguard && "
        f"cp wgcf-account.toml {REMOTE_ACCOUNT} && "
        f"mv wg-warp.conf {REMOTE_CONF} && chmod 600 {REMOTE_CONF} && echo CONF_OK"
    )
    if "CONF_OK" not in (r.stdout or ""):
        _warn(f"Не удалось сгенерировать конфиг WARP ({(r.stdout or '').strip()[:120]!r}) — "
              "установка прервана (связь не тронута).")
        return False
    _success("Конфиг WARP готов (Table = off — основную таблицу не трогаем)")

    # ── Шаг 7: подъём туннеля (пока БЕЗ маршрутов) ────────────────────────────
    banner("Подъём туннеля wg-quick@wg-warp (без маршрутов)...")
    r = ssh(
        f"systemctl daemon-reload && systemctl enable --now wg-quick@wg-warp "
        f"&& sleep 3 && systemctl is-active wg-quick@wg-warp && echo SVC_OK"
    )
    if "SVC_OK" not in (r.stdout or ""):
        _warn("Сервис wg-quick@wg-warp не поднялся — связь не тронута, "
              "маршруты НЕ применялись. Проверьте журнал на ноде: "
              "journalctl -u wg-quick@wg-warp -n 20")
        return False
    _success("Туннель поднят")

    # ── Шаг 8: host-маршруты эндпоинтов CF ДО FULL (FULL v2) ────────────────
    # ПОЛНОСТЬЮ ПЕРЕСМОТРЕНО 17.12.2026 (просьба владельца: «весь трафик
    # нод — в туннель CF, по mtr -rwzbc нигде нет узлов провайдера»):
    # host-маршруты — ТОЛЬКО эндпоинтам CF (анти-петля wg-warp). Флот /
    # Entry / SSH-клиенты / established-пиры :443 host-маршрутов НЕ
    # получают — их защиту несёт генерический policy-rule «from <node_ip>
    # → table 1000» (все ОТВЕТЫ на входящие всегда напрямую, все новые
    # исходящие — в туннель). Прежний дизайн (host-маршруты всего флота)
    # показывал узлы провайдера в mtr до этих IP.
    banner("Эндпоинты CF: host-маршруты (анти-петля) — FULL v2...")
    r = ssh("getent ahostsv4 engage.cloudflareclient.com 2>/dev/null | awk '{print $1}' | sort -u | head -5")
    protect = list(WARP_ENDPOINT_ROUTE_IPS)
    for ep_ip in sanitize_protect_ips((r.stdout or "").splitlines()):
        if ep_ip not in protect:
            protect.append(ep_ip)
    cmds = [protective_route_cmd(ip, gw, iface) for ip in protect]
    r = ssh(" && ".join(cmds) + " && echo PROTECT_OK")
    if "PROTECT_OK" not in (r.stdout or ""):
        _warn("Не удалось применить маршруты эндпоинтов CF — FULL не применяется "
              "(связь цела, туннель поднят).")
        return False
    _success(f"Эндпоинты CF защищены ({len(protect)} IP): "
             f"{', '.join(protect[:6])}{'…' if len(protect) > 6 else ''}")

    # ── Шаг 8a: AWG-каскад транзит awg0 → wg-warp (ДО FULL) ──────────────
    # Инцидент 18.12.2026 («хендшейки ходят — данные нет»): FULL уводит
    # эгресс в wg-warp, а транзит каскада на exit-ноде привязан к
    # физическому WAN → FORWARD policy DROP. Если нода — каскад-exit,
    # зеркалим транзит в wg-warp ДО применения сплитов (окно чёрной дыры
    # нулевое: до сплитов каскад продолжает ходить старыми WAN-правилами).
    # Провал транзита на каскадной ноде — STOP установки ДО FULL: FULL
    # ослепил бы каскад (связь не тронута — только эндпоинт-маршруты,
    # которые безвредны и живут в PostUp персистентности).
    banner("AWG-каскад: детект транзита awg0 → wg-warp...")
    r = ssh(awg_cascade_probe_cmd(), timeout=30)
    cascade_v4, cascade_v6 = parse_awg_cascade_probe(r.stdout or "")
    _cv4 = [cascade_v4] if cascade_v4 else None
    _cv6 = [cascade_v6] if cascade_v6 else None
    if cascade_v4 or cascade_v6:
        ssh("; ".join(awg_cascade_transit_segments(_cv4, _cv6)), timeout=60)
        r = ssh(awg_cascade_transit_check_cmd(_cv4, _cv6), timeout=30)
        if "AWGC_TR_OK" not in (r.stdout or ""):
            _warn("Каскад-exit обнаружен, но транзит awg0→wg-warp не "
                  "подтверждён (AWGC_TR_OK нет) — установка прервана ДО "
                  "FULL: каскад не тронут, egress остался прежним. "
                  "Диагностика на ноде: iptables -S FORWARD | grep wg-warp")
            return False
        _success(f"AWG-каскад-exit: транзит в wg-warp применён "
                 f"(v4: {cascade_v4 or '—'}, v6: {cascade_v6 or '—'})")
    else:
        _info("AWG-каскад не обнаружен (awg0 нет или без подсетей) — "
              "транзит не требуется")

    # ── Шаг 9: watchdog + FULL split-default (v4 + v6, FULL v2) ─────────────
    banner("Применение FULL v2 (split-default v4+v6 + таблицы 1000 + "
           "rules 30000) с watchdog-страховкой 120 сек...")
    ssh(f"rm -f {REMOTE_CONFIRM_MARKER}")
    ssh(watchdog_cmd())
    _gw_part = f"via {gw} " if gw else ""
    _rule_part = (f"ip rule add pref 30000 from {node_ip} lookup 1000 "
                  "2>/dev/null; ") if node_ip else ""
    # FULL v2: v6-сегменты зеркально v4 (table 1000 v6 → rule → сплиты;
    # правила ДО сплитов — живые v6-сессии не ныряют в туннель)
    _v6_table = (f"ip -6 route replace table 1000 default via {node_v6gw} "
                 f"dev {iface} onlink; " if (node_v6 and node_v6gw) else "")
    _v6_rule = (f"ip -6 rule add pref 30000 from {node_v6} lookup 1000 "
                "2>/dev/null; " if node_v6 else "")
    _v6_split = ("ip -6 route add ::/1 dev wg-warp 2>/dev/null; "
                 "ip -6 route add 8000::/1 dev wg-warp 2>/dev/null; "
                 if node_v6 else "")
    r = ssh(
        f"ip route replace table 1000 default {_gw_part}dev {iface} onlink; "
        f"{_v6_table}"
        "ip route add 0.0.0.0/1 dev wg-warp 2>/dev/null; "
        "ip route add 128.0.0.0/1 dev wg-warp 2>/dev/null; "
        f"{_rule_part}"
        f"{_v6_rule}"
        f"{_v6_split}"
        "ip route | grep -c wg-warp && echo FULL_OK"
    )
    if "FULL_OK" not in (r.stdout or ""):
        _warn("Не удалось применить split-default — откат не нужен, "
              "связь должна быть цела. Проверьте ноду вручную.")
        ssh(cancel_watchdog_cmds())
        return False
    _success("FULL применён")

    # ── Шаг 10: верификация с нашей стороны + подтверждение/откат ────────────
    banner("Верификация: SSH жив + egress за Cloudflare (warp=on)...")
    time.sleep(5)

    def _trace() -> str:
        """Trace-проба egress: ПЕРВОЙ — https://1.1.1.1/cdn-cgi/trace (без
        DNS-зависимости — DNS-стек нод флэйкается, прод), фолбэк —
        www.cloudflare.com (уже запиннен в /etc/hosts)."""
        r = ssh(f"curl -s --max-time 25 {TRACE_PRIMARY} 2>/dev/null | "
                f"grep -E '^(warp|ip)=' | tr '\\n' ' '")
        t = (r.stdout or "").strip()
        if "warp=" not in t:
            r = ssh(f"curl -s --max-time 25 {TRACE_URL} 2>/dev/null | "
                    f"grep -E '^(warp|ip)=' | tr '\\n' ' '")
            t = (r.stdout or "").strip()
        return t

    r = ssh("echo SSH_ALIVE_OK")
    ssh_ok = "SSH_ALIVE_OK" in (r.stdout or "")
    trace = _trace() if ssh_ok else ""
    warp_on = "warp=on" in trace
    active_endpoint = "engage.cloudflareclient.com:2408 (по умолчанию)"

    if ssh_ok and not warp_on:
        # Диагностика и ретраи ДО отката (DE-инцидент: UDP 2408 резался
        # хостингом — туннель поднят, хендшейк мёртв, trace пуст).
        banner("Trace без warp=on — диагностика (хендшейк/Endpoint/MTU)...")
        r = ssh(handshake_age_cmd(), timeout=30)
        try:
            age = int(((r.stdout or "").strip().splitlines() or [""])[0])
        except ValueError:
            age = 999999
        if age > 120:
            # Хендшейк мёртв → sweep Endpoint-портов CF (порядок портов —
            # прод-свип: 2408 первый, 894 — выживший на DE-хостинге).
            for retry_ip in WARP_ENDPOINT_RETRY_IPS:
                _warn(f"Хендшейк мёртв (возраст {age} сек) — перебор "
                      f"Endpoint-портов CF на {retry_ip} "
                      f"({len(WARP_ENDPOINT_RETRY_PORTS)} портов)...")
                r = ssh(endpoint_sweep_cmd(retry_ip), timeout=600)
                hit = ""
                for ln in (r.stdout or "").splitlines():
                    ln = ln.strip()
                    if ln.startswith("WARP_ENDPOINT_HIT ") and len(ln.split()) == 2:
                        hit = ln.split()[1]
                        break
                if not hit:
                    continue  # SWEEP_NO_PEER / SWEEP_EXHAUSTED → следующий IP
                _info(f"Рабочий Endpoint найден: {hit} — фиксирую в конфиг...")
                ssh(f"sed -i 's|^Endpoint *=.*|Endpoint = {hit}|' {REMOTE_CONF}",
                    timeout=30)
                active_endpoint = hit
                trace = _trace()
                if "warp=on" in trace:
                    warp_on = True
                    break
        else:
            # Хендшейк жив, но трафик не идёт → MTU-кейс (PMTUD за туннелем).
            _warn(f"Хендшейк жив ({age} сек), но trace пуст — пробую MTU 1280...")
            ssh(f"ip link set dev wg-warp mtu 1280 2>/dev/null ; "
                f"grep -q '^MTU' {REMOTE_CONF} || "
                f"sed -i '/^\\[Interface\\]$/a MTU = 1280' {REMOTE_CONF} ; true",
                timeout=30)
            trace = _trace()
            if "warp=on" in trace:
                warp_on = True

    if ssh_ok and warp_on:
        # ── Подтверждение + персистентность + рестарт-пруф ──
        ssh(f"touch {REMOTE_CONFIRM_MARKER} && {cancel_watchdog_cmds()}")
        egress_ip = ""
        for kv in (trace or "").split():
            if kv.startswith("ip="):
                egress_ip = kv[3:]
        # Персистентность FULL v2: PostUp/PostDown (эндпоинты CF + table
        # 1000 v4/v6 + rules + сплиты + транзит AWG-каскада при наличии)
        # + PersistentKeepalive 25 — FULL переживает рестарт ноды.
        r = ssh(persist_wg_conf_cmd(
                    postup_cmd(protect, gw, iface, node_ip,
                               v6=node_v6, v6gw=node_v6gw,
                               awg_v4nets=_cv4, awg_v6nets=_cv6),
                    postdown_cmd(node_ip, v6=node_v6,
                                 awg_v4nets=_cv4, awg_v6nets=_cv6)),
                timeout=60)
        persist_ok = "PERSIST_OK" in (r.stdout or "")
        restart_proven = False
        if persist_ok:
            # Рестарт-пруф: wg-quick down/up с хуками обязан проходить
            # (DE-инцидент: PostDown ронял wg-quick down под set -e →
            # рестарт помечал сервис failed и WARP лежал).
            r = ssh("systemctl reset-failed wg-quick@wg-warp 2>/dev/null ; "
                    "systemctl restart wg-quick@wg-warp && echo RESTART_OK",
                    timeout=120)
            if "RESTART_OK" in (r.stdout or ""):
                time.sleep(10)
                r = ssh("echo SSH_ALIVE_OK")
                alive2 = "SSH_ALIVE_OK" in (r.stdout or "")
                r = ssh("ip route | grep -c wg-warp")
                try:
                    routes_n = int(((r.stdout or "").strip().splitlines()
                                    or ["0"])[0])
                except ValueError:
                    routes_n = 0
                trace2 = _trace() if alive2 else ""
                transit_ok = True
                if cascade_v4 or cascade_v6:
                    # Рестарт-пруф транзита: PostUp обязан вернуть правила
                    # каскада (FULL без транзита на каскад-exit = чёрная дыра)
                    r = ssh(awg_cascade_transit_check_cmd(_cv4, _cv6), timeout=30)
                    transit_ok = "AWGC_TR_OK" in (r.stdout or "")
                    if not transit_ok:
                        _warn("Рестарт-пруф: транзит awg0→wg-warp не встал "
                              "после рестарта (PostUp-персистентность?)")
                if alive2 and "warp=on" in trace2 and routes_n >= 2 and transit_ok:
                    restart_proven = True
                else:
                    _warn("Рестарт-пруф: после рестарта SSH/маршруты/trace "
                          "не сошлись — восстановление бэкапа и откат")
            else:
                _warn("systemctl restart wg-quick@wg-warp не удался "
                      "(RESTART_OK нет) — восстановление бэкапа и откат")
            if not restart_proven:
                r = ssh(f"ls -t {REMOTE_CONF}.bak.* | head -1")
                _bak = (r.stdout or "").strip().splitlines()
                bak = _bak[0].strip() if _bak else ""
                if bak:
                    ssh(f"cp {bak} {REMOTE_CONF}", timeout=30)
                ssh(rollback_cmd() + f" && rm -f {REMOTE_CONFIRM_MARKER}")
                ssh(cancel_watchdog_cmds())
                _warn("Персистентность не пережила рестарт-пруф — конфиг "
                      "восстановлен из бэкапа, split-default снят, связь "
                      "восстановлена")
                if not quiet:
                    _box_sep()
                    _box_row(f"  {RED}{BOLD}WARP отклонён на {host}{NC} — "
                             f"рестарт-пруф провален")
                    _box_row(f"  Конфиг восстановлен из бэкапа, маршруты сняты, "
                             f"связь восстановлена")
                    _box_bottom()
                return False
        else:
            # Деплой-философия: сбой записи персистентности НЕ валит
            # живой верифицированный WARP — только warn (не переживёт рестарт).
            _warn("WARP поднят и верифицирован, но персистентность не записана "
                  "(PERSIST_OK нет) — не переживёт рестарт ноды. Диагностика "
                  "на ноде: wg-quick strip wg-warp")
        if not quiet:
            _box_sep()
            _box_row(f"  {GREEN}{BOLD}WARP активен на {host}{NC}")
            _box_row(f"  Egress IP: {CYAN}{egress_ip or 'см. trace на ноде'}{NC} (Cloudflare)")
            _box_row(f"  Защищено IP: {', '.join(protect[:6])}{'…' if len(protect) > 6 else ''}")
            _box_row(f"  Endpoint: {DIM}{active_endpoint}{NC}")
            if cascade_v4 or cascade_v6:
                _box_row(f"  AWG-каскад-exit: транзит awg0 → wg-warp "
                         f"(v4 {cascade_v4 or '—'} / v6 {cascade_v6 or '—'})")
            _box_row(f"  Персистентность: "
                     f"{'доказана рестартом' if restart_proven else 'НЕ записана — не переживёт рестарт'}")
            _box_sep()
            _box_row(f"  При необходимости протестируйте/смените Endpoint:")
            _box_row(f"  на Exit-ноде: chimera → Настройки сети → [4] Cloudflare WARP")
            _box_bottom()
        _success(f"Верифицировано: SSH жив, warp=on, egress={egress_ip or '?'}"
                  f"{', персистентность доказана рестартом' if restart_proven else ''}")
        return True

    # Провал верификации: немедленный откат (не ждём watchdog)
    _warn("Верификация не прошла (SSH мёртв или warp≠on) — "
          "немедленный откат split-default...")
    ssh(rollback_cmd() + f" && rm -f {REMOTE_CONFIRM_MARKER}")
    ssh(cancel_watchdog_cmds())
    if not quiet:
        _box_sep()
        _box_row(f"  {RED}{BOLD}WARP отклонён на {host}{NC} — маршруты сняты, связь восстановлена")
        _box_row(f"  Причина: {'SSH-канал мёртв' if not ssh_ok else 'warp≠on (trace, ретраи не помогли)'}")
        _box_row(f"  Туннель wg-warp оставлен поднятым (без FULL) — "
                 f"диагностика: Настройки сети → [4] Cloudflare WARP")
        _box_bottom()
    return False


# =============================================================================
#  SELF-TEST / CLI
# =============================================================================
if __name__ == "__main__":
    # Чистые функции — быстрый smoke без SSH:
    assert parse_default_route("default via 10.0.0.1 dev ens3 onlink") == ("10.0.0.1", "ens3")
    assert parse_default_route("default dev eth0") == (None, "eth0")
    assert parse_default_route("") == (None, None)
    assert sanitize_protect_ips(["1.2.3.4", "1.2.3.4/32", "bad", None, "5.6.7.8"]) == ["1.2.3.4", "5.6.7.8"]
    assert len(wgcf_download_urls("amd64", "v2.2.31")) == 3
    assert "0.0.0.0/1" in rollback_cmd()
    assert cf_hosts_pin_cmd().endswith("echo HOSTS_OK")
    assert "|| true" in postup_cmd(["1.2.3.4"], "10.0.0.1", "ens3", "5.6.7.8")
    assert all(s.strip().endswith("|| true")
               for s in postdown_cmd("5.6.7.8").split(";")[:-1])
    assert "PersistentKeepalive = 25" in persist_wg_conf_cmd("A", "B")
    assert "PERSIST_OK" in persist_wg_conf_cmd("A", "B")
    assert "999999" in handshake_age_cmd()
    assert "2408 894 500" in endpoint_sweep_cmd("162.159.192.1")
    assert "ip link show awg0" in awg_cascade_probe_cmd()
    assert "AWGC_NONE" in awg_cascade_probe_cmd()
    assert "fd66:" in awg_cascade_probe_cmd()
    assert parse_awg_cascade_probe(
        "AWGC_V4=172.16.91.0/24\nAWGC_V6=fd66:66:91::/64\n") == (
        "172.16.91.0/24", "fd66:66:91::/64")
    assert parse_awg_cascade_probe("AWGC_NONE") == ("", "")
    assert parse_awg_cascade_probe(
        "AWGC_V4=fd66:66:91::/64\nAWGC_V6=172.16.91.0/24\n") == ("", "")
    _segs = awg_cascade_transit_segments(["172.16.91.0/24"], ["fd66:66:91::/64"])
    assert len(_segs) == 6
    assert all(s.strip().endswith("|| true") for s in _segs)
    assert any("-I FORWARD 1 -i awg0 -o wg-warp -j ACCEPT" in s for s in _segs)
    assert any("ip6tables -t nat -A POSTROUTING -s fd66:66:91::/64 -o wg-warp"
               in s for s in _segs)
    assert awg_cascade_transit_segments() == []
    _cln = awg_cascade_transit_cleanup_segments(["172.16.91.0/24"], ["fd66:66:91::/64"])
    assert len(_cln) == 6 and all(s.strip().endswith("|| true") for s in _cln)
    assert awg_cascade_transit_cleanup_segments() == []
    assert "AWGC_TR_OK" in awg_cascade_transit_check_cmd(["172.16.91.0/24"], None)
    assert awg_cascade_transit_check_cmd() == "echo AWGC_TR_OK"
    _pu = postup_cmd(["1.2.3.4"], "10.0.0.1", "ens3", "5.6.7.8",
                     awg_v4nets=["172.16.91.0/24"], awg_v6nets=["fd66:66:91::/64"])
    assert _pu.index("-I FORWARD 1 -i awg0 -o wg-warp") < _pu.index(
        "ip route add 0.0.0.0/1 dev wg-warp")
    assert "-D FORWARD -i awg0 -o wg-warp -j ACCEPT" in postdown_cmd(
        "5.6.7.8", awg_v4nets=["172.16.91.0/24"])
    print("warp_remote: pure-function smoke OK")
