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
на удалённой стороне — только bash):
  1. SSH-проверка (sshpass -e для пароля, пароль только через env, как в
     awg_transport.awg_setup_remote_server)
  2. Захват реального шлюза/интерфейса Exit-ноды ДО любых изменений
  3. apt/dnf install wireguard wireguard-tools
  4. Скачивание wgcf (GitHub, 3 зеркала — github/ghproxy — паттерн
     hysteria2_exit_mgr), регистрация CF-аккаунта с анти-429 ретраями
     (3 попытки, паузы 30/60 сек — как warp.py _wgcf_register)
  5. wgcf generate → Table = off (ядро Exit-ноды не трогает основную
     таблицу маршрутизации) + вырезаем DNS-строки (как _inject_table_off)
  6. /etc/wireguard/wg-warp.conf + аккаунт в /etc/wireguard/
     (переживает удаление — анти-429)
  7. systemctl enable --now wg-quick@wg-warp
  8. ЗАЩИТА маршрутов ДО FULL (иначе каскад и SSH отвалятся):
       - IP нашего SSH-подключения (= IP Entry, если ставим с Entry)
       - protect_ips (аргумент — например, IP Entry-ноды)
       - все IPv4 Endpoint'а (engage.cloudflareclient.com — anycast)
  9. Watchdog (systemd-run --on-active=120s): если за 120 сек маркер
     /etc/warp-remote-confirmed не создан — снять split-default
     (связь восстановится сама). Паттерн warp.py commit-confirm.
 10. FULL: split-default 0.0.0.0/1 + 128.0.0.0/1 (оригинальный default
     не трогаем — откат = удаление двух оверлеев)
 11. Верификация с нашей стороны: SSH жив + trace warp=on по SSH-каналу.
     Успех → маркер + отмена watchdog. Провал → немедленный откат.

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

    Параметры:
      host          — IP/хост Exit-ноды (SSH как root)
      auth_method   — "key" (BatchMode, ~/.ssh/id_*) | "password"
      ssh_password  — пароль root (только через env SSHPASS, никогда в cmdline)
      ssh_port      — нестандартный SSH-порт
      protect_ips   — дополнительные IP для host-маршрутной защиты (IP Entry!)
      quiet         — без боксов (для вызовов из авто-Flow без TTY)

    Возвращает True при успехе (туннель поднят, FULL применён, верифицирован).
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
    banner(f"Шлюз Exit-ноды: {gw or 'on-link ' + iface}; наш IP (виден ноде): {our_ip or '?'}")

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
        _warn("Не удалось скачать wgcf на Exit-ноду (все зеркала). "
              "Установка WARP прервана (связь не тронута).")
        return False
    _success(f"wgcf готов ({tag}, {arch})")

    # ── Шаг 5: регистрация CF-аккаунта (анти-429 ретраи) ──────────────────────
    banner("Регистрация WARP-аккаунта Cloudflare...")
    ssh(f"mkdir -p {REMOTE_WORKDIR} && chmod 700 {REMOTE_WORKDIR}")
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

    # ── Шаг 8: защитные host-маршруты ДО FULL ────────────────────────────────
    banner("Защита связности: SSH/Entry/Endpoint host-маршруты...")
    protect = sanitize_protect_ips(([our_ip] if our_ip else []) + list(protect_ips or []))
    r = ssh(
        "getent ahostsv4 engage.cloudflareclient.com 2>/dev/null | awk '{print $1}' | sort -u | head -5"
    )
    for ep_ip in sanitize_protect_ips((r.stdout or "").splitlines()):
        if ep_ip not in protect:
            protect.append(ep_ip)
    if not protect:
        # минимум — endpoint, иначе петля маршрута убьёт хендшейк
        _warn("Не удалось определить ни один защищаемый IP — FULL не применяется "
              "(связь цела, туннель поднят). Добавьте маршруты вручную.")
        return False
    cmds = [protective_route_cmd(ip, gw, iface) for ip in protect]
    r = ssh(" && ".join(cmds) + " && echo PROTECT_OK")
    if "PROTECT_OK" not in (r.stdout or ""):
        _warn("Не удалось применить защитные маршруты — FULL не применяется "
              "(связь цела, туннель поднят).")
        return False
    _success(f"Защищено ({len(protect)} IP): "
             f"{', '.join(protect[:6])}{'…' if len(protect) > 6 else ''}")

    # ── Шаг 9: watchdog + FULL split-default ─────────────────────────────────
    banner("Применение FULL (split-default) с watchdog-страховкой 120 сек...")
    ssh(f"rm -f {REMOTE_CONFIRM_MARKER}")
    ssh(watchdog_cmd())
    r = ssh(
        "ip route add 0.0.0.0/1 dev wg-warp 2>/dev/null; "
        "ip route add 128.0.0.0/1 dev wg-warp 2>/dev/null; "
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
    r = ssh("echo SSH_ALIVE_OK")
    ssh_ok = "SSH_ALIVE_OK" in (r.stdout or "")
    warp_on = ""
    if ssh_ok:
        r = ssh(f"curl -s --max-time 25 {TRACE_URL} 2>/dev/null | "
                f"grep -E '^(warp|ip)=' | tr '\\n' ' '")
        trace = (r.stdout or "").strip()
        warp_on = "warp=on" in trace
    if ssh_ok and warp_on:
        ssh(f"touch {REMOTE_CONFIRM_MARKER} && {cancel_watchdog_cmds()}")
        egress_ip = ""
        for kv in (trace or "").split():
            if kv.startswith("ip="):
                egress_ip = kv[3:]
        if not quiet:
            _box_sep()
            _box_row(f"  {GREEN}{BOLD}WARP активен на {host}{NC}")
            _box_row(f"  Egress IP: {CYAN}{egress_ip or 'см. trace на ноде'}{NC} (Cloudflare)")
            _box_row(f"  Защищено IP: {', '.join(protect[:6])}{'…' if len(protect) > 6 else ''}")
            _box_row(f"  Endpoint: {DIM}engage.cloudflareclient.com:2408 (по умолчанию){NC}")
            _box_sep()
            _box_row(f"  При необходимости протестируйте/смените Endpoint:")
            _box_row(f"  на Exit-ноде: chimera → Настройки сети → [4] Cloudflare WARP")
            _box_bottom()
        _success(f"Верифицировано: SSH жив, warp=on, egress={egress_ip or '?'}")
        return True

    # Провал верификации: немедленный откат (не ждём watchdog)
    _warn("Верификация не прошла (SSH мёртв или warp≠on) — "
          "немедленный откат split-default...")
    ssh(rollback_cmd() + f" && rm -f {REMOTE_CONFIRM_MARKER}")
    ssh(cancel_watchdog_cmds())
    if not quiet:
        _box_sep()
        _box_row(f"  {RED}{BOLD}WARP отклонён на {host}{NC} — маршруты сняты, связь восстановлена")
        _box_row(f"  Причина: {'SSH-канал мёртв' if not ssh_ok else 'warp≠on (trace)'}")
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
    print("warp_remote: pure-function smoke OK")
