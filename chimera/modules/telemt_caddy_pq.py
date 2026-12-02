"""
chimera/modules/telemt_caddy_pq.py
───────────────────────────────────────────────────────────────────────────────
Caddy как PQ-заглушка для SelfSteal Telemt (порт proxys/caddy_pq.sh из
MTPROTO_FIX_By_MEKO, https://github.com/Mekotofeuka/MTPROTO_FIX_By_MEKO).

ПРОБЛЕМА: SelfSteal (FakeTLS под СВОЙ домен) на сервере без OpenSSL 3.5+
не может ответить на X25519MLKEM768 — сервер выбирает чистый X25519, и это
«маркер», по которому ТСПУ блокирует iOS-клиентов. Пересборка системного
OpenSSL 3.5 ломает apt/ssh/systemd — MEKO-решение: Caddy 2.10+ (Go-бинарник,
гибридная группа X25519MLKEM768 включена из коробки, системный OpenSSL не нужен).

ЧТО ДЕЛАЕТ МОДУЛЬ:
  1. Ставит Caddy 2.10+ из ОФИЦИАЛЬНОГО репозитория
     (apt: cloudsmith-ключ деарморится в keyring; dnf: COPR @caddy/caddy).
     Проверка версии обязательна: старый пакет из репо дистрибутива (2.6.x,
     без PQ) молча ставится, если cloudsmith-ключ не подключился — тогда честно
     падаем (фича бесполезна без PQ).
  2. certbot получает LE-сертификат домена (--nginx если nginx активен,
     иначе --standalone на свободном :80).
  3. Копия сертификата в /etc/caddy/certs/<домен>/ (root:caddy 0640) —
     /etc/letsencrypt/live под root 0700, caddy-юзер туда не читает.
  4. Хук /etc/letsencrypt/renewal-hooks/deploy/caddy-certs.sh — копии и рестарт
     caddy после каждого продления.
  5. Caddyfile: https://<домен>:8443 { bind 127.0.0.1; tls <cert>; root
     /var/www/site; file_server } — admin off, auto_https off, h1 h2.
     Чужой Caddyfile не затирается молча: бэкап + подтверждение.
  6. Заглушка /var/www/site/index.html (+ SELinux-метка на RHEL).

ИТОГ: домен A→этот сервер; SNI-чекер (telemt_pq_check) видит «Маркер: НЕТ».
Telemt SelfSteal работает с iOS без пересборки OpenSSL.

Точки входа:
    from chimera.modules.telemt_caddy_pq import (
        caddy_pq_menu, caddy_pq_status_line,
    )
───────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

# ── Цвета ─────────────────────────────────────────────────────────────────────
def _colors() -> dict:
    if sys.stdout.isatty():
        return dict(RED='\033[31m', GREEN='\033[32m', YELLOW='\033[33m',
                    CYAN='\033[36m', BOLD='\033[1m', DIM='\033[2m', NC='\033[0m')
    return {k: '' for k in ('RED', 'GREEN', 'YELLOW', 'CYAN', 'BOLD', 'DIM', 'NC')}

_C = _colors()
RED, GREEN, YELLOW, CYAN, BOLD, DIM, NC = (
    _C['RED'], _C['GREEN'], _C['YELLOW'], _C['CYAN'], _C['BOLD'], _C['DIM'], _C['NC'],
)

# ── Пути/константы (патчатся в тестах) ────────────────────────────────────────
CADDYFILE = Path("/etc/caddy/Caddyfile")
SITE_DIR = Path("/var/www/site")
CERT_DIR_BASE = Path("/etc/letsencrypt/live")
CERT_EXPORT_DIR = Path("/etc/caddy/certs")
RENEW_HOOK = Path("/etc/letsencrypt/renewal-hooks/deploy/caddy-certs.sh")
SERVICE = "caddy"
PORT = "8443"                    # локальный PQ-фронт (127.0.0.1)
CADDY_MARKER = "# managed by Chimera (telemt-caddy-pq)"
CADDY_MIN_VER = "2.10"           # PQ (X25519MLKEM768) — с Caddy 2.10 (Go 1.24)

CONFIG_FILE = Path("/etc/telemt/telemt.toml")


# ── Хелперы ───────────────────────────────────────────────────────────────────
def _sh(cmd: list, timeout: int = 120):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args=cmd, returncode=124,
                                          stdout="", stderr="timeout")
    except Exception as e:
        return subprocess.CompletedProcess(args=cmd, returncode=1,
                                          stdout="", stderr=str(e))


def _ok(m):    print(f"  {GREEN}✓{NC} {m}")
def _info(m): print(f"  {CYAN}→{NC}  {m}")
def _warn(m): print(f"  {YELLOW}⚠{NC}  {m}")
def _err(m):  print(f"  {RED}✗{NC} {m}")


def is_valid_domain(domain: str) -> bool:
    """Строгая проверка DNS-имени: 2+ label'а, валидные символы, TLD ≥2 букв.
    («bad..com», «-bad.com», «localhost» для LE-сертификата не годятся.)"""
    d = (domain or "").strip().lower().rstrip(".")
    if not (1 <= len(d) <= 253):
        return False
    labels = d.split(".")
    if len(labels) < 2:
        return False
    for lab in labels[:-1]:
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", lab):
            return False
    return re.fullmatch(r"[a-z]{2,}", labels[-1]) is not None


def port_is_busy(port: int) -> bool:
    """Занят ли порт (ss или netstat; awk без grep — без SIGPIPE-ловушек)."""
    if shutil.which("ss"):
        r = _sh(["sh", "-c", f"ss -H -ltn 2>/dev/null | awk -v p=':{port}' "
                             f"'$4 ~ p\"$\" {{f=1}} END{{exit !f}}'"])
        return r.returncode == 0
    if shutil.which("netstat"):
        r = _sh(["sh", "-c", f"netstat -ltn 2>/dev/null | awk -v p=':{port}' "
                             f"'$4 ~ p\"$\" {{f=1}} END{{exit !f}}'"])
        return r.returncode == 0
    return False


def _caddy_version() -> str:
    """Версия caddy ('2.10.1' → '2.10') или ''."""
    if not shutil.which("caddy"):
        return ""
    r = _sh(["caddy", "version"], timeout=10)
    m = re.search(r"v?(\d+\.\d+)", r.stdout)
    return m.group(1) if m else ""


def _version_ok(ver: str) -> bool:
    """ver >= 2.10 (строковое сравнение major.minor как у MEKO sort -V)."""
    if not ver:
        return False
    try:
        a, b = ver.split("."), CADDY_MIN_VER.split(".")
        return [int(x) for x in a] >= [int(x) for x in b]
    except (ValueError, IndexError):
        return False


def caddy_pq_status_line() -> str:
    """Одна строка статуса для шапки меню Telemt."""
    if not shutil.which("caddy"):
        return f"{DIM}не установлен{NC}"
    ver = _caddy_version()
    if not _version_ok(ver):
        return f"{YELLOW}caddy {ver} — без PQ, нужна 2.10+{NC}"
    active = _sh(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0
    if active:
        return f"{GREEN}активен{NC} (Caddy {ver}, PQ-заглушка :{PORT})"
    return f"{YELLOW}установлен (Caddy {ver}), остановлен{NC}"


# ══════════════════════════════════════════════════════════════════════════════
#  УСТАНОВКА CADDY (порт install_caddy_repo)
# ══════════════════════════════════════════════════════════════════════════════
def _install_caddy_repo() -> bool:
    """Caddy 2.10+ из официального репозитория: apt (cloudsmith) или dnf (COPR)."""
    has_apt = shutil.which("apt-get")
    has_dnf = shutil.which("dnf") or shutil.which("yum")

    if not has_apt and not has_dnf:
        _err("Не найден apt-get/dnf/yum (Debian/Ubuntu и RHEL-семейство)")
        return False

    if not has_apt:   # RHEL: официальный репозиторий — COPR @caddy/caddy
        pm = "dnf" if shutil.which("dnf") else "yum"
        dnf_opt = ["--setopt=timeout=15", "--setopt=retries=1"] if pm == "dnf" else []
        _sh([pm, "install", "-y", "-q"] + dnf_opt + ["dnf-command(copr)"], timeout=300)
        r = _sh([pm, "copr", "enable", "-y", "@caddy/caddy"], timeout=120)
        if r.returncode != 0:
            _err("Не удалось подключить COPR @caddy/caddy")
            return False
        r = _sh([pm, "install", "-y", "-q"] + dnf_opt + ["caddy"], timeout=300)
        if r.returncode != 0:
            _err("Не удалось установить caddy")
            return False
    else:             # Debian/Ubuntu: cloudsmith (ключ НУЖНО деарморить)
        if _sh(["apt-get", "update", "-qq"], timeout=180).returncode != 0:
            _err("apt-get update не удался")
            return False
        r = _sh(["apt-get", "install", "-y", "debian-keyring", "debian-archive-keyring",
                 "apt-transport-https", "curl", "gnupg"], timeout=300)
        if r.returncode != 0:
            _err("Не удалось установить зависимости")
            return False
        keyring = "/usr/share/keyrings/caddy-stable-archive-keyring.gpg"
        sourcelist = "/etc/apt/sources.list.d/caddy-stable.list"
        # Ключ cloudsmith в ASCII-armor apt НЕ принимает («unsupported filetype»),
        # репо остаётся неподписанным и молча ставится старый caddy из дистрибутива
        # (2.6.x без PQ) — поэтому ключ обязательно деарморим.
        dl = _sh(["sh", "-c",
                  "curl -fsSL --max-time 60 "
                  "https://dl.cloudsmith.io/public/caddy/stable/gpg.key -o /tmp/caddy-key.gpg"])
        if dl.returncode != 0:
            _err("Не удалось скачать GPG-ключ Caddy")
            return False
        r = _sh(["sh", "-c", f"gpg --dearmor < /tmp/caddy-key.gpg > {keyring}"])
        if r.returncode != 0:
            _err("Не удалось деарморить GPG-ключ Caddy")
            return False
        os.unlink("/tmp/caddy-key.gpg")
        r = _sh(["sh", "-c",
                 "curl -fsSL --max-time 60 https://dl.cloudsmith.io/public/caddy/stable/"
                 f"debian.deb.txt -o {sourcelist}"])
        if r.returncode != 0:
            _err("Не удалось скачать список репозитория Caddy")
            return False
        if _sh(["apt-get", "update", "-qq"], timeout=180).returncode != 0:
            _err("apt-get update не удался")
            return False
        r = _sh(["apt-get", "install", "-y", "caddy"], timeout=300)
        if r.returncode != 0:
            _err("Не удалось установить caddy")
            return False

    ver = _caddy_version()
    if not _version_ok(ver):
        _err(f"Установлен Caddy {ver or 'неизвестной версии'} — PQ "
             f"(X25519MLKEM768) поддерживается только с Caddy {CADDY_MIN_VER}+.")
        _err("Вероятно, не подключился официальный репозиторий и взялся пакет "
             "из репозитория дистрибутива (apt-cache policy caddy).")
        return False
    _ok(f"Caddy {ver} — PQ (X25519MLKEM768) поддерживается")
    return True


# ══════════════════════════════════════════════════════════════════════════════
#  СЕРТИФИКАТ (порт obtain_certificate / export_cert_for_caddy)
# ══════════════════════════════════════════════════════════════════════════════
def _ensure_certbot() -> bool:
    if shutil.which("certbot"):
        return True
    if shutil.which("apt-get"):
        r = _sh(["apt-get", "install", "-y", "certbot"], timeout=300)
        return r.returncode == 0
    pm = "dnf" if shutil.which("dnf") else None
    if pm:
        _sh(["sh", "-c",
             "grep -qi '^ID=fedora' /etc/os-release 2>/dev/null || "
             f"{pm} install -y -q --setopt=timeout=15 epel-release"], timeout=300)
        r = _sh([pm, "install", "-y", "-q", "--setopt=timeout=15", "certbot"],
                timeout=300)
        return r.returncode == 0
    _err("certbot не найден и пакетный менеджер неизвестен")
    return False


def obtain_certificate(domain: str) -> bool:
    """LE-сертификат: есть → ок; certbot --nginx (nginx активен) или
    --standalone на свободном :80 (caddy на время останавливаем и возвращаем)."""
    cert_dir = CERT_DIR_BASE / domain
    if (cert_dir / "fullchain.pem").is_file() and (cert_dir / "privkey.pem").is_file():
        _ok(f"Сертификат уже существует: {cert_dir}")
        return True
    if not _ensure_certbot():
        _err("certbot недоступен")
        return False

    if _sh(["systemctl", "is-active", "--quiet", "nginx"]).returncode == 0:
        _info("Обнаружен активный nginx — получаю сертификат через плагин --nginx")
        if shutil.which("apt-get"):
            _sh(["apt-get", "install", "-y", "python3-certbot-nginx"], timeout=300)
        r = _sh(["certbot", "--nginx", "-d", domain, "--non-interactive",
                 "--agree-tos", "--register-unsafely-without-email"], timeout=300)
        if r.returncode != 0:
            _err("certbot (--nginx) не смог получить сертификат")
            return False
    else:
        _info("Получение сертификата Let's Encrypt (standalone, нужен свободный порт 80)")
        if port_is_busy(80):
            _err("Порт 80 занят — certbot --standalone не сможет получить сертификат.")
            return False
        was_active = _sh(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0
        _sh(["systemctl", "stop", SERVICE])
        r = _sh(["certbot", "certonly", "--standalone", "-d", domain,
                 "--non-interactive", "--agree-tos",
                 "--register-unsafely-without-email"], timeout=300)
        if r.returncode != 0:
            _err("certbot (standalone) не смог получить сертификат")
            if was_active:
                _sh(["systemctl", "start", SERVICE])
            return False
        if was_active:
            _sh(["systemctl", "start", SERVICE])

    if not (cert_dir / "fullchain.pem").is_file():
        _err(f"Сертификат не найден в {cert_dir}")
        return False
    return True


def _caddy_group() -> str:
    """Группа-владелец копий: caddy (если есть) или root."""
    r = _sh(["sh", "-c", "getent group caddy >/dev/null 2>&1 && echo caddy || echo root"])
    return r.stdout.strip() or "root"


def export_cert_for_caddy(domain: str) -> bool:
    """Копия live→/etc/caddy/certs/<домен>/ (root:grp 0640) + проверка
    читаемости от имени caddy (runuser/su) — caddy пускают в live root-0700."""
    src_dir = CERT_DIR_BASE / domain
    dst_dir = CERT_EXPORT_DIR / domain
    if not ((src_dir / "fullchain.pem").is_file()
            and (src_dir / "privkey.pem").is_file()):
        _err(f"Сертификат не найден: {src_dir}")
        return False
    try:
        dst_dir.mkdir(parents=True, exist_ok=True)
        grp = _caddy_group()
        _sh(["chown", f"root:{grp}", str(dst_dir)])
        _sh(["chmod", "755", str(CERT_EXPORT_DIR)])
        _sh(["chmod", "750", str(dst_dir)])
        shutil.copy2(src_dir / "fullchain.pem", dst_dir / "fullchain.pem")
        shutil.copy2(src_dir / "privkey.pem", dst_dir / "privkey.pem")
        # copy2 тащит права исходника (root 0600) — принудительно 0640
        _sh(["chown", f"root:{grp}", str(dst_dir / "fullchain.pem"),
             str(dst_dir / "privkey.pem")])
        _sh(["chmod", "640", str(dst_dir / "fullchain.pem"),
             str(dst_dir / "privkey.pem")])
    except Exception as e:
        _err(f"Не подготовить сертификат для Caddy: {e}")
        return False

    # Проверяем именно то, что важно: сможет ли caddy прочитать файлы.
    if _sh(["id", "caddy"]).returncode == 0:
        if shutil.which("runuser"):
            probe = _sh(["runuser", "-u", "caddy", "--", "test", "-r",
                         str(dst_dir / "fullchain.pem")])
            probe2 = _sh(["runuser", "-u", "caddy", "--", "test", "-r",
                          str(dst_dir / "privkey.pem")])
        else:
            probe = _sh(["su", "-s", "/bin/sh", "-c",
                         f"test -r '{dst_dir}/fullchain.pem' && "
                         f"test -r '{dst_dir}/privkey.pem'", "caddy"])
            probe2 = probe
        if probe.returncode != 0 or probe2.returncode != 0:
            _err(f"Caddy не сможет прочитать сертификат в {dst_dir}")
            return False
    _ok(f"Сертификат подготовлен для Caddy: {dst_dir}")
    return True


# ══════════════════════════════════════════════════════════════════════════════
#  ХУК ПРОДЛЕНИЯ / CADDYFILE / ЗАГЛУШКА (порт MEKO)
# ══════════════════════════════════════════════════════════════════════════════
_HOOK_BODY = """#!/bin/sh
# managed by Chimera (telemt-caddy-pq): обновляет копии сертификатов для Caddy
set -eu
grp=root
if getent group caddy >/dev/null 2>&1; then
    grp=caddy
fi
for d in /etc/letsencrypt/live/*/; do
    [ -d "$d" ] || continue
    name=$(basename "$d")
    dst="/etc/caddy/certs/$name"
    [ -d "$dst" ] || continue
    cp -Lf "$d/fullchain.pem" "$dst/fullchain.pem"
    cp -Lf "$d/privkey.pem" "$dst/privkey.pem"
    chmod 640 "$dst/fullchain.pem" "$dst/privkey.pem"
    chown root:"$grp" "$dst/fullchain.pem" "$dst/privkey.pem" 2>/dev/null || true
done
if systemctl is-active --quiet caddy 2>/dev/null; then
    systemctl restart caddy || true
fi
exit 0
"""


def install_cert_hook() -> bool:
    """Хук продления: копии сертов + рестарт caddy после certbot renew."""
    try:
        RENEW_HOOK.parent.mkdir(parents=True, exist_ok=True)
        tmp = RENEW_HOOK.with_suffix(".tmp")
        tmp.write_text(_HOOK_BODY)
        tmp.chmod(0o755)
        tmp.replace(RENEW_HOOK)
    except Exception as e:
        _err(f"Не удалось записать хук продления: {e}")
        return False
    _ok(f"Хук продления сертификата: {RENEW_HOOK}")
    return True


def _caddyfile_body(domain: str) -> str:
    fullchain = f"{CERT_EXPORT_DIR}/{domain}/fullchain.pem"
    privkey = f"{CERT_EXPORT_DIR}/{domain}/privkey.pem"
    return (f"{CADDY_MARKER}\n"
            "{\n"
            "\tadmin off\n"
            "\tauto_https off\n"
            "\tservers {\n"
            "\t\tprotocols h1 h2\n"
            "\t}\n"
            "}\n"
            f"https://{domain}:{PORT} {{\n"
            "\tbind 127.0.0.1\n"
            f"\ttls {fullchain} {privkey}\n"
            f"\troot * {SITE_DIR}\n"
            "\tfile_server\n"
            "}\n")


def write_caddyfile(domain: str, confirm: bool = True) -> bool:
    """Атомарная запись Caddyfile. Чужой конфиг (без маркера и не болванка
    пакета) не затираем молча: бэкап + подтверждение."""
    try:
        CADDYFILE.parent.mkdir(parents=True, exist_ok=True)
        if CADDYFILE.is_file():
            text = CADDYFILE.read_text()
            ours = CADDY_MARKER in text
            stock = ("root * /usr/share/caddy" in text
                     and "The Caddyfile is an easy way to configure" in text)
            if not ours and not stock and confirm:
                import datetime as _dt
                ts = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
                backup = f"{CADDYFILE}.bak.{ts}"
                print(f"  {YELLOW}⚠{NC}  Найден существующий {CADDYFILE}, "
                      f"созданный НЕ нами. Перезапись уничтожит чужой конфиг.")
                ans = input(f"  {BOLD}Сделать бэкап ({backup}) и перезаписать? [y/N]: {NC}")
                if ans.strip().lower() not in ("y", "yes", "д", "да"):
                    _err(f"Отменено: {CADDYFILE} не изменён")
                    return False
                shutil.copy2(CADDYFILE, backup)
                _ok(f"Бэкап сохранён: {backup}")
        tmp = CADDYFILE.with_name(f"Caddyfile.tmp.{os.getpid()}")
        tmp.write_text(_caddyfile_body(domain))
        tmp.replace(CADDYFILE)
    except Exception as e:
        _err(f"Не удалось записать {CADDYFILE}: {e}")
        return False
    _ok(f"Caddyfile записан: {CADDYFILE}")
    return True


def create_site_stub() -> None:
    """index.html + SELinux-метка (иначе RHEL-семейство отдаёт 403)."""
    SITE_DIR.mkdir(parents=True, exist_ok=True)
    (SITE_DIR / "index.html").write_text(
        '<!DOCTYPE html>\n<html lang="ru">\n'
        '<head><meta charset="utf-8"><title>Site</title></head>\n'
        '<body><h1>It works!</h1></body>\n</html>\n')
    r = _sh(["sh", "-c", "command -v getenforce >/dev/null 2>&1 && "
                          "[ \"$(getenforce 2>/dev/null)\" != 'Disabled' ]"])
    if r.returncode == 0:
        _sh(["chcon", "-R", "-t", "httpd_sys_content_t", str(SITE_DIR)])
    _ok(f"Заглушка создана: {SITE_DIR}/index.html")


# ══════════════════════════════════════════════════════════════════════════════
#  УСТАНОВКА / СТАТУС / УДАЛЕНИЕ
# ══════════════════════════════════════════════════════════════════════════════
def _telemt_tls_domain() -> str:
    """tls_domain из telemt.toml — кандидат домена по умолчанию."""
    try:
        m = re.search(r'^tls_domain\s*=\s*"([^"]+)"',
                      CONFIG_FILE.read_text(), re.MULTILINE)
        return m.group(1).split(":")[0].strip() if m else ""
    except Exception:
        return ""


def install_caddy_pq(domain: str) -> bool:
    """Полный флоу: порт свободен → repo → серт → копия → хук → Caddyfile →
    заглушка → enable+restart+verify."""
    if port_is_busy(int(PORT)):
        _err(f"Порт {PORT} уже занят. Освободите его и повторите.")
        return False
    if not _install_caddy_repo():
        return False
    if not obtain_certificate(domain):
        return False
    if not export_cert_for_caddy(domain):
        return False
    if not install_cert_hook():
        return False
    if not write_caddyfile(domain):
        return False
    create_site_stub()

    _sh(["systemctl", "enable", SERVICE])
    _info(f"Перезапуск {SERVICE} (при 'admin off' reload недоступен)...")
    if _sh(["systemctl", "restart", SERVICE]).returncode != 0:
        _err(f"Не удалось запустить {SERVICE}: journalctl -u {SERVICE} -n 50")
        return False
    if _sh(["systemctl", "is-active", "--quiet", SERVICE]).returncode != 0:
        log = _sh(["sh", "-c",
                   f"journalctl -u {SERVICE} -n 20 --no-pager 2>/dev/null | "
                   "grep -a '\"level\":\"error\"' | tail -1 | cut -c1-300"])
        _err(f"Caddy упал сразу после старта: {log.stdout.strip()}")
        return False
    _ok(f"Caddy запущен и слушает 127.0.0.1:{PORT}")
    print()
    print(f"  {CYAN}{BOLD}Проверка:{NC} отправьте домен боту @Sni_checker_bot или "
          f"пунктом [M] PQ/SNI-чекер")
    print(f"  {DIM}Ожидаемый результат: «Маркер: НЕТ» — PQ-заглушка Caddy работает.{NC}")
    return True


def caddy_remove() -> tuple:
    """Снять caddy + конфиг + копии сертов + хук; LE-сертификат НЕ трогаем."""
    _sh(["systemctl", "stop", SERVICE])
    _sh(["systemctl", "disable", SERVICE])
    if shutil.which("apt-get"):
        _sh(["apt-get", "purge", "-y", "caddy"], timeout=300)
        _sh(["apt-get", "autoremove", "-y"], timeout=300)
    elif shutil.which("dnf"):
        _sh(["dnf", "remove", "-y", "-q", "caddy"], timeout=300)
    elif shutil.which("yum"):
        _sh(["yum", "remove", "-y", "-q", "caddy"], timeout=300)
    shutil.rmtree(SITE_DIR, ignore_errors=True)
    shutil.rmtree(CERT_EXPORT_DIR, ignore_errors=True)
    try:
        RENEW_HOOK.unlink(missing_ok=True)
        CADDYFILE.unlink(missing_ok=True)
    except Exception:
        pass
    _ok("Caddyfile, заглушка, копии сертификатов и хук продления удалены")
    _warn(f"Сертификат Let's Encrypt НЕ удалён ({CERT_DIR_BASE}).")
    _info(f"Для удаления: certbot delete --cert-name <домен>")
    return True, "Caddy PQ-заглушка удалена"


def caddy_pq_status() -> dict:
    """Статус для шапки меню."""
    st = {"version": _caddy_version(),
          "active": _sh(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0,
          "enabled": _sh(["systemctl", "is-enabled", "--quiet", SERVICE]).returncode == 0,
          "caddyfile": CADDYFILE.is_file(),
          "listeners": []}
    if shutil.which("ss"):
        r = _sh(["sh", "-c", f"ss -H -ltn 2>/dev/null | awk '$4 ~ /:{PORT}$/'"])
        st["listeners"] = [ln.split()[3] for ln in r.stdout.strip().splitlines() if ln]
    return st


# ══════════════════════════════════════════════════════════════════════════════
#  МЕНЮ [K] из mtproto_menu
# ══════════════════════════════════════════════════════════════════════════════
def caddy_pq_menu() -> None:
    """[K] Caddy как PQ-заглушка (SelfSteal). Рамки — box_renderer."""
    from chimera.modules.box_renderer import (
        _box_top, _box_sep, _box_bottom, _box_row, _box_item, _box_item_exit,
        _box_kv, _box_info, _box_warn,
        GREEN as _GREEN, YELLOW as _YELLOW, CYAN as _CYAN, DIM as _DIM,
        BOLD as _BOLD, RED as _RED, NC as _NC,
    )
    from chimera.modules.proto_common import ProtoCancelled, proto_ask
    _Cancelled = ProtoCancelled

    def _pause():
        try:
            input(f"\n{_CYAN}Enter — продолжить...{_NC}")
        except EOFError:
            print()

    while True:
        import os as _os
        _os.system("clear")
        st = caddy_pq_status()
        dom = _telemt_tls_domain()

        _box_top("CADDY PQ-ЗАГЛУШКА  •  SELFSTEAL (порт MEKO)")
        _box_row()
        _box_kv("Caddy:", f"{_GREEN if st['version'] else _DIM}"
                f"{st['version'] or 'не установлен'}{NC}"
                + (f" {_DIM}(PQ ✓){NC}" if _version_ok(st["version"]) else ""))
        _box_kv("Служба:", f"{_GREEN}active{_NC}" if st["active"]
                else f"{_YELLOW}inactive{_NC}")
        _box_kv("Автозапуск:", f"{_GREEN}enabled{_NC}" if st["enabled"]
                else f"{_YELLOW}disabled{_NC}")
        _box_kv(f"Порт {PORT}:", f"{_GREEN}слушает{_NC} "
                + f"{' '.join(st['listeners'])}" if st["listeners"]
                else f"{_YELLOW}не слушает{_NC}")
        _box_kv("Caddyfile:", f"{_CYAN}{CADDYFILE}{NC}" if st["caddyfile"]
                else f"{_DIM}нет{_NC}")
        if dom:
            _box_kv("Домен Telemt:", dom)
        _box_row()
        _box_info("Caddy 2.10+ = Go-бинарник с X25519MLKEM768 из коробки;")
        _box_info("SelfSteal работает на iOS без пересборки системного OpenSSL.")
        _box_row()
        _box_sep()
        _box_item("1", "🚀  Установить / переустановить (repo → серт → Caddyfile)")
        _box_item("2", "🔄  Перезапустить службу caddy")
        _box_item("3", "📄  Показать Caddyfile")
        _box_item("4", "🔁  Обновить копию сертификата + хук продления")
        _box_item("8", f"{_RED}🗑️   Удалить Caddy PQ-заглушку{_NC}")
        _box_item_exit("0", "← Назад в меню Telemt")
        _box_bottom()
        print()
        try:
            ch = proto_ask(f"{_CYAN}Выбор: {_NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "0":
            return
        if ch == "1":
            default = dom or ""
            raw = proto_ask(f"{_CYAN}Домен (A-запись → этот сервер)"
                            + (f" [Enter = {default}]: " if default else ": "),
                            default=default, c=True).strip()
            if not is_valid_domain(raw):
                print(f"\n{_YELLOW}⚠  Некорректный домен: {raw}{_NC}")
                _pause()
                continue
            install_caddy_pq(raw)
            _pause()
        elif ch == "2":
            _sh(["systemctl", "restart", SERVICE])
            ok = _sh(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0
            (_ok if ok else _err)(f"caddy {'перезапущен' if ok else 'не запустился'}")
            _pause()
        elif ch == "3":
            if CADDYFILE.is_file():
                print(f"\n{_BOLD}— {CADDYFILE} —{_NC}")
                print(CADDYFILE.read_text(), end="")
            else:
                print(f"\n{_DIM}Caddyfile не найден.{_NC}")
            _pause()
        elif ch == "4":
            dom2 = _telemt_tls_domain()
            raw = proto_ask(f"{_CYAN}Домен [Enter = {dom2 or 'из telemt.toml'}]: {_NC}",
                            default=dom2, c=True).strip()
            if not raw:
                if not dom2:
                    print(f"\n{_YELLOW}⚠  Домен не указан.{_NC}")
                    _pause()
                    continue
                raw = dom2
            if export_cert_for_caddy(raw):
                install_cert_hook()
                _sh(["systemctl", "restart", SERVICE])
            _pause()
        elif ch == "8":
            ans = proto_ask(f"{_CYAN}Удалить Caddy PQ-заглушку? [y/N]: {_NC}",
                            default="N", c=True)
            if ans.strip().lower() in ("y", "yes", "д", "да"):
                ok, msg = caddy_remove()
                (_ok if ok else _err)(msg)
                _pause()
