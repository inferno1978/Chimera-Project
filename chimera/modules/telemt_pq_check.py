"""
chimera/modules/telemt_pq_check.py
───────────────────────────────────────────────────────────────────────────────
PQ/SNI-маркер-чекер Telemt (порт proxy_checker.py из MTPROTO_FIX_By_MEKO,
https://github.com/Mekotofeuka/MTPROTO_FIX_By_MEKO).

ПРОБЛЕМА (2025-2026): ТСПУ вычисляет MTProto-прокси по «маркеру» в TLS-рукопожатии.
Современные клиенты (iOS, браузеры) предлагают гибридную постквантовую группу
X25519MLKEM768. Если FakeTLS-домен (или SelfSteal-сертификат) не умеет её и
сервер выбирает классический X25519 — сочетание «клиент предложил MLKEM768,
сервер ответил чистым X25519» и есть МАРКЕР: iOS-клиентов такого прокси
блокируют («Подключение...» виснет, медиа не грузится).

ЧТО ПРОВЕРЯЕТ:
  1. Умеет ли домен отвечать на X25519MLKEM768 (openssl s_client -groups).
     Умеет → маркера нет, домен безопасен для iOS.
  2. Не умеет — смотрим Temp Key обычного рукопожатия: если сервер отдаёт
     чистый X25519 (а не X25519+MLKEM768/другой гибрид) → маркер ЕСТЬ.
  3. Ссылку на прокси (tg://proxy / t.me/proxy / webproxy / socks): из
     ee-секрета достаём зашитый SNI-домен и проверяем именно его.

OpenSSL-детект: PQ-группы есть только в OpenSSL >= 3.5 (в Ubuntu 24.04 системный
3.0.x). Бинарник ищется в ручных префиксах сборки (порт MEKO):
    /opt/openssl-3.5/bin/openssl, /usr/local/ssl/bin/openssl, …
Умение PQ проверяется через `openssl list -tls-groups` (не парсингом версии —
не ломается о суффиксы 3.5.7-dev / 3.5.7+quic). Переопределение:
    окружение TELEMT_OPENSSL_BIN=/path/to/openssl.
На старом openssl PQ-проба пропускается, вердикт по Temp Key обычного хендшейка.

Тротлинг 1.3 с между openssl-вызовами: telemt_syn_limiter REJECT'ит лишние SYN
с одного IP (54/мин) — без паузы чекер режет сам себя при проверке прокси,
на котором лимитер включён.

Вердикты: ok (PQ есть) / no_pq (PQ нет, маркера нет) / danger (маркер есть) /
partial (часть IP с маркером) / fail (не отвечает) / unknown (openssl не умеет PQ).

Точки входа:
    from chimera.modules.telemt_pq_check import pq_check_menu
    pq_check_menu()            # [M] из mtproto_menu
───────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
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

# ── Константы (порт MEKO) ─────────────────────────────────────────────────────
REQUIRED_GROUP = "X25519MLKEM768"
TIMEOUT = 10                      # сек на openssl-вызов
RATE_DELAY = 1.3                  # анти-самоблокировка под syn-limiter
_OPENSSL_ENV = "TELEMT_OPENSSL_BIN"

# Порядок важен: сначала типичные префиксы ручных сборок 3.5+, затем PATH,
# в самом конце — системный бинарник как фолбэк (порт MEKO дословно).
_OPENSSL_CANDIDATES: tuple = (
    "/opt/openssl-3.5/bin/openssl",
    "/usr/local/ssl/bin/openssl",
    "/usr/local/bin/openssl",
    "/opt/openssl/bin/openssl",
    None,                        # → shutil.which("openssl")
    "/usr/bin/openssl",
)

# telemt.toml — для пункта «проверить текущие FakeTLS-домены» (патчится в тестах)
CONFIG_FILE = Path("/etc/telemt/telemt.toml")

# ── Тротлинг (ленивое состояние; сбрасывается в тестах) ───────────────────────
_rate_lock = threading.Lock()
_last_call = 0.0


def _throttle() -> None:
    """Сериализация openssl-вызовов: лимитер на сервере режет >54 SYN/мин с IP."""
    global _last_call
    with _rate_lock:
        gap = time.monotonic() - _last_call
        if gap < RATE_DELAY:
            time.sleep(RATE_DELAY - gap)
        _last_call = time.monotonic()


# ══════════════════════════════════════════════════════════════════════════════
#  OPENSSL-ДЕТЕКТ (ленивый, кэш; порт MEKO _find_openssl)
# ══════════════════════════════════════════════════════════════════════════════
_openssl_cache: Optional[tuple] = None


def _supports_pq(path: str) -> bool:
    """Умеет ли бинарник X25519MLKEM768 — через `list -tls-groups`."""
    try:
        proc = subprocess.run([path, "list", "-tls-groups"],
                               capture_output=True, text=True, timeout=5)
    except (subprocess.SubprocessError, OSError):
        return False
    return REQUIRED_GROUP in (proc.stdout or "")


def get_openssl() -> tuple:
    """(путь, умеет_ли_PQ). Кэшируется; тесты патчат _openssl_candidates()."""
    global _openssl_cache
    if _openssl_cache is not None:
        return _openssl_cache

    candidates: list = []
    env_bin = os.environ.get(_OPENSSL_ENV)
    if env_bin:
        candidates.append(env_bin)
    for cand in _OPENSSL_CANDIDATES:
        candidates.append(shutil.which("openssl") or "/usr/bin/openssl"
                          if cand is None else cand)

    seen = set()
    fallback = None
    for path in candidates:
        if not path or path in seen:
            continue
        seen.add(path)
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            continue
        if fallback is None:
            fallback = path
        if _supports_pq(path):
            _openssl_cache = (path, True)
            return _openssl_cache
    _openssl_cache = (fallback or "/usr/bin/openssl", False)
    return _openssl_cache


def reset_openssl_cache() -> None:
    """Сброс кэша детекта (тесты/смена окружения)."""
    global _openssl_cache
    _openssl_cache = None


# ══════════════════════════════════════════════════════════════════════════════
#  ПАРАСИНГ ВЫВОДА OPENSSL
# ════════════════════════════════════════════════════════════════════════════
def normalize(raw: str) -> str:
    """'https://a.b/c?d' → 'a.b'; срез порта не делаем — он нужен."""
    t = (raw or "").strip()
    t = re.sub(r'^https?://', '', t)
    return t.split('/')[0].split('?')[0].split('#')[0].strip()


def run_openssl(args: list, stdin: bytes = b"") -> str:
    """openssl-вызов с тротлингом; STDOUT+STDERR, 'TIMEOUT' при таймауте."""
    _throttle()
    bin_path, _ = get_openssl()
    try:
        proc = subprocess.run([bin_path] + args, input=stdin,
                              capture_output=True, timeout=TIMEOUT)
        return (proc.stdout + proc.stderr).decode(errors="replace")
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    except Exception as e:
        return f"ERROR: {e}"


def run_openssl_full(args: list) -> str:
    """Полный вывод (без -brief); на запрос сертификата отвечаем Q."""
    return run_openssl(args, stdin=b"Q\n")


def classify_failure(output: str) -> Optional[tuple]:
    """Чья проблема: клиента / соединения / сервера. Только 'server' — про домен."""
    if "gid_cb" in output and REQUIRED_GROUP in output:
        return ("client",
                f"Локальный OpenSSL не поддерживает {REQUIRED_GROUP} — проверка "
                f"невозможна. Это НЕ значит, что сервер её не умеет. Нужен OpenSSL >= 3.5.")
    if "Connection refused" in output or "BIO_connect" in output:
        return ("blocked",
                "Соединение отклонено (RST). Вероятно, сработал rate limit "
                "SYN-лимитера на целевом сервере. Повторите через ~2 сек.")
    if "handshake failure" in output:
        return ("server", f"Сервер отклонил {REQUIRED_GROUP} — PQ не поддерживается.")
    if "TIMEOUT" in output:
        return ("blocked", "Таймаут соединения.")
    return None


def _first_error_line(text: str) -> str:
    for ln in (text or "").splitlines():
        if "alert" in ln or "error:" in ln:
            return ln.strip()
    return ""


def parse_field(text: str, key: str) -> str:
    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith(key + ":"):
            return s.split(":", 1)[1].strip()
    return ""


def parse_field_full(text: str, key: str) -> str:
    """Ключ до двоеточия (регистронезависимо, пробел перед : допустим:
    openssl печатает «Not After : ...»)."""
    m = re.compile(re.escape(key) + r"\s*:", re.IGNORECASE)
    for line in (text or "").splitlines():
        s = line.strip()
        hit = m.match(s)
        if hit:
            return s[hit.end():].strip()
    return ""


def extract_cert_details(full_output: str) -> dict:
    info = {}
    for line in (full_output or "").splitlines():
        s = line.strip()
        if s.startswith("subject="):
            info["subject"] = s.split("=", 1)[1].strip()
        elif s.startswith("issuer="):
            info["issuer"] = s.split("=", 1)[1].strip()
        elif s.startswith("Protocol") and ":" in s:
            info["protocol"] = s.split(":", 1)[1].strip()
        elif s.startswith("Cipher") and ":" in s and "Ciphersuite" not in s:
            info["cipher_detail"] = s.split(":", 1)[1].strip()
    for k in ("Not Before", "Not After"):
        v = parse_field_full(full_output, k)
        if v:
            info[k.lower().replace(" ", "_")] = v
    return info


def _temp_key_marker(temp_key: str) -> bool:
    """Маркер = сервер выбрал ЧИСТЫЙ X25519 (без гибрида): клиент
    предложил MLKEM768, сервер ответил X25519 — ТСПУ видит несоответствие.
    X25519MLKEM768 в Temp Key — гибрид, маркера нет."""
    t = (temp_key or "").strip()
    return t.startswith("X25519") and "MLKEM" not in t.upper()


def _cert_cn(chunk: str) -> str:
    m = re.search(r'\bCN\s*=\s*([^,/\n]+)', chunk or "")
    return m.group(1).strip() if m else ""


def resolve_all_ips(host: str) -> list:
    """Все IPv4 домена (IPv6 не проверяем — openssl-проба идёт по IPv4-сокету)."""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        seen = []
        for _fam, _, _, _, sockaddr in infos:
            ip = sockaddr[0]
            if ip not in seen and ":" not in ip:
                seen.append(ip)
        return seen
    except Exception:
        return []


# ══════════════════════════════════════════════════════════════════════════════
#  СЕКРЕТЫ / ССЫЛКИ (порт MEKO дословно)
# ══════════════════════════════════════════════════════════════════════════════
def decode_secret_sni(secret_hex: str) -> tuple:
    """SNI из MTProto-секрета. Формат ee: 1 байт префикс + 16 байт ключа + домен
    в ASCII (байты [17:] открытым текстом). dd-секреты домена не несут.
    Возвращает (domain|None, key_hex|None)."""
    s = (secret_hex or "").strip().lower()
    if not s or len(s) % 2 or not re.fullmatch(r'[0-9a-f]+', s):
        return None, None
    if s.startswith("ee"):
        if len(s) <= 34:                       # только ee+ключ, домена нет
            return None, s[2:34]
        key = s[2:34]
        rest = s[34:]
        try:
            domain = bytes.fromhex(rest).decode("ascii", errors="strict")
        except (ValueError, UnicodeDecodeError):
            return None, key
        domain = domain.strip().strip("\x00").strip()
        domain = re.sub(r'[^A-Za-z0-9.\-]', '', domain)   # отрезать мусор
        return (domain or None), key
    if s.startswith("dd"):
        return None, s[2:]
    return None, s                              # без префикса — просто ключ


def parse_proxy_link(raw: str) -> tuple:
    """(host, port, kind, sni) ссылки tg://proxy|webproxy|socks / t.me/proxy.
    kind: 'mtproto'|'web'|'socks'|None. sni — домен из ee-секрета (MTProto)."""
    s = (raw or "").strip()
    low = s.lower()
    if not (low.startswith("tg://") or low.startswith("https://t.me/")
            or low.startswith("t.me/")):
        return None, None, None, None
    kind = "mtproto"
    if "webproxy" in low:
        kind = "web"
    elif "socks" in low:
        kind = "socks"
    elif low.startswith("tg://http"):
        kind = "web"
    norm = s
    if low.startswith("tg://"):
        norm = "https://tg.invalid/" + s[len("tg://"):]
    elif low.startswith("t.me/"):
        norm = "https://" + s
    parsed = urllib.parse.urlparse(norm)
    params = urllib.parse.parse_qs(parsed.query)
    server = (params.get("server") or params.get("host") or [None])[0]
    if not server:
        return None, None, None, None
    port = (params.get("port") or [None])[0]
    if not port:
        port = "1080" if kind == "socks" else "443"
    sni = None
    secret = (params.get("secret") or [None])[0]
    if secret and kind == "mtproto":
        sni, _ = decode_secret_sni(secret)
    return server.strip(), str(port), kind, sni


def _parse_host_port(target: str) -> tuple:
    """host[:port] с IPv6: example.com:443, [::1]:443, ::1. Нет порта → 443."""
    host, port = target, "443"
    if target.startswith("["):
        end = target.find("]")
        if end != -1:
            host = target[1:end]
            rest = target[end + 1:]
            if rest.startswith(":") and rest[1:].isdigit():
                port = rest[1:]
    elif target.count(":") == 1:
        h, _, p = target.partition(":")
        host = h
        if p.isdigit():
            port = p
    return host, port


def split_inputs(raw_list: list) -> list:
    """Разворачивает ввод в список целей: пробелы/запятые/;/переводы строк;
    ссылки с query (?) не дробим — внутри легитимные & и =."""
    out = []
    for chunk in raw_list:
        for piece in re.split(r'\s+', (chunk or "").strip()):
            piece = piece.strip()
            if not piece:
                continue
            if "?" in piece:
                out.append(piece.strip(',;'))
                continue
            for tok in re.split(r'[,;]+', piece):
                tok = tok.strip()
                if tok:
                    out.append(tok)
    seen, uniq = set(), []
    for t in out:
        k = t.lower()
        if k not in seen:
            seen.add(k)
            uniq.append(t)
    return uniq


# ══════════════════════════════════════════════════════════════════════════════
#  ПРОВЕРКА (порт MEKO check_ip / check_domain)
# ══════════════════════════════════════════════════════════════════════════════
def check_ip(ip: str, port: str, sni: str) -> dict:
    """Краткий результат по одному IP: pq_supported / has_marker / proto / cipher."""
    connect = f"{ip}:{port}"
    _, openssl_pq = get_openssl()

    if not openssl_pq:
        # OpenSSL без PQ-групп: сразу обычный TLS, маркер — по Temp Key
        std = run_openssl(["s_client", "-connect", connect, "-servername", sni, "-brief"])
        if "CONNECTION ESTABLISHED" not in std:
            return {"ip": ip, "pq_supported": False, "has_marker": False,
                    "proto": "", "cipher": "", "temp_key": "", "error": True,
                    "pq_output": "SKIPPED (openssl не поддерживает группу)",
                    "std_output": std, "pq_skipped": True}
        return {"ip": ip, "pq_supported": False,
                "has_marker": _temp_key_marker(parse_field(std, "Peer Temp Key")),
                "proto": parse_field(std, "Protocol version"),
                "cipher": parse_field(std, "Ciphersuite"),
                "temp_key": parse_field(std, "Peer Temp Key"),
                "pq_output": "SKIPPED", "std_output": std, "pq_skipped": True}

    pq = run_openssl(["s_client", "-connect", connect, "-servername", sni,
                      "-groups", REQUIRED_GROUP, "-brief"])
    if "gid_cb" in pq or "invalid argument" in pq or "cannot be set" in pq:
        return {"ip": ip, "pq_supported": False, "has_marker": False,
                "proto": "", "cipher": "", "temp_key": "", "error": True,
                "pq_output": pq, "std_output": "", "pq_skipped": True,
                "pq_error": "openssl не смог применить группу (несовместимость)"}
    if "CONNECTION ESTABLISHED" in pq:
        return {"ip": ip, "pq_supported": True, "has_marker": False,
                "proto": parse_field(pq, "Protocol version"),
                "cipher": parse_field(pq, "Ciphersuite"), "pq_output": pq}

    # PQ не поддерживается — смотрим обычный TLS: маркер = чистый X25519
    std = run_openssl(["s_client", "-connect", connect, "-servername", sni, "-brief"])
    if "CONNECTION ESTABLISHED" not in std:
        return {"ip": ip, "pq_supported": False, "has_marker": False,
                "proto": "", "cipher": "", "temp_key": "", "error": True,
                "pq_output": pq, "std_output": std}
    return {"ip": ip, "pq_supported": False,
            "has_marker": _temp_key_marker(parse_field(std, "Peer Temp Key")),
            "proto": parse_field(std, "Protocol version"),
            "cipher": parse_field(std, "Ciphersuite"),
            "temp_key": parse_field(std, "Peer Temp Key"),
            "pq_output": pq, "std_output": std}


def check_domain(domain: str, want_cert: bool = False) -> dict:
    """Полная проверка одной цели (домен / IP:port / ссылка): все IP параллельно,
    детальная проба «худшего» IP, cert-детали опционально."""
    res = {"target": domain, "host": domain, "port": "443", "ips": [],
           "ips_raw": [], "reason": "", "cert_cn": "", "kind": None}

    link_host, link_port, link_kind, link_sni = parse_proxy_link(domain.strip())
    if link_kind:
        res["kind"] = link_kind
        res["link"] = domain
        if link_sni:
            # у MTProto настоящий SNI спрятан в secret — проверяем именно его
            res["link_server"] = link_host
            res["host"], res["port"] = link_sni, link_port
            res["sni_from_secret"] = True
        else:
            res["host"], res["port"] = link_host, link_port
    else:
        target = normalize(domain)
        if not target:
            res["reason"] = "пустой домен"
            return res
        res["host"], res["port"] = _parse_host_port(target)

    ips = resolve_all_ips(res["host"])
    res["ips_raw"] = ips
    if not ips:
        res["reason"] = f"не удалось определить IP для {res['host']}"
        return res

    results = []
    workers = max(1, min(len(ips), 10))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(check_ip, ip, res["port"], res["host"]): ip
                   for ip in ips}
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as e:
                results.append({"ip": futures[future], "error": True,
                                "has_marker": False, "pq_supported": False,
                                "std_output": f"ERROR: {e}"})
    results.sort(key=lambda x: (x.get("error", False),
                                not x.get("pq_supported", False),
                                x.get("has_marker", False), x.get("ip", "")))
    res["ips"] = results

    detail = next((r for r in results if r.get("has_marker")), None) or \
        (results[0] if results else None)
    if detail is not None and not detail.get("error"):
        d_ip = detail["ip"]
        connect = f"{d_ip}:{res['port']}"
        res["detail_ip"] = d_ip
        _, openssl_pq = get_openssl()
        if openssl_pq:
            pq = detail.get("pq_output") or run_openssl(
                ["s_client", "-connect", connect, "-servername", res["host"],
                 "-groups", REQUIRED_GROUP, "-brief"])
        else:
            pq = "SKIPPED"
        res["pq_skipped"] = (pq == "SKIPPED")
        res["pq_ok"] = "CONNECTION ESTABLISHED" in pq
        if res["pq_ok"]:
            res["pq_proto"] = parse_field(pq, "Protocol version")
            res["pq_cipher"] = parse_field(pq, "Ciphersuite")
        elif not res["pq_skipped"]:
            res["pq_reason"] = _first_error_line(pq)

        std = run_openssl(["s_client", "-connect", connect,
                           "-servername", res["host"], "-brief"])
        res["std_ok"] = "CONNECTION ESTABLISHED" in std
        if res["std_ok"]:
            for lbl, key in (("std_proto", "Protocol version"),
                             ("std_cipher", "Ciphersuite"),
                             ("std_temp", "Peer Temp Key"),
                             ("std_cert", "Peer certificate"),
                             ("std_sig", "Signature type"),
                             ("std_hash", "Hash used"),
                             ("std_verify", "Verification")):
                res[lbl] = parse_field(std, key)
            res["cert_cn"] = _cert_cn(res.get("std_cert") or "")
        else:
            res["std_reason"] = _first_error_line(std)

        if want_cert:
            res["cert"] = extract_cert_details(
                run_openssl_full(["s_client", "-connect", connect,
                                  "-servername", res["host"]]))
    return res


# ══════════════════════════════════════════════════════════════════════════════
#  ВЕРДИКТЫ / СВОДКА
# ══════════════════════════════════════════════════════════════════════════════
def verdict_of(result: dict) -> tuple:
    """(код, метка, цвет): ok | no_pq | danger | partial | fail | unknown."""
    if not result.get("ips"):
        return ("fail", "НЕТ ОТВЕТА", RED)
    if result.get("pq_skipped"):
        return ("unknown", "ПРОВЕРИТЬ НЕЛЬЗЯ", YELLOW)
    checked = [r for r in result["ips"] if not r.get("error")]
    if not checked:
        return ("fail", "НЕ ОТВЕЧАЕТ", RED)
    marked = [r for r in checked if r.get("has_marker")]
    good = [r for r in checked if r.get("pq_supported")]
    if marked and good:
        return ("partial", "ЧАСТИЧНО ПЛОХОЙ", YELLOW)
    if marked:
        return ("danger", "ПЛОХОЙ", RED)
    if good:
        return ("ok", "ХОРОШИЙ", GREEN)
    return ("no_pq", "ОК (без PQ)", GREEN)


def summarize(domain: str, result: dict) -> dict:
    """Короткая сводка по домену — для сводной таблицы."""
    code, label, color = verdict_of(result)
    checked = [r for r in result.get("ips", []) if not r.get("error")]
    total = len(result.get("ips", []))
    marked = sum(1 for r in checked if r.get("has_marker"))
    good = sum(1 for r in checked if r.get("pq_supported"))
    name = result.get("host", domain)
    kind = result.get("kind")
    if kind:
        name += f" ({'WEB' if kind == 'web' else 'SOCKS' if kind == 'socks' else 'MTProto'})"
    if total > 1:
        name += f" [{total} IP]"
    return {"target": domain, "label_name": name, "host": result.get("host", domain),
            "port": result.get("port", "443"), "verdict": code, "label": label,
            "color": color, "ips_total": total, "ips_checked": len(checked),
            "ips_ok": good, "ips_marked": marked,
            "ips_nopq": len(checked) - good - marked,
            "cert_cn": result.get("cert_cn", ""), "reason": result.get("reason", "")}


def _vis_len(text: str) -> int:
    return len(re.sub(r'\033\[[0-9;]*m', '', text or ""))


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _vis_len(text))


def render_table(summaries: list) -> list:
    """Сводная таблица по всем целям + итоговая строка."""
    if not summaries:
        return []
    rows = []
    for s in summaries:
        status = f"{s['color']}{s['label']}{NC}"
        ips = f"{s['ips_checked']}/{s['ips_total']}" if s["ips_total"] else "—"
        if s["verdict"] == "partial":
            detail = f"{s['ips_ok']} ок, {s['ips_marked']} плохих"
        elif s["ips_marked"]:
            detail = f"{s['ips_marked']} с маркером"
        elif s["ips_ok"]:
            detail = "все с PQ"
        elif s["verdict"] == "fail":
            detail = s.get("reason") or "нет ответа"
        else:
            detail = "без PQ, но без маркера"
        rows.append((s["label_name"], status, ips, detail, s))

    w_t = max(_vis_len(r[0]) for r in rows)
    w_t = max(w_t, len("ЦЕЛЬ"))
    w_s = max(_vis_len(r[1]) for r in rows)
    w_s = max(w_s, len("СТАТУС"))
    w_i = max(len(r[2]) for r in rows)
    w_i = max(w_i, len("IP"))

    out = [f"{CYAN}━━━ СВОДКА ({len(rows)} шт.) ━━━{NC}",
           f"{BOLD}  {_pad('ЦЕЛЬ', w_t)}  {_pad('СТАТУС', w_s)}  {_pad('IP', w_i)}  ДЕТАЛИ{NC}",
           f"  {DIM}{'─' * (w_t + w_s + w_i + 12)}{NC}"]
    for target, status, ips, detail, _ in rows:
        out.append(f"  {_pad(target, w_t)}  {_pad(status, w_s)}  {_pad(ips, w_i)}  {detail}")

    bad = [r for r in rows if r[4]["verdict"] in ("danger", "partial")]
    unknown = [r for r in rows if r[4]["verdict"] in ("fail", "unknown")]
    out.append("")
    if bad:
        names = ", ".join(r[0] for r in bad)
        out.append(f"{RED}{BOLD}ИТОГ: ЕСТЬ РИСК БЛОКИРОВКИ НА iOS — {names}{NC}")
        if unknown:
            out.append(f"{YELLOW}      без вердикта: {', '.join(r[0] for r in unknown)}{NC}")
    elif unknown:
        if len(unknown) == len(rows):
            out.append(f"{YELLOW}{BOLD}ИТОГ: ПРОВЕРИТЬ НЕ УДАЛОСЬ — "
                       f"{', '.join(r[0] for r in unknown)}{NC}")
        else:
            out.append(f"{YELLOW}{BOLD}ИТОГ: часть целей без вердикта — "
                       f"{', '.join(r[0] for r in unknown)}{NC}")
    else:
        out.append(f"{GREEN}{BOLD}ИТОГ: РИСКА НЕТ — все домены безопасны для iOS{NC}")
    return out


def render_domain(domain: str, result: dict, verbose: int = 1) -> list:
    """Подробный отчёт по одной цели (порт рендера MEKO)."""
    code, label, color = verdict_of(result)
    lines = ["",
             f"{BOLD}🔎 {result.get('host', domain)}:{result.get('port', '443')}{NC}"]
    if result.get("kind"):
        kn = {"web": "WEB-прокси", "socks": "SOCKS-прокси"}.get(
            result["kind"], "MTProto-прокси")
        lines.append(f"{DIM}  Источник: ссылка {kn}{NC}")
    if result.get("sni_from_secret"):
        lines.append(f"{DIM}  SNI: {result['host']} (из secret){NC}")
        if result.get("link_server"):
            lines.append(f"{DIM}  Адрес прокси: {result['link_server']}:{result.get('port')}{NC}")
    lines.append(f"{CYAN}🌐 IP: {NC}{', '.join(result.get('ips_raw', [])) or 'не удалось определить'}")

    if not result.get("ips"):
        lines += ["", f"{RED}❌ {result.get('reason') or 'не удалось определить IP или подключиться'}{NC}",
                  "", f"{color}━━━ ВЕРДИКТ ━━━{NC}",
                  f"{color}{label} — проверить не удалось{NC}"]
        return lines

    checked = [r for r in result["ips"] if not r.get("error")]
    if not checked:
        lines += ["", f"{RED}❌ Ни один IP не ответил{NC}", "",
                  f"{color}━━━ ВЕРДИКТ ━━━{NC}", f"{color}{label}{NC}"]
        return lines

    lines += ["", f"{CYAN}━━━ Проверка по IP ━━━{NC}",
              f"  SNI: {result.get('host', domain)}"]
    for r in checked:
        if r.get("pq_skipped"):
            icon, text = "🟡", "PQ не проверялась (клиент не поддерживает)"
        elif r["pq_supported"]:
            icon, text = "🟢", "PQ OK"
        elif r["has_marker"]:
            icon, text = "🔴", "PQ нет, маркер ДА"
        else:
            icon, text = "🟡", "PQ нет, маркер НЕТ"
        details = f"{r.get('proto') or '?'} | {r.get('cipher') or '?'}"
        if r.get("temp_key"):
            details += f" | {r['temp_key']}"
        lines.append(f"  {icon} {r['ip']} — {text}")
        lines.append(f"    {details}")

    marked = sum(1 for r in checked if r.get("has_marker"))
    good = sum(1 for r in checked if r.get("pq_supported"))
    if code == "partial":
        lines += ["", f"{YELLOW}⚠️ {good} из {len(checked)} IP без маркера, {marked} с маркером.{NC}",
                  f"{YELLOW}   Домен нестабилен: часть запросов уйдёт на плохой сервер.{NC}"]
    elif marked:
        lines += ["", f"{YELLOW}⚠️ Маркер есть на всех {marked} проверенных IP.{NC}"]

    lines += ["", f"{CYAN}━━━ PQ-подключение ({REQUIRED_GROUP}) ━━━{NC}"]
    if result.get("pq_skipped"):
        lines.append(f"{YELLOW}⚠️ Пропущено: локальный OpenSSL не умеет {REQUIRED_GROUP}.{NC}")
        lines.append(f"{YELLOW}   Нужен OpenSSL >= 3.5, путь: {_OPENSSL_ENV}=/path/to/openssl{NC}")
    elif result.get("pq_ok"):
        lines.append(f"{GREEN}✅ Статус: поддерживается{NC}")
        if result.get("pq_proto"):
            lines.append(f"  Протокол: {result['pq_proto']}")
        if result.get("pq_cipher"):
            lines.append(f"  Шифронабор: {result['pq_cipher']}")
    else:
        lines.append(f"{RED}🔸 Статус: не поддерживается{NC}")
        if result.get("pq_reason"):
            lines.append(f"  Причина: {DIM}{result['pq_reason']}{NC}")

    lines += ["", f"{CYAN}━━━ Обычное TLS-подключение ━━━{NC}"]
    if result.get("std_ok"):
        lines.append(f"{GREEN}🔹 Статус: OK{NC}")
        for lbl, key in (("Протокол", "std_proto"), ("Шифронабор", "std_cipher"),
                         ("Peer Temp Key", "std_temp"), ("Сертификат", "std_cert"),
                         ("Подпись", "std_sig"), ("Хэш", "std_hash"),
                         ("Верификация", "std_verify")):
            if result.get(key):
                lines.append(f"  {lbl}: {result[key]}")
    else:
        lines.append(f"{RED}❌ Обычное TLS не удалось{NC}")
        if result.get("std_reason"):
            lines.append(f"  Причина: {DIM}{result['std_reason']}{NC}")

    cert = result.get("cert") or {}
    if verbose >= 2 and cert:
        lines += ["", f"{CYAN}━━━ Сертификат ━━━{NC}"]
        for lbl, key in (("Subject", "subject"), ("Issuer", "issuer"),
                         ("Действует с", "not_before"), ("Истекает", "not_after")):
            if cert.get(key):
                lines.append(f"  {lbl}: {str(cert[key])[:120]}")

    lines += ["", f"{color}━━━ ВЕРДИКТ ━━━{NC}"]
    if code == "ok":
        lines += [f"{GREEN}✅ ДОМЕН БЕЗОПАСЕН{NC}",
                  f"  Сервер принимает {REQUIRED_GROUP} — ТСПУ маркер не увидит."]
    elif code == "partial":
        lines += [f"{YELLOW}⚠️ ДОМЕН НЕНАДЁЖНЫЙ{NC}",
                  f"  Часть серверов ({marked} из {len(checked)}) отдаёт X25519 без PQ.",
                  "  Подключение с iOS будет то работать, то нет. Лучше взять другой домен."]
    elif code == "danger":
        lines += [f"{RED}❌ ДОМЕН ПЛОХОЙ — ЕСТЬ РИСК БЛОКИРОВКИ{NC}",
                  "  PQ не поддерживается, сервер выбирает X25519 → это маркер ТСПУ.",
                  "  С этого домена iOS-клиентов будет блокировать. Возьмите другой домен."]
    elif code == "unknown":
        lines += [f"{YELLOW}🟡 ПРОВЕРИТЬ НЕ УДАЛОСЬ{NC}",
                  "  Локальный OpenSSL не поддерживает PQ. Поставьте OpenSSL >= 3.5."]
    elif code == "no_pq":
        lines += [f"{GREEN}✅ ДОМЕН БЕЗОПАСЕН (без PQ, но и без маркера){NC}",
                  "  Сервер не отдаёт чистый X25519 — маркера для ТСПУ нет."]
    else:
        lines += [f"{RED}❌ ПРОВЕРИТЬ НЕ УДАЛОСЬ{NC}",
                  "  Ни один IP домена не ответил."]
    return lines


def run_batch(targets: list, show_table: bool = True,
              show_details: bool = True) -> list:
    """Параллельная проверка списка целей (цели — пул 4, IP внутри — пул 10).
    Тротлинг openssl сериализует вызовы — ускорение от перекрытия DNS/ожидания."""
    results_by_target = {}
    order = list(targets)

    def _one(t):
        try:
            return t, check_domain(t)
        except Exception as e:
            return t, {"target": t, "host": t, "port": "443", "ips": [],
                        "ips_raw": [], "reason": f"ошибка: {e}", "cert_cn": ""}

    if len(order) == 1:
        results_by_target[order[0]] = _one(order[0])[1]
    else:
        with ThreadPoolExecutor(max_workers=max(1, min(len(order), 4))) as ex:
            futures = [ex.submit(_one, t) for t in order]
            for fut in as_completed(futures):
                t, r = fut.result()
                results_by_target[t] = r

    summaries, results = [], []
    for t in order:
        r = results_by_target.get(t)
        if r is None:
            continue
        results.append((t, r))
        summaries.append(summarize(t, r))

    if show_table:
        print()
        for ln in render_table(summaries):
            print(ln)

    if show_details:
        for t, r in results:
            for ln in render_domain(t, r, verbose=1):
                print(ln)

    if show_table and summaries:
        bad = [s for s in summaries if s["verdict"] in ("danger", "partial")]
        unknown = [s for s in summaries if s["verdict"] in ("fail", "unknown")]
        print()
        print(f"{BOLD}═══════════════════════════════════════{NC}")
        if bad:
            print(f"{RED}{BOLD}  РИСК ЕСТЬ: {len(bad)} из {len(summaries)} целей опасны для iOS{NC}")
            for s in bad:
                print(f"{RED}    ✗ {s['label_name']}{NC}")
            if unknown:
                print(f"{YELLOW}  Без вердикта: {', '.join(s['label_name'] for s in unknown)}{NC}")
        elif unknown:
            print(f"{YELLOW}{BOLD}  БЕЗ ВЕРДИКТА: {len(unknown)} из {len(summaries)}{NC}")
            for s in unknown:
                print(f"{YELLOW}    ? {s['label_name']}{NC}")
        else:
            print(f"{GREEN}{BOLD}  РИСКА НЕТ: все {len(summaries)} целей безопасны{NC}")
        print(f"{BOLD}═══════════════════════════════════════{NC}")
    return summaries


# ══════════════════════════════════════════════════════════════════════════════
#  TELEMT.TOML: текущие FakeTLS-домены
# ══════════════════════════════════════════════════════════════════════════════
def current_faketls_domains(config_path: Optional[Path] = None) -> list:
    """tls_domain + tls_domains[] из telemt.toml (порядок как у движка:
    первичный первым, дубликаты убраны, порт example.com:443 срезается)."""
    path = config_path or CONFIG_FILE
    try:
        text = path.read_text()
    except Exception:
        return []

    domains: list = []
    m = re.search(r'^\s*tls_domain\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if m:
        domains.append(m.group(1).split(":")[0].strip())
    # массив tls_domains — однострочный или многострочный TOML
    body = ""
    mm = re.search(r'^\s*tls_domains\s*=\s*\[(.*?)\]', text,
                   re.MULTILINE | re.DOTALL)
    if mm:
        body = mm.group(1)
    if body:
        domains += re.findall(r'"([^"]+)"', body)
    seen, out = set(), []
    for d in domains:
        d = (d or "").strip().split(":")[0].strip()
        if d and d.lower() not in seen:
            seen.add(d.lower())
            out.append(d)
    return out


# ══════════════════════════════════════════════════════════════════════════════
#  МЕНЮ [M] из mtproto_menu
# ══════════════════════════════════════════════════════════════════════════════
def pq_check_menu() -> None:
    """[M] PQ/SNI-чекер: маркер X25519MLKEM768. Рамки — box_renderer."""
    from chimera.modules.box_renderer import (
        _box_top, _box_sep, _box_bottom, _box_row, _box_item, _box_back,
        _box_kv, _box_info, _box_warn,
        GREEN as _GREEN, YELLOW as _YELLOW, CYAN as _CYAN, DIM as _DIM,
        BOLD as _BOLD, NC as _NC,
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
        bin_path, has_pq = get_openssl()
        cur_domains = current_faketls_domains()
        try:
            _ver = subprocess.run([bin_path, "version"], capture_output=True,
                                  text=True, timeout=5).stdout.strip()
        except Exception:
            _ver = "не запустился"

        _box_top("PQ / SNI-ЧЕКЕР  •  МАРКЕР X25519MLKEM768 (порт MEKO)")
        _box_row()
        if has_pq:
            _box_kv("OpenSSL:", f"{_GREEN}{bin_path}{_NC}")
            _box_kv("Версия:", _ver)
            _box_kv("PQ-группа:", f"{_GREEN}поддерживается{_NC}")
        else:
            _box_kv("OpenSSL:", f"{_YELLOW}{bin_path}{_NC}")
            _box_kv("Версия:", _ver)
            _box_kv("PQ-группа:", f"{_YELLOW}нет — вердикт по Temp Key обычного TLS{_NC}")
            _box_row()
            _box_warn("PQ-проба недостоверна без OpenSSL >= 3.5 "
                      f"(путь: {_OPENSSL_ENV}=/path/to/openssl).")
        _box_row()
        if cur_domains:
            _box_kv("FakeTLS-домены:", ", ".join(cur_domains[:6]) +
                    (f" +{len(cur_domains) - 6}" if len(cur_domains) > 6 else ""))
        else:
            _box_kv("FakeTLS-домены:", f"{_DIM}не найдены в telemt.toml{_NC}")
        _box_row()
        _box_info("🔴 маркер (X25519 без PQ) → ТСПУ блокирует iOS-клиентов;")
        _box_info("🟢 домен отвечает MLKEM768 → маркера нет, домен безопасен.")
        _box_row()
        _box_sep()
        _box_item("1", "🎯  Проверить текущие FakeTLS-домены (tls_domain + tls_domains)")
        _box_item("2", "🌐  Проверить домен / список / IP:port / ссылку tg://")
        _box_item("3", "📄  Детальный отчёт с сертификатами по домену")
        _box_item("0", "← Назад в меню Telemt")
        _box_bottom()
        print()
        try:
            ch = proto_ask(f"{_CYAN}Выбор: {_NC}", c=True).strip().lower()
        except _Cancelled:
            return
        if ch == "0":
            return
        if ch == "1":
            if not cur_domains:
                print(f"\n{_YELLOW}⚠  FakeTLS-домены в telemt.toml не найдены — "
                      f"проверьте вручную (пункт 2).{_NC}")
                _pause()
                continue
            run_batch(cur_domains, show_table=len(cur_domains) > 1, show_details=True)
            _pause()
        elif ch == "2":
            raw = proto_ask(
                f"{_CYAN}Домен(ы) / IP:port / tg://ссылка (пробел или запятая): {_NC}",
                c=True).strip()
            if not raw:
                continue
            targets = split_inputs([raw])
            if not targets:
                print(f"\n{_YELLOW}⚠  Не удалось разобрать ввод.{_NC}")
                _pause()
                continue
            try:
                run_batch(targets, show_table=len(targets) > 1, show_details=True)
            except KeyboardInterrupt:
                print(f"\n{_YELLOW}Прервано.{_NC}")
            _pause()
        elif ch == "3":
            raw = proto_ask(f"{_CYAN}Домен или IP:port для детального отчёта: {_NC}",
                            c=True).strip()
            if not raw:
                continue
            targets = split_inputs([raw])
            if not targets:
                print(f"\n{_YELLOW}⚠  Не удалось разобрать ввод.{_NC}")
                _pause()
                continue
            try:
                res = check_domain(targets[0], want_cert=True)
                for ln in render_domain(targets[0], res, verbose=2):
                    print(ln)
            except KeyboardInterrupt:
                print(f"\n{_YELLOW}Прервано.{_NC}")
            _pause()
