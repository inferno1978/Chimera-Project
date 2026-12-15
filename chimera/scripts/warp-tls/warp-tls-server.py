#!/usr/bin/env python3
"""TLS bridge server: перенос WireGuard/WARP UDP-датаграмм от удалённого
b4/WARP-клиента к Cloudflare WARP-апстриму через фреймованный TLS-стрим.

Конфиг: /etc/warp-tls/bridge.conf, секция [bridge] (KEY = VALUE):

    LISTEN_HOST       = 0.0.0.0
    LISTEN_PORT       = 9443
    UPSTREAM_HOST     = <WARP endpoint (v6 или v4)>
    UPSTREAM_PORT     = 2408
    TOKEN             = <общий секрет>
    CERT              = /etc/ssl/warpbridge.crt
    KEY               = /etc/ssl/warpbridge.key
    HANDSHAKE_TIMEOUT = 15     # сек: TLS-хендшейк И токен-аутентификация
    IDLE_TIMEOUT      = 300    # сек: полный штиль в обе стороны -> close
    MAX_SESSIONS      = 4      # одновременно аутентифицированных сессий
    BACKLOG           = 256    # listen(2)

Hardening (инцидент 12.2026: мост умирал от одного сканера):
  * TLS-хендшейк вынесен ИЗ accept-цикла В поток соединения — зависший
    клиент блокирует только себя, accept-очередь не переполняется
    (маркер инцидента: рост TcpExtListenOverflows);
  * listen(BACKLOG) вместо listen(2);
  * полный cleanup сессии в try/finally: TLS-сокет, udp-сокет и
    pump-поток умирают вместе (закрытие udp будит pump из recvfrom);
    прежде каждая реконнект-волна клиента оставляла ~2-3 fd (4506
    утёкших fd за неделю);
  * лимит одновременных сессий: сканер не может плодить потоки;
  * udp.send под try (ConnectionRefusedError от ICMP unreachable не
    рвёт сессию);
  * таймаут на штиль (IDLE_TIMEOUT) закрывает брошенные сессии.

Без внешних зависимостей: только stdlib.
"""
from __future__ import annotations

import configparser
import socket
import ssl
import struct
import sys
import threading
import time

CONF_PATH = "/etc/warp-tls/bridge.conf"

DEFAULTS = {
    "LISTEN_HOST": "0.0.0.0",
    "LISTEN_PORT": "9443",
    "UPSTREAM_PORT": "2408",
    "CERT": "/etc/ssl/warpbridge.crt",
    "KEY": "/etc/ssl/warpbridge.key",
    "HANDSHAKE_TIMEOUT": "15",
    "IDLE_TIMEOUT": "300",
    "MAX_SESSIONS": "4",
    "BACKLOG": "256",
}


def _log(msg: str) -> None:
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}", flush=True)


def _load_conf() -> dict:
    cp = configparser.ConfigParser()
    if not cp.read(CONF_PATH):
        sys.exit(f"bridge: config not found: {CONF_PATH}")
    sec = cp["bridge"] if cp.has_section("bridge") else cp.defaults()
    conf = dict(DEFAULTS)
    for key in DEFAULTS:
        if key in sec:
            conf[key] = sec[key].strip()
    for req in ("UPSTREAM_HOST", "TOKEN"):
        val = (sec[req] or "").strip() if req in sec else ""
        if not val:
            sys.exit(f"bridge: {req} required in {CONF_PATH} [bridge]")
        conf[req] = val
    conf["LISTEN_PORT"] = int(conf["LISTEN_PORT"])
    conf["UPSTREAM_PORT"] = int(conf["UPSTREAM_PORT"])
    conf["HANDSHAKE_TIMEOUT"] = float(conf["HANDSHAKE_TIMEOUT"])
    conf["IDLE_TIMEOUT"] = float(conf["IDLE_TIMEOUT"])
    conf["MAX_SESSIONS"] = int(conf["MAX_SESSIONS"])
    conf["BACKLOG"] = int(conf["BACKLOG"])
    conf["TOKEN"] = conf["TOKEN"].encode("utf-8")
    conf["UPSTREAM"] = (conf.pop("UPSTREAM_HOST"), conf["UPSTREAM_PORT"])
    return conf


# Lazy-конфиг: модуль должен ИМПОРТИРОВАТЬСЯ без /etc/warp-tls/*.conf
# (full_test.py секция 2 импортирует все .py; sys.exit при отсутствии
# конфига легитимен только при РЕАЛЬНОМ запуске скрипта). Заполняется
# первой строкой main().
CFG: dict = {}

# ── Счётчик сессий (анти-сканер) ─────────────────────────────────────────────
_sess_lock = threading.Lock()
_sessions = 0


# ── Фрейминг: 2 байта big-endian длины + payload ─────────────────────────────
def recv_exact(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.read(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return buf


def recv_frame(conn) -> bytes:
    ln = struct.unpack("!H", recv_exact(conn, 2))[0]
    if ln == 0:
        return b""
    return recv_exact(conn, ln)


def send_frame(conn, data: bytes) -> None:
    conn.write(struct.pack("!H", len(data)) + data)


# ── Направление udp -> клиент (pump) ────────────────────────────────────────
def _pump(udp, conn) -> None:
    """WARP-эгресс -> TLS-клиент. Живёт, пока жив udp-сокет: закрытие
    udp (cleanup сессии) будит recvfrom и поток завершается — утечек
    потоков нет."""
    try:
        while True:
            data, _ = udp.recvfrom(65535)
            if data:
                send_frame(conn, data)
    except Exception:
        return


# ── Сессия (после успешного TLS-хендшейка) ──────────────────────────────────
def handle(conn, addr) -> None:
    global _sessions
    # 1) токен-аутентификация с таймаутом
    try:
        conn.settimeout(CFG["HANDSHAKE_TIMEOUT"])
        if recv_frame(conn) != CFG["TOKEN"]:
            _log(f"{addr[0]}: bad token")
            return
    except Exception as exc:
        _log(f"{addr[0]}: auth {type(exc).__name__}")
        return
    # 2) лимит сессий (сканер не плодит потоки)
    with _sess_lock:
        if _sessions >= CFG["MAX_SESSIONS"]:
            _log(f"{addr[0]}: session limit ({CFG['MAX_SESSIONS']})")
            return
        _sessions += 1
    udp = None
    try:
        _log(f"{addr[0]}: session up ({_sessions}/{CFG['MAX_SESSIONS']})")
        conn.settimeout(CFG["IDLE_TIMEOUT"])
        family = socket.AF_INET6 if ":" in CFG["UPSTREAM"][0] else socket.AF_INET
        udp = socket.socket(family, socket.SOCK_DGRAM)
        udp.connect(CFG["UPSTREAM"])
        threading.Thread(target=_pump, args=(udp, conn), daemon=True).start()
        # 3) клиент -> WARP
        while True:
            data = recv_frame(conn)
            if not data:
                continue
            try:
                udp.send(data)
            except OSError:
                # ICMP port unreachable и прочее — датаграмма потеряна,
                # сессию не рвём (WG переживает потерю)
                continue
    except Exception as exc:
        _log(f"{addr[0]}: {type(exc).__name__}: {exc}")
    finally:
        # полный cleanup: закрытие udp будит pump; conn закрывает
        # вызывающий (_handshake), но подстрахуемся и здесь
        if udp is not None:
            try:
                udp.close()
            except Exception:
                pass
        with _sess_lock:
            _sessions -= 1
        _log(f"{addr[0]}: session down")


# ── Хендшейк соединения (в ПОТОКЕ, не в accept-цикле!) ──────────────────────
def _handshake(ctx, raw, addr) -> None:
    try:
        # таймаут ДО wrap_socket: зависший сканер не блокирует поток
        # дольше HANDSHAKE_TIMEOUT, accept-цикл не участвует вовсе
        raw.settimeout(CFG["HANDSHAKE_TIMEOUT"])
        conn = ctx.wrap_socket(raw, server_side=True)
    except Exception:
        try:
            raw.close()
        except Exception:
            pass
        return
    try:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        handle(conn, addr)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main() -> None:
    CFG.update(_load_conf())
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CFG["CERT"], CFG["KEY"])
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((CFG["LISTEN_HOST"], CFG["LISTEN_PORT"]))
    # backlog: SYN-шторм от сканеров не рождает тихих дропов ядром
    srv.listen(CFG["BACKLOG"])
    _log(f"bridge-server listening on {CFG['LISTEN_HOST']}:{CFG['LISTEN_PORT']} "
         f"(backlog={CFG['BACKLOG']}, max_sessions={CFG['MAX_SESSIONS']})")
    while True:
        raw, addr = srv.accept()
        # хендшейк — В ПОТОКЕ СОЕДИНЕНИЯ: accept-цикл никогда не блокируется
        threading.Thread(target=_handshake, args=(ctx, raw, addr),
                         daemon=True).start()


if __name__ == "__main__":
    main()
