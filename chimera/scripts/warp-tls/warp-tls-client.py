#!/usr/bin/env python3
"""TLS bridge client: локальный UDP-сокет -> фреймованный TLS -> bridge
server (warp-tls-server.py) -> WARP-апстрим.

Поднимает wg-warp на машинах без прямого UDP до WARP: WireGuard-интерфейс
пишет датаграммы в 127.0.0.1:<LOCAL_UDP_PORT>, клиент несёт их через TLS
на мост, мост — до WARP-апстрима.

Конфиг: /etc/warp-tls/bridge-client.conf, секция [client] (KEY = VALUE):

    SERVER_HOST     = <host моста>
    SERVER_PORT     = 9443
    TOKEN           = <общий секрет>
    LOCAL_UDP_HOST  = 127.0.0.1
    LOCAL_UDP_PORT  = 9301
    CONNECT_TIMEOUT = 15    # сек: TCP+TLS connect и токен
    READ_TIMEOUT    = 60    # сек: штиль от моста -> реконнект
                            # (dead-path детект: тихо умерший путь
                            # восстанавливается сам, ~READ_TIMEOUT)
    RETRY_DELAY     = 2     # сек между попытками connect

Hardening (12.2026):
  * старый TLS-сокет явно закрывается ПЕРЕД реконнектом (прежде
    полагались на GC — на стороне моста это выглядело как обрыв
    без FIN в момент, удобный утечкам);
  * таймауты вынесены в конфиг (READ_TIMEOUT — единственный
    liveness-механизм туннеля, тюнится без правки кода);
  * TCP_NODELAY на TLS-сокете (мелкие WG-датаграммы без Нагла);
  * все реконнекты логируются с таймстампом (journald).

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

CONF_PATH = "/etc/warp-tls/bridge-client.conf"

DEFAULTS = {
    "SERVER_PORT": "9443",
    "LOCAL_UDP_HOST": "127.0.0.1",
    "LOCAL_UDP_PORT": "9301",
    "CONNECT_TIMEOUT": "15",
    "READ_TIMEOUT": "60",
    "RETRY_DELAY": "2",
}


def _log(msg: str) -> None:
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}", flush=True)


def _load_conf() -> dict:
    cp = configparser.ConfigParser()
    if not cp.read(CONF_PATH):
        sys.exit(f"client: config not found: {CONF_PATH}")
    sec = cp["client"] if cp.has_section("client") else cp.defaults()
    conf = dict(DEFAULTS)
    for key in DEFAULTS:
        if key in sec:
            conf[key] = sec[key].strip()
    for req in ("SERVER_HOST", "TOKEN"):
        val = (sec[req] or "").strip() if req in sec else ""
        if not val:
            sys.exit(f"client: {req} required in {CONF_PATH} [client]")
        conf[req] = val
    for key in ("SERVER_PORT", "LOCAL_UDP_PORT"):
        conf[key] = int(conf[key])
    for key in ("CONNECT_TIMEOUT", "READ_TIMEOUT", "RETRY_DELAY"):
        conf[key] = float(conf[key])
    conf["TOKEN"] = conf["TOKEN"].encode("utf-8")
    return conf


# Lazy-конфиг: модуль должен ИМПОРТИРОВАТЬСЯ без /etc/warp-tls/*.conf
# (full_test.py секция 2 импортирует все .py; sys.exit при отсутствии
# конфига легитимен только при РЕАЛЬНОМ запуске скрипта). Заполняется
# первой строкой main().
CFG: dict = {}

# ── Фрейминг (зеркален серверу) ──────────────────────────────────────────────
def recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.read(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return buf


def recv_frame(sock) -> bytes:
    ln = struct.unpack("!H", recv_exact(sock, 2))[0]
    if ln == 0:
        return b""
    return recv_exact(sock, ln)


def send_frame(sock, data: bytes) -> None:
    sock.write(struct.pack("!H", len(data)) + data)


def connect_server():
    """Реконнект-цикл до успешного connect+TLS+token. Возвращает живой
    TLS-сокет. Старый сокет обязан быть закрыт ВЫЗЫВАЮЩИМ (см. main)."""
    while True:
        raw = None
        try:
            raw = socket.create_connection(
                (CFG["SERVER_HOST"], CFG["SERVER_PORT"]),
                timeout=CFG["CONNECT_TIMEOUT"])
            raw.settimeout(CFG["CONNECT_TIMEOUT"])
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(raw, server_hostname="warpbridge")
            try:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            s.settimeout(CFG["READ_TIMEOUT"])
            send_frame(s, CFG["TOKEN"])
            _log("connected to bridge")
            return s
        except Exception as exc:
            _log(f"connect retry: {exc}")
            if raw is not None:
                try:
                    raw.close()
                except Exception:
                    pass
            time.sleep(CFG["RETRY_DELAY"])


lock = threading.Lock()


def main() -> None:
    CFG.update(_load_conf())
    state = {"tls": connect_server()}
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((CFG["LOCAL_UDP_HOST"], CFG["LOCAL_UDP_PORT"]))
    _log(f"client udp {CFG['LOCAL_UDP_HOST']}:{CFG['LOCAL_UDP_PORT']} "
         f"-> tls {CFG['SERVER_HOST']}:{CFG['SERVER_PORT']}")

    def tls_to_udp():
        while True:
            tls = state["tls"]
            try:
                data = recv_frame(tls)
                peer = state.get("peer")
                if peer and data:
                    udp.sendto(data, peer)
            except Exception as exc:
                _log(f"tls->udp reconnect: {exc}")
                try:                      # старый сокет — явно в close,
                    tls.close()           # не ждём GC
                except Exception:
                    pass
                state["tls"] = connect_server()

    threading.Thread(target=tls_to_udp, daemon=True).start()

    while True:
        data, addr = udp.recvfrom(65535)
        state["peer"] = addr
        sent = False
        for _ in range(2):
            try:
                with lock:
                    send_frame(state["tls"], data)
                sent = True
                break
            except Exception as exc:
                _log(f"udp->tls reconnect: {exc}")
                old = state["tls"]
                try:
                    old.close()
                except Exception:
                    pass
                state["tls"] = connect_server()
        if not sent:
            _log("dropped datagram")


if __name__ == "__main__":
    main()
