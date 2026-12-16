#!/usr/bin/env python3
"""
tests/test_warp_endpoint_health.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты движка слоёных вердиктов здоровья WARP-эндпоинтов
(chimera/modules/warp_endpoint_health.py): L0-L4, wg-probe (таблица 304 /
приоритет 139), развилка «ничего не работает», cron-монитор.

Покрывает (35 тестов):
  1. _err_tail (4): свёртка многострочности в одну строку, хвост-обрезка с
     '…', пустая строка, None.
  2. Вердикты по слоям (8): unverified/dead/torn_down/working — все ветки
     _decide_verdict, включая порог потерь и границу порога.
  3. Жизненный цикл wg-probe (5): ПОРЯДОК команд сетапа (link add → wg set →
     addr → mtu → up → host-маршрут → /32 → таблица 304 → правило 139) и
     teardown (правила → маршруты в обратном порядке → link del → чистка
     таблицы → ключ-файл); teardown при ИСКЛЮЧЕНИИ внутри with; сбой сетапа
     (link add rc=1) без утечек; ретрай с пересозданием пира; t0-гард от
     ложного alive.
  4. Математика слоя данных (4): парсер ping (потери/RTT), 100% потерь,
     мусорный вывод, агрегация _l3_status (trace жив при 100% ICMP-потерь →
     потери недостоверны; torn; unverified).
  5. Развилка диагностики (5): все 5 веток classify_failure
     (prod_alive / endpoint_dead / keys_dead / wg_udp_blocked / network_down).
  6. Тест-драйв (3): рабочий кандидат (прод НЕ трогается — ни wg-warp, ни
     systemctl — и запись в отчёте), мёртвый кандидат (dead + журнал probe),
     честный unverified без ключей.
  7. CLI (3): разбор аргументов (check/test-drive/--monitor/install-cron/
     scan), коды возврата по вердиктам (0/2/3) и по L0-статусу прода.
  8. Cron + state (3): содержимое /etc/cron.d/warp-endpoint-health
     (обязательная строка) + идемпотентность установки; roundtrip
     state-файла (настройки/отчёт/журнал/монитор); кап журнала 100 +
     дедуп отчёта по endpoint + keep_endpoints.

НИКАКОЙ реальной сети и root: _run/_command_exists/_warp_fields/
_tcp_connect_rtt патчатся; STATE_FILE/CRON_FILE перенаправляются во tmp.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import warp_endpoint_health as weh

FIELDS = {
    "address": ["172.16.0.2/32"],
    "private_key": "PRIVKEY",
    "public_key": "PUBKEY",
    "endpoint": "162.159.192.1:2408",
    "keepalive": "25",
    "mtu": "1280",
    "dns": "1.1.1.1",
}

# Быстрые настройки: крошечные окна handshake без сна в тестах.
FAST = {
    "ports": [2408],
    "tcp_timeout_sec": 0.2,
    "handshake_window_sec": 0.3,
    "handshake_poll_sec": 0.02,
    "handshake_retries": 1,
    "handshake_retry_pause_sec": 0.0,
    "icmp_count": 5,
    "icmp_timeout_sec": 1,
    "trace_enabled": True,
    "trace_timeout_sec": 2,
    "trace_retries": 1,
    "trace_retry_pause_sec": 0.0,
    "speed_enabled": False,
    "speed_bytes": 1000,
    "speed_timeout_sec": 2,
    "tg_enabled": False,
    "loss_ok_pct": 25.0,
    "rtt_warn_ms": 350.0,
    "weights": {"handshake": 40, "data": 40, "tcp": 15, "speed": 5},
    "best_by": "score",
    "colo_blacklist": [],
    "country_whitelist": [],
    "keep_endpoints": 200,
    "keep_days": 30,
    "monitor_interval_min": 5,
    "monitor_auto_switch": True,
    "monitor_switch_cooldown_min": 30,
}

PING_OK = (
    "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n"
    "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=11.2 ms\n"
    "\n"
    "--- 1.1.1.1 ping statistics ---\n"
    "5 packets transmitted, 4 received, 20% packet loss, time 4004ms\n"
    "rtt min/avg/max/mdev = 10.123/12.456/15.789/2.111 ms\n"
)
PING_ZERO_LOSS = (
    "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n"
    "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.1 ms\n"
    "\n"
    "--- 1.1.1.1 ping statistics ---\n"
    "5 packets transmitted, 5 received, 0% packet loss, time 4004ms\n"
    "rtt min/avg/max/mdev = 11.100/12.000/13.300/1.100 ms\n"
)
PING_ALL_LOST = (
    "PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.\n"
    "\n--- 1.1.1.1 ping statistics ---\n"
    "5 packets transmitted, 0 received, 100% packet loss, time 4005ms\n"
)
TRACE_OK = ("fl=0000000000000000\nh=1.1.1.1\nip=1.2.3.4\n"
            "ts=...\nvisit_scheme=https\nuag=...\ncolo=DME\n"
            "sliver=none\nhttp=http/2\nloc=RU\ntls=TLSv1.3\nwarp=on\n")


def _cp(args, rc=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args, rc, stdout=stdout, stderr=stderr)


class FakeRun:
    """Мок weh._run: пишет команды в self.calls, ответы — по префиксу."""

    def __init__(self, hs_ts=None, link_add_rc=0, ping_out=PING_OK,
                 ping_rc=0, trace_body=TRACE_OK, route_get="",
                 default_route="", prev_1111="", speed_out="12500000",
                 systemctl="active"):
        self.hs_ts = int(time.time()) + 5 if hs_ts is None else hs_ts
        self.link_add_rc = link_add_rc
        self.ping_out = ping_out
        self.ping_rc = ping_rc
        self.trace_body = trace_body
        self.route_get = route_get or "1.2.3.4 via 192.0.2.1 dev eth0 src 10.0.0.5"
        self.default_route = default_route or "default via 192.0.2.1 dev eth0"
        self.prev_1111 = prev_1111
        self.speed_out = speed_out
        self.systemctl = systemctl
        self.calls: list[list[str]] = []

    def __call__(self, cmd, capture=False, check=False, quiet=False,
                 timeout=None, cwd=None, env=None):
        self.calls.append(list(cmd))
        j = " ".join(cmd)
        if j.startswith("ip link add"):
            return _cp(cmd, self.link_add_rc,
                       stderr="RTNETLINK: Operation not permitted\nвторой   рядок\n")
        if j.startswith("ip -4 addr show"):
            return _cp(cmd, 0, stdout="")
        if j.startswith("ip route get"):
            return _cp(cmd, 0, stdout=self.route_get)
        if j.startswith("ip route show default"):
            return _cp(cmd, 0, stdout=self.default_route)
        if j.startswith("ip route show 1.1.1.1/32"):
            return _cp(cmd, 0, stdout=self.prev_1111)
        if j.startswith(f"wg show {weh.PROBE_IFACE} latest-handshakes"):
            return _cp(cmd, 0, stdout=f"PUBKEY\t{self.hs_ts}")
        if j.startswith("wg show"):
            return _cp(cmd, 0, stdout="")
        if j.startswith("ping"):
            return _cp(cmd, self.ping_rc, stdout=self.ping_out)
        if j.startswith("curl") and "cdn-cgi/trace" in j:
            if self.trace_body:
                return _cp(cmd, 0, stdout=self.trace_body)
            return _cp(cmd, 7, stderr="curl: (7) Couldn't connect\nsecond line")
        if j.startswith("curl"):
            return _cp(cmd, 0, stdout=self.speed_out)
        if j.startswith("systemctl"):
            return _cp(cmd, 0, stdout=self.systemctl)
        return _cp(cmd, 0)

    def flat(self) -> list[str]:
        return [" ".join(c) for c in self.calls]

    def idx(self, prefix: str) -> int:
        for i, c in enumerate(self.flat()):
            if c.startswith(prefix):
                return i
        raise AssertionError(f"команда не найдена: {prefix!r}\n"
                             f"было: {self.flat()}")


class TmpStateMixin:
    """Перенаправление STATE_FILE во tmp для тестов, задевающих персистентность."""

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp(prefix="weh-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        p = patch.object(weh, "STATE_FILE", Path(self.tmp) / "state.json")
        p.start()
        self.addCleanup(p.stop)


# ═══════════════════════════════════════════════════════════════════════════
#  1. _err_tail (4)
# ═══════════════════════════════════════════════════════════════════════════
class TestErrTail(unittest.TestCase):

    def test_collapse_multiline_to_single_line(self):
        self.assertEqual(
            weh._err_tail("line1\n  line2  with   spaces \nline3\n"),
            "line1 | line2 with spaces | line3")
        # табы и пустые строки тоже схлопываются
        self.assertEqual(weh._err_tail("a\tb\n\n   \nc"), "a b | c")

    def test_tail_truncation_with_ellipsis(self):
        out = weh._err_tail("x" * 300, limit=50)
        self.assertEqual(out, "…" + "x" * 50)
        self.assertTrue(out.startswith("…"))
        # хвост, а не голова: обрезается начало
        self.assertEqual(weh._err_tail("HEAD" + "y" * 100, limit=10),
                         "…" + "y" * 10)

    def test_empty_string(self):
        self.assertEqual(weh._err_tail(""), "")
        self.assertEqual(weh._err_tail("   \n  \n\t"), "")

    def test_none(self):
        self.assertEqual(weh._err_tail(None), "")


# ═══════════════════════════════════════════════════════════════════════════
#  2. Вердикты по слоям (8)
# ═══════════════════════════════════════════════════════════════════════════
class TestVerdictDecisions(unittest.TestCase):
    """_decide_verdict — чистое дерево над L2 (handshake) и L3 (данные)."""

    L2_OK = {"status": "ok", "handshake_ok": True, "attempts": 1}
    L2_DEAD = {"status": "no_handshake", "handshake_ok": False}
    L2_UNVER = {"status": "unverified", "reason": "нет ключей"}

    def test_l2_unverified(self):
        self.assertIs(weh._decide_verdict(self.L2_UNVER, None),
                      weh.Verdict.UNVERIFIED)

    def test_l2_no_handshake_dead(self):
        self.assertIs(weh._decide_verdict(self.L2_DEAD, {"status": "skipped"}),
                      weh.Verdict.DEAD)

    def test_l2_ok_l3_unverified(self):
        self.assertIs(weh._decide_verdict(
            self.L2_OK, {"status": "unverified", "loss_pct": None}),
            weh.Verdict.UNVERIFIED)

    def test_l2_ok_l3_torn(self):
        self.assertIs(weh._decide_verdict(
            self.L2_OK, {"status": "torn", "loss_pct": 100.0}),
            weh.Verdict.TORN_DOWN)

    def test_l2_ok_l3_ok_zero_loss_working(self):
        self.assertIs(weh._decide_verdict(
            self.L2_OK, {"status": "ok", "loss_pct": 0.0}),
            weh.Verdict.WORKING)

    def test_l2_ok_l3_loss_above_threshold_torn(self):
        self.assertIs(weh._decide_verdict(
            self.L2_OK, {"status": "ok", "loss_pct": 60.0}),
            weh.Verdict.TORN_DOWN)

    def test_l2_ok_l3_loss_none_trace_only_working(self):
        # ICMP-потери недостоверны (100% при живом HTTPS), loss=None → working
        self.assertIs(weh._decide_verdict(
            self.L2_OK, {"status": "ok", "loss_pct": None, "trace_ok": True}),
            weh.Verdict.WORKING)

    def test_loss_threshold_boundary(self):
        # ровно порог (25%) — ещё working; чуть выше — уже torn_down
        self.assertIs(weh._decide_verdict(
            self.L2_OK, {"status": "ok", "loss_pct": 25.0}, loss_ok_pct=25.0),
            weh.Verdict.WORKING)
        self.assertIs(weh._decide_verdict(
            self.L2_OK, {"status": "ok", "loss_pct": 25.1}, loss_ok_pct=25.0),
            weh.Verdict.TORN_DOWN)


# ═══════════════════════════════════════════════════════════════════════════
#  3. Жизненный цикл wg-probe: порядок команд + гарантированный cleanup (5)
# ═══════════════════════════════════════════════════════════════════════════
class TestWGProbeSession(TmpStateMixin, unittest.TestCase):

    def _patched(self, fake):
        cm = [patch.object(weh, "_run", fake),
              patch.object(weh, "_command_exists", lambda cmd: True)]
        for c in cm:
            c.start()
            self.addCleanup(c.stop)
        return fake

    def test_setup_and_teardown_order(self):
        """Порядок сетапа (link→wg set→addr→mtu→up→host-маршрут→/32→таблица
        304→правило 139) и teardown (правила→маршруты обратно→restore→link
        del→чистка 304→ключ-файл)."""
        fake = self._patched(FakeRun(
            route_get="1.2.3.4 dev wg-warp",           # FULL: кандидат в проде
            default_route="default via 192.0.2.1 dev eth0",
            prev_1111="1.1.1.1 dev wg-warp scope link"))
        with weh.WGProbeSession("1.2.3.4:2408", FIELDS, FAST) as s:
            self.assertTrue(s.setup_ok)
            self.assertEqual(s.src_v4, "172.16.0.2")
        # сетап — строгий порядок
        self.assertLess(fake.idx("ip link add wg-probe type wireguard"),
                        fake.idx("wg set wg-probe listen-port 0"))
        self.assertLess(fake.idx("wg set wg-probe listen-port 0"),
                        fake.idx("ip addr add 172.16.0.2/32 dev wg-probe"))
        self.assertLess(fake.idx("ip addr add 172.16.0.2/32 dev wg-probe"),
                        fake.idx("ip link set wg-probe mtu 1280"))
        self.assertLess(fake.idx("ip link set wg-probe mtu 1280"),
                        fake.idx("ip link set wg-probe up"))
        self.assertLess(fake.idx("ip link set wg-probe up"),
                        fake.idx("ip route add 1.2.3.4/32 via 192.0.2.1 dev eth0"))
        self.assertLess(fake.idx("ip route add 1.2.3.4/32 via 192.0.2.1 dev eth0"),
                        fake.idx("ip route replace 1.1.1.1/32 dev wg-probe"))
        self.assertLess(fake.idx("ip route replace 1.1.1.1/32 dev wg-probe"),
                        fake.idx("ip route replace default dev wg-probe table 304"))
        self.assertLess(fake.idx("ip route replace default dev wg-probe table 304"),
                        fake.idx("ip rule add from 172.16.0.2 lookup 304 priority 139"))
        # teardown — тоже строгий порядок, ПОСЛЕ всей настройки
        i_rule_add = fake.idx("ip rule add from 172.16.0.2 lookup 304 priority 139")
        self.assertLess(i_rule_add,
                        fake.idx("ip rule del from 172.16.0.2 lookup 304 priority 139"))
        self.assertLess(
            fake.idx("ip rule del from 172.16.0.2 lookup 304 priority 139"),
            fake.idx("ip route del 1.1.1.1/32 dev wg-probe"))
        self.assertLess(fake.idx("ip route del 1.1.1.1/32 dev wg-probe"),
                        fake.idx("ip route del 1.2.3.4/32"))
        self.assertLess(fake.idx("ip route del 1.2.3.4/32"),
                        fake.idx("ip route add 1.1.1.1 dev wg-warp scope link"))
        self.assertLess(fake.idx("ip route add 1.1.1.1 dev wg-warp scope link"),
                        fake.idx("ip link del wg-probe"))
        self.assertLess(fake.idx("ip link del wg-probe"),
                        fake.idx("ip route del default dev wg-probe table 304"))
        # ключ-файл удалён
        self.assertFalse(os.path.exists(s.keyfile))

    def test_teardown_on_exception_inside_with(self):
        """Исключение в теле with не оставляет wg-probe: teardown в __exit__."""
        fake = self._patched(FakeRun())
        s = None
        with self.assertRaises(RuntimeError):
            with weh.WGProbeSession("1.2.3.4:2408", FIELDS, FAST) as s:
                self.assertTrue(s.setup_ok)
                raise RuntimeError("boom")
        flat = fake.flat()
        self.assertIn("ip rule del from 172.16.0.2 lookup 304 priority 139", flat)
        self.assertIn("ip route del 1.1.1.1/32 dev wg-probe", flat)
        self.assertIn("ip link del wg-probe", flat)
        self.assertIn("ip route del default dev wg-probe table 304", flat)
        self.assertFalse(os.path.exists(s.keyfile))

    def test_setup_failure_no_leak(self):
        """ip link add rc=1 → честный unverified, ни wg set, ни правил;
        ключ-файл зачищен."""
        fake = self._patched(FakeRun(link_add_rc=1))
        with weh.WGProbeSession("1.2.3.4:2408", FIELDS, FAST) as s:
            self.assertFalse(s.setup_ok)
            self.assertIn("ip link add", s.setup_error)
        flat = fake.flat()
        self.assertFalse(any(c.startswith("wg set") for c in flat),
                         f"wg set не должен вызываться: {flat}")
        self.assertFalse(any(c.startswith("ip rule add") for c in flat))
        self.assertFalse(any(c.startswith("ip addr add") for c in flat))
        self.assertFalse(os.path.exists(s.keyfile))

    def test_handshake_retry_recreates_peer(self):
        """Нет handshake → ретрай с ПЕРЕСОЗДАНИЕМ пира (remove + re-add)."""
        fake = self._patched(FakeRun(hs_ts=0))
        with weh.WGProbeSession("1.2.3.4:2408", FIELDS, FAST) as s:
            self.assertTrue(s.setup_ok)
            res = s.ensure_handshake()
            self.assertEqual(res["status"], "no_handshake")
            self.assertFalse(s.handshake_ok)
            self.assertEqual(s.peer_recreations, 1)  # retries=1 → 1 ретрай
            self.assertEqual(res["attempts"], 2)
        flat = fake.flat()
        self.assertEqual(flat.count("wg set wg-probe peer PUBKEY remove"), 1)
        # allowed-ips 0.0.0.0/0,::/0 — v4 и v6 (багрепорт 16.12.2026:
        # v6-кандидаты в конвейере пробы)
        self.assertIn("wg set wg-probe peer PUBKEY endpoint 1.2.3.4:2408 "
                      "allowed-ips 0.0.0.0/0,::/0 persistent-keepalive 1", flat)

    def test_t0_guard_rejects_stale_handshake(self):
        """t0-гард: старый latest-handshake (>0, но раньше установки пира)
        НЕ считается alive; свежий — считается."""
        fast0 = dict(FAST, handshake_retries=0)
        fake = self._patched(FakeRun(hs_ts=12345))  # древний ts
        with weh.WGProbeSession("1.2.3.4:2408", FIELDS, fast0) as s:
            res = s.ensure_handshake()
            self.assertEqual(res["status"], "no_handshake")
            self.assertFalse(s.handshake_ok)  # ts>0, но старее t0 — не alive
        fake2 = self._patched(FakeRun(hs_ts=int(time.time()) + 5))
        with weh.WGProbeSession("1.2.3.4:2408", FIELDS, fast0) as s:
            res = s.ensure_handshake()
            self.assertEqual(res["status"], "ok")
            self.assertTrue(s.handshake_ok)


# ═══════════════════════════════════════════════════════════════════════════
#  4. Математика слоя данных: потери/RTT (4)
# ═══════════════════════════════════════════════════════════════════════════
class TestDataLayer(unittest.TestCase):

    def test_parse_ping_normal(self):
        loss, rtt = weh._parse_ping_output(PING_OK)
        self.assertEqual(loss, 20.0)
        self.assertEqual(rtt, 12.456)

    def test_parse_ping_full_loss(self):
        loss, rtt = weh._parse_ping_output(PING_ALL_LOST)
        self.assertEqual(loss, 100.0)
        self.assertIsNone(rtt)  # строки rtt нет

    def test_parse_ping_garbage_and_empty(self):
        self.assertEqual(weh._parse_ping_output(""), (None, None))
        self.assertEqual(weh._parse_ping_output("curl: (7) failed"), (None, None))
        self.assertEqual(weh._parse_ping_output("rtt min/avg/max/mdev = 1/2/3/4 ms"),
                         (None, None))  # нет строки потерь → не измерено

    def test_l3_status_trace_beats_unreliable_icmp(self):
        # trace жив при 100% ICMP-потерь → потери недостоверны, статус ok
        icmp = {"unavailable": False, "loss_pct": 100.0, "rtt_ms": None, "rc": 1}
        trace = {"status": "done", "colo": "DME", "loc": "RU",
                 "warp_on": True, "ok": True}
        l3 = weh._l3_status(icmp, trace)
        self.assertEqual(l3["status"], "ok")
        self.assertIsNone(l3["loss_pct"])
        self.assertTrue(l3["warp_on"])
        # trace мёртв + ICMP 100% → torn (ловля torn_down)
        trace_dead = {"status": "failed", "err": "curl timeout",
                      "colo": None, "loc": None, "warp_on": False, "ok": False}
        l3 = weh._l3_status(icmp, trace_dead)
        self.assertEqual(l3["status"], "torn")
        # инструментов нет вовсе → unverified
        l3 = weh._l3_status({"unavailable": True, "reason": "нет ping"},
                            {"status": "skipped"})
        self.assertEqual(l3["status"], "unverified")


# ═══════════════════════════════════════════════════════════════════════════
#  5. Развилка диагностики «ничего не работает» (5)
# ═══════════════════════════════════════════════════════════════════════════
class TestDiagnosticsFork(unittest.TestCase):

    def test_prod_alive(self):
        r = weh.classify_failure(prod_fresh=True, tcp_any=True,
                                 own_hs_any=True, own_data_any=True, alt_hs=True)
        self.assertIs(r.branch, weh.DiagnosisBranch.PROD_ALIVE)
        self.assertTrue(r.recommendation)
        self.assertTrue(r.evidence["prod_fresh"])

    def test_network_down(self):
        r = weh.classify_failure(prod_fresh=False, tcp_any=False,
                                 own_hs_any=False, own_data_any=False,
                                 alt_hs=False)
        self.assertIs(r.branch, weh.DiagnosisBranch.NETWORK_DOWN)

    def test_endpoint_dead(self):
        # свой ключ хендшейкается, данные идут → текущие эндпоинты плохи,
        # рабочий найден
        r = weh.classify_failure(False, True, True, True, None)
        self.assertIs(r.branch, weh.DiagnosisBranch.ENDPOINT_DEAD)
        # handshake есть (UDP-путь жив — НЕ DPI), данных нигде → torn-эндпоинты
        r2 = weh.classify_failure(False, True, True, False, None)
        self.assertIs(r2.branch, weh.DiagnosisBranch.ENDPOINT_DEAD)
        self.assertIn("НЕ DPI", r2.recommendation)

    def test_keys_dead(self):
        # свой ключ не хендшейкается нигде, альт-аккаунт — да → бан ключей
        r = weh.classify_failure(False, True, False, False, alt_hs=True)
        self.assertIs(r.branch, weh.DiagnosisBranch.KEYS_DEAD)
        self.assertTrue(r.evidence["alt_hs"])

    def test_wg_udp_blocked(self):
        # TCP жив, handshake нигде (ни свой, ни альт) → DPI, рецепт AWG
        r = weh.classify_failure(False, True, False, False, alt_hs=False)
        self.assertIs(r.branch, weh.DiagnosisBranch.WG_UDP_BLOCKED)
        self.assertIn("AmneziaWG", r.recommendation)


# ═══════════════════════════════════════════════════════════════════════════
#  6. Тест-драйв кандидата (3)
# ═══════════════════════════════════════════════════════════════════════════
class TestTestDrive(TmpStateMixin, unittest.TestCase):

    def _patched(self, fake, fields=FIELDS):
        for c in [patch.object(weh, "_run", fake),
                  patch.object(weh, "_command_exists", lambda cmd: True),
                  patch.object(weh, "_warp_fields", lambda: fields),
                  patch.object(weh, "_tcp_connect_rtt",
                               lambda host, port, timeout: 12.3)]:
            c.start()
            self.addCleanup(c.stop)
        return fake

    def test_working_candidate_prod_untouched_and_persisted(self):
        fake = self._patched(FakeRun(hs_ts=int(time.time()) + 5,
                                     ping_out=PING_ZERO_LOSS))
        res = weh.test_drive("1.2.3.4:2408", settings=FAST)
        self.assertIs(res.verdict, weh.Verdict.WORKING)
        self.assertTrue(res.handshake_ok)
        self.assertEqual(res.loss_pct, 0.0)
        self.assertEqual(res.rtt_ms, 12.0)
        self.assertEqual(res.colo, "DME")
        self.assertTrue(res.warp_on)
        self.assertGreater(res.score, 0.0)
        # Прод НЕ тронут: ни одной команды с wg-warp/systemctl
        flat = fake.flat()
        self.assertFalse([c for c in flat if "wg-warp" in c],
                         f"команды не должны трогать прод: {flat}")
        self.assertFalse([c for c in flat if c.startswith("systemctl")],
                         f"systemctl запрещён: {flat}")
        # Отчёт персистентен (дедуп по endpoint, вердикт working)
        state = weh.state_load()
        match = [r for r in state["report"] if r["endpoint"] == "1.2.3.4:2408"]
        self.assertEqual(len(match), 1)
        self.assertEqual(match[0]["verdict"], "working")

    def test_dead_candidate_rejected_with_reason(self):
        fake = self._patched(FakeRun(hs_ts=0, ping_out=PING_ALL_LOST,
                                     ping_rc=1, trace_body=""))
        res = weh.test_drive("1.2.3.4:2408", settings=FAST)
        self.assertIs(res.verdict, weh.Verdict.DEAD)
        self.assertFalse(res.handshake_ok)
        self.assertIn("handshake", res.recommendation)
        state = weh.state_load()
        self.assertTrue(any(r["verdict"] == "dead" for r in state["report"]))
        self.assertTrue(any(j["kind"] == "probe" for j in state["journal"]))

    def test_unverified_without_keys(self):
        """Нет ключей wgcf → честный unverified (не ложный dead)."""
        fake = self._patched(FakeRun(), fields=None)
        res = weh.test_drive("1.2.3.4:2408", settings=FAST)
        self.assertIs(res.verdict, weh.Verdict.UNVERIFIED)
        self.assertIn("ключей", res.reason)
        flat = fake.flat()
        self.assertFalse([c for c in flat if c.startswith("wg set")],
                         f"без ключей сессия не поднимается: {flat}")


# ═══════════════════════════════════════════════════════════════════════════
#  7. CLI: разбор аргументов + коды возврата (3)
# ═══════════════════════════════════════════════════════════════════════════
class TestCLI(TmpStateMixin, unittest.TestCase):

    def test_parser_check_and_test_drive(self):
        p = weh._build_parser()
        a = p.parse_args(["check", "1.2.3.4:2408", "5.6.7.8:500"])
        self.assertEqual(a.cmd, "check")
        self.assertEqual(a.endpoints, ["1.2.3.4:2408", "5.6.7.8:500"])
        self.assertFalse(a.speed)
        a2 = p.parse_args(["test-drive", "9.9.9.9:2408", "--speed", "--tg"])
        self.assertEqual(a2.cmd, "test-drive")
        self.assertEqual(a2.endpoint, "9.9.9.9:2408")
        self.assertTrue(a2.speed)
        self.assertTrue(a2.tg)
        # check без аргументов — только L0 прода
        self.assertEqual(p.parse_args(["check"]).endpoints, [])

    def test_parser_monitor_cron_and_scan(self):
        p = weh._build_parser()
        a = p.parse_args(["--monitor"])
        self.assertTrue(a.monitor)
        self.assertIsNone(a.cmd)  # субкоманды нет → main пойдёт в monitor_once
        self.assertEqual(p.parse_args(["install-cron"]).cmd, "install-cron")
        self.assertEqual(p.parse_args(["status"]).cmd, "status")
        s = p.parse_args(["scan", "--ports", "2408,500", "--top", "3",
                          "--early-stop", "10"])
        self.assertEqual(s.cmd, "scan")
        self.assertEqual(s.ports, "2408,500")
        self.assertEqual(s.top, 3)
        self.assertEqual(s.early_stop, 10)

    def test_exit_codes_by_verdict_and_l0(self):
        for verdict, expected in [(weh.Verdict.WORKING, 0),
                                  (weh.Verdict.TORN_DOWN, 2),
                                  (weh.Verdict.UNVERIFIED, 2),
                                  (weh.Verdict.DEAD, 3)]:
            with self.subTest(verdict=verdict):
                with patch.object(weh, "evaluate_endpoint",
                                  lambda ep, **kw: weh.HealthResult(
                                      endpoint=ep, verdict=verdict)):
                    self.assertEqual(
                        weh.main(["check", "1.2.3.4:2408"]), expected)
        # check без аргументов: код по L0-статусу прода
        for status, expected in [("alive", 0), ("degraded", 2),
                                 ("stopped", 2), ("dead", 3)]:
            with self.subTest(status=status):
                l0 = {"ts": int(time.time()), "status": status,
                      "iface": "wg-warp", "transport": "wg",
                      "service_active": status != "stopped",
                      "iface_present": True, "runtime_endpoint": "1.1.1.1:2408",
                      "config_endpoint": "1.1.1.1:2408",
                      "handshake_age_sec": 10, "handshake_fresh": True,
                      "rx_bytes": 1, "tx_bytes": 1, "colo": "DME"}
                with patch.object(weh, "prod_baseline", lambda **kw: l0):
                    self.assertEqual(weh.main(["check"]), expected)


# ═══════════════════════════════════════════════════════════════════════════
#  8. Cron-файл + state-файл (3)
# ═══════════════════════════════════════════════════════════════════════════
class TestCronAndState(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="weh-cron-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.cron = Path(self.tmp) / "warp-endpoint-health"
        p = patch.object(weh, "CRON_FILE", self.cron)
        p.start()
        self.addCleanup(p.stop)
        sp = patch.object(weh, "STATE_FILE", Path(self.tmp) / "state.json")
        sp.start()
        self.addCleanup(sp.stop)

    def test_install_cron_content_and_idempotency(self):
        self.assertTrue(weh.install_cron())
        content = self.cron.read_text(encoding="utf-8")
        # обязательная строка cron — дословно
        self.assertIn(weh.CRON_LINE, content)
        self.assertIn(
            "*/5 * * * * root /usr/bin/env python3 -m chimera.modules."
            "warp_endpoint_health --monitor "
            ">>/var/log/chimera/warp_endpoint_health.log 2>&1", content)
        self.assertTrue(content.endswith("\n"))
        # идемпотентность: при том же содержимом файл НЕ переписывается
        with patch.object(Path, "write_text") as wt:
            self.assertTrue(weh.install_cron())
            wt.assert_not_called()

    def test_state_roundtrip(self):
        state = weh.state_load()  # свежий каркас (файла нет)
        state["settings"] = {"loss_ok_pct": 11.5, "ports": [2408, 500]}
        state["monitor"] = {"last_switch_ts": 123456, "last_verdict": "ok"}
        state["last_check"] = {"ts": 1700000000, "status": "alive",
                               "runtime_endpoint": "1.2.3.4:2408"}
        weh._journal_add(state, "switch", "тестовая\nмногострочная\nзапись")
        weh._report_add(state, {"endpoint": "1.2.3.4:2408",
                                "verdict": "working", "ts": int(time.time()),
                                "score": 90.0, "loss_pct": 0.0})
        self.assertTrue(weh.state_save(state))
        loaded = weh.state_load()
        self.assertEqual(loaded["settings"]["loss_ok_pct"], 11.5)
        self.assertEqual(loaded["monitor"]["last_switch_ts"], 123456)
        self.assertEqual(loaded["last_check"]["runtime_endpoint"], "1.2.3.4:2408")
        # журнал: одна строка (свёрнут _err_tail), запись на месте
        self.assertEqual(len(loaded["journal"]), 1)
        self.assertEqual(loaded["journal"][0]["msg"],
                         "тестовая | многострочная | запись")
        self.assertEqual(loaded["report"][0]["endpoint"], "1.2.3.4:2408")
        # settings_load: мерж дефолтов поверх сохранённых
        s = weh.settings_load(loaded)
        self.assertEqual(s["loss_ok_pct"], 11.5)
        self.assertEqual(s["handshake_window_sec"], weh.HANDSHAKE_WINDOW_SEC)
        self.assertEqual(s["keep_endpoints"], weh.REPORT_KEEP)

    def test_journal_cap_and_report_dedup(self):
        state = weh.state_load()
        for i in range(105):
            weh._journal_add(state, "monitor", f"запись {i}")
        self.assertEqual(len(state["journal"]), 100)          # кап 100
        self.assertEqual(state["journal"][0]["msg"], "запись 5")   # старейшие срезаны
        self.assertEqual(state["journal"][-1]["msg"], "запись 104")
        # дедуп по endpoint: свежая запись заменяет старую
        now = int(time.time())
        weh._report_add(state, {"endpoint": "a:1", "verdict": "dead",
                                "ts": now - 100, "score": 10.0})
        weh._report_add(state, {"endpoint": "a:1", "verdict": "working",
                                "ts": now, "score": 90.0})
        entries = [r for r in state["report"] if r["endpoint"] == "a:1"]
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["verdict"], "working")    # победила свежая
        # keep_endpoints: не более N эндпоинтов после дедупа
        state2 = weh.state_load()
        state2["settings"] = {"keep_endpoints": 2}
        for i, ep in enumerate(["1.1.1.1:1", "2.2.2.2:2", "3.3.3.3:3"]):
            weh._report_add(state2, {"endpoint": ep, "verdict": "working",
                                     "ts": now + i, "score": 50.0})
        self.assertEqual(len(state2["report"]), 2)
        self.assertEqual([r["endpoint"] for r in state2["report"]],
                         ["3.3.3.3:3", "2.2.2.2:2"])         # новые наверху


if __name__ == "__main__":
    unittest.main(verbosity=2)
