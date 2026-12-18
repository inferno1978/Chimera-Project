#!/usr/bin/env python3
"""
tests/test_warp_remote.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/warp_remote.py (Flow 16.12.2026 — «Exit за
WARP», удалённая установка WARP на exit-ноду по SSH).

Два слоя:
  1. Чистые функции (без SSH): parse_default_route, sanitize_protect_ips,
     wgcf_download_urls, protective_route_cmd, rollback_cmd, watchdog_cmd,
     cf_hosts_pin_cmd, postup_cmd/postdown_cmd, persist_wg_conf_cmd,
     handshake_age_cmd, endpoint_sweep_cmd.
  2. Интеграционный smoke warp_remote_install() с фейковым chimera._core
     (types.ModuleType — паттерн ленивой привязки warp_remote._core_module())
     и моком _run, диспетчеризующим SSH-ответы по подстроке команды.

Ключевые сценарии:
  • полный успех: SSH жив → FULL (таблица 1000 + rule 30000) → warp=on →
    маркер + отмена watchdog + персистентность (PERSIST_OK) + рестарт-пруф
    (RESTART_OK + повторный trace warp=on)
  • SSH недоступен → False + боксы-инструкция (без исключений)
  • warp≠on при верификации → диагностика ДО отката: свежесть хендшейка
    (мёртв → sweep Endpoint-портов CF, жив → MTU 1280) → rollback только
    при исчерпании ретраев
  • доводка прод-деплоя 16.12.2026 (5 Exit-нод): SFTP-фолбэк wgcf с
    машины-менеджера (зеркала GitHub мертвы с хостингов), пиннинг
    CF-хостов в /etc/hosts ДО register, trace 1.1.1.1-first (без
    DNS-зависимости), endpoint-recovery (DE-инцидент: UDP 2408 резался
    хостингом, рабочий 894), рестарт-пруф с восстановлением бэкапа при
    провале (PostUp/PostDown «|| true» на каждую команду — wg-quick
    под set -e), protect established-пиров :443.
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

# Фикстуры (TEST-NET-2/3 — документированные подсети, leak_guard allowlist):
_NODE_HOST = "93.184.216.34"      # example.com (A-запись)
_DEFAULT_ROUTE = "default via 198.51.100.1 dev eth0\n"
_SSH_CONN = "5.5.5.5 51234 93.184.216.34 22\n"   # 3-й токен = IP ноды


class _FakeResponses:
    """Диспетчер ответов на SSH-команды по подстроке (первое совпадение).

    stdout правила может быть списком последовательных ответов (очередь:
    каждый вызов сдвигает, последний повторяется) — для сценариев
    «первый trace мимо, второй в цель» (endpoint/MTU-recovery)."""

    def __init__(self, rules):
        # rules: list[(подстрока, stdout | list[stdout], returncode)]
        self.rules = rules
        self.calls = []

    def respond(self, cmd: str):
        self.calls.append(cmd)
        for sub, out, rc in self.rules:
            if sub in cmd:
                if isinstance(out, list):
                    if len(out) > 1:
                        val = out.pop(0)
                    else:
                        val = out[0]
                    return subprocess.CompletedProcess(
                        [], rc, stdout=val, stderr="")
                return subprocess.CompletedProcess([], rc, stdout=out, stderr="")
        return subprocess.CompletedProcess([], 1, stdout="", stderr="no-rule")


def _install_fake_core(resp: _FakeResponses):
    """Подменяет chimera._core фейком (ленивая привязка warp_remote)."""
    fake = types.ModuleType("chimera._core")
    fake.log_to_file = lambda *a, **kw: None
    fake.command_exists = lambda cmd: True

    def _fake_run(cmd, capture=False, check=False, env=None, timeout=None, **kw):
        # ssh-команда / scp-цель — последний элемент argv
        target = cmd[-1] if cmd else ""
        return resp.respond(target)

    fake._run = _fake_run
    sys.modules["chimera._core"] = fake
    return fake


class TestWarpRemotePureFunctions(unittest.TestCase):
    """Чистые функции — без SSH и без _core."""

    def setUp(self):
        if "chimera.modules.warp_remote" in sys.modules:
            del sys.modules["chimera.modules.warp_remote"]
        from chimera.modules import warp_remote
        self.wr = warp_remote

    def test_parse_default_route_via(self):
        self.assertEqual(
            self.wr.parse_default_route("default via 10.0.0.1 dev ens3 onlink"),
            ("10.0.0.1", "ens3"))

    def test_parse_default_route_onlink(self):
        self.assertEqual(self.wr.parse_default_route("default dev eth0"),
                         (None, "eth0"))

    def test_parse_default_route_garbage(self):
        self.assertEqual(self.wr.parse_default_route(""), (None, None))
        self.assertEqual(self.wr.parse_default_route("10.0.0.0/8 dev eth0"),
                         (None, None))
        self.assertEqual(self.wr.parse_default_route(None), (None, None))

    def test_sanitize_protect_ips(self):
        self.assertEqual(
            self.wr.sanitize_protect_ips(
                ["1.2.3.4", "1.2.3.4/32", "bad", None, "5.6.7.8", "1.2.3.4"]),
            ["1.2.3.4", "5.6.7.8"])
        self.assertEqual(self.wr.sanitize_protect_ips(None), [])

    def test_wgcf_download_urls_three_mirrors(self):
        urls = self.wr.wgcf_download_urls("amd64", "v2.2.31")
        self.assertEqual(len(urls), 3)
        self.assertTrue(urls[0].startswith(
            "https://github.com/ViRb3/wgcf/releases/download/v2.2.31/"))
        self.assertIn("ghproxy.net", urls[1])
        self.assertIn("mirror.ghproxy.com", urls[2])

    def test_protective_route_cmd_with_gw(self):
        self.assertEqual(
            self.wr.protective_route_cmd("1.2.3.4", "10.0.0.1", "ens3"),
            "ip route replace 1.2.3.4/32 via 10.0.0.1 dev ens3 onlink")

    def test_protective_route_cmd_onlink(self):
        self.assertEqual(
            self.wr.protective_route_cmd("1.2.3.4", None, "eth0"),
            "ip route replace 1.2.3.4/32 dev eth0")

    def test_rollback_cmd_splits_default(self):
        cmd = self.wr.rollback_cmd()
        self.assertIn("0.0.0.0/1", cmd)
        self.assertIn("128.0.0.0/1", cmd)
        self.assertIn("wg-warp", cmd)

    def test_watchdog_cmd_has_marker_and_unit(self):
        cmd = self.wr.watchdog_cmd(120)
        self.assertIn("systemd-run", cmd)
        self.assertIn("--unit=warp-remote-confirm", cmd)
        self.assertIn("--on-active=120s", cmd)
        self.assertIn(self.wr.REMOTE_CONFIRM_MARKER, cmd)
        self.assertIn(self.wr.rollback_cmd().split(";")[0], cmd)

    def test_cf_hosts_pin_cmd(self):
        """Пиннинг CF-хостов: 3 идемпотентные пары grep -qE || echo +
        финальный HOSTS_OK; точки в grep-паттерне заэкранированы."""
        cmd = self.wr.cf_hosts_pin_cmd()
        self.assertEqual(cmd.count("grep -qE"), 3)
        self.assertEqual(cmd.count(">> /etc/hosts"), 3)
        self.assertIn(
            "echo '162.159.143.174 api.cloudflareclient.com' >> /etc/hosts",
            cmd)
        self.assertIn(
            "echo '162.159.192.1 engage.cloudflareclient.com' >> /etc/hosts",
            cmd)
        self.assertIn(
            "echo '104.16.124.96 www.cloudflare.com' >> /etc/hosts", cmd)
        # точка заэкранирована без re: 'api\.cloudflareclient\.com'
        self.assertIn("'^[0-9.]+ +api\\.cloudflareclient\\.com'", cmd)
        self.assertTrue(cmd.endswith("echo HOSTS_OK"))

    def test_postup_cmd_every_segment_true(self):
        """DE-инцидент: КАЖДЫЙ сегмент PostUp обязан оканчиваться «|| true»
        (wg-quick под set -e ронял цепочку на первой упавшей команде);
        table 1000 / rule 30000 / split-default — на месте."""
        cmd = self.wr.postup_cmd(["1.2.3.4", "5.6.7.8"], "10.0.0.1", "ens3",
                                 "93.184.216.34")
        segs = [s.strip() for s in cmd.split(";")]
        self.assertEqual(segs[-1], "true")
        for seg in segs[:-1]:
            self.assertTrue(seg.endswith("|| true"), seg)
        self.assertIn(
            "ip route replace 1.2.3.4/32 via 10.0.0.1 dev ens3 onlink || true",
            segs)
        self.assertIn(
            "ip route replace table 1000 default via 10.0.0.1 dev ens3 "
            "onlink || true", segs)
        self.assertIn(
            "ip route add 0.0.0.0/1 dev wg-warp 2>/dev/null || true", segs)
        self.assertIn(
            "ip route add 128.0.0.0/1 dev wg-warp 2>/dev/null || true", segs)
        self.assertIn(
            "ip rule add pref 30000 from 93.184.216.34 lookup 1000 "
            "2>/dev/null || true", segs)
        self.assertNotIn("  ", cmd)  # одинарные пробелы (схлопнуты)

    def test_postup_cmd_full_v2_defaults_and_v6(self):
        """FULL v2 (17.12.2026): без явных эндпоинтов — дефолтные константы
        CF; при v6 — зеркальные v6-сегменты (table 1000 v6 + from-rule +
        ::/1 + 8000::/1); правила ДО сплитов."""
        cmd = self.wr.postup_cmd(None, "10.0.0.1", "ens3", "93.184.216.34",
                                 v6="2001:db8::2", v6gw="2001:db8::1")
        segs = [s.strip() for s in cmd.split(";")]
        for ep in self.wr.WARP_ENDPOINT_ROUTE_IPS:
            self.assertIn(
                f"ip route replace {ep}/32 via 10.0.0.1 dev ens3 onlink || true",
                segs)
        self.assertIn(
            "ip -6 route replace table 1000 default via 2001:db8::1 "
            "dev ens3 onlink || true", segs)
        self.assertIn(
            "ip -6 rule add pref 30000 from 2001:db8::2 lookup 1000 "
            "2>/dev/null || true", segs)
        self.assertIn("ip -6 route add ::/1 dev wg-warp 2>/dev/null || true", segs)
        self.assertIn("ip -6 route add 8000::/1 dev wg-warp 2>/dev/null || true",
                      segs)
        # порядок: правило ДО сплитов (живые сессии не ныряют в туннель)
        self.assertLess(segs.index(
            "ip -6 rule add pref 30000 from 2001:db8::2 lookup 1000 "
            "2>/dev/null || true"),
            segs.index("ip -6 route add ::/1 dev wg-warp 2>/dev/null || true"))
        # без v6 — v6-сегментов нет вообще (v4-only ноды)
        self.assertNotIn("ip -6 ", self.wr.postup_cmd(
            None, "10.0.0.1", "ens3", "93.184.216.34"))

    def test_postup_cmd_without_gw_and_node_ip(self):
        """Без шлюза — on-link-форма; без node_ip — rule 30000 не пишем."""
        cmd = self.wr.postup_cmd(["1.2.3.4"], None, "eth0", "")
        self.assertIn("ip route replace 1.2.3.4/32 dev eth0 onlink || true",
                      cmd)
        self.assertIn(
            "ip route replace table 1000 default dev eth0 onlink || true",
            cmd)
        self.assertNotIn("pref 30000", cmd)
        self.assertNotIn("via ", cmd)

    def test_postdown_cmd_every_segment_true(self):
        """PostDown зеркален PostUp: каждый сегмент «|| true» (интерфейс к
        моменту PostDown УЖЕ удалён — ip route del даёт non-zero)."""
        cmd = self.wr.postdown_cmd("93.184.216.34")
        segs = [s.strip() for s in cmd.split(";")]
        self.assertEqual(segs[-1], "true")
        for seg in segs[:-1]:
            self.assertTrue(seg.endswith("|| true"), seg)
        self.assertIn(
            "ip route del 0.0.0.0/1 dev wg-warp 2>/dev/null || true", segs)
        self.assertIn(
            "ip route del 128.0.0.0/1 dev wg-warp 2>/dev/null || true", segs)
        self.assertIn(
            "ip rule del pref 30000 from 93.184.216.34 2>/dev/null || true",
            segs)
        self.assertIn(
            "ip route del table 1000 default 2>/dev/null || true", segs)
        # без node_ip — rule-сегмента нет
        self.assertNotIn("pref 30000", self.wr.postdown_cmd(""))

    def test_postdown_cmd_v6(self):
        """FULL v2: PostDown чистит и v6 (сплиты/rule/таблица)."""
        cmd = self.wr.postdown_cmd("93.184.216.34", v6="2001:db8::2")
        self.assertIn("ip -6 route del ::/1 dev wg-warp 2>/dev/null || true", cmd)
        self.assertIn("ip -6 route del 8000::/1 dev wg-warp 2>/dev/null || true",
                      cmd)
        self.assertIn("ip -6 rule del pref 30000 from 2001:db8::2 "
                      "2>/dev/null || true", cmd)
        self.assertIn("ip -6 route del table 1000 default 2>/dev/null || true",
                      cmd)
        self.assertNotIn("ip -6 ", self.wr.postdown_cmd("93.184.216.34"))

    def test_parse_global_v6(self):
        self.assertEqual(
            self.wr.parse_global_v6(
                "    inet6 2001:db8:42::2/64 scope global dynamic mngtmpaddr \n"),
            "2001:db8:42::2")
        # link-local пропускается, глобальный возвращается
        self.assertEqual(
            self.wr.parse_global_v6(
                "    inet6 fe80::5054:ff:fe1d:347f/64 scope link\n"
                "    inet6 2001:db8::2/64 scope global\n"),
            "2001:db8::2")
        self.assertEqual(self.wr.parse_global_v6(""), "")
        self.assertEqual(
            self.wr.parse_global_v6("    inet6 fe80::1/64 scope link\n"), "")

    def test_persist_wg_conf_cmd(self):
        """Персистентность: бэкап-cp с таймстампом, printf PostUp/PostDown,
        sed 'r' после [Interface], PersistentKeepalive = 25 под [Peer],
        валидация wg-quick strip, маркер PERSIST_OK."""
        cmd = self.wr.persist_wg_conf_cmd("UP || true", "DOWN || true")
        self.assertIn(
            "cp /etc/wireguard/wg-warp.conf "
            "/etc/wireguard/wg-warp.conf.bak.$(date +%Y%m%d%H%M%S)", cmd)
        self.assertIn(
            "printf '%s\\n' 'PostUp = UP || true' 'PostDown = DOWN || true' "
            "> /tmp/.warp-persist", cmd)
        self.assertIn(
            "sed -i '/^PostUp =/d;/^PostDown =/d' /etc/wireguard/wg-warp.conf",
            cmd)
        self.assertIn(
            "sed -i '/^\\[Interface\\]$/r /tmp/.warp-persist' "
            "/etc/wireguard/wg-warp.conf", cmd)
        self.assertIn(
            "grep -q '^PersistentKeepalive' /etc/wireguard/wg-warp.conf", cmd)
        self.assertIn(
            "sed -i '/^\\[Peer\\]$/a PersistentKeepalive = 25' "
            "/etc/wireguard/wg-warp.conf", cmd)
        self.assertIn("wg-quick strip wg-warp", cmd)
        self.assertTrue(cmd.endswith("echo PERSIST_OK"))
        # одинарные кавычки в хуках экранируются (защита от будущих правок)
        self.assertIn("'\\''", self.wr.persist_wg_conf_cmd("a' b", "c"))

    def test_endpoint_sweep_cmd(self):
        """Sweep: все 57 портов константы в прод-порядке (2408, 894, ...),
        wg set peer ... endpoint, триггер ping -I wg-warp, критерий
        свежести latest-handshakes <60 c, итоговые маркеры."""
        cmd = self.wr.endpoint_sweep_cmd("162.159.192.1")
        self.assertEqual(len(self.wr.WARP_ENDPOINT_RETRY_PORTS), 57)
        ports_str = " ".join(str(p) for p in self.wr.WARP_ENDPOINT_RETRY_PORTS)
        self.assertIn("for P in " + ports_str + " ; do", cmd)
        self.assertLess(cmd.index(" 2408 "), cmd.index(" 894 "))
        self.assertLess(cmd.index(" 894 "), cmd.index(" 500 "))
        self.assertIn('wg set wg-warp peer "$PK" endpoint 162.159.192.1:$P',
                      cmd)
        self.assertIn("ping -I wg-warp -c 1 -W 4 1.0.0.1", cmd)
        self.assertIn("latest-handshakes", cmd)
        self.assertIn("[ $((NOW-H)) -lt 60 ]", cmd)
        self.assertIn('echo "WARP_ENDPOINT_HIT 162.159.192.1:$P"', cmd)
        self.assertIn("echo SWEEP_EXHAUSTED ; exit 1", cmd)
        self.assertIn("echo SWEEP_NO_PEER ; exit 1", cmd)

    # ── AWG-каскад транзит (инцидент 18.12.2026) ────────────────────────────

    def test_awg_cascade_probe_cmd_shape(self):
        """Probe: детект awg0 + подсети 172.16/fd66, маркеры AWGC_*,
        дефолт «-» для пустого семейства, awk без regex-конфликтов."""
        cmd = self.wr.awg_cascade_probe_cmd()
        self.assertIn("ip link show awg0", cmd)
        self.assertIn("AWGC_NONE", cmd)
        self.assertIn("ip -4 route show dev awg0", cmd)
        self.assertIn("ip -6 route show dev awg0", cmd)
        # chimera-диапазоны: v4 172.16/12 (awg_standalone), v6 ULA fd66:/8
        self.assertIn("172[.]16[.]", cmd)
        self.assertIn("fd66:", cmd)
        self.assertIn('echo "AWGC_V4=${V4:--}"', cmd)
        self.assertIn('echo "AWGC_V6=${V6:--}"', cmd)

    def test_parse_awg_cascade_probe(self):
        """Парсер: полный ответ / NONE / v4-only / v6-only / мусор /
        чужое семейство игнорируется / host-биты нормализуются."""
        p = self.wr.parse_awg_cascade_probe
        self.assertEqual(p("AWGC_V4=172.16.91.0/24\nAWGC_V6=fd66:66:91::/64\n"),
                         ("172.16.91.0/24", "fd66:66:91::/64"))
        self.assertEqual(p("AWGC_NONE"), ("", ""))
        self.assertEqual(p(""), ("", ""))
        self.assertEqual(p("AWGC_V4=172.16.91.0/24\nAWGC_V6=-\n"),
                         ("172.16.91.0/24", ""))
        self.assertEqual(p("AWGC_V4=-\nAWGC_V6=fd66:66:91::/64\n"),
                         ("", "fd66:66:91::/64"))
        # мусор и чужое семейство не проходят
        self.assertEqual(p("AWGC_V4=not-a-subnet\n"), ("", ""))
        self.assertEqual(p("AWGC_V4=fd66:66:91::/64\n"), ("", ""))
        self.assertEqual(p("AWGC_V6=172.16.91.0/24\n"), ("", ""))
        # host-биты нормализуются (strict=False)
        self.assertEqual(p("AWGC_V4=172.16.91.5/24\n")[0], "172.16.91.0/24")
        self.assertEqual(p("garbage line\nWEX_CONF=1\n"), ("", ""))

    def test_awg_cascade_transit_segments(self):
        """Транзит: идемпотентные -C||-I/-A правила, вставка -I FORWARD 1/2
        (до ufw-цепочек), MASQUERADE по подсети, v6 через ip6tables,
        дисциплина «|| true» на каждом сегменте (wg-quick под set -e)."""
        segs = self.wr.awg_cascade_transit_segments(["172.16.91.0/24"],
                                                    ["fd66:66:91::/64"])
        # 2 FORWARD + 1 MASQ на семейство
        self.assertEqual(len(segs), 6)
        self.assertTrue(all(s.strip().endswith("|| true") for s in segs),
                        segs)
        self.assertIn("iptables -C FORWARD -i awg0 -o wg-warp -j ACCEPT "
                      "2>/dev/null || iptables -I FORWARD 1 -i awg0 "
                      "-o wg-warp -j ACCEPT || true", segs)
        self.assertIn("ip6tables -C FORWARD -i awg0 -o wg-warp -j ACCEPT "
                      "2>/dev/null || ip6tables -I FORWARD 1 -i awg0 "
                      "-o wg-warp -j ACCEPT || true", segs)
        # обратный established-трафик (позиция 2)
        self.assertTrue(any("-I FORWARD 2 -i wg-warp -o awg0 -m conntrack "
                            "--ctstate RELATED,ESTABLISHED -j ACCEPT" in s
                            and s.startswith("ip6tables") for s in segs),
                        segs)
        self.assertIn("iptables -t nat -C POSTROUTING -s 172.16.91.0/24 "
                      "-o wg-warp -j MASQUERADE 2>/dev/null || iptables "
                      "-t nat -A POSTROUTING -s 172.16.91.0/24 -o wg-warp "
                      "-j MASQUERADE || true", segs)
        self.assertIn("ip6tables -t nat -C POSTROUTING -s fd66:66:91::/64 "
                      "-o wg-warp -j MASQUERADE 2>/dev/null || ip6tables "
                      "-t nat -A POSTROUTING -s fd66:66:91::/64 -o wg-warp "
                      "-j MASQUERADE || true", segs)
        # без подсетей — пусто (не каскадная нода ничего не получает)
        self.assertEqual(self.wr.awg_cascade_transit_segments(), [])
        self.assertEqual(self.wr.awg_cascade_transit_segments([], []), [])
        # одно семейство — только оно
        only4 = self.wr.awg_cascade_transit_segments(["172.16.91.0/24"], [])
        self.assertEqual(len(only4), 3)
        self.assertTrue(all("ip6tables" not in s for s in only4))

    def test_awg_cascade_transit_cleanup_segments(self):
        """Зачистка: -D по каждому правилу, «|| true» на всём (PostDown
        исполняется после удаления интерфейса — DE-инцидент)."""
        cln = self.wr.awg_cascade_transit_cleanup_segments(
            ["172.16.91.0/24"], ["fd66:66:91::/64"])
        self.assertEqual(len(cln), 6)
        self.assertTrue(all(s.strip().endswith("|| true") for s in cln), cln)
        self.assertIn("iptables -D FORWARD -i awg0 -o wg-warp -j ACCEPT "
                      "2>/dev/null || true", cln)
        self.assertIn("ip6tables -D FORWARD -i awg0 -o wg-warp -j ACCEPT "
                      "2>/dev/null || true", cln)
        self.assertIn("iptables -t nat -D POSTROUTING -s 172.16.91.0/24 "
                      "-o wg-warp -j MASQUERADE 2>/dev/null || true", cln)
        self.assertEqual(self.wr.awg_cascade_transit_cleanup_segments(), [])

    def test_awg_cascade_transit_check_cmd(self):
        """Чек: -C по семействам с подсетями + маркеры AWGC_TR_OK/NO;
        без подсетей — безусловный OK (не каскадная нода)."""
        both = self.wr.awg_cascade_transit_check_cmd(["172.16.91.0/24"],
                                                     ["fd66:66:91::/64"])
        self.assertIn("iptables -C FORWARD -i awg0 -o wg-warp -j ACCEPT",
                      both)
        self.assertIn("ip6tables -C FORWARD -i awg0 -o wg-warp -j ACCEPT",
                      both)
        self.assertIn("&& echo AWGC_TR_OK || echo AWGC_TR_NO", both)
        self.assertEqual(self.wr.awg_cascade_transit_check_cmd(),
                         "echo AWGC_TR_OK")

    def test_postup_cmd_awg_transit_before_splits(self):
        """PostUp с подсетями каскада: транзит ДО split-дефолтов (окно
        нулевое — до сплитов каскад ходит старыми WAN-правилами), каждый
        сегмент «|| true» (проверка всего PostUp, не только новых)."""
        pu = self.wr.postup_cmd(["162.159.192.1"], "10.0.0.1", "ens3",
                                "5.6.7.8", awg_v4nets=["172.16.91.0/24"],
                                awg_v6nets=["fd66:66:91::/64"])
        self.assertLess(pu.index("-I FORWARD 1 -i awg0 -o wg-warp"),
                        pu.index("ip route add 0.0.0.0/1 dev wg-warp"))
        self.assertLess(pu.index("ip rule add pref 30000"),
                        pu.index("-I FORWARD 1 -i awg0 -o wg-warp"))
        for seg in pu.split(";"):
            self.assertTrue(seg.strip() == "true"
                            or seg.strip().endswith("|| true"), seg)
        # без подсетей PostUp не касается awg0 (обычная нода)
        pu_plain = self.wr.postup_cmd(["162.159.192.1"], "10.0.0.1", "ens3",
                                      "5.6.7.8")
        self.assertNotIn("awg0", pu_plain)

    def test_postdown_cmd_awg_cleanup(self):
        """PostDown с подсетями: зачистка транзита, «|| true» на всём."""
        pd = self.wr.postdown_cmd("5.6.7.8", awg_v4nets=["172.16.91.0/24"],
                                  awg_v6nets=["fd66:66:91::/64"])
        self.assertIn("iptables -D FORWARD -i awg0 -o wg-warp -j ACCEPT",
                      pd)
        self.assertIn("ip6tables -t nat -D POSTROUTING -s fd66:66:91::/64 "
                      "-o wg-warp -j MASQUERADE", pd)
        for seg in pd.split(";"):
            self.assertTrue(seg.strip() == "true"
                            or seg.strip().endswith("|| true"), seg)
        self.assertNotIn("awg0", self.wr.postdown_cmd("5.6.7.8"))


class TestWarpRemoteInstallIntegration(unittest.TestCase):
    """warp_remote_install с фейковым SSH-каналом (через подмену _core._run)."""

    def setUp(self):
        if "chimera.modules.warp_remote" in sys.modules:
            del sys.modules["chimera.modules.warp_remote"]
        self._saved_core = sys.modules.get("chimera._core")

    def tearDown(self):
        if self._saved_core is not None:
            sys.modules["chimera._core"] = self._saved_core
        else:
            sys.modules.pop("chimera._core", None)

    def _load(self, resp):
        _install_fake_core(resp)
        from chimera.modules import warp_remote
        return warp_remote

    def _first_idx(self, resp, sub):
        for i, c in enumerate(resp.calls):
            if sub in c:
                return i
        return -1

    def _base_rules(self):
        """Типовой успешный путь: аккаунт сохранён (ACC_OK), wgcf уже на
        ноде (WGCF_EXISTS), trace warp=on с первой пробы (1.1.1.1),
        персистентность PERSIST_OK + рестарт-пруф RESTART_OK.

        Порядок правил значим (первое совпадение побеждает):
          PERSIST_OK ВЫШЕ «ip route add 0.0.0.0/1» — команда персистентности
          несёт PostUp с этим substring; FULL-команда — выше подсчёта
          маршрутов рестарт-пруфа (содержит оба)."""
        return [
            ("echo WARP_REMOTE_OK", "WARP_REMOTE_OK\n", 0),
            ("ip route show default", _DEFAULT_ROUTE, 0),
            ("echo $SSH_CLIENT", "5.5.5.5 51234 22\n", 0),
            # $SSH_CONNECTION: client-ip client-port SERVER-ip server-port —
            # третий токен = IP самой ноды → policy-rule pref 30000
            ("SSH_CONNECTION", _SSH_CONN, 0),
            ("apt-get install", "", 0),
            ("command -v wg-quick", "WG_OK\n", 0),
            ("uname -m", "x86_64\n", 0),
            ("api.github.com", '"tag_name": "v2.2.31"\n', 0),
            ("WGCF_EXISTS", "WGCF_EXISTS\n", 0),
            ("/etc/hosts", "HOSTS_OK\n", 0),
            ("test -f /root/warp-wgcf/wgcf-account.toml", "ACC_OK\n", 0),
            ("wgcf generate", "CONF_OK\n", 0),
            ("systemctl is-active wg-quick@wg-warp", "active\nSVC_OK\n", 0),
            # established-пиры :443 (борд/панель) — прод-доводка
            ("ss -tn state established", "198.51.100.7\n203.0.113.9\n", 0),
            ("getent ahostsv4", "162.159.193.10\n162.159.193.11\n", 0),
            ("PROTECT_OK", "PROTECT_OK\n", 0),
            ("touch /etc/warp-remote-confirmed", "", 0),
            ("PERSIST_OK", "PERSIST_OK\n", 0),
            ("ip route add 0.0.0.0/1", "3\nFULL_OK\n", 0),
            ("echo SSH_ALIVE_OK", "SSH_ALIVE_OK\n", 0),
            ("1.1.1.1/cdn-cgi/trace", "warp=on ip=104.28.1.1\n", 0),
            ("systemctl restart", "RESTART_OK\n", 0),
            ("ip route | grep -c wg-warp", "3\n", 0),
        ]

    def test_success_full_path(self):
        """Полный путь успеха: регистрация→сервис→эндпоинты CF→FULL v2
        (table 1000 + rule 30000)→warp=on→маркер→PERSIST_OK→RESTART_OK→
        повторный trace warp=on (рестарт-пруф)."""
        resp = _FakeResponses(self._base_rules())
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(
                _NODE_HOST, auth_method="key",
                protect_ips=["5.5.5.5"], quiet=True)
        self.assertTrue(ok)
        calls = resp.calls
        # Маркер подтверждения создан (watchdog отменён)
        self.assertTrue(any("touch /etc/warp-remote-confirmed" in c
                            for c in calls))
        # Собственный IP ноды снят ($SSH_CONNECTION) → rule 30000 в FULL
        self.assertGreaterEqual(self._first_idx(resp, "echo $SSH_CONNECTION"), 0)
        self.assertTrue(any("ip rule add pref 30000 from 93.184.216.34 "
                            "lookup 1000" in c for c in calls), calls)
        self.assertTrue(any("ip route replace table 1000 default "
                            "via 198.51.100.1 dev eth0 onlink" in c
                            for c in calls), calls)
        # FULL v2 (17.12.2026): флот/наш IP/Entry НЕ хост-маршрутизируются —
        # весь трафик ноды (включая mtr до флота) идёт за CF
        protect_calls = [c for c in calls if "ip route replace" in c]
        self.assertFalse(any("5.5.5.5/32" in c for c in protect_calls),
                         protect_calls)
        # host-маршруты — только эндпоинтам CF (анти-петля)
        for ep in ("162.159.192.1/32", "162.159.192.2/32", "162.159.193.10/32",
                   "162.159.143.174/32"):
            self.assertTrue(any(f"ip route replace {ep} " in c
                                for c in protect_calls), (ep, protect_calls))
        # dynamic getent-эндпоинт тоже защищён (162.159.193.11 из фикстуры)
        self.assertTrue(any("162.159.193.11/32" in c for c in protect_calls),
                        protect_calls)
        # Персистентность записана (PostUp с «|| true») + рестарт-пруф
        self.assertTrue(any("PostUp = " in c and "echo PERSIST_OK" in c
                            for c in calls))
        self.assertTrue(any("systemctl restart wg-quick@wg-warp" in c
                            for c in calls))
        # trace дважды: верификация + рестарт-пруф (оба 1.1.1.1-first)
        self.assertEqual(
            sum(1 for c in calls if "1.1.1.1/cdn-cgi/trace" in c), 2)

    def test_ssh_unavailable_returns_false(self):
        """SSH не отвечает → False (без исключений, установка прервана ДО
        любых изменений на ноде)."""
        resp = _FakeResponses([])  # ни одна команда не матчится → rc=1
        wr = self._load(resp)
        ok = wr.warp_remote_install("1.2.3.4", quiet=True)
        self.assertFalse(ok)
        # После провала echo WARP_REMOTE_OK удалённых изменений быть не должно
        self.assertEqual(len(resp.calls), 1)

    def test_warp_not_on_triggers_rollback(self):
        """Верификация: туннель поднят, SSH жив, но warp≠on; хендшейк СВЕЖИЙ
        (age=10) → ветка MTU 1280 → повторный trace тоже мимо → немедленный
        rollback split-default (sweep не выполнялся — хендшейк жив)."""
        rules = self._base_rules()
        # trace БЕЗ warp=on — как при ТСПУ-подобной блокировке полезной
        # нагрузки (хендшейк жив, PMTUD резал трафик)
        rules = [r for r in rules if r[0] != "1.1.1.1/cdn-cgi/trace"]
        rules.insert(0, ("1.1.1.1/cdn-cgi/trace",
                         "warp=off ip=203.0.113.20\n", 0))
        rules.append(("latest-handshakes", "10\n", 0))
        rules.append(("ip route del 0.0.0.0/1", "", 0))
        resp = _FakeResponses(rules)
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertFalse(ok)
        # MTU-фикс пробовался ДО отката (диагностика, не мгновенный rollback)
        self.assertTrue(any("mtu 1280" in c for c in resp.calls))
        # sweep НЕ выполнялся — хендшейк свежий
        self.assertFalse(any("WARP_ENDPOINT_HIT" in c for c in resp.calls))
        # Rollback выполнен, маркер НЕ создан (отличительный признак
        # отката — «true && rm -f ...» в хвосте rollback-команды; строка
        # «ip route del 0.0.0.0/1» встречается и в watchdog/PostDown)
        self.assertTrue(any("true && rm -f /etc/warp-remote-confirmed" in c
                            for c in resp.calls))
        self.assertFalse(any("touch /etc/warp-remote-confirmed" in c
                              for c in resp.calls))

    def test_register_429_retries_then_fail(self):
        """Регистрация CF: все попытки мимо (429-подобный ответ без файла
        аккаунта) → False, никакие маршруты не применяются."""
        rules = [
            ("echo WARP_REMOTE_OK", "WARP_REMOTE_OK\n", 0),
            ("ip route show default", _DEFAULT_ROUTE, 0),
            ("echo $SSH_CLIENT", "5.5.5.5 51234 22\n", 0),
            ("apt-get install", "", 0),
            ("command -v wg-quick", "WG_OK\n", 0),
            ("uname -m", "x86_64\n", 0),
            ("api.github.com", '"tag_name": "v2.2.31"\n', 0),
            ("WGCF_EXISTS", "WGCF_EXISTS\n", 0),
            # нет правила для test -f аккаунта → rc=1 → регистрация;
            # wgcf register не создаёт файл → все ретраи мимо
        ]
        resp = _FakeResponses(rules)
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertFalse(ok)
        # Ровно 1 + len((30, 60)) = 3 попытки регистрации
        reg_calls = [c for c in resp.calls if "wgcf register" in c]
        self.assertEqual(len(reg_calls), 3)
        # Маршруты FULL не применялись
        self.assertFalse(any("0.0.0.0/1" in c for c in resp.calls))

    def test_hosts_pinned_before_register(self):
        """Пиннинг CF-хостов в /etc/hosts уходит на ноду РАНЬШЕ wgcf
        register (флэйкающийся DNS ронял регистрацию — прод-доводка)."""
        rules = self._base_rules()
        rules = [r for r in rules
                 if r[0] != "test -f /root/warp-wgcf/wgcf-account.toml"]
        rules.append(("wgcf register", "REG_OK\n", 0))
        resp = _FakeResponses(rules)
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertTrue(ok)
        hosts_idx = self._first_idx(resp, "/etc/hosts")
        reg_idx = self._first_idx(resp, "wgcf register")
        self.assertGreaterEqual(hosts_idx, 0)
        self.assertGreaterEqual(reg_idx, 0)
        self.assertLess(hosts_idx, reg_idx,
                        [c for c in resp.calls if "/etc/hosts" in c
                         or "wgcf register" in c])
        # команда пиннинга — с финальным маркером HOSTS_OK
        self.assertTrue(any("HOSTS_OK" in c and "/etc/hosts" in c
                            for c in resp.calls))

    def test_wgcf_sftp_fallback_from_manager(self):
        """Все зеркала wgcf мертвы с хостинга (download без правила) →
        SFTP-фолбэк: локальный бинарь (WGCF_LOCAL_CANDIDATES → временный
        файл) заливается scp-машинерией, chmod + WGCF_LOCAL_OK → установка
        продолжается до успеха."""
        rules = [
            ("echo WARP_REMOTE_OK", "WARP_REMOTE_OK\n", 0),
            ("ip route show default", _DEFAULT_ROUTE, 0),
            ("echo $SSH_CLIENT", "5.5.5.5 51234 22\n", 0),
            ("SSH_CONNECTION", _SSH_CONN, 0),
            ("apt-get install", "", 0),
            ("command -v wg-quick", "WG_OK\n", 0),
            ("uname -m", "x86_64\n", 0),
            ("api.github.com", '"tag_name": "v2.2.31"\n', 0),
            # download-команде — НИКАКОГО правила: зеркала мертвы (rc=1)
            # scp-вызов: последний элемент argv — root@host:/usr/local/bin/wgcf
            (":/usr/local/bin/wgcf", "", 0),
            ("WGCF_LOCAL_OK", "WGCF_LOCAL_OK\n", 0),
            ("/etc/hosts", "HOSTS_OK\n", 0),
            ("test -f /root/warp-wgcf/wgcf-account.toml", "ACC_OK\n", 0),
            ("wgcf generate", "CONF_OK\n", 0),
            ("systemctl is-active wg-quick@wg-warp", "active\nSVC_OK\n", 0),
            ("ss -tn state established", "198.51.100.7\n", 0),
            ("getent ahostsv4", "162.159.193.10\n", 0),
            ("PROTECT_OK", "PROTECT_OK\n", 0),
            ("touch /etc/warp-remote-confirmed", "", 0),
            ("PERSIST_OK", "PERSIST_OK\n", 0),
            ("ip route add 0.0.0.0/1", "3\nFULL_OK\n", 0),
            ("echo SSH_ALIVE_OK", "SSH_ALIVE_OK\n", 0),
            ("1.1.1.1/cdn-cgi/trace", "warp=on ip=104.28.3.3\n", 0),
            ("systemctl restart", "RESTART_OK\n", 0),
            ("ip route | grep -c wg-warp", "3\n", 0),
        ]
        resp = _FakeResponses(rules)
        wr = self._load(resp)
        # локальный бинарь wgcf — временный файл (как /tmp/wgcf менеджера)
        with tempfile.NamedTemporaryFile(suffix=".wgcf", delete=False) as tf:
            tf.write(b"#!/bin/sh\n")
            local_wgcf = tf.name
        self.addCleanup(os.unlink, local_wgcf)
        with patch.object(wr.time, "sleep", lambda *_: None), \
                patch.object(wr, "WGCF_LOCAL_CANDIDATES", (local_wgcf,)):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertTrue(ok)
        # Попытка скачивания по зеркалам БЫЛА (и провалилась)
        self.assertTrue(any("WGCF_DOWNLOADED" in c for c in resp.calls))
        # scp-заливка с машины-менеджера + chmod/WGCF_LOCAL_OK на ноде
        self.assertTrue(any(c.endswith(":/usr/local/bin/wgcf")
                            for c in resp.calls), resp.calls)
        self.assertTrue(any("chmod 755 /usr/local/bin/wgcf" in c
                            for c in resp.calls))
        # установка дошла до конца: маркер + персистентность
        self.assertTrue(any("touch /etc/warp-remote-confirmed" in c
                            for c in resp.calls))

    def test_trace_primary_ip_first_no_dns(self):
        """Верификация 1.1.1.1-first: успех по первичной пробе (без
        DNS-зависимости) — фолбэк www.cloudflare.com НЕ вызывался."""
        resp = _FakeResponses(self._base_rules())
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertTrue(ok)
        self.assertTrue(any("https://1.1.1.1/cdn-cgi/trace" in c
                            for c in resp.calls))
        # фолбэк-проба (DNS-зависимая) не понадобилась
        self.assertFalse(any("https://www.cloudflare.com" in c
                             for c in resp.calls))

    def test_endpoint_recovery_sweep_hit(self):
        """DE-кейс: первый trace warp=off, хендшейк мёртв (age=999999) →
        sweep находит WARP_ENDPOINT_HIT 162.159.192.1:894 → Endpoint
        фиксируется в конфиг → повторный trace warp=on → успех БЕЗ
        rollback (маркер есть, ip route del отсутствует)."""
        rules = self._base_rules()
        rules = [r for r in rules if r[0] != "1.1.1.1/cdn-cgi/trace"]
        # очередь: первая проба мимо, после HIT — в цель
        rules.insert(0, ("1.1.1.1/cdn-cgi/trace",
                         ["warp=off ip=203.0.113.20",
                          "warp=on ip=104.28.7.7"], 0))
        # sweep-правило ВЫШЕ age-правила: sweep-команда тоже содержит
        # «latest-handshakes», age-команда не содержит «WARP_ENDPOINT_HIT»
        rules.append(("WARP_ENDPOINT_HIT",
                      "WARP_ENDPOINT_HIT 162.159.192.1:894\n", 0))
        rules.append(("latest-handshakes", "999999\n", 0))
        rules.append(("sed -i 's|^Endpoint", "", 0))
        resp = _FakeResponses(rules)
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertTrue(ok)
        # sweep выполнялся на первом retry-IP
        self.assertTrue(any('endpoint 162.159.192.1:$P' in c
                            for c in resp.calls))
        # найденный Endpoint зафиксирован в конфиге
        self.assertTrue(any(
            "Endpoint = 162.159.192.1:894" in c for c in resp.calls))
        # успеха добились БЕЗ отката: маркер есть, rollback-команды нет
        self.assertTrue(any("touch /etc/warp-remote-confirmed" in c
                            for c in resp.calls))
        self.assertFalse(any("true && rm -f /etc/warp-remote-confirmed" in c
                             for c in resp.calls))

    def test_endpoint_sweep_exhausted_rolls_back(self):
        """Sweep исчерпан на всех retry-IP (SWEEP_EXHAUSTED × 3) →
        rollback split-default, маркер не создаётся."""
        rules = self._base_rules()
        rules = [r for r in rules if r[0] != "1.1.1.1/cdn-cgi/trace"]
        rules.insert(0, ("1.1.1.1/cdn-cgi/trace",
                         "warp=off ip=203.0.113.20\n", 0))
        rules.append(("WARP_ENDPOINT_HIT", "SWEEP_EXHAUSTED\n", 1))
        rules.append(("latest-handshakes", "999999\n", 0))
        rules.append(("ip route del 0.0.0.0/1", "", 0))
        resp = _FakeResponses(rules)
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertFalse(ok)
        # sweep прошёл по ВСЕМ retry-IP
        sweep_calls = [c for c in resp.calls if "SWEEP_NO_PEER" in c]
        self.assertEqual(len(sweep_calls), len(wr.WARP_ENDPOINT_RETRY_IPS))
        # Rollback выполнен, маркер НЕ создан (rollback = «...; true &&
        # rm -f маркера» — уникальный хвост rollback-команды)
        self.assertTrue(any("true && rm -f /etc/warp-remote-confirmed" in c
                            for c in resp.calls))
        self.assertFalse(any("touch /etc/warp-remote-confirmed" in c
                              for c in resp.calls))

    def test_restart_proof_success(self):
        """Рестарт-пруф: PERSIST_OK + RESTART_OK + выживший после рестарта
        trace warp=on (и маршруты ≥2) → True. Сценарий с MTU-recovery:
        первая проба мимо (хендшейк жив → MTU 1280) → вторая в цель."""
        rules = self._base_rules()
        rules = [r for r in rules if r[0] != "1.1.1.1/cdn-cgi/trace"]
        rules.insert(0, ("1.1.1.1/cdn-cgi/trace",
                         ["warp=off ip=203.0.113.20",
                          "warp=on ip=104.28.5.5",
                          "warp=on ip=104.28.5.5"], 0))
        rules.append(("latest-handshakes", "10\n", 0))
        resp = _FakeResponses(rules)
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertTrue(ok)
        # MTU-фикс → успех → персистентность → рестарт-пруф
        self.assertTrue(any("mtu 1280" in c for c in resp.calls))
        self.assertTrue(any("PostUp = " in c and "echo PERSIST_OK" in c
                            for c in resp.calls))
        self.assertTrue(any("systemctl restart wg-quick@wg-warp" in c
                            for c in resp.calls))
        # после рестарта: подсчёт wg-warp-маршрутов отдельной командой
        self.assertTrue(any(c.startswith("ip route | grep -c wg-warp")
                            for c in resp.calls))
        # три trace-пробы: верификация + MTU-репроверка + рестарт-пруф
        self.assertEqual(
            sum(1 for c in resp.calls if "1.1.1.1/cdn-cgi/trace" in c), 3)
        self.assertTrue(any("touch /etc/warp-remote-confirmed" in c
                            for c in resp.calls))

    def test_restart_proof_failure_restores_backup(self):
        """Рестарт-пруф провален (systemctl restart без RESTART_OK) →
        конфиг восстановлен из бэкапа (cp) + rollback split-default +
        снятие маркера → False (ноду не оставляем в состоянии «рестарт
        убьёт WARP»)."""
        rules = self._base_rules()
        rules = [r for r in rules if r[0] != "systemctl restart"]
        rules.append(("systemctl restart", "", 1))
        rules.append(("wg-warp.conf.bak",
                      "/etc/wireguard/wg-warp.conf.bak.20261216123000\n", 0))
        rules.append(("ip route del 0.0.0.0/1", "", 0))
        resp = _FakeResponses(rules)
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertFalse(ok)
        # бэкап найден и восстановлен
        self.assertTrue(any("ls -t /etc/wireguard/wg-warp.conf.bak" in c
                            for c in resp.calls))
        self.assertTrue(any(
            "cp /etc/wireguard/wg-warp.conf.bak.20261216123000" in c
            for c in resp.calls))
        # полный откат: split-default снят, маркер удалён, watchdog отменён
        self.assertTrue(any("true && rm -f /etc/warp-remote-confirmed" in c
                            for c in resp.calls))
        self.assertTrue(any("warp-remote-confirm.timer" in c
                            for c in resp.calls))

    def test_success_v6_node_full_v2(self):
        """FULL v2: нода с глобальным v6 → v6-сегменты и в live-FULL, и в
        персистентном PostUp (table 1000 v6 + from-rule v6 + ::/1 +
        8000::/1) — иначе v6 утекал через провайдера при UseIPv6v4."""
        rules = self._base_rules() + [
            ("ip -6 addr show dev eth0 scope global",
             "    inet6 2001:db8:42::2/64 scope global\n", 0),
            ("ip -6 route show default",
             "default via 2001:db8:42::1 dev eth0 metric 1024\n", 0),
        ]
        resp = _FakeResponses(rules)
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertTrue(ok)
        # live-FULL: v6-таблица + v6-rule + v6-сплиты
        full_cmd = next(c for c in resp.calls
                        if "ip route add 0.0.0.0/1 dev wg-warp" in c
                        and "FULL_OK" in c)
        self.assertIn("ip -6 route replace table 1000 default via 2001:db8:42::1",
                      full_cmd)
        self.assertIn("ip -6 rule add pref 30000 from 2001:db8:42::2 lookup 1000",
                      full_cmd)
        self.assertIn("ip -6 route add ::/1 dev wg-warp", full_cmd)
        self.assertIn("ip -6 route add 8000::/1 dev wg-warp", full_cmd)
        # персистентность: PostUp с v6-сегментами записан
        persist_cmd = next(c for c in resp.calls if "PERSIST_OK" in c)
        self.assertIn("ip -6 route replace table 1000 default via 2001:db8:42::1",
                      persist_cmd)
        self.assertIn("ip -6 rule add pref 30000 from 2001:db8:42::2 lookup 1000",
                      persist_cmd)
        self.assertIn("ip -6 route add ::/1 dev wg-warp", persist_cmd)

    def test_protect_443_peers_not_routed_full_v2(self):
        """FULL v2 (17.12.2026): established-пиры :443 и наш IP больше НЕ
        попадают в host-маршруты — их защиту несёт генерический from-rule
        (from <node_ip> → table 1000), а весь новый исходящий трафик
        (mtr/curl/freedom) идёт за CF (просьба владельца: никаких узлов
        провайдера в mtr -rwzbc)."""
        resp = _FakeResponses(self._base_rules())
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertTrue(ok)
        # ss-снятие пиров больше не выполняется (from-rule закрывает всё)
        self.assertFalse(any("ss -tn state established" in c
                             for c in resp.calls), resp.calls)
        # оба :443-пира из фикстуры — НЕ в маршрутах
        protect_calls = [c for c in resp.calls if "ip route replace" in c]
        self.assertFalse(any("198.51.100.7/32" in c for c in protect_calls),
                         protect_calls)
        self.assertFalse(any("203.0.113.9/32" in c for c in protect_calls),
                         protect_calls)
        # но from-rule ноды — есть (генерическая защита входящих)
        self.assertTrue(any("ip rule add pref 30000 from 93.184.216.34 "
                            "lookup 1000" in c for c in resp.calls), resp.calls)

    def _cascade_rules(self, transit_ok=True):
        """База + каскадный exit: probe видит awg0 с подсетями, транзит
        применяется и подтверждается (AWGC_TR_OK) — до и после рестарта."""
        rules = self._base_rules()
        rules.append(("ip link show awg0",
                      "AWGC_V4=172.16.91.0/24\nAWGC_V6=fd66:66:91::/64\n", 0))
        rules.append(("echo AWGC_TR_OK",
                      ("AWGC_TR_OK\n" if transit_ok else "AWGC_TR_NO\n"), 0))
        return rules

    def test_awg_cascade_exit_transit_applied_persisted_restartproof(self):
        """Каскад-exit (инцидент 18.12.2026): probe → транзит awg0→wg-warp
        ДО FULL (порядок в потоке команд) → подсети в персистентности
        (PostUp c -I FORWARD 1 / PostDown c -D) → транзит в рестарт-пруфе
        (AWGC_TR_OK после systemctl restart)."""
        resp = _FakeResponses(self._cascade_rules())
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertTrue(ok)
        calls = resp.calls
        # probe выполнен, транзит применён ДО FULL-сплитов
        self.assertGreaterEqual(self._first_idx(resp, "ip link show awg0"), 0)
        tr_idx = self._first_idx(resp, "iptables -I FORWARD 1 -i awg0")
        full_idx = self._first_idx(resp, "ip route add 0.0.0.0/1")
        self.assertGreaterEqual(tr_idx, 0)
        self.assertLess(tr_idx, full_idx,
                        "транзит обязан вставать ДО FULL (окно чёрной дыры)")
        # подсети каскада в живом apply и в персистентности
        self.assertTrue(any("-s 172.16.91.0/24 -o wg-warp -j MASQUERADE" in c
                            for c in calls), calls)
        persist_calls = [c for c in calls if "PERSIST_OK" in c]
        self.assertTrue(persist_calls)
        self.assertIn("-I FORWARD 1 -i awg0 -o wg-warp", persist_calls[0])
        self.assertIn("-s fd66:66:91::/64 -o wg-warp -j MASQUERADE",
                      persist_calls[0])
        # PostDown в персистентности чистит транзит
        self.assertIn("-D FORWARD -i awg0 -o wg-warp -j ACCEPT",
                      persist_calls[0])
        # рестарт-пруф проверил транзит ПОСЛЕ рестарта
        restart_idx = self._first_idx(resp, "systemctl restart wg-quick@wg-warp")
        tr_check_after = [i for i, c in enumerate(calls)
                          if "echo AWGC_TR_OK" in c and i > restart_idx]
        self.assertTrue(tr_check_after,
                        "транзит обязан перепроверяться после рестарта")

    def test_awg_cascade_transit_fail_aborts_before_full(self):
        """Каскад-exit, транзит не подтверждён (AWGC_TR_NO) → STOP ДО FULL:
        ни сплитов, ни персистентности — каскад не тронут (FULL ослепил бы
        его), связь ноды цела."""
        resp = _FakeResponses(self._cascade_rules(transit_ok=False))
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertFalse(ok)
        calls = resp.calls
        self.assertFalse(any("ip route add 0.0.0.0/1" in c for c in calls),
                         calls)
        self.assertFalse(any("PERSIST_OK" in c for c in calls), calls)
        self.assertFalse(any("systemctl restart" in c for c in calls), calls)

    def test_plain_node_probe_none_no_transit(self):
        """Обычная нода (probe → AWGC_NONE): транзит не применяется,
        установка идёт классическим путём (регресс-гард безкаскадного пути)."""
        resp = _FakeResponses(self._base_rules())
        wr = self._load(resp)
        with patch.object(wr.time, "sleep", lambda *_: None):
            ok = wr.warp_remote_install(_NODE_HOST, quiet=True)
        self.assertTrue(ok)
        self.assertFalse(any("iptables -I FORWARD 1 -i awg0" in c
                             for c in resp.calls), resp.calls)
        # probe всё же выполнен (детект обязателен на каждом install)
        self.assertGreaterEqual(self._first_idx(resp, "ip link show awg0"), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
