"""Unit-тесты УСИЛЕННОГО режима каскада Mieru — mita egress → SOCKS5 → Xray.

Покрывают контракт режима «egress» (chimera/modules/mieru_cascade_egress.py):
  • mita_egress_json — блок egress для server.json mita ДОСЛОВНО в формате
    hybrid_addon.build_mita_config (proxies SOCKS5_PROXY_PROTOCOL + rules
    PROXY *; та же схема прошла прод гибрида);
  • xray_egress_config — socks-in на loopback с udp=true (нюанс-1: SOCKS5
    UDP-ассоциации разрешены) и единственным egress-outbound: VLESS
    (reality/xhttp/xhttp_reality по vless://-ссылке) или freedom+fwmark
    (нюанс-2: метка приходит ИЗВНЕ, из живых ip rule — хардкода нет);
  • parse_vless_link — три формы ссылок + мусор;
  • awg_preflight — fwmark из живых ip rule: правило+таблица с default
    via awg1; отсутствие интерфейса/правил → блок; расхождение с
    константой awg-каскада → warn, живая метка главнее;
  • _ntp_gate — жёсткий гейт времени: offset > 2 мин → блок (требование
    задачи: mieru критичен к расхождению часов), 30с–2мин → предупреждение,
    до 30с → ок; несинхронизирован → установка chrony и перепроверка;
  • apply_egress — порядок транзакции: xray-инстанс enable --now +
    selftest ДО mita-restart с egress; mita не поднялся → откат
    server.json из бэкапа .pre-egress; NTP-провал → apply отменён;
  • stop_egress — disable --now xray + перегенерация mita-конфига БЕЗ
    egress + освобождение socks-порта;
  • mieru_cascade._teardown_other_modes — нюанс-3: переключение режимов
    гасит сервисы прежнего (realm/hop) ДО старта нового.
"""
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from chimera.modules import mieru_cascade_egress as emod
from chimera.modules import mieru_cascade
from chimera.modules.mieru import _build_server_config


def _run_ok(stdout=""):
    r = MagicMock()
    r.returncode = 0
    r.stdout = stdout
    return r


def _run_fail(stdout=""):
    r = MagicMock()
    r.returncode = 1
    r.stdout = stdout
    return r


_UUID = "12345678-1234-1234-1234-123456789abc"
_VLESS_LINK = (f"vless://{_UUID}@198.51.100.20:443"
               "?type=tcp&security=reality&pbk=PUBKEY&sid=abcd1234"
               "&sni=exit.example.com&fp=chrome&flow=xtls-rprx-vision"
               "#exit-node")


def _mk_st(transport="vless", applied=False, socks_port=0):
    node = emod.parse_vless_link(_VLESS_LINK)
    return {
        "mode": "egress",
        "role": "entry" if applied else "",
        "egress": {
            "transport": transport, "socks_port": socks_port,
            "vless_link": _VLESS_LINK if transport == "vless" else "",
            "vless": node if transport == "vless" else {},
            "awg": {"mark": None, "table": None},
            "applied": applied,
        },
    }


class TestMitaEgressJson(unittest.TestCase):
    """Блок egress — формат hybrid_addon (проверен продом гибрида)."""

    def test_structure(self):
        e = emod.mita_egress_json(24131)
        self.assertEqual(e["proxies"][0]["name"], "xray-egress")
        self.assertEqual(e["proxies"][0]["protocol"],
                         "SOCKS5_PROXY_PROTOCOL")
        self.assertEqual(e["proxies"][0]["host"], "127.0.0.1")
        self.assertEqual(e["proxies"][0]["port"], 24131)
        rule = e["rules"][0]
        self.assertEqual(rule["ipRanges"], ["*"])
        self.assertEqual(rule["domainNames"], ["*"])
        self.assertEqual(rule["action"], "PROXY")
        self.assertEqual(rule["proxyNames"], ["xray-egress"])


class TestBuildServerConfigEgress(unittest.TestCase):
    """Опциональное поле egress в генераторе server.json (mieru.py)."""

    def _users(self):
        return [{"username": "u1", "password": "p1"}]

    def test_with_egress_field(self):
        eg = emod.mita_egress_json(24131)
        cfg = _build_server_config(self._users(), 2012, 2012, "TCP",
                                   egress=eg)
        self.assertEqual(cfg["egress"], eg)

    def test_without_egress_no_field(self):
        cfg = _build_server_config(self._users(), 2012, 2012, "TCP")
        self.assertNotIn("egress", cfg)

    def test_with_pattern_and_egress(self):
        eg = emod.mita_egress_json(24131)
        cfg = _build_server_config(
            self._users(), 2012, 2012, "TCP",
            traffic_pattern={"nonce": {}}, egress=eg)
        self.assertIn("trafficPattern", cfg)
        self.assertEqual(cfg["egress"], eg)


class TestXrayEgressConfig(unittest.TestCase):
    """Конфиг отдельного Xray-инстанса: socks-in (udp=true!) + egress-out."""

    NODE = {"host": "198.51.100.20", "port": 443, "uuid": _UUID,
            "pubkey": "PUBKEY", "shortid": "abcd1234",
            "sni": "exit.example.com", "fp": "chrome",
            "flow": "xtls-rprx-vision", "proto": "reality",
            "path": "/", "xhttp_mode": "stream-up"}

    def test_vless_inbound_udp_true(self):
        # нюанс-1: SOCKS5-инбаунд обязан разрешать UDP-ассоциации
        cfg = emod.xray_egress_config("vless", 24131,
                                      vless_node=self.NODE)
        inbound = cfg["inbounds"][0]
        self.assertEqual(inbound["listen"], "127.0.0.1")
        self.assertEqual(inbound["port"], 24131)
        self.assertEqual(inbound["protocol"], "socks")
        self.assertEqual(inbound["settings"]["auth"], "noauth")
        self.assertIs(inbound["settings"]["udp"], True)

    def test_vless_outbound_reality(self):
        cfg = emod.xray_egress_config("vless", 24131,
                                      vless_node=self.NODE)
        out = cfg["outbounds"][0]
        self.assertEqual(out["protocol"], "vless")
        user = out["settings"]["vnext"][0]["users"][0]
        self.assertEqual(user["id"], _UUID)
        self.assertEqual(user["encryption"], "none")
        self.assertEqual(user["flow"], "xtls-rprx-vision")
        self.assertEqual(out["settings"]["vnext"][0]["address"],
                         "198.51.100.20")
        rs = out["streamSettings"]["realitySettings"]
        self.assertEqual(rs["publicKey"], "PUBKEY")
        self.assertEqual(rs["shortId"], "abcd1234")
        self.assertEqual(rs["serverName"], "exit.example.com")
        self.assertEqual(out["streamSettings"]["security"], "reality")
        # routing: инбаунд → единственный egress-outbound
        rule = cfg["routing"]["rules"][0]
        self.assertEqual(rule["inboundTag"], ["socks-mieru-egress"])
        self.assertEqual(rule["outboundTag"], "egress-out")

    def test_vless_xhttp_tls(self):
        node = dict(self.NODE, proto="xhttp", path="/xh", sni="ex.com")
        cfg = emod.xray_egress_config("vless", 24131, vless_node=node)
        ss = cfg["outbounds"][0]["streamSettings"]
        self.assertEqual(ss["network"], "xhttp")
        self.assertEqual(ss["security"], "tls")
        self.assertEqual(ss["xhttpSettings"]["path"], "/xh")
        self.assertEqual(ss["tlsSettings"]["serverName"], "ex.com")

    def test_vless_xhttp_reality(self):
        node = dict(self.NODE, proto="xhttp_reality")
        cfg = emod.xray_egress_config("vless", 24131, vless_node=node)
        ss = cfg["outbounds"][0]["streamSettings"]
        self.assertEqual(ss["security"], "reality")
        self.assertIn("realitySettings", ss)

    def test_awg_freedom_mark_passed_not_hardcoded(self):
        # нюанс-2: метка приходит аргументом (из живых ip rule),
        # в конфиге — sockopt.mark streamSettings
        cfg = emod.xray_egress_config("awg", 24131, mark=0x8200)
        out = cfg["outbounds"][0]
        self.assertEqual(out["protocol"], "freedom")
        self.assertEqual(out["streamSettings"]["sockopt"]["mark"], 0x8200)
        self.assertNotIn("vnext", json.dumps(out))
        cfg2 = emod.xray_egress_config("awg", 24131, mark=0x9100)
        self.assertEqual(
            cfg2["outbounds"][0]["streamSettings"]["sockopt"]["mark"],
            0x9100)

    def test_blackhole_fallback_present(self):
        cfg = emod.xray_egress_config("vless", 24131,
                                      vless_node=self.NODE)
        tags = [o.get("tag") for o in cfg["outbounds"]]
        self.assertIn("block", tags)

    def test_unit_text(self):
        t = emod.xray_unit_text()
        self.assertIn("ExecStart=/usr/local/bin/xray run -c "
                      "/etc/mieru-cascade/xray-egress.json", t)
        self.assertIn("User=xray", t)
        self.assertIn("CAP_NET_ADMIN", t)     # SO_MARK для AWG-ветки
        self.assertIn("Restart=on-failure", t)
        self.assertIn("NoNewPrivileges=true", t)


class TestParseVlessLink(unittest.TestCase):
    """Парсер vless:// (формат сверен с _core.parse_vless_link)."""

    def test_reality(self):
        n = emod.parse_vless_link(_VLESS_LINK)
        self.assertEqual(n["host"], "198.51.100.20")
        self.assertEqual(n["port"], 443)
        self.assertEqual(n["uuid"], _UUID)
        self.assertEqual(n["pubkey"], "PUBKEY")
        self.assertEqual(n["shortid"], "abcd1234")
        self.assertEqual(n["sni"], "exit.example.com")
        self.assertEqual(n["proto"], "reality")
        self.assertEqual(n["flow"], "xtls-rprx-vision")

    def test_xhttp_reality(self):
        link = (f"vless://{_UUID}@198.51.100.20:8443"
                "?type=xhttp&security=reality&mode=stream-up&pbk=P&sid=S"
                "&sni=ex.com&fp=chrome#x")
        n = emod.parse_vless_link(link)
        self.assertEqual(n["proto"], "xhttp_reality")
        self.assertEqual(n["xhttp_mode"], "stream-up")

    def test_xhttp_tls(self):
        link = (f"vless://{_UUID}@198.51.100.20:8443"
                "?type=xhttp&security=tls&path=/aa&mode=packet-up&sni=e.c#x")
        n = emod.parse_vless_link(link)
        self.assertEqual(n["proto"], "xhttp")
        self.assertEqual(n["path"], "/aa")
        self.assertEqual(n["xhttp_mode"], "packet-up")

    def test_bad_link(self):
        self.assertIsNone(emod.parse_vless_link("not a link"))
        self.assertIsNone(emod.parse_vless_link("vless://no-at-sign"))
        self.assertIsNone(emod.parse_vless_link(
            "vless://not-uuid@198.51.100.20:443?security=reality"))
        self.assertIsNone(emod.parse_vless_link(""))


class TestAwgPreflight(unittest.TestCase):
    """fwmark из живых ip rule (нюанс-2: никакого хардкода метки)."""

    def _run_router(self, rules_text, route_text, link_rc=0):
        def fake_run(cmd, capture=False, check=False, timeout=None):
            key = " ".join(cmd[:2])
            if key == "ip link":
                return _run_ok("") if link_rc == 0 else _run_fail("")
            if key == "ip rule":
                return _run_ok(rules_text)
            if key == "ip route":
                return _run_ok(route_text)
            return _run_ok("")
        return fake_run

    def test_mark_from_live_rule(self):
        rules = ("0:\tfrom all lookup local\n"
                 "32765:\tfrom all fwmark 0x8200 lookup 2000\n")
        route = ("default via 172.16.61.1 dev awg1\n"
                 "172.16.61.0/24 dev awg1 scope link\n")
        with patch.object(emod, "_run",
                          side_effect=self._run_router(rules, route)), \
                patch.object(emod, "_awg_fwmark_constant",
                             return_value=0x8200):
            ok, info = emod.awg_preflight()
        self.assertTrue(ok)
        self.assertEqual(info["mark"], 0x8200)
        self.assertEqual(info["table"], 2000)
        self.assertEqual(info["warn"], "")

    def test_no_awg_iface(self):
        rules = "0:\tfrom all lookup local\n"
        with patch.object(emod, "_run",
                          side_effect=self._run_router(rules, "",
                                                       link_rc=1)):
            ok, info = emod.awg_preflight()
        self.assertFalse(ok)
        self.assertIn("awg1", info["err"])

    def test_no_fwmark_rules(self):
        rules = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n"
        with patch.object(emod, "_run",
                          side_effect=self._run_router(rules, "")):
            ok, info = emod.awg_preflight()
        self.assertFalse(ok)
        self.assertIn("fwmark", info["err"])

    def test_table_without_awg_default(self):
        rules = "32765:\tfrom all fwmark 0x8200 lookup 2000\n"
        route = "default via 10.0.0.1 dev eth0\n"
        with patch.object(emod, "_run",
                          side_effect=self._run_router(rules, route)):
            ok, info = emod.awg_preflight()
        self.assertFalse(ok)

    def test_mark_mismatch_constant_warn_live_wins(self):
        rules = "32765:\tfrom all fwmark 0x9100 lookup 2100\n"
        route = "default via 172.16.61.1 dev awg1\n"
        with patch.object(emod, "_run",
                          side_effect=self._run_router(rules, route)), \
                patch.object(emod, "_awg_fwmark_constant",
                             return_value=0x8200):
            ok, info = emod.awg_preflight()
        self.assertTrue(ok)
        self.assertEqual(info["mark"], 0x9100)
        self.assertIn("живая метка", info["warn"])

    def test_parse_ip_rules(self):
        text = ("0:\tfrom all lookup local\n"
                "32765:\tfrom all fwmark 0x8200 lookup 2000\n"
                "32764:\tfrom all fwmark 33024 lookup 2001\n")
        out = emod._parse_ip_rules(text)
        self.assertIn((0x8200, 2000), out)
        self.assertIn((33024, 2001), out)
        self.assertEqual(len(out), 2)


class TestNtpGate(unittest.TestCase):
    """Жёсткий гейт времени (требование задачи: не более 2 минут)."""

    def test_offset_over_2min_blocks(self):
        with patch("chimera.modules.mieru_stats._ntp_status",
                   return_value=(True, "синхронизирован", 130_000.0)):
            ok, line = emod._ntp_gate()
        self.assertFalse(ok)
        self.assertIn("КРИТИЧНО", line)
        self.assertIn("2 мин", line)

    def test_offset_45sec_warns_but_passes(self):
        with patch("chimera.modules.mieru_stats._ntp_status",
                   return_value=(True, "синхронизирован", 45_000.0)):
            ok, line = emod._ntp_gate()
        self.assertTrue(ok)
        self.assertTrue(line.startswith("⚠"))

    def test_offset_small_ok(self):
        with patch("chimera.modules.mieru_stats._ntp_status",
                   return_value=(True, "синхронизирован (NTP)", 3_000.0)):
            ok, line = emod._ntp_gate()
        self.assertTrue(ok)
        self.assertNotIn("⚠", line)

    def test_not_synced_installs_chrony_and_rechecks(self):
        states = [(False, "НЕ синхронизирован!", 0.0),
                  (True, "синхронизирован", 1_000.0)]
        with patch("chimera.modules.mieru_stats._ntp_status",
                   side_effect=states), \
                patch("chimera.modules.mieru._ensure_time_sync") as ensure:
            ok, _line = emod._ntp_gate()
        self.assertTrue(ok)
        ensure.assert_called_once()


class TestApplyEgress(unittest.TestCase):
    """apply_egress: порядок транзакции + откат (нюанс-1/3, NTP-гейт)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self._mita_cfg = self.tmp / "server.json"
        self._mita_cfg.write_text('{"old": true}', encoding="utf-8")
        # фейковые бинарники (проверки .exists() в apply/stop)
        (self.tmp / "xray").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.tmp / "mita").write_text("#!/bin/sh\n", encoding="utf-8")
        self._patches = [
            patch.object(emod, "_EGRESS_CONF", self.tmp / "xray.json"),
            patch.object(emod, "_EGRESS_UNIT", self.tmp / "xray.service"),
            patch.object(emod, "_MITA_CFG", self._mita_cfg),
            patch.object(emod, "_MITA_CFG_BAK", self.tmp / "server.bak"),
            patch.object(emod, "_XRAY_BIN", self.tmp / "xray"),
            patch.object(emod, "_validate_xray_conf", return_value=True),
            patch.object(emod, "_selftest_socks5", return_value=True),
            patch.object(emod, "_ntp_gate", return_value=(True, "NTP ok")),
            patch.object(emod, "_probe_tcp", return_value=20),
            patch.object(emod, "state_save"),
            patch.object(emod, "port_register", return_value=(True, "")),
            patch("chimera.modules.mieru_cascade._teardown_other_modes"),
            patch("chimera.modules.mieru._is_installed", return_value=True),
            patch("chimera.modules.mieru._MITA_BIN", self.tmp / "mita"),
            patch("chimera.modules.mieru.proto_load_state",
                  return_value={"users": [{"username": "u1",
                                           "password": "p1"}],
                                "port_start": 2012, "port_end": 2012,
                                "protocol": "TCP",
                                "traffic_preset": "basic"}),
            patch("chimera.modules.mieru._apply_server_config",
                  return_value=None),
            patch("chimera.modules.mieru._pause"),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def _run_with(self, is_active_mita="active"):
        calls = []

        def fake_run(cmd, capture=False, check=False, timeout=None):
            calls.append(list(cmd))
            key = " ".join(cmd[:2])
            if key == "systemctl is-active":
                # mita active; xray-инстанс может быть чем угодно
                if cmd[2] == "mita":
                    return _run_ok(is_active_mita)
                return _run_ok("active")
            return _run_ok("")

        return calls, fake_run

    def test_apply_happy_path_order(self):
        st = _mk_st()
        calls, fake = self._run_with("active")
        with patch.object(emod, "_run", side_effect=fake), \
                patch("sys.stdout", new_callable=io.StringIO):
            ok = emod.apply_egress(st)
        self.assertTrue(ok)
        self.assertTrue(st["egress"]["applied"])
        self.assertEqual(st["role"], "entry")
        joined = [" ".join(c) for c in calls]
        # нюанс-3: прежний режим погашен ДО mita-egress
        mieru_cascade._teardown_other_modes.assert_called_once()
        self.assertEqual(
            mieru_cascade._teardown_other_modes.call_args.kwargs.get("keep"),
            "egress")
        # порядок: xray-инстанс стартует ДО рестарта mita с egress
        self.assertLess(
            joined.index("systemctl enable mieru-cascade-xray"),
            joined.index("systemctl restart mita"))
        # mita-конфиг с egress применён (бэкап сделан)
        import chimera.modules.mieru as mieru_mod
        cfg_applied = mieru_mod._apply_server_config.call_args.args[0]
        self.assertIn("egress", cfg_applied)
        self.assertEqual(cfg_applied["egress"]["proxies"][0]["port"],
                         st["egress"]["socks_port"])
        self.assertTrue((self.tmp / "server.bak").exists())

    def test_apply_mita_dead_rolls_back(self):
        st = _mk_st()
        calls, fake = self._run_with("failed")
        with patch.object(emod, "_run", side_effect=fake), \
                patch("sys.stdout", new_callable=io.StringIO):
            ok = emod.apply_egress(st)
        self.assertFalse(ok)
        self.assertFalse(st["egress"]["applied"])
        # откат восстановил прежний server.json из бэкапа
        self.assertEqual(self._mita_cfg.read_text(encoding="utf-8"),
                         '{"old": true}')

    def test_apply_ntp_block(self):
        with patch.object(emod, "_ntp_gate",
                          return_value=(False, "КРИТИЧНО: 999 сек")):
            with patch("sys.stdout", new_callable=io.StringIO):
                ok = emod.apply_egress(_mk_st())
        self.assertFalse(ok)

    def test_apply_no_mita(self):
        with patch("chimera.modules.mieru._is_installed",
                   return_value=False):
            with patch("sys.stdout", new_callable=io.StringIO):
                ok = emod.apply_egress(_mk_st())
        self.assertFalse(ok)

    def test_apply_bad_vless_link(self):
        st = _mk_st()
        st["egress"]["vless_link"] = "vless://garbage"
        with patch("sys.stdout", new_callable=io.StringIO):
            ok = emod.apply_egress(st)
        self.assertFalse(ok)

    def test_apply_selftest_fail_stops_unit(self):
        calls, fake = self._run_with("active")
        with patch.object(emod, "_selftest_socks5", return_value=False), \
                patch.object(emod, "_run", side_effect=fake), \
                patch("sys.stdout", new_callable=io.StringIO):
            ok = emod.apply_egress(_mk_st())
        self.assertFalse(ok)
        joined = [" ".join(c) for c in calls]
        # egress НЕ применён к mita: xray-инстанс погашен, mita не тронут
        self.assertIn("systemctl disable --now mieru-cascade-xray", joined)
        self.assertNotIn("systemctl restart mita", joined)


class TestStopEgress(unittest.TestCase):
    """Деактивация: disable --now + mita без egress + порт освобождён."""

    def test_stop_egress(self):
        st = _mk_st(applied=True, socks_port=24131)
        calls = []

        def fake_run(cmd, capture=False, check=False, timeout=None):
            calls.append(list(cmd))
            return _run_ok("active")

        with tempfile.TemporaryDirectory() as td:
            mita_bin = Path(td) / "mita"
            mita_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            with patch.object(emod, "_run", side_effect=fake_run), \
                    patch.object(emod, "ufw_close_port") as ufw, \
                    patch.object(emod, "port_unregister") as unreg, \
                    patch.object(emod, "state_save"), \
                    patch.object(emod, "_MITA_CFG_BAK",
                                 Path(td) / "nonexistent"), \
                    patch.object(emod, "_rebuild_mita_config",
                                 return_value=True) as rebuild, \
                    patch("chimera.modules.mieru._MITA_BIN", mita_bin), \
                    patch("chimera.modules.mieru.proto_load_state",
                          return_value={"users": [], "port_start": 2012,
                                        "port_end": 2012, "protocol": "TCP",
                                        "traffic_preset": "basic"}), \
                    patch("sys.stdout", new_callable=io.StringIO):
                emod.stop_egress(st)
        joined = [" ".join(c) for c in calls]
        self.assertIn("systemctl disable --now mieru-cascade-xray", joined)
        ufw.assert_called_once_with(24131, "tcp", "mieru_cascade")
        unreg.assert_called_once_with("mieru_cascade", port=24131)
        # mita перегенерирован БЕЗ egress
        self.assertIsNone(rebuild.call_args.kwargs.get("with_egress"))
        self.assertFalse(st["egress"]["applied"])


class TestTeardownOtherModes(unittest.TestCase):
    """Нюанс-3: переключение режимов гасит сервисы прежнего ДО старта."""

    def test_realm_mode_calls_stop_realm(self):
        st = _mk_st()
        st["mode"] = "egress"
        with patch("chimera.modules.mieru_cascade_egress.stop_egress") as stop:
            mieru_cascade._teardown_other_modes(st, keep="realm")
        stop.assert_called_once()

    def test_egress_mode_calls_stop_realm_when_switching(self):
        st = {"mode": "realm",
              "realm": {"applied": True, "listen_start": 2012,
                        "listen_end": 2012, "protocol": "TCP",
                        "exits": []}}
        with patch("chimera.modules.mieru_cascade_realm.stop_realm") as stop:
            mieru_cascade._teardown_other_modes(st, keep="egress")
        stop.assert_called_once()

    def test_same_mode_noop(self):
        st = _mk_st(applied=True)
        with patch("chimera.modules.mieru_cascade_egress.stop_egress") as stop:
            mieru_cascade._teardown_other_modes(st, keep="egress")
        stop.assert_not_called()

    def test_hop_mode_stops_units_and_rules(self):
        st = {"mode": "hop", "role": "entry",
              "exits": [{"id": "exit-1-de", "label": "de"}]}
        with patch.object(mieru_cascade, "_stop_units") as stopu, \
                patch.object(mieru_cascade, "_strip_rules") as strip, \
                patch.object(mieru_cascade, "_b4set_destroy"), \
                patch.object(mieru_cascade, "_ROUTING_SH",
                             Path(tempfile.mkdtemp()) / "routing.sh"), \
                patch.object(mieru_cascade, "state_save"):
            mieru_cascade._teardown_other_modes(st, keep="realm")
        stopu.assert_called_once()
        strip.assert_called_once()
        self.assertEqual(st["role"], "")


class TestEgressHealth(unittest.TestCase):
    """Пробы egress: юниты + selftest туннеля; self-healing рестарт."""

    def test_health_ok(self):
        st = _mk_st(applied=True, socks_port=24131)
        with patch.object(emod, "_run", return_value=_run_ok("active")), \
                patch.object(emod, "_selftest_socks5", return_value=True), \
                patch("sys.stdout", new_callable=io.StringIO):
            r = emod.egress_health(st, verbose=True)
        self.assertTrue(r["ok"])
        self.assertEqual(r["checked"], 1)

    def test_health_dead_unit_restarts(self):
        st = _mk_st(applied=True, socks_port=24131)
        calls = []

        def fake_run(cmd, capture=False, check=False, timeout=None):
            calls.append(list(cmd))
            return _run_ok("failed")

        with patch.object(emod, "_run", side_effect=fake_run), \
                patch.object(emod, "_selftest_socks5", return_value=False), \
                patch("sys.stdout", new_callable=io.StringIO):
            r = emod.egress_health(st, verbose=True)
        self.assertFalse(r["ok"])
        joined = [" ".join(c) for c in calls]
        self.assertIn("systemctl restart mieru-cascade-xray", joined)

    def test_not_applied_no_probes(self):
        st = _mk_st(applied=False)
        with patch.object(emod, "_run") as run:
            r = emod.egress_health(st)
        run.assert_not_called()
        self.assertEqual(r["checked"], 0)


class TestEgressMenuSmoke(unittest.TestCase):
    """Дым подменю: Q → False (выход в диспетчер)."""

    def test_menu_quit(self):
        with patch.object(emod, "state_load", return_value=_mk_st()), \
                patch.object(emod, "proto_ask", return_value="q"), \
                patch.object(emod, "_run", return_value=_run_ok("inactive")), \
                patch.object(emod, "_ntp_gate", return_value=(True, "NTP ok")), \
                patch.object(emod, "os"), \
                patch("sys.stdout", new_callable=io.StringIO):
            rc = emod.do_egress_menu()
        self.assertIs(rc, False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
