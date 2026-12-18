#!/usr/bin/env python3
"""
tests/test_entry_balancer.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/entry_balancer.py — балансир входов
(мульти-нодовые клиентские конфиги с автовыбором).

Слои:
  1. Реестр: state_load/state_save (roundtrip на tmp, дефолты, выживание
     чужих ключей), new_node/new_group шаблоны, proto_ready-валидация,
     group_members_resolved, master_group.
  2. Ссылки: vless:// / mierus:// / hysteria2:// (готовность, формат,
     неполные ноды → None).
  3. Сбор параметров: collect_raw_state (state.json+users+mita+awg →
     предзаполненная нода; SNI-логика Mode B + AWG exit; толерантность
     к формату users; portRange).
  4. Генераторы:
       sing-box JSON — urltest/selector/master/mieru/wireguard(+amnezia
       верхним уровнем)/hysteria2/domain_resolver; fallback/loadbalance →
       selector + честный warning; пустой флот → отказ.
       mihomo YAML — валидный YAML, типы proxies, группы
       select/url-test/fallback/load-balance (+стратегии), REALITY-рецепт B,
       amnezia-option, MATCH-правило.
       Xray JSON — balancers leastPing/random (override xray_strategy),
       vless-only (mieru/awg исключены с warning), routing balancerTag.
       base64 — декодируется в vless:// + mierus:// ссылки.
  5. Экспорт: export_all пишет файлы в tmp-каталог.
  6. Пробы: probe_node (mock socket, AWG → UDP-заглушка).
  7. SSH-сбор: ssh_collect (mock subprocess: аргументы sshpass -e без
     пароля в argv, таймаут, кривой ответ, успех).
  8. TUI: главный экран рендерится с рамками, меню добавления ноды
     выходит по EOF, карточка ноды рендерится.

Фикстуры — TEST-NET (198.51.100.0/24, 203.0.113.0/24) и doc-домены
example.com (leak_guard-гигиена проекта).
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import base64
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import entry_balancer as eb  # noqa: E402


# ─────────────────────────────────────────────────────────────────────────────
#  Фикстуры (TEST-NET / doc-домены)
# ─────────────────────────────────────────────────────────────────────────────
def _mk_node(label: str, host: str, protos: tuple = ("vless",)) -> dict:
    n = eb.new_node(label, host)
    if "vless" in protos:
        n["vless"] = {
            "enabled": True, "port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "pbk": "PBK_UNIT_TEST", "sid": "0a1b",
            "sni": f"{label.lower()}.example.com", "fp": "chrome",
            "flow": "xtls-rprx-vision",
        }
    if "mieru" in protos:
        n["mieru"] = {"enabled": True, "port": 2012, "username": "user",
                      "password": "mipass"}
    if "awg" in protos:
        n["awg"] = {
            "enabled": True, "port": 45915,
            "private_key": "CLPRIV=", "public_key": "SRVPUB=",
            "address_v4": "172.16.83.3/32", "address_v6": "fd66:66:83::3/128",
            "dns": "1.1.1.1", "mtu": 1280, "keepalive": 25,
            "obfuscation": {"jc": 5, "jmin": 86, "jmax": 287,
                            "s1": 75, "s2": 125, "h1": "1-2"},
        }
    if "hysteria2" in protos:
        n["hysteria2"] = {"enabled": True, "port": 8443, "password": "h2pass",
                          "sni": "h2.example.com", "obfs": "salamander",
                          "obfs_password": "obpass", "insecure": False}
    return n


def _mk_state() -> dict:
    n1 = _mk_node("Msk", "198.51.100.10", ("vless", "mieru"))
    n2 = _mk_node("Spb", "198.51.100.20", ("vless", "awg", "hysteria2"))
    g1 = eb.new_group("VLESS Auto", "urltest")
    g1["members"] = [f"{n1['id']}:vless", f"{n2['id']}:vless"]
    g2 = eb.new_group("AWG Auto", "urltest")
    g2["members"] = [f"{n2['id']}:awg"]
    g3 = eb.new_group("RR", "loadbalance")
    g3["members"] = [f"{n1['id']}:vless", f"{n2['id']}:vless"]
    g4 = eb.new_group("FB", "fallback")
    g4["members"] = [f"{n2['id']}:vless"]
    gsel = eb.new_group("Ручной", "select")
    gsel["members"] = [f"{n1['id']}:vless"]
    return {
        "nodes": [n1, n2],
        "groups": [g1, g2, g3, g4, gsel],
        "settings": eb._default_settings(),
    }


# ═════════════════════════════════════════════════════════════════════════════
#  1. РЕЕСТР
# ═════════════════════════════════════════════════════════════════════════════
class TestRegistry(unittest.TestCase):

    def test_state_roundtrip_and_foreign_keys(self):
        with patch.object(eb, "_STATE_FILE",
                          Path("/tmp/entry-balancer-test-1.json")):
            eb._STATE_FILE.unlink(missing_ok=True)
            st = _mk_state()
            st["settings"]["custom_extra"] = "keep-me"
            self.assertTrue(eb.state_save(st))
            loaded = eb.state_load()
            self.assertEqual(len(loaded["nodes"]), 2)
            self.assertEqual(len(loaded["groups"]), 5)
            # чужие ключи настроек выживают
            self.assertEqual(loaded["settings"].get("custom_extra"), "keep-me")
            # дефолты на месте
            self.assertEqual(loaded["settings"]["url"], eb.DEF_URL)
            eb._STATE_FILE.unlink(missing_ok=True)

    def test_state_load_broken_file(self):
        with patch.object(eb, "_STATE_FILE",
                          Path("/tmp/entry-balancer-test-2.json")):
            eb._STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
            eb._STATE_FILE.write_text("{not json")
            st = eb.state_load()
            self.assertEqual(st["nodes"], [])
            self.assertEqual(st["settings"]["interval"], eb.DEF_INTERVAL)
            eb._STATE_FILE.unlink(missing_ok=True)

    def test_new_node_template(self):
        n = eb.new_node("L", "example.org")
        self.assertTrue(n["enabled"])
        self.assertFalse(n["vless"]["enabled"])
        self.assertEqual(n["awg"]["port"], 51820)
        for proto in eb.PROTOS:
            self.assertIn(proto, n)

    def test_new_group_type_normalization(self):
        g = eb.new_group("X", "bogus")
        self.assertEqual(g["type"], "urltest")
        self.assertEqual(g["interval"], eb.DEF_INTERVAL)
        self.assertEqual(g["tolerance"], eb.DEF_TOLERANCE)

    def test_proto_ready_matrix(self):
        n = _mk_node("M", "198.51.100.10", ("vless", "awg"))
        self.assertTrue(eb.proto_ready(n, "vless"))
        self.assertTrue(eb.proto_ready(n, "awg"))
        self.assertFalse(eb.proto_ready(n, "mieru"))
        self.assertFalse(eb.proto_ready(n, "hysteria2"))
        # выключенная нода гасит всё
        n2 = _mk_node("X", "198.51.100.11", ("vless",))
        n2["enabled"] = False
        self.assertFalse(eb.proto_ready(n2, "vless"))
        # неполный vless (нет pbk)
        n3 = _mk_node("Y", "198.51.100.12", ("vless",))
        n3["vless"]["pbk"] = ""
        self.assertFalse(eb.proto_ready(n3, "vless"))
        # неполный awg (нет приватного ключа)
        n4 = _mk_node("Z", "198.51.100.13", ("awg",))
        n4["awg"]["private_key"] = ""
        self.assertFalse(eb.proto_ready(n4, "awg"))

    def test_group_members_resolved(self):
        st = _mk_state()
        g = st["groups"][0]
        pairs = eb.group_members_resolved(st, g)
        self.assertEqual(len(pairs), 2)
        self.assertEqual({p for _, p in pairs}, {"vless"})
        # висячая ссылка игнорируется
        g["members"].append("nobody:vless")
        self.assertEqual(len(eb.group_members_resolved(st, g)), 2)
        # нерабочий протокол члена не проходит (у msk awg выключен)
        g["members"].append(f"{st['nodes'][0]['id']}:awg")
        pairs = eb.group_members_resolved(st, g)
        self.assertEqual(len(pairs), 2)

    def test_master_group(self):
        st = _mk_state()
        m = eb.master_group(st)
        kinds = {("GROUP" if e[0] == "GROUP" else "NODE") for e in m["_members"]}
        self.assertIn("GROUP", kinds)
        self.assertIn("NODE", kinds)
        self.assertEqual(m["type"], "select")
        self.assertEqual(m["name"], st["settings"]["master_name"])


# ═════════════════════════════════════════════════════════════════════════════
#  2. ССЫЛКИ
# ═════════════════════════════════════════════════════════════════════════════
class TestUris(unittest.TestCase):

    def test_vless_uri(self):
        n = _mk_node("Msk", "198.51.100.10", ("vless",))
        uri = eb.build_vless_uri(n)
        self.assertTrue(uri.startswith(
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?"))
        self.assertIn("security=reality", uri)
        self.assertIn("pbk=PBK_UNIT_TEST", uri)
        self.assertIn("sid=0a1b", uri)
        self.assertIn("sni=msk.example.com", uri)
        self.assertTrue(uri.endswith("%C2%B7%20vless"))

    def test_vless_uri_incomplete_none(self):
        n = _mk_node("X", "198.51.100.10")
        n["vless"]["enabled"] = True
        n["vless"]["uuid"] = ""
        self.assertIsNone(eb.build_vless_uri(n))

    def test_mieru_uri(self):
        n = _mk_node("Msk", "198.51.100.10", ("mieru",))
        uri = eb.build_mieru_uri(n)
        self.assertTrue(uri.startswith("mierus://user:mipass@198.51.100.10"))
        self.assertIn("port=2012", uri)
        self.assertIn("protocol=TCP", uri)
        self.assertIn("multiplexing=MULTIPLEXING_HIGH", uri)

    def test_hysteria2_uri(self):
        n = _mk_node("Spb", "198.51.100.20", ("hysteria2",))
        uri = eb.build_hysteria2_uri(n)
        self.assertTrue(uri.startswith("hysteria2://h2pass@198.51.100.20:8443/"))
        self.assertIn("obfs=salamander", uri)
        self.assertIn("obfs-password=obpass", uri)
        self.assertIn("sni=h2.example.com", uri)

    def test_hysteria2_uri_no_obfs(self):
        n = _mk_node("Spb", "198.51.100.20", ("hysteria2",))
        n["hysteria2"]["obfs"] = "none"
        uri = eb.build_hysteria2_uri(n)
        self.assertNotIn("obfs=", uri)
        self.assertIn("sni=", uri)

    def test_build_node_uris(self):
        n = _mk_node("Full", "198.51.100.30",
                     ("vless", "mieru", "hysteria2"))
        uris = eb.build_node_uris(n)
        self.assertEqual(len(uris), 3)
        schemes = sorted(u.split("://")[0] for u in uris)
        self.assertEqual(schemes, ["hysteria2", "mierus", "vless"])


# ═════════════════════════════════════════════════════════════════════════════
#  3. СБОР ПАРАМЕТРОВ (collect_raw_state)
# ═════════════════════════════════════════════════════════════════════════════
class TestCollectRawState(unittest.TestCase):

    def _state(self, **over):
        s = {
            "domain": "entry.example.com", "server_port": 443,
            "public_key": "PBK", "short_id": "sid", "fingerprint": "chrome",
            "xtls_flow": "xtls-rprx-vision", "install_mode": "B",
            "awg_exit_enabled": False,
        }
        s.update(over)
        return s

    def test_full_parse(self):
        users = [{"email": "a@example.com",
                  "uuid": "99999999-0000-0000-0000-000000000000"}]
        mita = {"portBindings": [{"port": 2012, "protocol": "TCP"}],
                "users": [{"name": "user", "password": "mp"}]}
        awg = {"port": 45915, "server_pubkey": "SRV=",
               "params": {"jc": 4, "jmin": 40, "jmax": 70},
               "peers": [{"client_privkey": "CL=", "client_ip": "10.66.66.2",
                          "client_ipv6": "fd66:66:66::2", "dns1": "1.1.1.1"}]}
        node = eb.collect_raw_state(self._state(), users, mita, awg)
        self.assertEqual(node["host"], "entry.example.com")
        self.assertTrue(node["vless"]["enabled"])
        self.assertEqual(node["vless"]["uuid"],
                         "99999999-0000-0000-0000-000000000000")
        self.assertEqual(node["vless"]["sni"], "entry.example.com")
        self.assertEqual(node["mieru"]["port"], 2012)
        self.assertEqual(node["mieru"]["password"], "mp")
        self.assertEqual(node["awg"]["port"], 45915)
        self.assertEqual(node["awg"]["address_v4"], "10.66.66.2/32")
        self.assertEqual(node["awg"]["address_v6"], "fd66:66:66::2/128")
        self.assertEqual(node["awg"]["obfuscation"]["jc"], 4)

    def test_sni_awg_exit_mode(self):
        # Mode B + awg_exit_enabled + reality_dest → SNI = reality_dest
        users = [{"uuid": "99999999-0000-0000-0000-000000000000"}]
        st = self._state(awg_exit_enabled=True,
                         reality_dest="dest.example.com:443")
        node = eb.collect_raw_state(st, users, None, None)
        self.assertEqual(node["vless"]["sni"], "dest.example.com")

    def test_users_dict_format_tolerance(self):
        node = eb.collect_raw_state(
            self._state(),
            {"users": [{"uuid": "88888888-0000-0000-0000-000000000000"}]},
            None, None)
        self.assertEqual(node["vless"]["uuid"],
                         "88888888-0000-0000-0000-000000000000")

    def test_uuid_fallback_from_state(self):
        # Живые ноды флота: users.json отсутствует, uuid — в state.json
        # верхним уровнем (single-user). Фолбэк обязан включить VLESS.
        st = self._state(uuid="77777777-0000-0000-0000-000000000000")
        node = eb.collect_raw_state(st, None, None, None)
        self.assertTrue(node["vless"]["enabled"])
        self.assertEqual(node["vless"]["uuid"],
                         "77777777-0000-0000-0000-000000000000")
        # users.json (если найден) приоритетнее state.uuid — мультиюзер
        node = eb.collect_raw_state(
            self._state(uuid="77777777-0000-0000-0000-000000000000"),
            [{"uuid": "99999999-0000-0000-0000-000000000000"}], None, None)
        self.assertEqual(node["vless"]["uuid"],
                         "99999999-0000-0000-0000-000000000000")

    def test_mieru_port_range(self):
        mita = {"portBindings": [{"portRange": "2012-2020",
                                 "protocol": "TCP"}],
                "users": [{"name": "u", "password": "p"}]}
        node = eb.collect_raw_state(self._state(), [], mita, None)
        self.assertEqual(node["mieru"]["port"], 2012)

    def test_no_uuid_disables_vless(self):
        node = eb.collect_raw_state(self._state(), [], None, None)
        self.assertFalse(node["vless"]["enabled"])

    def test_hysteria2_active_exit(self):
        st = self._state(hysteria2={
            "enabled": True,
            "exit_nodes": [{"status": "active", "ip": "203.0.113.50",
                            "ports": [8443], "auth": "h2p"}],
        })
        node = eb.collect_raw_state(st, [], None, None)
        self.assertTrue(node["hysteria2"]["enabled"])
        self.assertEqual(node["hysteria2"]["port"], 8443)
        self.assertEqual(node["hysteria2"]["password"], "h2p")

    def test_nothing_found_still_node(self):
        node = eb.collect_raw_state({}, None, None, None)
        self.assertFalse(node["vless"]["enabled"])
        self.assertEqual(node["host"], "")


# ═════════════════════════════════════════════════════════════════════════════
#  4a. ГЕНЕРАТОР: sing-box
# ═════════════════════════════════════════════════════════════════════════════
class TestSingboxGenerator(unittest.TestCase):

    def setUp(self):
        self.st = _mk_state()

    def test_structure(self):
        st = _mk_state()
        # чистый стейт без fallback/loadbalance (для них — отдельный тест)
        st["groups"] = [g for g in st["groups"]
                         if g["type"] == "urltest"]
        js, warns = eb.build_singbox_config(st)
        self.assertEqual(warns, [])
        cfg = json.loads(js)
        types = {o.get("type") for o in cfg["outbounds"]}
        self.assertIn("vless", types)
        self.assertIn("mieru", types)
        self.assertIn("wireguard", types)
        self.assertIn("hysteria2", types)
        self.assertIn("urltest", types)
        self.assertIn("selector", types)
        self.assertIn("direct", types)
        self.assertEqual(cfg["route"]["final"], "🚀 Автовыбор")

    def test_urltest_params(self):
        js, _ = eb.build_singbox_config(self.st)
        cfg = json.loads(js)
        ut = next(o for o in cfg["outbounds"] if o.get("type") == "urltest"
                  and o["tag"] == "VLESS Auto")
        self.assertEqual(ut["interval"], f"{eb.DEF_INTERVAL}s")
        self.assertEqual(ut["tolerance"], eb.DEF_TOLERANCE)
        self.assertEqual(ut["url"], eb.DEF_URL)
        self.assertEqual(len(ut["outbounds"]), 2)

    def test_wireguard_amnezia_top_level(self):
        js, _ = eb.build_singbox_config(self.st)
        cfg = json.loads(js)
        wg = next(o for o in cfg["outbounds"]
                  if o.get("type") == "wireguard")
        self.assertEqual(wg["mtu"], 1280)
        self.assertEqual(wg["peers"][0]["port"], 45915)
        self.assertEqual(wg["peers"][0]["allowed_ips"],
                         ["0.0.0.0/0", "::/0"])
        # amnezia-параметры верхним уровнем (Tachyon/extended;
        # официальный sing-box их игнорирует)
        self.assertEqual(wg["jc"], 5)
        self.assertEqual(wg["jmin"], 86)
        self.assertEqual(wg["s1"], 75)

    def test_mieru_outbound(self):
        js, _ = eb.build_singbox_config(self.st)
        cfg = json.loads(js)
        mi = next(o for o in cfg["outbounds"] if o.get("type") == "mieru")
        self.assertEqual(mi["server_port"], 2012)
        self.assertEqual(mi["multiplexing"], "MULTIPLEXING_HIGH")
        self.assertEqual(mi["transport"], "TCP")

    def test_domain_resolver_for_domain_hosts(self):
        n = _mk_node("Dom", "node.example.org", ("vless",))
        self.st["nodes"] = [n]
        self.st["groups"] = []
        js, _ = eb.build_singbox_config(self.st)
        cfg = json.loads(js)
        vl = next(o for o in cfg["outbounds"] if o.get("type") == "vless")
        self.assertEqual(vl["domain_resolver"], "local-dns")

    def test_loadbalance_fallback_become_selector_with_warning(self):
        js, warns = eb.build_singbox_config(self.st)
        cfg = json.loads(js)
        tags = {o["tag"]: o for o in cfg["outbounds"]}
        self.assertEqual(tags["RR"]["type"], "selector")
        self.assertEqual(tags["FB"]["type"], "selector")
        self.assertEqual(tags["FB"]["default"], "Spb · vless")
        self.assertEqual(len(warns), 2)
        self.assertTrue(any("loadbalance" in w for w in warns))
        self.assertTrue(any("fallback" in w for w in warns))

    def test_master_contains_groups_and_nodes(self):
        js, _ = eb.build_singbox_config(self.st)
        cfg = json.loads(js)
        master = next(o for o in cfg["outbounds"]
                      if o["tag"] == "🚀 Автовыбор")
        self.assertIn("VLESS Auto", master["outbounds"])
        self.assertIn("AWG Auto", master["outbounds"])
        self.assertIn("Msk · vless", master["outbounds"])
        self.assertEqual(master["outbounds"][-1], "direct")

    def test_empty_fleet_refuses(self):
        self.st["nodes"] = []
        js, warns = eb.build_singbox_config(self.st)
        self.assertEqual(js, "")
        self.assertEqual(len(warns), 1)

    def test_group_without_ready_members_skipped(self):
        g = eb.new_group("Пустая", "urltest")
        g["members"] = ["nobody:vless"]
        self.st["groups"].append(g)
        js, _ = eb.build_singbox_config(self.st)
        self.assertNotIn("Пустая", js)


# ═════════════════════════════════════════════════════════════════════════════
#  4b. ГЕНЕРАТОР: mihomo
# ═════════════════════════════════════════════════════════════════════════════
class TestMihomoGenerator(unittest.TestCase):

    def setUp(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("pyyaml недоступен")
        self.st = _mk_state()

    def test_yaml_valid_and_proxies(self):
        import yaml
        yml, warns = eb.build_mihomo_config(self.st)
        self.assertEqual(warns, [])
        cfg = yaml.safe_load(yml)
        self.assertEqual(cfg["mixed-port"], 7890)
        self.assertEqual(cfg["mode"], "rule")
        proxies = {p["name"]: p for p in cfg["proxies"]}
        self.assertIn("Msk · vless", proxies)
        self.assertEqual(proxies["Msk · vless"]["type"], "vless")
        self.assertEqual(proxies["Msk · mieru"]["type"], "mieru")
        self.assertEqual(proxies["Spb · awg"]["type"], "wireguard")
        self.assertEqual(proxies["Spb · hysteria2"]["type"], "hysteria2")

    def test_vless_reality_recipe(self):
        import yaml
        yml, _ = eb.build_mihomo_config(self.st)
        cfg = yaml.safe_load(yml)
        vl = next(p for p in cfg["proxies"]
                  if p.get("type") == "vless" and "Msk" in p["name"])
        self.assertTrue(vl["tls"])
        self.assertEqual(vl["reality-opts"]["public-key"], "PBK_UNIT_TEST")
        self.assertEqual(vl["reality-opts"]["short-id"], "0a1b")
        # MLKEM-флаг против новых ядер (рецепт B, см. subscription_multinode)
        self.assertTrue(vl["reality-opts"]["support-x25519mlkem768"])
        self.assertEqual(vl["client-fingerprint"], "chrome")
        self.assertEqual(vl["flow"], "xtls-rprx-vision")

    def test_awg_amnezia_option(self):
        import yaml
        yml, _ = eb.build_mihomo_config(self.st)
        cfg = yaml.safe_load(yml)
        wg = next(p for p in cfg["proxies"] if p.get("type") == "wireguard")
        self.assertEqual(wg["ip"], "172.16.83.3/32")
        self.assertEqual(wg["ipv6"], "fd66:66:83::3/128")
        self.assertEqual(wg["amnezia-option"]["jc"], 5)
        self.assertEqual(wg["amnezia-option"]["s1"], 75)

    def test_group_types_map(self):
        import yaml
        yml, _ = eb.build_mihomo_config(self.st)
        cfg = yaml.safe_load(yml)
        groups = {g["name"]: g for g in cfg["proxy-groups"]}
        self.assertEqual(groups["VLESS Auto"]["type"], "url-test")
        self.assertEqual(groups["VLESS Auto"]["url"], eb.DEF_URL)
        self.assertEqual(groups["VLESS Auto"]["interval"], eb.DEF_INTERVAL)
        self.assertEqual(groups["VLESS Auto"]["tolerance"], eb.DEF_TOLERANCE)
        self.assertEqual(groups["VLESS Auto"]["max-failed-attempts"],
                         eb.DEF_MAX_FAILS)
        self.assertEqual(groups["RR"]["type"], "load-balance")
        self.assertEqual(groups["RR"]["strategy"], "round-robin")
        self.assertEqual(groups["FB"]["type"], "fallback")
        self.assertEqual(groups["Ручной"]["type"], "select")
        self.assertEqual(groups["🚀 Автовыбор"]["type"], "select")

    def test_master_last_direct(self):
        import yaml
        yml, _ = eb.build_mihomo_config(self.st)
        cfg = yaml.safe_load(yml)
        master = next(g for g in cfg["proxy-groups"]
                      if g["name"] == "🚀 Автовыбор")
        self.assertEqual(master["proxies"][-1], "DIRECT")
        self.assertIn("VLESS Auto", master["proxies"])

    def test_rules_match_master(self):
        import yaml
        yml, _ = eb.build_mihomo_config(self.st)
        cfg = yaml.safe_load(yml)
        last = cfg["rules"][-1]
        self.assertEqual(last, "MATCH,🚀 Автовыбор")
        self.assertTrue(any("IP-CIDR,10.0.0.0/8,DIRECT" in r
                            for r in cfg["rules"]))

    def test_empty_fleet_refuses(self):
        self.st["nodes"] = []
        yml, warns = eb.build_mihomo_config(self.st)
        self.assertEqual(yml, "")

    def test_no_dangling_group_refs(self):
        import yaml
        yml, _ = eb.build_mihomo_config(self.st)
        cfg = yaml.safe_load(yml)
        proxy_names = {p["name"] for p in cfg["proxies"]}
        group_names = {g["name"] for g in cfg["proxy-groups"]}
        all_names = proxy_names | group_names | {"DIRECT"}
        for g in cfg["proxy-groups"]:
            for m in g["proxies"]:
                self.assertIn(m, all_names, f"висячая ссылка {m}")


# ═════════════════════════════════════════════════════════════════════════════
#  4c. ГЕНЕРАТОР: Xray
# ═════════════════════════════════════════════════════════════════════════════
class TestXrayGenerator(unittest.TestCase):

    def setUp(self):
        self.st = _mk_state()

    def test_structure_and_balancers(self):
        xj, warns = eb.build_xray_config(self.st)
        cfg = json.loads(xj)
        self.assertEqual(cfg["routing"]["rules"][0]["balancerTag"], "bal-" +
                         self.st["groups"][0]["id"])
        tags = [o["tag"] for o in cfg["outbounds"]]
        self.assertIn("direct", tags)
        self.assertIn("block", tags)
        # inbounds: socks + http, соседние порты
        ports = [i["port"] for i in cfg["inbounds"]]
        self.assertEqual(ports, [10808, 10809])

    def test_strategy_mapping(self):
        xj, _ = eb.build_xray_config(self.st)
        cfg = json.loads(xj)
        by_tag = {b["tag"]: b["strategy"]["type"]
                  for b in cfg["routing"]["balancers"]}
        # urltest → leastPing (дефолт настроек)
        self.assertEqual(by_tag[f"bal-{self.st['groups'][0]['id']}"],
                         "leastPing")
        # loadbalance → random
        self.assertEqual(by_tag[f"bal-{self.st['groups'][2]['id']}"],
                         "random")

    def test_xray_strategy_override(self):
        g = self.st["groups"][0]
        g["xray_strategy"] = "leastLoad"
        xj, _ = eb.build_xray_config(self.st)
        cfg = json.loads(xj)
        bal = next(b for b in cfg["routing"]["balancers"]
                   if f"bal-{g['id']}" == b["tag"])
        self.assertEqual(bal["strategy"]["type"], "leastLoad")

    def test_non_vless_excluded_with_warning(self):
        xj, warns = eb.build_xray_config(self.st)
        self.assertIn("Msk · vless", xj)
        self.assertNotIn('"mieru"', xj)
        self.assertNotIn("wireguard", xj)
        self.assertTrue(any("awg" in w or "mieru" in w for w in warns))

    def test_vless_outbound_reality(self):
        xj, _ = eb.build_xray_config(self.st)
        cfg = json.loads(xj)
        vl = next(o for o in cfg["outbounds"]
                  if o.get("protocol") == "vless")
        rs = vl["streamSettings"]["realitySettings"]
        self.assertEqual(rs["publicKey"], "PBK_UNIT_TEST")
        self.assertEqual(rs["shortId"], "0a1b")
        self.assertEqual(rs["serverName"], "msk.example.com")
        vn = vl["settings"]["vnext"][0]
        self.assertEqual(vn["address"], "198.51.100.10")
        self.assertEqual(vn["port"], 443)

    def test_select_only_groups_no_balancer(self):
        st = _mk_state()
        st["groups"] = [g for g in st["groups"] if g["type"] == "select"]
        xj, _ = eb.build_xray_config(st)
        cfg = json.loads(xj)
        self.assertEqual(cfg["routing"]["balancers"], [])
        self.assertEqual(cfg["routing"]["rules"][0]["outboundTag"],
                         cfg["outbounds"][0]["tag"])

    def test_empty_fleet_refuses(self):
        self.st["nodes"] = []
        xj, warns = eb.build_xray_config(self.st)
        self.assertEqual(xj, "")
        self.assertEqual(len(warns), 1)


# ═════════════════════════════════════════════════════════════════════════════
#  4d. ГЕНЕРАТОР: base64
# ═════════════════════════════════════════════════════════════════════════════
class TestBase64Sub(unittest.TestCase):

    def test_decodes_to_links(self):
        b64, _ = eb.build_base64_sub(_mk_state())
        decoded = base64.b64decode(b64).decode()
        lines = [l for l in decoded.splitlines() if l]
        schemes = sorted(l.split("://")[0] for l in lines)
        self.assertEqual(schemes.count("vless"), 2)
        self.assertIn("mierus", schemes)
        self.assertIn("hysteria2", schemes)

    def test_empty_refuses(self):
        st = _mk_state()
        st["nodes"] = []
        b64, warns = eb.build_base64_sub(st)
        self.assertEqual(b64, "")
        self.assertEqual(len(warns), 1)


# ═════════════════════════════════════════════════════════════════════════════
#  5. ЭКСПОРТ
# ═════════════════════════════════════════════════════════════════════════════
class TestExportAll(unittest.TestCase):

    def test_writes_all_files(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            with patch.object(eb, "_EXPORT_DIR", Path(td)):
                results = eb.export_all(_mk_state(), list(eb.EXPORT_FILES))
                self.assertEqual(len(results), 4)
                by_fmt = {r[0]: r for r in results}
                for fmt in eb.EXPORT_FILES:
                    f, path, ok, warns = by_fmt[fmt]
                    self.assertTrue(ok, f"{fmt}: {warns}")
                    self.assertTrue(Path(path).exists())
                    self.assertGreater(Path(path).stat().st_size, 50)

    def test_refused_format_not_written(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            with patch.object(eb, "_EXPORT_DIR", Path(td)):
                st = _mk_state()
                st["nodes"] = []
                results = eb.export_all(st, ["xray", "mihomo"])
                for fmt, path, ok, warns in results:
                    self.assertFalse(ok)
                    self.assertIsNone(path)
                    self.assertTrue(warns)


# ═════════════════════════════════════════════════════════════════════════════
#  6. ПРОБЫ
# ═════════════════════════════════════════════════════════════════════════════
class TestProbe(unittest.TestCase):

    def test_probe_tcp_ok(self):
        n = _mk_node("M", "198.51.100.10", ("vless", "mieru"))
        with patch.object(eb.socket, "create_connection") as mc:
            mc.return_value.__enter__ = lambda s: None
            mc.return_value.__exit__ = lambda *a: False
            res = eb.probe_node(n)
        self.assertIn("vless", res)
        self.assertIn("mieru", res)
        self.assertTrue(res["vless"][0])
        self.assertGreaterEqual(res["vless"][1], 0)
        self.assertNotIn("awg", res)

    def test_probe_tcp_fail(self):
        n = _mk_node("M", "198.51.100.10", ("vless",))
        with patch.object(eb.socket, "create_connection",
                          side_effect=OSError("refused")):
            res = eb.probe_node(n)
        self.assertFalse(res["vless"][0])
        self.assertEqual(res["vless"][1], -1)

    def test_probe_awg_udp_placeholder(self):
        n = _mk_node("M", "198.51.100.10", ("awg",))
        res = eb.probe_node(n)
        self.assertIsNone(res["awg"][0])

    def test_probe_disabled_proto_absent(self):
        n = _mk_node("M", "198.51.100.10", ())
        self.assertEqual(eb.probe_node(n), {})


# ═════════════════════════════════════════════════════════════════════════════
#  7. SSH-СБОР
# ═════════════════════════════════════════════════════════════════════════════
class TestSshCollect(unittest.TestCase):

    def test_ensure_sshpass_and_env_password(self):
        remote = {"state": {"domain": "e.example.com", "server_port": 443,
                            "public_key": "K", "short_id": "s"},
                  "users": [{"uuid": "77777777-0000-0000-0000-000000000000"}],
                  "mita": None, "awg": None}
        fake = MagicMock(returncode=0,
                          stdout=json.dumps(remote) + "\n",
                          stderr="")
        with patch.object(eb, "_ensure_sshpass", return_value=True), \
             patch.object(eb.subprocess, "run", return_value=fake) as pr:
            node, err = eb.ssh_collect("203.0.113.10", 22, "root", "SECRET")
        self.assertIsNone(err)
        self.assertEqual(node["host"], "e.example.com")
        cmd = pr.call_args.kwargs.get("cmd") or pr.call_args.args[0]
        self.assertIn("sshpass", cmd)
        self.assertIn("-e", cmd)
        # пароль НЕ в argv — только через env
        self.assertNotIn("SECRET", " ".join(cmd))
        self.assertEqual(pr.call_args.kwargs["env"]["SSHPASS"], "SECRET")

    def test_ssh_fail(self):
        fake = MagicMock(returncode=255, stdout="", stderr="Connection refused")
        with patch.object(eb, "_ensure_sshpass", return_value=True), \
             patch.object(eb.subprocess, "run", return_value=fake):
            node, err = eb.ssh_collect("203.0.113.10", 22, "root", "x")
        self.assertIsNone(node)
        self.assertIn("Connection refused", err)

    def test_ssh_timeout(self):
        import subprocess as sp
        with patch.object(eb, "_ensure_sshpass", return_value=True), \
             patch.object(eb.subprocess, "run",
                          side_effect=sp.TimeoutExpired(cmd="x", timeout=45)):
            node, err = eb.ssh_collect("203.0.113.10", 22, "root", "x")
        self.assertIsNone(node)
        self.assertIn("таймаут", err)

    def test_ssh_garbage_response(self):
        fake = MagicMock(returncode=0, stdout="not json at all", stderr="")
        with patch.object(eb, "_ensure_sshpass", return_value=True), \
             patch.object(eb.subprocess, "run", return_value=fake):
            node, err = eb.ssh_collect("203.0.113.10", 22, "root", "x")
        self.assertIsNone(node)

    def test_remote_snippet_reads_expected_files(self):
        for path in ("/var/lib/xray-installer/state.json",
                     "/var/lib/xray-installer/users.json",
                     "/etc/mita/server.json",
                     "/var/lib/xray-installer/awg_standalone_state.json"):
            self.assertIn(path, eb._REMOTE_SNIPPET)


# ═════════════════════════════════════════════════════════════════════════════
#  8. TUI (smoke)
# ═════════════════════════════════════════════════════════════════════════════
class TestTuiSmoke(unittest.TestCase):

    def _run_menu(self, inputs, func, *args):
        it = iter(inputs)
        with patch.object(eb, "_ask", lambda *a, **kw: next(it, "")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                try:
                    func(*args)
                except StopIteration:
                    pass
        return buf.getvalue()

    def test_main_screen_renders_with_boxes(self):
        st = _mk_state()
        with patch.object(eb, "state_load", return_value=st):
            out = self._run_menu([""], eb.do_manage_entry_balancer)
        self.assertIn("БАЛАНСИР ВХОДОВ", out)
        self.assertIn("НОДЫ", out)
        self.assertIn("ГРУППЫ БАЛАНСИРОВКИ", out)
        self.assertIn("Msk", out)
        self.assertIn("VLESS Auto", out)
        self.assertIn("Автовыбор", out)

    def test_main_screen_empty_state_hints(self):
        st = {"nodes": [], "groups": [], "settings": eb._default_settings()}
        with patch.object(eb, "state_load", return_value=st):
            out = self._run_menu([""], eb.do_manage_entry_balancer)
        self.assertIn("пусто", out)

    def test_node_card_renders(self):
        st = _mk_state()
        node = st["nodes"][0]
        out = self._run_menu(["q"], eb._menu_node, st, node)
        self.assertIn("НОДА: Msk", out)
        self.assertIn("VLESS REALITY", out)
        self.assertIn("Mieru", out)

    def test_group_editor_renders(self):
        st = _mk_state()
        g = st["groups"][0]
        out = self._run_menu(["q"], eb._menu_group, st, g)
        self.assertIn("ГРУППА: VLESS Auto", out)
        self.assertIn("URL теста", out)

    def test_export_menu_renders(self):
        st = _mk_state()
        out = self._run_menu(["q"], eb._menu_export, st)
        self.assertIn("ЭКСПОРТ", out)
        self.assertIn("sing-box", out)
        self.assertIn("mihomo", out)
        self.assertIn("Xray", out)
        self.assertIn("base64", out)

    def test_settings_menu_renders(self):
        st = _mk_state()
        out = self._run_menu(["q"], eb._menu_settings, st)
        self.assertIn("НАСТРОЙКИ БАЛАНСИРА", out)
        self.assertIn("Мастер-группа", out)


# ═════════════════════════════════════════════════════════════════════════════
#  9. ИНТЕГРАЦИЯ: полный цикл
# ═════════════════════════════════════════════════════════════════════════════
class TestFullFlow(unittest.TestCase):

    def test_collect_register_group_export(self):
        # 1) сбор с "удалённой" ноды (чистая функция)
        state = {"domain": "remote.example.org", "server_port": 443,
                 "public_key": "RPBK", "short_id": "rsid",
                 "fingerprint": "chrome",
                 "xtls_flow": "xtls-rprx-vision"}
        users = [{"uuid": "12345678-0000-0000-0000-000000000000"}]
        node = eb.collect_raw_state(state, users, None, None)
        node["id"] = "n_remote"

        # 2) реестр + вторая нода вручную
        st = {"nodes": [node], "groups": [],
              "settings": eb._default_settings()}
        n2 = _mk_node("Second", "198.51.100.99", ("vless",))
        st["nodes"].append(n2)
        g = eb.new_group("Fleet Auto", "urltest")
        g["members"] = [f"{node['id']}:vless", f"{n2['id']}:vless"]
        st["groups"].append(g)

        # 3) все генераторы собираются и парсятся
        js, w1 = eb.build_singbox_config(st)
        self.assertEqual(w1, [])
        cfg = json.loads(js)
        self.assertEqual(cfg["route"]["final"], "🚀 Автовыбор")
        self.assertEqual(len(cfg["outbounds"]), 5)  # 2 vless + 1 urltest + master + direct

        import yaml
        yml, w2 = eb.build_mihomo_config(st)
        self.assertEqual(w2, [])
        mcfg = yaml.safe_load(yml)
        self.assertEqual(len(mcfg["proxies"]), 2)

        xj, w3 = eb.build_xray_config(st)
        self.assertEqual(len(json.loads(xj)["routing"]["balancers"]), 1)

        b64, _ = eb.build_base64_sub(st)
        decoded = base64.b64decode(b64).decode()
        self.assertIn("12345678-0000-0000-0000-000000000000", decoded)
        self.assertIn("198.51.100.99", decoded)


if __name__ == "__main__":
    unittest.main(verbosity=2)
