#!/usr/bin/env python3
"""
tests/test_fragment_link.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/fragment_link.py.

Покрывает:
  1. _resolve_sni — выбор SNI
  2. _gen_happ_link — генерация Happ URI
  3. _gen_incy_link — генерация Incy URI
  4. _gen_nekoray_link — генерация Nekoray URI
  5. _build_xray_client_json — генерация Xray клиентского конфига
  6. _build_singbox_json — генерация Sing-box конфига
  7. _load_state — чтение state
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


def _setup_core_in_sysmodules():
    core_path = _PROJECT_ROOT / "chimera" / "_core.py"
    src = core_path.read_text()
    g = {}
    with patch.object(Path, 'mkdir', lambda self, *a, **kw: None), \
         patch.object(Path, 'touch', lambda self, *a, **kw: None), \
         patch.object(Path, 'chmod', lambda self, *a, **kw: None), \
         patch('os.chown', lambda *a, **kw: None), \
         patch('os.geteuid', return_value=0):
        exec(compile(src, str(core_path), "exec"), g)
    import types
    fake_core = types.ModuleType("chimera._core")
    fake_core.__dict__.update(g)
    sys.modules["chimera._core"] = fake_core


class TestResolveSni(unittest.TestCase):
    """_resolve_sni — выбор SNI."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_domain_for_reality_without_awg(self):
        from chimera.modules.fragment_link import _resolve_sni
        state = {"protocol_mode": "reality", "domain": "vpn.example.com"}
        self.assertEqual(_resolve_sni(state), "vpn.example.com")

    def test_returns_reality_dest_for_awg_reality_mode_b(self):
        from chimera.modules.fragment_link import _resolve_sni
        state = {
            "protocol_mode": "reality", "awg_exit_enabled": True,
            "install_mode": "B", "reality_dest": "dest.example.com:443",
            "domain": "vpn.example.com",
        }
        self.assertEqual(_resolve_sni(state), "dest.example.com")

    def test_returns_domain_for_xhttp(self):
        from chimera.modules.fragment_link import _resolve_sni
        state = {"protocol_mode": "xhttp", "domain": "vpn.example.com"}
        self.assertEqual(_resolve_sni(state), "vpn.example.com")


class TestGenHappLink(unittest.TestCase):
    """_gen_happ_link — генерация Happ URI."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_vless_uri_with_fragment(self):
        from chimera.modules.fragment_link import _gen_happ_link
        link = _gen_happ_link(
            host="1.2.3.4", uuid_str="uuid", pbk="PUBKEY", sid="abcd",
            sni="vpn.example.com", packets="1-3", length="3-7", interval="10-20",
        )
        self.assertTrue(link.startswith("vless://"))
        self.assertIn("fragment=", link)
        self.assertIn("Happ", link)

    def test_fragment_format_is_length_interval_packets(self):
        """Happ формат: fragment=length,interval,packets (URL-encoded)."""
        from chimera.modules.fragment_link import _gen_happ_link
        import urllib.parse
        link = _gen_happ_link(
            host="1.2.3.4", uuid_str="uuid", pbk="PUBKEY", sid="abcd",
            sni="vpn.example.com", packets="1-3", length="3-7", interval="10-20",
        )
        # извлекаем fragment= значение (до # label)
        query = link.split("#", 1)[0]
        frag_part = [p for p in query.split("&") if p.startswith("fragment=")][0]
        frag_val = urllib.parse.unquote(frag_part.split("=", 1)[1])
        self.assertEqual(frag_val, "3-7,10-20,1-3")

    def test_reality_includes_pbk_and_sid(self):
        from chimera.modules.fragment_link import _gen_happ_link
        link = _gen_happ_link(
            host="1.2.3.4", uuid_str="uuid", pbk="PUBKEY", sid="abcd",
            sni="vpn.example.com", packets="1-3", length="3-7", interval="10-20",
        )
        self.assertIn("pbk=PUBKEY", link)
        self.assertIn("sid=abcd", link)


class TestGenIncyLink(unittest.TestCase):
    """_gen_incy_link — генерация Incy URI."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_vless_uri_with_fragment_length_and_interval(self):
        from chimera.modules.fragment_link import _gen_incy_link
        link = _gen_incy_link(
            host="1.2.3.4", uuid_str="uuid", pbk="PUBKEY", sid="abcd",
            sni="vpn.example.com", packets="1-3", length="3-7", interval="10-20",
        )
        self.assertTrue(link.startswith("vless://"))
        self.assertIn("fragmentLength=3-7", link)
        self.assertIn("fragmentInterval=10-20", link)
        self.assertIn("Incy", link)

    def test_does_not_include_packets_in_uri(self):
        """Incy не использует packets в URI — только length+interval."""
        from chimera.modules.fragment_link import _gen_incy_link
        link = _gen_incy_link(
            host="1.2.3.4", uuid_str="uuid", pbk="PUBKEY", sid="abcd",
            sni="vpn.example.com", packets="1-3", length="3-7", interval="10-20",
        )
        self.assertNotIn("fragmentPackets", link)


class TestGenNekorayLink(unittest.TestCase):
    """_gen_nekoray_link — генерация Nekoray URI."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_vless_uri_with_fragment(self):
        from chimera.modules.fragment_link import _gen_nekoray_link
        link = _gen_nekoray_link(
            host="1.2.3.4", uuid_str="uuid", pbk="PUBKEY", sid="abcd",
            sni="vpn.example.com", packets="1-3", length="3-7", interval="10-20",
        )
        self.assertTrue(link.startswith("vless://"))
        self.assertIn("fragment=", link)
        self.assertIn("Neko", link)

    def test_fragment_format_is_packets_length_interval(self):
        """Nekoray формат: fragment=packets,length,interval (порядок важен!)."""
        from chimera.modules.fragment_link import _gen_nekoray_link
        import urllib.parse
        link = _gen_nekoray_link(
            host="1.2.3.4", uuid_str="uuid", pbk="PUBKEY", sid="abcd",
            sni="vpn.example.com", packets="1-3", length="3-7", interval="10-20",
        )
        query = link.split("#", 1)[0]
        frag_part = [p for p in query.split("&") if p.startswith("fragment=")][0]
        frag_val = urllib.parse.unquote(frag_part.split("=", 1)[1])
        self.assertEqual(frag_val, "1-3,3-7,10-20")


class TestBuildFragmentLinkVariants(unittest.TestCase):
    """build_fragment_link_variants — fragment-варианты ГОТОВОЙ ссылки
    (users_manager/subscription/subscription_multinode используют её,
    чтобы не пересобирать URI и не рассинхронить форматы)."""

    _BASE = ("vless://uuid-1@1.2.3.4:443?type=tcp&security=reality"
             "&pbk=PUB&fp=firefox&sni=example.com&sid=abcd"
             "&flow=xtls-rprx-vision#%F0%9F%87%B3%F0%9F%87%B1%20example.com")

    def setUp(self):
        _setup_core_in_sysmodules()

    def _variants(self, base=None, packets="tlshello",
                  length="10-20", interval="10-20"):
        from chimera.modules.fragment_link import build_fragment_link_variants
        return build_fragment_link_variants(
            base if base is not None else self._BASE,
            packets, length, interval)

    def test_returns_three_variants(self):
        vs = self._variants()
        self.assertEqual(len(vs), 3)

    def test_happ_format_length_interval_packets(self):
        """Happ: fragment=length,interval,packets (запятые URL-кодированы)."""
        vs = self._variants()
        self.assertIn("&fragment=10-20%2C10-20%2Ctlshello", vs[0])
        self.assertTrue(vs[0].endswith("%F0%9F%94%B5Happ"))

    def test_incy_format_fragment_length_interval(self):
        """Incy: fragmentLength/fragmentInterval, packets НЕ кодируется."""
        vs = self._variants()
        self.assertIn("&fragmentLength=10-20&fragmentInterval=10-20", vs[1])
        self.assertNotIn("tlshello", vs[1])
        self.assertTrue(vs[1].endswith("%F0%9F%94%B5Incy"))

    def test_neko_format_packets_length_interval(self):
        """Nekoray: fragment=packets,length,interval (обратный порядок)."""
        vs = self._variants()
        self.assertIn("&fragment=tlshello%2C10-20%2C10-20", vs[2])
        self.assertTrue(vs[2].endswith("%F0%9F%94%B5Neko"))

    def test_base_uri_params_preserved(self):
        """Все базовые параметры ссылки сохранены без пересборки."""
        for v in self._variants():
            self.assertTrue(v.startswith(
                "vless://uuid-1@1.2.3.4:443?type=tcp&security=reality"
                "&pbk=PUB&fp=firefox&sni=example.com&sid=abcd"
                "&flow=xtls-rprx-vision&"))

    def test_label_preserved_with_client_suffix(self):
        vs = self._variants()
        self.assertIn("%F0%9F%87%B3%F0%9F%87%B1%20example.com"
                      "%20%F0%9F%94%B5Happ", vs[0])
        self.assertIn("%F0%9F%87%B3%F0%9F%87%B1%20example.com"
                      "%20%F0%9F%94%B5Neko", vs[2])

    def test_idempotent_already_fragmented_returns_empty(self):
        """Повторное применение к fragment-ссылке не дублирует параметры."""
        vs = self._variants()
        for already in (vs[0], vs[1], vs[2]):
            self.assertEqual(self._variants(base=already), [])

    def test_empty_and_non_vless_return_empty(self):
        for bad in ("", "   ", "ss://xxx", "http://example.com"):
            self.assertEqual(self._variants(base=bad), [])

    def test_link_without_label_gets_bare_suffix(self):
        v = self._variants(base="vless://u@h:1?type=tcp")[0]
        self.assertTrue(v.endswith("#%F0%9F%94%B5Happ"))

    def test_minimal_link_without_query_gets_question_mark(self):
        """vless://uuid@host:port без query — первый параметр через '?'."""
        v = self._variants(base="vless://u@h:1")[0]
        self.assertIn("?fragment=", v)
        self.assertNotIn("&fragment=", v)

    def test_numeric_ranges_not_needlessly_encoded(self):
        v = self._variants(packets="1-3", length="3-7", interval="10-20")[2]
        self.assertIn("&fragment=1-3%2C3-7%2C10-20", v)

    def test_variants_decode_to_correct_orders(self):
        """URL-decode: Happ=length,interval,packets; Neko=packets,length,interval."""
        import urllib.parse
        vs = self._variants()
        happ = [p for p in vs[0].split("#", 1)[0].split("&")
                if p.startswith("fragment=")][0]
        neko = [p for p in vs[2].split("#", 1)[0].split("&")
                if p.startswith("fragment=")][0]
        self.assertEqual(
            urllib.parse.unquote(happ.split("=", 1)[1]), "10-20,10-20,tlshello")
        self.assertEqual(
            urllib.parse.unquote(neko.split("=", 1)[1]), "tlshello,10-20,10-20")


class TestBuildXrayClientJson(unittest.TestCase):
    """_build_xray_client_json — генерация Xray клиентского конфига."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def _state(self):
        return {
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "public_key": "PUBKEY",
            "short_id": "abcd",
            "reality_dest": "dest:443",
            "fingerprint": "chrome",
            "server_port": 443,
        }

    def test_returns_dict_with_required_keys(self):
        from chimera.modules.fragment_link import _build_xray_client_json
        cfg = _build_xray_client_json(self._state(), "1-3", "3-7", "10-20")
        for key in ("log", "inbounds", "outbounds", "routing"):
            self.assertIn(key, cfg)

    def test_has_socks_and_http_inbounds(self):
        from chimera.modules.fragment_link import _build_xray_client_json
        cfg = _build_xray_client_json(self._state(), "1-3", "3-7", "10-20")
        protocols = [ib["protocol"] for ib in cfg["inbounds"]]
        self.assertIn("socks", protocols)
        self.assertIn("http", protocols)

    def test_has_proxy_direct_block_outbounds(self):
        from chimera.modules.fragment_link import _build_xray_client_json
        cfg = _build_xray_client_json(self._state(), "1-3", "3-7", "10-20")
        tags = [ob["tag"] for ob in cfg["outbounds"]]
        self.assertIn("proxy", tags)
        self.assertIn("direct", tags)
        self.assertIn("block", tags)

    def test_fragment_included_when_all_params_present(self):
        from chimera.modules.fragment_link import _build_xray_client_json
        cfg = _build_xray_client_json(self._state(), "1-3", "3-7", "10-20")
        # валидная схема: freedom-outbound с settings.fragment присутствует,
        # основной outbound цепляется через sockopt.dialerProxy
        frag_obs = [ob for ob in cfg["outbounds"] if ob.get("tag") == "fragment"]
        self.assertEqual(len(frag_obs), 1)
        self.assertEqual(frag_obs[0]["protocol"], "freedom")
        self.assertEqual(frag_obs[0]["settings"]["fragment"]["packets"], "1-3")
        self.assertEqual(frag_obs[0]["settings"]["fragment"]["length"], "3-7")
        self.assertEqual(frag_obs[0]["settings"]["fragment"]["interval"], "10-20")
        proxy = [ob for ob in cfg["outbounds"] if ob["tag"] == "proxy"][0]
        sockopt = proxy["streamSettings"]["sockopt"]
        self.assertEqual(sockopt["dialerProxy"], "fragment")
        # регрессия плацебо-схемы: fragment/noise в sockopt — невалидно
        self.assertNotIn("fragment", sockopt)
        self.assertNotIn("noise", sockopt)
        # DUAL-схема (31.10.2026): finalmask зеркалит fragment — миграция
        # Xray 26.10.29 (freedom.fragment deprecated → finalmask.tcp);
        # ядра < миграции поле молча игнорируют (encoding/json)
        self.assertEqual(
            proxy["streamSettings"]["finalmask"],
            {"tcp": [{"type": "fragment",
                      "settings": {"packets": "1-3", "length": "3-7",
                                   "interval": "10-20"}}]})

    def test_fragment_omitted_when_params_empty(self):
        from chimera.modules.fragment_link import _build_xray_client_json
        cfg = _build_xray_client_json(self._state(), "", "", "")
        proxy = [ob for ob in cfg["outbounds"] if ob["tag"] == "proxy"][0]
        sockopt = proxy.get("streamSettings", {}).get("sockopt", {})
        self.assertNotIn("fragment", sockopt)
        # без fragment-параметров: dialerProxy НЕТ и fragment-outbound НЕТ
        self.assertNotIn("dialerProxy", sockopt)
        self.assertNotIn("noise", sockopt)
        tags = [ob.get("tag") for ob in cfg["outbounds"]]
        self.assertNotIn("fragment", tags)
        # без фрагментации — и finalmask нет (чистый baseline)
        self.assertNotIn("finalmask", proxy.get("streamSettings", {}))

    def test_outbound_tags_unique(self):
        """Теги outbound уникальны (proxy/fragment/direct/block)."""
        from chimera.modules.fragment_link import _build_xray_client_json
        cfg = _build_xray_client_json(self._state(), "1-3", "3-7", "10-20")
        tags = [ob["tag"] for ob in cfg["outbounds"]]
        self.assertEqual(len(tags), len(set(tags)),
                         f"теги outbound должны быть уникальны: {tags}")

    def test_tlshello_packets_passthrough(self):
        """packets='tlshello' проходит в settings.fragment freedom-outbound
        без искажений."""
        from chimera.modules.fragment_link import _build_xray_client_json
        cfg = _build_xray_client_json(self._state(), "tlshello", "10-20", "10-20")
        frag_ob = [ob for ob in cfg["outbounds"] if ob.get("tag") == "fragment"][0]
        frag = frag_ob["settings"]["fragment"]
        self.assertEqual(frag["packets"], "tlshello")
        self.assertEqual(frag["length"], "10-20")
        self.assertEqual(frag["interval"], "10-20")
        # finalmask-зеркало (рецепт «Final Mask» из пастбина DPI/CHECKER)
        proxy = [ob for ob in cfg["outbounds"] if ob["tag"] == "proxy"][0]
        self.assertEqual(
            proxy["streamSettings"]["finalmask"]["tcp"][0]["settings"],
            {"packets": "tlshello", "length": "10-20", "interval": "10-20"})

    def test_noise_added_when_params_present(self):
        """Комбо fragment+noise: noises в settings freedom-outbound."""
        from chimera.modules.fragment_link import _build_xray_client_json
        cfg = _build_xray_client_json(
            self._state(), "1-3", "10-20", "10-20",
            noise_packet="20-50", noise_delay="10-20")
        frag_ob = [ob for ob in cfg["outbounds"] if ob.get("tag") == "fragment"][0]
        self.assertIn("fragment", frag_ob["settings"])
        noises = frag_ob["settings"]["noises"]
        self.assertEqual(noises[0]["type"], "rand")
        self.assertEqual(noises[0]["packet"], "20-50")
        self.assertEqual(noises[0]["delay"], "10-20")
        # сингулярный noise (удалён из Xray-core) не появляется
        self.assertNotIn("noise", frag_ob["settings"])
        # основной outbound: dialerProxy, без fragment/noise-ключей
        proxy = [ob for ob in cfg["outbounds"] if ob["tag"] == "proxy"][0]
        sockopt = proxy["streamSettings"]["sockopt"]
        self.assertEqual(sockopt["dialerProxy"], "fragment")
        self.assertNotIn("fragment", sockopt)
        self.assertNotIn("noise", sockopt)
        # DUAL-схема noise-зеркала (18.11.2026): finalmask.udp несёт
        # noise-маску — зеркало легаси noises (rand=packet, delay=delay)
        fm = proxy["streamSettings"]["finalmask"]
        self.assertEqual(
            fm["udp"][0]["settings"]["noise"],
            [{"rand": "20-50", "delay": "10-20"}])

    def test_noise_omitted_when_params_absent(self):
        """Без noise-параметров noises на fragment-outbound нет (обратная
        совместимость), в sockopt тоже нет ни noises, ни noise."""
        from chimera.modules.fragment_link import _build_xray_client_json
        cfg = _build_xray_client_json(self._state(), "1-3", "10-20", "10-20")
        frag_ob = [ob for ob in cfg["outbounds"] if ob.get("tag") == "fragment"][0]
        self.assertNotIn("noises", frag_ob["settings"])
        self.assertNotIn("noise", frag_ob["settings"])
        proxy = [ob for ob in cfg["outbounds"] if ob["tag"] == "proxy"][0]
        sockopt = proxy["streamSettings"]["sockopt"]
        self.assertNotIn("noise", sockopt)
        self.assertNotIn("noises", sockopt)
        # без noise-параметров — и udp-ветки в finalmask нет
        # (только tcp-фрагмент-зеркало, прежнее поведение)
        self.assertNotIn("udp", proxy["streamSettings"]["finalmask"])


class TestBuildSingboxJson(unittest.TestCase):
    """_build_singbox_json — генерация Sing-box конфига."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def _state(self):
        return {
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "public_key": "PUBKEY",
            "short_id": "abcd",
            "reality_dest": "dest:443",
            "fingerprint": "chrome",
            "server_port": 443,
        }

    def test_returns_dict_with_required_keys(self):
        from chimera.modules.fragment_link import _build_singbox_json
        cfg = _build_singbox_json(self._state(), "1-3", "3-7", "10-20")
        for key in ("inbounds", "outbounds", "route"):
            self.assertIn(key, cfg)

    def test_has_socks_and_http_inbounds(self):
        from chimera.modules.fragment_link import _build_singbox_json
        cfg = _build_singbox_json(self._state(), "1-3", "3-7", "10-20")
        types = [ib["type"] for ib in cfg["inbounds"]]
        self.assertIn("socks", types)
        self.assertIn("http", types)

    def test_fragment_in_outbound_when_present(self):
        from chimera.modules.fragment_link import _build_singbox_json
        cfg = _build_singbox_json(self._state(), "1-3", "3-7", "10-20")
        proxy = cfg["outbounds"][0]
        # fragment может быть на верхнем уровне outbound или в dial_fields
        frag = proxy.get("fragment") or proxy.get("dial_fields", {}).get("fragment")
        self.assertIsNotNone(frag)
        self.assertTrue(frag["enabled"])

    def test_fragment_omitted_when_params_empty(self):
        from chimera.modules.fragment_link import _build_singbox_json
        cfg = _build_singbox_json(self._state(), "", "", "")
        proxy = cfg["outbounds"][0]
        frag = proxy.get("fragment") or proxy.get("dial_fields", {}).get("fragment")
        self.assertIsNone(frag)

    def test_noise_added_when_params_present(self):
        """Комбо fragment+noise в sing-box: dial-поля fragment+noise."""
        from chimera.modules.fragment_link import _build_singbox_json
        cfg = _build_singbox_json(
            self._state(), "1-3", "10-20", "10-20",
            noise_packet="20-50", noise_delay="10-20")
        proxy = cfg["outbounds"][0]
        self.assertTrue(proxy["fragment"]["enabled"])
        self.assertTrue(proxy["noise"]["enabled"])
        self.assertEqual(proxy["noise"]["packet"], "20-50")
        self.assertEqual(proxy["noise"]["delay"], "10-20")

    def test_noise_omitted_when_params_absent(self):
        """Без noise-параметров dial noise нет (обратная совместимость)."""
        from chimera.modules.fragment_link import _build_singbox_json
        cfg = _build_singbox_json(self._state(), "1-3", "10-20", "10-20")
        proxy = cfg["outbounds"][0]
        self.assertNotIn("noise", proxy)


class TestLoadState(unittest.TestCase):
    """_load_state — чтение state."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state = self._tmpdir / "state.json"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch(self):
        return patch("chimera.modules.fragment_link._STATE_FILE", self._state)

    def test_returns_none_when_no_file(self):
        from chimera.modules.fragment_link import _load_state
        with self._patch():
            self.assertIsNone(_load_state())

    def test_returns_none_when_no_domain(self):
        from chimera.modules.fragment_link import _load_state
        self._state.write_text(json.dumps({"uuid": "u"}))
        with self._patch():
            self.assertIsNone(_load_state())

    def test_returns_state_when_valid(self):
        from chimera.modules.fragment_link import _load_state
        self._state.write_text(json.dumps({"domain": "x.com", "uuid": "u"}))
        with self._patch():
            st = _load_state()
        self.assertIsNotNone(st)
        self.assertEqual(st["domain"], "x.com")


class TestLoadStateUuidValidation(unittest.TestCase):
    """_load_state — валидация UUID из state.json (баг 1.2) в меню [F].

    Сценарий бага: дефолтный пользователь удалён, state.json['uuid']
    мёртвый → все ссылки и JSON-конфиги [F] получали мёртвый uuid
    («invalid request user id» у клиентов).
    """

    UUID_A    = "aaaaaaaa-0000-0000-0000-000000000001"
    UUID_DEAD = "deadbeef-0000-0000-0000-000000000000"

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state    = self._tmpdir / "state.json"
        self._xray_cfg = self._tmpdir / "config.json"
        self._users    = self._tmpdir / "users.json"
        self._xray_cfg.write_text(json.dumps({
            "inbounds": [{"settings": {"clients": [
                {"id": self.UUID_A, "email": "alice@example.com"}]}}],
        }))
        self._users.write_text(json.dumps([
            {"uuid": self.UUID_A, "email": "alice@example.com", "name": "alice"},
        ]))

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patches(self):
        return (
            patch("chimera.modules.fragment_link._STATE_FILE", self._state),
            patch("chimera.modules.fragment_config._STATE_FILE", self._state),
            patch("chimera.modules.fragment_config._XRAY_CONFIG_PATHS",
                  (self._xray_cfg,)),
            patch("chimera.modules.fragment_config._USERS_FILE", self._users),
        )

    def _payload(self, uuid_val):
        return {
            "domain": "vpn.example.com",
            "uuid": uuid_val,
            "protocol_mode": "reality",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
        }

    def test_valid_uuid_returns_state_no_prompt(self):
        """Валидный uuid → state как есть, промптов нет (обратная
        совместимость живых установок)."""
        from chimera.modules.fragment_link import _load_state
        self._state.write_text(json.dumps(self._payload(self.UUID_A)))
        p = self._patches()
        with p[0], p[1], p[2], p[3], \
             patch("builtins.input",
                   side_effect=AssertionError("промпт не должен вызываться")):
            st = _load_state()
        self.assertIsNotNone(st)
        self.assertEqual(st["uuid"], self.UUID_A)

    def test_dead_uuid_refuses_noninteractive(self):
        """Мёртвый uuid → None: ссылки/конфиги с мёртвым UUID [F] не
        генерируются (fail-safe)."""
        from chimera.modules.fragment_link import _load_state
        self._state.write_text(json.dumps(self._payload(self.UUID_DEAD)))
        p = self._patches()
        with p[0], p[1], p[2], p[3]:
            st = _load_state()
        self.assertIsNone(st)

    def test_dead_uuid_interactive_rebinds_state(self):
        """Мёртвый uuid в TUI → выбор живого пользователя → state.json
        перепривязан, генератор [F] работает с живым uuid."""
        from chimera.modules.fragment_link import _load_state
        self._state.write_text(json.dumps(self._payload(self.UUID_DEAD)))
        p = self._patches()
        with p[0], p[1], p[2], p[3], \
             patch("chimera.modules.fragment_config._is_interactive",
                   return_value=True), \
             patch("builtins.input", side_effect=["1"]):
            st = _load_state()
        self.assertIsNotNone(st)
        self.assertEqual(st["uuid"], self.UUID_A)
        on_disk = json.loads(self._state.read_text())
        self.assertEqual(on_disk["uuid"], self.UUID_A)
        self.assertIn("uuid_note", on_disk)


if __name__ == "__main__":
    unittest.main(verbosity=2)
