#!/usr/bin/env python3
"""
tests/test_fragment_fuzzer.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/fragment_fuzzer.py.

Покрывает:
  1. _build_test_client_config — xhttp_reality: xhttp + REALITY, БЕЗ flow
  2. _build_test_client_config — регрессия reality / xhttp
  3. _load_state — валидация UUID из state.json (баг 1.2): мёртвый uuid →
     отказ (None) в неинтерактивном режиме; валидный → state как есть.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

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


class TestBuildTestClientConfigXhttpReality(unittest.TestCase):
    """_build_test_client_config — ветка xhttp_reality (Режим A)."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._state = {
            "protocol_mode": "xhttp_reality",
            "domain": "vpn.example.com",
            "server_port": 443,
            "uuid": "test-uuid",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
            "fingerprint": "firefox",
            "xhttp_path": "/xhttp",
            "xhttp_mode": "stream-up",
            "xtls_flow": "xtls-rprx-vision",
        }

    def _build(self, state=None):
        from chimera.modules.fragment_fuzzer import _build_test_client_config
        return _build_test_client_config(state or self._state,
                                         "1-3", "3-7", "10-20", 10900)

    def test_xhttp_reality_without_flow(self):
        cfg = self._build()
        ob = cfg["outbounds"][0]
        ss = ob["streamSettings"]
        # users БЕЗ flow — xhttp-транспорт несовместим с vision
        self.assertNotIn("flow", ob["settings"]["vnext"][0]["users"][0])
        self.assertEqual(ss["network"], "xhttp")
        self.assertEqual(ss["security"], "reality")
        self.assertEqual(ss["xhttpSettings"],
                         {"path": "/xhttp", "mode": "stream-up"})
        rs = ss["realitySettings"]
        # SNI по канону: без AWG — domain
        self.assertEqual(rs["serverName"], "vpn.example.com")
        self.assertEqual(rs["publicKey"], "PUBKEY")
        self.assertEqual(rs["shortId"], "abcd1234")
        self.assertEqual(rs["spiderX"], "/")
        self.assertNotIn("tlsSettings", ss)
        # фрагментация на месте (вся суть fuzzer'а) — валидная схема:
        # freedom-outbound + dialerProxy на основном outbound
        frag_obs = [o for o in cfg["outbounds"] if o.get("tag") == "fragment"]
        self.assertEqual(len(frag_obs), 1)
        self.assertEqual(frag_obs[0]["protocol"], "freedom")
        self.assertEqual(frag_obs[0]["settings"]["fragment"]["length"], "3-7")
        self.assertEqual(ss["sockopt"]["dialerProxy"], "fragment")
        self.assertNotIn("fragment", ss["sockopt"])
        self.assertNotIn("noise", ss["sockopt"])
        # DUAL-схема (31.10.2026): finalmask зеркалит fragment каждого
        # варианта — честная матрица сравнения фаззера
        self.assertEqual(
            ss["finalmask"],
            {"tcp": [{"type": "fragment",
                      "settings": {"packets": "1-3", "length": "3-7",
                                   "interval": "10-20"}}]})

    def test_fragment_outbound_and_unique_tags(self):
        """fragment-outbound в конфиге fuzzer'а с точными settings.fragment;
        теги outbound уникальны (proxy/fragment/direct)."""
        cfg = self._build({**self._state, "protocol_mode": "reality",
                           "reality_dest": "dest.example.com:443"})
        frag_obs = [o for o in cfg["outbounds"] if o.get("tag") == "fragment"]
        self.assertEqual(len(frag_obs), 1)
        self.assertEqual(frag_obs[0]["protocol"], "freedom")
        self.assertEqual(
            frag_obs[0]["settings"]["fragment"],
            {"packets": "1-3", "length": "3-7", "interval": "10-20"})
        self.assertNotIn("noises", frag_obs[0]["settings"])
        tags = [o.get("tag") for o in cfg["outbounds"]]
        self.assertEqual(len(tags), len(set(tags)),
                         f"теги outbound должны быть уникальны: {tags}")
        for expected in ("proxy", "fragment", "direct"):
            self.assertIn(expected, tags)

    def test_xhttp_reality_awg_sni(self):
        """xhttp_reality + AWG Mode B: SNI = reality_dest (serverNames)."""
        state = {**self._state, "awg_exit_enabled": True,
                 "install_mode": "B", "reality_dest": "dest.example.com:443"}
        cfg = self._build(state)
        rs = cfg["outbounds"][0]["streamSettings"]["realitySettings"]
        self.assertEqual(rs["serverName"], "dest.example.com")

    def test_reality_regression(self):
        """Классический reality (Mode A): SNI = domain (canonical sni_hygiene).

        прежний тест ассертил баг — SNI брался из reality_dest даже
        БЕЗ Mode B/AWG, тогда как сервер в Mode A ждёт serverNames=[domain].
        Канонический рул (как в E2E-проверенной xhttp_reality ветке):
        Mode B + awg_exit_enabled + reality_dest → reality_dest, иначе domain.
        """
        cfg = self._build({**self._state, "protocol_mode": "reality",
                           "reality_dest": "dest.example.com:443"})
        ob = cfg["outbounds"][0]
        ss = ob["streamSettings"]
        self.assertEqual(ss["network"], "tcp")
        self.assertEqual(ss["security"], "reality")
        self.assertEqual(ob["settings"]["vnext"][0]["users"][0].get("flow"),
                         "xtls-rprx-vision")
        self.assertEqual(ss["realitySettings"]["serverName"],
                         "vpn.example.com")

    def test_reality_awg_mode_b_sni(self):
        """Классический reality + AWG Mode B: SNI = reality_dest."""
        cfg = self._build({**self._state, "protocol_mode": "reality",
                           "awg_exit_enabled": True, "install_mode": "B",
                           "reality_dest": "dest.example.com:443"})
        rs = cfg["outbounds"][0]["streamSettings"]["realitySettings"]
        self.assertEqual(rs["serverName"], "dest.example.com")

    def test_xhttp_regression(self):
        """xhttp (TLS, без REALITY): tlsSettings, нет realitySettings."""
        cfg = self._build({**self._state, "protocol_mode": "xhttp"})
        ob = cfg["outbounds"][0]
        ss = ob["streamSettings"]
        self.assertEqual(ss["security"], "tls")
        self.assertIn("tlsSettings", ss)
        self.assertNotIn("realitySettings", ss)


class TestLoadStateUuidValidation(unittest.TestCase):
    """_load_state — валидация UUID из state.json (баг 1.2) в фаззере.

    Сценарий бага: дефолтный пользователь удалён, state.json['uuid']
    мёртвый → оба режима фаззера (A: временные конфиги, B: fuzz_*.json)
    получали мёртвый uuid, все TLS-пробы падали в EOF.
    """

    UUID_A    = "aaaaaaaa-0000-0000-0000-000000000001"
    UUID_DEAD = "deadbeef-0000-0000-0000-000000000000"

    def setUp(self):
        _setup_core_in_sysmodules()
        import tempfile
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
            patch("chimera.modules.fragment_fuzzer._STATE_FILE", self._state),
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
        совместимость)."""
        from chimera.modules.fragment_fuzzer import _load_state
        self._state.write_text(json.dumps(self._payload(self.UUID_A)))
        p = self._patches()
        with p[0], p[1], p[2], p[3], \
             patch("builtins.input",
                   side_effect=AssertionError("промпт не должен вызываться")):
            st = _load_state()
        self.assertIsNotNone(st)
        self.assertEqual(st["uuid"], self.UUID_A)

    def test_dead_uuid_refuses_noninteractive(self):
        """Мёртвый uuid (не среди живых клиентов) → None: пробы и файлы
        fuzz_*.json с мёртвым UUID не создаются (fail-safe)."""
        from chimera.modules.fragment_fuzzer import _load_state
        self._state.write_text(json.dumps(self._payload(self.UUID_DEAD)))
        p = self._patches()
        with p[0], p[1], p[2], p[3]:
            st = _load_state()
        self.assertIsNone(st)

    def test_dead_uuid_interactive_rebinds_state(self):
        """Мёртвый uuid в TUI → выбор живого пользователя → state.json
        перепривязан, фаззер работает с живым uuid."""
        from chimera.modules.fragment_fuzzer import _load_state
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

    def test_no_state_file_returns_none(self):
        """state.json отсутствует → None (прежнее поведение)."""
        from chimera.modules.fragment_fuzzer import _load_state
        p = self._patches()
        with p[0], p[1], p[2], p[3]:
            st = _load_state()
        self.assertIsNone(st)

    def test_no_domain_returns_none(self):
        """state.json без domain → None (прежнее поведение)."""
        from chimera.modules.fragment_fuzzer import _load_state
        self._state.write_text(json.dumps({"uuid": self.UUID_A}))
        p = self._patches()
        with p[0], p[1], p[2], p[3]:
            st = _load_state()
        self.assertIsNone(st)


if __name__ == "__main__":
    unittest.main(verbosity=2)
