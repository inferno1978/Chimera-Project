#!/usr/bin/env python3
"""
tests/test_fragment_config.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/fragment_config.py.

Покрывает:
  1. build_fragment_sockopt — sockopt основного outbound (dialerProxy)
  2. build_fragment_outbound — freedom-outbound с settings.fragment(+noises)
  3. _validate_range_str — валидация диапазонов "3-7"
  4. _FRAGMENT_PRESETS — структура пресетов
  5. generate_fragment_client_config — генерация конфига (mocked state)

Валидная схема Xray-core (infra/conf/freedom.go + transport_sockopt.go):
fragment/noises живут в settings freedom-outbound, основной outbound
цепляется через streamSettings.sockopt.dialerProxy. Поля fragment/noise
внутри sockopt ядром НЕ поддерживались (плацебо до фикса 2026-10-28).
"""
from __future__ import annotations

import json
import sys
import tempfile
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


class TestBuildFragmentSockopt(unittest.TestCase):
    """build_fragment_sockopt — sockopt ОСНОВНОГО (proxy) outbound."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_dict_with_required_keys(self):
        from chimera.modules.fragment_config import build_fragment_sockopt
        s = build_fragment_sockopt()
        # TFO (tcpFastOpen) УБРАН из дефолта — инцидент 28.08.2026 (DPI
        # резал data-in-SYN). Проверяем что базовые поля на месте.
        for key in ("tcpKeepAliveInterval", "tcpKeepAliveIdle",
                     "tcpUserTimeout", "tcpCongestion", "dialerProxy"):
            self.assertIn(key, s)
        self.assertNotIn("tcpFastOpen", s,
                         "TFO не должен быть в sockopt по умолчанию")
        # Регрессия плацебо-схемы: в sockopt основного outbound НЕТ полей
        # fragment/noise — фрагментацию выполняет freedom-outbound.
        self.assertNotIn("fragment", s)
        self.assertNotIn("noise", s)

    def test_default_values(self):
        from chimera.modules.fragment_config import (
            build_fragment_sockopt, FRAGMENT_OUTBOUND_TAG,
        )
        s = build_fragment_sockopt()
        self.assertNotIn("tcpFastOpen", s)
        self.assertEqual(s["tcpCongestion"], "bbr")
        self.assertEqual(s["tcpKeepAliveInterval"], 15)
        self.assertEqual(s["tcpKeepAliveIdle"], 60)
        self.assertEqual(s["tcpUserTimeout"], 30000)
        # основное соединение набирается через freedom-outbound
        self.assertEqual(s["dialerProxy"], FRAGMENT_OUTBOUND_TAG)

    def test_tfo_added_when_enabled(self):
        """При включённом TFO (override) поле tcpFastOpen появляется."""
        from chimera.modules import tfo_settings
        from chimera.modules.fragment_config import build_fragment_sockopt
        tfo_settings.set_tfo_override(True)
        try:
            s = build_fragment_sockopt()
            self.assertTrue(s.get("tcpFastOpen"))
        finally:
            tfo_settings.clear_tfo_override()

    def test_custom_values_ignored_signature_compat(self):
        """packets/length/interval сохранены в сигнатуре только для
        совместимости вызовов (fragment_link/mux/fuzzer): на результат они
        НЕ влияют — значения фрагментации задаёт build_fragment_outbound,
        здесь всегда dialerProxy без placebo-ключей."""
        from chimera.modules.fragment_config import build_fragment_sockopt
        s = build_fragment_sockopt(packets="5-10", length="100-200", interval="50-100")
        self.assertEqual(s["dialerProxy"], "fragment")
        self.assertNotIn("fragment", s)
        self.assertNotIn("noise", s)


class TestStreamFinalmask(unittest.TestCase):
    """build_stream_finalmask/apply_stream_finalmask — DUAL-схема finalmask
    (миграция Xray 26.10.29: freedom.fragment deprecated →
    streamSettings.finalmask.tcp). Проставляется ВДОБАВОК к legacy-паре
    (freedom.settings.fragment + sockopt.dialerProxy), а не вместо неё;
    ядра < миграции поле молча игнорируют (encoding/json)."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_structure_final_mask_recipe(self):
        """Структура = «Final Mask» (пастбин DPI/CHECKER): tcp→[{type,
        settings}], значения зеркалируют freedom.settings.fragment."""
        from chimera.modules.fragment_config import build_stream_finalmask
        fm = build_stream_finalmask("tlshello", "10-20", "10-20")
        self.assertEqual(fm, {"tcp": [{
            "type": "fragment",
            "settings": {"packets": "tlshello", "length": "10-20",
                         "interval": "10-20"},
        }]})

    def test_incomplete_params_return_none(self):
        """Неполные параметры → None: proxy-outbound остаётся чистым
        (как при пресете «0»)."""
        from chimera.modules.fragment_config import build_stream_finalmask
        self.assertIsNone(build_stream_finalmask("", "", ""))
        self.assertIsNone(build_stream_finalmask("tlshello", "", "10-20"))
        self.assertIsNone(build_stream_finalmask("", "10-20", "10-20"))

    def test_env_knob_off(self):
        """CHIMERA_FRAGMENT_FINALMASK=0 — escape-hatch (дефолт вкл)."""
        import os
        from chimera.modules.fragment_config import (
            build_stream_finalmask, apply_stream_finalmask)
        with patch.dict(os.environ, {"CHIMERA_FRAGMENT_FINALMASK": "0"}):
            self.assertIsNone(
                build_stream_finalmask("tlshello", "10-20", "10-20"))
            ob = {"tag": "proxy", "streamSettings": {}}
            self.assertIsNone(
                apply_stream_finalmask(ob, "tlshello", "10-20", "10-20"))
            self.assertNotIn("finalmask", ob["streamSettings"])
        # дефолт (переменной нет) — включено
        ob = {"tag": "proxy", "streamSettings": {}}
        fm = apply_stream_finalmask(ob, "tlshello", "10-20", "10-20")
        self.assertIsNotNone(fm)
        self.assertEqual(ob["streamSettings"]["finalmask"], fm)

    def test_apply_sets_on_stream_settings_keeps_legacy(self):
        """finalmask проставляется в streamSettings, legacy-пара не тронута:
        dual, а не замена."""
        from chimera.modules.fragment_config import apply_stream_finalmask
        ob = {"tag": "proxy",
              "streamSettings": {"sockopt": {"dialerProxy": "fragment"}}}
        fm = apply_stream_finalmask(ob, "tlshello", "10-20", "10-20")
        self.assertEqual(
            ob["streamSettings"]["finalmask"]["tcp"][0]["settings"]["packets"],
            "tlshello")
        self.assertIs(ob["streamSettings"]["finalmask"], fm)
        self.assertEqual(
            ob["streamSettings"]["sockopt"]["dialerProxy"], "fragment")


class TestStreamFinalmaskNoise(unittest.TestCase):
    """build_stream_finalmask_noise — DUAL-схема noise-зеркала
    (миграция Xray 26.10.29: freedom.noises deprecated →
    streamSettings.finalmask.udp, тип маски "noise"). Проставляется
    ВДОБАВОК к legacy-паре (freedom.settings.noises) и к tcp-фрагмент-
    зеркалу; ядра, не знающие finalmask, поле игнорируют целиком
    (encoding/json) — та же матрица совместимости, что у fragment-dual."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_structure_noise_recipe(self):
        """Структура noise-маски = NoiseMask/NoiseItem (infra/conf/
        transport_finalmask.go): легаси packet(type=rand) → rand,
        легаси delay → delay; «rand» НЕ переносится в type (там — тип
        контента фиксированного packet: str/hex/base64/array)."""
        from chimera.modules.fragment_config import build_stream_finalmask_noise
        nm = build_stream_finalmask_noise("20-50", "10-20")
        self.assertEqual(nm, {
            "type": "noise",
            "settings": {"noise": [
                {"rand": "20-50", "delay": "10-20"},
            ]},
        })

    def test_incomplete_params_return_none(self):
        """Неполные параметры шума → None: noise-зеркала нет, fragment-dual
        не тронут (как при комбо без шума)."""
        from chimera.modules.fragment_config import build_stream_finalmask_noise
        self.assertIsNone(build_stream_finalmask_noise("", ""))
        self.assertIsNone(build_stream_finalmask_noise("20-50", ""))
        self.assertIsNone(build_stream_finalmask_noise("", "10-20"))

    def test_env_knob_noise_off(self):
        """CHIMERA_FINALMASK_NOISE=0 — точечный escape-hatch (дефолт вкл):
        глушит только noise-запись, tcp-фрагмент-зеркало живо."""
        import os
        from chimera.modules.fragment_config import (
            build_stream_finalmask_noise, apply_stream_finalmask)
        with patch.dict(os.environ, {"CHIMERA_FINALMASK_NOISE": "0"}):
            self.assertIsNone(build_stream_finalmask_noise("20-50", "10-20"))
            ob = {"tag": "proxy", "streamSettings": {}}
            fm = apply_stream_finalmask(ob, "1-3", "10-20", "10-20",
                                        "20-50", "10-20")
            self.assertEqual(fm, {"tcp": [{
                "type": "fragment",
                "settings": {"packets": "1-3", "length": "10-20",
                             "interval": "10-20"},
            }]})
        # дефолт (переменной нет) — включено
        self.assertIsNotNone(build_stream_finalmask_noise("20-50", "10-20"))

    def test_common_knob_gates_noise_too(self):
        """CHIMERA_FRAGMENT_FINALMASK=0 глушит finalmask ЦЕЛИКОМ —
        включая noise-запись (общий рубильник старше и главнее)."""
        import os
        from chimera.modules.fragment_config import apply_stream_finalmask
        with patch.dict(os.environ, {"CHIMERA_FRAGMENT_FINALMASK": "0"}):
            ob = {"tag": "proxy", "streamSettings": {}}
            fm = apply_stream_finalmask(ob, "1-3", "10-20", "10-20",
                                        "20-50", "10-20")
            self.assertIsNone(fm)
            self.assertNotIn("finalmask", ob["streamSettings"])

    def test_apply_combo_tcp_and_udp(self):
        """Комбо fragment+noise: finalmask несёт tcp-фрагмент-запись И
        udp noise-запись; legacy-пара (dialerProxy + noises на
        freedom-outbound) не тронута — dual, а не замена."""
        from chimera.modules.fragment_config import apply_stream_finalmask
        ob = {"tag": "proxy",
              "streamSettings": {"sockopt": {"dialerProxy": "fragment"}}}
        fm = apply_stream_finalmask(ob, "1-3", "10-20", "10-20",
                                    "20-50", "10-20")
        self.assertEqual(fm, {
            "tcp": [{"type": "fragment",
                     "settings": {"packets": "1-3", "length": "10-20",
                                  "interval": "10-20"}}],
            "udp": [{"type": "noise",
                     "settings": {"noise": [{"rand": "20-50",
                                             "delay": "10-20"}]}}],
        })
        self.assertIs(ob["streamSettings"]["finalmask"], fm)
        self.assertEqual(
            ob["streamSettings"]["sockopt"]["dialerProxy"], "fragment")

    def test_apply_noise_only_without_fragment(self):
        """Фрагмент выключен (пресет «0»), шум включён: финальная маска
        состоит из одной noise-записи (udp), tcp-ветки нет."""
        from chimera.modules.fragment_config import apply_stream_finalmask
        ob = {"tag": "proxy", "streamSettings": {}}
        fm = apply_stream_finalmask(ob, "", "", "", "20-50", "5-10")
        self.assertEqual(fm, {"udp": [{
            "type": "noise",
            "settings": {"noise": [{"rand": "20-50", "delay": "5-10"}]},
        }]})
        self.assertIs(ob["streamSettings"]["finalmask"], fm)

    def test_apply_without_noise_args_only_tcp(self):
        """Без noise-аргументов — прежнее поведение: только tcp-запись,
        udp-ветки нет (обратная совместимость fragment-семьи)."""
        from chimera.modules.fragment_config import apply_stream_finalmask
        ob = {"tag": "proxy", "streamSettings": {}}
        fm = apply_stream_finalmask(ob, "tlshello", "10-20", "10-20")
        self.assertEqual(fm, {"tcp": [{
            "type": "fragment",
            "settings": {"packets": "tlshello", "length": "10-20",
                         "interval": "10-20"},
        }]})
        self.assertNotIn("udp", fm)


class TestBuildFragmentOutbound(unittest.TestCase):
    """build_fragment_outbound — freedom-outbound (валидная схема Xray-core)."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_freedom_outbound_with_fragment_settings(self):
        from chimera.modules.fragment_config import (
            build_fragment_outbound, FRAGMENT_OUTBOUND_TAG,
        )
        ob = build_fragment_outbound()
        self.assertEqual(ob["tag"], FRAGMENT_OUTBOUND_TAG)
        self.assertEqual(ob["protocol"], "freedom")
        frag = ob["settings"]["fragment"]
        self.assertEqual(frag["packets"], "1-3")
        self.assertEqual(frag["length"], "3-7")
        self.assertEqual(frag["interval"], "10-20")
        # без noise-аргументов — ни noises, ни сингулярного noise
        self.assertNotIn("noises", ob["settings"])
        self.assertNotIn("noise", ob["settings"])

    def test_custom_values(self):
        from chimera.modules.fragment_config import build_fragment_outbound
        ob = build_fragment_outbound(
            packets="5-10", length="100-200", interval="50-100")
        self.assertEqual(ob["settings"]["fragment"]["packets"], "5-10")
        self.assertEqual(ob["settings"]["fragment"]["length"], "100-200")
        self.assertEqual(ob["settings"]["fragment"]["interval"], "50-100")

    def test_noises_added_when_noise_args_present(self):
        """noise_packet+noise_delay → массив noises в settings (комбо)."""
        from chimera.modules.fragment_config import build_fragment_outbound
        ob = build_fragment_outbound(noise_packet="100-200", noise_delay="50-100")
        noises = ob["settings"]["noises"]
        self.assertIsInstance(noises, list)
        self.assertEqual(len(noises), 1)
        self.assertEqual(noises[0]["type"], "rand")
        self.assertEqual(noises[0]["packet"], "100-200")
        self.assertEqual(noises[0]["delay"], "50-100")
        # сингулярный "noise" из Xray-core удалён — только массив noises
        self.assertNotIn("noise", ob["settings"])

    def test_noises_omitted_when_single_noise_arg(self):
        """Комбо «обе или ни одной»: один noise-аргумент — noises НЕТ."""
        from chimera.modules.fragment_config import build_fragment_outbound
        ob = build_fragment_outbound(noise_packet="100-200")
        self.assertNotIn("noises", ob["settings"])
        self.assertNotIn("noise", ob["settings"])

    def test_custom_tag(self):
        from chimera.modules.fragment_config import build_fragment_outbound
        ob = build_fragment_outbound(tag="frag-custom")
        self.assertEqual(ob["tag"], "frag-custom")

    def test_tcp_tuning_in_stream_settings_sockopt(self):
        """TCP-тюнинг продублирован на freedom-outbound: фактический dial
        выполняет именно он (без dialerProxy — это терминальный dialer)."""
        from chimera.modules.fragment_config import build_fragment_outbound
        sso = build_fragment_outbound()["streamSettings"]["sockopt"]
        for key in ("tcpKeepAliveInterval", "tcpKeepAliveIdle",
                    "tcpUserTimeout", "tcpCongestion"):
            self.assertIn(key, sso)
        self.assertEqual(sso["tcpCongestion"], "bbr")
        self.assertNotIn("tcpFastOpen", sso)
        self.assertNotIn("dialerProxy", sso)
        # fragment/noise в sockopt — невалидная схема, их тут быть не должно
        self.assertNotIn("fragment", sso)
        self.assertNotIn("noise", sso)

    def test_tfo_added_when_enabled(self):
        from chimera.modules import tfo_settings
        from chimera.modules.fragment_config import build_fragment_outbound
        tfo_settings.set_tfo_override(True)
        try:
            sso = build_fragment_outbound()["streamSettings"]["sockopt"]
            self.assertTrue(sso.get("tcpFastOpen"))
        finally:
            tfo_settings.clear_tfo_override()


class TestValidateRangeStr(unittest.TestCase):
    """_validate_range_str — валидатор диапазонов."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_single_number_valid(self):
        from chimera.modules.fragment_config import _validate_range_str
        self.assertTrue(_validate_range_str("3", "test"))
        self.assertTrue(_validate_range_str("10", "test"))

    def test_range_valid(self):
        from chimera.modules.fragment_config import _validate_range_str
        self.assertTrue(_validate_range_str("3-7", "test"))
        self.assertTrue(_validate_range_str("1-100", "test"))

    def test_zero_invalid(self):
        from chimera.modules.fragment_config import _validate_range_str
        self.assertFalse(_validate_range_str("0", "test"))
        self.assertFalse(_validate_range_str("0-5", "test"))

    def test_reversed_range_invalid(self):
        from chimera.modules.fragment_config import _validate_range_str
        self.assertFalse(_validate_range_str("7-3", "test"))

    def test_non_numeric_invalid(self):
        from chimera.modules.fragment_config import _validate_range_str
        self.assertFalse(_validate_range_str("abc", "test"))
        self.assertFalse(_validate_range_str("a-b", "test"))

    def test_three_parts_invalid(self):
        from chimera.modules.fragment_config import _validate_range_str
        self.assertFalse(_validate_range_str("3-7-9", "test"))

    def test_strips_whitespace(self):
        from chimera.modules.fragment_config import _validate_range_str
        self.assertTrue(_validate_range_str("  3-7  ", "test"))

    def test_tlshello_valid_for_packets(self):
        """Спец-значение 'tlshello' валидно ТОЛЬКО для поля packets
        (Xray sockopt.fragment.packets — фрагментировать до конца
        TLS ClientHello; живая валидация xray run -test 26.10.21 OK)."""
        from chimera.modules.fragment_config import _validate_range_str
        self.assertTrue(_validate_range_str("tlshello", "packets"))

    def test_tlshello_case_insensitive_and_whitespace(self):
        from chimera.modules.fragment_config import _validate_range_str
        self.assertTrue(_validate_range_str("TLSHELLO", "packets"))
        self.assertTrue(_validate_range_str("  tlshello ", "packets"))

    def test_tlshello_invalid_for_length_and_interval(self):
        """tlshello — спец-значение только packets; для length/interval
        оно невалидно (там Xray ждёт числовой диапазон)."""
        from chimera.modules.fragment_config import _validate_range_str
        self.assertFalse(_validate_range_str("tlshello", "length"))
        self.assertFalse(_validate_range_str("tlshello", "interval"))
        self.assertFalse(_validate_range_str("tlshello", "test"))


class TestFragmentPresets(unittest.TestCase):
    """_FRAGMENT_PRESETS — структура."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_has_aggressive_balanced_light_custom(self):
        from chimera.modules.fragment_config import _FRAGMENT_PRESETS
        for name in ("aggressive", "balanced", "light", "custom"):
            self.assertIn(name, _FRAGMENT_PRESETS)

    def test_each_preset_has_required_keys(self):
        from chimera.modules.fragment_config import _FRAGMENT_PRESETS
        for name, preset in _FRAGMENT_PRESETS.items():
            with self.subTest(preset=name):
                for key in ("packets", "length", "interval", "desc"):
                    self.assertIn(key, preset)


class TestGenerateFragmentClientConfig(unittest.TestCase):
    """generate_fragment_client_config — генерация конфига."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state = self._tmpdir / "state.json"
        self._frag_dir = self._tmpdir / "fragment"
        self._frag_dir.mkdir()

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch(self):
        return (
            patch("chimera.modules.fragment_config._STATE_FILE", self._state),
            patch("chimera.modules.fragment_config._FRAGMENT_DIR", self._frag_dir),
        )

    def test_returns_none_when_no_state(self):
        from chimera.modules.fragment_config import generate_fragment_client_config
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config("1-3", "3-7", "10-20")
        self.assertIsNone(result)

    def test_returns_none_when_no_domain(self):
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps({"uuid": "abc"}))
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config("1-3", "3-7", "10-20")
        self.assertIsNone(result)

    def test_returns_none_when_no_uuid(self):
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps({"domain": "x.com"}))
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config("1-3", "3-7", "10-20")
        self.assertIsNone(result)

    def test_generates_reality_config(self):
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps({
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "reality",
            "reality_dest": "dest.example.com:443",
            "reality_pubkey": "PUBKEY",
            "reality_privkey": "PRIVKEY",
            "reality_shortid": "abcd1234",
        }))
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config("1-3", "3-7", "10-20", label="test")
        self.assertIsNotNone(result)
        self.assertTrue(result.exists())
        content = result.read_text()
        self.assertIn("vpn.example.com", content)
        self.assertIn("test-uuid", content)

    def test_generates_xhttp_reality_config(self):
        """xhttp_reality: транспорт xhttp + REALITY TLS, БЕЗ flow."""
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps({
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "xhttp_reality",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
            "fingerprint": "firefox",
            "xhttp_path": "/xhttp",
            "xhttp_mode": "stream-up",
            "xtls_flow": "xtls-rprx-vision",
        }))
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config("1-3", "3-7", "10-20",
                                                     label="xhttpreality")
        self.assertIsNotNone(result)
        self.assertTrue(result.exists())
        data = json.loads(result.read_text())
        ob = data["outbounds"][0]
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
        # фрагментация на месте — валидная схема: freedom-outbound
        frag_obs = [ob for ob in data["outbounds"] if ob.get("tag") == "fragment"]
        self.assertEqual(len(frag_obs), 1,
                         "должен быть ровно один fragment-outbound")
        self.assertEqual(frag_obs[0]["protocol"], "freedom")
        self.assertEqual(frag_obs[0]["settings"]["fragment"]["length"], "3-7")
        # основной outbound цепляется через dialerProxy, без placebo-ключей
        self.assertEqual(ss["sockopt"]["dialerProxy"], "fragment")
        self.assertNotIn("fragment", ss["sockopt"])
        self.assertNotIn("noise", ss["sockopt"])

    def test_generates_xhttp_reality_config_awg_sni(self):
        """xhttp_reality + AWG Mode B: SNI = reality_dest (serverNames)."""
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps({
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "xhttp_reality",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
            "awg_exit_enabled": True,
            "install_mode": "B",
            "reality_dest": "dest.example.com:443",
        }))
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config("1-3", "3-7", "10-20",
                                                     label="xhttprealityawg")
        self.assertIsNotNone(result)
        data = json.loads(result.read_text())
        rs = data["outbounds"][0]["streamSettings"]["realitySettings"]
        self.assertEqual(rs["serverName"], "dest.example.com")

    def test_sanitizes_label(self):
        """label с пробелами и спецсимволами — санитизируется."""
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps({
            "domain": "x.com", "uuid": "u",
            "protocol_mode": "reality",
            "reality_dest": "d:443", "reality_pubkey": "p",
            "reality_privkey": "k", "reality_shortid": "s",
        }))
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config("1-3", "3-7", "10-20",
                                                     label="test name!@#")
        self.assertIsNotNone(result)
        # имя файла должно содержать только alnum/-/_
        for c in result.name:
            self.assertTrue(c.isalnum() or c in "-_.")

    def test_generates_config_with_tlshello_packets(self):
        """packets='tlshello' проходит насквозь в settings.fragment
        freedom-outbound (рецепт DPI/CHECKER окт-2026)."""
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps({
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "reality",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
        }))
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config(
                "tlshello", "10-20", "10-20", label="tlshello_recipe")
        self.assertIsNotNone(result)
        data = json.loads(result.read_text())
        proxy = data["outbounds"][0]
        sockopt = proxy["streamSettings"]["sockopt"]
        frag_ob = [ob for ob in data["outbounds"]
                   if ob.get("tag") == "fragment"][0]
        frag = frag_ob["settings"]["fragment"]
        self.assertEqual(frag["packets"], "tlshello")
        self.assertEqual(frag["length"], "10-20")
        self.assertEqual(frag["interval"], "10-20")
        # основной outbound: dialerProxy есть, fragment-ключа нет
        self.assertEqual(sockopt["dialerProxy"], "fragment")
        self.assertNotIn("fragment", sockopt)
        # DUAL-схема (31.10.2026): finalmask зеркалит fragment (миграция
        # Xray 26.10.29: freedom.fragment deprecated → finalmask.tcp)
        self.assertEqual(
            proxy["streamSettings"]["finalmask"],
            {"tcp": [{"type": "fragment",
                      "settings": {"packets": "tlshello", "length": "10-20",
                                   "interval": "10-20"}}]})
        # noise не добавлен — комбо опционально (ни noises, ни noise)
        self.assertNotIn("noises", frag_ob["settings"])
        self.assertNotIn("noise", frag_ob["settings"])
        self.assertNotIn("noise", sockopt)

    def test_fragment_outbound_settings_passthrough(self):
        """Значения packets/length/interval доезжают в settings.fragment
        freedom-outbound без искажений (не в sockopt!)."""
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps({
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "reality",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
        }))
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config(
                "5-10", "100-200", "50-100", label="values_passthrough")
        self.assertIsNotNone(result)
        data = json.loads(result.read_text())
        frag_ob = [ob for ob in data["outbounds"]
                   if ob.get("tag") == "fragment"][0]
        self.assertEqual(frag_ob["settings"]["fragment"],
                         {"packets": "5-10", "length": "100-200",
                          "interval": "50-100"})

    def test_outbound_tags_unique(self):
        """Теги всех outbound уникальны (proxy/fragment/direct/block)."""
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps({
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "reality",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
        }))
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config(
                "1-3", "3-7", "10-20", label="tags_unique")
        self.assertIsNotNone(result)
        data = json.loads(result.read_text())
        tags = [ob.get("tag") for ob in data["outbounds"]]
        self.assertEqual(len(tags), len(set(tags)),
                         f"теги outbound должны быть уникальны: {tags}")
        for expected in ("proxy", "fragment", "direct", "block"):
            self.assertIn(expected, tags)

    def test_generates_config_with_fragment_and_noise(self):
        """Комбо fragment+noise одной генерацией: noise_packet+noise_delay
        → noises в settings freedom-outbound; без них — нет (обратная
        совместимость)."""
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps({
            "domain": "vpn.example.com",
            "uuid": "test-uuid",
            "protocol_mode": "reality",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
        }))
        with self._patch()[0], self._patch()[1]:
            result = generate_fragment_client_config(
                "1-3", "10-20", "10-20", label="combo_noise",
                noise_packet="10-20", noise_delay="5-10")
        self.assertIsNotNone(result)
        data = json.loads(result.read_text())
        sockopt = data["outbounds"][0]["streamSettings"]["sockopt"]
        frag_ob = [ob for ob in data["outbounds"]
                   if ob.get("tag") == "fragment"][0]
        self.assertEqual(frag_ob["settings"]["fragment"]["length"], "10-20")
        noises = frag_ob["settings"]["noises"]
        self.assertEqual(noises[0]["type"], "rand")
        self.assertEqual(noises[0]["packet"], "10-20")
        self.assertEqual(noises[0]["delay"], "5-10")
        # основной outbound чист: dialerProxy, без fragment/noise
        self.assertEqual(sockopt["dialerProxy"], "fragment")
        self.assertNotIn("fragment", sockopt)
        self.assertNotIn("noise", sockopt)
        # сингулярный noise (удалён из Xray-core) не появляется нигде
        self.assertNotIn("noise", frag_ob["settings"])


class TestClientFragmentSettings(unittest.TestCase):
    """get_client_fragment_settings / _save_client_fragment_state —
    тумблер fragment-аддона дефолтного экспорта."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_none_when_absent_or_disabled(self):
        from chimera.modules.fragment_config import get_client_fragment_settings
        self.assertIsNone(get_client_fragment_settings({}))
        self.assertIsNone(get_client_fragment_settings(
            {"client_fragment": {"enabled": False, "packets": "1-3"}}))
        self.assertIsNone(get_client_fragment_settings(
            {"client_fragment": {}}))

    def test_returns_none_when_params_incomplete(self):
        """Честный экспорт: неполные параметры = выключено (None)."""
        from chimera.modules.fragment_config import get_client_fragment_settings
        self.assertIsNone(get_client_fragment_settings(
            {"client_fragment": {"enabled": True, "packets": "1-3"}}))
        self.assertIsNone(get_client_fragment_settings(
            {"client_fragment": {"enabled": True, "packets": "1-3",
                                  "length": "", "interval": "10-20"}}))

    def test_returns_settings_when_enabled(self):
        from chimera.modules.fragment_config import get_client_fragment_settings
        cf = {"enabled": True, "packets": "tlshello",
              "length": "10-20", "interval": "10-20"}
        got = get_client_fragment_settings({"client_fragment": cf})
        self.assertEqual(got, {"packets": "tlshello",
                               "length": "10-20", "interval": "10-20"})

    def test_returns_none_for_non_dict_input(self):
        from chimera.modules.fragment_config import get_client_fragment_settings
        self.assertIsNone(get_client_fragment_settings(None))
        self.assertIsNone(get_client_fragment_settings(
            {"client_fragment": "garbage"}))

    def test_save_roundtrip_preserves_other_state(self):
        """_save_client_fragment_state не затирает остальные ключи state.json
        и округляет блок client_fragment через get_client_fragment_settings."""
        import tempfile
        from chimera.modules import fragment_config
        tmpdir = Path(tempfile.mkdtemp())
        state_file = tmpdir / "state.json"
        state_file.write_text(json.dumps({
            "domain": "x.com", "uuid": "u", "client_fragment": {"enabled": False},
        }))
        try:
            with patch("chimera.modules.fragment_config._STATE_FILE", state_file):
                ok = fragment_config._save_client_fragment_state(
                    {"enabled": True, "packets": "tlshello",
                     "length": "10-20", "interval": "10-20"})
                self.assertTrue(ok)
                st = json.loads(state_file.read_text())
                # остальной state цел
                self.assertEqual(st["domain"], "x.com")
                self.assertEqual(st["uuid"], "u")
                # блок записан и читается тумблером
                self.assertEqual(
                    fragment_config.get_client_fragment_settings(st),
                    {"packets": "tlshello", "length": "10-20",
                     "interval": "10-20"})
        finally:
            import shutil
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestResolveGenerationUuid(unittest.TestCase):
    """resolve_generation_uuid — валидация UUID из state.json (баг 1.2).

    Сценарий бага: после установки state.json['uuid'] указывает на
    дефолтного пользователя; админ создаёт реальных пользователей и
    удаляет дефолтного — генераторы продолжали писать конфиги с мёртвым
    UUID («invalid request user id» у клиентов).
    """

    UUID_DEAD = "deadbeef-0000-0000-0000-000000000000"
    UUID_A    = "aaaaaaaa-0000-0000-0000-000000000001"
    UUID_B    = "bbbbbbbb-0000-0000-0000-000000000002"

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state     = self._tmpdir / "state.json"
        self._frag_dir  = self._tmpdir / "fragment"
        self._xray_cfg  = self._tmpdir / "config.json"
        self._users     = self._tmpdir / "users.json"
        self._frag_dir.mkdir()
        # Живой config.json: два клиента (в разных inbounds)
        self._xray_cfg.write_text(json.dumps({
            "inbounds": [
                {"tag": "vless-in", "protocol": "vless",
                 "settings": {"clients": [
                     {"id": self.UUID_A, "email": "alice@example.com"},
                     {"id": self.UUID_B, "email": "bob@example.com"},
                 ]}},
            ],
        }))
        self._users.write_text(json.dumps([
            {"uuid": self.UUID_A, "email": "alice@example.com", "name": "alice"},
            {"uuid": self.UUID_B, "email": "bob@example.com", "name": "bob"},
        ]))

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patches(self):
        return (
            patch("chimera.modules.fragment_config._STATE_FILE", self._state),
            patch("chimera.modules.fragment_config._FRAGMENT_DIR", self._frag_dir),
            patch("chimera.modules.fragment_config._XRAY_CONFIG_PATHS",
                  (self._xray_cfg,)),
            patch("chimera.modules.fragment_config._USERS_FILE", self._users),
        )

    def _run(self, state, interactive=False, input_side=None):
        from chimera.modules import fragment_config
        patches = list(self._patches())
        patches.append(patch("chimera.modules.fragment_config._is_interactive",
                             return_value=interactive))
        if input_side is not None:
            patches.append(patch("builtins.input", side_effect=input_side))
        with patches[0], patches[1], patches[2], patches[3]:
            with patches[4]:
                if input_side is not None:
                    with patches[5]:
                        return fragment_config.resolve_generation_uuid(state)
                return fragment_config.resolve_generation_uuid(state)

    def test_live_uuid_returned_as_is_no_prompt(self):
        """Валидный uuid → uuid без промптов и БЕЗ записи state.json
        (обратная совместимость: живые установки ничего не замечают)."""
        self._state.write_text(json.dumps({
            "domain": "vpn.example.com", "uuid": self.UUID_A}))
        state = {"domain": "vpn.example.com", "uuid": self.UUID_A}
        with patch("builtins.input",
                   side_effect=AssertionError("промпт не должен вызываться")):
            got = self._run(state, interactive=True)
        self.assertEqual(got, self.UUID_A)
        # state.json не перезаписан валидатором
        st = json.loads(self._state.read_text())
        self.assertEqual(st["uuid"], self.UUID_A)
        self.assertNotIn("uuid_note", st)

    def test_dead_uuid_noninteractive_refuses(self):
        """Мёртвый uuid без TTY → отказ (None): файлы с мёртвым UUID
        не создаются (fail-safe для скриптовых точек входа)."""
        state = {"domain": "vpn.example.com", "uuid": self.UUID_DEAD}
        got = self._run(state, interactive=False)
        self.assertIsNone(got)

    def test_dead_uuid_interactive_select_writes_back(self):
        """Мёртвый uuid в TUI → выбор живого пользователя (по номеру),
        выбранный uuid пишется в state.json с пояснением (uuid_note)."""
        self._state.write_text(json.dumps({
            "domain": "vpn.example.com", "uuid": self.UUID_DEAD,
            "public_key": "PUBKEY"}))
        state = {"domain": "vpn.example.com", "uuid": self.UUID_DEAD}
        got = self._run(state, interactive=True, input_side=["2"])
        self.assertEqual(got, self.UUID_B)
        # state dict замьютирован консистентно
        self.assertEqual(state["uuid"], self.UUID_B)
        # state.json перепривязан персистентно, остальные ключи целы
        st = json.loads(self._state.read_text())
        self.assertEqual(st["uuid"], self.UUID_B)
        self.assertEqual(st["domain"], "vpn.example.com")
        self.assertEqual(st["public_key"], "PUBKEY")
        self.assertIn("uuid_note", st)
        self.assertIn("перепривязан", st["uuid_note"])

    def test_dead_uuid_interactive_cancel(self):
        """Мёртвый uuid + отмена выбора (0) → None, state.json не трогаем."""
        self._state.write_text(json.dumps({"uuid": self.UUID_DEAD}))
        state = {"uuid": self.UUID_DEAD}
        got = self._run(state, interactive=True, input_side=["0"])
        self.assertIsNone(got)
        st = json.loads(self._state.read_text())
        self.assertEqual(st["uuid"], self.UUID_DEAD)

    def test_empty_uuid_with_live_users_prompts(self):
        """Пустой uuid при живых пользователях — тоже «мёртвый»:
        интерактивно предлагаем выбор."""
        state = {"domain": "vpn.example.com", "uuid": ""}
        got = self._run(state, interactive=True, input_side=["1"])
        self.assertEqual(got, self.UUID_A)

    def test_no_live_config_falls_back_to_state_uuid(self):
        """Живой config.json недоступен (нет сервера/клиентов) —
        валидация невозможна: прежнее поведение (state uuid как есть).
        Обратная совместимость тестовых/частичных окружений."""
        missing = self._tmpdir / "missing_config.json"
        state = {"domain": "vpn.example.com", "uuid": "whatever-uuid"}
        from chimera.modules import fragment_config
        with patch("chimera.modules.fragment_config._STATE_FILE", self._state), \
             patch("chimera.modules.fragment_config._XRAY_CONFIG_PATHS",
                   (missing,)), \
             patch("chimera.modules.fragment_config._USERS_FILE", self._users):
            got = fragment_config.resolve_generation_uuid(state)
        self.assertEqual(got, "whatever-uuid")

    def test_live_users_emails_from_users_json(self):
        """live_users_for_generation: email берётся из users.json
        (режим B), порядок — порядок clients в config.json."""
        from chimera.modules import fragment_config
        with patch("chimera.modules.fragment_config._XRAY_CONFIG_PATHS",
                   (self._xray_cfg,)), \
             patch("chimera.modules.fragment_config._USERS_FILE", self._users):
            live = fragment_config.live_users_for_generation()
        self.assertEqual([u["uuid"] for u in live],
                         [self.UUID_A, self.UUID_B])
        self.assertEqual([u["email"] for u in live],
                         ["alice@example.com", "bob@example.com"])

    def test_placeholder_uuid_not_live(self):
        """Плейсхолдер 000…0 (все пользователи отключены) — живым
        пользователем не считается."""
        cfg = self._tmpdir / "cfg_ph.json"
        cfg.write_text(json.dumps({
            "inbounds": [{"settings": {"clients": [
                {"id": "00000000-0000-0000-0000-000000000000",
                 "email": "disabled@placeholder"}]}}],
        }))
        from chimera.modules import fragment_config
        with patch("chimera.modules.fragment_config._XRAY_CONFIG_PATHS",
                   (cfg,)):
            self.assertEqual(fragment_config._read_live_clients(), {})


class TestGenerateFragmentConfigUuidGuard(unittest.TestCase):
    """generate_fragment_client_config + мёртвый state uuid (баг 1.2):
    файлы с мёртвым UUID не создаются; валидный uuid — без промптов."""

    UUID_A = "aaaaaaaa-0000-0000-0000-000000000001"

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state    = self._tmpdir / "state.json"
        self._frag_dir = self._tmpdir / "fragment"
        self._xray_cfg = self._tmpdir / "config.json"
        self._frag_dir.mkdir()
        self._xray_cfg.write_text(json.dumps({
            "inbounds": [{"settings": {"clients": [
                {"id": self.UUID_A, "email": "alice@example.com"}]}}],
        }))
        self._state_payload = {
            "domain": "vpn.example.com",
            "uuid": self.UUID_A,
            "protocol_mode": "reality",
            "public_key": "PUBKEY",
            "short_id": "abcd1234",
        }

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patches(self):
        return (
            patch("chimera.modules.fragment_config._STATE_FILE", self._state),
            patch("chimera.modules.fragment_config._FRAGMENT_DIR", self._frag_dir),
            patch("chimera.modules.fragment_config._XRAY_CONFIG_PATHS",
                  (self._xray_cfg,)),
            patch("chimera.modules.fragment_config._USERS_FILE",
                  self._tmpdir / "users.json"),
        )

    def test_valid_uuid_generates_without_prompt(self):
        """Валидный uuid + живые клиенты → файл создаётся, промптов нет
        (обратная совместимость)."""
        from chimera.modules.fragment_config import generate_fragment_client_config
        self._state.write_text(json.dumps(self._state_payload))
        p = self._patches()
        with p[0], p[1], p[2], p[3], \
             patch("builtins.input",
                   side_effect=AssertionError("промпт не должен вызываться")):
            result = generate_fragment_client_config(
                "1-3", "3-7", "10-20", label="valid_uuid")
        self.assertIsNotNone(result)
        data = json.loads(result.read_text())
        self.assertEqual(data["outbounds"][0]["settings"]["vnext"][0]
                         ["users"][0]["id"], self.UUID_A)

    def test_dead_uuid_refuses_no_file(self):
        """Мёртвый uuid (не в clients живого config.json) → None и НИ
        ОДНОГО файла: fail-safe неинтерактивного запуска."""
        from chimera.modules.fragment_config import generate_fragment_client_config
        payload = dict(self._state_payload,
                       uuid="deadbeef-0000-0000-0000-000000000000")
        self._state.write_text(json.dumps(payload))
        p = self._patches()
        with p[0], p[1], p[2], p[3]:
            result = generate_fragment_client_config(
                "1-3", "3-7", "10-20", label="dead_uuid")
        self.assertIsNone(result)
        self.assertEqual(list(self._frag_dir.glob("*.json")), [])

    def test_dead_uuid_interactive_rebound_and_generated(self):
        """Мёртвый uuid в TUI → выбор пользователя → state.json перепривязан
        → конфиг создаётся с выбранным ЖИВЫМ uuid."""
        from chimera.modules.fragment_config import generate_fragment_client_config
        payload = dict(self._state_payload,
                       uuid="deadbeef-0000-0000-0000-000000000000")
        self._state.write_text(json.dumps(payload))
        p = self._patches()
        with p[0], p[1], p[2], p[3], \
             patch("chimera.modules.fragment_config._is_interactive",
                   return_value=True), \
             patch("builtins.input", side_effect=["1"]):
            result = generate_fragment_client_config(
                "1-3", "3-7", "10-20", label="rebound_uuid")
        self.assertIsNotNone(result)
        data = json.loads(result.read_text())
        self.assertEqual(data["outbounds"][0]["settings"]["vnext"][0]
                         ["users"][0]["id"], self.UUID_A)
        # state.json перепривязан персистентно
        st = json.loads(self._state.read_text())
        self.assertEqual(st["uuid"], self.UUID_A)
        self.assertIn("uuid_note", st)


class TestFragmentConfigsSummary(unittest.TestCase):
    """fragment_configs_summary / render / status_line (баг 2.2)."""

    UUID_A = "aaaaaaaa-0000-0000-0000-000000000001"
    UUID_B = "bbbbbbbb-0000-0000-0000-000000000002"
    UUID_STALE = "cccccccc-0000-0000-0000-000000000003"

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._frag_dir = self._tmpdir / "fragment_configs"
        self._xray_cfg = self._tmpdir / "config.json"
        self._frag_dir.mkdir()
        self._xray_cfg.write_text(json.dumps({
            "inbounds": [{"settings": {"clients": [
                {"id": self.UUID_A, "email": "alice@example.com"},
                {"id": self.UUID_B, "email": "bob@example.com"},
            ]}}],
        }))

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _client_cfg(self, uuid_val):
        return {"outbounds": [
            {"tag": "proxy", "protocol": "vless",
             "settings": {"vnext": [{"address": "vpn.example.com", "port": 443,
                                     "users": [{"id": uuid_val,
                                                "encryption": "none"}]}]}},
            {"tag": "direct", "protocol": "freedom"},
        ]}

    def _write(self, name, payload):
        (self._frag_dir / name).write_text(json.dumps(payload, indent=2))

    def _patches(self, live=True):
        cfg = (self._xray_cfg,) if live else (self._tmpdir / "missing.json",)
        return (
            patch("chimera.modules.fragment_config._FRAGMENT_DIR", self._frag_dir),
            patch("chimera.modules.fragment_config._XRAY_CONFIG_PATHS", cfg),
        )

    def test_empty_dir_summary(self):
        from chimera.modules.fragment_config import fragment_configs_summary
        with self._patches()[0], self._patches()[1]:
            s = fragment_configs_summary()
        self.assertEqual(s["total"], 0)
        self.assertEqual(s["stale"], 0)
        self.assertEqual(s["valid"], 0)
        self.assertTrue(s["live_clients_readable"])

    def test_counts_attribution_and_validity(self):
        """11 frag_* (валидные) + 8 fuzz_* (устаревшие) + прочие —
        атрибуция по имени, валидность против живых clients."""
        from chimera.modules.fragment_config import fragment_configs_summary
        for i in range(11):
            self._write(f"frag_{i:02d}_preset.json", self._client_cfg(self.UUID_A))
        for i in range(8):
            self._write(f"fuzz_{i:02d}_label.json", self._client_cfg(self.UUID_STALE))
        self._write("fragment_recommended.json", self._client_cfg(self.UUID_B))
        with self._patches()[0], self._patches()[1]:
            s = fragment_configs_summary()
        self.assertEqual(s["total"], 20)
        self.assertEqual(s["by_module"], {"presets": 11, "fuzzer": 8, "other": 1})
        self.assertEqual(s["valid"], 12)   # 11 frag_* + fragment_recommended
        self.assertEqual(s["stale"], 8)
        self.assertEqual(s["unknown"], 0)
        self.assertTrue(s["live_clients_readable"])
        self.assertEqual(s["live_users"], 2)
        # per-file: у fuzz-файла мёртвый uuid
        fuzz_file = next(f for f in s["files"] if f["name"] == "fuzz_00_label.json")
        self.assertEqual(fuzz_file["uuid"], self.UUID_STALE)
        self.assertIs(fuzz_file["valid"], False)

    def test_unknown_validity_when_no_live_config(self):
        """Живой config.json недоступен → valid=None (unknown) для всех."""
        from chimera.modules.fragment_config import fragment_configs_summary
        self._write("frag_01_x.json", self._client_cfg(self.UUID_A))
        with self._patches(live=False)[0], self._patches(live=False)[1]:
            s = fragment_configs_summary()
        self.assertEqual(s["total"], 1)
        self.assertEqual(s["valid"], 0)
        self.assertEqual(s["stale"], 0)
        self.assertEqual(s["unknown"], 1)
        self.assertIsNone(s["files"][0]["valid"])
        self.assertFalse(s["live_clients_readable"])

    def test_file_without_uuid_counts_unknown(self):
        """Файл без vless-outbound (битый/чужой) — unknown, не stale."""
        from chimera.modules.fragment_config import fragment_configs_summary
        self._write("frag_01_broken.json", {"outbounds": [
            {"tag": "direct", "protocol": "freedom"}]})
        with self._patches()[0], self._patches()[1]:
            s = fragment_configs_summary()
        self.assertEqual(s["unknown"], 1)
        self.assertIsNone(s["files"][0]["uuid"])

    def test_status_line_variants(self):
        from chimera.modules.fragment_config import fragment_configs_status_line
        # пустая папка
        with self._patches()[0], self._patches()[1]:
            line = fragment_configs_status_line()
        self.assertIn("пуста", line)
        # все валидны
        self._write("frag_01_x.json", self._client_cfg(self.UUID_A))
        with self._patches()[0], self._patches()[1]:
            line = fragment_configs_status_line()
        self.assertIn("1 файлов", line)
        self.assertIn("все UUID валидны", line)
        # есть устаревшие
        self._write("fuzz_01_x.json", self._client_cfg(self.UUID_STALE))
        with self._patches()[0], self._patches()[1]:
            line = fragment_configs_status_line()
        self.assertIn("2 файлов", line)
        self.assertIn("1 с устаревшим UUID", line)

    def test_render_smoke(self):
        """render_fragment_configs_summary: box-вывод не падает и содержит
        итоговую строку с counts (smoke в духе box-рендеров репо)."""
        import io
        import contextlib
        from chimera.modules.fragment_config import (
            fragment_configs_summary, render_fragment_configs_summary,
        )
        self._write("frag_01_x.json", self._client_cfg(self.UUID_A))
        self._write("fuzz_01_x.json", self._client_cfg(self.UUID_STALE))
        buf = io.StringIO()
        with self._patches()[0], self._patches()[1]:
            s = fragment_configs_summary()
            with contextlib.redirect_stdout(buf):
                render_fragment_configs_summary(s)
        out = buf.getvalue()
        self.assertIn("СВОДКА FRAGMENT_CONFIGS", out)
        self.assertIn("Всего файлов: 2", out)
        self.assertIn("1 frag_*", out)
        self.assertIn("1 fuzz_*", out)
        self.assertIn("устарел", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
