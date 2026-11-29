#!/usr/bin/env python3
"""
tests/test_olcrtc.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/olcrtc.py v2.0 — слияние
ghostlane-project/olcrtc (proofkit) + контракты ghostlane + панель lucx-ui.

Покрывает:
  1.  _inbound_settings_dict / _inbound_body — JSON инбаунда «olcrtc»
      (json-теги OlcrtcConfig lucx-ui: provider/roomId/cryptoKey/transport/
      dns/vp8Fps/vp8Batch/sei*/video*, int-типы)
  2.  _generate_olcbox_uri / _uri_payload_str — URI v1 для всех транспортов
      (ключи payload — как в uri.ru.md форка)
  3.  _generate_sub_v1_text — подписка sub v1 (контракт sub.ru.md)
  4.  _read_install_result_env — парсинг /etc/x-ui/install-result.env
      (shell-quoted значения, %q)
  5.  State I/O: _default_state/_load_state/_save_state +
      миграция старого формата BigDaddy-manager
  6.  CARRIERS — 6 провайдеров; SUPPORTED_TRANSPORTS — строгая матрица
  7.  _inbound_to_location — инбаунд → локация (round-trip payload)
  8.  _panel_base_url / _sub_url — URL-нормализация
  9.  _panel_api — Bearer-аутентификация через curl
  10. Go toolchain — _ver_tuple/_go_required_version (GOTOOLCHAIN=auto)
  11. _salutejazz_gen_room — парсинг <code>:<password> от core
  12. Интеграция с port_registry — сервис-теги существуют
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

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


def _import_olcrtc():
    _setup_core_in_sysmodules()
    from chimera.modules import olcrtc
    return olcrtc


# ─── Утилита: подмена STATE-файла на временный ─────────────────────────────────
def _isolated_state(olcrtc):
    tmp = tempfile.mkdtemp(prefix="olcrtc_state_")
    state_file = Path(tmp) / "olcrtc.json"
    olcrtc.OLC_STATE_FILE = state_file
    return state_file


class TestInboundSettings(unittest.TestCase):
    """_inbound_settings_dict/_inbound_body — JSON по схеме OlcrtcConfig."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()

    def _loc(self, **kw):
        loc = {
            "name": "wb-vps",
            "carrier": "wbstream",
            "transport": "vp8channel",
            "room_id": "test-room-123",
            "key": "a" * 64,
            "payload": {"vp8-fps": "30", "vp8-batch": "64"},
        }
        loc.update(kw)
        return loc

    def test_settings_olcrtc_schema_fields(self):
        s = self.olcrtc._inbound_settings_dict(self._loc())
        # json-теги lucx-ui (OlcrtcConfig) — точно.
        self.assertEqual(s["provider"], "wbstream")
        self.assertEqual(s["roomId"], "test-room-123")
        self.assertEqual(s["cryptoKey"], "a" * 64)
        self.assertEqual(s["transport"], "vp8channel")
        self.assertEqual(s["remark"], "wb-vps")
        self.assertTrue(s["enabled"])
        # int-поля из payload (панель ждёт int, а не строки URI).
        self.assertEqual(s["vp8Fps"], 30)
        self.assertEqual(s["vp8Batch"], 64)
        self.assertIsInstance(s["vp8Fps"], int)
        self.assertEqual(s["routeThroughXray"], False)
        self.assertEqual(s["routeXrayPort"], 0)

    def test_settings_sei_video_payload_mapping(self):
        s = self.olcrtc._inbound_settings_dict(self._loc(
            transport="seichannel",
            payload={"fps": "60", "batch": "32", "frag": "700", "ack-ms": "1500"}))
        self.assertEqual((s["seiFps"], s["seiBatch"], s["seiFrag"], s["seiAck"]),
                         (60, 32, 700, 1500))
        s2 = self.olcrtc._inbound_settings_dict(self._loc(
            transport="videochannel",
            payload={"video-w": "640", "video-h": "480", "video-fps": "15",
                     "video-codec": "tile"}))
        self.assertEqual((s2["videoW"], s2["videoH"], s2["videoFps"], s2["videoCodec"]),
                         (640, 480, 15, "tile"))

    def test_settings_dns_resolver_used_when_loc_has_none(self):
        with patch.object(self.olcrtc, "_resolver_for_olcrtc",
                          return_value="127.0.0.1:53"):
            s = self.olcrtc._inbound_settings_dict(self._loc())
        self.assertEqual(s["dns"], "127.0.0.1:53")

    def test_settings_dns_from_loc_wins(self):
        with patch.object(self.olcrtc, "_resolver_for_olcrtc",
                          return_value="127.0.0.1:53"):
            s = self.olcrtc._inbound_settings_dict(self._loc(dns="8.8.8.8:53"))
        self.assertEqual(s["dns"], "8.8.8.8:53")

    def test_settings_bad_payload_falls_back_to_int_defaults(self):
        s = self.olcrtc._inbound_settings_dict(self._loc(
            payload={"vp8-fps": "not-a-number"}))
        self.assertEqual(s["vp8Fps"], 30)

    def test_inbound_body_shape(self):
        body = self.olcrtc._inbound_body(self._loc())
        self.assertEqual(body["protocol"], "olcrtc")
        self.assertEqual(body["port"], 0)
        self.assertTrue(body["enable"])
        self.assertEqual(body["remark"], "wb-vps")
        # settings — строка-JSON со схемой OlcrtcConfig.
        s = json.loads(body["settings"])
        self.assertEqual(s["provider"], "wbstream")
        # tag — уникальный и производный от имени.
        self.assertEqual(body["tag"], "olc-wb-vps")
        # Имя с недопустимыми для tag символами — санитайзится.
        body2 = self.olcrtc._inbound_body(self._loc(name="wb vps/2"))
        self.assertEqual(body2["tag"], "olc-wb-vps-2")

    def test_inbound_body_all_six_carriers_valid(self):
        for carrier in ("wbstream", "jitsi", "telemost",
                        "salutejazz", "vkcalls", "mtslink"):
            body = self.olcrtc._inbound_body(self._loc(carrier=carrier))
            s = json.loads(body["settings"])
            self.assertEqual(s["provider"], carrier)


class TestOlcBoxUri(unittest.TestCase):
    """_generate_olcbox_uri/_uri_payload_str — URI v1 (uri.ru.md форка)."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()

    def test_uri_vp8_default_payload(self):
        uri = self.olcrtc._generate_olcbox_uri(
            "wbstream", "vp8channel", "ROOM-1", "KEY1", "wb-vps",
            {"vp8-fps": "30", "vp8-batch": "64"})
        self.assertEqual(
            uri, "olcrtc://wbstream?vp8channel<vp8-batch=64&vp8-fps=30>@ROOM-1#KEY1$wb-vps")

    def test_uri_payload_sorted_keys(self):
        # Порядок ключей в payload — детерминированный (sorted), как в OlcBox.
        p = self.olcrtc._uri_payload_str("vp8channel",
                                         {"vp8-fps": "30", "vp8-batch": "64"})
        self.assertEqual(p, "<vp8-batch=64&vp8-fps=30>")

    def test_uri_seichannel_payload(self):
        uri = self.olcrtc._generate_olcbox_uri(
            "wbstream", "seichannel", "r", "k", "n",
            {"fps": "60", "batch": "64", "frag": "900", "ack-ms": "2000"})
        # Ключи payload отсортированы: ack-ms, batch, fps, frag.
        self.assertIn("seichannel<ack-ms=2000&batch=64&fps=60&frag=900>", uri)

    def test_uri_videochannel_payload(self):
        uri = self.olcrtc._generate_olcbox_uri(
            "jitsi", "videochannel", "r", "k", "n",
            {"video-w": "1080", "video-h": "1080", "video-fps": "30",
             "video-codec": "qrcode"})
        self.assertIn("videochannel<video-codec=qrcode&video-fps=30&video-h=1080&video-w=1080>", uri)

    def test_uri_datachannel_no_payload(self):
        uri = self.olcrtc._generate_olcbox_uri(
            "salutejazz", "datachannel", "code:pass", "k", "n", {})
        self.assertEqual(uri, "olcrtc://salutejazz?datachannel@code:pass#k$n")

    def test_uri_payload_defaults_when_none(self):
        uri = self.olcrtc._generate_olcbox_uri(
            "wbstream", "vp8channel", "r", "k", "n", None)
        # Дефолты TRANSPORT_PAYLOADS.
        self.assertIn("<vp8-batch=64&vp8-fps=30>", uri)

    def test_uri_delimiters_grammar(self):
        uri = self.olcrtc._generate_olcbox_uri(
            "telemost", "vp8channel", "room-id", "key", "loc",
            {"vp8-fps": "30", "vp8-batch": "64"})
        # Грамматика uri.ru.md: provider ? transport <payload> @ room # key $ mimo
        self.assertTrue(uri.startswith("olcrtc://telemost?"))
        self.assertEqual(uri.count("?"), 1)
        self.assertIn("@room-id#key$loc", uri)


class TestSubV1(unittest.TestCase):
    """_generate_sub_v1_text — контракт sub v1 (sub.ru.md, ghostlane)."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()

    def test_sub_v1_headers_and_entries(self):
        entries = [
            {"uri": "olcrtc://wbstream?vp8channel@r1#k1$RU-1", "name": "RU-1",
             "ip": "203.0.113.10", "comment": "wbstream", "used": None,
             "available": None},
        ]
        text = self.olcrtc._generate_sub_v1_text("Chimera sub", "10m",
                                                 10 * 1024**2, 10 * 1024**3,
                                                 entries)
        lines = text.splitlines()
        self.assertTrue(lines[0].startswith("#name: Chimera sub"))
        self.assertTrue(lines[1].startswith("#update: "))
        self.assertTrue(lines[2].startswith("#refresh: 10m"))
        # Глобальные used/available.
        self.assertTrue(any(l.startswith("#used: 10.00mb/10.00gb") for l in lines))
        self.assertTrue(any(l.startswith("#available: ") for l in lines))
        # URI + per-server поля ##.
        self.assertIn("olcrtc://wbstream?vp8channel@r1#k1$RU-1", lines)
        self.assertIn("##name: RU-1", lines)
        self.assertIn("##ip: 203.0.113.10", lines)
        self.assertIn("##comment: wbstream", lines)

    def test_sub_v1_no_quota_no_used_headers(self):
        text = self.olcrtc._generate_sub_v1_text("s", "5s", 0, 0,
                                                  [{"uri": "olcrtc://x?datachannel@r#k$n"}])
        self.assertNotIn("#used:", text)
        self.assertNotIn("#available:", text)
        self.assertIn("#refresh: 5s", text)

    def test_fmt_size_units(self):
        f = self.olcrtc._fmt_size
        self.assertEqual(f(0), "0b")
        self.assertEqual(f(1024), "1.00kb")
        self.assertEqual(f(1024**2), "1.00mb")
        self.assertEqual(f(3 * 1024**3), "3.00gb")


class TestCarriersMatrix(unittest.TestCase):
    """CARRIERS — полный набор провайдеров; матрица транспортов."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()

    def test_six_carriers_present(self):
        names = {v[0] for v in self.olcrtc.CARRIERS.values()}
        self.assertEqual(names, {"wbstream", "jitsi", "telemost",
                                 "salutejazz", "vkcalls", "mtslink"})

    def test_matrix_strict_e2e(self):
        m = self.olcrtc.SUPPORTED_TRANSPORTS
        self.assertEqual(m["jitsi"], {"1", "2", "3", "4"})
        self.assertEqual(m["wbstream"], {"2", "3", "4"})
        self.assertEqual(m["telemost"], {"2", "4"})
        self.assertEqual(m["salutejazz"], {"1"})
        self.assertEqual(m["vkcalls"], {"2"})
        self.assertEqual(m["mtslink"], {"2"})

    def test_room_create_url_for_manual_carriers(self):
        for carrier in ("telemost", "wbstream", "vkcalls", "mtslink"):
            self.assertIn(carrier, self.olcrtc.ROOM_CREATE_URL)

    def test_transports_ids_are_stable(self):
        self.assertEqual(self.olcrtc.TRANSPORTS["1"][0], "datachannel")
        self.assertEqual(self.olcrtc.TRANSPORTS["2"][0], "vp8channel")
        self.assertEqual(self.olcrtc.TRANSPORTS["3"][0], "seichannel")
        self.assertEqual(self.olcrtc.TRANSPORTS["4"][0], "videochannel")


class TestStateIO(unittest.TestCase):
    """State I/O + миграция старого формата BigDaddy-manager."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()
        self._tmp = tempfile.mkdtemp(prefix="olcrtc_st_")
        self.state_file = Path(self._tmp) / "olcrtc.json"
        self.olcrtc.OLC_STATE_FILE = self.state_file

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_default_state_shape(self):
        st = self.olcrtc._default_state()
        self.assertFalse(st["installed"])
        self.assertIn("panel", st)
        self.assertIn("sub", st["panel"])
        self.assertEqual(st["panel"]["sub"]["port"], 8888)

    def test_save_load_roundtrip(self):
        st = self.olcrtc._default_state()
        st["installed"] = True
        st["core_commit"] = "42dd44d"
        st["panel"]["port"] = 54321
        st["panel"]["api_token"] = "tok123"
        self.olcrtc._save_state(st)
        st2 = self.olcrtc._load_state()
        self.assertTrue(st2["installed"])
        self.assertEqual(st2["core_commit"], "42dd44d")
        self.assertEqual(st2["panel"]["port"], 54321)
        self.assertEqual(st2["panel"]["api_token"], "tok123")

    def test_migration_from_old_manager_state(self):
        old = {
            "installed": True,
            "manager_installed": True,
            "commit": "abcdef0",
            "manager_commit": "1234567",
            "built_at": "2026-01-01 00:00:00",
            "config": {
                "panel_url": "https://1.2.3.4:8888/admin",
                "admin_user": "admin",
                "admin_pass": "pw",
                "public_ip": "1.2.3.4",
                "locations": [{"name": "wb-vps", "carrier": "wbstream",
                               "transport": "vp8channel", "room_id": "r",
                               "key": "k", "payload": {}}],
            },
        }
        self.state_file.write_text(json.dumps(old))
        st = self.olcrtc._load_state()
        # Старые ключи менеджера ушли, новые пришли.
        self.assertNotIn("manager_installed", st)
        self.assertNotIn("manager_commit", st)
        self.assertEqual(st["core_commit"], "abcdef0")
        self.assertIn("panel", st)
        # Локации — в pending_legacy_locations до миграции.
        self.assertEqual(st["pending_legacy_locations"][0]["name"], "wb-vps")
        self.assertEqual(st["locations"], [])
        self.assertFalse(st["migrated_from_manager"])

    def test_migration_new_state_passthrough(self):
        st = self.olcrtc._default_state()
        st["migrated_from_manager"] = True
        self.olcrtc._save_state(st)
        st2 = self.olcrtc._load_state()
        self.assertTrue(st2["migrated_from_manager"])
        self.assertNotIn("pending_legacy_locations", st2)


class TestInboundToLocation(unittest.TestCase):
    """_inbound_to_location — round-trip инбаунд→локация→URI."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()

    def _ib(self, settings: dict, remark="loc-1", ib_id=7, enable=True):
        return {"id": ib_id, "protocol": "olcrtc", "remark": remark,
                "enable": enable, "settings": json.dumps(settings)}

    def test_roundtrip_vp8(self):
        settings = {
            "provider": "wbstream", "roomId": "room-9", "cryptoKey": "k" * 64,
            "transport": "vp8channel", "vp8Fps": 30, "vp8Batch": 64,
        }
        loc = self.olcrtc._inbound_to_location(self._ib(settings))
        self.assertEqual(loc["name"], "loc-1")
        self.assertEqual(loc["carrier"], "wbstream")
        self.assertEqual(loc["transport"], "vp8channel")
        self.assertEqual(loc["room_id"], "room-9")
        self.assertEqual(loc["payload"], {"vp8-fps": "30", "vp8-batch": "64"})
        self.assertTrue(loc["enabled"])
        self.assertIn("olcrtc://wbstream?vp8channel<vp8-batch=64&vp8-fps=30>@room-9#", loc["uri"])
        self.assertIn("$loc-1", loc["uri"])

    def test_roundtrip_sei_and_video(self):
        loc = self.olcrtc._inbound_to_location(self._ib({
            "provider": "jitsi", "roomId": "r", "cryptoKey": "k", "transport":
            "seichannel", "seiFps": 60, "seiBatch": 32, "seiFrag": 700, "seiAck": 1500}))
        self.assertEqual(loc["payload"], {"fps": "60", "batch": "32",
                                          "frag": "700", "ack-ms": "1500"})
        loc2 = self.olcrtc._inbound_to_location(self._ib({
            "provider": "mtslink", "roomId": "r", "cryptoKey": "k",
            "transport": "vp8channel"}))
        self.assertEqual(loc2["payload"], {"vp8-fps": "30", "vp8-batch": "64"})

    def test_disabled_inbound_marks_disabled(self):
        loc = self.olcrtc._inbound_to_location(self._ib({}, enable=False))
        self.assertFalse(loc["enabled"])

    def test_bad_settings_json_tolerated(self):
        ib = {"id": 3, "protocol": "olcrtc", "remark": "x", "enable": True,
              "settings": "not-json{"}
        loc = self.olcrtc._inbound_to_location(ib)
        self.assertEqual(loc["carrier"], "jitsi")  # DefaultOlcrtcConfig()

    def test_settings_as_dict_supported(self):
        # Живой API панели отдаёт settings уже распарсенным объектом
        # (Inbound.MarshalJSON) — не только строкой.
        ib = {"id": 9, "protocol": "olcrtc", "remark": "loc-9", "enable": True,
              "settings": {"provider": "vkcalls", "roomId": "https://vk.ru/call/join/x",
                           "cryptoKey": "c" * 64, "transport": "vp8channel",
                           "vp8Fps": 60, "vp8Batch": 128}}
        loc = self.olcrtc._inbound_to_location(ib)
        self.assertEqual(loc["carrier"], "vkcalls")
        self.assertEqual(loc["room_id"], "https://vk.ru/call/join/x")
        self.assertEqual(loc["payload"], {"vp8-fps": "60", "vp8-batch": "128"})
        self.assertIn("olcrtc://vkcalls?vp8channel<vp8-batch=128&vp8-fps=60>", loc["uri"])


class TestInstallResultEnv(unittest.TestCase):
    """_read_install_result_env — парсинг shell-quoted значений (%q)."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()

    def test_parse_quoted_values(self):
        import tempfile
        tmp = Path(tempfile.mkdtemp(prefix="olcrtc_env_"))
        env_file = tmp / "install-result.env"
        env_file.write_text(
            "XUI_USERNAME=admin\n"
            "XUI_PASSWORD='pass word!'\n"
            "XUI_PANEL_PORT=54321\n"
            "XUI_WEB_BASE_PATH='xYzAbC/'\n"
            "XUI_ACCESS_URL='http://1.2.3.4:54321/xYzAbC/'\n"
            "XUI_API_TOKEN=tok-123\n"
            "XUI_DB_TYPE=sqlite\n"
        )
        with patch.object(self.olcrtc, "PANEL_RESULT_ENV", env_file):
            res = self.olcrtc._read_install_result_env()
        self.assertEqual(res["XUI_USERNAME"], "admin")
        self.assertEqual(res["XUI_PASSWORD"], "pass word!")
        self.assertEqual(res["XUI_PANEL_PORT"], "54321")
        self.assertEqual(res["XUI_WEB_BASE_PATH"], "xYzAbC/")
        self.assertEqual(res["XUI_API_TOKEN"], "tok-123")

    def test_missing_file_returns_empty(self):
        with patch.object(self.olcrtc, "PANEL_RESULT_ENV",
                          Path("/nonexistent/install-result.env")):
            self.assertEqual(self.olcrtc._read_install_result_env(), {})


class TestPanelApi(unittest.TestCase):
    """_panel_api/_panel_base_url — Bearer через curl, URL-нормализация."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()
        self._tmp = tempfile.mkdtemp(prefix="olcrtc_api_")
        self.state_file = Path(self._tmp) / "olcrtc.json"
        self.olcrtc.OLC_STATE_FILE = self.state_file
        st = self.olcrtc._default_state()
        st["panel"]["port"] = 54321
        st["panel"]["base_path"] = "xYzAbC/"
        st["panel"]["api_token"] = "TOKEN123"
        self.olcrtc._save_state(st)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_base_url_normalization(self):
        url = self.olcrtc._panel_base_url()
        # base_path «xYzAbC/» → «/xYzAbC» (без хвостового слэша;
        # _panel_api склеивает через rstrip('/') + '/' + path).
        self.assertEqual(url, "http://127.0.0.1:54321/xYzAbC")

    def test_base_url_no_basepath(self):
        st = self.olcrtc._load_state()
        st["panel"]["base_path"] = ""
        self.olcrtc._save_state(st)
        self.assertEqual(self.olcrtc._panel_base_url(), "http://127.0.0.1:54321/")

    def test_api_adds_bearer_and_json_body(self):
        calls = {}

        def fake_run(cmd, **kw):
            calls["cmd"] = cmd
            resp = {"success": True, "msg": "", "obj": []}
            return MagicMock(returncode=0, stdout=json.dumps(resp))

        with patch.object(self.olcrtc, "_run", side_effect=fake_run):
            res = self.olcrtc._panel_api("POST", "/panel/api/inbounds/list",
                                         {"x": 1})
        self.assertTrue(res["success"])
        cmd = calls["cmd"]
        self.assertIn("curl", cmd)
        self.assertIn("Authorization: Bearer TOKEN123", cmd)
        self.assertIn("-X", cmd)
        self.assertIn("POST", cmd)
        self.assertIn("Content-Type: application/json", cmd)
        # URL — в команде (за заголовками).
        self.assertIn("http://127.0.0.1:54321/xYzAbC/panel/api/inbounds/list", cmd)

    def test_api_no_token_returns_none(self):
        st = self.olcrtc._load_state()
        st["panel"]["api_token"] = ""
        self.olcrtc._save_state(st)
        self.assertIsNone(self.olcrtc._panel_api("GET", "/panel/api/inbounds/list"))

    def test_api_bad_json_returns_none(self):
        with patch.object(self.olcrtc, "_run",
                          return_value=MagicMock(returncode=0, stdout="not json")):
            self.assertIsNone(self.olcrtc._panel_api("GET", "/x"))

    def test_api_curl_failure_returns_none(self):
        with patch.object(self.olcrtc, "_run",
                          return_value=MagicMock(returncode=1, stdout="")):
            self.assertIsNone(self.olcrtc._panel_api("GET", "/x"))


class TestApiInboundClientFlows(unittest.TestCase):
    """Обёртки CRUD инбаундов/клиентов поверх _panel_api (мокаем её)."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()
        self._tmp = tempfile.mkdtemp(prefix="olcrtc_crud_")
        self.state_file = Path(self._tmp) / "olcrtc.json"
        self.olcrtc.OLC_STATE_FILE = self.state_file
        self.olcrtc._save_state(self.olcrtc._default_state())

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _patch_api(self, resp):
        return patch.object(self.olcrtc, "_panel_api",
                            return_value=resp)

    def test_add_inbound_ok(self):
        resp = {"success": True, "obj": {"id": 42}}
        loc = {"name": "n", "carrier": "jitsi", "transport": "datachannel",
               "room_id": "r", "key": "k", "payload": {}}
        with self._patch_api(resp):
            ib = self.olcrtc._api_add_inbound(loc)
        self.assertEqual(ib, {"id": 42})

    def test_add_inbound_rejected(self):
        resp = {"success": False, "msg": "bad provider"}
        loc = {"name": "n", "carrier": "max", "transport": "vp8channel",
               "room_id": "r", "key": "k", "payload": {}}
        with self._patch_api(resp), \
             patch.object(self.olcrtc, "_error"):
            ib = self.olcrtc._api_add_inbound(loc)
        self.assertIsNone(ib)

    def test_list_olcrtc_inbounds_filters_protocol(self):
        resp = {"success": True, "obj": [
            {"id": 1, "protocol": "olcrtc"},
            {"id": 2, "protocol": "vless"},
            {"id": 3, "protocol": "olcrtc"},
        ]}
        with self._patch_api(resp):
            inbounds = self.olcrtc._api_olcrtc_inbounds()
        self.assertEqual([ib["id"] for ib in inbounds], [1, 3])

    def test_del_inbound_path(self):
        with patch.object(self.olcrtc, "_panel_api",
                          return_value={"success": True}) as api:
            ok = self.olcrtc._api_del_inbound(5)
        self.assertTrue(ok)
        self.assertEqual(api.call_args[0][1], "/panel/api/inbounds/del/5")

    def test_add_client_body(self):
        captured = {}

        def fake_api(method, path, body=None, timeout=60):
            captured.update(method=method, path=path, body=body)
            return {"success": True, "obj": {}}

        with patch.object(self.olcrtc, "_panel_api", side_effect=fake_api):
            ok = self.olcrtc._api_add_client("u@x", "subid1", [1, 2],
                                             total_gb=10, expiry_days=30)
        self.assertTrue(ok)
        self.assertEqual(captured["path"], "/panel/api/clients/add")
        body = captured["body"]
        self.assertEqual(body["client"]["email"], "u@x")
        self.assertEqual(body["client"]["subId"], "subid1")
        self.assertEqual(body["client"]["totalGB"], 10)
        self.assertEqual(body["inboundIds"], [1, 2])
        self.assertGreater(body["client"]["expiryTime"], 0)


class TestSubUrl(unittest.TestCase):
    """_sub_url — http/https по tls-флагу, домен/IP, путь."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()
        self._tmp = tempfile.mkdtemp(prefix="olcrtc_sub_")
        self.state_file = Path(self._tmp) / "olcrtc.json"
        self.olcrtc.OLC_STATE_FILE = self.state_file

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _save_panel(self, sub: dict):
        st = self.olcrtc._default_state()
        st["panel"]["sub"] = sub
        self.olcrtc._save_state(st)

    def test_http_no_tls(self):
        self._save_panel({"enabled": True, "port": 8888, "path": "/sub/",
                          "tls": False, "domain": ""})
        with patch.object(self.olcrtc, "_get_public_ip", return_value="1.2.3.4"):
            url = self.olcrtc._sub_url("wb")
        self.assertEqual(url, "http://1.2.3.4:8888/sub/wb")

    def test_https_with_tls_and_domain(self):
        self._save_panel({"enabled": True, "port": 2096, "path": "/sub/",
                          "tls": True, "domain": "sub.example.com"})
        url = self.olcrtc._sub_url("abc")
        self.assertEqual(url, "https://sub.example.com:2096/sub/abc")

    def test_disabled_returns_empty(self):
        self._save_panel({"enabled": False, "port": 8888, "path": "/sub/",
                          "tls": False, "domain": ""})
        with patch.object(self.olcrtc, "_sub_settings_from_panel",
                          return_value={"enabled": False}):
            self.assertEqual(self.olcrtc._sub_url("x"), "")


class TestGoToolchain(unittest.TestCase):
    """Go-хелперы (GOTOOLCHAIN=auto — см. _go_mod_download/_go_build)."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()

    def test_ver_tuple(self):
        v = self.olcrtc._ver_tuple
        self.assertEqual(v("1.26.3"), (1, 26, 3))
        self.assertEqual(v("1.26"), (1, 26, 0))
        self.assertTrue(v("1.26.3") >= v("1.26.0"))

    def test_go_required_version(self):
        self.assertEqual(self.olcrtc._go_required_version(), "1.26.0")

    def test_go_build_env_has_gotoolchain_auto(self):
        # _go_build/_go_mod_download должны передавать GOTOOLCHAIN=auto:
        # go.mod форка требует 1.26.3 — тулчейн дотянется сам.
        src = (Path(self.olcrtc.__file__)).read_text()
        self.assertIn('"GOTOOLCHAIN": "auto"', src)
        pkgs = (_PROJECT_ROOT / "chimera" / "modules" / "olcrtc_packages.py").read_text()
        self.assertIn('"GOTOOLCHAIN": "auto"', pkgs)


class TestSaluteJazzGenRoom(unittest.TestCase):
    """_salutejazz_gen_room — core mode: gen печатает <code>:<password>."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()

    def test_parses_code_password(self):
        fake = MagicMock(returncode=0, stdout="room created\nab12cd34:Pass9word\n",
                         stderr="")
        with patch.object(self.olcrtc, "_olcrtc_installed", return_value=True), \
             patch.object(self.olcrtc, "_run", return_value=fake):
            room = self.olcrtc._salutejazz_gen_room()
        self.assertEqual(room, "ab12cd34:Pass9word")

    def test_no_core_returns_none(self):
        with patch.object(self.olcrtc, "_olcrtc_installed", return_value=False):
            self.assertIsNone(self.olcrtc._salutejazz_gen_room())

    def test_unparseable_output_returns_none(self):
        fake = MagicMock(returncode=0, stdout="nothing useful here", stderr="")
        with patch.object(self.olcrtc, "_olcrtc_installed", return_value=True), \
             patch.object(self.olcrtc, "_run", return_value=fake):
            self.assertIsNone(self.olcrtc._salutejazz_gen_room())


class TestPortRegistryIntegration(unittest.TestCase):
    """Сервис-теги port_registry существуют и уникальны."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_service_tags_defined(self):
        from chimera.modules import olcrtc
        self.assertEqual(olcrtc._OLCRTC_PANEL_SERVICE_TAG, "olcrtc_panel")
        self.assertEqual(olcrtc._OLCRTC_MANAGER_SERVICE_TAG, "olcrtc_manager")
        self.assertEqual(olcrtc.MGR_PORT, 8888)


class TestPanelInstalledCheck(unittest.TestCase):
    """_panel_installed — по бинарнику панели."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()

    def test_installed_false_when_bin_missing(self):
        with patch.object(self.olcrtc, "PANEL_BIN", Path("/nonexistent/x-ui")):
            self.assertFalse(self.olcrtc._panel_installed())

    def test_installed_true_when_bin_exists(self):
        import tempfile
        tmp = Path(tempfile.mkdtemp(prefix="olcrtc_bin_"))
        binp = tmp / "x-ui"
        binp.write_text("#!/bin/sh\n")
        binp.chmod(0o755)
        try:
            with patch.object(self.olcrtc, "PANEL_BIN", binp):
                self.assertTrue(self.olcrtc._panel_installed())
        finally:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


class TestOldServiceCleanup(unittest.TestCase):
    """_install_or_update сносит старые голые юниты olcrtc.service."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()
        self._tmp = tempfile.mkdtemp(prefix="olcrtc_clean_")
        self.olcrtc.OLC_STATE_FILE = Path(self._tmp) / "olcrtc.json"
        self.olcrtc._save_state(self.olcrtc._default_state())

        # Легаси-юниты — реальные файлы в tmp, подменяем константы модуля.
        self.old_unit = Path(self._tmp) / "olcrtc.service"
        self.old_unit.write_text("[Unit]\n")
        self.old_tmpl = Path(self._tmp) / "olcrtc@.service"
        self.old_tmpl.write_text("[Unit]\n")

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_old_units_removed_on_install(self):
        def fake_run(cmd, **kw):
            return MagicMock(returncode=0, stdout="")

        with patch.object(self.olcrtc, "_run", side_effect=fake_run), \
             patch.object(self.olcrtc, "_OLD_UNIT_FILE", self.old_unit), \
             patch.object(self.olcrtc, "_OLD_TEMPLATE_FILE", self.old_tmpl), \
             patch.object(self.olcrtc, "_go_ok", return_value=True), \
             patch.object(self.olcrtc, "_go_installed_version", return_value=(1, 26, 3)), \
             patch.object(self.olcrtc, "_git_clone_or_pull", return_value=False), \
             patch.object(self.olcrtc, "_install_panel", return_value=False), \
             patch.object(self.olcrtc, "_sync_state_from_panel",
                          return_value=self.olcrtc._default_state()), \
             patch("shutil.which", return_value=True):
            ok = self.olcrtc._install_or_update()

        # Старые юниты снесены установкой.
        self.assertFalse(self.old_unit.exists())
        self.assertFalse(self.old_tmpl.exists())
        # Ни core, ни панели — честный False от флоу.
        self.assertFalse(ok)


class TestSyncStateFromPanel(unittest.TestCase):
    """_sync_state_from_panel — кэш локаций/клиентов из API панели."""

    def setUp(self):
        self.olcrtc = _import_olcrtc()
        self._tmp = tempfile.mkdtemp(prefix="olcrtc_sync_")
        self.state_file = Path(self._tmp) / "olcrtc.json"
        self.olcrtc.OLC_STATE_FILE = self.state_file

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_sync_caches_locations_and_clients(self):
        inbounds = [
            {"id": 1, "protocol": "olcrtc", "enable": True, "remark": "loc-1",
             "settings": json.dumps({"provider": "wbstream", "roomId": "r",
                                     "cryptoKey": "k", "transport": "vp8channel",
                                     "vp8Fps": 30, "vp8Batch": 64})},
        ]
        clients = [{"email": "wb@olcrtc.local", "subId": "wb", "enable": True,
                    "totalGB": 0, "expiryTime": 0, "up": 100, "down": 200}]
        with patch.object(self.olcrtc, "_api_olcrtc_inbounds", return_value=inbounds), \
             patch.object(self.olcrtc, "_api_list_clients", return_value=clients):
            st = self.olcrtc._sync_state_from_panel()
        self.assertEqual(len(st["locations"]), 1)
        self.assertEqual(st["locations"][0]["name"], "loc-1")
        self.assertEqual(st["locations"][0]["payload"]["vp8-fps"], "30")
        self.assertIn("$loc-1", st["locations"][0]["uri"])
        self.assertEqual(st["clients"][0]["sub_id"], "wb")
        self.assertEqual(st["clients"][0]["down"], 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
