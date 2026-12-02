#!/usr/bin/env python3
"""
tests/test_telemt_zapret2.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/telemt_zapret2.py — Zapret2 MTProto-fix
(порт data/zapret2_fix.sh из MTPROTO_FIX_By_MEKO + механика MTProxyL zapret2.md).
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import telemt_zapret2 as z2


def _ok_sh():
    return z2.subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")


def _rc_sh(rc, stdout=""):
    return z2.subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout,
                                          stderr="")


# ══════════════════════════════════════════════════════════════════════════════
#  ВАЛИДАТОРЫ
# ══════════════════════════════════════════════════════════════════════════════
class TestValidators(unittest.TestCase):

    def test_validate_v2(self):
        self.assertTrue(z2.validate_v2(768, 256))
        self.assertTrue(z2.validate_v2(1400, 1399))
        self.assertFalse(z2.validate_v2(1400, 1400))   # len == win
        self.assertFalse(z2.validate_v2(256, 768))       # len > win
        self.assertFalse(z2.validate_v2(1401, 100))      # win > 1400
        self.assertFalse(z2.validate_v2(0, 0))

    def test_validate_v3(self):
        self.assertTrue(z2.validate_v3(500, 55296, 92))
        self.assertTrue(z2.validate_v3(100, 0, 0))       # total/chop = выкл
        self.assertTrue(z2.validate_v3(4000, 200000, 1460))
        self.assertFalse(z2.validate_v3(99, 55296, 92))    # hold < 100
        self.assertFalse(z2.validate_v3(4001, 55296, 92))  # hold > 4000
        self.assertFalse(z2.validate_v3(500, 100, 92))       # total между 0 и 4096
        self.assertFalse(z2.validate_v3(500, 200001, 92))
        self.assertFalse(z2.validate_v3(500, 55296, 31))    # chop < 32
        self.assertFalse(z2.validate_v3(500, 55296, 1461))

    def test_validate_ios(self):
        self.assertTrue(z2.validate_ios("exclude", 92))
        self.assertTrue(z2.validate_ios("split", 1460))
        self.assertTrue(z2.validate_ios("normal", 64))
        self.assertTrue(z2.validate_ios("bypass", 92))
        self.assertFalse(z2.validate_ios("teardown", 92))
        self.assertFalse(z2.validate_ios("split", 63))
        self.assertFalse(z2.validate_ios("split", 1461))

    def test_validate_v2_extra(self):
        self.assertTrue(z2.validate_v2_extra(1400, "exclude", 92))
        self.assertFalse(z2.validate_v2_extra(0, "exclude", 92))
        self.assertFalse(z2.validate_v2_extra(65536, "exclude", 92))
        self.assertFalse(z2.validate_v2_extra(1400, "bad", 92))

    def test_validate_port_item(self):
        self.assertTrue(z2.validate_port_item("443"))
        self.assertTrue(z2.validate_port_item("9000-9100"))
        self.assertFalse(z2.validate_port_item("0"))
        self.assertFalse(z2.validate_port_item("65536"))
        self.assertFalse(z2.validate_port_item("9100-9000"))
        self.assertFalse(z2.validate_port_item("443-"))
        self.assertFalse(z2.validate_port_item(""))

    def test_validate_extra_ports(self):
        self.assertTrue(z2.validate_extra_ports(""))
        self.assertTrue(z2.validate_extra_ports("8443"))
        self.assertTrue(z2.validate_extra_ports("8443,9000-9100"))
        self.assertFalse(z2.validate_extra_ports(",8443"))
        self.assertFalse(z2.validate_extra_ports("8443,"))
        self.assertFalse(z2.validate_extra_ports("8443,,9100"))
        self.assertFalse(z2.validate_extra_ports("8443,70000"))

    def test_validate_ipv4(self):
        self.assertTrue(z2.validate_ipv4("1.2.3.4"))
        self.assertFalse(z2.validate_ipv4("1.2.3.256"))
        self.assertFalse(z2.validate_ipv4("1.2.3"))
        self.assertFalse(z2.validate_ipv4("a.b.c.d"))
        self.assertFalse(z2.validate_ipv4(""))


class TestPortsAndLimits(unittest.TestCase):

    def test_filter_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "t.toml"
            p.write_text("port = 443\n")
            with patch.object(z2, "CONFIG_FILE", p):
                self.assertEqual(z2.filter_ports({"extra_ports": ""}), "443")
                self.assertEqual(z2.filter_ports({"extra_ports": "8443,443"}),
                                 "443,8443")   # дубль 443 не добавляется
                self.assertEqual(z2.filter_ports({"extra_ports": "8443,9000-9100"}),
                                 "443,8443,9000-9100")

    def test_filter_ports_default_443(self):
        with patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")):
            self.assertEqual(z2.filter_ports({}), "443")

    def test_nft_port_spec(self):
        self.assertEqual(z2.nft_port_spec({"extra_ports": ""}), "443")
        self.assertEqual(z2.nft_port_spec({"extra_ports": "8443,9100"}),
                         "{ 443, 8443, 9100 }")

    def test_limit_match(self):
        self.assertEqual(z2.limit_match(64), "tcp flags & (fin | syn | rst) == 0 ct packets > 64")
        self.assertEqual(z2.limit_match(0), "")
        self.assertEqual(z2.limit_match(-1), "")


class TestExcludeNormalize(unittest.TestCase):

    def test_plain_ip(self):
        self.assertEqual(z2.exclude_normalize("10.1.2.3"), "10.1.2.3")

    def test_cidr_aligned(self):
        self.assertEqual(z2.exclude_normalize("10.1.2.3/24"), "10.1.2.0/24")
        self.assertEqual(z2.exclude_normalize("192.168.1.7/16"), "192.168.0.0/16")

    def test_full_prefix(self):
        self.assertEqual(z2.exclude_normalize("1.2.3.4/32"), "1.2.3.4")

    def test_invalid(self):
        self.assertIsNone(z2.exclude_normalize("1.2.3.999"))
        self.assertIsNone(z2.exclude_normalize("1.2.3.4/33"))
        self.assertIsNone(z2.exclude_normalize("1.2.3.4/xx"))
        self.assertIsNone(z2.exclude_normalize(""))


# ══════════════════════════════════════════════════════════════════════════════
#  STATE
# ══════════════════════════════════════════════════════════════════════════════
class TestState(unittest.TestCase):

    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(z2, "STATE_FILE", Path(tmp) / "st.json"):
                z2._save_st({"profile": "v3", "qnum": 217, "v3_hold": 700})
                st = z2._load_st()
                self.assertEqual(st["profile"], "v3")
                self.assertEqual(st["qnum"], 217)
                self.assertEqual(st["v3_hold"], 700)

    def test_invalid_profile_reset(self):
        st = z2._validate_st({"profile": "v9", "ios": "bad", "v2_win": 100,
                              "v2_len": 500, "fwmark": "nothex"})
        self.assertEqual(st["profile"], "v1")
        self.assertEqual(st["ios"], "exclude")
        self.assertEqual(st["v2_win"], 768)     # len >= win → откат
        self.assertEqual(st["fwmark"], z2._FWMARK_DEFAULT)

    def test_missing_file_defaults(self):
        with patch.object(z2, "STATE_FILE", Path("/nonexistent/st.json")):
            st = z2._load_st()
            self.assertEqual(st["profile"], "v1")
            self.assertEqual(st["qnum"], 200)
            self.assertEqual(st["queue_limit"], 64)


# ══════════════════════════════════════════════════════════════════════════════
#  NFQUEUE
# ══════════════════════════════════════════════════════════════════════════════
class TestQueue(unittest.TestCase):

    def test_queue_in_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / "queue"
            proc.write_text("    200 0 65531 0 1 0 10  3  2 0\n"
                            "    201 0 65531 0 1 0 10  3  2 0\n")
            with patch.object(z2, "_QUEUE_PROC", proc), \
                 patch.object(z2, "_sh", return_value=_ok_sh()):
                self.assertTrue(z2.queue_in_use(200))
                self.assertTrue(z2.queue_in_use(201))
                self.assertFalse(z2.queue_in_use(202))

    def test_queue_proc_missing(self):
        with patch.object(z2, "_QUEUE_PROC", Path("/nonexistent/q")), \
             patch.object(z2, "_sh", return_value=_ok_sh()):
            self.assertFalse(z2.queue_in_use(200))

    def test_find_free_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / "queue"
            proc.write_text("    200 0 65531 0 1\n    201 0 65531 0 1\n")
            with patch.object(z2, "_QUEUE_PROC", proc), \
                 patch.object(z2, "_sh", return_value=_ok_sh()):
                self.assertEqual(z2.find_free_queue(200, 299), 202)
                self.assertIsNone(z2.find_free_queue(200, 201))


# ══════════════════════════════════════════════════════════════════════════════
#  КОНФИГ / LUA
# ══════════════════════════════════════════════════════════════════════════════
class TestConf(unittest.TestCase):

    def test_conf_v1(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "mtproto.conf"
            with patch.object(z2, "ZAPRET2_CONF", conf), \
                 patch.object(z2, "ZAPRET2_ETC_DIR", Path(tmp)), \
                 patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")), \
                 patch.object(z2, "EXCLUDE_FILE", Path(tmp) / "no.list"):
                self.assertTrue(z2.write_conf(z2._validate_st(
                    {"profile": "v1", "qnum": 200, "win_synack": 1400})))
            text = conf.read_text()
            self.assertIn("--qnum 200", text)
            self.assertIn("--fwmark=0x40000000", text)
            self.assertIn("--server", text)
            self.assertIn("--filter-tcp=443", text)
            self.assertIn("--out-range=a", text)
            self.assertIn("--lua-desync=lets_resend", text)
            self.assertIn("--new", text)
            self.assertNotIn("--ipset-exclude", text)
            self.assertNotIn("--debug", text)

    def test_conf_v3_paws(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "mtproto.conf"
            excl = Path(tmp) / "zapret2-exclude.list"
            excl.write_text("10.0.0.0/8\n")
            with patch.object(z2, "ZAPRET2_CONF", conf), \
                 patch.object(z2, "ZAPRET2_ETC_DIR", Path(tmp)), \
                 patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")), \
                 patch.object(z2, "EXCLUDE_FILE", excl):
                self.assertTrue(z2.write_conf(z2._validate_st(
                    {"profile": "v3", "v3_hold": 500, "v3_total": 55296,
                     "v3_chop": 92, "ios": "split"})))
            text = conf.read_text()
            self.assertIn("--lua-desync=paws:mode=ts:hold=500:total=55296", text)
            self.assertIn("sh=92", text)
            self.assertIn("shlimit=8192", text)
            self.assertIn("ios=split", text)
            self.assertIn(f"--ipset-exclude={excl}", text)
            self.assertNotIn("--lua-desync=lets_resend", text)

    def test_conf_debug_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "mtproto.conf"
            with patch.object(z2, "ZAPRET2_CONF", conf), \
                 patch.object(z2, "ZAPRET2_ETC_DIR", Path(tmp)), \
                 patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")), \
                 patch.object(z2, "EXCLUDE_FILE", Path(tmp) / "no.list"):
                z2.write_conf(z2._validate_st({"profile": "v1", "debug": True}))
            self.assertIn("--debug=@/var/log/nfqws2-mtproto.log", conf.read_text())

    def test_conf_extra_ports(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "mtproto.conf"
            with patch.object(z2, "ZAPRET2_CONF", conf), \
                 patch.object(z2, "ZAPRET2_ETC_DIR", Path(tmp)), \
                 patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")), \
                 patch.object(z2, "EXCLUDE_FILE", Path(tmp) / "no.list"):
                z2.write_conf(z2._validate_st({"profile": "v1",
                                               "extra_ports": "8443,9000-9100"}))
            self.assertIn("--filter-tcp=443,8443,9000-9100", conf.read_text())


class TestLua(unittest.TestCase):

    def test_lua_templates_present(self):
        for t in (z2.LUA_V1, z2.LUA_V2, z2.LUA_V3):
            self.assertGreater(len(t), 1000)
            self.assertIn("MTProxyL", t)
        # v1 и v3 — с ссылкой на исходник
        self.assertIn("https://github.com/Liafanx/MTProxyL", z2.LUA_V1)
        self.assertIn("https://github.com/Liafanx/MTProxyL", z2.LUA_V3)

    def test_lua_v1_tokens(self):
        self.assertIn("@IOS_MSS@", z2.LUA_V1)
        self.assertEqual(z2.LUA_V1.count("@WIN_SYNACK@"), 2)
        self.assertIn("@WIN_ACK@", z2.LUA_V1)
        self.assertIn("@SPLIT_LEN@", z2.LUA_V1)

    def test_lua_v2_tokens(self):
        self.assertIn("@V2_WIN@", z2.LUA_V2)
        self.assertIn("@V2_LEN@", z2.LUA_V2)
        self.assertIn("@V2_RELEASE@", z2.LUA_V2)
        self.assertIn("@IOS_MSS@", z2.LUA_V2)

    def test_lua_v3_tokens(self):
        self.assertIn("@V3_HOLD@", z2.LUA_V3)
        self.assertIn("@V3_TOTAL@", z2.LUA_V3)
        self.assertIn("@V3_CHOP@", z2.LUA_V3)

    def test_lua_render_v1(self):
        st = z2._validate_st({"profile": "v1", "ios": "split", "ios_mss": 92,
                               "split_len": 400, "win_synack": 1400, "win_ack": 10})
        out = z2._lua_render(z2.LUA_V1, st)
        self.assertNotIn("@", out)          # все токены подставлены
        self.assertIn("local ios_mss, ios_limit = 92, 8192", out)
        self.assertIn("local len = 400", out)
        self.assertIn("tcp.th_win = 1400", out)
        self.assertIn("tcp.th_win = 10", out)

    def test_lua_render_v3(self):
        st = z2._validate_st({"profile": "v3", "v3_hold": 500,
                              "v3_total": 55296, "v3_chop": 92})
        out = z2._lua_render(z2.LUA_V3, st)
        self.assertNotIn("@", out)
        self.assertIn("local DEF_HOLD = 500", out)
        self.assertIn("local DEF_TOTAL = 55296", out)
        self.assertIn("local DEF_SH = 92", out)

    def test_write_lua_v1(self):
        with tempfile.TemporaryDirectory() as tmp:
            lua = Path(tmp) / "mtproto.lua"
            with patch.object(z2, "ZAPRET2_LUA", lua), \
                 patch.object(z2, "ZAPRET2_LUA_DIR", Path(tmp)):
                self.assertTrue(z2.write_lua(z2._validate_st({"profile": "v1"})))
            self.assertIn("lets_resend", lua.read_text())

    def test_write_lua_v2_invalid_params(self):
        with tempfile.TemporaryDirectory() as tmp:
            lua = Path(tmp) / "mtproto.lua"
            with patch.object(z2, "ZAPRET2_LUA", lua), \
                 patch.object(z2, "ZAPRET2_LUA_DIR", Path(tmp)):
                # сырой стейт БЕЗ нормализации: len=500 >= win=400 → невалидно
                self.assertFalse(z2.write_lua({"profile": "v2", "v2_win": 400,
                                               "v2_len": 500, "v2_release": 1400,
                                               "ios": "exclude", "ios_mss": 92}))
            self.assertFalse(lua.exists())

    def test_write_lua_v3(self):
        with tempfile.TemporaryDirectory() as tmp:
            lua = Path(tmp) / "mtproto.lua"
            with patch.object(z2, "ZAPRET2_LUA", lua), \
                 patch.object(z2, "ZAPRET2_LUA_DIR", Path(tmp)):
                self.assertTrue(z2.write_lua(z2._validate_st({"profile": "v3"})))
            self.assertIn("function paws", lua.read_text())


# ══════════════════════════════════════════════════════════════════════════════
#  СЛУЖБА / NFT
# ══════════════════════════════════════════════════════════════════════════════
class TestService(unittest.TestCase):

    def test_service_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "start.sh"
            unit = Path(tmp) / "telemt-zapret2.service"
            sysctl_f = Path(tmp) / "99-telemt-zapret2.conf"
            with patch.object(z2, "START_SCRIPT", script), \
                 patch.object(z2, "UNIT_PATH", unit), \
                 patch.object(z2, "SYSCTL_FILE", sysctl_f), \
                 patch.object(z2, "_sh", return_value=_ok_sh()):
                self.assertTrue(z2.write_service(z2._validate_st({"profile": "v1"})))
            self.assertTrue(script.exists())
            self.assertTrue(unit.exists())
            self.assertTrue(sysctl_f.exists())
            self.assertIn("tcp_tw_reuse = 1", sysctl_f.read_text())
            body = script.read_text()
            self.assertIn(f'TABLE="{z2.NFT_TABLE}"', body)
            self.assertIn("sysctl -w net.ipv4.tcp_tw_reuse=1", body)
            self.assertIn("predefrag", body)
            self.assertIn("postrouting", body)
            self.assertIn("prerouting", body)
            self.assertIn("queue num $QNUM bypass", body)
            self.assertIn(f"exec {z2.ZAPRET2_BIN} @{z2.ZAPRET2_CONF}", body)
            ubody = unit.read_text()
            self.assertIn(f"ExecStart={script}", ubody)
            self.assertIn(f"ExecStop=/usr/sbin/nft delete table ip {z2.NFT_TABLE}", ubody)
            self.assertIn("Restart=on-failure", ubody)

    def test_service_body_v3_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "start.sh"
            with patch.object(z2, "START_SCRIPT", script), \
                 patch.object(z2, "UNIT_PATH", Path(tmp) / "u.service"), \
                 patch.object(z2, "SYSCTL_FILE", Path(tmp) / "sysctl"), \
                 patch.object(z2, "_sh", return_value=_ok_sh()):
                z2.write_service(z2._validate_st({"profile": "v3"}))
            body = script.read_text()
            self.assertIn('PROFILE="v3"', body)
            # v1-цепочка output (route/mangle) в v3 не выполняется — есть только
            # внутри if-блока профиля v1
            self.assertIn('if [ "$PROFILE" = "v1" ]', body)


class TestApplyNft(unittest.TestCase):

    def test_apply_nft_host_mode(self):
        log = []

        def fake_sh(cmd, **kw):
            log.append(" ".join(cmd))
            return _ok_sh()

        with patch.object(z2, "_sh", side_effect=fake_sh), \
             patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")), \
             patch.object(z2, "ZAPRET2_BIN", Path("/bin/true")):
            self.assertTrue(z2.apply_nft(z2._validate_st(
                {"profile": "v1", "qnum": 200, "queue_limit": 64})))
        joined = "\n".join(log)
        self.assertIn(f"add table ip {z2.NFT_TABLE}", joined)
        self.assertIn("predefrag", joined)
        self.assertIn("postrouting", joined)
        self.assertIn("prerouting", joined)
        self.assertIn("tcp dport 443 counter queue num 200 bypass", joined)
        self.assertIn("tcp sport 443 counter queue num 200 bypass", joined)
        self.assertIn("ct packets > 64", joined)

    def test_apply_nft_no_port_fails(self):
        with patch.object(z2, "_sh", return_value=_ok_sh()), \
             patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")), \
             patch.object(z2, "nft_port_spec", return_value=""):
            self.assertFalse(z2.apply_nft(z2._validate_st({})))


# ════════════════════════════════════════════════════════════════════════
#  ВОЛНА MTProxyL v1.8.10–v1.8.12 (Zapret2 v3-фиксы)
# ════════════════════════════════════════════════════════════════════════
class TestV3Wave(unittest.TestCase):
    """v3_other_fragment, iOS bypass, conntrack-модprobe ДО sysctl (v3 —
    фатально), port-specific invalid-drop, штамп V3_RULES_REV,
    Lua-транзакционность stash/hold — порт волны фиксов апстрима."""

    def test_state_other_fragment(self):
        self.assertTrue(z2.DEFAULTS["v3_other_fragment"])
        self.assertTrue(z2._validate_st({})["v3_other_fragment"])
        self.assertFalse(z2._validate_st(
            {"v3_other_fragment": False})["v3_other_fragment"])
        self.assertFalse(z2._validate_st(
            {"v3_other_fragment": "off"})["v3_other_fragment"])

    def test_validate_ios_bypass(self):
        self.assertTrue(z2.validate_ios("bypass", 92))
        self.assertFalse(z2.validate_ios("bypassed", 92))

    def test_conf_v3_ios_bypass_and_fragment(self):
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "mtproto.conf"
            with patch.object(z2, "ZAPRET2_CONF", conf), \
                 patch.object(z2, "ZAPRET2_ETC_DIR", Path(tmp)), \
                 patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")), \
                 patch.object(z2, "EXCLUDE_FILE", Path(tmp) / "no.list"):
                self.assertTrue(z2.write_conf(z2._validate_st(
                    {"profile": "v3", "ios": "bypass",
                     "v3_other_fragment": False})))
                text = conf.read_text()
                self.assertIn(":ios=bypass:other_fragment=off", text)
                self.assertTrue(z2.write_conf(z2._validate_st(
                    {"profile": "v3", "ios": "normal"})))
                text = conf.read_text()
                self.assertIn(":ios=all", text)
                self.assertNotIn("other_fragment", text)

    def test_lua_v3_wave_markers(self):
        lua = z2.LUA_V3
        self.assertIn("local function bridge_state(dis, state, outgoing, flags)", lua)
        self.assertIn('local fragment_others = desync.arg.other_fragment ~= "off"', lua)
        self.assertIn('if state.paws_ios and ios_mode == "bypass" then return VERDICT_PASS end', lua)
        # send_fakes: отказ сдвига (ts/badseq) → 0 фейков, а не полфайка
        self.assertIn("if not ok then return 0 end", lua)
        self.assertIn("if used + #payload > TAIL_CAP then return false end", lua)
        # гейт шрейдера: фрагментация остальных ИЛИ клиент iOS
        self.assertIn("(fragment_others or state.paws_ios)", lua)
        # обёртка seq по модулю SEQ_SPACE (переполнение 2^32)
        self.assertIn("d.tcp.th_seq = (d.tcp.th_seq + seq_off) % SEQ_SPACE", lua)
        # сброс хвоста при переполнении stash вместо молчаливого DROP
        self.assertIn("if stash(state, dis, payload, 0) then return VERDICT_DROP end", lua)

    def test_lua_v3_hold_transactional(self):
        # paws_hold ставится ТОЛЬКО после успешной отправки head и stash хвоста
        lua = z2.LUA_V3
        i_head = lua.index("if not rawsend_payload_segmented(desync, head) then")
        i_stash = lua.index("if not stash(state, dis, payload:sub(hold + 1), hold)")
        i_hold = lua.index("state.paws_hold = true")
        self.assertLess(i_head, i_stash)
        self.assertLess(i_stash, i_hold)

    def test_service_v3_stamp_conntrack_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "start.sh"
            with patch.object(z2, "START_SCRIPT", script), \
                 patch.object(z2, "UNIT_PATH", Path(tmp) / "u.service"), \
                 patch.object(z2, "SYSCTL_FILE", Path(tmp) / "sysctl"), \
                 patch.object(z2, "_sh", return_value=_ok_sh()):
                self.assertTrue(z2.write_service(
                    z2._validate_st({"profile": "v3"})))
            body = script.read_text()
            self.assertIn(f"V3_RULES_REV={z2.V3_RULES_REV}", body)
            self.assertIn("modprobe nf_conntrack", body)
            self.assertIn("modprobe nfnetlink_queue", body)
            self.assertIn("net.netfilter.nf_conntrack_acct=1", body)
            # v3: invalid-drop только по портам прокси (не blanket)
            self.assertIn("tcp dport $PORT ct state invalid counter drop", body)
            self.assertIn('if [ "$PROFILE" = "v3" ]; then', body)

    def test_service_v1_blanket_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "start.sh"
            with patch.object(z2, "START_SCRIPT", script), \
                 patch.object(z2, "UNIT_PATH", Path(tmp) / "u.service"), \
                 patch.object(z2, "SYSCTL_FILE", Path(tmp) / "sysctl"), \
                 patch.object(z2, "_sh", return_value=_ok_sh()):
                self.assertTrue(z2.write_service(
                    z2._validate_st({"profile": "v1"})))
            body = script.read_text()
            # blanket-правило сохранено в else-ветке (runtime-if по PROFILE)
            self.assertIn(
                'else\n    nft "add rule ip $TABLE prerouting ct state invalid counter drop"',
                body)

    def test_apply_nft_v3_conntrack_first(self):
        log = []

        def fake_sh(cmd, **kw):
            log.append(" ".join(cmd))
            return _ok_sh()

        with patch.object(z2, "_sh", side_effect=fake_sh), \
             patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")), \
             patch.object(z2, "ZAPRET2_BIN", Path("/bin/true")):
            self.assertTrue(z2.apply_nft(z2._validate_st({"profile": "v3"})))
        joined = "\n".join(log)
        self.assertIn("modprobe nf_conntrack", joined)
        self.assertIn("modprobe nfnetlink_queue", joined)
        self.assertIn("sysctl -w net.netfilter.nf_conntrack_acct=1", joined)
        self.assertIn("tcp dport 443 ct state invalid counter drop", joined)
        # учёт conntrack включается ДО создания таблицы (v1.8.12)
        self.assertLess(joined.index("sysctl -w net.netfilter.nf_conntrack_acct=1"),
                        joined.index(f"add table ip {z2.NFT_TABLE}"))

    def test_apply_nft_v3_conntrack_fail(self):
        log = []

        def fake_sh(cmd, **kw):
            name = " ".join(cmd)
            log.append(name)
            if "nf_conntrack_acct" in name:
                return _rc_sh(1)
            return _ok_sh()

        with patch.object(z2, "_sh", side_effect=fake_sh), \
             patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")), \
             patch.object(z2, "ZAPRET2_BIN", Path("/bin/true")):
            self.assertFalse(z2.apply_nft(z2._validate_st({"profile": "v3"})))
        joined = "\n".join(log)
        self.assertNotIn(f"add table ip {z2.NFT_TABLE}", joined)   # fail-fast

    def test_apply_nft_v1_conntrack_best_effort(self):
        def fake_sh(cmd, **kw):
            if "nf_conntrack_acct" in " ".join(cmd):
                return _rc_sh(1)
            return _ok_sh()

        with patch.object(z2, "_sh", side_effect=fake_sh), \
             patch.object(z2, "CONFIG_FILE", Path("/nonexistent/t")), \
             patch.object(z2, "ZAPRET2_BIN", Path("/bin/true")):
            self.assertTrue(z2.apply_nft(z2._validate_st(
                {"profile": "v1", "queue_limit": 64})))

    def test_rules_stale(self):
        st = z2._validate_st({"profile": "v3", "applied": True})
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "start.sh"
            with patch.object(z2, "START_SCRIPT", script):
                # легаси-скрипт без штампа (эпоха v1.8.9)
                script.write_text('#!/bin/bash\nPROFILE="v3"\n')
                self.assertTrue(z2.rules_stale(st))
                script.write_text(
                    f'#!/bin/bash\nPROFILE="v3"\nV3_RULES_REV={z2.V3_RULES_REV}\n')
                self.assertFalse(z2.rules_stale(st))
                self.assertFalse(z2.rules_stale(
                    z2._validate_st({"profile": "v1", "applied": True})))
                self.assertFalse(z2.rules_stale(
                    z2._validate_st({"profile": "v3", "applied": False})))
                script.unlink()
                self.assertFalse(z2.rules_stale(st))

    def test_status_line_v3_fragment_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(z2, "STATE_FILE", Path(tmp) / "st.json"), \
                 patch.object(z2, "ZAPRET2_BIN", Path("/bin/true")), \
                 patch.object(z2, "service_active", return_value=True):
                z2._save_st({"applied": True, "profile": "v3",
                             "v3_other_fragment": False})
                self.assertIn("фрагм-ост=выкл", z2.zapret2_status_line())
                z2._save_st({"applied": True, "profile": "v3"})
                self.assertNotIn("фрагм-ост=выкл", z2.zapret2_status_line())


# ══════════════════════════════════════════════════════════════════════════════
#  WSCALE
# ══════════════════════════════════════════════════════════════════════════════
class TestWscale(unittest.TestCase):

    def test_big_buffer(self):
        # 16 МБ → wscale 9 → scale 512 → win_ack_rec = 2 (1024 байта)
        def fake_sh(cmd, **kw):
            name = " ".join(cmd)
            if name == "sysctl -n net.core.rmem_max":
                return _rc_sh(0, "16777216")
            if name == "sysctl -n net.ipv4.tcp_rmem":
                return _rc_sh(0, "4096 131072 16777216")
            return _ok_sh()

        with patch.object(z2, "_sh", side_effect=fake_sh):
            ws = z2.wscale_info()
        self.assertEqual(ws["wscale"], 9)
        self.assertEqual(ws["scale"], 512)
        self.assertEqual(ws["win_ack_rec"], 2)
        self.assertEqual(ws["real_win"], 1024)
        self.assertFalse(ws["impossible"])

    def test_default_buffer(self):
        # 212992 (дефолт) → wscale 2 → scale 4 → 1399//4 = 349 (1396 байт)
        def fake_sh(cmd, **kw):
            name = " ".join(cmd)
            if name == "sysctl -n net.core.rmem_max":
                return _rc_sh(0, "212992")
            if name == "sysctl -n net.ipv4.tcp_rmem":
                return _rc_sh(0, "4096 131072 212992")
            return _ok_sh()

        with patch.object(z2, "_sh", side_effect=fake_sh):
            ws = z2.wscale_info()
        self.assertEqual(ws["wscale"], 2)
        self.assertEqual(ws["scale"], 4)
        self.assertEqual(ws["win_ack_rec"], 349)
        self.assertFalse(ws["impossible"])

    def test_impossible(self):
        def fake_sh(cmd, **kw):
            name = " ".join(cmd)
            if name == "sysctl -n net.core.rmem_max":
                return _rc_sh(0, "134217728")     # 128 МБ → wscale 11+ → 2048 байт
            if name == "sysctl -n net.ipv4.tcp_rmem":
                return _rc_sh(0, "4096 131072 134217728")
            return _ok_sh()

        with patch.object(z2, "_sh", side_effect=fake_sh):
            ws = z2.wscale_info()
        self.assertTrue(ws["impossible"])


# ══════════════════════════════════════════════════════════════════════════════
#  EXCLUDE
# ══════════════════════════════════════════════════════════════════════════════
class TestExclude(unittest.TestCase):

    def test_add_and_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            excl = Path(tmp) / "zapret2-exclude.list"
            with patch.object(z2, "EXCLUDE_FILE", excl), \
                 patch.object(z2, "ZAPRET2_ETC_DIR", Path(tmp)), \
                 patch.object(z2, "STATE_FILE", Path(tmp) / "st.json"):
                self.assertTrue(z2.exclude_change("add", "10.1.2.3"))
                self.assertEqual(z2.exclude_list(), ["10.1.2.3"])
                self.assertTrue(z2.exclude_change("add", "10.5.0.0/16"))
                self.assertEqual(z2.exclude_list(), ["10.1.2.3", "10.5.0.0/16"])
                # дубликат не добавляется
                self.assertTrue(z2.exclude_change("add", "10.1.2.3"))
                self.assertEqual(len(z2.exclude_list()), 2)
                self.assertTrue(z2.exclude_change("remove", "10.1.2.3"))
                self.assertEqual(z2.exclude_list(), ["10.5.0.0/16"])

    def test_add_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(z2, "EXCLUDE_FILE", Path(tmp) / "excl"), \
                 patch.object(z2, "ZAPRET2_ETC_DIR", Path(tmp)):
                self.assertFalse(z2.exclude_change("add", "999.1.2.3"))

    def test_list_missing_file(self):
        with patch.object(z2, "EXCLUDE_FILE", Path("/nonexistent/excl")):
            self.assertEqual(z2.exclude_list(), [])


# ══════════════════════════════════════════════════════════════════════════════
#  АРХИТЕКТУРА / СТАТУС
# ══════════════════════════════════════════════════════════════════════════════
class TestArchAndStatus(unittest.TestCase):

    def test_detect_arch(self):
        for uname, expect in (("x86_64", ("x86_64", "x86_64")),
                              ("aarch64", ("aarch64", "arm64")),
                              ("arm64", ("aarch64", "arm64")),
                              ("mips", ("", ""))):
            with patch.object(z2, "_sh", return_value=_rc_sh(0, uname + "\n")):
                self.assertEqual(z2.detect_arch(), expect)

    def test_status_line_not_installed(self):
        with patch.object(z2, "STATE_FILE", Path("/nonexistent/st.json")):
            self.assertIn("не установлен", z2.zapret2_status_line())

    def test_status_line_bin_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(z2, "STATE_FILE", Path(tmp) / "st.json"), \
                 patch.object(z2, "ZAPRET2_BIN", Path(tmp) / "nfqws2"):
                z2._save_st({"applied": True})
                self.assertIn("бинарник не найден", z2.zapret2_status_line())

    def test_status_line_stopped(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(z2, "STATE_FILE", Path(tmp) / "st.json"), \
                 patch.object(z2, "ZAPRET2_BIN", Path("/bin/true")), \
                 patch.object(z2, "service_active", return_value=False):
                z2._save_st({"applied": True})
                self.assertIn("остановлен", z2.zapret2_status_line())

    def test_status_line_v3_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(z2, "STATE_FILE", Path(tmp) / "st.json"), \
                 patch.object(z2, "ZAPRET2_BIN", Path("/bin/true")), \
                 patch.object(z2, "service_active", return_value=True):
                z2._save_st({"applied": True, "profile": "v3",
                             "v3_hold": 500, "v3_total": 55296, "v3_chop": 92})
                line = z2.zapret2_status_line()
        self.assertIn("активен", line)
        self.assertIn("v3 hold=500", line)

    def test_combined_mark(self):
        self.assertEqual(z2._combined_mark({"fwmark": "0x40000000"}),
                         0x40040000)
        self.assertEqual(z2._combined_mark({"fwmark": "0x1"}),
                         0x40001 | 0x40000)


class TestRemove(unittest.TestCase):

    def test_remove_clears_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(z2, "STATE_FILE", Path(tmp) / "st.json"), \
                 patch.object(z2, "ZAPRET2_DIR", Path(tmp) / "zapret2"), \
                 patch.object(z2, "ZAPRET2_ETC_DIR", Path(tmp) / "etc"), \
                 patch.object(z2, "ZAPRET2_CONF", Path(tmp) / "etc" / "mtproto.conf"), \
                 patch.object(z2, "ZAPRET2_LUA", Path(tmp) / "zapret2" / "lua" / "m.lua"), \
                 patch.object(z2, "START_SCRIPT", Path(tmp) / "start.sh"), \
                 patch.object(z2, "SYSCTL_FILE", Path(tmp) / "99.conf"), \
                 patch.object(z2, "_sh", return_value=_ok_sh()):
                # создаём файлы, как будто установлен
                for d in (Path(tmp) / "etc", Path(tmp) / "zapret2"):
                    d.mkdir(parents=True, exist_ok=True)
                (Path(tmp) / "etc" / "mtproto.conf").write_text("x")
                z2._save_st({"applied": True})
                self.assertTrue(z2.zapret2_remove(z2._load_st()))
                st = z2._load_st()
        self.assertFalse(st["applied"])
        self.assertFalse(st["service_enabled"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
