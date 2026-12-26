#!/usr/bin/env python3
"""
tests/test_awg_cascade_lb.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты балансировки мульти-exit каскада (chimera/modules/awg_cascade_lb.py
+ интеграции awg_cascade/awg_b4_split).

Покрывает:
 1. lb_slot_map / lb_is_on — слоты 1..N, марки 0x8200|slot, таблицы 2000+slot
 2. чистые spec: хук/save/голова/хвост (prio/rr/random/весовые/clienthash/
    закрепление), маски 0xFF00/0xFFFF
 3. lb_balance_shares + lb_shares_materially_changed (порт теста Mieru)
 4. _parse_ping / _argv_del / lb_extra_ifaces / _nft_ifaces
 5. lb_dispatcher_install/remove — применение/зачистка (rec-мок _run)
 6. lb_health_tick — пробы/EMA/ребаланс/self-heal/all-dead/фазы закрепления
 7. lb_activate/lb_deactivate — порядок (state первым при deactivate —
    урок v5.5.11.3), откат при сбое туннелей
 8. lb_routing_script_text — бут-заглушка/хук/save/пер-слот/зачистка
 9. awgs_cascade_failover_check — диспетчеризация в lb_health_tick
 10. B4-интеграция: cascade_mark_sync → lb_hook_sync; nft-сплит с awg2..N;
     _nft_ifaces форма iifname { ... }
 11. lb_policy_rules_expected/ensure — self-heal policy-routing правил
     (fwmark→table; урок msk 22-26.12.2026: потеря невидима для handshake/
     mangle-чеков, каскад молча падает в main) + проверяемые rule-add в
     lb_dispatcher_install (молчаливый провал add = невидимая смерть)
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

sys.path.insert(0, str(_PROJECT_ROOT / "tests"))
from test_awg_cascade_multiexit import (      # noqa: E402
    _setup_core_in_sysmodules, _mock_core_for_cascade, _box, _PARAMS_31,
)


# ── rec-мок _run: запись всех вызовов ────────────────────────────────────────

class _Recorder:
    def __init__(self):
        self.calls: list = []          # list[list] argv
        self.bash: list = []           # list[str] bash -c тела
        self.nft_batches: list = []    # list[str] nft -f - тексты

    def run(self, argv, capture=False, check=False, **kw):
        self.calls.append(list(argv))
        if argv and argv[0] == "bash":
            self.bash.append(argv[-1])
        if argv[:2] == ["nft", "-f"]:
            self.nft_batches.append(kw.get("input_text", ""))
        r = MagicMock()
        r.returncode = 0
        r.stdout = kw.get("stdout", "")
        r.stderr = ""
        return r

    def has(self, *frag) -> bool:
        """Есть ли вызов, содержащий подряд все фрагменты."""
        for c in self.calls:
            if all(f in c for f in frag):
                return True
        return False

    def bash_has(self, text: str) -> bool:
        return any(text in b for b in self.bash)


def _hs(age_s: int) -> str:
    return f"latest handshake: {age_s} seconds ago"


class _LbTestBase(unittest.TestCase):
    """База: fake core + tmp state + пути в tmp + rec-мок lb._run."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._state_file = self._tmpdir / "state.json"
        self._conf_dir = self._tmpdir / "awg"
        self._conf_dir.mkdir()
        from chimera.modules import awg_cascade_lb
        from chimera.modules import awg_cascade
        from chimera.modules import awg_b4_split
        self.lb = awg_cascade_lb
        self.cascade = awg_cascade
        self.b4 = awg_b4_split
        self.mock_core = _mock_core_for_cascade()
        self.rec = _Recorder()
        self._patches = [
            patch.object(awg_cascade, "_core_module",
                         return_value=self.mock_core),
            patch.object(awg_cascade_lb, "_core_module",
                         return_value=self.mock_core),
            patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                  self._state_file),
            patch.object(awg_cascade, "AWGS_AWG1_CONF",
                         self._tmpdir / "awg1.conf"),
            patch("chimera.modules.awg_constants.AWGS_CONF_DIR",
                  self._conf_dir),
            patch.object(awg_cascade, "AWGS_ROUTING_SCRIPT",
                         self._tmpdir / "awg-routing.sh"),
            patch.object(awg_cascade, "AWGS_RU_ZONE_FILE",
                         self._tmpdir / "ru.zone"),
            # create_routing_script делает mkdir /etc/awg-cascade — в tmp
            patch.object(awg_cascade, "AWGS_CASCADE_DIR", self._tmpdir),
            patch.object(awg_b4_split, "AWGS_CASCADE_DIR", self._tmpdir),
            # FIX 11.11 (TG-герметичность): lb_activate/lb_set_exits/
            # lb_deactivate шлют РЕАЛЬНЫЕ уведы через _notify →
            # tg_notify_event — root-прогон на ноде с настроенным ботом
            # отправлял юзеру боевые TG-сообщения из тестов. Ленивый
            # импорт в момент вызова видит патч — один шов закрывает все
            # notify-пути модуля (awg_failover и прочие)
            patch("chimera.modules.tg_bot.tg_notify_event", MagicMock()),
        ]
        for p in self._patches:
            p.start()
        self.addCleanup(self._stop_patches)

    def _stop_patches(self):
        for p in self._patches:
            p.stop()
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _use_rec_run(self):
        self._patches.append(
            patch.object(self.lb, "_run", side_effect=self.rec.run))
        self._patches[-1].start()

    def _write_state(self, state: dict):
        self._state_file.write_text(json.dumps(state))

    def _read_state(self) -> dict:
        return json.loads(self._state_file.read_text())

    _EXIT_NAMES = ["de", "fi1", "nl1", "pl1", "us1", "uk1", "fr1",
                   "es1", "se1", "ca1", "jp1", "sg1", "nl2", "tr1",
                   "ch1", "at1", "it1", "pt1", "dk1", "no1"]

    def _lb_state(self, n=3, strategy="prio", pinned="", v6=False):
        return {
            "installed": True, "interface": "awg0", "port": 51831,
            "subnet": "172.16.81.0/24", "mtu": 1280,
            "endpoint": "5.6.7.8", "params": dict(_PARAMS_31),
            "protocol_version": "3.1", "cascade_role": "entry",
            "allow_ipv6_tunnel": v6,
            "cascade_subnet": "172.16.91.0/24",
            "cascade_active_exit": "de",
            "cascade_exits": [
                _box(self._EXIT_NAMES[i - 1], f"10.0.0.{i}", port=52831 + i,
                     subnet=f"172.16.9{i % 10}.0/24")
                for i in range(1, n + 1)
            ],
            "lb_mode": n >= 2, "lb_strategy": strategy, "lb_pinned": pinned,
            "lb": {},
        }


# ── 1. Слоты / is_on ─────────────────────────────────────────────────────────

class TestSlotMap(_LbTestBase):
    def test_slots_marks_tables(self):
        st = self._lb_state(n=3)
        m = self.lb.lb_slot_map(st)
        self.assertEqual(list(m), ["de", "fi1", "nl1"])
        de = m["de"]
        self.assertEqual(de["slot"], 1)
        self.assertEqual(de["mark"], 0x8200 | 1)
        self.assertEqual(de["table"], 2001)
        self.assertEqual(de["iface"], "awg1")
        self.assertEqual(m["fi1"]["mark"], 0x8202)
        self.assertEqual(m["nl1"]["table"], 2003)

    def test_slot_cap_16(self):
        st = self._lb_state(n=20)
        m = self.lb.lb_slot_map(st)
        self.assertEqual(len(m), 16)
        last = list(m.values())[-1]
        self.assertEqual(last["slot"], 16)
        self.assertEqual(last["mark"], 0x8200 | 16)

    def test_is_on(self):
        st1 = self._lb_state(n=1); st1["lb_mode"] = True
        self.assertFalse(self.lb.lb_is_on(st1))     # 1 exit — нечем
        st3 = self._lb_state(n=3)
        self.assertTrue(self.lb.lb_is_on(st3))
        st3["lb_mode"] = False
        self.assertFalse(self.lb.lb_is_on(st3))


# ── 2. Чистые spec: хук/save/голова/хвост ────────────────────────────────────

class TestHookSpecs(_LbTestBase):
    def test_hook_argv_v4(self):
        a = self.lb.lb_hook_argv(False)
        self.assertEqual(
            a, ["iptables", "-t", "mangle", "-A", "PREROUTING",
                "-i", "awg0", "-m", "set", "!", "--match-set",
                "awg_ru_networks", "dst", "-j", "awg_lb"])

    def test_hook_argv_v6(self):
        # v6 — БЕЗ set-матчей: inet-сеты (ru_subnets/awg_b4_direct)
        # в ip6tables невозможны; форма зеркалит оригинальный v6-MARK
        # каскада (урок пилота 138: v6-хук с set-матчем падал → откат)
        a = self.lb.lb_hook_argv(True)
        self.assertEqual(
            a, ["ip6tables", "-t", "mangle", "-A", "PREROUTING",
                "-i", "awg0", "-j", "awg_lb6"])

    def test_hook_no_split_v6_bare(self):
        # единственная v6-форма: без сплит-исключения и без set-матчей
        self.assertEqual(self.lb._hook_no_split(True),
                         self.lb.lb_hook_argv(True))

    def test_hook_v6_no_set_match(self):
        # инвариант: ни в какой v6-форме хука нет set-матчей
        for argv in (self.lb.lb_hook_argv(True),
                     self.lb._hook_no_split(True)):
            self.assertNotIn("--match-set", argv)
            self.assertNotIn("awg_b4_direct", argv)

    def test_hook_sync_v6_no_delete(self):
        # sync при v6: want == other (голая форма) — удалять нельзя,
        # иначе снесём только что добавленный хук
        st = self._lb_state(n=2)
        self._write_state(st)
        self._use_rec_run()
        self.assertTrue(self.lb.lb_hook_sync(True))
        for b in self.rec.bash:
            if "awg_lb6" in b:
                self.assertNotIn(" -D ", b)

    def test_save_argv_masks(self):
        a = self.lb.lb_save_argv(False)
        self.assertIn("--nfmask", a)
        self.assertIn("0xffff", [x.lower() for x in a])
        self.assertIn("--ctmask", a)

    def test_head_specs(self):
        for v6 in (False, True):
            specs = self.lb.lb_head_specs(v6)
            self.assertEqual(len(specs), 2)
            ipt = "ip6tables" if v6 else "iptables"
            chain = "awg_lb6" if v6 else "awg_lb"
            self.assertEqual(specs[0][:4], [ipt, "-t", "mangle", "-A", chain][:4])
            joined = " ".join(specs[0])
            self.assertIn("--mark 0x8200/0xff00", joined)
            self.assertIn("--restore-mark", joined)
            self.assertIn("--nfmask 0xffff", joined)
            self.assertIn("RETURN", " ".join(specs[1]))


class TestTailSpecs(_LbTestBase):
    def _slots(self, n=3):
        return self.lb.lb_slot_map(self._lb_state(n=n))

    def test_prio_first_alive_only(self):
        specs = self.lb.lb_tail_specs("prio", self._slots(3),
                                      ["de", "fi1", "nl1"])
        # первый живой — ОДНА пара (MARK + RETURN), без statistic
        self.assertEqual(len(specs), 2)
        self.assertEqual(specs[0][-1], "0x8201")
        self.assertNotIn("statistic", " ".join(specs[0]))
        self.assertEqual(specs[1][-1], "RETURN")

    def test_prio_dead_first_next_takes_over(self):
        specs = self.lb.lb_tail_specs("prio", self._slots(3),
                                      ["fi1", "nl1"])   # de мёртв
        self.assertEqual(len(specs), 2)               # только fi1-пара
        self.assertEqual(specs[0][-1], "0x8202")        # fi1 = слот 2

    def test_rr_nth(self):
        specs = self.lb.lb_tail_specs("rr", self._slots(3),
                                      ["de", "fi1", "nl1"])
        first = " ".join(specs[0])
        self.assertIn("--mode nth", first)
        self.assertIn("--every 3", first)
        self.assertIn("--packet 0", first)
        # последний — catch-all без statistic
        last_pair = " ".join(specs[-2])
        self.assertNotIn("statistic", last_pair)
        # пары: после каждого MARK идёт RETURN той же марки
        self.assertIn("RETURN", " ".join(specs[1]))
        self.assertIn("0x8201", specs[1])

    def test_random_probabilities(self):
        specs = self.lb.lb_tail_specs("random", self._slots(3),
                                      ["de", "fi1", "nl1"])
        self.assertIn("--probability 0.3333", " ".join(specs[0]))
        self.assertIn("--probability 0.5000", " ".join(specs[2]))

    def test_weighted_order_by_share(self):
        slots = self._slots(3)
        shares = {"de": 0.2, "fi1": 0.5, "nl1": 0.3}
        specs = self.lb.lb_tail_specs("leastping", slots,
                                      ["de", "fi1", "nl1"], shares=shares)
        # порядок по убыванию доли: fi1 (0.5) первый
        self.assertEqual(specs[0][-1], "0x8202")
        self.assertIn("--probability 0.5000", " ".join(specs[0]))
        # fi1=0.5; далее nl1: p = 0.3/(1-0.5) = 0.6
        self.assertIn("--probability 0.6000", " ".join(specs[2]))
        # de — catch-all без statistic
        de_mark = " ".join([s for s in specs if s[-1] == "0x8201"][0])
        self.assertNotIn("statistic", de_mark)

    def test_weighted_floor_excludes_tiny(self):
        slots = self._slots(3)
        shares = {"de": 0.003, "fi1": 0.5, "nl1": 0.497}   # de < 0.5%
        specs = self.lb.lb_tail_specs("leastping", slots,
                                      ["de", "fi1", "nl1"], shares=shares)
        joined = " ".join(map(" ".join, specs))
        self.assertNotIn("0x8201", joined)    # de вне ротации

    def test_pinned_single_pair(self):
        specs = self.lb.lb_tail_specs("rr", self._slots(3),
                                      ["de", "fi1", "nl1"], pinned="nl1")
        self.assertEqual(len(specs), 2)               # одна пара
        self.assertEqual(specs[0][-1], "0x8203")
        self.assertNotIn("statistic", " ".join(specs[0]))

    def test_clienthash_hmark(self):
        specs = self.lb.lb_tail_specs("clienthash", self._slots(3),
                                      ["de", "fi1", "nl1"])
        hm = " ".join(specs[0])
        self.assertIn("HMARK", hm)
        self.assertIn("--hmark-mod 3", hm)
        self.assertIn("--hmark-offset 33281", hm)   # 0x8201

    def test_clienthash_no_xt_module_falls_back_random(self):
        specs = self.lb.lb_tail_specs("clienthash", self._slots(3),
                                      ["de", "fi1", "nl1"], hmark=False)
        joined = " ".join(map(" ".join, specs))
        self.assertNotIn("HMARK", joined)
        self.assertIn("--mode random", joined)

    def test_bad_strategy_falls_back_prio(self):
        specs = self.lb.lb_tail_specs("wtf", self._slots(2),
                                      ["de", "fi1"])
        self.assertIn("MARK", " ".join(map(" ".join, specs)))


# ── 3. Доли / гистерезис ─────────────────────────────────────────────────────

BASE = {"de": 0.30, "fi1": 0.35, "nl1": 0.35}


class TestShares(_LbTestBase):
    def test_materially_changed_jitter(self):
        self.assertFalse(self.lb.lb_shares_materially_changed(
            {"shares": dict(BASE)}, {"shares": {"de": 0.29, "fi1": 0.36, "nl1": 0.35}}))

    def test_materially_changed_drift(self):
        self.assertTrue(self.lb.lb_shares_materially_changed(
            {"shares": dict(BASE)}, {"shares": {"de": 0.40, "fi1": 0.30, "nl1": 0.30}}))

    def test_materially_changed_set(self):
        self.assertTrue(self.lb.lb_shares_materially_changed(
            {"shares": dict(BASE)}, {"shares": {"de": 0.5, "fi1": 0.5}}))

    def test_materially_changed_none(self):
        self.assertTrue(self.lb.lb_shares_materially_changed(None, {"shares": dict(BASE)}))
        self.assertFalse(self.lb.lb_shares_materially_changed(None, None))

    def test_balance_shares_leastping(self):
        # предыстория EMA = пробам → сглаживание не искажает
        lb = {"metrics_ema": {
            "de": {"rtt_ms": 20.0, "loss_pct": 0.0, "tx_kbps": 0},
            "fi1": {"rtt_ms": 40.0, "loss_pct": 0.0, "tx_kbps": 0},
            "nl1": {"rtt_ms": 60.0, "loss_pct": 0.0, "tx_kbps": 0}}}
        probes = {
            "de": {"alive": True, "rtt_ms": 20.0, "loss_pct": 0.0, "tx_rate_bps": 0},
            "fi1": {"alive": True, "rtt_ms": 40.0, "loss_pct": 0.0, "tx_rate_bps": 0},
            "nl1": {"alive": True, "rtt_ms": 60.0, "loss_pct": 0.0, "tx_rate_bps": 0},
        }
        bal = self.lb.lb_balance_shares(lb, "leastping", probes)
        sh = bal["shares"]
        # 1/20 : 1/40 : 1/60 = 6:3:2
        self.assertAlmostEqual(sh["de"], 6 / 11, places=2)
        self.assertGreater(sh["de"], sh["fi1"])
        self.assertGreater(sh["fi1"], sh["nl1"])
        self.assertAlmostEqual(sum(sh.values()), 1.0, places=6)

    def test_balance_shares_dead_excluded(self):
        lb = {}
        probes = {
            "de": {"alive": True, "rtt_ms": 20.0, "loss_pct": 0.0, "tx_rate_bps": 0},
            "fi1": {"alive": False},
            "nl1": {"alive": True, "rtt_ms": 60.0, "loss_pct": 0.0, "tx_rate_bps": 0},
        }
        bal = self.lb.lb_balance_shares(lb, "leastping", probes)
        self.assertNotIn("fi1", bal["shares"])

    def test_balance_shares_smart_score(self):
        # предыстория EMA = пробам → сглаживание не искажает
        lb = {"metrics_ema": {
            "de": {"rtt_ms": 30.0, "loss_pct": 0.0, "tx_kbps": 500},
            "fi1": {"rtt_ms": 30.0, "loss_pct": 0.0, "tx_kbps": 5000}}}
        probes = {
            "de": {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0, "tx_rate_bps": 500000},
            "fi1": {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0, "tx_rate_bps": 5000000},
        }
        bal = self.lb.lb_balance_shares(lb, "smart", probes)
        sh = bal["shares"]
        # одинаковый RTT, de в 10 раз менее нагружен → доля заметно выше
        self.assertGreater(sh["de"], sh["fi1"] * 2)

    def test_balance_shares_ema_smoothing(self):
        lb = {"metrics_ema": {"de": {"rtt_ms": 100.0, "loss_pct": 0.0, "tx_kbps": 0}}}
        probes = {"de": {"alive": True, "rtt_ms": 20.0, "loss_pct": 0.0, "tx_rate_bps": 0}}
        bal = self.lb.lb_balance_shares(lb, "leastping", probes)
        # EMA: 0.65*100 + 0.35*20 = 72 → не 20 (не даём всплеску качнуть долю)
        self.assertAlmostEqual(lb["metrics_ema"]["de"]["rtt_ms"], 72.0, places=1)


# ── 4. Мелкие чистые ─────────────────────────────────────────────────────────

class TestSmall(_LbTestBase):
    def test_parse_ping(self):
        txt = ("3 packets transmitted, 3 received, 0% packet loss, time 2003ms\n"
               "rtt min/avg/max/mdev = 20.1/25.4/30.2/2.1 ms")
        rtt, loss = self.lb._parse_ping(txt)
        self.assertEqual(rtt, 25.4)
        self.assertEqual(loss, 0.0)

    def test_parse_ping_lossy(self):
        rtt, loss = self.lb._parse_ping(
            "3 packets transmitted, 1 received, 66% packet loss")
        self.assertEqual(loss, 66.0)
        self.assertIsNone(rtt)

    def test_argv_del(self):
        spec = ["iptables", "-t", "mangle", "-A", "awg_lb", "-j", "X"]
        self.assertEqual(self.lb._argv_del(spec)[3], "-D")
        self.assertEqual(spec[3], "-A")            # оригинал не тронут

    def test_base_of(self):
        self.assertEqual(self.lb._base_of("172.16.91.0/24"), "172.16.91")
        self.assertEqual(self.lb._base_of(""), "10.66.66")


# ── 5. Dispatcher install/remove (rec-мок) ──────────────────────────────────

class TestDispatcherInstall(_LbTestBase):
    def setUp(self):
        super().setUp()
        self._use_rec_run()

    def test_install_full_v4(self):
        st = self._lb_state(n=3, strategy="rr")
        self._write_state(st)
        ok = self.lb.lb_dispatcher_install()
        self.assertTrue(ok)
        # хук + save (через _check_or_add → bash -c)
        self.assertTrue(self.rec.bash_has("-A PREROUTING -i awg0") and
                        self.rec.bash_has("-j awg_lb"))
        self.assertTrue(self.rec.bash_has("CONNMARK --save-mark"))
        # голова: restore + RETURN (через bash-c от _check_or_add)
        self.assertTrue(self.rec.bash_has("-A awg_lb -m connmark") and
                        self.rec.bash_has("--restore-mark"))
        # хвост rr: nth + RETURN-пары (applied записан в state)
        saved = self._read_state()
        applied = saved["lb"]["applied"]
        self.assertTrue(applied)
        self.assertIn("--mode nth", " ".join(applied[0]))
        # таблицы/маршруты/правила per-slot
        self.assertTrue(self.rec.has("ip", "route", "replace", "default",
                                     "via", "172.16.92.1", "dev", "awg2",
                                     "table", "2002"))
        self.assertTrue(self.rec.bash_has("ip rule add fwmark 0x8202 lookup 2002"))
        self.assertTrue(self.rec.bash_has("-A POSTROUTING -o awg3 -j MASQUERADE"))
        self.assertTrue(self.rec.bash_has("-A FORWARD -i awg0 -o awg2 -j ACCEPT"))
        self.assertTrue(self.rec.bash_has("TCPMSS --set-mss 1240"))
        # RU-forward
        self.assertTrue(self.rec.bash_has(
            "-A FORWARD -i awg0 -m set --match-set awg_ru_networks"))

    def test_install_v6_mirror(self):
        st = self._lb_state(n=2, v6=True)
        self._write_state(st)
        self.assertTrue(self.lb.lb_dispatcher_install())
        self.assertTrue(self.rec.bash_has("-j awg_lb6"))
        self.assertTrue(self.rec.bash_has("ip6tables") and
                        self.rec.bash_has("CONNMARK --save-mark"))
        self.assertTrue(self.rec.bash_has("-A POSTROUTING -o awg2 -j MASQUERADE"))
        self.assertTrue(self.rec.bash_has("TCPMSS --set-mss 1220"))
        self.assertTrue(self.rec.bash_has(
            "ip -6 rule add fwmark 0x8202 lookup 2002"))

    def test_install_cleans_cascade_mark_path(self):
        st = self._lb_state(n=2)
        self._write_state(st)
        self.lb.lb_dispatcher_install()
        self.assertTrue(self.rec.bash_has(
            "MARK --set-mark 0x8200 2>/dev/null; do :; done;"))

    def test_install_stub_false_when_empty(self):
        self.assertFalse(self.lb.lb_dispatcher_install(
            {"lb_mode": False}))
        self.assertFalse(self.lb.lb_dispatcher_install({}))

    def test_remove_deletes_everything(self):
        st = self._lb_state(n=3)
        self._write_state(st)
        self.lb.lb_dispatcher_install()
        saved = self._read_state()
        self.assertTrue(saved["lb"]["applied"])
        # свежий рекордер для фазы удаления
        rec2 = _Recorder()
        with patch.object(self.lb, "_run", side_effect=rec2.run):
            self.assertTrue(self.lb.lb_dispatcher_remove())
        # хук-варианты + save + хвосты по applied + цепочки + per-exit
        self.assertTrue(rec2.bash_has("-D PREROUTING -i awg0") or
                        rec2.has("iptables", "-D", "PREROUTING"))
        self.assertTrue(rec2.has("ip6tables", "-X"))
        self.assertTrue(rec2.bash_has("-D POSTROUTING -o awg3 -j MASQUERADE"))
        # таблицы 1..16 зачищаются (в т.ч. слоты > n — сдвиг списка)
        self.assertTrue(rec2.bash_has("lookup 2016"))
        self.assertTrue(rec2.bash_has("ip route flush table 2016"))
        # applied в state обнулён
        saved2 = self._read_state()
        self.assertEqual(saved2["lb"].get("applied"), [])


# ── 6. Health-тик ────────────────────────────────────────────────────────────

class TestHealthTick(_LbTestBase):
    def _mk(self, probes, *, strategy="leastping", balance=None,
            pinned="", alive_prev=None, in_sync=True, lb_extra=None):
        st = self._lb_state(n=3, strategy=strategy, pinned=pinned)
        st["lb"] = {
            "balance": balance,
            "alive_prev": alive_prev,
            "applied": [["iptables", "-t", "mangle", "-A", "awg_lb",
                         "-j", "MARK", "--set-mark", "0x8201"],
                        ["iptables", "-t", "mangle", "-A", "awg_lb",
                         "-m", "mark", "--mark", "0x8201", "-j", "RETURN"]],
        }
        if lb_extra:
            st["lb"].update(lb_extra)
        self._write_state(st)
        installed = []
        notified = []
        sync = {"ok": in_sync}
        with patch.object(self.lb, "_probe_slot",
                          side_effect=lambda info, lb: probes[info["name"]]), \
             patch.object(self.lb, "lb_dispatcher_install",
                          side_effect=lambda *a, **k: installed.append(1) or True), \
             patch.object(self.lb, "_notify",
                          side_effect=lambda d: notified.append(d)), \
             patch.object(self.lb, "_rules_in_sync",
                          side_effect=lambda lb, v6: sync["ok"]):
            status = self.lb.lb_health_tick()
        return status, self._read_state(), installed, notified

    def test_ok_no_rewrite(self):
        probes = {n: {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0,
                      "tx_rate_bps": 0, "age": 5}
                  for n in ("de", "fi1", "nl1")}
        # равные пробы → вычисленные доли 1/3 — совпадают со старыми:
        # материального дрейфа нет, ребаланс не нужен
        balance = {"shares": {"de": 0.3333, "fi1": 0.3333, "nl1": 0.3334}}
        status, st, installed, _ = self._mk(
            probes, balance=balance, alive_prev=["de", "fi1", "nl1"])
        self.assertEqual(status, "ok")
        self.assertEqual(installed, [])       # джиттер — без ребаланса
        self.assertEqual(st["lb"]["alive"], ["de", "fi1", "nl1"])

    def test_rebalance_on_material_drift(self):
        probes = {n: {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0,
                      "tx_rate_bps": 0}
                  for n in ("de", "fi1", "nl1")}
        old = {"shares": {"de": 0.30, "fi1": 0.35, "nl1": 0.35}}
        new = {"shares": {"de": 0.55, "fi1": 0.25, "nl1": 0.20}}
        with patch.object(self.lb, "lb_balance_shares",
                          return_value=new):
            status, st, installed, _ = self._mk(
                probes, balance=old, alive_prev=["de", "fi1", "nl1"])
        self.assertEqual(status, "rebalance")
        self.assertEqual(installed, [1])
        self.assertEqual(st["lb"]["balance"]["shares"]["de"], 0.55)

    def test_alive_set_change_forces_rewrite(self):
        probes = {n: {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0,
                      "tx_rate_bps": 0}
                  for n in ("de", "fi1", "nl1")}
        # прошлый состав без nl1 — состав изменился
        status, st, installed, _ = self._mk(
            probes, balance={"shares": {"de": 0.5, "fi1": 0.5}},
            alive_prev=["de", "fi1"])
        self.assertIn(installed, ([1], [1, 1]))
        self.assertEqual(st["lb"]["alive_prev"], ["de", "fi1", "nl1"])

    def test_all_dead_no_install_no_deanon(self):
        probes = {n: {"alive": False, "age": None}
                  for n in ("de", "fi1", "nl1")}
        status, st, installed, notified = self._mk(probes)
        self.assertEqual(status, "all-dead")
        self.assertEqual(installed, [])       # диспетчер НЕ снимаем
        self.assertTrue(any("недоступны" in x for x in notified))

    def test_pinned_fallback_and_return(self):
        dead = {"de": {"alive": False, "age": 9999},
                "fi1": {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0,
                        "tx_rate_bps": 0},
                "nl1": {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0,
                        "tx_rate_bps": 0}}
        status, st, _, notified = self._mk(
            dead, balance={"shares": {"fi1": 0.5, "nl1": 0.5}}, pinned="de")
        self.assertEqual(status, "pinned-fallback")
        self.assertTrue(st["lb"]["pinned_fallback"])
        # восстановление — возврат
        alive = {"de": {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0,
                        "tx_rate_bps": 0},
                 "fi1": {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0,
                         "tx_rate_bps": 0},
                 "nl1": {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0,
                         "tx_rate_bps": 0}}
        self._write_state(st)
        status2, st2, _, _ = self._mk(
            alive, balance=st["lb"]["balance"], pinned="de",
            alive_prev=st["lb"]["alive"],
            lb_extra={"pinned_fallback": True})
        self.assertEqual(status2, "pinned-return")
        self.assertFalse(st2["lb"]["pinned_fallback"])

    def test_self_heal_on_rules_out_of_sync(self):
        probes = {n: {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0,
                      "tx_rate_bps": 0}
                  for n in ("de", "fi1", "nl1")}
        # доли совпадают с вычисленными (равные) — материального дрейфа нет
        balance = {"shares": {"de": 0.3333, "fi1": 0.3333, "nl1": 0.3334}}
        status, st, installed, _ = self._mk(
            probes, balance=balance,
            alive_prev=["de", "fi1", "nl1"], in_sync=False)
        self.assertEqual(status, "heal")
        self.assertEqual(installed, [1])


# ── 7. Activate / deactivate ─────────────────────────────────────────────────
# ── 6b. Пробы: alive_via (самодокументация телеметрии, FIX 11.11) ────────────

class TestProbeAliveVia(_LbTestBase):
    """Живой кейс RU1 11.11: все слоты alive=true при loss_pct=100 /
    ping_ok=false — exit-сторона режет ICMP, свежий handshake честно
    говорит «туннель жив». alive_via объясняет ПОЧЕМУ слот жив:
    'handshake' | 'ping' | 'handshake+ping' | None (мёртв)."""

    _PING_OK_OUT = ("3 packets transmitted, 3 received, 0% packet loss\n"
                    "rtt min/avg/max/mdev = 40.1/41.2/42.3/1.1 ms")
    _PING_LOSS_OUT = "3 packets transmitted, 0 received, 100% packet loss"

    def _probe(self, hs_age, ping_ok):
        """hs_age: int (свежий handshake, сек) | None (нет/несвежий)."""
        def fake_run(argv, capture=False, **kw):
            r = MagicMock()
            if argv[:2] == ["awg", "show"]:
                r.returncode = 0 if hs_age is not None else 1
                r.stdout = (f"latest handshake: {hs_age} seconds ago"
                            if hs_age is not None else "")
            else:
                r.returncode = 0 if ping_ok else 1
                r.stdout = (self._PING_OK_OUT if ping_ok
                            else self._PING_LOSS_OUT)
            r.stderr = ""
            return r
        with patch.object(self.lb, "_run", side_effect=fake_run):
            return self.lb._probe_slot(
                {"name": "de", "iface": "awg1",
                 "subnet": "172.16.91.0/24"}, {})

    def test_handshake_only_ru1_case(self):
        p = self._probe(hs_age=60, ping_ok=False)
        self.assertTrue(p["alive"])
        self.assertEqual(p["alive_via"], "handshake")
        self.assertFalse(p["ping_ok"])
        self.assertEqual(p["loss_pct"], 100.0)

    def test_ping_only(self):
        p = self._probe(hs_age=None, ping_ok=True)
        self.assertTrue(p["alive"])
        self.assertEqual(p["alive_via"], "ping")
        self.assertAlmostEqual(p["rtt_ms"], 41.2)

    def test_both(self):
        p = self._probe(hs_age=25, ping_ok=True)
        self.assertTrue(p["alive"])
        self.assertEqual(p["alive_via"], "handshake+ping")

    def test_dead(self):
        p = self._probe(hs_age=None, ping_ok=False)
        self.assertFalse(p["alive"])
        self.assertIsNone(p["alive_via"])

    def test_stale_handshake_dead(self):
        # handshake был 400с назад (>300) + ping fail → мёртв
        p = self._probe(hs_age=400, ping_ok=False)
        self.assertFalse(p["alive"])
        self.assertIsNone(p["alive_via"])

    def test_status_info_carries_alive_via(self):
        st = self._lb_state(n=2, strategy="smart")
        st["lb"] = {"probes": {
            "de": {"alive": True, "alive_via": "handshake",
                   "rtt_ms": None, "loss_pct": 100.0, "ping_ok": False},
            "fi1": {"alive": True, "alive_via": "handshake+ping",
                     "rtt_ms": 41.2, "loss_pct": 0.0, "ping_ok": True}}}
        info = self.lb.lb_status_info(st)
        by = {s["name"]: s for s in info["slots"]}
        self.assertEqual(by["de"]["alive_via"], "handshake")
        self.assertEqual(by["fi1"]["alive_via"], "handshake+ping")


class TestActivateDeactivate(_LbTestBase):
    def test_activate_minimal(self):
        st = self._lb_state(n=3)
        st["lb_mode"] = False
        self._write_state(st)
        self._use_rec_run()
        self.assertTrue(self.lb.lb_activate("rr"))
        saved = self._read_state()
        self.assertTrue(saved["lb_mode"])
        self.assertEqual(saved["lb_strategy"], "rr")
        # туннели: конфиги в tmp + systemctl enable/restart
        self.assertTrue((self._conf_dir / "awg2.conf").exists())
        self.assertTrue((self._conf_dir / "awg3.conf").exists())
        self.assertTrue(self.rec.has("systemctl", "restart",
                                     "awg-quick@awg3"))
        # routing script lb-формы записан
        self.assertIn("LB-ФОРМА", self._tmpdir.joinpath("awg-routing.sh")
                      .read_text())

    def test_activate_rejects_single_exit(self):
        st = self._lb_state(n=1)
        st["lb_mode"] = False
        self._write_state(st)
        self.assertFalse(self.lb.lb_activate("rr"))

    def test_activate_clienthash_fallback_without_xt(self):
        st = self._lb_state(n=3)
        st["lb_mode"] = False
        self._write_state(st)
        self._use_rec_run()      # systemctl/iptables нет в песочнице
        with patch.object(self.lb, "_hmark_available", return_value=False):
            self.assertTrue(self.lb.lb_activate("clienthash"))
        saved = self._read_state()
        self.assertEqual(saved["lb_strategy"], "random")

    def test_activate_rollback_on_tunnel_fail(self):
        st = self._lb_state(n=3)
        st["lb_mode"] = False
        self._write_state(st)
        deact = []
        with patch.object(self.lb, "lb_tunnels_apply", return_value=False), \
             patch.object(self.lb, "lb_deactivate",
                          side_effect=lambda: deact.append(1) or True):
            self.assertFalse(self.lb.lb_activate("rr"))
        self.assertEqual(deact, [1])       # откат вызван

    def test_deactivate_state_first(self):
        st = self._lb_state(n=3)          # lb_mode True
        self._write_state(st)
        self._use_rec_run()
        snapshots = []
        orig_save = self.lb.awgs_state_save
        with patch.object(self.lb, "awgs_state_save",
                          side_effect=lambda s: (snapshots.append(json.loads(
                              json.dumps(s))), orig_save(s))[1] or True), \
             patch.object(self.cascade, "awgs_cascade_activate_exit",
                          return_value=True) as m_act, \
             patch.object(self.lb, "_notify", lambda d: None):
            self.assertTrue(self.lb.lb_deactivate())
        # ПЕРВЫЙ save уже с lb_mode=False (урок deactivate: state первым)
        self.assertFalse(snapshots[0]["lb_mode"])
        self.assertEqual(snapshots[0]["lb_pinned"], "")
        # прежний активный exit возвращён
        m_act.assert_called_once_with("de")
        # туннели >1 погашены
        self.assertTrue(self.rec.has("systemctl", "disable",
                                     "awg-quick@awg3"))
        # каскадный MARK-путь восстановлен (apply_iptables обычной формы)
        self.assertTrue(self.rec.bash_has("MARK --set-mark 0x8200"))
        # диспетчер снят
        self.assertTrue(self.rec.has("ip6tables", "-X"))


# ── 8. Routing script (lb-форма) ────────────────────────────────────────────

class TestRoutingScript(_LbTestBase):
    def test_lb_text_contains_core_blocks(self):
        st = self._lb_state(n=3, v6=True)
        txt = self.lb.lb_routing_script_text(st)
        # хук + save
        self.assertIn("-j awg_lb", txt)
        self.assertIn("-j awg_lb6", txt)
        self.assertIn("CONNMARK --save-mark", txt)
        # бут-заглушка: catch-all на awg1
        self.assertIn("--set-mark 0x8201", txt)
        # пер-слот таблицы/маршруты (подсети слотов 172.16.91/92/93)
        self.assertIn("default via 172.16.91.1 dev awg1 table 2001", txt)
        self.assertIn("default via 172.16.93.1 dev awg3 table 2003", txt)
        self.assertIn("ip -6 route replace default dev awg3 table 2003", txt)
        # TCPMSS v4/v6
        self.assertIn("--set-mss 1240", txt)
        self.assertIn("--set-mss 1220", txt)
        # зачистка лишних слотов
        self.assertIn("ip route flush table 2016", txt)

    def test_create_script_lb_branch(self):
        st = self._lb_state(n=2, v6=True)
        self._write_state(st)
        self.cascade._awgs_cascade_create_routing_script("172.16.91.0/24")
        content = self._tmpdir.joinpath("awg-routing.sh").read_text()
        self.assertIn("LB-ФОРМА", content)
        self.assertIn("awg_lb", content)
        # обычной каскадной формы в lb-скрипте нет
        self.assertNotIn("default via 172.16.91.1 dev awg1 table 2000", content)

    def test_regen_lb_wrapper(self):
        # v6=True обязательно: иначе st.get("allow_ipv6_tunnel") falsy →
        # короткое замыкание → awg_v6_ula_from_subnet не вычислялся и
        # NameError (отсутствие импорта в awg_cascade) тест не ловил
        st = self._lb_state(n=2, v6=True)
        self._write_state(st)
        self.assertTrue(self.cascade.awgs_cascade_routing_regen_lb())
        self.assertIn("LB-ФОРМА",
                      self._tmpdir.joinpath("awg-routing.sh").read_text())


# ── 9. failover_check диспетчеризация ────────────────────────────────────────

class TestRulesInSyncCanonical(_LbTestBase):
    """Сверка applied ↔ iptables -S в КАНОНИЧЕСКОЙ форме.

    Урок пилота 138: iptables -S рендерит «-j MARK --set-mark X» как
    «--set-xmark X/0xffffffff» — без нормализации live-вывода сверка
    не сходилась никогда → каждый тик «self-heal» + перепись хвоста.
    """
    APPLIED_V4 = [
        ["iptables", "-t", "mangle", "-A", "awg_lb",
         "-m", "statistic", "--mode", "random",
         "--probability", "0.3312", "-j", "MARK",
         "--set-mark", "0x8204"],
        ["iptables", "-t", "mangle", "-A", "awg_lb",
         "-m", "mark", "--mark", "0x8204", "-j", "RETURN"],
    ]
    LIVE_V4 = (
        "-A awg_lb -m connmark --mark 0x8200/0xff00 -j CONNMARK "
        "--restore-mark --nfmask 0xffff --ctmask 0xffff\n"
        "-A awg_lb -m mark --mark 0x8200/0xff00 -j RETURN\n"
        "-A awg_lb -m statistic --mode random --probability 0.33119999990 "
        "-j MARK --set-xmark 0x8204/0xffffffff\n"
        "-A awg_lb -m mark --mark 0x8204 -j RETURN\n"
    )
    LIVE_V6 = (
        "-A awg_lb6 -m connmark --mark 0x8200/0xff00 -j CONNMARK "
        "--restore-mark --nfmask 0xffff --ctmask 0xffff\n"
        "-A awg_lb6 -m statistic --mode random --probability 0.33119999990 "
        "-j MARK --set-xmark 0x8204/0xffffffff\n"
    )

    APPLIED_V6 = [
        ["ip6tables", "-t", "mangle", "-A", "awg_lb6",
         "-m", "statistic", "--mode", "random",
         "--probability", "0.3312", "-j", "MARK",
         "--set-mark", "0x8204"],
    ]

    @staticmethod
    def _res(stdout: str):
        return type("R", (), {"returncode": 0, "stdout": stdout})()

    def test_sync_with_canonical_iptables_s(self):
        lb = {"applied": self.APPLIED_V4}
        with patch.object(self.lb, "_run",
                          return_value=self._res(self.LIVE_V4)):
            self.assertTrue(self.lb._rules_in_sync(lb, False))

    def test_desync_when_tail_rule_missing(self):
        lb = {"applied": self.APPLIED_V4}
        live = self.LIVE_V4.replace(
            "-A awg_lb -m statistic --mode random --probability 0.33119999990 "
            "-j MARK --set-xmark 0x8204/0xffffffff\n", "")
        with patch.object(self.lb, "_run",
                          return_value=self._res(live)):
            self.assertFalse(self.lb._rules_in_sync(lb, False))

    def test_sync_v6_mirror(self):
        lb = {"applied_v6": self.APPLIED_V6}
        with patch.object(self.lb, "_run",
                          return_value=self._res(self.LIVE_V6)):
            self.assertTrue(self.lb._rules_in_sync(lb, True))

    def test_sync_norm_rr_and_setmark(self):
        # rr-хвост: nth --every/--packet — целые, не пере-рендерятся;
        # вероятность тоже нормализуется в обеих формах записи
        a = self.lb._sync_norm(
            "-A awg_lb -m statistic --mode nth --every 4 --packet 0 "
            "-j MARK --set-mark 0x8201")
        b = self.lb._sync_norm(
            "-A awg_lb -m statistic --mode nth --every 4 --packet 0 "
            "-j MARK --set-xmark 0x8201/0xffffffff")
        self.assertEqual(a, b)
        p1 = self.lb._sync_norm("--probability 0.3312")
        p2 = self.lb._sync_norm("--probability 0.33119999990")
        self.assertEqual(p1, p2)

    def test_empty_applied_is_sync(self):
        self.assertTrue(self.lb._rules_in_sync({"applied": []}, False))
        self.assertTrue(self.lb._rules_in_sync({}, True))


class TestFailoverDispatch(_LbTestBase):
    def setUp(self):
        super().setUp()
        # failover_check теперь зовёт lb_policy_rules_ensure ДО LB-ветки
        # (self-heal policy-правил) — мокаем шов: юнит-прогон не должен
        # трогать реальные ip rule раннера (герметичность при root-прогоне
        # на живой ноде — тот же класс, что lb_dispatcher_remove в
        # test_awg_cascade_multiexit._CascadeTestBase)
        p = patch.object(self.lb, "lb_policy_rules_ensure",
                         return_value=True)
        p.start()
        self.addCleanup(p.stop)

    def test_dispatches_to_lb_tick(self):
        st = self._lb_state(n=3)
        self._write_state(st)
        with patch.object(self.lb, "lb_health_tick",
                          return_value="ok-lb") as m:
            self.assertEqual(self.cascade.awgs_cascade_failover_check(),
                             "ok-lb")
        m.assert_called_once()

    def test_lb_off_uses_regular_path(self):
        st = self._lb_state(n=3)
        st["lb_mode"] = False
        self._write_state(st)
        with patch.object(self.lb, "lb_health_tick") as m, \
             patch.object(self.cascade, "awgs_cascade_handshake_age",
                          return_value=10):
            self.assertEqual(self.cascade.awgs_cascade_failover_check(), "ok")
        m.assert_not_called()


# ── 9b. Policy-rules self-heal (урок msk 22-26.12.2026) ──────────────────────

class TestPolicyRulesEnsure(_LbTestBase):
    """Потеря ip rule fwmark→table НЕВИДИМА для handshake/mangle-чеков
    (mangle синхронен, туннели живы) — каскад молча падает в main: v4
    прямой выход (deanon), v6 drop в WARP. ensure сверяет живые правила
    с ожидаемыми и добавляет только отсутствующие (идемпотентно)."""

    _V4_BASE = ("0:\tfrom all lookup local\n"
                "32766:\tfrom all lookup main\n"
                "32767:\tfrom all lookup default\n")

    @staticmethod
    def _mkrun(v4_out="", v6_out="", fail_add=False):
        """Мок _run: show → canned stdout, add → rc=0/1."""
        def fake_run(argv, capture=False, **kw):
            r = MagicMock()
            if "show" in argv and argv[:2] == ["ip", "rule"]:
                r.returncode = 0
                r.stdout = v4_out
            elif "show" in argv and argv[:3] == ["ip", "-6", "rule"]:
                r.returncode = 0
                r.stdout = v6_out
            else:
                r.returncode = 1 if fail_add else 0
                r.stdout = ""
            r.stderr = ("RTNETLINK answers: Operation not permitted"
                        if fail_add else "")
            return r
        return fake_run

    # ── expected (чистая функция) ─────────────────────────────────────

    def test_expected_lb_v4_all_slots(self):
        st = self._lb_state(n=3, v6=False)
        self.assertEqual(self.lb.lb_policy_rules_expected(st),
                         [(False, 0x8201, 2001),
                          (False, 0x8202, 2002),
                          (False, 0x8203, 2003)])

    def test_expected_lb_v6_composition_mirror(self):
        # v6-способен только de → v6-правила только его слоту (зеркало
        # elif-ветки dispatcher_install: исключённым v6 НЕ ставится)
        st = self._lb_state(n=3, v6=True)
        st["lb"]["v6_exits"] = ["de"]
        exp = self.lb.lb_policy_rules_expected(st)
        self.assertIn((True, 0x8201, 2001), exp)
        self.assertNotIn((True, 0x8202, 2002), exp)
        self.assertNotIn((True, 0x8203, 2003), exp)
        for mark, table in ((0x8201, 2001), (0x8202, 2002),
                            (0x8203, 2003)):
            self.assertIn((False, mark, table), exp)

    def test_expected_single_exit_form(self):
        st = self._lb_state(n=1)          # lb_mode=False при n=1
        self.assertEqual(self.lb.lb_policy_rules_expected(st),
                         [(False, 0x8200, 2000)])
        st["allow_ipv6_tunnel"] = True
        self.assertEqual(self.lb.lb_policy_rules_expected(st),
                         [(False, 0x8200, 2000), (True, 0x8200, 2000)])

    # ── line parser ───────────────────────────────────────────────────

    def test_line_ok_exact_tokens(self):
        ok = "0:\tfrom all fwmark 0x8201 lookup 2001"
        self.assertTrue(self.lb._policy_rule_line_ok(ok, 0x8201, 2001))
        self.assertFalse(self.lb._policy_rule_line_ok(ok, 0x8202, 2002))
        self.assertFalse(self.lb._policy_rule_line_ok(ok, 0x8201, 2002))
        # надстроки НЕ матчатся (подстрочный поиск ловил бы ложные)
        self.assertFalse(self.lb._policy_rule_line_ok(
            "0:\tfrom all fwmark 0x82010 lookup 20010", 0x8201, 2001))
        self.assertFalse(self.lb._policy_rule_line_ok(
            "32766:\tfrom all lookup main", 0x8201, 2001))

    # ── ensure ────────────────────────────────────────────────────────

    def test_ensure_all_present_noop(self):
        st = self._lb_state(n=3, v6=True)
        self._write_state(st)
        v4 = self._V4_BASE + "".join(
            f"0:\tfrom all fwmark {m:#x} lookup {t}\n"
            for m, t in ((0x8201, 2001), (0x8202, 2002), (0x8203, 2003)))
        v6 = "".join(
            f"0:\tfrom all fwmark {m:#x} lookup {t}\n"
            for m, t in ((0x8201, 2001), (0x8202, 2002), (0x8203, 2003)))
        with patch.object(self.lb, "_run",
                          side_effect=self._mkrun(v4, v6)) as m_run:
            self.assertTrue(self.lb.lb_policy_rules_ensure())
        self.assertFalse(any("add" in c for c in m_run.call_args_list))

    def test_ensure_adds_missing(self):
        st = self._lb_state(n=3, v6=True)
        self._write_state(st)
        added = []

        def fake_run(argv, capture=False, **kw):
            r = MagicMock()
            r.returncode = 0
            r.stderr = ""
            if "show" in argv:
                r.stdout = self._V4_BASE     # живых fwmark-правил нет
            else:
                r.stdout = ""
                added.append(list(argv))
            return r

        with patch.object(self.lb, "_run", side_effect=fake_run), \
             patch.object(self.lb, "_notify") as m_notify:
            self.assertFalse(self.lb.lb_policy_rules_ensure())
        self.assertEqual(len(added), 6)       # 3 v4 + 3 v6
        self.assertIn(["ip", "rule", "add", "fwmark", "0x8201",
                       "lookup", "2001"], added)
        self.assertIn(["ip", "-6", "rule", "add", "fwmark", "0x8203",
                       "lookup", "2003"], added)
        m_notify.assert_called_once()

    def test_ensure_add_failure_warns_and_reports(self):
        st = self._lb_state(n=3, v6=False)
        self._write_state(st)
        warned = []
        with patch.object(self.lb, "_run",
                          side_effect=self._mkrun(self._V4_BASE,
                                                  fail_add=True)), \
             patch.object(self.lb, "_warn",
                          side_effect=lambda m: warned.append(m)), \
             patch.object(self.lb, "_notify"):
            self.assertFalse(self.lb.lb_policy_rules_ensure())
        # каждый невставший add — отдельный WARN (не молчим)
        self.assertEqual(len([w for w in warned
                              if "НЕ встал" in w]), 3)

    def test_ensure_not_entry_noop(self):
        st = self._lb_state(n=3)
        st["cascade_role"] = "exit"
        self._write_state(st)
        with patch.object(self.lb, "_run") as m_run:
            self.assertTrue(self.lb.lb_policy_rules_ensure())
        m_run.assert_not_called()

    def test_ensure_empty_show_means_all_missing(self):
        # «ip rule show» пустой/упал → считаем всё потерянным (каскад
        # без правил = deanon; перестраховка в сторону восстановления)
        st = self._lb_state(n=2, v6=False)
        self._write_state(st)
        with patch.object(self.lb, "_run", side_effect=self._mkrun()), \
             patch.object(self.lb, "_notify"):
            self.assertFalse(self.lb.lb_policy_rules_ensure())

    # ── dispatcher_install: провал rule-add больше не молчит ──────────

    def test_dispatcher_install_warns_on_rule_add_fail(self):
        st = self._lb_state(n=2)
        self._write_state(st)

        def fake_run(argv, capture=False, **kw):
            r = MagicMock()
            r.returncode = 0
            r.stdout = ""
            r.stderr = "RTNETLINK answers: Invalid argument"
            if argv[:1] == ["bash"] and "rule add" in argv[-1]:
                r.returncode = 1
            return r

        warned = []
        with patch.object(self.lb, "_run", side_effect=fake_run), \
             patch.object(self.lb, "_warn",
                          side_effect=lambda m: warned.append(m)):
            self.assertFalse(self.lb.lb_dispatcher_install())
        self.assertTrue(any("ip rule add failed" in w for w in warned))


# ── 10. B4-интеграция ────────────────────────────────────────────────────────

class TestB4Integration(_LbTestBase):
    def test_extra_ifaces(self):
        st = self._lb_state(n=4)
        self._write_state(st)
        self.assertEqual(self.b4.lb_extra_ifaces(),
                         ["awg2", "awg3", "awg4"])
        st["lb_mode"] = False
        self._write_state(st)
        self.assertEqual(self.b4.lb_extra_ifaces(), [])

    def test_nft_ifaces_forms(self):
        st = self._lb_state(n=3)
        self._write_state(st)
        self.assertEqual(self.b4._nft_ifaces(),
                          'iifname { "awg1", "awg2", "awg3" }')
        st["lb_mode"] = False
        self._write_state(st)
        self.assertEqual(self.b4._nft_ifaces(), 'iifname "awg1"')

    def test_nft_split_batch_with_lb(self):
        st = self._lb_state(n=3)
        self._write_state(st)
        rec = _Recorder()
        with patch.object(self.b4, "_run", side_effect=rec.run):
            self.assertTrue(self.b4.nft_apply_split())
        batch = rec.nft_batches[0] if rec.nft_batches else ""
        self.assertIn('iifname { "awg1", "awg2", "awg3" }', batch)
        self.assertIn('ip daddr @awg_b4direct return', batch)

    def test_mark_sync_routes_to_hook_in_lb(self):
        st = self._lb_state(n=3)
        self._write_state(st)
        synced = []
        with patch.object(self.lb, "lb_hook_sync",
                          side_effect=lambda excl: synced.append(excl) or True):
            self.assertTrue(self.b4.cascade_mark_sync(True))
        self.assertEqual(synced, [True])

    def test_routing_nft_block_split_form(self):
        st = self._lb_state(n=3)
        self._write_state(st)
        with patch.object(self.b4, "is_active", return_value=True):
            txt = self.b4.routing_nft_block()
        self.assertIn("daddr @awg_b4direct", txt)
        self.assertIn('sport 53', txt)
        self.assertIn('iifname { "awg1", "awg2", "awg3" }', txt)

    def test_hook_sync_two_forms(self):
        st = self._lb_state(n=2)
        self._write_state(st)
        self._use_rec_run()
        # сплит-исключение «включено» → форма с awg_b4_direct в хуке
        with patch.object(self.lb, "_split_excl",
                          return_value=["-m", "set", "!", "--match-set",
                                        "awg_b4_direct", "dst"]):
            self.assertTrue(self.lb.lb_hook_sync(True))
        bash = " ".join(self.rec.bash)
        self.assertIn("awg_b4_direct", bash)


# ── 11. Выбор состава exit'ов (пара/подмножество, lb_exits) ─────────────────

class TestExitSelection(_LbTestBase):
    """lb_effective_exits / lb_exits-фильтр в слотах / lb_activate(exits)
    / lb_set_exits / статус / b4-форма."""

    def test_effective_all_by_default(self):
        st = self._lb_state(n=4)
        self.assertEqual(len(self.lb.lb_effective_exits(st)), 4)
        st["lb_exits"] = []
        self.assertEqual(len(self.lb.lb_effective_exits(st)), 4)

    def test_effective_subset_cascade_order(self):
        st = self._lb_state(n=4)          # de, fi1, nl1, pl1
        st["lb_exits"] = ["pl1", "de"]    # обратный порядок ввода
        eff = self.lb.lb_effective_exits(st)
        self.assertEqual([b["name"] for b in eff], ["de", "pl1"])

    def test_effective_stale_names_fallback_all(self):
        st = self._lb_state(n=4)
        st["lb_exits"] = ["de", "xx-unknown"]
        self.assertEqual(len(self.lb.lb_effective_exits(st)), 4)

    def test_effective_single_fallback_all(self):
        st = self._lb_state(n=4)
        st["lb_exits"] = ["de"]
        self.assertEqual(len(self.lb.lb_effective_exits(st)), 4)

    def test_slot_map_dense_renumber(self):
        st = self._lb_state(n=4)          # de(1) fi1(2) nl1(3) pl1(4)
        st["lb_exits"] = ["de", "pl1"]
        slots = self.lb.lb_slot_map(st)
        self.assertEqual(sorted(slots), ["de", "pl1"])
        self.assertEqual(slots["de"]["slot"], 1)
        self.assertEqual(slots["de"]["mark"], 0x8201)
        self.assertEqual(slots["de"]["table"], 2001)
        self.assertEqual(slots["de"]["iface"], "awg1")
        self.assertEqual(slots["pl1"]["slot"], 2)
        self.assertEqual(slots["pl1"]["mark"], 0x8202)
        self.assertEqual(slots["pl1"]["table"], 2002)
        self.assertEqual(slots["pl1"]["iface"], "awg2")

    def test_is_on_effective(self):
        st = self._lb_state(n=4)
        st["lb_exits"] = ["de", "pl1"]
        self.assertTrue(self.lb.lb_is_on(st))
        # один валидный → фолбэк на все → всё ещё on (не молча гасим)
        st["lb_exits"] = ["de"]
        self.assertTrue(self.lb.lb_is_on(st))
        st["lb_mode"] = False
        self.assertFalse(self.lb.lb_is_on(st))

    def test_normalize_selection(self):
        st = self._lb_state(n=4)
        names = [b["name"] for b in st["cascade_exits"]]
        # дубликаты + мусор + обратный порядок → уникальные в порядке
        # cascade_exits
        self.assertEqual(
            self.lb._normalize_exit_selection(
                ["pl1", "de", "pl1", "", "xx", None], st["cascade_exits"]),
            ["de", "pl1"])
        self.assertEqual(
            self.lb._normalize_exit_selection(None, st["cascade_exits"]), [])
        self.assertEqual(
            self.lb._normalize_exit_selection([], names + st["cascade_exits"]),
            [])

    def test_effective_three_of_four(self):
        # N-способность: не только пара — тройка (и далее до MAX_SLOTS)
        st = self._lb_state(n=4)          # de, fi1, nl1, pl1
        st["lb_exits"] = ["pl1", "de", "fi1"]
        eff = self.lb.lb_effective_exits(st)
        self.assertEqual([b["name"] for b in eff],
                         ["de", "fi1", "pl1"])
        slots = self.lb.lb_slot_map(st)
        self.assertEqual([s["slot"] for s in slots.values()], [1, 2, 3])
        self.assertEqual([s["mark"] for s in slots.values()],
                         [0x8201, 0x8202, 0x8203])


class TestActivateWithSelection(_LbTestBase):
    def setUp(self):
        super().setUp()
        self._use_rec_run()

    def _activate_ok(self, **kw):
        with patch.object(self.lb, "lb_tunnels_apply",
                          return_value=True), \
             patch.object(self.lb, "lb_dispatcher_install",
                          return_value=True), \
             patch.object(self.lb, "_hmark_available", return_value=True), \
             patch("chimera.modules.awg_cascade."
                   "awgs_cascade_routing_regen_lb", return_value=True):
            return self.lb.lb_activate(kw.get("strategy", "smart"),
                                       kw.get("pinned", ""),
                                       kw.get("exits"))

    def test_activate_saves_selection(self):
        st = self._lb_state(n=4)
        self._write_state(st)
        self.assertTrue(self._activate_ok(exits=["pl1", "de"]))
        saved = self._read_state()
        self.assertEqual(saved["lb_exits"], ["de", "pl1"])  # порядок списка
        self.assertEqual(saved["lb_strategy"], "smart")

    def test_activate_bad_selection_falls_back_all(self):
        st = self._lb_state(n=4)
        self._write_state(st)
        self.assertTrue(self._activate_ok(exits=["de"]))
        self.assertEqual(self._read_state()["lb_exits"], [])

    def test_activate_rejects_lt2_total(self):
        st = self._lb_state(n=1)
        self._write_state(st)
        self.assertFalse(self._activate_ok())

    def test_activate_pinned_outside_selection_cleared(self):
        st = self._lb_state(n=4)          # de, fi1, nl1, pl1
        self._write_state(st)
        self.assertTrue(self._activate_ok(pinned="nl1",
                                          exits=["de", "pl1"]))
        saved = self._read_state()
        self.assertEqual(saved["lb_pinned"], "")
        self.assertEqual(saved["lb_exits"], ["de", "pl1"])

    def test_activate_pinned_inside_selection_kept(self):
        st = self._lb_state(n=4)
        self._write_state(st)
        self.assertTrue(self._activate_ok(pinned="pl1",
                                          exits=["de", "pl1"]))
        self.assertEqual(self._read_state()["lb_pinned"], "pl1")


class TestSetExits(_LbTestBase):
    def setUp(self):
        super().setUp()
        self._use_rec_run()
        self.calls = []
        self._patches.append(patch.object(
            self.lb, "lb_tunnels_apply",
            side_effect=lambda *a, **k: self.calls.append("tunnels")
            or True))
        self._patches.append(patch.object(
            self.lb, "lb_dispatcher_install",
            side_effect=lambda *a, **k: self.calls.append("dispatcher")
            or True))
        self._patches[-1].start()
        self._patches[-2].start()

    def test_set_rejects_lt2(self):
        st = self._lb_state(n=4)
        st["lb_exits"] = ["de", "pl1"]
        self._write_state(st)
        self.assertFalse(self.lb.lb_set_exits(["de"]))
        self.assertEqual(self._read_state()["lb_exits"], ["de", "pl1"])
        self.assertEqual(self.calls, [])

    def test_set_updates_state_and_clears_ema(self):
        st = self._lb_state(n=4)          # de, fi1, nl1, pl1
        st["lb_mode"] = True
        st["lb_exits"] = []
        st["lb"] = {
            "metrics_ema": {"de": {}, "fi1": {}, "nl1": {}, "pl1": {}},
            "probes": {"de": {}, "fi1": {}, "nl1": {}, "pl1": {}},
            "tx_prev": {"de": 1, "fi1": 2, "nl1": 3, "pl1": 4},
            "balance": {"shares": {"de": 0.25, "fi1": 0.25, "nl1": 0.25,
                                   "pl1": 0.25}},
            "alive_prev": ["de", "fi1", "nl1", "pl1"],
        }
        self._write_state(st)
        self.assertTrue(self.lb.lb_set_exits(["pl1", "de"]))
        saved = self._read_state()
        self.assertEqual(saved["lb_exits"], ["de", "pl1"])
        lb = saved["lb"]
        self.assertEqual(sorted(lb["metrics_ema"]), ["de", "pl1"])
        self.assertEqual(sorted(lb["probes"]), ["de", "pl1"])
        self.assertEqual(sorted(lb["tx_prev"]), ["de", "pl1"])
        self.assertIsNone(lb["balance"])
        self.assertIsNone(lb["alive_prev"])
        self.assertEqual(self.calls, ["tunnels", "dispatcher"])

    def test_set_all_exits_on_the_fly(self):
        st = self._lb_state(n=4)
        st["lb_mode"] = True
        st["lb_exits"] = ["de", "pl1"]
        self._write_state(st)
        self.assertTrue(self.lb.lb_set_exits(None))
        self.assertEqual(self._read_state()["lb_exits"], [])
        self.assertEqual(self.calls, ["tunnels", "dispatcher"])

    def test_set_off_mode_remember_no_rebuild(self):
        st = self._lb_state(n=4)
        st["lb_mode"] = False
        self._write_state(st)
        self.assertTrue(self.lb.lb_set_exits(["de", "pl1"]))
        self.assertEqual(self._read_state()["lb_exits"], ["de", "pl1"])
        self.assertEqual(self.calls, [])

    def test_set_unpins_outside_composition(self):
        st = self._lb_state(n=4)          # de, fi1, nl1, pl1
        st["lb_mode"] = True
        st["lb_pinned"] = "nl1"
        st["lb"] = {"pinned_fallback": True}
        self._write_state(st)
        self.assertTrue(self.lb.lb_set_exits(["de", "pl1"]))
        saved = self._read_state()
        self.assertEqual(saved["lb_pinned"], "")          # снят
        self.assertFalse(saved["lb"]["pinned_fallback"])

    def test_set_keeps_pin_inside_composition(self):
        st = self._lb_state(n=4)
        st["lb_mode"] = True
        st["lb_pinned"] = "de"
        st["lb"] = {}
        self._write_state(st)
        self.assertTrue(self.lb.lb_set_exits(["de", "pl1"]))
        self.assertEqual(self._read_state()["lb_pinned"], "de")


class TestSelectionIntegration(_LbTestBase):
    """Слоты/диспетчер/routing-скрипт/b4/health — только выбранные."""

    def test_status_info_reports_selection(self):
        st = self._lb_state(n=4)
        st["lb_exits"] = ["de", "pl1"]
        self._write_state(st)
        info = self.lb.lb_status_info()
        self.assertEqual(info["exits_selected"], ["de", "pl1"])
        self.assertEqual(info["exits_total"], 4)
        self.assertEqual(info["exits_effective"], 2)
        self.assertEqual([s["name"] for s in info["slots"]],
                         ["de", "pl1"])

    def test_routing_script_only_selected(self):
        st = self._lb_state(n=4)
        st["lb_exits"] = ["de", "pl1"]
        self._write_state(st)
        txt = self.lb.lb_routing_script_text()
        self.assertIn("слот 1: de", txt)
        self.assertIn("слот 2: pl1", txt)
        self.assertNotIn("слот 3:", txt)
        self.assertNotIn("слот 4:", txt)
        # зачистка покрывает невыбранные слоты (3..16)
        self.assertIn("flush table 2003", txt)

    def test_dispatcher_tail_only_selected(self):
        st = self._lb_state(n=4)
        st["lb_exits"] = ["de", "pl1"]
        st["lb"] = {"alive": ["de", "pl1"]}
        self._write_state(st)
        slots = self.lb.lb_slot_map(st)
        tail = self.lb.lb_tail_specs("prio", slots, ["de", "pl1"])
        txt = " ".join(" ".join(map(str, s)) for s in tail)
        self.assertIn("0x8201", txt)
        self.assertNotIn("0x8203", txt)
        self.assertNotIn("0x8204", txt)

    def test_b4_extra_ifaces_follow_selection(self):
        st = self._lb_state(n=4)
        st["lb_exits"] = ["de", "pl1"]
        self._write_state(st)
        self.assertEqual(self.b4.lb_extra_ifaces(), ["awg2"])
        # без выбора — все туннели
        st["lb_exits"] = []
        self._write_state(st)
        self.assertEqual(self.b4.lb_extra_ifaces(),
                         ["awg2", "awg3", "awg4"])

    def test_health_tick_probes_only_selected(self):
        st = self._lb_state(n=4)
        st["lb_exits"] = ["de", "pl1"]
        st["lb_strategy"] = "leastping"
        st["lb"] = {"applied": [], "alive_prev": ["de", "pl1"]}
        self._write_state(st)
        probed = []

        def fake_probe(info, lb):
            probed.append(info["name"])
            return {"alive": True, "rtt_ms": 30.0, "loss_pct": 0.0,
                    "tx_rate_bps": 0, "age": 5}

        with patch.object(self.lb, "_probe_slot",
                          side_effect=fake_probe), \
             patch.object(self.lb, "lb_dispatcher_install",
                          return_value=True), \
             patch.object(self.lb, "_notify", lambda d: None):
            status = self.lb.lb_health_tick()
        self.assertIn(status, ("ok", "rebalance"))
        self.assertEqual(sorted(probed), ["de", "pl1"])
        saved = self._read_state()
        self.assertEqual(sorted(saved["lb"]["alive"]), ["de", "pl1"])


# ── fix 26.10: капасити-множители + v6-состав + легаси-TCPMSS ────────────────

class TestWeightMult(_LbTestBase):
    """weight_mult: доля ∝ метрика × множитель (метрика не видит аплинк)."""

    _PROBES_EQUAL = {
        "a": {"alive": True, "rtt_ms": 40.0, "loss_pct": 0.0,
              "tx_rate_bps": 0, "age": 5},
        "b": {"alive": True, "rtt_ms": 40.0, "loss_pct": 0.0,
              "tx_rate_bps": 0, "age": 5},
    }

    def test_mult_scales_share(self):
        lb = {"metrics_ema": {}, "weight_mult": {"a": 3.0}}
        bal = self.lb.lb_balance_shares(lb, "leastping", dict(self._PROBES_EQUAL))
        sh = bal["shares"]
        self.assertAlmostEqual(sh["a"], 0.75, places=2)
        self.assertAlmostEqual(sh["b"], 0.25, places=2)

    def test_zero_mult_excludes_slot(self):
        # доля 0 < SHARE_FLOOR(0.5%) → слот вне ротации, остаток renorm
        lb = {"metrics_ema": {}, "weight_mult": {"a": 0.0}}
        probes = dict(self._PROBES_EQUAL)
        probes["c"] = {"alive": True, "rtt_ms": 40.0, "loss_pct": 0.0,
                       "tx_rate_bps": 0, "age": 5}
        bal = self.lb.lb_balance_shares(lb, "leastping", probes)
        self.assertEqual(set(bal["shares"]), {"b", "c"})
        self.assertAlmostEqual(sum(bal["shares"].values()), 1.0, places=6)

    def test_bad_mult_values_ignored(self):
        # мусор в конфиге не ломает расчёт: невалидное значение = 1.0
        lb = {"metrics_ema": {}, "weight_mult": {"a": "junk", "b": None}}
        bal = self.lb.lb_balance_shares(lb, "leastping", dict(self._PROBES_EQUAL))
        self.assertAlmostEqual(bal["shares"]["a"], 0.5, places=2)
        self.assertAlmostEqual(bal["shares"]["b"], 0.5, places=2)

    def test_status_info_reports_mult(self):
        st = self._lb_state(n=2)
        st["lb"] = {"weight_mult": {"de": 1.8, "fi1": 1.4}}
        info = self.lb.lb_status_info(st)
        self.assertEqual(info["weight_mult"], {"de": 1.8, "fi1": 1.4})
        by_name = {s["name"]: s for s in info["slots"]}
        self.assertEqual(by_name["de"]["weight_mult"], 1.8)
        self.assertEqual(by_name["fi1"]["weight_mult"], 1.4)


class TestV6ExitsFilter(_LbTestBase):
    """v6_exits: v6-хвост/инфраструктура только по v6-способным слотам."""

    def setUp(self):
        super().setUp()
        self._use_rec_run()

    def test_v6_tail_only_capable_slots(self):
        st = self._lb_state(n=3, v6=True, strategy="random")
        st["lb"] = {"v6_exits": ["fi1"]}
        self._write_state(st)
        self.assertTrue(self.lb.lb_dispatcher_install())
        # v6-хвост: единственный способный слот fi1 (awg2, марка 0x8202) —
        # catch-all БЕЗ statistic
        self.assertTrue(self.rec.has(
            "ip6tables", "-t", "mangle", "-A", "awg_lb6",
            "-j", "MARK", "--set-mark", "0x8202"))
        v6_stat = [c for c in self.rec.calls
                   if c and c[0] == "ip6tables" and "statistic" in c]
        self.assertFalse(v6_stat)
        # v6-инфраструктура только на awg2 (per-slot через bash — bash_has)
        self.assertTrue(self.rec.bash_has("-A POSTROUTING -o awg2 -j MASQUERADE"))
        # неспособные слоты зачищаются от v6-инфраструктуры (_while_del → bash)
        self.assertTrue(self.rec.bash_has(
            "ip6tables -t nat -D POSTROUTING -o awg1 -j MASQUERADE"))
        # v4-хвост НЕ фильтруется (все 3 слота)
        v4_marks = [c for c in self.rec.calls
                    if c and c[0] == "iptables" and "--set-mark" in c]
        self.assertTrue(any("0x8201" in c for c in v4_marks))
        self.assertTrue(any("0x8203" in c for c in v4_marks))

    def test_v6_shares_renormalized_to_filtered_set(self):
        # доли полного состава {de:.3, fi1:.3, nl1:.25, pl1:.15};
        # v6-способные de+nl1 → перенормировка 0.3/0.55=0.5455 у de
        st = self._lb_state(n=4, v6=True, strategy="leastping")
        st["lb"] = {
            "v6_exits": ["de", "nl1"],
            "alive": ["de", "fi1", "nl1", "pl1"],
            "balance": {"shares": {"de": 0.30, "fi1": 0.30,
                                    "nl1": 0.25, "pl1": 0.15}},
        }
        self._write_state(st)
        self.assertTrue(self.lb.lb_dispatcher_install())
        # v6-хвост: de со statistic 0.5455, nl1 — catch-all
        self.assertTrue(self.rec.has(
            "ip6tables", "--probability", "0.5455"))
        v6_marks = [c for c in self.rec.calls
                    if c and c[0] == "ip6tables" and "--set-mark" in c]
        marks = {m for c in v6_marks for m in c if m.startswith("0x82")}
        self.assertEqual(marks, {"0x8201", "0x8203"})
        # v4-хвост не тронут фильтром: все 4 марки
        v4_marks = [c for c in self.rec.calls
                    if c and c[0] == "iptables" and "--set-mark" in c]
        marks4 = {m for c in v4_marks for m in c if m.startswith("0x82")}
        self.assertEqual(len(marks4), 4)

    def test_empty_v6_set_keeps_old_behavior(self):
        st = self._lb_state(n=3, v6=True, strategy="random")
        self._write_state(st)
        self.assertTrue(self.lb.lb_dispatcher_install())
        # все слоты в v6-хвосте: три разные марки
        v6_marks = [c for c in self.rec.calls
                    if c and c[0] == "ip6tables" and "--set-mark" in c]
        marks = {m for c in v6_marks for m in c if m.startswith("0x82")}
        self.assertEqual(len(marks), 3)

    def test_status_info_reports_v6(self):
        st = self._lb_state(n=3)
        st["lb"] = {"v6_exits": ["fi1"]}
        info = self.lb.lb_status_info(st)
        self.assertEqual(info["v6_exits"], ["fi1"])
        by_name = {s["name"]: s for s in info["slots"]}
        self.assertFalse(by_name["de"]["v6_capable"])
        self.assertTrue(by_name["fi1"]["v6_capable"])
        self.assertFalse(by_name["nl1"]["v6_capable"])


class TestPurgeLegacyTcpmss(_LbTestBase):
    """_purge_pair_tcpmss: легаси-клампы (любой --set-mss) снимаются."""

    def setUp(self):
        super().setUp()
        self._use_rec_run()

    def _run_with_stdout(self, stdout_map):
        """_run-мок: -S запросы возвращают заданный текст."""
        rec = self.rec

        def fake_run(argv, capture=False, check=False, **kw):
            rec.run(argv, capture, check, **kw)
            r = MagicMock()
            r.returncode = 0
            r.stderr = ""
            key = tuple(argv)
            r.stdout = stdout_map.get(key, "")
            return r

        return fake_run

    def test_purge_removes_legacy_1140_both_directions(self):
        stdout_map = {
            ("iptables", "-t", "mangle", "-S", "FORWARD"): (
                "-A FORWARD -i awg0 -o awg1 -p tcp -m tcp "
                "--tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1140\n"
                "-A FORWARD -i awg1 -o awg0 -p tcp -m tcp "
                "--tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1140\n"
                "-A FORWARD -i awg0 -o awg2 -p tcp -m tcp "
                "--tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240\n"
            ),
        }
        with patch.object(self.lb, "_run",
                          side_effect=self._run_with_stdout(stdout_map)):
            self.lb._purge_pair_tcpmss("awg1", False)
        # оба направления ЛЮБОГО mss пары awg0↔awg1 удалены...
        self.assertTrue(self.rec.has(
            "iptables", "-t", "mangle", "-D", "FORWARD",
            "-i", "awg0", "-o", "awg1"))
        self.assertTrue(self.rec.has(
            "iptables", "-t", "mangle", "-D", "FORWARD",
            "-i", "awg1", "-o", "awg0"))
        # ...ровно два удаления (чужая пара awg2 не тронута)
        dels = [c for c in self.rec.calls
                if c[:5] == ["iptables", "-t", "mangle", "-D", "FORWARD"]]
        self.assertEqual(len(dels), 2)

    def test_purge_v6_family(self):
        stdout_map = {
            ("ip6tables", "-t", "mangle", "-S", "FORWARD"): (
                "-A FORWARD -i awg0 -o awg3 -p tcp -m tcp "
                "--tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1220\n"
            ),
        }
        with patch.object(self.lb, "_run",
                          side_effect=self._run_with_stdout(stdout_map)):
            self.lb._purge_pair_tcpmss("awg3", True)
        self.assertTrue(self.rec.has(
            "ip6tables", "-t", "mangle", "-D", "FORWARD",
            "-i", "awg0", "-o", "awg3"))

    def test_dispatcher_purges_then_installs(self):
        # интеграционно: install вызывает purge пары перед _check_or_add
        st = self._lb_state(n=2)
        self._write_state(st)
        self.lb.lb_dispatcher_install()
        purge_calls = [c for c in self.rec.calls
                       if c[:5] == ["iptables", "-t", "mangle",
                                    "-S", "FORWARD"]]
        self.assertEqual(len(purge_calls), 2)   # по одному на слот


# ── 12. Метка exit-ноды (node_identity, продолжение cc00f25) ─────────────────

class TestExitLabelCanon(unittest.TestCase):
    """_exit_label — человекочитаемая метка exit-ноды AWG: «de · домен
    [IP]:порт» / «de · IP(:порт)» (DNS — из предзаполненного файлового
    кэша, без getent/сети; прод-файлы node_identity изолированы в tmp —
    паттерн 652e692)."""

    def setUp(self):
        import time as _t
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        _dns = self._tmpdir / "node_dns_cache.json"
        _dns.write_text(json.dumps({
            "node-de.example.com": {"ip": "203.0.113.20",
                                    "ts": _t.time()}}))
        from chimera.modules import node_identity as _ni
        _ni._MEM.clear()
        for p in (patch.object(_ni, "DNS_CACHE_FILE", _dns),
                  patch.object(_ni, "ALIASES_FILE",
                               self._tmpdir / "aliases.json")):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(_ni._MEM.clear)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def test_domain_label_with_ip_and_port(self):
        """Домен: [IP] из кэша, нестандартный порт виден."""
        from chimera.modules import awg_cascade_lb
        st = {"cascade_exits": [
            {"name": "de", "endpoint": "node-de.example.com",
             "port": 52831},
        ]}
        self.assertEqual(
            awg_cascade_lb._exit_label(st, "de"),
            "de · node-de.example.com [203.0.113.20]:52831")

    def test_ip_label_default_port_hidden(self):
        """IP-хост с дефолтным :443 — порт не пишется."""
        from chimera.modules import awg_cascade_lb
        st = {"cascade_exits": [
            {"name": "fi1", "endpoint": "198.51.100.7", "port": 443},
        ]}
        self.assertEqual(awg_cascade_lb._exit_label(st, "fi1"),
                         "fi1 · 198.51.100.7")

    def test_no_box_plain_name(self):
        """Имя без бокса в cascade_exits — голое имя (фолбэк)."""
        from chimera.modules import awg_cascade_lb
        st = {"cascade_exits": [
            {"name": "de", "endpoint": "node-de.example.com",
             "port": 52831},
        ]}
        self.assertEqual(awg_cascade_lb._exit_label(st, "ghost"), "ghost")
        self.assertEqual(awg_cascade_lb._exit_label({}, "de"), "de")
        self.assertEqual(awg_cascade_lb._exit_label({}, ""), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)


# ── 11. exit-all (весь трафик через exit, 14.11): формы хука/скрипта/диспетчера ─

class TestExitAllForms(_LbTestBase):
    """exit-all: хук диспетчера без RU-исключения, RU-FORWARD-зачистка.

    Запрос владельца: «надо так, чтобы все шло через exit» — RU-сети
    тоже каскадом. B4-сплит остаётся отдельным исключением.
    """

    def test_hook_argv_v4_exit_all(self):
        # exit-all: blanket-хук, set-матчей нет вовсе
        a = self.lb.lb_hook_argv(False, exit_all=True)
        self.assertEqual(
            a, ["iptables", "-t", "mangle", "-A", "PREROUTING",
                "-i", "awg0", "-j", "awg_lb"])
        self.assertNotIn("--match-set", a)

    def test_hook_argv_v4_exit_all_with_split(self):
        # exit-all + сплит: b4-плечо остаётся, RU-исключения нет
        with patch.object(self.lb, "_split_excl",
                          return_value=["-m", "set", "!", "--match-set",
                                        "awg_b4_direct", "dst"]):
            a = self.lb.lb_hook_argv(False, exit_all=True)
        self.assertEqual(
            a, ["iptables", "-t", "mangle", "-A", "PREROUTING",
                "-i", "awg0", "-m", "set", "!", "--match-set",
                "awg_b4_direct", "dst", "-j", "awg_lb"])

    def test_hook_argv_v4_normal_untouched(self):
        # обратная совместимость: без exit_all — прежняя RU-форма
        a = self.lb.lb_hook_argv(False)
        self.assertEqual(
            a, ["iptables", "-t", "mangle", "-A", "PREROUTING",
                "-i", "awg0", "-m", "set", "!", "--match-set",
                "awg_ru_networks", "dst", "-j", "awg_lb"])

    def test_hook_no_split_exit_all_blanket(self):
        # exit-all: обе формы хука совпадают (blanket) — гвард lb_hook_sync
        self.assertEqual(self.lb._hook_no_split(False, exit_all=True),
                         self.lb.lb_hook_argv(False, exit_all=True))

    def test_hook_variants_include_blanket(self):
        # зачистка обязана знать exit-all-формы: смена режима не должна
        # оставлять конкурирующий хук (пакет матчит ПЕРВЫЙ jump)
        vars_ = self.lb._hook_variants(False)
        blanket = ["iptables", "-t", "mangle", "-A", "PREROUTING",
                   "-i", "awg0", "-j", "awg_lb"]
        self.assertIn(blanket, vars_)
        self.assertTrue(any("awg_ru_networks" in v for v in vars_),
                        "RU-формы исчезли из вариантов зачистки")

    def test_script_exit_all_hook_and_ru_cleanup(self):
        # LB-скрипт в exit-all: хук blanket, RU-FORWARD — зачистка
        st = self._lb_state(n=2)
        st["cascade_exit_all"] = True
        txt = self.lb.lb_routing_script_text(st)
        hooks = [l.strip() for l in txt.splitlines()
                 if "PREROUTING -i awg0" in l and "awg_lb" in l
                 and l.strip().startswith("iptables -t mangle -C")]
        self.assertTrue(hooks, f"хук не найден в скрипте")
        self.assertNotIn("awg_ru_networks", hooks[0],
                         f"exit-all: RU-исключение в хуке: {hooks[0]}")
        self.assertIn(
            "while iptables -D FORWARD -i awg0 -m set --match-set "
            "awg_ru_networks dst -j ACCEPT", txt)
        self.assertNotIn(
            "iptables -A FORWARD -i awg0 -m set --match-set "
            "awg_ru_networks dst -j ACCEPT", txt)

    def test_script_normal_untouched(self):
        # обычный режим: хук с RU-исключением, RU-FORWARD ставится
        st = self._lb_state(n=2)
        txt = self.lb.lb_routing_script_text(st)
        hooks = [l.strip() for l in txt.splitlines()
                 if "PREROUTING -i awg0" in l and "awg_lb" in l
                 and l.strip().startswith("iptables -t mangle -C")]
        self.assertTrue(hooks)
        self.assertIn("awg_ru_networks", hooks[0])
        self.assertIn(
            "iptables -A FORWARD -i awg0 -m set --match-set "
            "awg_ru_networks dst -j ACCEPT", txt)

    def test_dispatcher_exit_all_blanket_hook(self):
        # диспетчер в exit-all: blanket-хук установлен, RU-исключение
        # в хуке не ставится, RU-FORWARD снесен (while-del), не добавлен
        self._use_rec_run()
        st = self._lb_state(n=2)
        st["cascade_exit_all"] = True
        self.assertTrue(self.lb.lb_dispatcher_install(st))
        # blanket-хук: bash -C/-A тело содержит форму без set-матчей
        self.assertTrue(self.rec.bash_has("-C PREROUTING -i awg0 -j awg_lb"),
                        f"blanket-хук не установлен: {self.rec.bash[:5]}")
        # RU-форма хука не устанавливалась
        self.assertFalse(self.rec.bash_has(
            "iptables -t mangle -A PREROUTING -i awg0 -m set ! --match-set "
            "awg_ru_networks dst -j awg_lb"),
            "exit-all: установлена RU-форма хука")
        # RU-FORWARD удалён, не установлен
        self.assertTrue(self.rec.bash_has(
            "while iptables -D FORWARD -i awg0 -m set --match-set "
            "awg_ru_networks dst -j ACCEPT"),
            "exit-all: нет зачистки RU-FORWARD")
        self.assertFalse(self.rec.bash_has(
            "iptables -A FORWARD -i awg0 -m set --match-set "
            "awg_ru_networks dst -j ACCEPT"),
            "exit-all: RU-FORWARD установлен")

    def test_dispatcher_normal_keeps_ru(self):
        # обычный режим: RU-FORWARD установлен (обратная совместимость)
        self._use_rec_run()
        st = self._lb_state(n=2)
        self.assertTrue(self.lb.lb_dispatcher_install(st))
        self.assertTrue(self.rec.bash_has(
            "iptables -A FORWARD -i awg0 -m set --match-set "
            "awg_ru_networks dst -j ACCEPT"))

    def test_hook_sync_exit_all_no_ru_delete(self):
        # синк сплита в exit-all: обе формы без RU — совпадают, гвард
        # не удаляет только что поставленный хук
        self._use_rec_run()
        self._write_state(self._lb_state(n=2) | {"cascade_exit_all": True})
        self.assertTrue(self.lb.lb_hook_sync(excl=True))
        # хук blanket стоит; удаления его быть не должно
        self.assertFalse(any(
            "-D PREROUTING -i awg0 -j awg_lb" in b for b in self.rec.bash),
            "exit-all: синк снёс blanket-хук")
