#!/usr/bin/env python3
"""
tests/test_warp_pool.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты пула регистраций WARP (chimera/modules/warp_pool.py).

Покрывает:
  1. Состояние: дефолты cfg, мерж с валидацией типов, сохранение ТОЛЬКО
     ключа "warp_pool" (чужие ключи state.json не затираются).
  2. Vault: vault_register (файлы account-NN.toml + мета, сбои
     по-аккаунтно), vault_list (починка рассинхрона меты), vault_remove
     (отказ по активному/слоту, успех).
  3. _build_conf_from_account: Table=off инжектится, Endpoint
     подменяется, ошибка wgcf → ("", причина).
  4. slot_activate: бэкап создаётся (и ротация бэкапов), syncconf-ветка
     (iface существует) + синхронизация адресов после syncconf (v6
     аккаунта уникален — syncconf его не переносит, баг-репорт
     26.12.2026), restart-ветка, handshake-таймаут → откат бэкапа,
     активный аккаунт попадает в state.
  5. rotate_active: cooldown-запрет → no-op; перебор аккаунтов при
     отвергнутом IP (второй принят); record_rotation/bump_generation по
     кандидату; пустой vault без auto_register.
  6. health_check_once: все классы (disabled / endpoint_dead сервис /
     endpoint_dead trace / rejected→rotated / rejected_cooldown /
     ok / exit_changed / stale через generation-гонку), verify-after
     повтор, GL/Gemini моки, remember_rejection при REFUSED,
     health_ok при SERVING, TG-переходы с cooldown.
  7. Параллельный режим: геометрия слотов (свободные таблицы/марки/
     приоритеты), parallel_apply (порядок ip link/wg setconf/address/
     route/rule, идемпотентность rule add, пропуск слота без
     оригинального маршрута), parallel_teardown, parallel_health_once
     (статусы up/down/rejected).
  8. Группы + Xray: авточто (SERVING→google_ai, GL→youtube, ручной
     тег), xray_outbound_entries (freedom + sockopt.mark), 
     routing_rule_entries (google_ai из курируемых списков — мок
     кэша get_list_domains, НЕ зависящий от флага SELECTIVE — пр. 3.3
     баг-репорта 27.12.2026; youtube из модуля; нормализация custom;
     нормализация google_ai в domain: — пр. 4.1), _is_catchall_rule +
     вставка ПЕРЕД catch-all — пр. 3.1 (правила были недостижимы за
     «network tcp,udp → direct»), apply_to_xray (вставка/замена тегов,
     дефолтный outbound не тронут, откат при провале валидации,
     повтор без изменений не дёргает рестарт; «quic» в destOverride
     VLESS при доменных правилах — пр. 2 баг-репорта 26.12.2026),
     notify_endpoint_changed (сброс протухшего last_health + backoff
     старой ноды при ручной смене Endpoint — пр. 4).
 8b. Sequential + ip_version=6 (пр. 1): egress wg-warp через freedom
     sendThrough=<warp_v6> + UseIPv6 (без SO_MARK — Xray от пользователя
     xray), policy-routing v6 (таблица 309: rule add/del при ротации,
     teardown без групп, идемпотентность; ТОКЕН-матч адреса в rule show
     — пр. 4.2, адрес-префикс не матчится подстрокой; формат /128
     тоже распознаётся), авто-переприменение Xray после ротации +
     policy-sync и БЕЗ групп / при xray_apply=False — пр. 4.3,
     trace_exit_ip -6, resolve_group_tags sequential.
  9. Cron: файл ставится/снимается, интервал, кламп, @reboot-строка
     восстановления policy 309 после ребута (пр. 4.5).
 10. CLI: --health (sequential/parallel/выключен), --register N.
 11. TUI: smoke-рендер + выход по '0'; пункт «8 Группы» в
     sequential+IPv6 (пр. 3.2), рендер групп без «выкл выкл» (пр. 4.4).

ВСЁ через моки: wp._run (единая обёртка subprocess), атрибуты
chimera.modules.warp, ai_probe / warp_exit_memory / warp_curated_lists,
STATE_FILE → tmp. Фикстурные ключи/томлы — синтетика, не прод.
"""
from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
import contextlib
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import warp_pool as wp
from chimera.modules import warp as warp_mod
from chimera.modules import ai_probe
from chimera.modules import warp_exit_memory as em_mod
from chimera.modules import warp_curated_lists as wcl
from chimera.modules import youtube_warp_route


# ── Фикстуры ──────────────────────────────────────────────────────────────
ACCOUNT_TOML = """# фикстура Chimera (синтетика для тестов, не прод-ключи)
device_id = 'fixture-device-id'
access_token = 'fixture-access-token'
license_key = ''
private_key = 'FIXTUREPRIVATEKEYwarpooltesttesttesttesttes='
"""

WG_PROFILE_CONF = """[Interface]
PrivateKey = FIXTUREPRIVATEKEYwarpooltesttesttesttesttes=
Address = 172.16.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = FIXTUREPUBLICKEYwarpooltesttesttesttesttes=
AllowedIPs = 0.0.0.0/0
Endpoint = engage.cloudflareclient.com:2408
"""

#: Профиль wgcf с IPv6 (как у реальных аккаунтов: v4 общий, v6 уникален)
WG_PROFILE_CONF_V6 = """[Interface]
PrivateKey = FIXTUREPRIVATEKEYwarpooltesttesttesttesttes=
Address = 172.16.0.2/32, 2606:4700:110:8a38:aaaa:bbbb:cccc:dddd/128
DNS = 1.1.1.1

[Peer]
PublicKey = FIXTUREPUBLICKEYwarpooltesttesttesttesttes=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = engage.cloudflareclient.com:2408
"""

#: Текущие адреса wg-warp ДО ротации (v6 предыдущего аккаунта — выжженный)
CUR_ADDR_STALE_V6 = (
    "5: wg-warp    inet 172.16.0.2/32 scope global wg-warp\\       "
    "valid_lft forever preferred_lft forever\n"
    "5: wg-warp    inet6 2606:4700:110:8135:1111:2222:3333:4444/128 "
    "scope global wg-warp\\       valid_lft forever preferred_lft forever\n"
)

WG_CONF_INITIAL = """[Interface]
PrivateKey = OLDOLDOLDOLDOLDOLDOLDOLDOLDOLDOLDOLDOLDOLD=
Address = 172.16.0.9/32

[Peer]
PublicKey = FIXTUREPUBLICKEYwarpooltesttesttesttesttes=
AllowedIPs = 0.0.0.0/0
Endpoint = 162.159.192.7:2408
"""

XRAY_CONFIG_FIXTURE = {
    "log": {"loglevel": "warning"},
    "outbounds": [
        {"tag": "direct", "protocol": "freedom", "settings": {}},
        {"tag": "warp-slot-wg-warp2", "protocol": "freedom",
         "settings": {}, "sockopt": {"mark": 99999}},
        {"tag": "chain-exit-1", "protocol": "vless", "settings": {}},
    ],
    "routing": {
        "rules": [
            {"type": "field", "domain": ["geosite:category-ads-all"],
             "outboundTag": "block"},
            {"type": "field", "domain": ["domain:stale.example"],
             "outboundTag": "warp-slot-wg-warp9"},
        ]
    },
}


def _cp(cmd, rc, stdout="", stderr=""):
    return subprocess.CompletedProcess(list(cmd), rc, stdout=stdout, stderr=stderr)


def _wrap(value):
    """Не-вызываемое значение → константная функция (для патчей атрибутов,
    которые прод-код ВЫЗЫВАЕТ: is_rejected/rotation_allowed/...)."""
    if callable(value):
        return value
    return lambda *a, **k: value


class _FakeTime:
    """time.time/sleep без реального ожидания: sleep двигает время."""

    def __init__(self, start=1_700_000_000.0):
        self.now = start
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, s):
        self.sleeps.append(s)
        self.now += s

    def strftime(self, fmt, tup=None):
        return "fixture-time"

    def localtime(self, ts=None):
        return (2026, 12, 14, 12, 0, 0, 0, 0, 0)


class _GenRun:
    """Fake wp._run для _build_conf_from_account/slot_activate:
    `wgcf generate` пишет профиль в cwd."""

    def __init__(self, profile=WG_PROFILE_CONF, gen_rc=0, gen_err=""):
        self.cmds = []
        self.profile = profile
        self.gen_rc = gen_rc
        self.gen_err = gen_err

    def __call__(self, cmd, capture=False, check=False, quiet=False,
                 cwd=None, env=None):
        self.cmds.append(list(cmd))
        if len(cmd) >= 2 and cmd[1] == "generate":
            if self.gen_rc == 0:
                (Path(cwd) / "wgcf-profile.conf").write_text(self.profile)
            return _cp(cmd, self.gen_rc, stderr=self.gen_err)
        return _cp(cmd, 0)


class _AddrRun(_GenRun):
    """Fake wp._run для slot_activate/_syncconf_addresses: `ip -o addr
    show` отдаёт текущие адреса интерфейса (аккаунт ДО ротации)."""

    def __init__(self, profile=WG_PROFILE_CONF_V6, cur_addrs="",
                 addr_rc=0):
        super().__init__(profile=profile)
        self.cur_addrs = cur_addrs
        self.addr_rc = addr_rc

    def __call__(self, cmd, capture=False, check=False, quiet=False,
                 cwd=None, env=None):
        if cmd[:4] == ["ip", "-o", "addr", "show"]:
            return _cp(cmd, self.addr_rc, stdout=self.cur_addrs)
        return super().__call__(cmd, capture, check, quiet, cwd, env)


class _NetRun:
    """Fake wp._run для parallel_*: ip rule list настраивается, всё
    записывается в self.cmds."""

    def __init__(self, rules_stdout="", profile=WG_PROFILE_CONF):
        self.cmds = []
        self.rules_stdout = rules_stdout
        self.profile = profile

    def __call__(self, cmd, capture=False, check=False, quiet=False,
                 cwd=None, env=None):
        self.cmds.append(list(cmd))
        if cmd[:3] == ["ip", "rule", "list"]:
            return _cp(cmd, 0, stdout=self.rules_stdout)
        if len(cmd) >= 2 and cmd[1] == "generate":
            (Path(cwd) / "wgcf-profile.conf").write_text(self.profile)
            return _cp(cmd, 0)
        return _cp(cmd, 0)

    def joined(self):
        return [" ".join(c) for c in self.cmds]


def _install_fake_core(state_path: Path):
    """Минимальный фейк chimera._core (канон test_warp): только то, что
    реально использует warp_pool — STATE_FILE и log_to_file."""
    core = types.ModuleType("chimera._core")
    core.STATE_FILE = state_path
    core.log_to_file = lambda *a, **k: None
    sys.modules["chimera._core"] = core
    return core


class _PoolCase(unittest.TestCase):
    """База: fake _core + tmp-пути модуля + тихие info/success/warn."""

    def setUp(self):
        self._tmpdir = tempfile.mkdtemp(prefix="warp-pool-test-")
        self.tmp = Path(self._tmpdir)
        self.core = _install_fake_core(self.tmp / "state.json")
        self.pool_dir = self.tmp / "warp-pool"
        self.accounts_dir = self.pool_dir / "accounts"
        self.accounts_dir.mkdir(parents=True)
        self.cron_file = self.tmp / "warp-pool-cron"
        self.xray_cfg = self.tmp / "config.json"
        self.xray_alt = self.tmp / "alt-config.json"
        self.tg_cfg = self.tmp / "telegram.json"
        self.tmp_account = self.tmp / "reg-wgcf-account.toml"
        self.fake_bin = self.tmp / "wgcf"
        self.fake_bin.write_text("#!/bin/sh\n# fixture wgcf\n")

        self._patches = [
            patch.object(wp, "POOL_DIR", self.pool_dir),
            patch.object(wp, "ACCOUNTS_DIR", self.accounts_dir),
            patch.object(wp, "CRON_FILE", self.cron_file),
            patch.object(wp, "XRAY_CONFIG", self.xray_cfg),
            patch.object(wp, "XRAY_ALT_CONFIG", self.xray_alt),
            patch.object(wp, "TG_CONFIG", self.tg_cfg),
            patch.object(wp, "_WGCF_TMP_ACCOUNT", self.tmp_account),
            patch.object(wp, "XRAY_BIN", str(self.tmp / "xray-absent")),
            patch.object(wp, "_ensure_wgcf_bin",
                         return_value=self.fake_bin),
            patch.object(wp, "info"), patch.object(wp, "success"),
            patch.object(wp, "warn"),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(lambda: shutil.rmtree(self._tmpdir, ignore_errors=True))

    # ── helpers ────────────────────────────────────────────────────────
    def write_state(self, pool: dict, extra: dict = None):
        state = {"xray_users": ["user-fixture"], "warp_mode": "selective"}
        if extra:
            state.update(extra)
        state["warp_pool"] = pool
        self.core.STATE_FILE.write_text(json.dumps(state))

    def read_state(self) -> dict:
        return json.loads(self.core.STATE_FILE.read_text())

    def make_account(self, name: str) -> str:
        (self.accounts_dir / name).write_text(ACCOUNT_TOML)
        return name

    def base_pool(self, **over) -> dict:
        pool = wp._pool_defaults()
        pool["enabled"] = True
        pool["cfg"]["enabled"] = True
        pool.update(over)
        return pool

    def em_defaults(self, **over):
        """Патчи warp_exit_memory с счётчиками вызовов."""
        counters = {"rotations": 0, "generations": 0, "health_ok": 0}
        values = {
            "rotation_allowed": (True, ""),
            "is_rejected": None,
            "bump_generation": 1,
            "generation": 1,
            "record_rotation": None,
            "health_ok": None,
            "remember_rejection": None,
            "reset_if_policy_changed": False,
        }

        def _rec(subject):
            counters["rotations"] += 1

        def _bump(subject):
            counters["generations"] += 1
            return counters["generations"]

        def _ok(subject):
            counters["health_ok"] += 1

        values["record_rotation"] = _rec
        values["bump_generation"] = _bump
        values["health_ok"] = _ok
        values.update(over)
        patches = [patch.object(em_mod, k, _wrap(v))
                   for k, v in values.items()]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return counters

    def ai_defaults(self, gemini_verdict="SERVING", region="RU"):
        p1 = patch.object(ai_probe, "probe_gemini",
                          return_value={"verdict": gemini_verdict,
                                        "reason": "", "detail": ""})
        p2 = patch.object(ai_probe, "probe_google_region",
                          return_value={"region": region, "ambiguous": False})
        p1.start(); p2.start()
        self.addCleanup(p1.stop); self.addCleanup(p2.stop)

    def warp_defaults(self, **over):
        """Стандартные патчи warp-атрибутов для health/activate."""
        values = {
            "WG_INTERFACE": "wg-warp",
            "WG_SERVICE": "wg-quick@wg-warp",
            "WG_CONFIG": self.tmp / "wg-warp.conf",
            "_warp_is_installed": True,
            "_warp_service_active": True,
            "_tunnel_handshake_fresh": True,
            "_wg_iface_exists": False,
            "_wg_runtime_endpoint": None,
            "_wg_latest_handshake": 0,
        }
        values.update(over)
        patches = [patch.object(warp_mod, k, _wrap(v) if k.startswith("_") else v)
                   for k, v in values.items()]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        if not (self.tmp / "wg-warp.conf").exists():
            (self.tmp / "wg-warp.conf").write_text(WG_CONF_INITIAL)
        return values


# ═════════════════════════════════════════════════════════════════════════
# 1. Состояние
# ═════════════════════════════════════════════════════════════════════════
class TestState(_PoolCase):
    def test_default_cfg_keys(self):
        for key in ("enabled", "mode", "max_slots", "health_interval_min",
                    "auto_rotate", "auto_register", "gemini_check",
                    "region_check", "target_region", "notify", "xray_apply",
                    "services", "custom_domains"):
            self.assertIn(key, wp.DEFAULT_CFG)
        self.assertEqual(wp.DEFAULT_CFG["mode"], "sequential")
        self.assertEqual(wp.DEFAULT_CFG["max_slots"], 4)
        self.assertEqual(wp.DEFAULT_CFG["target_region"], "RU")
        self.assertEqual(wp.DEFAULT_CFG["services"], ["gemini"])

    def test_pool_state_defaults_when_empty(self):
        pool = wp.pool_state()
        self.assertFalse(pool["enabled"])
        self.assertEqual(pool["mode"], "sequential")
        self.assertEqual(pool["groups"],
                         {"google_ai": "auto", "youtube": "auto",
                          "custom": None})
        self.assertEqual(pool["cfg"]["max_slots"], 4)

    def test_cfg_merge_valid_and_invalid(self):
        pool = self.base_pool()
        pool["cfg"] = {"max_slots": 7, "auto_rotate": False,
                       "target_region": "DE", "services": ["gemini", "yt"],
                       "custom_domains": ["custom-test.example"],
                       # мусор по типам — игнорируется:
                       "health_interval_min": "много", "notify": "да"}
        self.write_state(pool)
        eff = wp.pool_state()
        self.assertEqual(eff["cfg"]["max_slots"], 7)
        self.assertFalse(eff["cfg"]["auto_rotate"])
        self.assertEqual(eff["cfg"]["target_region"], "DE")
        self.assertEqual(eff["cfg"]["services"], ["gemini", "yt"])
        self.assertEqual(eff["cfg"]["health_interval_min"], 10)  # дефолт
        self.assertTrue(eff["cfg"]["notify"])                    # дефолт

    def test_save_updates_only_warp_pool_key(self):
        pool = self.base_pool()
        pool["cfg"]["max_slots"] = 9
        self.write_state(pool, extra={"xray_users": ["alice", "bob"],
                                      "some_core_key": 42})
        pool2 = wp.pool_state()
        pool2["cfg"]["max_slots"] = 3
        self.assertTrue(wp._pool_state_save(pool2))
        state = self.read_state()
        # чужие ключи не тронуты
        self.assertEqual(state["xray_users"], ["alice", "bob"])
        self.assertEqual(state["some_core_key"], 42)
        self.assertEqual(state["warp_mode"], "selective")
        # наш ключ обновлён
        self.assertEqual(state["warp_pool"]["cfg"]["max_slots"], 3)

    def test_top_level_enabled_mode_authoritative(self):
        pool = self.base_pool(mode="parallel")
        pool["enabled"] = False
        pool["cfg"]["enabled"] = True     # рассинхрон в cfg — top-level главнее
        pool["cfg"]["mode"] = "sequential"
        self.write_state(pool)
        eff = wp.pool_state()
        self.assertFalse(eff["enabled"])
        self.assertEqual(eff["mode"], "parallel")
        # после сохранения cfg зеркалит top-level
        wp._pool_state_save(eff)
        saved = self.read_state()["warp_pool"]
        self.assertFalse(saved["cfg"]["enabled"])
        self.assertEqual(saved["cfg"]["mode"], "parallel")


# ═════════════════════════════════════════════════════════════════════════
# 2. Vault
# ═════════════════════════════════════════════════════════════════════════
class TestVault(_PoolCase):
    def _register_mock(self, results):
        """_wgcf_register: [(ok, err)...]; успех пишет фикстурный томл."""
        calls = []

        def _fake(bin_path):
            calls.append(bin_path)
            ok, err = results.pop(0) if results else (True, "")
            if ok:
                wp._WGCF_TMP_ACCOUNT.write_text(ACCOUNT_TOML)
            return ok, err

        p = patch.object(warp_mod, "_wgcf_register", side_effect=_fake)
        p.start()
        self.addCleanup(p.stop)
        return calls

    def test_register_creates_files_and_meta(self):
        self._register_mock([(True, ""), (True, "")])
        self.write_state(self.base_pool())
        created = wp.vault_register(2)
        self.assertEqual([p.name for p in created],
                         ["account-01.toml", "account-02.toml"])
        for name in ("account-01.toml", "account-02.toml"):
            self.assertTrue((self.accounts_dir / name).exists())
            self.assertIn("FIXTURE", (self.accounts_dir / name).read_text())
        meta = self.read_state()["warp_pool"]["accounts"]
        self.assertEqual([m["file"] for m in meta],
                         ["account-01.toml", "account-02.toml"])
        self.assertTrue(all(m["created_at"] > 0 for m in meta))

    def test_register_partial_failure_does_not_kill_batch(self):
        self._register_mock([(False, "429 Too Many Requests"), (True, "")])
        self.write_state(self.base_pool())
        created = wp.vault_register(2)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0].name, "account-01.toml")
        # 429-провал не занял номер: успешный аккаунт — 01
        self.assertEqual(len(self.read_state()["warp_pool"]["accounts"]), 1)

    def test_register_no_bin(self):
        with patch.object(wp, "_ensure_wgcf_bin", return_value=None):
            self.assertEqual(wp.vault_register(3), [])

    def test_register_next_free_number_skips_gaps(self):
        self.make_account("account-01.toml")
        self.make_account("account-03.toml")
        self._register_mock([(True, "")])
        pool = self.base_pool()
        pool["accounts"] = [{"file": "account-01.toml", "created_at": 1,
                             "note": ""},
                            {"file": "account-03.toml", "created_at": 1,
                             "note": ""}]
        self.write_state(pool)
        created = wp.vault_register(1)
        self.assertEqual(created[0].name, "account-02.toml")

    def test_vault_list_repairs_missing_meta(self):
        self.make_account("account-01.toml")
        self.make_account("account-05.toml")   # файл есть, меты нет
        self.write_state(self.base_pool(accounts=[
            {"file": "account-01.toml", "created_at": 123.0, "note": "осн"},
            {"file": "account-99.toml", "created_at": 5.0, "note": ""},  # файла нет
        ]))
        items = wp.vault_list()
        self.assertEqual([i["file"] for i in items],
                         ["account-01.toml", "account-05.toml"])
        by_name = {i["file"]: i for i in items}
        self.assertEqual(by_name["account-01.toml"]["note"], "осн")
        self.assertGreater(by_name["account-05.toml"]["created_at"], 0)
        self.assertGreater(by_name["account-05.toml"]["size"], 0)
        # state починен: мета account-05 добавлена, account-99 убрана
        meta = self.read_state()["warp_pool"]["accounts"]
        self.assertEqual([m["file"] for m in meta],
                         ["account-01.toml", "account-05.toml"])

    def test_vault_remove_refuses_active_sequential(self):
        self.make_account("account-01.toml")
        self.make_account("account-02.toml")
        pool = self.base_pool(active={"file": "account-01.toml",
                                      "since": 1.0})
        self.write_state(pool)
        self.assertFalse(wp.vault_remove(1))
        self.assertTrue((self.accounts_dir / "account-01.toml").exists())

    def test_vault_remove_refuses_slot_busy(self):
        self.make_account("account-02.toml")
        pool = self.base_pool(mode="parallel", parallel=[
            {"slot": 2, "file": "account-02.toml", "iface": "wg-warp2",
             "mark": 0x2602, "table": 4602, "status": "up",
             "exit_ip": None, "gl": None, "gemini": None, "last_check": 0}])
        self.write_state(pool)
        self.assertFalse(wp.vault_remove(1))
        self.assertTrue((self.accounts_dir / "account-02.toml").exists())

    def test_vault_remove_ok_and_updates_state(self):
        self.make_account("account-01.toml")
        self.make_account("account-02.toml")
        pool = self.base_pool(active={"file": "account-01.toml",
                                      "since": 1.0})
        pool["accounts"] = [
            {"file": "account-01.toml", "created_at": 1, "note": ""},
            {"file": "account-02.toml", "created_at": 1, "note": ""}]
        self.write_state(pool)
        self.assertTrue(wp.vault_remove(2))
        self.assertFalse((self.accounts_dir / "account-02.toml").exists())
        self.assertEqual(
            [m["file"] for m in self.read_state()["warp_pool"]["accounts"]],
            ["account-01.toml"])

    def test_vault_remove_bad_index(self):
        self.assertFalse(wp.vault_remove(0))
        self.assertFalse(wp.vault_remove(99))


# ═════════════════════════════════════════════════════════════════════════
# 3. Сборка конфига из аккаунта
# ═════════════════════════════════════════════════════════════════════════
class TestBuildConf(_PoolCase):
    def test_table_off_injected_and_dns_dropped(self):
        self.make_account("account-01.toml")
        runner = _GenRun()
        with patch.object(wp, "_run", runner):
            conf, detail = wp._build_conf_from_account(
                self.accounts_dir / "account-01.toml")
        self.assertIn("Table = off", conf)
        self.assertNotIn("DNS =", conf)
        self.assertIn("Endpoint = engage.cloudflareclient.com:2408", conf)
        self.assertIn("Table = off", detail)

    def test_persistent_keepalive_injected(self):
        """Ротация пересобирает конфиг с нуля — PersistentKeepalive (пр. 3
        баг-репорта 26.12.2026: stateful-фаерволы/NAT64 рвут mapping между
        сессиями) обязан доехать в КАЖДЫЙ конфиг аккаунта, а не только в
        свежую установку."""
        self.make_account("account-01.toml")
        runner = _GenRun()
        with patch.object(wp, "_run", runner):
            conf, _ = wp._build_conf_from_account(
                self.accounts_dir / "account-01.toml")
        # дефолт warp-стейта (в тестах он пуст) = 25
        self.assertIn("PersistentKeepalive = 25", conf)

    def test_endpoint_replaced(self):
        self.make_account("account-01.toml")
        runner = _GenRun()
        with patch.object(wp, "_run", runner):
            conf, detail = wp._build_conf_from_account(
                self.accounts_dir / "account-01.toml",
                endpoint="162.159.192.7:2408")
        self.assertIn("Endpoint = 162.159.192.7:2408", conf)
        self.assertNotIn("engage.cloudflareclient.com", conf)
        self.assertIn("162.159.192.7:2408", detail)

    def test_generate_error_returns_empty(self):
        self.make_account("account-01.toml")
        runner = _GenRun(gen_rc=3, gen_err="wgcf: ошибка фикстуры")
        with patch.object(wp, "_run", runner), \
             patch.object(wp, "_pickup_wgcf_profile", return_value=None):
            conf, detail = wp._build_conf_from_account(
                self.accounts_dir / "account-01.toml")
        self.assertEqual(conf, "")
        self.assertIn("wgcf: ошибка фикстуры", detail)

    def test_missing_account(self):
        conf, detail = wp._build_conf_from_account(
            self.accounts_dir / "account-99.toml")
        self.assertEqual(conf, "")
        self.assertIn("не найден", detail)

    def test_replace_endpoint_no_line(self):
        text, replaced = wp._replace_endpoint("[Peer]\nAllowedIPs = 0.0.0.0/0\n",
                                              "162.159.192.7:2408")
        self.assertFalse(replaced)
        self.assertNotIn("162.159.192.7", text)


# ═════════════════════════════════════════════════════════════════════════
# 4. slot_activate (sequential)
# ═════════════════════════════════════════════════════════════════════════
class TestSyncconfAddresses(_PoolCase):
    """_syncconf_addresses: wg syncconf не переносит Address-строки (это
    делает wg-quick при поднятии) — живая ротация обязана сама держать
    адреса интерфейса равными конфигу. Баг-репорт 26.12.2026: v6 аккаунта
    уникален, старый v6 после syncconf Cloudflare молча дропает."""

    def _run(self, conf_text, cur_addrs, addr_rc=0):
        conf = self.tmp / "wg-addr.conf"
        conf.write_text(conf_text)
        runner = _AddrRun(cur_addrs=cur_addrs, addr_rc=addr_rc)
        with patch.object(wp, "_run", runner):
            detail = wp._syncconf_addresses("wg-warp", conf)
        return detail, runner

    def test_rotates_stale_v6_keeps_common_v4(self):
        detail, runner = self._run(WG_PROFILE_CONF_V6, CUR_ADDR_STALE_V6)
        joined = [" ".join(c) for c in runner.cmds]
        # новый v6 добавлен, старый v6 снят
        self.assertIn(
            "ip addr replace 2606:4700:110:8a38:aaaa:bbbb:cccc:dddd/128 "
            "dev wg-warp", joined)
        self.assertIn(
            "ip addr del 2606:4700:110:8135:1111:2222:3333:4444/128 "
            "dev wg-warp", joined)
        # общий v4 уже на месте — не трогаем
        self.assertFalse(any("172.16.0.2" in j for j in joined), joined)
        self.assertIn("+2606:4700:110:8a38:aaaa:bbbb:cccc:dddd/128", detail)
        self.assertIn("-2606:4700:110:8135:1111:2222:3333:4444/128", detail)

    def test_no_address_lines_noop(self):
        detail, runner = self._run("[Interface]\nPrivateKey = X=\n", "")
        self.assertEqual(detail, "")
        self.assertEqual(
            [c for c in runner.cmds if c[:1] == ["ip"]], [])

    def test_missing_file_safe(self):
        runner = _AddrRun(cur_addrs=CUR_ADDR_STALE_V6)
        with patch.object(wp, "_run", runner):
            self.assertEqual(
                wp._syncconf_addresses("wg-warp", self.tmp / "absent.conf"),
                "")
        self.assertFalse(any(c[:1] == ["ip"] for c in runner.cmds))

    def test_addr_show_failure_adds_without_deletes(self):
        # ip -o addr недоступен (rc≠0) → только добавление: снять чужой
        # адрес вслепую небезопасно
        detail, runner = self._run(WG_PROFILE_CONF_V6, "", addr_rc=1)
        joined = [" ".join(c) for c in runner.cmds]
        self.assertTrue(any("ip addr replace" in j for j in joined), joined)
        self.assertFalse(any("ip addr del" in j for j in joined), joined)


class TestSlotActivate(_PoolCase):
    def _run_activate(self, iface_exists, handshake_val, endpoint="162.159.192.7:2408"):
        ft = _FakeTime()
        self.make_account("account-01.toml")
        self.write_state(self.base_pool())
        runner = _GenRun()
        wg_conf = self.tmp / "wg-warp.conf"
        wg_conf.write_text(WG_CONF_INITIAL)
        self.warp_defaults(
            _wg_iface_exists=lambda iface=None: iface_exists,
            _wg_runtime_endpoint=lambda iface=None: endpoint,
            _wg_latest_handshake=lambda iface=None: handshake_val(ft),
        )
        with patch.object(wp, "_run", runner), \
             patch.object(wp, "time", ft):
            res = wp.slot_activate("account-01.toml")
        return res, runner, wg_conf, ft

    def test_syncconf_branch_success(self):
        res, runner, wg_conf, ft = self._run_activate(
            iface_exists=True, handshake_val=lambda ft: int(ft.now) + 5)
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["handshake"])
        # живая смена ключей, без рестарта сервиса
        joined = [" ".join(c) for c in runner.cmds]
        self.assertTrue(any("wg syncconf wg-warp" in j for j in joined), joined)
        self.assertFalse(any("systemctl" in j for j in joined), joined)
        # бэкап создан, конфиг заменён, endpoint сохранён, Table=off
        backups = list(self.tmp.glob("wg-warp.conf.pool-bak-*"))
        self.assertEqual(len(backups), 1)
        text = wg_conf.read_text()
        self.assertIn("Table = off", text)
        self.assertIn("Endpoint = 162.159.192.7:2408", text)   # runtime-endpoint
        self.assertNotIn("OLDOLDOLD", text)
        self.assertEqual(backups[0].read_text(), WG_CONF_INITIAL)
        # state["active"] обновлён
        active = self.read_state()["warp_pool"]["active"]
        self.assertEqual(active["file"], "account-01.toml")
        self.assertGreater(active["since"], 0)

    def test_syncconf_rotates_v6_address(self):
        # РЕГРЕССИЯ (баг-репорт 26.12.2026): wg syncconf не переносит
        # Address-строки — после живой ротации на wg-warp оставался v6
        # ПРЕДЫДУЩЕГО аккаунта, Cloudflare дропал новый v6-трафик.
        # Профиль аккаунта с v6 + текущие адреса интерфейса со старым v6
        # → активация обязана replace/поменять v6 на месте.
        ft = _FakeTime()
        self.make_account("account-01.toml")
        self.write_state(self.base_pool())
        wg_conf = self.tmp / "wg-warp.conf"
        wg_conf.write_text(WG_CONF_INITIAL)
        runner = _AddrRun(profile=WG_PROFILE_CONF_V6,
                         cur_addrs=CUR_ADDR_STALE_V6)
        self.warp_defaults(
            _wg_iface_exists=lambda iface=None: True,
            _wg_runtime_endpoint=lambda iface=None: "162.159.192.7:2408",
            _wg_latest_handshake=lambda iface=None: int(ft.now) + 5,
        )
        with patch.object(wp, "_run", runner), \
                patch.object(wp, "time", ft):
            res = wp.slot_activate("account-01.toml")
        self.assertTrue(res["ok"], res)
        joined = [" ".join(c) for c in runner.cmds]
        self.assertIn(
            "ip addr replace 2606:4700:110:8a38:aaaa:bbbb:cccc:dddd/128 "
            "dev wg-warp", joined)
        self.assertIn(
            "ip addr del 2606:4700:110:8135:1111:2222:3333:4444/128 "
            "dev wg-warp", joined)
        self.assertIn("+2606:4700:110:8a38:aaaa:bbbb:cccc:dddd/128",
                      res["detail"])

    def test_restart_branch_when_iface_missing(self):
        res, runner, wg_conf, ft = self._run_activate(
            iface_exists=False, handshake_val=lambda ft: int(ft.now) + 5)
        self.assertTrue(res["ok"], res)
        joined = [" ".join(c) for c in runner.cmds]
        self.assertTrue(
            any("systemctl restart wg-quick@wg-warp" in j for j in joined),
            joined)
        self.assertFalse(any("syncconf" in j for j in joined), joined)
        self.assertEqual(len(list(self.tmp.glob("wg-warp.conf.pool-bak-*"))), 1)

    def test_handshake_timeout_rolls_back(self):
        res, runner, wg_conf, ft = self._run_activate(
            iface_exists=True, handshake_val=lambda ft: 0)
        self.assertFalse(res["ok"])
        self.assertFalse(res["handshake"])
        self.assertIn("handshake", res["detail"])
        # опрос был циклическим (несколько sleep по 3 с в окне ~25 с)
        self.assertGreaterEqual(len(ft.sleeps), 5)
        # бэкап восстановлен в живой конфиг
        self.assertEqual(wg_conf.read_text(), WG_CONF_INITIAL)
        self.assertEqual(len(list(self.tmp.glob("wg-warp.conf.pool-bak-*"))), 1)

    def test_backup_rotation_keeps_last_five(self):
        # 6 старых бэкапов — после активации остаётся 5 (новейшие)
        for i in range(6):
            (self.tmp / f"wg-warp.conf.pool-bak-{1000 + i}").write_text("old")
        res, runner, wg_conf, ft = self._run_activate(
            iface_exists=True, handshake_val=lambda ft: int(ft.now) + 5)
        self.assertTrue(res["ok"], res)
        remaining = sorted(
            p.name for p in self.tmp.glob("wg-warp.conf.pool-bak-*"))
        self.assertEqual(len(remaining), wp.BACKUP_KEEP)
        self.assertIn("wg-warp.conf.pool-bak-1005", remaining)  # новейшие живы
        self.assertNotIn("wg-warp.conf.pool-bak-1000", remaining)

    def test_stale_handshake_not_accepted(self):
        # handshake есть, но ДО активации (общий pubkey пира WARP!) —
        # успехом не считается, ждём свежий
        res, runner, wg_conf, ft = self._run_activate(
            iface_exists=True,
            handshake_val=lambda ft: int(ft.now) - 1000)
        self.assertFalse(res["ok"])
        self.assertIn("handshake", res["detail"])

    def test_activation_failure_bad_conf_no_backup_touch(self):
        self.make_account("account-01.toml")
        self.write_state(self.base_pool())
        wg_conf = self.tmp / "wg-warp.conf"
        wg_conf.write_text(WG_CONF_INITIAL)
        self.warp_defaults()
        runner = _GenRun(gen_rc=4, gen_err="wgcf: аккаунт протух")
        with patch.object(wp, "_run", runner), \
             patch.object(wp, "time", _FakeTime()), \
             patch.object(wp, "_pickup_wgcf_profile", return_value=None):
            res = wp.slot_activate("account-01.toml")
        self.assertFalse(res["ok"])
        self.assertIn("протух", res["detail"])
        # конфиг не тронут (сбой ДО записи)
        self.assertEqual(wg_conf.read_text(), WG_CONF_INITIAL)


class TestNotifyEndpointChanged(_PoolCase):
    """notify_endpoint_changed (ручная смена Endpoint, WARP → 6; баг-репорт
    26.12.2026, пр. 4): прошлый last_health описывал СТАРУЮ ноду — отчёт
    сбрасывается (книга TG-cooldown сохраняется), backoff/окно ротаций
    старой ноды обнуляются (reset_backoff), generation аннулируется."""

    def test_resets_stale_health_and_backoff(self):
        self.write_state(self.base_pool())
        pool = wp.pool_state()
        pool["last_health"] = {"class": "ok", "exit_ip": "1.2.3.4",
                               "gemini": "SERVING", "detail": "старая нода",
                               "last_notify_class": "ok",
                               "last_notify_ts": 123.0}
        wp._pool_state_save(pool)
        counters = self.em_defaults(reset_backoff=True)

        wp.notify_endpoint_changed("162.159.192.7:2408")

        st = wp.pool_state()
        lh = st["last_health"]
        # протухший отчёт заменён меткой смены endpoint
        self.assertNotIn("gemini", lh)
        self.assertNotIn("exit_ip", lh)
        self.assertEqual(lh["endpoint_changed"]["endpoint"],
                         "162.159.192.7:2408")
        # книга TG-уведомлений пережила сброс (cooldown не обнуляем)
        self.assertEqual(lh.get("last_notify_class"), "ok")
        self.assertEqual(lh.get("last_notify_ts"), 123.0)
        # backoff сброшен + generation аннулирован
        self.assertGreaterEqual(counters["generations"], 1)

    def test_absent_backoff_ok(self):
        """reset_backoff бросил (нет хранилища) — смена endpoint важнее:
        last_health всё равно сброшен, исключение наружу не вышло."""
        self.write_state(self.base_pool())
        pool = wp.pool_state()
        pool["last_health"] = {"class": "ok", "detail": "старая нода"}
        wp._pool_state_save(pool)

        def _boom(subject):
            raise RuntimeError("нет хранилища")

        with patch.object(em_mod, "reset_backoff", _boom), \
                patch.object(wp, "warn"):
            wp.notify_endpoint_changed("1.2.3.4:2408")
        self.assertIn("endpoint_changed", wp.pool_state()["last_health"])


# ═════════════════════════════════════════════════════════════════════════
# 5. rotate_active
# ═════════════════════════════════════════════════════════════════════════
class TestRotateActive(_PoolCase):
    def test_cooldown_denial_is_noop(self):
        counters = self.em_defaults(rotation_allowed=(False, "backoff 600 c"))
        self.write_state(self.base_pool())
        with patch.object(wp, "slot_activate") as m_act:
            res = wp.rotate_active("health: test")
        self.assertFalse(res["rotated"])
        self.assertIn("backoff 600 c", res["detail"])
        m_act.assert_not_called()
        # record_rotation не вызывается без разрешения
        self.assertEqual(counters["rotations"], 0)

    def test_skips_rejected_exit_and_takes_second(self):
        self.make_account("account-01.toml")
        self.make_account("account-02.toml")
        self.make_account("account-03.toml")
        pool = self.base_pool(active={"file": "account-01.toml",
                                      "since": 1.0})
        self.write_state(pool)

        rejected_ips = {"192.0.2.10"}    # TEST-NET: выход account-02 отвергнут

        def _is_rejected(service, exit_ip):
            return {"exit_ip": exit_ip, "service": service} \
                if exit_ip in rejected_ips else None

        counters = self.em_defaults(is_rejected=_is_rejected)
        activated = []

        def _fake_activate(account_file, iface=None):
            activated.append(account_file)
            return {"ok": True, "detail": "", "handshake": True}

        # порядок выхода: account-02 (отвергнут) → account-03 (принят)
        trace_ips = iter(["192.0.2.10", "192.0.2.11"])
        with patch.object(wp, "slot_activate", side_effect=_fake_activate), \
             patch.object(wp, "trace_exit_ip",
                          side_effect=lambda iface=None, ip_version="4":
                          next(trace_ips)), \
             patch.object(wp, "_tg_notify") as m_tg:
            res = wp.rotate_active("health: gemini=REFUSED")
        self.assertTrue(res["rotated"], res)
        self.assertEqual(activated, ["account-02.toml", "account-03.toml"])
        self.assertIn("account-03.toml", res["detail"])
        # record_rotation + bump_generation по КАЖДОМУ кандидату
        self.assertEqual(counters["rotations"], 2)
        self.assertEqual(counters["generations"], 2)
        # TG при успехе (cfg.notify=True)
        m_tg.assert_called_once()

    def test_all_rejected_no_auto_register(self):
        self.make_account("account-01.toml")
        pool = self.base_pool(active={"file": "account-01.toml",
                                      "since": 1.0})
        pool["cfg"]["auto_register"] = False
        self.write_state(pool)
        self.em_defaults(is_rejected={"whatever": True} and
                         (lambda s, ip: {"exit_ip": ip}))
        with patch.object(wp, "slot_activate",
                          return_value={"ok": True, "detail": "",
                                        "handshake": True}), \
             patch.object(wp, "trace_exit_ip",
                          return_value="192.0.2.10"), \
             patch.object(wp, "auto_register_if_needed") as m_reg:
            res = wp.rotate_active("test")
        self.assertFalse(res["rotated"])
        self.assertIn("не дал неотвергнутый выход", res["detail"])
        m_reg.assert_not_called()

    def test_empty_vault_without_registration(self):
        pool = self.base_pool()
        pool["cfg"]["auto_register"] = False
        self.write_state(pool)
        self.em_defaults()
        res = wp.rotate_active("test")
        self.assertFalse(res["rotated"])
        self.assertIn("vault пуст", res["detail"])

    def test_force_ignores_cooldown(self):
        self.make_account("account-02.toml")
        pool = self.base_pool(active={"file": "account-01.toml",
                                      "since": 1.0})
        pool["accounts"] = [
            {"file": "account-01.toml", "created_at": 1, "note": ""},
            {"file": "account-02.toml", "created_at": 1, "note": ""}]
        self.write_state(pool)
        self.em_defaults(rotation_allowed=(False, "лимит"))
        with patch.object(wp, "slot_activate",
                          return_value={"ok": True, "detail": "",
                                        "handshake": True}), \
             patch.object(wp, "trace_exit_ip", return_value="192.0.2.11"):
            res = wp.rotate_active("manual", force=True)
        self.assertTrue(res["rotated"])


# ═════════════════════════════════════════════════════════════════════════
# 6. health_check_once
# ═════════════════════════════════════════════════════════════════════════
class TestHealth(_PoolCase):
    def _run_health(self, pool=None, trace="192.0.2.10", **em_over):
        pool = pool or self.base_pool()
        self.write_state(pool)
        self.warp_defaults()
        counters = self.em_defaults(**em_over)
        self.ai_defaults()
        tr = trace if isinstance(trace, list) else [trace]
        it = iter(tr)

        def _trace(iface=None, ip_version="4"):
            try:
                return next(it)
            except StopIteration:
                return tr[-1]

        p_trace = patch.object(wp, "trace_exit_ip", side_effect=_trace)
        p_tg = patch.object(wp, "_tg_notify")
        p_trace.start(); p_tg.start()
        self.addCleanup(p_trace.stop); self.addCleanup(p_tg.stop)
        return counters

    def test_disabled(self):
        pool = self.base_pool()
        pool["enabled"] = False
        counters = self._run_health(pool=pool)
        report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "disabled")
        self.assertEqual(counters["generations"], 0)   # bump не вызывался
        self.assertEqual(
            self.read_state()["warp_pool"]["last_health"]["class"],
            "disabled")

    def test_warp_not_installed(self):
        pool = self.base_pool()
        self.write_state(pool)
        self.warp_defaults(_warp_is_installed=False)
        self.em_defaults()
        report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "disabled")

    def test_endpoint_dead_service_inactive(self):
        counters = self._run_health()
        with patch.object(warp_mod, "_warp_service_active", return_value=False):
            report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "endpoint_dead")
        self.assertEqual(counters["generations"], 1)   # gen зафиксирован ДО

    def test_endpoint_dead_stale_handshake(self):
        self._run_health()
        with patch.object(warp_mod, "_tunnel_handshake_fresh",
                          return_value=False):
            report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "endpoint_dead")

    def test_endpoint_dead_trace_none(self):
        self._run_health(trace=None)
        report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "endpoint_dead")
        self.assertIn("trace", report["detail"])

    def test_ok_full_chain(self):
        counters = self._run_health(trace="192.0.2.10")
        report = wp.health_check_once("manual")
        self.assertEqual(report["class"], "ok")
        self.assertEqual(report["exit_ip"], "192.0.2.10")
        self.assertEqual(report["gl"], "RU")
        self.assertEqual(report["gemini"], "SERVING")
        self.assertGreaterEqual(counters["health_ok"], 1)
        self.assertIn("выход 192.0.2.10", report["detail"])
        saved = self.read_state()["warp_pool"]["last_health"]
        self.assertEqual(saved["class"], "ok")

    def test_rejected_ip_rotates(self):
        self._run_health(
            is_rejected=lambda s, ip: {"exit_ip": ip, "service": s})
        rot = {"rotated": True, "detail": "ротация account-01 → account-02"}
        with patch.object(wp, "rotate_active",
                          return_value=rot) as m_rot, \
             patch.object(wp, "_tg_notify") as m_tg:
            report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "rotated")
        self.assertEqual(report["detail"], rot["detail"])
        m_rot.assert_called_once()
        # notify=False у health-ротации (переходное уведомление — своё)
        self.assertFalse(m_rot.call_args.kwargs.get("notify", True))
        # переходное TG-уведомление отправлено (prev класса не было)
        m_tg.assert_called_once()

    def test_rejected_cooldown_no_tg_spam(self):
        self._run_health(
            is_rejected=lambda s, ip: {"exit_ip": ip},
            rotation_allowed=(False, "лимит 12/ч исчерпан"))
        with patch.object(wp, "rotate_active") as m_rot, \
             patch.object(wp, "_tg_notify") as m_tg:
            report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "rejected_cooldown")
        self.assertIn("лимит 12/ч", report["detail"])
        m_rot.assert_not_called()
        m_tg.assert_not_called()      # rejected_cooldown не спамим

    def test_gemini_refused_remember_and_rotate(self):
        self._run_health()
        self.ai_defaults(gemini_verdict="REFUSED")
        remembered = []
        with patch.object(em_mod, "remember_rejection",
                          side_effect=lambda s, ip, r: remembered.append(
                              (s, ip, r))), \
             patch.object(wp, "rotate_active",
                          return_value={"rotated": True, "detail": "ротация"}):
            report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "rotated")
        self.assertEqual(remembered, [("gemini", "192.0.2.10", "REFUSED")])
        self.assertEqual(report["gemini"], "REFUSED")

    def test_exit_changed_after_retry(self):
        # попытка 1: 10 → после проб 11 (сменился); попытка 2: 11 стабильно
        counters = self._run_health(
            trace=["192.0.2.10", "192.0.2.11", "192.0.2.11", "192.0.2.11"])
        report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "exit_changed")
        self.assertEqual(report["exit_ip"], "192.0.2.11")
        # пробы прошли по новому IP — health_ok засчитан
        self.assertGreaterEqual(counters["health_ok"], 1)

    def test_stale_on_generation_race(self):
        # между пробами IP сменился И поколение тоже (чужая ротация)
        self._run_health(trace=["192.0.2.10", "192.0.2.11"],
                         bump_generation=5, generation=6)
        report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "stale")
        self.assertIn("поколение", report["detail"])

    def test_gl_saved_when_region_check(self):
        self._run_health()
        self.ai_defaults(region="DE")
        report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "ok")
        self.assertEqual(report["gl"], "DE")

    def test_gemini_check_off_still_ok(self):
        pool = self.base_pool()
        pool["cfg"]["gemini_check"] = False
        pool["cfg"]["region_check"] = False
        counters = self._run_health(pool=pool)
        report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "ok")
        self.assertIsNone(report["gemini"])
        self.assertIsNone(report["gl"])
        self.assertGreaterEqual(counters["health_ok"], 1)  # «если не вызывали»

    def test_notify_transition_only_on_change_with_cooldown(self):
        ft = _FakeTime()
        pool = self.base_pool()
        # предыдущее состояние — ok, уведомление только что
        pool["last_health"] = {"class": "ok", "last_notify_class": "ok",
                               "last_notify_ts": ft.now}
        self._run_health(pool=pool)
        with patch.object(wp, "time", ft), \
             patch.object(warp_mod, "_warp_service_active",
                          return_value=False), \
             patch.object(wp, "_tg_notify") as m_tg:
            wp.health_check_once("cron")     # ok → endpoint_dead: переход
            self.assertEqual(m_tg.call_count, 1)
            wp.health_check_once("cron")     # снова dead, тот же класс, <300 c
            self.assertEqual(m_tg.call_count, 1)
            ft.now += wp.NOTIFY_COOLDOWN_SEC + 1
            wp.health_check_once("cron")     # cooldown истёк — повтор допустим
            self.assertEqual(m_tg.call_count, 2)

    def test_seq_v6_policy_presync_before_first_trace(self):
        """Ребут-дэдлок (баг-репорт 27.12.2026): wg-warp.conf — Table=off,
        таблицу 309/pref 135 поднимает только apply_to_xray(); после
        рестарта ноды их нет и trace_exit_ip(«6») ловит ENETUNREACH →
        endpoint_dead навсегда, drift-heal на шаге 8 недостижим.
        health_check_once обязан восстановить policy ДО первой пробы."""
        pool = self.base_pool()
        pool["cfg"]["ip_version"] = "6"
        self._run_health(pool=pool)
        order = []

        def _sync(_v):
            order.append("sync")

        def _trace(**kw):
            order.append("trace")
            return "192.0.2.10"

        with patch.object(wp, "_seq_warp_v6", return_value=SEQ_V6), \
             patch.object(wp, "_seq_v6_policy_sync", side_effect=_sync), \
             patch.object(wp, "trace_exit_ip", side_effect=_trace):
            report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "ok", report)
        self.assertEqual(order[:2], ["sync", "trace"], order)

    def test_seq_v4_no_presync(self):
        """IPv4-режим policy-v6 не трогает (пре-синк только у ip_version=6)."""
        counters = self._run_health()          # base_pool: ip_version=4
        with patch.object(wp, "_seq_v6_policy_sync") as m_sync, \
             patch.object(wp, "_seq_warp_v6") as m_v6:
            report = wp.health_check_once("cron")
        self.assertEqual(report["class"], "ok")
        m_sync.assert_not_called()
        m_v6.assert_not_called()


# ═════════════════════════════════════════════════════════════════════════
# 7. Параллельный режим
# ═════════════════════════════════════════════════════════════════════════
class TestParallel(_PoolCase):
    def _slot_entry(self, slot=2, file="account-01.toml", status="down",
                    gemini=None, gl=None):
        return {"slot": slot, "file": file, "iface": wp.slot_iface(slot),
                "mark": wp.slot_mark(slot), "table": wp.slot_table(slot),
                "status": status, "exit_ip": None, "gl": gl,
                "gemini": gemini, "last_check": 0}

    def test_slot_geometry_free_ranges(self):
        # слот 2: iface wg-warp2, таблица 4602, марка 0x2602, приоритет 161
        self.assertEqual(wp.slot_iface(2), "wg-warp2")
        self.assertEqual(wp.slot_table(2), 4602)
        self.assertEqual(wp.slot_mark(2), 0x2602)
        self.assertEqual(wp.slot_prio(2), 161)
        # слот 5: 4605 / 0x2605 / 164
        self.assertEqual((wp.slot_iface(5), wp.slot_table(5),
                          wp.slot_mark(5), wp.slot_prio(5)),
                         ("wg-warp5", 4605, 0x2605, 164))
        # занятые в проекте значения НЕ пересекаются с нашим диапазоном
        for busy_table in (252, 300, 301, 303, 1000, 2000, 2007, 2402, 2403):
            self.assertNotEqual(busy_table, wp.slot_table(2))
            self.assertNotEqual(busy_table, wp.slot_table(9))
        for busy_mark in (300, 1000, 0x2000, 0x8200, 0x8402, 0x8403, 0x27fff):
            self.assertNotEqual(busy_mark, wp.slot_mark(2))
            self.assertNotEqual(busy_mark, wp.slot_mark(9))
        for busy_prio in (49, 50, 100, 140, 150, 151):
            for slot in range(2, 10):
                self.assertNotEqual(busy_prio, wp.slot_prio(slot))

    def test_apply_command_order_and_content(self):
        self.make_account("account-01.toml")
        pool = self.base_pool(mode="parallel",
                              parallel=[self._slot_entry()])
        self.write_state(pool)
        runner = _NetRun(rules_stdout="")
        self.warp_defaults(_wg_iface_exists=lambda iface=None: False,
                           _load_original_route=("203.0.113.1", "eth0"))
        with patch.object(wp, "_run", runner), \
             patch.object(wp, "time", _FakeTime()):
            res = wp.parallel_apply()
        self.assertEqual(len(res["applied"]), 1)
        joined = runner.joined()
        # защитный маршрут до endpoint слота (через оригинальный шлюз)
        self.assertIn("ip route replace engage.cloudflareclient.com/32 "
                      "via 203.0.113.1 dev eth0 metric 5", joined)
        # порядок: link add → wg setconf → link up → address → route → rule
        idx_add = joined.index("ip link add wg-warp2 type wireguard")
        idx_setconf = next(i for i, j in enumerate(joined)
                           if "wg setconf wg-warp2" in j)
        idx_up = joined.index("ip link set wg-warp2 up")
        idx_addr = joined.index("ip address add 172.16.0.2/32 dev wg-warp2")
        idx_route = joined.index(
            "ip route replace default dev wg-warp2 table 4602")
        idx_rule = joined.index(
            "ip -4 rule add fwmark 0x2602 lookup 4602 priority 161")
        self.assertTrue(idx_add < idx_setconf < idx_up < idx_addr
                        < idx_route < idx_rule, joined)
        # конфиг слота записан с Table=off
        conf = (self.tmp / "wg-warp2.conf").read_text()
        self.assertIn("Table = off", conf)
        # статус в state
        self.assertEqual(
            self.read_state()["warp_pool"]["parallel"][0]["status"], "up")

    def test_apply_idempotent_rule_not_duplicated(self):
        self.make_account("account-01.toml")
        pool = self.base_pool(mode="parallel",
                              parallel=[self._slot_entry()])
        self.write_state(pool)
        runner = _NetRun(rules_stdout="")
        self.warp_defaults(_wg_iface_exists=lambda iface=None: False,
                           _load_original_route=("203.0.113.1", "eth0"))
        ft = _FakeTime()
        with patch.object(wp, "_run", runner), patch.object(wp, "time", ft):
            wp.parallel_apply()
            # теперь `ip rule list` видит наше правило
            runner.rules_stdout = "161: from all fwmark 0x2602 lookup 4602\n"
            wp.parallel_apply()
        rule_adds = [j for j in runner.joined() if "rule add" in j]
        self.assertEqual(rule_adds, [
            "ip -4 rule add fwmark 0x2602 lookup 4602 priority 161"])

    def test_apply_skips_slot_without_original_route(self):
        self.make_account("account-01.toml")
        self.make_account("account-02.toml")
        pool = self.base_pool(mode="parallel", parallel=[
            self._slot_entry(slot=2, file="account-01.toml"),
            self._slot_entry(slot=3, file="account-02.toml")])
        self.write_state(pool)
        runner = _NetRun()
        self.warp_defaults(_wg_iface_exists=lambda iface=None: False,
                           _load_original_route=None)   # маршрута нет
        with patch.object(wp, "_run", runner), patch.object(wp, "time", _FakeTime()):
            res = wp.parallel_apply()
        # оба слота пропущены с warning, ничего не поднято и не упало
        self.assertEqual(len(res["skipped"]), 2)
        self.assertEqual(res["applied"], [])
        self.assertFalse(any("link add" in j for j in runner.joined()))

    def test_teardown_removes_rules_and_links(self):
        pool = self.base_pool(mode="parallel", parallel=[
            self._slot_entry(slot=2), self._slot_entry(slot=3)])
        self.write_state(pool)
        runner = _NetRun()
        with patch.object(wp, "_run", runner), patch.object(wp, "time", _FakeTime()):
            wp.parallel_teardown()
        joined = runner.joined()
        self.assertIn("ip rule del fwmark 0x2602 lookup 4602 priority 161",
                      joined)
        self.assertIn("ip rule del fwmark 0x2603 lookup 4603 priority 162",
                      joined)
        self.assertIn("ip link del wg-warp2", joined)
        self.assertIn("ip link del wg-warp3", joined)
        # защитные маршруты endpoint'ов НЕ трогаем (ими владеет warp.py)
        self.assertFalse(any("metric 5" in j for j in joined))
        for s in self.read_state()["warp_pool"]["parallel"]:
            self.assertEqual(s["status"], "down")

    def test_slot_add_limits_and_numbering(self):
        for i in (1, 2, 3):
            self.make_account(f"account-0{i}.toml")
        pool = self.base_pool(mode="parallel")
        pool["cfg"]["max_slots"] = 2
        self.write_state(pool)
        self.assertTrue(wp.parallel_slot_add("account-01.toml")["ok"])
        self.assertTrue(wp.parallel_slot_add("account-02.toml")["ok"])
        res = wp.parallel_slot_add("account-03.toml")
        self.assertFalse(res["ok"])          # лимит слотов
        # номера с 2, без дыр
        slots = [s["slot"] for s in
                 self.read_state()["warp_pool"]["parallel"]]
        self.assertEqual(slots, [2, 3])
        # дубль аккаунта в слоте — отказ
        self.assertFalse(wp.parallel_slot_add("account-01.toml")["ok"])

    def test_slot_remove_tears_down_and_applies_xray(self):
        self.make_account("account-01.toml")
        pool = self.base_pool(mode="parallel",
                              parallel=[self._slot_entry(status="up")])
        self.write_state(pool)
        with patch.object(wp, "parallel_teardown_slot") as m_td, \
             patch.object(wp, "apply_to_xray") as m_xray:
            res = wp.parallel_slot_remove(2)
        self.assertTrue(res["ok"])
        m_td.assert_called_once()
        m_xray.assert_called_once()
        self.assertEqual(self.read_state()["warp_pool"]["parallel"], [])

    def test_parallel_health_once_statuses(self):
        self.make_account("account-01.toml")
        self.make_account("account-02.toml")
        pool = self.base_pool(mode="parallel", parallel=[
            self._slot_entry(slot=2, file="account-01.toml"),
            self._slot_entry(slot=3, file="account-02.toml")])
        self.write_state(pool)
        self.em_defaults()
        # слот 2 жив и обслуживает, слот 3 мёртв (trace None)
        self.ai_defaults(gemini_verdict="SERVING", region="RU")
        ips = {"wg-warp2": "192.0.2.21", "wg-warp3": None}
        with patch.object(wp, "trace_exit_ip",
                          side_effect=lambda iface=None: ips.get(iface)), \
             patch.object(wp, "apply_to_xray",
                          return_value={"ok": True}) as m_xray:
            summary = wp.parallel_health_once()
        by_iface = {s["iface"]: s for s in summary["slots"]}
        self.assertEqual(by_iface["wg-warp2"]["status"], "up")
        self.assertEqual(by_iface["wg-warp2"]["gemini"], "SERVING")
        self.assertEqual(by_iface["wg-warp2"]["gl"], "RU")
        self.assertEqual(by_iface["wg-warp3"]["status"], "down")
        saved = {s["iface"]: s for s in
                 self.read_state()["warp_pool"]["parallel"]}
        self.assertEqual(saved["wg-warp2"]["status"], "up")
        self.assertEqual(saved["wg-warp2"]["exit_ip"], "192.0.2.21")
        self.assertGreater(saved["wg-warp2"]["last_check"], 0)
        m_xray.assert_called_once()          # drift-heal после проверки

    def test_parallel_health_rejected_by_gemini(self):
        self.make_account("account-01.toml")
        pool = self.base_pool(mode="parallel",
                              parallel=[self._slot_entry(slot=2)])
        self.write_state(pool)
        self.em_defaults()
        self.ai_defaults(gemini_verdict="CAPTCHA")
        remembered = []
        with patch.object(wp, "trace_exit_ip", return_value="192.0.2.22"), \
             patch.object(em_mod, "remember_rejection",
                          side_effect=lambda s, ip, r: remembered.append(
                              (s, ip, r))), \
             patch.object(wp, "apply_to_xray", return_value={"ok": True}):
            summary = wp.parallel_health_once()
        self.assertEqual(summary["slots"][0]["status"], "rejected")
        self.assertEqual(remembered, [("gemini", "192.0.2.22", "CAPTCHA")])


# ═════════════════════════════════════════════════════════════════════════
# 8. Группы + Xray
# ═════════════════════════════════════════════════════════════════════════
class TestGroupsXray(_PoolCase):
    def _pool_with_slots(self):
        pool = self.base_pool(mode="parallel")
        pool["parallel"] = [
            {"slot": 2, "file": "account-01.toml", "iface": "wg-warp2",
             "mark": 0x2602, "table": 4602, "status": "up",
             "exit_ip": "192.0.2.21", "gl": "RU", "gemini": "SERVING",
             "last_check": 1},
            {"slot": 3, "file": "account-02.toml", "iface": "wg-warp3",
             "mark": 0x2603, "table": 4603, "status": "rejected",
             "exit_ip": "192.0.2.22", "gl": "RU", "gemini": "SERVING",
             "last_check": 1},
            {"slot": 4, "file": "account-03.toml", "iface": "wg-warp4",
             "mark": 0x2604, "table": 4604, "status": "down",
             "exit_ip": None, "gl": None, "gemini": None, "last_check": 0},
        ]
        return pool

    def test_auto_assignment_google_ai_prefers_up(self):
        pool = self._pool_with_slots()
        resolved = wp.resolve_group_tags(pool)
        # оба SERVING, но wg-warp2 имеет статус up → он
        self.assertEqual(resolved["google_ai"], "warp-slot-wg-warp2")

    def test_auto_assignment_youtube_by_gl(self):
        pool = self._pool_with_slots()
        pool["parallel"][2]["gl"] = "RU"          # down-слот с нужным GL
        pool["parallel"][2]["status"] = "up"
        resolved = wp.resolve_group_tags(pool)
        self.assertEqual(resolved["youtube"], "warp-slot-wg-warp2")

    def test_auto_assignment_no_candidate(self):
        pool = self._pool_with_slots()
        for s in pool["parallel"]:
            s["gemini"] = None
            s["gl"] = "DE"
        resolved = wp.resolve_group_tags(pool)
        self.assertNotIn("google_ai", resolved)
        self.assertNotIn("youtube", resolved)

    def test_manual_tag_and_off(self):
        pool = self._pool_with_slots()
        pool["groups"] = {"google_ai": "warp-slot-wg-warp3",
                          "youtube": None, "custom": "warp-slot-wg-warp2"}
        resolved = wp.resolve_group_tags(pool)
        self.assertEqual(resolved["google_ai"], "warp-slot-wg-warp3")
        self.assertNotIn("youtube", resolved)
        self.assertEqual(resolved["custom"], "warp-slot-wg-warp2")

    def test_xray_outbound_entries_form(self):
        pool = self._pool_with_slots()
        entries = wp.xray_outbound_entries(pool)
        # только up-слоты
        self.assertEqual([e["tag"] for e in entries],
                         ["warp-slot-wg-warp2"])
        e = entries[0]
        self.assertEqual(e["protocol"], "freedom")
        self.assertEqual(e["settings"], {})
        self.assertEqual(e["sockopt"], {"mark": 0x2602})

    def test_routing_rules_google_ai_from_curated(self):
        pool = self._pool_with_slots()
        pool["groups"] = {"google_ai": "auto", "youtube": None,
                           "custom": None}
        with patch.object(wcl, "get_list_domains",
                          return_value=["domain:gemini.google.com",
                                        "domain:aistudio.google.com"]):
            rules = wp.routing_rule_entries(pool)
        g_rules = [r for r in rules
                   if r["outboundTag"] == "warp-slot-wg-warp2"]
        self.assertEqual(len(g_rules), 1)
        self.assertEqual(g_rules[0]["type"], "field")
        self.assertEqual(g_rules[0]["domain"],
                         ["domain:gemini.google.com",
                          "domain:aistudio.google.com"])

    def test_routing_rules_youtube_from_module(self):
        pool = self._pool_with_slots()
        pool["groups"]["google_ai"] = None       # оставляем только youtube
        rules = wp.routing_rule_entries(pool)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["domain"],
                         list(youtube_warp_route._YOUTUBE_DOMAINS))
        self.assertEqual(rules[0]["outboundTag"], "warp-slot-wg-warp2")

    def test_routing_rules_custom_normalization(self):
        pool = self._pool_with_slots()
        pool["groups"] = {"google_ai": None, "youtube": None,
                          "custom": "warp-slot-wg-warp2"}
        pool["cfg"]["custom_domains"] = ["custom-test.example",
                                         "domain:plain.example"]
        rules = wp.routing_rule_entries(pool)
        self.assertEqual(rules[0]["domain"],
                         ["domain:custom-test.example", "domain:plain.example"])

    def test_routing_rules_google_ai_decoupled_and_normalized(self):
        """Пр. 3.3 + 4.1 (баг-репорт 27.12.2026): google_ai читается из
        КЭША независимо от флага enabled в SELECTIVE (get_list_domains —
        флаг управляет системными /32-маршрутами, а группа пула — другой
        потребитель), голые домены itdoginfo → domain: (голая строка в
        Xray — PLAIN-подстрока)."""
        pool = self._pool_with_slots()
        pool["groups"] = {"google_ai": "warp-slot-wg-warp2",
                          "youtube": None, "custom": None}
        with patch.object(wcl, "get_enabled_list_domains",
                          return_value=[]), \
             patch.object(wcl, "get_list_domains",
                          return_value=["gemini.google",
                                        "gemini.google.com",
                                        "domain:already.example", "  "]):
            rules = wp.routing_rule_entries(pool)
        g = [r for r in rules if r["outboundTag"] == "warp-slot-wg-warp2"]
        self.assertEqual(len(g), 1)
        self.assertEqual(g[0]["domain"],
                         ["domain:gemini.google", "domain:gemini.google.com",
                          "domain:already.example"])

    def test_is_catchall_rule_unit(self):
        """Пр. 3.1: catch-all — правило без селекторов, покрывающее при
        заданном network и tcp, и udp; сужение (network: tcp или любой
        селектор) — НЕ catch-all."""
        self.assertTrue(wp._is_catchall_rule(
            {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}))
        self.assertTrue(wp._is_catchall_rule(
            {"type": "field", "outboundTag": "direct"}))
        self.assertTrue(wp._is_catchall_rule(
            {"type": "field", "network": "udp,tcp", "outboundTag": "x"}))
        self.assertTrue(wp._is_catchall_rule(
            {"type": "field", "network": " TCP , UDP ", "outboundTag": "x"}))
        self.assertFalse(wp._is_catchall_rule(
            {"type": "field", "network": "tcp", "outboundTag": "direct"}))
        self.assertFalse(wp._is_catchall_rule(
            {"type": "field", "network": "tcp,udp", "protocol": ["bittorrent"],
             "outboundTag": "block"}))
        for key, val in (("domain", ["geosite:x"]), ("ip", ["geoip:ru"]),
                         ("port", "443"), ("source", ["10.0.0.0/8"]),
                         ("sourcePort", "1000-2000"), ("user", ["u@x"]),
                         ("email", ["u@x"]),
                         ("inboundTag", ["xray-stats-api"]),
                         ("attrs", "v2ray.x")):
            rule = {"type": "field", "network": "tcp,udp",
                    "outboundTag": "direct", key: val}
            self.assertFalse(wp._is_catchall_rule(rule), key)
        self.assertFalse(wp._is_catchall_rule("не правило"))
        self.assertFalse(wp._is_catchall_rule(None))

    def test_apply_to_xray_inserts_before_catchall(self):
        """Пр. 3.1 (живой конфиг баг-репорта 27.12.2026): правила групп
        дописывались В КОНЕЦ, ПОСЛЕ catch-all «network tcp,udp → direct» —
        недостижимы (Xray first-match-wins; access.log: warp-slot-seq — 0
        запросов). Теперь вставка ПЕРЕД первым catch-all; селекторные
        правила (BLOCK/geoip/bittorrent) остаются выше; повтор — no-op."""
        live_like = {
            "log": {"loglevel": "warning"},
            "outbounds": [
                {"tag": "direct", "protocol": "freedom", "settings": {}},
            ],
            "routing": {"rules": [
                {"type": "field", "domain": ["geosite:category-ads-all"],
                 "outboundTag": "block"},
                {"type": "field", "ip": ["geoip:ru"], "outboundTag": "direct"},
                {"type": "field", "protocol": ["bittorrent"],
                 "outboundTag": "block"},
                {"type": "field", "network": "tcp,udp",
                 "outboundTag": "direct"},
                # прошлая вставка пула — хвост за catch-all (недостижимо)
                {"type": "field", "domain": ["domain:stale.example"],
                 "outboundTag": "warp-slot-wg-warp2"},
            ]},
        }
        self.xray_cfg.write_text(json.dumps(live_like, indent=2))
        pool = self._pool_with_slots()
        pool["groups"] = {"google_ai": "warp-slot-wg-warp2",
                          "youtube": None, "custom": None}
        self.write_state(pool)
        with patch.object(wcl, "get_list_domains",
                          return_value=["gemini.google.com"]), \
             patch.object(wp, "_reload_xray", return_value=True):
            res = wp.apply_to_xray()
        self.assertTrue(res["ok"], res)
        rules = json.loads(self.xray_cfg.read_text())["routing"]["rules"]
        # порядок: BLOCK / geoip-direct / bittorrent / НАШЕ / catch-all
        self.assertEqual([r.get("outboundTag") for r in rules],
                         ["block", "direct", "block",
                          "warp-slot-wg-warp2", "direct"])
        our = rules[3]
        self.assertEqual(our["domain"], ["domain:gemini.google.com"])
        # идемпотентность: повтор — без изменений и без рестарта
        with patch.object(wcl, "get_list_domains",
                          return_value=["gemini.google.com"]), \
             patch.object(wp, "_reload_xray", return_value=True) as m_rl:
            second = wp.apply_to_xray()
        self.assertFalse(second["changed"])
        m_rl.assert_not_called()

    def test_apply_to_xray_replaces_and_keeps_default(self):
        self.xray_cfg.write_text(json.dumps(XRAY_CONFIG_FIXTURE, indent=2))
        pool = self._pool_with_slots()
        pool["groups"] = {"google_ai": "warp-slot-wg-warp2",
                          "youtube": None, "custom": None}
        self.write_state(pool)
        with patch.object(wcl, "get_list_domains",
                          return_value=["domain:gemini.google.com"]), \
             patch.object(wp, "_reload_xray", return_value=True) as m_reload:
            res = wp.apply_to_xray()
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["changed"])
        cfg = json.loads(self.xray_cfg.read_text())
        tags = [o["tag"] for o in cfg["outbounds"]]
        # дефолтный outbound первый и не тронут
        self.assertEqual(cfg["outbounds"][0]["tag"], "direct")
        self.assertEqual(cfg["outbounds"][0], XRAY_CONFIG_FIXTURE["outbounds"][0])
        # наш тег ровно один, свежая марка; чужие живы
        self.assertEqual(tags.count("warp-slot-wg-warp2"), 1)
        self.assertIn("chain-exit-1", tags)
        our = next(o for o in cfg["outbounds"] if
                   o["tag"] == "warp-slot-wg-warp2")
        self.assertEqual(our["sockopt"]["mark"], 0x2602)
        # правила: чужое живо, наш старый тег убран, новый добавлен
        rule_tags = [r.get("outboundTag") for r in cfg["routing"]["rules"]]
        self.assertIn("block", rule_tags)
        self.assertNotIn("warp-slot-wg-warp9", rule_tags)
        self.assertIn("warp-slot-wg-warp2", rule_tags)
        m_reload.assert_called_once()

    def test_ensure_quic_dest_override_unit(self):
        """_ensure_quic_dest_override (баг-репорт 26.12.2026, пр. 2):
        докидывает «quic» только в РАБОТАЮЩИЙ sniffing VLESS-inbound."""
        cfg = {"inbounds": [
            {"protocol": "vless", "sniffing": {"enabled": True,
             "destOverride": ["http", "tls"]}},
            {"protocol": "vless", "sniffing": {"enabled": True,
             "destOverride": ["http", "tls", "quic"]}},   # уже есть
            {"protocol": "vless", "sniffing": {"enabled": False,
             "destOverride": ["http", "tls"]}},           # выключен
            {"protocol": "blackhole"},                     # не vless
        ]}
        self.assertTrue(wp._ensure_quic_dest_override(cfg))
        ibs = cfg["inbounds"]
        self.assertEqual(ibs[0]["sniffing"]["destOverride"],
                         ["http", "tls", "quic"])
        self.assertEqual(ibs[1]["sniffing"]["destOverride"],
                         ["http", "tls", "quic"])
        self.assertEqual(ibs[2]["sniffing"]["destOverride"],
                         ["http", "tls"])
        # идемпотентность: повтор — без изменений
        self.assertFalse(wp._ensure_quic_dest_override(cfg))

    def test_apply_to_xray_adds_quic_to_vless_sniffing(self):
        """Доменные правила групп бесполезны для udp:443 (QUIC) —
        Gemini/YouTube в браузере ходят в основном по QUIC; без «quic» в
        destOverride потоки пролетают мимо правила в direct (живой
        access.log баг-репорта 26.12.2026). apply_to_xray докидывает
        «quic» автоматически при назначенных группах."""
        cfg = json.loads(json.dumps(XRAY_CONFIG_FIXTURE))
        cfg["inbounds"] = [
            {"tag": "inbound-vless", "protocol": "vless", "port": 443,
             "sniffing": {"enabled": True,
                          "destOverride": ["http", "tls"]}},
            {"tag": "api", "protocol": "dokodemo", "port": 15490,
             "sniffing": {"enabled": True,
                          "destOverride": ["http", "tls"]}},
        ]
        self.xray_cfg.write_text(json.dumps(cfg, indent=2))
        pool = self._pool_with_slots()
        pool["groups"] = {"google_ai": "warp-slot-wg-warp2",
                          "youtube": None, "custom": None}
        self.write_state(pool)
        with patch.object(wcl, "get_list_domains",
                          return_value=["domain:gemini.google.com"]), \
             patch.object(wp, "_reload_xray", return_value=True):
            res = wp.apply_to_xray()
        self.assertTrue(res["ok"], res)
        out = json.loads(self.xray_cfg.read_text())
        by_tag = {ib["tag"]: ib for ib in out["inbounds"]}
        self.assertEqual(by_tag["inbound-vless"]["sniffing"]["destOverride"],
                         ["http", "tls", "quic"])
        # не-VLESS inbound не трогаем
        self.assertEqual(by_tag["api"]["sniffing"]["destOverride"],
                         ["http", "tls"])

    def test_apply_to_xray_no_change_no_restart(self):
        self.xray_cfg.write_text(json.dumps(XRAY_CONFIG_FIXTURE, indent=2))
        pool = self._pool_with_slots()
        pool["groups"] = {"google_ai": None, "youtube": None, "custom": None}
        pool["parallel"] = pool["parallel"][:1]      # только up-слот 2
        self.write_state(pool)
        with patch.object(wp, "_reload_xray", return_value=True) as m_reload:
            first = wp.apply_to_xray()
            second = wp.apply_to_xray()
        self.assertTrue(first["changed"])
        self.assertFalse(second["changed"])          # drift нет — тишина
        self.assertEqual(m_reload.call_count, 1)

    def test_apply_to_xray_rollback_on_validation_fail(self):
        self.xray_cfg.write_text(json.dumps(XRAY_CONFIG_FIXTURE, indent=2))
        original = self.xray_cfg.read_text()
        pool = self._pool_with_slots()
        pool["groups"] = {"google_ai": None, "youtube": None, "custom": None}
        pool["parallel"] = pool["parallel"][:1]
        self.write_state(pool)
        fake_bin = self.tmp / "xray-fake"
        fake_bin.write_text("#!/bin/sh\nexit 0\n")
        with patch.object(wp, "XRAY_BIN", str(fake_bin)), \
             patch.object(wp, "_xray_validate", return_value=False), \
             patch.object(wp, "_reload_xray", return_value=True) as m_reload:
            res = wp.apply_to_xray()
        self.assertFalse(res["ok"])
        self.assertIn("откачен", res["detail"])
        # конфиг восстановлен байт-в-байт, рестарта не было
        self.assertEqual(self.xray_cfg.read_text(), original)
        m_reload.assert_not_called()

    def test_apply_to_xray_no_config_found(self):
        pool = self._pool_with_slots()
        self.write_state(pool)
        res = wp.apply_to_xray()
        self.assertFalse(res["ok"])
        self.assertIn("не найден", res["detail"])


# ═════════════════════════════════════════════════════════════════════════
# 8b. Sequential + ip_version=6: egress wg-warp через sendThrough=warp_v6
#     (баг-репорт 26.12.2026, пр. 1: Xray без root/SO_MARK — источником
#     выступает привязка, маршрутизация v6 — policy-rule, таблица 309)
# ═════════════════════════════════════════════════════════════════════════
SEQ_V6 = "2606:4700:110:8a38:aaaa:bbbb:cccc:dddd"   # v6 нового аккаунта
SEQ_V6_OLD = "2606:4700:110:8135:1111:2222:3333:4444"   # предыдущего


class _IpRun(_GenRun):
    """Fake wp._run для seq-v6: `ip -6 rule show` отдаёт конфигурируемые
    правила (текущие/чужие), остальное — rc=0 (всё пишется в cmds)."""

    def __init__(self, rules_stdout="", profile=WG_PROFILE_CONF):
        super().__init__(profile=profile)
        self.rules_stdout = rules_stdout

    def __call__(self, cmd, capture=False, check=False, quiet=False,
                 cwd=None, env=None):
        if cmd[:4] == ["ip", "-6", "rule", "show"]:
            self.cmds.append(list(cmd))
            return _cp(cmd, 0, stdout=self.rules_stdout)
        return super().__call__(cmd, capture, check, quiet, cwd, env)


class TestSeqV6Egress(_PoolCase):
    def _seq_pool(self):
        pool = self.base_pool()
        pool["cfg"]["ip_version"] = "6"
        pool["groups"] = {"google_ai": "auto", "youtube": None,
                          "custom": None}
        return pool

    def _write_wg_conf(self, text=WG_PROFILE_CONF_V6):
        # warp_defaults() патчит warp.WG_CONFIG на tmp/wg-warp.conf
        self.warp_defaults()
        (self.tmp / "wg-warp.conf").write_text(text)

    def test_resolve_sequential_v6_maps_groups_to_seq_tag(self):
        pool = self._seq_pool()
        pool["groups"]["custom"] = "warp-slot-wg-warp2"   # осиротевший тег
        resolved = wp.resolve_group_tags(pool)
        self.assertEqual(resolved, {"google_ai": wp.SEQ_XRAY_TAG,
                                    "custom": wp.SEQ_XRAY_TAG})
        # sequential + IPv4: группы не разводятся (нет egress без SO_MARK)
        pool["cfg"]["ip_version"] = "4"
        self.assertEqual(wp.resolve_group_tags(pool), {})

    def test_seq_v6_outbound_entry(self):
        self._write_wg_conf()
        entries = wp.xray_outbound_entries(self._seq_pool())
        seq = [e for e in entries if e["tag"] == wp.SEQ_XRAY_TAG]
        self.assertEqual(len(seq), 1)
        ob = seq[0]
        self.assertEqual(ob["protocol"], "freedom")
        # sendThrough — КОРНЕВОЕ поле (канон Xray, см. domain_strategy)
        self.assertEqual(ob["sendThrough"], SEQ_V6)
        self.assertEqual(ob["settings"]["domainStrategy"], "UseIPv6")
        self.assertEqual(
            ob["streamSettings"]["sockopt"]["domainStrategy"], "UseIPv6")
        # БЕЗ sockopt.mark: Xray на проде от пользователя xray без root
        self.assertNotIn("mark", ob["streamSettings"]["sockopt"])

    def test_seq_v6_no_wg_v6_no_entry(self):
        self._write_wg_conf(WG_CONF_INITIAL)      # v4-only аккаунт
        with patch.object(wp, "warn"):
            entries = wp.xray_outbound_entries(self._seq_pool())
        self.assertFalse([e for e in entries
                          if e["tag"] == wp.SEQ_XRAY_TAG])

    def test_apply_to_xray_seq_v6_config_and_policy(self):
        self._write_wg_conf()
        self.xray_cfg.write_text(json.dumps(XRAY_CONFIG_FIXTURE, indent=2))
        self.write_state(self._seq_pool())
        runner = _IpRun()
        with patch.object(wcl, "get_list_domains",
                          return_value=["domain:gemini.google.com"]), \
             patch.object(wp, "_run", runner), \
             patch.object(wp, "_reload_xray", return_value=True):
            res = wp.apply_to_xray()
        self.assertTrue(res["ok"], res)
        joined = [" ".join(c) for c in runner.cmds]
        # policy-routing v6 (архитектура ч. 2 баг-репорта 26.12.2026)
        self.assertIn("ip -6 route replace default dev wg-warp table 309",
                      joined)
        self.assertIn(f"ip -6 rule add from {SEQ_V6}/128 "
                      "lookup 309 pref 135", joined)
        cfg = json.loads(self.xray_cfg.read_text())
        seq = next(o for o in cfg["outbounds"]
                   if o["tag"] == wp.SEQ_XRAY_TAG)
        self.assertEqual(seq["sendThrough"], SEQ_V6)
        rule = next(r for r in cfg["routing"]["rules"]
                    if r.get("outboundTag") == wp.SEQ_XRAY_TAG)
        self.assertIn("domain:gemini.google.com", rule["domain"])

    def test_apply_to_xray_teardown_stale_policy(self):
        """Группы не разведены (или ip_version=4) — правила таблицы 309
        снимаются и таблица чистится, конфиг остаётся валидным."""
        self.xray_cfg.write_text(json.dumps(XRAY_CONFIG_FIXTURE, indent=2))
        self.write_state(self.base_pool())    # sequential, ip_version=4
        stale = f"135:\tfrom {SEQ_V6_OLD} lookup 309\n"
        runner = _IpRun(rules_stdout=stale)
        with patch.object(wp, "_run", runner), \
             patch.object(wp, "_reload_xray", return_value=True):
            res = wp.apply_to_xray()
        self.assertTrue(res["ok"], res)
        joined = [" ".join(c) for c in runner.cmds]
        self.assertIn(f"ip -6 rule del from {SEQ_V6_OLD} lookup 309", joined)
        self.assertIn("ip -6 route flush table 309", joined)
        self.assertFalse(any("ip -6 rule add" in j for j in joined))

    def test_apply_to_xray_keeps_table_309_without_groups(self):
        """ip_version=6 БЕЗ назначенных групп: таблица 309 НЕ сносится —
        сами пробы пула (trace/ai_probe по wg-warp при Table=off) ходят
        по правилу from <warp_v6> → 309; teardown оставлял их без
        маршрута ENETUNREACH (баг-репорт 27.12.2026)."""
        self.xray_cfg.write_text(json.dumps(XRAY_CONFIG_FIXTURE, indent=2))
        pool = self._seq_pool()
        pool["groups"] = {"google_ai": None, "youtube": None,
                          "custom": None}
        self.write_state(pool)
        self._write_wg_conf()
        runner = _IpRun()
        with patch.object(wp, "_run", runner), \
             patch.object(wp, "_reload_xray", return_value=True):
            res = wp.apply_to_xray()
        self.assertTrue(res["ok"], res)
        joined = [" ".join(c) for c in runner.cmds]
        self.assertIn("ip -6 route replace default dev wg-warp table 309",
                      joined)
        self.assertIn(f"ip -6 rule add from {SEQ_V6}/128 lookup 309 pref 135",
                      joined)
        self.assertFalse(any("route flush table 309" in j for j in joined),
                        joined)

    def test_policy_sync_stale_rule_swapped_on_rotation(self):
        """Ротация сменила warp_v6: правило старого аккаунта снимается,
        нового добавляется; при неизменном — ничего не делаем."""
        # актуальное правило уже стоит — no-op
        runner = _IpRun(rules_stdout=f"135:\tfrom {SEQ_V6} lookup 309\n")
        with patch.object(wp, "_run", runner):
            self.assertEqual(wp._seq_v6_policy_sync(SEQ_V6), "")
        joined = [" ".join(c) for c in runner.cmds]
        self.assertIn("ip -6 route replace default dev wg-warp table 309",
                      joined)
        self.assertFalse(any("rule add" in j or "rule del" in j
                             for j in joined), joined)
        # на интерфейсе правило ПРЕДЫДУЩЕГО аккаунта
        runner2 = _IpRun(rules_stdout=f"135:\tfrom {SEQ_V6_OLD} lookup 309\n")
        with patch.object(wp, "_run", runner2):
            detail = wp._seq_v6_policy_sync(SEQ_V6)
        joined2 = [" ".join(c) for c in runner2.cmds]
        self.assertIn(f"ip -6 rule del from {SEQ_V6_OLD} lookup 309",
                      joined2)
        self.assertIn(f"ip -6 rule add from {SEQ_V6}/128 lookup 309 pref 135",
                      joined2)
        # ТОКЕНЫ, а не склеенная строка: _run выполняется без shell,
        # «from <addr>/128» одним элементом проходил строковый ассерт,
        # но ломал утилиту ip (баг-репорт 27.12.2026)
        self.assertIn(["ip", "-6", "rule", "add", "from", f"{SEQ_V6}/128",
                       "lookup", "309", "pref", "135"], runner2.cmds)
        self.assertIn("-rule", detail)
        self.assertIn("+rule", detail)

    def test_policy_sync_prefix_address_no_false_match(self):
        """Пр. 4.2 (баг-репорт 27.12.2026): адрес-префикс не должен
        матчится подстрокой — 'from ...::1' ложно совпадал с правилом
        'from ...::12' прошлого аккаунта, have_current гасил и del
        старого, и add нового (новый адрес оставался без маршрута)."""
        cur = "2606:4700:110:8a38::1"        # новый warp_v6
        stale = "2606:4700:110:8a38::12"     # прошлое, живёт в rule show
        runner = _IpRun(rules_stdout=f"135:\tfrom {stale} lookup 309\n")
        with patch.object(wp, "_run", runner):
            detail = wp._seq_v6_policy_sync(cur)
        joined = [" ".join(c) for c in runner.cmds]
        self.assertIn(f"ip -6 rule del from {stale} lookup 309", joined)
        self.assertIn(f"ip -6 rule add from {cur}/128 lookup 309 pref 135",
                      joined)
        self.assertIn("+rule", detail)

    def test_policy_sync_slash128_display_noop(self):
        """Пр. 4.2 (краевой формат): строка правила с '/128' тоже
        распознаётся как текущее — no-op без del/add."""
        runner = _IpRun(rules_stdout=f"135:\tfrom {SEQ_V6}/128 lookup 309\n")
        with patch.object(wp, "_run", runner):
            self.assertEqual(wp._seq_v6_policy_sync(SEQ_V6), "")
        joined = [" ".join(c) for c in runner.cmds]
        self.assertFalse(any("rule add" in j or "rule del" in j
                             for j in joined), joined)

    def test_slot_activate_policy_sync_without_groups(self):
        """Пр. 4.3: ip_version=6 БЕЗ групп — apply_to_xray не зовётся (в
        Xray переприменять нечего), но policy-rule 309 едет за новым
        warp_v6 сразу, а не ждёт ближайшего health-check (до
        health_interval_min минут пробы были бы ENETUNREACH)."""
        ft = _FakeTime()
        self.make_account("account-01.toml")
        pool = self._seq_pool()
        pool["groups"] = {"google_ai": None, "youtube": None,
                          "custom": None}
        self.write_state(pool)
        self._write_wg_conf()
        self.warp_defaults(
            _wg_iface_exists=lambda iface=None: True,
            _wg_runtime_endpoint=lambda iface=None: "162.159.192.7:2408",
            _wg_latest_handshake=lambda iface=None: int(ft.now) + 5,
        )
        runner = _AddrRun(profile=WG_PROFILE_CONF_V6)
        with patch.object(wp, "_run", runner), \
                patch.object(wp, "time", ft), \
                patch.object(wp, "apply_to_xray") as m_apply:
            res = wp.slot_activate("account-01.toml")
        self.assertTrue(res["ok"], res)
        m_apply.assert_not_called()
        joined = [" ".join(c) for c in runner.cmds]
        self.assertIn("ip -6 route replace default dev wg-warp table 309",
                      joined)
        self.assertIn(f"ip -6 rule add from {SEQ_V6}/128 lookup 309 pref 135",
                      joined)

    def test_slot_activate_policy_sync_xray_apply_off(self):
        """Пр. 4.3 (xray_apply=False): конфиг Xray не трогаем, но policy
        309 всё равно синкается — пробы самого пула ходят по правилу
        from <warp_v6> → 309."""
        ft = _FakeTime()
        self.make_account("account-01.toml")
        pool = self._seq_pool()      # google_ai=auto — группы назначены
        pool["cfg"]["xray_apply"] = False
        self.write_state(pool)
        self._write_wg_conf()
        self.warp_defaults(
            _wg_iface_exists=lambda iface=None: True,
            _wg_runtime_endpoint=lambda iface=None: "162.159.192.7:2408",
            _wg_latest_handshake=lambda iface=None: int(ft.now) + 5,
        )
        runner = _AddrRun(profile=WG_PROFILE_CONF_V6)
        with patch.object(wp, "_run", runner), \
                patch.object(wp, "time", ft), \
                patch.object(wp, "apply_to_xray") as m_apply:
            res = wp.slot_activate("account-01.toml")
        self.assertTrue(res["ok"], res)
        m_apply.assert_not_called()
        joined = [" ".join(c) for c in runner.cmds]
        self.assertIn(f"ip -6 rule add from {SEQ_V6}/128 lookup 309 pref 135",
                      joined)

    def test_slot_activate_reapplies_xray_in_seq_v6(self):
        """Ротация сменила аккаунт → sendThrough в Xray и policy-rule
        обновляются автоматически (пр. 1: «с автоматическим обновлением
        sendThrough и ip -6 rule при ротации аккаунта»)."""
        ft = _FakeTime()
        self.make_account("account-01.toml")
        self.write_state(self._seq_pool())
        self._write_wg_conf()
        self.warp_defaults(
            _wg_iface_exists=lambda iface=None: True,
            _wg_runtime_endpoint=lambda iface=None: "162.159.192.7:2408",
            _wg_latest_handshake=lambda iface=None: int(ft.now) + 5,
        )
        runner = _AddrRun(profile=WG_PROFILE_CONF_V6)
        with patch.object(wp, "_run", runner), \
                patch.object(wp, "time", ft), \
                patch.object(wp, "apply_to_xray",
                             return_value={"ok": True,
                                          "detail": "seq-v6"}) as m_apply:
            res = wp.slot_activate("account-01.toml")
        self.assertTrue(res["ok"], res)
        m_apply.assert_called_once()

    def test_trace_exit_ip_v6_flag(self):
        class _TraceRun:
            def __init__(self):
                self.cmds = []

            def __call__(self, cmd, **kw):
                self.cmds.append(list(cmd))
                if cmd[:1] == ["curl"]:
                    return _cp(cmd, 0,
                               stdout=f"warp=on\nip={SEQ_V6}\n")
                return _cp(cmd, 0)

        runner = _TraceRun()
        with patch.object(wp, "_run", runner):
            self.assertEqual(wp.trace_exit_ip(ip_version="6"), SEQ_V6)
        joined = [" ".join(c) for c in runner.cmds]
        self.assertTrue(any(j.startswith("curl -6 -sS") for j in joined),
                        joined)


# ═════════════════════════════════════════════════════════════════════════
# 9. Cron
# ═════════════════════════════════════════════════════════════════════════
class TestCron(_PoolCase):
    def test_enable_disable_content(self):
        wp._manage_cron(True, 10)
        self.assertTrue(wp.cron_installed())
        content = self.cron_file.read_text()
        self.assertIn("*/10 * * * *", content)
        self.assertIn("root", content)
        self.assertIn("--health", content)
        self.assertIn(str(wp.MODULE_PATH), content)
        self.assertIn(wp.CRON_LOG, content)
        wp._manage_cron(False)
        self.assertFalse(wp.cron_installed())

    def test_cron_reboot_restore_line(self):
        """Пр. 4.5 (баг-репорт 27.12.2026): wg-warp.conf — Table=off;
        таблица 309/pref 135 после ребута поднимается только
        health_check_once. @reboot-строка запускает --health ~минуту
        спустя (sleep — дать wg-quick подняться), не дожидаясь первого
        тика */N (до 45 минут при интервале 45)."""
        wp._manage_cron(True, 45)
        content = self.cron_file.read_text()
        self.assertIn("*/45 * * * *", content)
        self.assertIn("@reboot root sleep 60 && /usr/bin/python3 ", content)
        self.assertIn("--health", content.split("@reboot", 1)[1])
        # снятие крона убирает и @reboot-строку
        wp._manage_cron(False)
        self.assertFalse(wp.cron_installed())

    def test_interval_clamp(self):
        wp._manage_cron(True, 0)
        self.assertIn("*/1 * * * *", self.cron_file.read_text())
        wp._manage_cron(True, 120)      # >59 → 59
        self.assertIn("*/59 * * * *", self.cron_file.read_text())
        wp._manage_cron(True, "мусор")  # не-число → дефолт 10
        self.assertIn("*/10 * * * *", self.cron_file.read_text())

    def test_set_cron_updates_state(self):
        self.write_state(self.base_pool())
        wp.set_cron(True)
        self.assertTrue(wp.cron_installed())
        self.assertTrue(self.read_state()["warp_pool"]["cron"])
        wp.set_cron(False)
        self.assertFalse(wp.cron_installed())
        self.assertFalse(self.read_state()["warp_pool"]["cron"])


# ═════════════════════════════════════════════════════════════════════════
# 10. CLI
# ═════════════════════════════════════════════════════════════════════════
class TestCli(_PoolCase):
    def test_health_disabled_skips_everything(self):
        pool = self.base_pool()
        pool["enabled"] = False
        self.write_state(pool)
        with patch.object(wp, "health_check_once") as m_h, \
             patch.object(wp, "parallel_health_once") as m_p, \
             patch.object(wp, "apply_to_xray") as m_x:
            rc = wp._cli_main(["--health"])
        self.assertEqual(rc, 0)
        m_h.assert_not_called()
        m_p.assert_not_called()
        m_x.assert_not_called()

    def test_health_sequential(self):
        self.write_state(self.base_pool(mode="sequential"))
        with patch.object(wp, "health_check_once",
                          return_value={"class": "ok", "detail": ""}) as m_h, \
             patch.object(wp, "parallel_health_once") as m_p, \
             patch.object(wp, "apply_to_xray") as m_x:
            rc = wp._cli_main(["--health"])
        self.assertEqual(rc, 0)
        m_h.assert_called_once_with("cron")
        m_p.assert_not_called()
        m_x.assert_not_called()

    def test_health_parallel_drift_heal(self):
        self.write_state(self.base_pool(mode="parallel"))
        with patch.object(wp, "health_check_once",
                          return_value={"class": "ok", "detail": ""}) as m_h, \
             patch.object(wp, "parallel_health_once") as m_p, \
             patch.object(wp, "apply_to_xray") as m_x:
            rc = wp._cli_main(["--health"])
        self.assertEqual(rc, 0)
        m_h.assert_called_once_with("cron")
        m_p.assert_called_once()
        m_x.assert_called_once()

    def test_health_parallel_xray_apply_off(self):
        pool = self.base_pool(mode="parallel")
        pool["cfg"]["xray_apply"] = False
        self.write_state(pool)
        with patch.object(wp, "health_check_once",
                          return_value={"class": "ok", "detail": ""}), \
             patch.object(wp, "parallel_health_once") as m_p, \
             patch.object(wp, "apply_to_xray") as m_x:
            rc = wp._cli_main(["--health"])
        self.assertEqual(rc, 0)
        m_p.assert_called_once()
        m_x.assert_not_called()     # xray_apply=False — drift-heal выключен

    def test_register_cli(self):
        self.write_state(self.base_pool())
        with patch.object(wp, "vault_register",
                          return_value=[self.accounts_dir /
                                        "account-01.toml"]) as m_reg:
            rc = wp._cli_main(["--register", "3"])
        self.assertEqual(rc, 0)
        m_reg.assert_called_once_with(3)


# ═════════════════════════════════════════════════════════════════════════
# 11. TUI smoke
# ═════════════════════════════════════════════════════════════════════════
class TestTui(_PoolCase):
    def _run_tui(self, inputs):
        """TUI-рендер в тихом stdout (боксы — мусор для протокола теста)."""
        with patch("builtins.input", side_effect=inputs), \
             patch("os.system"), \
             patch.object(wp, "time", _FakeTime()), \
             contextlib.redirect_stdout(io.StringIO()):
            wp.do_manage_warp_pool()

    def test_render_and_exit(self):
        self.make_account("account-01.toml")
        pool = self.base_pool(mode="parallel", parallel=[
            {"slot": 2, "file": "account-01.toml", "iface": "wg-warp2",
             "mark": 0x2602, "table": 4602, "status": "up",
             "exit_ip": "192.0.2.21", "gl": "RU", "gemini": "SERVING",
             "last_check": 1}])
        self.write_state(pool)
        self._run_tui(["0"])

    def test_render_sequential_smoke(self):
        self.write_state(self.base_pool(active={"file": "account-01.toml",
                                                "since": 1.0}))
        self._run_tui(["0"])

    def test_render_seq_v6_groups_menu_item(self):
        """Пр. 3.2: в sequential + ip_version=6 пункт «8 Группы
        маршрутизации» доступен из TUI (раньше был скрыт условием
        parallel — включить google_ai из меню было невозможно)."""
        self.make_account("account-01.toml")
        pool = self.base_pool(active={"file": "account-01.toml",
                                      "since": 1.0})
        pool["cfg"]["ip_version"] = "6"
        pool["groups"] = {"google_ai": "auto", "youtube": None,
                          "custom": None}
        self.write_state(pool)
        with patch.object(wp, "_menu_groups") as m_g:
            self._run_tui(["8", "0"])
        m_g.assert_called_once()

    def test_render_seq_v4_groups_item_inaccessible(self):
        """Пр. 3.2 (обратная сторона): sequential + IPv4 — групп нет (нет
        egress без SO_MARK): «8» — неверный выбор, _menu_groups не зовётся."""
        pool = self.base_pool(active={"file": "account-01.toml",
                                      "since": 1.0})
        pool["cfg"]["ip_version"] = "4"
        self.write_state(pool)
        with patch.object(wp, "_menu_groups") as m_g:
            self._run_tui(["8", "0"])
        m_g.assert_not_called()

    def test_menu_groups_render_no_double_off(self):
        """Пр. 4.4: выключенная группа — одна «выкл» (было «выкл выкл»:
        val_str и eff_str печатались подряд); назначенный тег без дубля;
        авто без эффекта — «(эфф. выкл)»."""
        pool = self.base_pool(mode="parallel", parallel=[])
        pool["groups"] = {"google_ai": None, "youtube": "auto",
                          "custom": "warp-slot-wg-warp2"}
        self.write_state(pool)
        with patch("builtins.input", side_effect=["0"]), \
             patch("os.system"), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            wp._menu_groups()
        text = out.getvalue()
        self.assertNotIn("выкл выкл", text)
        self.assertNotIn("авто выкл", text)
        self.assertIn("(эфф. выкл)", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
