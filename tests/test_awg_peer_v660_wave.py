#!/usr/bin/env python3
"""
tests/test_awg_peer_v660_wave.py
───────────────────────────────────────────────────────────────────────────────
Порт-волна bivlked v6.4.0/v6.5.0 в awg_peers/awg_expires (синк до v6.6.0).

Покрывает:
  1. awgs_expires_parse — кап числа 1..999999 (v6.4.0: восьмеричной
     ловушки '010d' в Python нет — int() произвольной точности; кап
     остаётся защитой от опечаток 99999999d)
  2. awgs_expires_check — гвард гонки (v6.4.0): продление после снимка
     не удаляется; ЛАТЕНТНЫЙ БАГ save_state=False закрыт (истёкший пир
     реально удаляется из state)
  3. awg_peer_rename — in-place без смены ключей (v6.5.0): файлы
     переезжают, state-имя меняется, отказы (не тот формат, имя занято,
     осиротевшие файлы, same-name), откат при провале syncconf
  4. awg_peer_expiry — set/extend/clear (v6.4.0): семантика extend от
     истёкшего, отказ без срока, show/clear
  5. awg_peer_remove — гвард гонки (v6.5.0): имя занято новым пиром до
     удаления файлов → файлы оставлены; _qr_conf.png дочищается
  6. rename_user_full — переходит на in-place rename (конфиг клиента
     остаётся рабочим), fallback-ветки
  7. предупреждение >15 символов (AmneziaWG Android, v6.5.0)
"""
from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch, MagicMock

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from tests.test_awg_expires import _setup_core_in_sysmodules  # noqa: E402


class _TmpStateBase(unittest.TestCase):
    """База: state-файл во временном каталоге + ключи в AWGS_KEYS_DIR."""

    def setUp(self):
        import tempfile
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="awg-v660-")
        self._state_file = Path(self._tmpdir.name) / "state.json"
        self._keys_dir = Path(self._tmpdir.name) / "keys"
        self._keys_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self._tmpdir.cleanup()

    def _patches(self):
        return [
            patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                  self._state_file),
            patch("chimera.modules.awg_constants.AWGS_KEYS_DIR",
                  self._keys_dir),
            patch("chimera.modules.awg_peers.AWGS_KEYS_DIR",
                  self._keys_dir),
        ]


    def _save_state(self, state: dict):
        from chimera.modules import awg_state
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            self.assertTrue(awg_state.awgs_state_save(state))

    def _load_state(self) -> dict:
        from chimera.modules import awg_state
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            return awg_state.awgs_state_load()

    def _mkpeer(self, name: str, expires_at: str = "") -> dict:
        return {
            "name": name, "client_privkey": f"PRIV-{name}",
            "client_pubkey": f"PUB-{name}", "client_ip": "172.16.82.5",
            "client_ipv6": "", "preshared_key": "",
            "added_at": "2026-01-01T00:00:00+00:00",
            "expires_at": expires_at, "dns1": "1.1.1.1", "dns2": "8.8.8.8",
            "owner_email": "",
        }

    def _mkfiles(self, name: str):
        for ext in (".conf", ".vpnuri", "_qr.png", "_qr_conf.png"):
            (self._keys_dir / f"{name}{ext}").write_text(f"{name}{ext}")

    def _fileset(self, name: str) -> set:
        return {e for e in (".conf", ".vpnuri", "_qr.png", "_qr_conf.png")
                if (self._keys_dir / f"{name}{e}").exists()}


class TestExpiresCap(unittest.TestCase):
    """Кап 1..999999 (порт v6.4.0)."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_zero_rejected(self):
        from chimera.modules.awg_expires import awgs_expires_parse
        self.assertIsNone(awgs_expires_parse("0d"))

    def test_over_cap_rejected(self):
        from chimera.modules.awg_expires import awgs_expires_parse
        self.assertIsNone(awgs_expires_parse("999999999d"))

    def test_cap_boundary_ok(self):
        from chimera.modules.awg_expires import awgs_expires_parse
        self.assertIsNotNone(awgs_expires_parse("999999d"))
        self.assertIsNotNone(awgs_expires_parse("1s"))

    def test_typo_guard_semantics(self):
        # 99999999d — очевидная опечатка, не «274 тыс. лет»
        from chimera.modules.awg_expires import awgs_expires_parse
        self.assertIsNone(awgs_expires_parse("99999999d"))
        self.assertIsNotNone(awgs_expires_parse("99999d"))


class TestExpiresCheckRaceGuard(_TmpStateBase):
    """Гвард гонки крона (v6.4.0) + закрытие save_state-бага."""

    def _run_check(self):
        from chimera.modules import awg_expires
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch("chimera.modules.awg_peers.AWGS_KEYS_DIR",
                      self._keys_dir), \
                patch("chimera.modules.awg_constants.AWGS_KEYS_DIR",
                      self._keys_dir):
            with patch("chimera.modules.awg_peers.awg_peer_rebuild_conf",
                       return_value=True):
                with patch("chimera.modules.awg_apply.awgs_apply",
                           return_value=True):
                    return awg_expires.awgs_expires_check()

    def test_expired_peer_actually_removed_from_state(self):
        # ЛАТЕНТНЫЙ БАГ: прежний вызов save_state=False НЕ удалял пира
        # из state — крон молотил его вечно, пир оставался в awg0.conf
        past = (datetime.now(timezone.utc)
                - timedelta(days=1)).isoformat()
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice", past)]})
        n = self._run_check()
        self.assertEqual(n, 1)
        state = self._load_state()
        self.assertEqual(state.get("peers"), [])

    def test_prolonged_after_snapshot_not_removed(self):
        # ГОНКА: крон снял список → expiry-extend продлил → крон не
        # должен удалять (свежая метка отличается от снимка)
        from chimera.modules import awg_expires
        past = (datetime.now(timezone.utc)
                - timedelta(days=1)).isoformat()
        future = (datetime.now(timezone.utc)
                  + timedelta(days=7)).isoformat()
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice", past)]})
        # Снимок (state) — истёкший; к моменту гварда метка уже
        # продлена конкурентным expiry-extend: гвард читает СВЕЖИЙ state
        # (awgs_state_peer_find) и видит другую метку → пропуск
        prolonged = self._mkpeer("alice", future)

        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch("chimera.modules.awg_peers.AWGS_KEYS_DIR",
                      self._keys_dir), \
                patch("chimera.modules.awg_constants.AWGS_KEYS_DIR",
                      self._keys_dir):
            with patch("chimera.modules.awg_state.awgs_state_peer_find",
                       return_value=prolonged):
                with patch("chimera.modules.awg_peers.awg_peer_remove") as rm:
                    n = awg_expires.awgs_expires_check()
        self.assertEqual(n, 0)
        rm.assert_not_called()

    def test_peer_removed_by_other_path_skipped(self):
        # между снимком и удалением пира уже нет (REST remove) — не
        # считаем удалением
        from chimera.modules import awg_expires
        past = (datetime.now(timezone.utc)
                - timedelta(days=1)).isoformat()
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice", past)]})
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch("chimera.modules.awg_peers.AWGS_KEYS_DIR",
                      self._keys_dir), \
                patch("chimera.modules.awg_constants.AWGS_KEYS_DIR",
                      self._keys_dir):
            with patch("chimera.modules.awg_state.awgs_state_peer_find",
                       return_value=None):
                with patch("chimera.modules.awg_peers.awg_peer_remove") as rm:
                    n = awg_expires.awgs_expires_check()
        self.assertEqual(n, 0)
        rm.assert_not_called()


class TestPeerRename(_TmpStateBase):
    """rename in-place (v6.5.0)."""

    def _rename(self, old: str, new: str, rebuild_ok=True):
        from chimera.modules import awg_peers
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch("chimera.modules.awg_peers.AWGS_KEYS_DIR",
                      self._keys_dir), \
                patch("chimera.modules.awg_constants.AWGS_KEYS_DIR",
                      self._keys_dir):
            with patch("chimera.modules.awg_peers.awg_peer_rebuild_conf",
                       return_value=rebuild_ok):
                return awg_peers.awg_peer_rename(old, new, apply=True)

    def test_rename_moves_files_and_state_keeps_keys(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self._mkfiles("alice")
        ok = self._rename("alice", "bob")
        self.assertTrue(ok)
        state = self._load_state()
        peers = state["peers"]
        self.assertEqual(len(peers), 1)
        self.assertEqual(peers[0]["name"], "bob")
        # КЛЮЧИ СОХРАНЕНЫ — клиент не переимпортирует конфиг
        self.assertEqual(peers[0]["client_privkey"], "PRIV-alice")
        self.assertEqual(peers[0]["client_pubkey"], "PUB-alice")
        self.assertEqual(self._fileset("alice"), set())
        self.assertEqual(self._fileset("bob"),
                         {".conf", ".vpnuri", "_qr.png", "_qr_conf.png"})

    def test_same_name_refused(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self.assertFalse(self._rename("alice", "alice"))

    def test_target_exists_refused(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice"),
                                    self._mkpeer("bob")]})
        self.assertFalse(self._rename("alice", "bob"))
        # ничего не изменилось
        self.assertEqual(self._fileset("alice"), set())

    def test_orphan_files_of_new_name_refused(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self._mkfiles("alice")
        self._mkfiles("bob")   # осиротевшие файлы чужого имени
        ok = self._rename("alice", "bob")
        self.assertFalse(ok)
        # старое имя не тронуто
        self.assertEqual(self._fileset("alice"),
                         {".conf", ".vpnuri", "_qr.png", "_qr_conf.png"})

    def test_missing_peer_refused(self):
        self._save_state({"installed": True, "peers": []})
        self.assertFalse(self._rename("ghost", "bob"))

    def test_invalid_name_refused(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self.assertFalse(self._rename("alice", "1badname"))
        self.assertFalse(self._rename("alice", "с-кириллицей"))

    def test_syncconf_failure_rolls_back(self):
        # сбой на syncconf → файлы и state под старым именем (зеркало
        # апстрима «сбой на середине возвращает файлы под старое имя»)
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self._mkfiles("alice")
        ok = self._rename("alice", "bob", rebuild_ok=False)
        self.assertFalse(ok)
        state = self._load_state()
        self.assertEqual(state["peers"][0]["name"], "alice")
        self.assertEqual(self._fileset("alice"),
                         {".conf", ".vpnuri", "_qr.png", "_qr_conf.png"})
        self.assertEqual(self._fileset("bob"), set())

    def test_long_name_warns_but_renames(self):
        # >15 символов — AmneziaWG Android не импортирует по имени
        # файла; предупреждение, НЕ отказ (v6.5.0)
        from chimera.modules import awg_peers
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        warned = []
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch("chimera.modules.awg_peers.AWGS_KEYS_DIR",
                      self._keys_dir), \
                patch("chimera.modules.awg_constants.AWGS_KEYS_DIR",
                      self._keys_dir):
            with patch("chimera.modules.awg_peers.awg_peer_rebuild_conf",
                       return_value=True):
                with patch.object(awg_peers, "_core_module") as cm:
                    core = MagicMock()
                    core.warn.side_effect = lambda m: warned.append(m)
                    cm.return_value = core
                    ok = awg_peers.awg_peer_rename(
                        "alice", "a" * 16, apply=False)
        self.assertTrue(ok)
        self.assertTrue(any("15" in w for w in warned))


class TestPeerExpiry(_TmpStateBase):
    """expiry set/extend/clear (v6.4.0)."""

    def _expiry(self, name, action, duration=""):
        from chimera.modules import awg_peers
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file):
            return awg_peers.awg_peer_expiry(name, action, duration)

    def test_show_no_expiry(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self.assertTrue(self._expiry("alice", "show"))

    def test_set_writes_future_iso(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self.assertTrue(self._expiry("alice", "set", "7d"))
        peer = self._load_state()["peers"][0]
        dt = datetime.fromisoformat(peer["expires_at"])
        self.assertGreater(dt, datetime.now(timezone.utc)
                           + timedelta(days=6))

    def test_extend_from_future(self):
        future = (datetime.now(timezone.utc)
                  + timedelta(days=2)).isoformat()
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice", future)]})
        self.assertTrue(self._expiry("alice", "extend", "5d"))
        peer = self._load_state()["peers"][0]
        dt = datetime.fromisoformat(peer["expires_at"])
        self.assertGreater(dt, datetime.now(timezone.utc)
                           + timedelta(days=6))

    def test_extend_from_expired_starts_now(self):
        # истёкший, но не удалённый кроном продлевается ОТ ТЕКУЩЕГО
        # момента, не от прошедшей даты (v6.4.0)
        past = (datetime.now(timezone.utc)
                - timedelta(days=10)).isoformat()
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice", past)]})
        self.assertTrue(self._expiry("alice", "extend", "5d"))
        peer = self._load_state()["peers"][0]
        dt = datetime.fromisoformat(peer["expires_at"])
        self.assertLess(dt, datetime.now(timezone.utc)
                        + timedelta(days=6))

    def test_extend_without_expiry_refused(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self.assertFalse(self._expiry("alice", "extend", "5d"))

    def test_clear(self):
        future = (datetime.now(timezone.utc)
                  + timedelta(days=2)).isoformat()
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice", future)]})
        self.assertTrue(self._expiry("alice", "clear"))
        self.assertEqual(self._load_state()["peers"][0]["expires_at"], "")

    def test_bad_duration_refused(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self.assertFalse(self._expiry("alice", "set", "99999999d"))
        self.assertFalse(self._expiry("alice", "set", "banana"))

    def test_unknown_action_refused(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self.assertFalse(self._expiry("alice", "explode", "7d"))

    def test_duration_not_allowed_for_show(self):
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self.assertFalse(self._expiry("alice", "show", "7d"))

    def test_keys_untouched_by_expiry(self):
        # ключи/peer/.conf не трогаются (v6.4.0: без новых ключей)
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self._expiry("alice", "set", "30d")
        peer = self._load_state()["peers"][0]
        self.assertEqual(peer["client_privkey"], "PRIV-alice")
        self.assertEqual(peer["client_ip"], "172.16.82.5")


class TestRemoveRaceGuard(_TmpStateBase):
    """Гард гонки remove (v6.5.0) + дочистка _qr_conf.png."""

    def test_name_retaken_before_file_delete_files_kept(self):
        # remove снял пира из state → конкурентный add вернул имя →
        # файлы НОВОГО пира не трогаем
        from chimera.modules import awg_peers
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self._mkfiles("alice")

        find_calls = {"n": 0}

        def fake_find(name):
            find_calls["n"] += 1
            # 1-й вызов (валидация в remove) — есть; после снятия из
            # state (2-й вызов, гард) — имя уже занято новым пиром
            if find_calls["n"] == 1:
                return self._mkpeer("alice")
            return self._mkpeer("alice")   # «новый» alice

        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch("chimera.modules.awg_peers.AWGS_KEYS_DIR",
                      self._keys_dir), \
                patch("chimera.modules.awg_constants.AWGS_KEYS_DIR",
                      self._keys_dir):
            with patch("chimera.modules.awg_peers.awg_peer_rebuild_conf",
                       return_value=True):
                with patch("chimera.modules.awg_peers.awgs_state_peer_find",
                           side_effect=fake_find):
                    ok = awg_peers.awg_peer_remove("alice", apply=False)
        self.assertTrue(ok)
        # файлы оставлены (имя занято новым пиром)
        self.assertEqual(self._fileset("alice"),
                         {".conf", ".vpnuri", "_qr.png", "_qr_conf.png"})

    def test_qr_conf_png_cleaned_up(self):
        # _qr_conf.png добавлен в цикл удаления (прежде — осиротевший
        # файл с отозванными ключами)
        from chimera.modules import awg_peers
        self._save_state({"installed": True,
                          "peers": [self._mkpeer("alice")]})
        self._mkfiles("alice")
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch("chimera.modules.awg_peers.AWGS_KEYS_DIR",
                      self._keys_dir), \
                patch("chimera.modules.awg_constants.AWGS_KEYS_DIR",
                      self._keys_dir):
            with patch("chimera.modules.awg_peers.awg_peer_rebuild_conf",
                       return_value=True):
                ok = awg_peers.awg_peer_remove("alice", apply=False)
        self.assertTrue(ok)
        self.assertEqual(self._fileset("alice"), set())


class TestRenameUserFullInPlace(_TmpStateBase):
    """rename_user_full → in-place rename (v6.5.0-порт)."""

    def _rename_user(self, old_email, new_email, peers):
        from chimera.modules import awg_peers
        self._save_state({"installed": True, "peers": peers})
        with patch("chimera.modules.awg_state.AWGS_STATE_FILE",
                   self._state_file), \
                patch("chimera.modules.awg_peers.AWGS_KEYS_DIR",
                      self._keys_dir), \
                patch("chimera.modules.awg_constants.AWGS_KEYS_DIR",
                      self._keys_dir):
            with patch("chimera.modules.awg_peers.awg_peer_rebuild_conf",
                       return_value=True):
                return awg_peers.rename_user_full(
                    {"email": old_email, "name": old_email},
                    {"email": new_email, "name": new_email})

    def test_in_place_keys_preserved(self):
        peer = self._mkpeer("alice")
        peer["owner_email"] = "alice@x.com"
        ok = self._rename_user("alice@x.com", "alisa@x.com", [peer])
        self.assertTrue(ok)
        peers = self._load_state()["peers"]
        self.assertEqual(len(peers), 1)
        self.assertEqual(peers[0]["owner_email"], "alisa@x.com")
        # НЕ remove+add: ключи прежние
        self.assertEqual(peers[0]["client_privkey"], "PRIV-alice")

    def test_no_peer_falls_back_to_ensure(self):
        # пира не было — создать (прежняя семантика)
        ok = self._rename_user("new@x.com", "new2@x.com", [])
        self.assertTrue(ok)   # ensure_user_full: AWG-обвязка в мок-режиме

    def test_name_taken_by_other_peer_keeps_name(self):
        # имя нового email занято чужим пиром (bob без владельца) —
        # _peer_name_from_email уникализирует: alice → bob_2, чужой bob
        # НЕ тронут, ключи сохранены
        p1 = self._mkpeer("alice")
        p1["owner_email"] = "alice@x.com"
        p2 = self._mkpeer("bob")
        ok = self._rename_user("alice@x.com", "bob@x.com", [p1, p2])
        self.assertTrue(ok)
        peers = self._load_state()["peers"]
        by_name = {p["name"]: p for p in peers}
        self.assertEqual(by_name["bob_2"]["owner_email"], "bob@x.com")
        self.assertEqual(by_name["bob_2"]["client_privkey"], "PRIV-alice")
        self.assertEqual(by_name["bob"]["owner_email"], "")
        self.assertEqual(by_name["bob"]["client_privkey"], "PRIV-bob")


class TestAddLongNameWarning(_TmpStateBase):
    """>15 символов — предупреждение при add (v6.5.0)."""

    def test_warn_emitted_for_long_name(self):
        from chimera.modules import awg_peers
        self._save_state({"installed": True, "peers": []})
        warned = []
        with patch.object(awg_peers, "_core_module") as cm:
            core = MagicMock()
            core.warn.side_effect = lambda m: warned.append(m)
            cm.return_value = core
            # обрываем add ДО генерации ключей — важно только предупреждение
            with patch("chimera.modules.awg_peers.awgs_state_peer_find",
                       return_value=self._mkpeer("x")):
                awg_peers.awg_peer_add("a" * 16, expires="", psk=False,
                                       apply=False, save_state=False,
                                       show_qr=False)
        self.assertTrue(any("15" in w for w in warned))


if __name__ == "__main__":
    unittest.main(verbosity=2)
