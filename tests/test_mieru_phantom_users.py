#!/usr/bin/env python3
"""
tests/test_mieru_phantom_users.py
───────────────────────────────────────────────────────────────────────────────
Тесты фикса «фантомы Mieru» (инцидент 08.12.2026).

Симптом: пользователь удалён из базы панели, но его mieru-аккаунт
продолжал жить в /etc/mita/server.json — ссылка (mierus://) и туннель
работали дальше.

Корневая причина: mieru.remove_user_full / MieruAdapter.remove искали
аккаунт ТОЛЬКО по email.split('@')[0], а аккаунты, созданные
интерактивным меню (старая схема имён «Name-U1MiFi»), этой конвенции не
соответствуют → удаление молча no-op'ало.

Фикс: _resolve_user_usernames() (binding satellite_bindings → канон v5,
email-префикс, name/device_label) используется в remove_user_full /
ensure_user_full / set_password_full / MieruAdapter.add|remove;
_panel_user_row показывает протоколы по binding'ам.

Тесты НЕ запускают реальные сервисы: state-файлы патчатся на tmpdir,
_build_server_config/_apply_server_config/_run мокаются.
"""
from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_PROJECT_ROOT))

_TEST_TMP = Path(tempfile.mkdtemp(prefix="chimera-mieru-phantom-"))


def _setup_core():
    """Регистрирует chimera._core в sys.modules (нужно satellite_bindings)."""
    if "chimera._core" in sys.modules:
        return sys.modules["chimera._core"]
    core_path = _PROJECT_ROOT / "chimera" / "_core.py"
    src = core_path.read_text()
    g = {}
    with patch.object(Path, 'mkdir', lambda s, *a, **k: None), \
         patch.object(Path, 'touch', lambda s, *a, **k: None), \
         patch.object(Path, 'chmod', lambda s, *a, **k: None), \
         patch('os.chown', lambda *a, **k: None), \
         patch('os.geteuid', return_value=0):
        exec(compile(src, str(core_path), "exec"), g)
    fake_core = types.ModuleType("chimera._core")
    fake_core.__dict__.update(g)
    sys.modules["chimera._core"] = fake_core
    return fake_core


_UUID = "11111111-2222-3333-4444-555555555555"
_UUID2 = "22222222-3333-4444-5555-666666666666"


class _MieruStateBase(unittest.TestCase):
    """База: mieru state + satellite_bindings на tmpdir, сервисы замоканы."""

    @classmethod
    def setUpClass(cls):
        _setup_core()
        from chimera.modules import mieru as _m
        from chimera.modules import satellite_bindings as _sb
        cls._m = _m
        cls._sb = _sb

    def setUp(self):
        self._tmpdir = Path(tempfile.mkdtemp(dir=_TEST_TMP))
        self._mieru_state = self._tmpdir / "mieru.json"
        self._sb_state = self._tmpdir / "satellite_bindings.json"
        self._applied_cfgs = []
        self._systemctl_calls = []

        def _fake_build(users, ps, pe, proto, traffic_pattern=None):
            return {"users": [dict(u) for u in users], "port_start": ps,
                    "port_end": pe, "protocol": proto}

        def _fake_apply(cfg):
            self._applied_cfgs.append(cfg)
            return ""

        class _FakeRun:
            def __init__(inner, cmd, **kw):
                inner.returncode = 0
                inner.stdout = ""
                self._systemctl_calls.append(list(cmd or []))

        # «Установлен»: bin+service есть, state читается из tmpdir.
        self._patches = [
            patch.object(self._m, "_MODULE_STATE", self._mieru_state),
            patch.object(self._sb, "_STATE_FILE", self._sb_state),
            patch.object(self._m, "_is_installed", lambda: True),
            patch.object(self._m, "_build_server_config", _fake_build),
            patch.object(self._m, "_apply_server_config", _fake_apply),
            patch.object(self._m, "_run", _FakeRun),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def _write_mieru(self, users, **extra):
        self._mieru_state.write_text(json.dumps(
            {"installed": True, "users": users, **extra}))

    def _write_bindings(self, *triples):
        """triples: (satellite, login, uuid)."""
        self._sb_state.write_text(json.dumps({"bindings": [
            {"satellite": s, "login": l, "owner_uuid": u,
             "owner_email": "", "added_at": "", "updated_at": ""}
            for (s, l, u) in triples
        ]}))


class TestResolveUserUsernames(_MieruStateBase):
    """_resolve_user_usernames: prefix/name/device_label/binding."""

    def test_prefix_exact(self):
        users = [{"username": "alice", "password": "x"}]
        got = self._m._resolve_user_usernames(
            {"email": "alice@test.online"}, users)
        self.assertEqual(got, ["alice"])

    def test_prefix_case_insensitive(self):
        users = [{"username": "Alice", "password": "x"}]
        got = self._m._resolve_user_usernames(
            {"email": "alice@test.online"}, users)
        self.assertEqual(got, ["Alice"])

    def test_name_exact_case_insensitive(self):
        users = [{"username": "Omeniko", "password": "x"}]
        got = self._m._resolve_user_usernames(
            {"email": "omeniko@test.online", "name": "omeniko"}, users)
        self.assertEqual(got, ["Omeniko"])

    def test_legacy_suffixed_name_not_matched_by_heuristic(self):
        # «Omeniko-U1MiFi» ≠ «omeniko» — эвристика сознательно НЕ матчит
        # суффиксные имена: только точное совпадение или binding.
        users = [{"username": "Omeniko-U1MiFi", "password": "x"}]
        got = self._m._resolve_user_usernames(
            {"email": "omeniko@test.online", "name": "Omeniko"}, users)
        self.assertEqual(got, [])

    def test_device_label_match(self):
        users = [{"username": "Phone-42", "password": "x"}]
        got = self._m._resolve_user_usernames(
            {"email": "alice@test.online", "device_label": "phone-42"}, users)
        self.assertEqual(got, ["Phone-42"])

    def test_binding_match_legacy_name(self):
        # Канон v5: satellite_bindings связывает uuid → произвольный логин.
        users = [{"username": "Omeniko-U1MiFi", "password": "x"}]
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID))
        got = self._m._resolve_user_usernames(
            {"email": "omeniko@test.online", "uuid": _UUID}, users)
        self.assertEqual(got, ["Omeniko-U1MiFi"])

    def test_binding_of_other_uuid_not_matched(self):
        users = [{"username": "Omeniko-U1MiFi", "password": "x"}]
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID2))
        got = self._m._resolve_user_usernames(
            {"email": "omeniko@test.online", "uuid": _UUID}, users)
        self.assertEqual(got, [])

    def test_multiple_matches_old_and_new(self):
        # У юзера может быть и старый аккаунт (binding), и новый (prefix).
        users = [{"username": "omeniko", "password": "x"},
                 {"username": "Omeniko-U1MiFi", "password": "y"},
                 {"username": "bob", "password": "z"}]
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID))
        got = self._m._resolve_user_usernames(
            {"email": "omeniko@test.online", "uuid": _UUID}, users)
        self.assertEqual(sorted(got), ["Omeniko-U1MiFi", "omeniko"])

    def test_no_match_returns_empty(self):
        users = [{"username": "bob", "password": "x"}]
        got = self._m._resolve_user_usernames(
            {"email": "alice@test.online", "uuid": _UUID}, users)
        self.assertEqual(got, [])

    def test_empty_username_entries_skipped(self):
        users = [{"username": "", "password": "x"},
                 {"username": "alice", "password": "y"}]
        got = self._m._resolve_user_usernames(
            {"email": "alice@test.online"}, users)
        self.assertEqual(got, ["alice"])


class TestRemoveUserFull(_MieruStateBase):
    """remove_user_full: главная регрессия инцидента — «фантом» умирает."""

    def test_removes_bound_legacy_account_and_rebuilds_server_json(self):
        # Инцидент 08.12.2026: панель удалила omeniko@test.online, но
        # аккаунт Omeniko-U1MiFi выживал в server.json.
        self._write_mieru([{"username": "Omeniko-U1MiFi", "password": "p"},
                           {"username": "bob", "password": "z"}])
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID))
        ok = self._m.remove_user_full(
            {"email": "omeniko@test.online", "uuid": _UUID})
        self.assertTrue(ok)
        state = json.loads(self._mieru_state.read_text())
        usernames = [u["username"] for u in state["users"]]
        self.assertEqual(usernames, ["bob"])
        # server.json перегенерирован без фантома, mita перезапущен
        self.assertEqual(len(self._applied_cfgs), 1)
        self.assertEqual(
            [u["username"] for u in self._applied_cfgs[0]["users"]], ["bob"])
        self.assertTrue(any("reload-or-restart" in c
                            for c in self._systemctl_calls))

    def test_removes_all_matched_accounts(self):
        # Старый аккаунт по binding + новый по префиксу — уходит ОБА.
        self._write_mieru([{"username": "omeniko", "password": "p"},
                           {"username": "Omeniko-U1MiFi", "password": "q"},
                           {"username": "bob", "password": "z"}])
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID))
        ok = self._m.remove_user_full(
            {"email": "omeniko@test.online", "uuid": _UUID})
        self.assertTrue(ok)
        state = json.loads(self._mieru_state.read_text())
        usernames = [u["username"] for u in state["users"]]
        self.assertEqual(usernames, ["bob"])

    def test_prefix_removal_still_works_without_binding(self):
        self._write_mieru([{"username": "alice", "password": "p"},
                           {"username": "bob", "password": "z"}])
        ok = self._m.remove_user_full({"email": "alice@test.online"})
        self.assertTrue(ok)
        state = json.loads(self._mieru_state.read_text())
        usernames = [u["username"] for u in state["users"]]
        self.assertEqual(usernames, ["bob"])

    def test_no_match_idempotent_true_state_untouched(self):
        # Идемпотентность контракта сохранена: нет аккаунта → True,
        # state и server.json не трогаем (это используется при
        # opt-out протокола у свежесозданного юзера).
        self._write_mieru([{"username": "bob", "password": "z"}])
        ok = self._m.remove_user_full(
            {"email": "alice@test.online", "uuid": _UUID})
        self.assertTrue(ok)
        state = json.loads(self._mieru_state.read_text())
        usernames = [u["username"] for u in state["users"]]
        self.assertEqual(usernames, ["bob"])
        self.assertEqual(self._applied_cfgs, [])

    def test_other_users_account_not_touched(self):
        # Кросс-матчинг исключён: аккаунт другого юзера с похожим
        # префиксом не удаляется (omeniko ≠ omeniko2).
        self._write_mieru([{"username": "omeniko2", "password": "p"}])
        ok = self._m.remove_user_full(
            {"email": "omeniko@test.online", "uuid": _UUID})
        self.assertTrue(ok)
        state = json.loads(self._mieru_state.read_text())
        usernames = [u["username"] for u in state["users"]]
        self.assertEqual(usernames, ["omeniko2"])
        self.assertEqual(self._applied_cfgs, [])

    def test_not_installed_returns_true(self):
        with patch.object(self._m, "_is_installed", lambda: False):
            ok = self._m.remove_user_full({"email": "a@b.c"})
        self.assertTrue(ok)


class TestEnsureUserFullNoDuplicate(_MieruStateBase):
    """ensure_user_full: не плодим дубликаты при существующем binding."""

    def test_no_duplicate_when_bound_legacy_account_exists(self):
        self._write_mieru([{"username": "Omeniko-U1MiFi", "password": "p"}])
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID))
        ok = self._m.ensure_user_full(
            {"email": "omeniko@test.online", "uuid": _UUID})
        self.assertTrue(ok)
        state = json.loads(self._mieru_state.read_text())
        usernames = [u["username"] for u in state["users"]]
        self.assertEqual(usernames, ["Omeniko-U1MiFi"])

    def test_creates_when_no_account(self):
        self._write_mieru([])
        ok = self._m.ensure_user_full(
            {"email": "alice@test.online", "uuid": _UUID})
        self.assertTrue(ok)
        state = json.loads(self._mieru_state.read_text())
        usernames = [u["username"] for u in state["users"]]
        self.assertEqual(usernames, ["alice"])

    def test_existing_prefix_noop(self):
        self._write_mieru([{"username": "alice", "password": "p"}])
        ok = self._m.ensure_user_full({"email": "alice@test.online"})
        self.assertTrue(ok)
        state = json.loads(self._mieru_state.read_text())
        self.assertEqual(len(state["users"]), 1)


class TestSetPasswordFull(_MieruStateBase):
    """set_password_full: ротация находит аккаунт по binding."""

    def test_rotates_bound_legacy_account(self):
        self._write_mieru([{"username": "Omeniko-U1MiFi", "password": "old-pass"},
                           {"username": "bob", "password": "bob-pass"}])
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID))
        new_pw = self._m.set_password_full(
            {"email": "omeniko@test.online", "uuid": _UUID})
        self.assertTrue(new_pw and len(new_pw) >= 8)
        state = json.loads(self._mieru_state.read_text())
        by_name = {u["username"]: u["password"] for u in state["users"]}
        self.assertEqual(by_name["Omeniko-U1MiFi"], new_pw)
        self.assertEqual(by_name["bob"], "bob-pass")

    def test_rotates_all_matched(self):
        self._write_mieru([{"username": "omeniko", "password": "a"},
                           {"username": "Omeniko-U1MiFi", "password": "b"}])
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID))
        new_pw = self._m.set_password_full(
            {"email": "omeniko@test.online", "uuid": _UUID})
        state = json.loads(self._mieru_state.read_text())
        for u in state["users"]:
            self.assertEqual(u["password"], new_pw)

    def test_no_match_returns_none(self):
        self._write_mieru([{"username": "bob", "password": "z"}])
        got = self._m.set_password_full(
            {"email": "alice@test.online", "uuid": _UUID})
        self.assertIsNone(got)


class TestMieruAdapterLifecycle(_MieruStateBase):
    """user_lifecycle.MieruAdapter: uuid доезжает до резолвера."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from chimera.modules import user_lifecycle as _ul
        cls._ul = _ul

    def setUp(self):
        super().setUp()
        self._adapter_state = self._tmpdir / "ul_mieru.json"
        self._adapter_patches = [
            patch.object(self._ul, "_MIERU_STATE_FILE", self._adapter_state),
        ]
        for p in self._adapter_patches:
            p.start()
            self.addCleanup(p.stop)

    def _write_adapter_state(self, users):
        self._adapter_state.write_text(json.dumps(
            {"installed": True, "users": users}))

    def test_remove_delegates_uuid_to_resolver(self):
        # Координатор _run_protocol_op передаёт uuid=... — раньше адаптер
        # его отбрасывал и промахивался по старой схеме имён.
        self._write_adapter_state(
            [{"username": "Omeniko-U1MiFi", "password": "p"}])
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID))
        ok = self._ul.MieruAdapter.remove(
            "omeniko@test.online", uuid=_UUID)
        self.assertTrue(ok)
        state = json.loads(self._adapter_state.read_text())
        usernames = [u["username"] for u in state["users"]]
        self.assertEqual(usernames, [])
        self.assertEqual(len(self._applied_cfgs), 1)

    def test_remove_no_match_warns_and_noop(self):
        self._write_adapter_state(
            [{"username": "Omeniko-U1MiFi", "password": "p"}])
        ok = self._ul.MieruAdapter.remove(
            "omeniko@test.online", uuid=_UUID)
        self.assertTrue(ok)
        state = json.loads(self._adapter_state.read_text())
        usernames = [u["username"] for u in state["users"]]
        self.assertEqual(usernames, ["Omeniko-U1MiFi"])
        self.assertEqual(self._applied_cfgs, [])

    def test_add_no_duplicate_when_bound_legacy(self):
        self._write_adapter_state(
            [{"username": "Omeniko-U1MiFi", "password": "p"}])
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID))
        ok = self._ul.MieruAdapter.add(
            "omeniko@test.online", uuid=_UUID, name="Omeniko")
        self.assertTrue(ok)
        state = json.loads(self._adapter_state.read_text())
        usernames = [u["username"] for u in state["users"]]
        self.assertEqual(usernames, ["Omeniko-U1MiFi"])

    def test_block_unblock_pass_uuid(self):
        # block = remove(uuid), unblock = add(uuid) — uuid не теряется.
        self._write_adapter_state(
            [{"username": "Omeniko-U1MiFi", "password": "p"}])
        self._write_bindings(("mieru", "Omeniko-U1MiFi", _UUID))
        ok = self._ul.MieruAdapter.block(
            "omeniko@test.online", reason="test", uuid=_UUID)
        self.assertTrue(ok)
        state = json.loads(self._adapter_state.read_text())
        self.assertEqual(state["users"], [])

    def test_not_installed_skip(self):
        self._adapter_state.write_text(json.dumps(
            {"installed": False, "users": []}))
        ok = self._ul.MieruAdapter.remove("alice@test.online", uuid=_UUID)
        self.assertTrue(ok)
        self.assertEqual(self._applied_cfgs, [])


class TestPanelUserRowBinding(_MieruStateBase):
    """triple_panel_web._panel_user_row: протоколы видны по binding."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from chimera.modules import triple_panel_web as _tp
        cls._tp = _tp

    def _row(self, user, naive_users, mieru_users, bindings):
        self._write_bindings(*bindings)
        with patch.object(self._tp, "_sub_token_for_user",
                          return_value="tok"):
            return self._tp._panel_user_row(
                user, naive_users, mieru_users, {}, {})

    def test_mieru_shown_when_bound_legacy(self):
        user = {"email": "omeniko@test.online", "name": "Omeniko",
                "uuid": _UUID}
        mieru_users = [{"username": "Omeniko-U1MiFi", "password": "p"}]
        row = self._row(user, [], mieru_users,
                        (("mieru", "Omeniko-U1MiFi", _UUID),))
        self.assertIn("mieru", row["protocols"])

    def test_naive_shown_when_bound_legacy(self):
        user = {"email": "omeniko@test.online", "name": "Omeniko",
                "uuid": _UUID}
        naive_users = [{"username": "Omeniko-Naive", "password": "p"}]
        row = self._row(user, naive_users, [],
                        (("naive", "Omeniko-Naive", _UUID),))
        self.assertIn("naive", row["protocols"])

    def test_prefix_binding_still_works(self):
        user = {"email": "alice@test.online", "name": "alice",
                "uuid": _UUID}
        mieru_users = [{"username": "alice", "password": "p"}]
        row = self._row(user, [], mieru_users, ())
        self.assertIn("mieru", row["protocols"])

    def test_no_false_positive_without_binding(self):
        user = {"email": "omeniko@test.online", "name": "Omeniko",
                "uuid": _UUID}
        mieru_users = [{"username": "Omeniko-U1MiFi", "password": "p"}]
        row = self._row(user, [], mieru_users, ())
        self.assertNotIn("mieru", row["protocols"])

    def test_binding_to_missing_login_ignored(self):
        # binding указывает на логин, которого нет в state — не падаем.
        user = {"email": "omeniko@test.online", "name": "Omeniko",
                "uuid": _UUID}
        row = self._row(user, [], [], (("mieru", "ghost", _UUID),))
        self.assertNotIn("mieru", row["protocols"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
