"""Unit-тесты БАЗОВОГО режима каскада Mieru — realm (L4 zero-copy).

Покрывают контракт режима «realm» (chimera/modules/mieru_cascade_realm.py):
  • realm_toml — генерация [[endpoints]] на порт listen-диапазона,
    мульти-Exit через extra_remotes + balance "roundrobin" (штатный LB
    realm), исключение мёртвых/отключённых Exit-ов, [network] no_tcp/
    use_udp по протоколу (TCP/UDP/BOTH);
  • realm_unit_text — systemd-юнит (Type=simple, Restart=on-failure,
    NoNewPrivileges, ExecStart realm -c);
  • realm_spec (mieru_cascade_packages) — musl-тарболл zhboner/realm:
    имя файла по арх, зеркала канона github_mirrors (releases/download +
    gh-proxy), post_install распаковка ELF-бинаря;
  • apply_realm — транзакционность (нюанс-3): сервисы прежнего режима
    гасятся ДО старта (systemctl disable --now), конфликт портов с mita
    на этой же ноде ловится port_register_range с предложением
    остановить standalone-Mieru, юнит не поднялся → apply False;
  • stop_realm — disable --now + освобождение listen-диапазона;
  • realm_health — гистерезис hop-режима (DOWN после 2 фейлов), при
    смене живого состава — регенерация TOML + restart;
  • клиентская выдача — адрес Entry + listen-порты realm, blob
    traffic-pattern по пресету;
  • do_realm_menu — дым (Q → False).

NTP: realm не терминирует mTLS — в шапке только индикатор (проверяется
вывод строки меню), жёсткий гейт — режим egress (см. его тесты).
"""
import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from chimera.modules import mieru_cascade_realm as rmod
from chimera.modules import mieru_cascade


def _mk_exit(label="de", host="192.0.2.10", enabled=True, healthy=None):
    return {"id": f"rex-1-{label}", "label": label, "host": host,
            "enabled": enabled, "healthy": healthy,
            "latency_ms": None, "last_check": "",
            "fail_streak": 0, "ok_streak": 0}


def _mk_st(listen=(2012, 2014), protocol="TCP", balance=True, exits=None,
           users=None, preset="basic", applied=False):
    return {
        "mode": "realm",
        "realm": {
            "listen_start": listen[0], "listen_end": listen[1],
            "protocol": protocol, "balance": balance,
            "exits": exits if exits is not None else [_mk_exit()],
            "users": users if users is not None else
                     [{"username": "u1", "password": "p1"}],
            "preset": preset, "pattern_custom": None, "applied": applied,
        },
    }


def _run_ok(stdout=""):
    r = MagicMock()
    r.returncode = 0
    r.stdout = stdout
    return r


class TestRealmToml(unittest.TestCase):
    """Генерация realm.toml (чистая функция)."""

    def test_single_exit_range_endpoints(self):
        toml = rmod.realm_toml(_mk_st(listen=(2012, 2014)))
        self.assertEqual(toml.count("[[endpoints]]"), 3)
        self.assertIn('listen = "0.0.0.0:2012"', toml)
        self.assertIn('listen = "0.0.0.0:2013"', toml)
        self.assertIn('listen = "0.0.0.0:2014"', toml)
        self.assertIn('remote = "192.0.2.10:2012"', toml)
        self.assertIn('remote = "192.0.2.10:2014"', toml)
        self.assertNotIn("extra_remotes", toml)
        self.assertNotIn("balance", toml.split("[network]")[1])

    def test_multi_exit_balance_roundrobin(self):
        st = _mk_st(exits=[_mk_exit("de", "192.0.2.10"),
                           _mk_exit("fi", "198.51.100.20")])
        toml = rmod.realm_toml(st)
        self.assertIn('remote = "192.0.2.10:2012"', toml)
        # extra_remotes — per-endpoint (по одному remote на порт)
        self.assertIn('extra_remotes = ["198.51.100.20:2012"]', toml)
        self.assertIn('extra_remotes = ["198.51.100.20:2013"]', toml)
        self.assertIn('extra_remotes = ["198.51.100.20:2014"]', toml)
        self.assertEqual(toml.count('balance = "roundrobin"'), 3)

    def test_multi_exit_no_balance_active_backup(self):
        st = _mk_st(balance=False,
                    exits=[_mk_exit("de", "192.0.2.10"),
                           _mk_exit("fi", "198.51.100.20")])
        toml = rmod.realm_toml(st)
        self.assertNotIn("extra_remotes", toml)
        self.assertNotIn('balance = "roundrobin"', toml)
        self.assertIn('remote = "192.0.2.10:2012"', toml)

    def test_dead_exit_excluded(self):
        st = _mk_st(exits=[_mk_exit("de", "192.0.2.10"),
                           _mk_exit("fi", "198.51.100.20",
                                    healthy=False)])
        toml = rmod.realm_toml(st)
        self.assertNotIn("198.51.100.20", toml)

    def test_disabled_exit_excluded(self):
        st = _mk_st(exits=[_mk_exit("de", "192.0.2.10"),
                           _mk_exit("fi", "198.51.100.20", enabled=False)])
        toml = rmod.realm_toml(st)
        self.assertNotIn("198.51.100.20", toml)

    def test_protocol_udp_only(self):
        toml = rmod.realm_toml(_mk_st(protocol="UDP"))
        self.assertIn("no_tcp = true", toml)
        self.assertIn("use_udp = true", toml)

    def test_protocol_both(self):
        toml = rmod.realm_toml(_mk_st(protocol="BOTH"))
        self.assertIn("no_tcp = false", toml)
        self.assertIn("use_udp = true", toml)

    def test_protocol_tcp_only(self):
        toml = rmod.realm_toml(_mk_st(protocol="TCP"))
        self.assertIn("no_tcp = false", toml)
        self.assertIn("use_udp = false", toml)

    def test_no_active_exits_no_endpoints(self):
        toml = rmod.realm_toml(_mk_st(exits=[]))
        self.assertNotIn("[[endpoints]]", toml)
        self.assertIn("[network]", toml)
        self.assertIn('level = "warn"', toml)

    def test_log_section_journald(self):
        # output не задаём — stdout уходит в journald юнита
        toml = rmod.realm_toml(_mk_st())
        self.assertIn("[log]", toml)
        self.assertNotIn("output =", toml)


class TestRealmUnit(unittest.TestCase):
    """systemd-юнит realm-релея."""

    def test_unit_text(self):
        t = rmod.realm_unit_text()
        self.assertIn("Type=simple", t)
        self.assertIn("ExecStart=/usr/local/bin/realm -c "
                      "/etc/mieru-cascade/realm.toml", t)
        self.assertIn("Restart=on-failure", t)
        self.assertIn("NoNewPrivileges=true", t)
        self.assertIn("WantedBy=multi-user.target", t)
        self.assertIn("After=network-online.target", t)


class TestRealmSpec(unittest.TestCase):
    """PackageSpec релизного tar.gz realm (zhboner/realm, musl)."""

    def test_filename_by_arch(self):
        from chimera.modules import mieru_cascade_packages as pk
        spec = pk.realm_spec("2.9.6", "x86_64")
        self.assertEqual(spec.filename_builder(),
                         "realm-x86_64-unknown-linux-musl.tar.gz")
        spec_arm = pk.realm_spec("2.9.6", "aarch64")
        self.assertEqual(spec_arm.filename_builder(),
                         "realm-aarch64-unknown-linux-musl.tar.gz")

    def test_mirrors_canon(self):
        from chimera.modules import mieru_cascade_packages as pk
        spec = pk.realm_spec("2.9.6", "x86_64")
        urls = spec.mirror_urls_builder(filename="whatever")
        joined = " ".join(urls)
        # живые для релизных ассетов: github releases + gh-proxy
        self.assertIn("github.com/zhboner/realm/releases/download/"
                      "v2.9.6/realm-x86_64-unknown-linux-musl.tar.gz", joined)
        self.assertIn("gh-proxy", joined)
        # канон jsDelivr идёт первым семейством (быстрый 404 → перебор дальше)
        self.assertTrue(urls[0].startswith("https://cdn.jsdelivr.net/gh/"
                                           "zhboner/realm@"))

    def test_min_size(self):
        from chimera.modules import mieru_cascade_packages as pk
        spec = pk.realm_spec("2.9.6", "x86_64")
        self.assertGreaterEqual(spec.min_size, 500_000)

    def test_post_install_extracts_elf(self):
        from chimera.modules import mieru_cascade_packages as pk
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "pkg.tar.gz"
            dests = [Path(td) / "out"]
            fake = b"\x7fELF" + b"\x00" * 64
            with tarfile.open(src, "w:gz") as tf:
                info = tarfile.TarInfo("realm")
                info.size = len(fake)
                tf.addfile(info, io.BytesIO(fake))
            ok = pk._post_install_realm_tarball(src, dests)
            self.assertTrue(ok)
            out = dests[0] / "realm"
            self.assertTrue(out.exists())
            self.assertTrue(out.read_bytes().startswith(b"\x7fELF"))

    def test_post_install_no_realm_member(self):
        from chimera.modules import mieru_cascade_packages as pk
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "pkg.tar.gz"
            with tarfile.open(src, "w:gz") as tf:
                data = b"junk"
                info = tarfile.TarInfo("readme.txt")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            ok = pk._post_install_realm_tarball(src, [Path(td) / "out"])
            self.assertFalse(ok)

    def test_post_install_not_elf(self):
        from chimera.modules import mieru_cascade_packages as pk
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "pkg.tar.gz"
            fake = b"NOTELF" * 10
            with tarfile.open(src, "w:gz") as tf:
                info = tarfile.TarInfo("realm")
                info.size = len(fake)
                tf.addfile(info, io.BytesIO(fake))
            ok = pk._post_install_realm_tarball(src, [Path(td) / "out"])
            self.assertFalse(ok)


class TestApplyRealm(unittest.TestCase):
    """apply_realm: транзакционность + конфликты портов (нюанс-3)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self._patches = [
            patch.object(rmod, "_REALM_CONF", self.tmp / "realm.toml"),
            patch.object(rmod, "_REALM_UNIT", self.tmp / "realm.service"),
            patch.object(rmod, "_install_realm", return_value=True),
            patch.object(rmod, "_register_realm_ports", return_value=True),
            patch.object(rmod, "state_save"),
            patch("chimera.modules.mieru_cascade._teardown_other_modes"),
            patch("chimera.modules.mieru._check_time_sync",
                  return_value=(True, "NTP синхронизирован")),
            patch("chimera.modules.mieru._pause"),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def _run_mock(self, cmds):
        """_run-мок: cmds — dict по первой команде после systemctl."""
        calls = []

        def fake_run(cmd, capture=False, check=False, timeout=None):
            calls.append(list(cmd))
            key = " ".join(cmd[:2])
            return cmds.get(key, _run_ok(""))

        return calls, fake_run

    def test_apply_happy_path(self):
        st = _mk_st(listen=(2012, 2012))
        calls, fake = self._run_mock({
            "systemctl is-active": _run_ok("active"),
        })
        with patch.object(rmod, "_run", side_effect=fake), \
                patch("sys.stdout", new_callable=io.StringIO):
            ok = rmod.apply_realm(st)
        self.assertTrue(ok)
        self.assertTrue(st["realm"]["applied"])
        joined = [" ".join(c) for c in calls]
        self.assertIn("systemctl enable mieru-cascade-realm", joined)
        self.assertIn("systemctl restart mieru-cascade-realm", joined)
        # нюанс-3: прежний режим погашен ДО старта realm
        mieru_cascade._teardown_other_modes.assert_called_once()
        self.assertEqual(
            mieru_cascade._teardown_other_modes.call_args.kwargs.get("keep"),
            "realm")
        # конфиги записаны
        self.assertTrue((self.tmp / "realm.toml").exists())
        self.assertTrue((self.tmp / "realm.service").exists())

    def test_apply_unit_dead(self):
        st = _mk_st(listen=(2012, 2012))
        calls, fake = self._run_mock({
            "systemctl is-active": _run_ok("failed"),
            "journalctl -u": _run_ok("some error"),
        })
        with patch.object(rmod, "_run", side_effect=fake), \
                patch("sys.stdout", new_callable=io.StringIO):
            ok = rmod.apply_realm(st)
        self.assertFalse(ok)
        self.assertFalse(st["realm"]["applied"])

    def test_apply_no_exits(self):
        st = _mk_st(exits=[])
        with patch("sys.stdout", new_callable=io.StringIO):
            ok = rmod.apply_realm(st)
        self.assertFalse(ok)

    def test_apply_range_too_wide(self):
        st = _mk_st(listen=(2012, 2012 + 100))
        with patch("sys.stdout", new_callable=io.StringIO):
            ok = rmod.apply_realm(st)
        self.assertFalse(ok)


class TestRegisterRealmPorts(unittest.TestCase):
    """Регистрация listen-диапазона: конфликты + предложение стоп mita."""

    def setUp(self):
        self._patches = [
            patch.object(rmod, "port_unregister_range"),
            patch.object(rmod, "port_register_range"),
            patch.object(rmod, "ufw_open_port_range"),
            patch.object(rmod, "proto_ask", return_value=""),
            patch.object(rmod, "_run", return_value=_run_ok("active")),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def test_register_ok(self):
        rmod.port_register_range.return_value = (True, "")
        with patch("chimera.modules.mieru._ufw_is_active",
                   return_value=True):
            ok = rmod._register_realm_ports(_mk_st())
        self.assertTrue(ok)
        rmod.port_register_range.assert_called_once_with(
            "mieru_cascade", 2012, 2014, "tcp",
            comment="mieru-cascade realm listen (Entry→Exit L4)")
        rmod.ufw_open_port_range.assert_called_once()

    def test_register_conflict_mita_stopped_on_confirm(self):
        # нюанс-3: конфликт с mita → юзер согласился остановить mita
        rmod.port_register_range.side_effect = [
            (False, "занят: mita (listener)"), (True, "")]

        cmds = []

        def fake_run(cmd, capture=False, check=False, timeout=None):
            cmds.append(list(cmd))
            return _run_ok("active")

        with patch.object(rmod, "_run", side_effect=fake_run), \
                patch.object(rmod, "proto_ask", return_value="y"), \
                patch("chimera.modules.mieru._ufw_is_active",
                      return_value=True):
            ok = rmod._register_realm_ports(_mk_st())
        self.assertTrue(ok)
        joined = [" ".join(c) for c in cmds]
        self.assertIn("systemctl disable --now mita", joined)

    def test_register_conflict_declined(self):
        rmod.port_register_range.return_value = (False, "занят: другой")
        with patch.object(rmod, "proto_ask", return_value="n"), \
                patch("chimera.modules.mieru._ufw_is_active",
                      return_value=True), \
                patch("sys.stdout", new_callable=io.StringIO):
            ok = rmod._register_realm_ports(_mk_st())
        self.assertFalse(ok)


class TestStopRealm(unittest.TestCase):
    """Деактивация: disable --now + освобождение портов."""

    def test_stop_realm(self):
        cmds = []

        def fake_run(cmd, capture=False, check=False, timeout=None):
            cmds.append(list(cmd))
            return _run_ok("")

        st = _mk_st(applied=True)
        with patch.object(rmod, "_run", side_effect=fake_run), \
                patch.object(rmod, "_release_realm_ports") as rel, \
                patch.object(rmod, "state_save"):
            rmod.stop_realm(st)
        joined = [" ".join(c) for c in cmds]
        self.assertIn("systemctl disable --now mieru-cascade-realm", joined)
        rel.assert_called_once()
        self.assertFalse(st["realm"]["applied"])

    def test_release_realm_ports_range(self):
        with patch.object(rmod, "ufw_close_port_range") as ufw, \
                patch.object(rmod, "port_unregister_range") as unreg:
            rmod._release_realm_ports(_mk_st())
        ufw.assert_called_once_with(2012, 2014, "tcp", "mieru_cascade")
        unreg.assert_called_once_with("mieru_cascade", 2012, 2014, "tcp")


class TestRealmHealth(unittest.TestCase):
    """Гистерезис + регенерация TOML при смене живого состава."""

    def test_down_after_two_fails_and_regen(self):
        st = _mk_st(listen=(2012, 2012), applied=True)
        with patch.object(rmod, "_probe_exit_tcp", return_value=None), \
                patch.object(rmod, "state_save"), \
                patch.object(rmod, "_regen_and_restart") as regen:
            r1 = rmod.realm_health(st)
            # первый фейл — ещё не DOWN (гистерезис 2)
            self.assertIsNone(st["realm"]["exits"][0]["healthy"])
            self.assertFalse(r1["rebalanced"])
            r2 = rmod.realm_health(st)
        e = st["realm"]["exits"][0]
        # второй — DOWN + регенерация TOML
        self.assertIs(e["healthy"], False)
        self.assertTrue(r2["rebalanced"])
        regen.assert_called_once()

    def test_alive_no_regen(self):
        # первый замер живого (None→True) — смена состава → regen;
        # последующие стабильные пробы — без regen
        st = _mk_st(listen=(2012, 2012), applied=True)
        st["realm"]["exits"][0]["healthy"] = True
        with patch.object(rmod, "_probe_exit_tcp", return_value=25), \
                patch.object(rmod, "state_save"), \
                patch.object(rmod, "_regen_and_restart") as regen:
            r = rmod.realm_health(st)
        self.assertTrue(st["realm"]["exits"][0]["healthy"])
        self.assertEqual(st["realm"]["exits"][0]["latency_ms"], 25)
        self.assertFalse(r["rebalanced"])
        regen.assert_not_called()

    def test_not_applied_no_probes(self):
        st = _mk_st(applied=False)
        with patch.object(rmod, "_probe_exit_tcp") as probe:
            r = rmod.realm_health(st)
        probe.assert_not_called()
        self.assertEqual(r["checked"], 0)


class TestRealmLinks(unittest.TestCase):
    """Клиентская выдача: адрес Entry + listen-порты + blob пресета."""

    def test_links_use_entry_addr_and_listen_ports(self):
        st = _mk_st(listen=(2012, 2012), applied=True)
        buf = io.StringIO()
        with patch("chimera.modules.mieru._effective_client_addr",
                   return_value="203.0.113.7"), \
                patch("chimera.modules.mieru._print_qr"), \
                patch("chimera.modules.mieru._print_link_pairs_outside") as pr, \
                patch.object(rmod, "os") as mos, \
                patch("chimera.modules.mieru._pause"):
            with patch("sys.stdout", new=buf):
                rmod._show_realm_links(st)
        pairs = pr.call_args.args[0]
        karing = pairs[0][1]
        self.assertIn("mierus://u1:p1@203.0.113.7", karing)
        self.assertIn("port=2012", karing)
        neko = pairs[0][2]
        self.assertIn("u1:p1@203.0.113.7:2012", neko)
        self.assertIn("server_ports=2012-2012", neko)
        out = buf.getvalue()
        # blob обфускации basic присутствует в ссылках
        self.assertIn("traffic-pattern=", karing)
        self.assertIn("NTP", out)

    def test_links_no_users(self):
        st = _mk_st(users=[])
        buf = io.StringIO()
        with patch.object(rmod, "os"), \
                patch("chimera.modules.mieru._pause"):
            with patch("sys.stdout", new=buf):
                rmod._show_realm_links(st)
        self.assertIn("Пользователей нет", buf.getvalue())


class TestRealmMenuSmoke(unittest.TestCase):
    """Дым подменю: Q → False (выход в диспетчер)."""

    def test_menu_quit(self):
        with patch.object(rmod, "state_load", return_value=_mk_st(applied=True)), \
                patch.object(rmod, "proto_ask", return_value="q"), \
                patch.object(rmod, "_run", return_value=_run_ok("inactive")), \
                patch.object(rmod, "os"), \
                patch("chimera.modules.mieru._check_time_sync",
                      return_value=(True, "NTP ok")), \
                patch("sys.stdout", new_callable=io.StringIO):
            rc = rmod.do_realm_menu()
        self.assertIs(rc, False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
