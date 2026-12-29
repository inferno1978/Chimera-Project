"""Unit-тесты v4-only egress mita (инцидент 29-30.12.2026).

Dual-stack нода (RU2): mita (Go) dial'ит AAAA-цели первыми (RFC 6724),
ТСПУ пропускает handshake к YouTube/Google-v6, но режет данные —
connect() «успешен», Go не фоллбэчится на v4, каскад не задействован.
Фикс: dnsmasq 127.0.0.2:53 (filter-AAAA, upstream AGH) + bind-mount
resolv.conf в namespace mita. Контракты:
  • GUA-IPv6 есть → конфиги записаны (filter-AAAA / BindReadOnlyPaths),
    dnsmasq-mita включён, mita рестартован ТОЛЬКО при первичной установке;
  • v4-only нода → ничего не пишется и не рестартуется;
  • dnsmasq недоступен и не ставится → честный False без падения apply;
  • повторный apply не рестартует mita (идемпотентность).
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from chimera.modules import mieru_cascade


class TestMitaV4Only(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mita-v4only-test-"))
        self.paths = {
            "_DNSMASQ_MITA_CONF": self.tmp / "dnsmasq-mita.conf",
            "_DNSMASQ_MITA_UNIT": self.tmp / "dnsmasq-mita.service",
            "_MITA_RESOLV_V4ONLY": self.tmp / "mita" / "resolv-v4only.conf",
            "_MITA_DROPIN_DIR": self.tmp / "mita.service.d",
        }
        self._ps = []
        for name, path in self.paths.items():
            self._ps.append(patch.object(mieru_cascade, name, path))

    def tearDown(self):
        for p in self._ps:
            p.stop()
        self._ps = []

    def _activate(self, ip_stdout="inet6 2a12:bec4:1280:50::2/64",
                  with_run=True):
        """Стартует патчи путей (+ опционально _run) ровно один раз."""
        cmds = []

        def fake_run(cmd, capture=False, check=False, timeout=None):
            cmds.append(list(cmd))
            m = MagicMock(returncode=0, stdout="", stderr="")
            if cmd[:3] == ["ip", "-6", "addr"]:
                m.stdout = ip_stdout
            return m

        if with_run:
            self._ps.append(patch.object(mieru_cascade, "_run", fake_run))
        for p in self._ps:
            p.start()
        return cmds

    def test_dual_stack_writes_all_files(self):
        cmds = self._activate()
        self.assertTrue(mieru_cascade._mita_v4only_ensure({}))
        conf = self.paths["_DNSMASQ_MITA_CONF"].read_text()
        self.assertIn("filter-AAAA", conf)
        self.assertIn("listen-address=127.0.0.2", conf)
        self.assertIn("server=127.0.0.1#53", conf)
        unit = self.paths["_DNSMASQ_MITA_UNIT"].read_text()
        self.assertIn("dnsmasq-mita.conf", unit)
        resolv = self.paths["_MITA_RESOLV_V4ONLY"].read_text()
        self.assertIn("nameserver 127.0.0.2", resolv)
        dropin = (self.paths["_MITA_DROPIN_DIR"] / "v4only.conf").read_text()
        self.assertIn(
            "BindReadOnlyPaths=/etc/mita/resolv-v4only.conf:/etc/resolv.conf",
            dropin)
        self.assertIn("PrivateMounts=yes", dropin)
        joined = " ".join(" ".join(c) for c in cmds)
        self.assertIn("dnsmasq-mita.service", joined)
        self.assertIn("daemon-reload", joined)

    def test_v4_only_host_skipped(self):
        self._activate(ip_stdout="inet6 fe80::5054:ff:fe10:4968/64")
        self.assertTrue(mieru_cascade._mita_v4only_ensure({}))
        self.assertFalse(self.paths["_DNSMASQ_MITA_CONF"].exists(),
                         "на v4-only ноде ничего не пишем")
        self.assertFalse(
            (self.paths["_MITA_DROPIN_DIR"] / "v4only.conf").exists())

    def test_ula_not_counted_as_gua(self):
        self._activate(ip_stdout="inet6 fd66:66:82::1/64 scope global")
        self.assertTrue(mieru_cascade._mita_v4only_ensure({}))
        self.assertFalse(self.paths["_DNSMASQ_MITA_CONF"].exists(),
                         "ULA fd00::/8 — не GUA, v4-only сценарий")

    def test_mita_restarted_only_on_first_install(self):
        self._activate(with_run=False)
        with patch.object(mieru_cascade, "_run") as run_mock:
            run_mock.return_value = MagicMock(returncode=0,
                                              stdout="inet6 2a12:bec4:1280:50::2/64",
                                              stderr="")
            mieru_cascade._mita_v4only_ensure({})
            restarts = [c for c in run_mock.call_args_list
                        if "restart" in c.args[0]
                        and c.args[0][-1:] == ["mita.service"]]
            self.assertEqual(len(restarts), 1, "первая установка — рестарт")
            mieru_cascade._mita_v4only_ensure({})
            restarts2 = [c for c in run_mock.call_args_list
                         if "restart" in c.args[0]
                         and c.args[0][-1:] == ["mita.service"]]
            self.assertEqual(len(restarts2), 1,
                             "повторный apply не рестартует")

    def test_dnsmasq_missing_install_fails_clean(self):
        self._activate()
        with patch.object(mieru_cascade.shutil, "which", return_value=None):
            self.assertFalse(mieru_cascade._mita_v4only_ensure({}),
                             "dnsmasq не поставился — честный False")
        self.assertFalse(
            (self.paths["_MITA_DROPIN_DIR"] / "v4only.conf").exists(),
            "без dnsmasq drop-in не ставим")

    def test_gua_probe_fail_is_safe_skip(self):
        # ip -6 addr падает (rc!=0) → считаем v4-only → безопасный пропуск
        self._activate(with_run=False)
        with patch.object(mieru_cascade, "_run") as run_mock:
            run_mock.return_value = MagicMock(returncode=1, stdout="",
                                              stderr="")
            self.assertTrue(mieru_cascade._mita_v4only_ensure({}))
        self.assertFalse(self.paths["_DNSMASQ_MITA_CONF"].exists())


if __name__ == "__main__":
    unittest.main()
