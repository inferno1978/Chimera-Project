#!/usr/bin/env python3
"""
tests/test_telemt_caddy_pq.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/telemt_caddy_pq.py — Caddy PQ-заглушка SelfSteal
(порт proxys/caddy_pq.sh из MTPROTO_FIX_By_MEKO).
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import telemt_caddy_pq as cq


def _ok_sh():
    return cq.subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")


class TestDomainValid(unittest.TestCase):

    def test_valid(self):
        self.assertTrue(cq.is_valid_domain("example.com"))
        self.assertTrue(cq.is_valid_domain("a.b.example.com"))
        self.assertTrue(cq.is_valid_domain("mysite.duckdns.org"))

    def test_invalid(self):
        self.assertFalse(cq.is_valid_domain(""))
        self.assertFalse(cq.is_valid_domain("http://example.com"))
        self.assertFalse(cq.is_valid_domain("-bad.com"))
        self.assertFalse(cq.is_valid_domain("bad..com"))
        self.assertFalse(cq.is_valid_domain("x" * 300))


class TestVersion(unittest.TestCase):

    def test_ok_versions(self):
        self.assertTrue(cq._version_ok("2.10"))
        self.assertTrue(cq._version_ok("2.10.1"))
        self.assertTrue(cq._version_ok("2.11"))
        self.assertTrue(cq._version_ok("3.0"))

    def test_old_versions(self):
        self.assertFalse(cq._version_ok("2.9"))
        self.assertFalse(cq._version_ok("2.6.4"))
        self.assertFalse(cq._version_ok("2.9.9"))
        self.assertFalse(cq._version_ok("1.0"))
        self.assertFalse(cq._version_ok(""))
        self.assertFalse(cq._version_ok("garbage"))


class TestPortBusy(unittest.TestCase):

    def test_busy_via_ss(self):
        # ss-awk возвращает rc 0 → порт занят
        with patch("shutil.which", return_value="/usr/bin/ss"), \
             patch.object(cq, "_sh", return_value=_ok_sh()):
            self.assertTrue(cq.port_is_busy(8443))

    def test_free_via_ss(self):
        r = cq.subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="")
        with patch("shutil.which", return_value="/usr/bin/ss"), \
             patch.object(cq, "_sh", return_value=r):
            self.assertFalse(cq.port_is_busy(8443))

    def test_no_tools(self):
        with patch("shutil.which", return_value=None):
            self.assertFalse(cq.port_is_busy(8443))


class TestCaddyfileBody(unittest.TestCase):

    def test_body_shape(self):
        body = cq._caddyfile_body("example.com")
        self.assertIn(cq.CADDY_MARKER, body)
        self.assertIn("https://example.com:8443", body)
        self.assertIn("bind 127.0.0.1", body)
        self.assertIn("admin off", body)
        self.assertIn("auto_https off", body)
        self.assertIn("protocols h1 h2", body)
        self.assertIn(f"{cq.CERT_EXPORT_DIR}/example.com/fullchain.pem", body)
        self.assertIn(f"{cq.CERT_EXPORT_DIR}/example.com/privkey.pem", body)
        self.assertIn("file_server", body)


class TestWriteCaddyfile(unittest.TestCase):

    def test_fresh_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(cq, "CADDYFILE", Path(tmp) / "Caddyfile"):
                self.assertTrue(cq.write_caddyfile("example.com", confirm=False))
            text = (Path(tmp) / "Caddyfile").read_text()
            self.assertIn(cq.CADDY_MARKER, text)
            self.assertIn("example.com", text)

    def test_our_file_overwritten_silently(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Caddyfile"
            p.write_text(cq.CADDY_MARKER + "\nold\n")
            with patch.object(cq, "CADDYFILE", p):
                self.assertTrue(cq.write_caddyfile("new.example", confirm=True))
            self.assertIn("new.example", p.read_text())

    def test_foreign_file_aborted(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Caddyfile"
            p.write_text("# чужой рабочий конфиг caddy\n:80 {\n}\n")
            with patch.object(cq, "CADDYFILE", p), \
                 patch("builtins.input", return_value="n"):
                self.assertFalse(cq.write_caddyfile("example.com", confirm=True))
            # файл не тронут
            self.assertIn("чужой", p.read_text())

    def test_foreign_file_backup_on_yes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Caddyfile"
            p.write_text("# чужой\n")
            with patch.object(cq, "CADDYFILE", p), \
                 patch("builtins.input", return_value="y"):
                self.assertTrue(cq.write_caddyfile("example.com", confirm=True))
            self.assertTrue(any(f.name.startswith("Caddyfile.bak.")
                                for f in Path(tmp).iterdir()))
            self.assertIn("example.com", p.read_text())

    def test_stock_package_file_overwritten(self):
        # болванка пакета caddy («:80» + root /usr/share/caddy) — не чужой конфиг
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Caddyfile"
            p.write_text("# The Caddyfile is an easy way to configure your web server.\n"
                         ":80 {\n\troot * /usr/share/caddy\n}\n")
            with patch.object(cq, "CADDYFILE", p):
                self.assertTrue(cq.write_caddyfile("example.com", confirm=True))


class TestCertHook(unittest.TestCase):

    def test_hook_written_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            hook = Path(tmp) / "caddy-certs.sh"
            with patch.object(cq, "RENEW_HOOK", hook):
                self.assertTrue(cq.install_cert_hook())
            self.assertEqual(hook.stat().st_mode & 0o777, 0o755)
            body = hook.read_text()
            self.assertIn("fullchain.pem", body)
            self.assertIn("systemctl restart caddy", body)
            self.assertIn("getent group caddy", body)


class TestExportCert(unittest.TestCase):

    def test_export_copies_and_perms(self):
        with tempfile.TemporaryDirectory() as tmp:
            live = Path(tmp) / "live" / "example.com"
            live.mkdir(parents=True)
            (live / "fullchain.pem").write_text("CERT")
            (live / "privkey.pem").write_text("KEY")
            with patch.object(cq, "CERT_DIR_BASE", Path(tmp) / "live"), \
                 patch.object(cq, "CERT_EXPORT_DIR", Path(tmp) / "export"), \
                 patch.object(cq, "_sh", return_value=_ok_sh()):
                self.assertTrue(cq.export_cert_for_caddy("example.com"))
            dst = Path(tmp) / "export" / "example.com"
            self.assertEqual((dst / "fullchain.pem").read_text(), "CERT")
            self.assertEqual((dst / "privkey.pem").read_text(), "KEY")

    def test_export_missing_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(cq, "CERT_DIR_BASE", Path(tmp) / "live"), \
                 patch.object(cq, "CERT_EXPORT_DIR", Path(tmp) / "export"):
                self.assertFalse(cq.export_cert_for_caddy("gone.example"))

    def test_caddy_group(self):
        # getent нет caddy → root
        r = cq.subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="")
        with patch.object(cq, "_sh", return_value=r):
            self.assertEqual(cq._caddy_group(), "root")
        r2 = cq.subprocess.CompletedProcess(args=[], returncode=0,
                                            stdout="caddy\n", stderr="")
        with patch.object(cq, "_sh", return_value=r2):
            self.assertEqual(cq._caddy_group(), "caddy")


class TestObtainCertificate(unittest.TestCase):

    def test_existing_cert_early_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            live = Path(tmp) / "live" / "a.ru"
            live.mkdir(parents=True)
            (live / "fullchain.pem").write_text("C")
            (live / "privkey.pem").write_text("K")
            with patch.object(cq, "CERT_DIR_BASE", Path(tmp) / "live"):
                self.assertTrue(cq.obtain_certificate("a.ru"))


class TestSiteStub(unittest.TestCase):

    def test_stub_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(cq, "SITE_DIR", Path(tmp) / "site"):
                cq.create_site_stub()
            idx = Path(tmp) / "site" / "index.html"
            self.assertTrue(idx.exists())
            self.assertIn("It works!", idx.read_text())


class TestTelemtDomain(unittest.TestCase):

    def test_tls_domain_from_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "telemt.toml"
            p.write_text('[censorship]\ntls_domain = "my.ru:443"\n')
            with patch.object(cq, "CONFIG_FILE", p):
                self.assertEqual(cq._telemt_tls_domain(), "my.ru")
            self.assertEqual(cq._telemt_tls_domain.__name__, "_telemt_tls_domain")

    def test_no_domain(self):
        with patch.object(cq, "CONFIG_FILE", Path("/nonexistent/t")):
            self.assertEqual(cq._telemt_tls_domain(), "")


class TestStatusLine(unittest.TestCase):

    def test_not_installed(self):
        with patch("shutil.which", return_value=None):
            self.assertIn("не установлен", cq.caddy_pq_status_line())

    def test_installed_active(self):
        ver = cq.subprocess.CompletedProcess(args=[], returncode=0,
                                             stdout="v2.10.1\n", stderr="")
        with patch("shutil.which", return_value="/usr/bin/caddy"), \
             patch.object(cq, "_sh", return_value=_ok_sh()), \
             patch.object(cq, "_caddy_version", return_value="2.10"):
            line = cq.caddy_pq_status_line()
        self.assertIn("активен", line)
        self.assertIn("2.10", line)

    def test_installed_stale_version(self):
        with patch("shutil.which", return_value="/usr/bin/caddy"), \
             patch.object(cq, "_sh", return_value=_ok_sh()), \
             patch.object(cq, "_caddy_version", return_value="2.6"):
            self.assertIn("без PQ", cq.caddy_pq_status_line())


class TestStatus(unittest.TestCase):

    def test_status_shape(self):
        with patch("shutil.which", return_value=None):
            st = cq.caddy_pq_status()
        self.assertIn("version", st)
        self.assertIn("active", st)
        self.assertIn("enabled", st)
        self.assertIn("caddyfile", st)
        self.assertIn("listeners", st)

    def test_listeners_parsed(self):
        ss_out = cq.subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout="LISTEN 0 128 127.0.0.1:8443 0.0.0.0:*\n", stderr="")
        with patch("shutil.which", return_value="/usr/bin/ss"), \
             patch.object(cq, "_sh", return_value=ss_out):
            st = cq.caddy_pq_status()
        self.assertEqual(st["listeners"], ["127.0.0.1:8443"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
