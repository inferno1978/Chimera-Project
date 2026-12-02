#!/usr/bin/env python3
"""
tests/test_telemt_pq_check.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/telemt_pq_check.py — PQ/SNI-маркер-чекер
(порт proxy_checker.py из MTPROTO_FIX_By_MEKO).

Покрывает:
  1.  decode_secret_sni — ee-секрет с доменом / без домена / dd / мусор.
  2.  parse_proxy_link — tg://proxy|webproxy|socks / t.me — kind и SNI из secret.
  3.  _parse_host_port / split_inputs / normalize.
  4.  verdict_of / summarize — ок / danger / partial / fail / unknown.
  5.  classify_failure / parse_field / _cert_cn / extract_cert_details.
  6.  current_faketls_domains — tls_domain + tls_domains (одно/многострочно),
      дедупликация, срез порта, отсутствие файла.
  7.  openssl-детект (кэш, env-override, PQ-умение).
  8.  check_ip — PQ-путь и путь старого openssl (маркер по Temp Key).
  9.  render_table / render_domain / _pad / _vis_len.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import telemt_pq_check as pq


def _ee_secret(domain: str, key: str = "11" * 16) -> str:
    """ee + 16 байт ключа + домен в hex."""
    return "ee" + key + domain.encode("ascii").hex()


class TestDecodeSecretSni(unittest.TestCase):

    def test_ee_with_domain(self):
        dom, key = pq.decode_secret_sni(_ee_secret("example.com"))
        self.assertEqual(dom, "example.com")
        self.assertEqual(key, "11" * 16)

    def test_ee_without_domain(self):
        # только ee + 16 байт ключа (34 hex-символа) — домена нет
        dom, key = pq.decode_secret_sni("ee" + "ab" * 16)
        self.assertIsNone(dom)
        self.assertEqual(key, "ab" * 16)

    def test_ee_short_secret(self):
        dom, key = pq.decode_secret_sni("eeab")
        self.assertIsNone(dom)
        self.assertEqual(key, "ab")   # неполный ключ, но не падаем

    def test_dd_secret_no_domain(self):
        dom, key = pq.decode_secret_sni("dd" + "cd" * 16)
        self.assertIsNone(dom)
        self.assertEqual(key, "cd" * 16)

    def test_bare_key(self):
        dom, key = pq.decode_secret_sni("aabb" * 8)
        self.assertIsNone(dom)
        self.assertEqual(key, "aabb" * 8)

    def test_garbage(self):
        self.assertEqual(pq.decode_secret_sni("zz"), (None, None))
        self.assertEqual(pq.decode_secret_sni(""), (None, None))
        self.assertEqual(pq.decode_secret_sni("ee1"), (None, None))  # нечётная длина


class TestParseProxyLink(unittest.TestCase):

    def test_tg_proxy_link_with_sni(self):
        sec = _ee_secret("sni.example.org")
        host, port, kind, sni = pq.parse_proxy_link(
            f"tg://proxy?server=203.0.113.10&port=443&secret={sec}")
        self.assertEqual(host, "203.0.113.10")
        self.assertEqual(port, "443")
        self.assertEqual(kind, "mtproto")
        self.assertEqual(sni, "sni.example.org")

    def test_tg_proxy_default_port(self):
        sec = _ee_secret("x.example")
        host, port, kind, sni = pq.parse_proxy_link(
            f"tg://proxy?server=1.2.3.4&secret={sec}")
        self.assertEqual(port, "443")

    def test_webproxy(self):
        host, port, kind, sni = pq.parse_proxy_link(
            "tg://webproxy?server=example.com")
        self.assertEqual(kind, "web")
        self.assertEqual(port, "443")
        self.assertIsNone(sni)

    def test_socks(self):
        host, port, kind, sni = pq.parse_proxy_link(
            "tg://socks?server=1.2.3.4&port=1080&user=a&pass=b")
        self.assertEqual(kind, "socks")
        self.assertEqual(port, "1080")

    def test_tme_link(self):
        sec = _ee_secret("m.example")
        host, port, kind, sni = pq.parse_proxy_link(
            f"https://t.me/proxy?server=example.com&port=8443&secret={sec}")
        self.assertEqual(host, "example.com")
        self.assertEqual(port, "8443")
        self.assertEqual(kind, "mtproto")
        self.assertEqual(sni, "m.example")

    def test_not_a_link(self):
        self.assertEqual(pq.parse_proxy_link("example.com"), (None, None, None, None))
        self.assertEqual(pq.parse_proxy_link(""), (None, None, None, None))


class TestHostPortSplit(unittest.TestCase):

    def test_host_port(self):
        self.assertEqual(pq._parse_host_port("example.com:443"), ("example.com", "443"))
        self.assertEqual(pq._parse_host_port("1.2.3.4:8443"), ("1.2.3.4", "8443"))

    def test_no_port(self):
        self.assertEqual(pq._parse_host_port("example.com"), ("example.com", "443"))

    def test_ipv6_brackets(self):
        self.assertEqual(pq._parse_host_port("[::1]:443"), ("::1", "443"))
        self.assertEqual(pq._parse_host_port("[::1]"), ("::1", "443"))

    def test_ipv6_bare(self):
        self.assertEqual(pq._parse_host_port("::1"), ("::1", "443"))

    def test_bad_port_kept_as_host(self):
        host, port = pq._parse_host_port("example.com:abc")
        self.assertEqual(port, "443")


class TestSplitInputs(unittest.TestCase):

    def test_spaces_and_commas(self):
        self.assertEqual(pq.split_inputs(["a.ru b.ru, c.ru"]), ["a.ru", "b.ru", "c.ru"])

    def test_semicolons(self):
        self.assertEqual(pq.split_inputs(["a.ru;b.ru"]), ["a.ru", "b.ru"])

    def test_dedup(self):
        self.assertEqual(pq.split_inputs(["a.ru A.ru, a.ru"]), ["a.ru"])

    def test_link_not_split(self):
        out = pq.split_inputs(["tg://proxy?server=1.2.3.4&port=443&secret=ee12"])
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0].startswith("tg://"))

    def test_empty(self):
        self.assertEqual(pq.split_inputs(["", "  "]), [])


class TestNormalize(unittest.TestCase):

    def test_url(self):
        self.assertEqual(pq.normalize("https://a.ru/x?y=1"), "a.ru")
        self.assertEqual(pq.normalize("http://a.ru#frag"), "a.ru")
        self.assertEqual(pq.normalize("  a.ru:443 "), "a.ru:443")


class TestVerdicts(unittest.TestCase):

    def _res(self, ips):
        return {"ips": ips}

    def test_ok(self):
        code, label, color = pq.verdict_of(self._res(
            [{"pq_supported": True, "has_marker": False}]))
        self.assertEqual(code, "ok")
        self.assertEqual(label, "ХОРОШИЙ")

    def test_danger(self):
        code, label, _ = pq.verdict_of(self._res(
            [{"pq_supported": False, "has_marker": True}]))
        self.assertEqual(code, "danger")
        self.assertEqual(label, "ПЛОХОЙ")

    def test_partial(self):
        code, _, _ = pq.verdict_of(self._res(
            [{"pq_supported": True}, {"pq_supported": False, "has_marker": True}]))
        self.assertEqual(code, "partial")

    def test_no_pq_without_marker(self):
        code, label, _ = pq.verdict_of(self._res(
            [{"pq_supported": False, "has_marker": False}]))
        self.assertEqual(code, "no_pq")
        self.assertEqual(label, "ОК (без PQ)")

    def test_fail_no_ips(self):
        code, label, _ = pq.verdict_of({"ips": []})
        self.assertEqual(code, "fail")

    def test_fail_all_error(self):
        code, _, _ = pq.verdict_of(self._res([{"error": True}]))
        self.assertEqual(code, "fail")

    def test_unknown_skipped(self):
        code, label, _ = pq.verdict_of({"ips": [{}], "pq_skipped": True})
        self.assertEqual(code, "unknown")


class TestSummarize(unittest.TestCase):

    def test_counts_and_name(self):
        res = {"ips": [{"pq_supported": True}, {"pq_supported": True}],
               "host": "a.ru", "port": "443", "kind": None, "cert_cn": ""}
        s = pq.summarize("a.ru", res)
        self.assertEqual(s["verdict"], "ok")
        self.assertEqual(s["ips_checked"], 2)
        self.assertEqual(s["ips_total"], 2)
        self.assertEqual(s["label_name"], "a.ru [2 IP]")

    def test_kind_label(self):
        res = {"ips": [{"pq_supported": True}], "host": "x", "port": "443",
               "kind": "web", "cert_cn": ""}
        s = pq.summarize("x", res)
        self.assertIn("WEB", s["label_name"])


class TestClassifyFailure(unittest.TestCase):

    def test_client_no_pq(self):
        lvl, msg = pq.classify_failure(f"gid_cb error {pq.REQUIRED_GROUP}")
        self.assertEqual(lvl, "client")
        self.assertIn("3.5", msg)

    def test_blocked(self):
        self.assertEqual(pq.classify_failure("Connection refused")[0], "blocked")
        self.assertEqual(pq.classify_failure("BIO_connect fail")[0], "blocked")
        self.assertEqual(pq.classify_failure("TIMEOUT")[0], "blocked")

    def test_server_handshake(self):
        lvl, _ = pq.classify_failure("handshake failure")
        self.assertEqual(lvl, "server")

    def test_unknown(self):
        self.assertIsNone(pq.classify_failure("some other output"))


class TestParseFields(unittest.TestCase):

    _BRIEF = ("CONNECTION ESTABLISHED\n"
              "Protocol version: TLSv1.3\n"
              "Ciphersuite: TLS_AES_256_GCM_SHA384\n"
              "Peer Temp Key: X25519MLKEM768, 1184 bits\n"
              "Verification: OK\n")

    def test_parse_field(self):
        self.assertEqual(pq.parse_field(self._BRIEF, "Protocol version"), "TLSv1.3")
        self.assertEqual(pq.parse_field(self._BRIEF, "Peer Temp Key"),
                         "X25519MLKEM768, 1184 bits")
        self.assertEqual(pq.parse_field(self._BRIEF, "Nope"), "")

    def test_parse_field_full_case_insensitive(self):
        self.assertEqual(
            pq.parse_field_full("not before: Jul 1 00:00:00 2026 GMT", "Not Before"),
            "Jul 1 00:00:00 2026 GMT")

    def test_cert_cn(self):
        self.assertEqual(pq._cert_cn("subject=CN=example.com"), "example.com")

    def test_extract_cert_details(self):
        full = ("subject=CN=a.ru\nissuer=C=US, CN=le\n"
                "Protocol : TLSv1.3\n"
                "Not Before: Jan 1 00:00:00 2026 GMT\n"
                "Not After : Jan 1 00:00:00 2027 GMT\n")
        d = pq.extract_cert_details(full)
        self.assertEqual(d["subject"], "CN=a.ru")
        self.assertEqual(d["issuer"], "C=US, CN=le")
        self.assertEqual(d["protocol"], "TLSv1.3")
        self.assertEqual(d["not_before"], "Jan 1 00:00:00 2026 GMT")
        self.assertEqual(d["not_after"], "Jan 1 00:00:00 2027 GMT")


class TestCurrentFaketlsDomains(unittest.TestCase):

    def _write(self, tmp, body):
        p = Path(tmp) / "telemt.toml"
        p.write_text(body)
        return p

    def test_primary_and_array_single_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, '[censorship]\ntls_domain = "a.ru"\n'
                                  'tls_domains = ["b.ru", "c.ru:443"]\n')
            self.assertEqual(pq.current_faketls_domains(p), ["a.ru", "b.ru", "c.ru"])

    def test_multiline_array(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, '[censorship]\ntls_domain = "a.ru"\n'
                                  'tls_domains = [\n  "b.ru",\n  "c.ru",\n]\n')
            self.assertEqual(pq.current_faketls_domains(p), ["a.ru", "b.ru", "c.ru"])

    def test_dedup_and_port_cut(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, 'tls_domain = "a.ru:443"\n'
                                  'tls_domains = ["A.ru", "b.ru"]\n')
            self.assertEqual(pq.current_faketls_domains(p), ["a.ru", "b.ru"])

    def test_no_file(self):
        self.assertEqual(pq.current_faketls_domains(Path("/nonexistent/x.toml")), [])

    def test_only_primary(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, '[censorship]\ntls_domain = "only.ru"\n')
            self.assertEqual(pq.current_faketls_domains(p), ["only.ru"])


class TestOpensslDetect(unittest.TestCase):

    def setUp(self):
        pq.reset_openssl_cache()

    def tearDown(self):
        pq.reset_openssl_cache()

    def test_env_override_existing_pq(self):
        with patch.object(pq, "_supports_pq", return_value=True), \
             patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True):
            pq._openssl_cache = None
            import os
            with patch.dict(os.environ, {pq._OPENSSL_ENV: "/opt/x/openssl"}):
                path, has = pq.get_openssl()
        self.assertEqual(path, "/opt/x/openssl")
        self.assertTrue(has)

    def test_fallback_no_pq(self):
        with patch.object(pq, "_supports_pq", return_value=False), \
             patch("os.path.isfile", return_value=True), \
             patch("os.access", return_value=True):
            pq._openssl_cache = None
            path, has = pq.get_openssl()
        self.assertEqual(path, "/opt/openssl-3.5/bin/openssl")
        self.assertFalse(has)

    def test_cache_hit(self):
        pq._openssl_cache = ("/cached/bin", True)
        self.assertEqual(pq.get_openssl(), ("/cached/bin", True))
        pq._openssl_cache = None


class TestCheckIp(unittest.TestCase):

    def test_pq_supported(self):
        with patch.object(pq, "get_openssl", return_value=("/o", True)), \
             patch.object(pq, "run_openssl",
                          return_value="CONNECTION ESTABLISHED\n"
                                       "Protocol version: TLSv1.3\n"
                                       "Ciphersuite: X\n"):
            r = pq.check_ip("1.2.3.4", "443", "a.ru")
        self.assertTrue(r["pq_supported"])
        self.assertFalse(r["has_marker"])
        self.assertEqual(r["proto"], "TLSv1.3")

    def test_marker_x25519(self):
        calls = {"n": 0}

        def fake_run(args, stdin=b""):
            calls["n"] += 1
            if "-groups" in args:      # PQ-проба провалилась
                return "handshake failure"
            return ("CONNECTION ESTABLISHED\n"
                    "Protocol version: TLSv1.3\n"
                    "Peer Temp Key: X25519, 253 bits\n")

        with patch.object(pq, "get_openssl", return_value=("/o", True)), \
             patch.object(pq, "run_openssl", side_effect=fake_run):
            r = pq.check_ip("1.2.3.4", "443", "a.ru")
        self.assertFalse(r["pq_supported"])
        self.assertTrue(r["has_marker"])     # чистый X25519 = маркер
        self.assertEqual(calls["n"], 2)

    def test_old_openssl_marker_by_temp_key(self):
        with patch.object(pq, "get_openssl", return_value=("/o", False)), \
             patch.object(pq, "run_openssl",
                          return_value="CONNECTION ESTABLISHED\n"
                                       "Peer Temp Key: X25519, 253 bits\n"):
            r = pq.check_ip("1.2.3.4", "443", "a.ru")
        self.assertTrue(r["pq_skipped"])
        self.assertTrue(r["has_marker"])

    def test_old_openssl_hybrid_key_no_marker(self):
        with patch.object(pq, "get_openssl", return_value=("/o", False)), \
             patch.object(pq, "run_openssl",
                          return_value="CONNECTION ESTABLISHED\n"
                                       "Peer Temp Key: X25519MLKEM768, 1184 bits\n"):
            r = pq.check_ip("1.2.3.4", "443", "a.ru")
        self.assertTrue(r["pq_skipped"])
        self.assertFalse(r["has_marker"])


class TestRender(unittest.TestCase):

    def test_vis_len_ansi(self):
        self.assertEqual(pq._vis_len(f"{pq.RED}abc{pq.NC}"), 3)

    def test_pad(self):
        self.assertEqual(pq._pad("ab", 5), "ab   ")
        self.assertEqual(pq._pad("abcdef", 3), "abcdef")

    def test_render_table_bad_and_good(self):
        summaries = [
            pq.summarize("good.ru", {"ips": [{"pq_supported": True}],
                                      "host": "good.ru", "port": "443",
                                      "kind": None, "cert_cn": ""}),
            pq.summarize("bad.ru", {"ips": [{"pq_supported": False, "has_marker": True}],
                                    "host": "bad.ru", "port": "443",
                                    "kind": None, "cert_cn": ""}),
        ]
        out = "\n".join(pq.render_table(summaries))
        self.assertIn("СВОДКА", out)
        self.assertIn("ИТОГ: ЕСТЬ РИСК БЛОКИРОВКИ", out)
        self.assertIn("bad.ru", out)

    def test_render_table_all_ok(self):
        s = pq.summarize("a.ru", {"ips": [{"pq_supported": True}], "host": "a.ru",
                                     "port": "443", "kind": None, "cert_cn": ""})
        self.assertIn("РИСКА НЕТ", "\n".join(pq.render_table([s])))

    def test_render_domain_ok(self):
        res = {"host": "a.ru", "port": "443", "kind": None,
               "ips": [{"pq_supported": True, "has_marker": False,
                         "ip": "1.2.3.4", "proto": "TLSv1.3", "cipher": "X"}],
               "pq_ok": True, "pq_proto": "TLSv1.3", "pq_cipher": "X",
               "std_ok": True, "ips_raw": ["1.2.3.4"]}
        out = "\n".join(pq.render_domain("a.ru", res, verbose=1))
        self.assertIn("ДОМЕН БЕЗОПАСЕН", out)
        self.assertIn("PQ OK", out)

    def test_render_domain_danger(self):
        res = {"host": "b.ru", "port": "443", "kind": None,
               "ips": [{"pq_supported": False, "has_marker": True,
                         "ip": "1.2.3.4", "proto": "TLSv1.3", "cipher": "X",
                         "temp_key": "X25519, 253 bits"}],
               "ips_raw": ["1.2.3.4"]}
        out = "\n".join(pq.render_domain("b.ru", res, verbose=1))
        self.assertIn("ДОМЕН ПЛОХОЙ", out)
        self.assertIn("маркер ДА", out)

    def test_render_domain_fail(self):
        out = "\n".join(pq.render_domain("c.ru", {"ips": [], "reason": "dns fail",
                                                  "host": "c.ru", "port": "443"}))
        self.assertIn("проверить не удалось", out)


class TestThrottle(unittest.TestCase):

    def test_throttle_serializes(self):
        import time
        pq._last_call = time.monotonic() - 10        # давно — спать не надо
        start = time.monotonic()
        pq._throttle()
        self.assertLess(time.monotonic() - start, 0.5)
        pq._last_call = 0.0


if __name__ == "__main__":
    unittest.main(verbosity=2)
