#!/usr/bin/env python3
"""
tests/test_awg_sb_hint.py
───────────────────────────────────────────────────────────────────────────────
Порт bivlked v6.3.10 (#403): Secure-Boot-подсказка к отказу modprobe
(_awgs_sb_modprobe_hint в awg_standalone.py).

Покрывает:
  1. Триггеры: "Key was rejected"/"Required key not available" — сразу;
     "Operation not permitted" — только при включённом SB; прочее — ""
  2. modinfo молчит (модуля нет) — общий хинт
  3. sig_id пуст — модуль не подписан: регистрация не поможет
  4. Подписан + ключ DKMS совпал по серийному номеру (sig_key) — точная
     команда mokutil --import (PEM → DER конверт, mokutil берёт только DER)
  5. Подписан, ключи читаемы, но не совпали — «ключ другой, без команды»
  6. Сверить нечем (openssl молчит) — команда с оговоркой
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from tests.test_awg_expires import _setup_core_in_sysmodules  # noqa: E402


def _run_map(responses):
    """_run-мок: responses — dict {подстрока-команды: stdout}; rc по
    наличию подстроки (нет — rc=1)."""
    def fake_run(cmd, **kw):
        argv = cmd if isinstance(cmd, list) else [cmd]
        s = " ".join(str(a) for a in argv)
        r = MagicMock()
        r.stdout = ""
        r.stderr = ""
        r.returncode = 1
        for key, out in responses.items():
            if key in s:
                r.stdout = out
                r.returncode = 0
                break
        return r
    return fake_run


class _SbBase(unittest.TestCase):

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="awg-sb-")
        self._tmp = Path(self._tmpdir.name)
        self._core = MagicMock()

    def tearDown(self):
        self._tmpdir.cleanup()

    def _hint(self, modprobe_out: str, responses: dict) -> str:
        from chimera.modules import awg_standalone as m
        self._core._run.side_effect = _run_map(responses)
        with patch.object(m, "_core_module", return_value=self._core), \
                patch.object(m, "Path") as p:
            # Path(cand).exists() — только для наших tmp-файлов
            real_path = Path
            p.side_effect = lambda x: real_path(x)
            p.exists = real_path.exists
            # патчим кандидатов на tmp-файлы
            mok1 = self._tmp / "mok.pub"
            mok1.write_bytes(b"der")
            with patch.object(m, "_AWGS_SB_MOK_CANDIDATES",
                              (str(mok1), "/nonexistent")):
                return m._awgs_sb_modprobe_hint(modprobe_out)


class TestTriggers(_SbBase):

    def test_key_rejected_triggers(self):
        got = self._hint("modprobe: ERROR: could not insert 'amnezia': "
                         "Key was rejected by service", {})
        self.assertIn("Secure Boot", got)

    def test_required_key_triggers(self):
        got = self._hint("Required key not available", {})
        self.assertIn("Secure Boot", got)

    def test_permission_denied_requires_sb_enabled(self):
        # EPERM бывает и не от SB: без подтверждения mokutil — без хинта
        got = self._hint("Operation not permitted", {})
        self.assertEqual(got, "")
        got2 = self._hint(
            "Operation not permitted",
            {"mokutil --sb-state": "SecureBoot enabled\n"})
        self.assertIn("Secure Boot", got2)

    def test_unrelated_error_no_hint(self):
        got = self._hint("some other failure", {})
        self.assertEqual(got, "")


class TestBranches(_SbBase):

    def test_modinfo_silent_generic(self):
        # modinfo недоступен → общий хинт с mokutil-проверкой
        got = self._hint("Key was rejected by service", {})
        self.assertIn("mokutil --sb-state", got)
        self.assertIn("modinfo -F signer", got)

    def test_unsigned_module_no_key_help(self):
        got = self._hint(
            "Key was rejected by service",
            {"modinfo -F sig_id": "\n"})
        self.assertIn("не подписан", got)
        self.assertIn("не поможет", got)

    def test_signed_matching_key_exact_command(self):
        # sig_key совпал с серийником mok.pub (DER) → mokutil --import
        got = self._hint(
            "Key was rejected by service",
            {"modinfo -F sig_id": "PKCS#7 SHA256\n",
             "modinfo -F signer": "DKMS module signing key\n",
             "modinfo -F sig_key": "AB:CD:12\n",
             "openssl x509 -inform DER": "serial=00ABCD12\n"})
        self.assertIn("mokutil --import", got)
        self.assertNotIn("openssl", got.split("либо")[1]) \
            if "либо" in got else None

    def test_signed_pem_key_converted_to_der(self):
        # mok.pub — PEM: DER-чтения падают, PEM-серийник совпал →
        # команда с конвертом openssl → /root/dkms-mok.der
        from chimera.modules import awg_standalone as m
        mok1 = self._tmp / "mok.pub"
        mok1.write_bytes(b"pem-bytes")
        cmds = {
            "modinfo -F sig_id": ("id\n", 0),
            "modinfo -F signer": ("s\n", 0),
            "modinfo -F sig_key": ("AB:CD\n", 0),
        }

        def fake_run(cmd, **kw):
            argv = cmd if isinstance(cmd, list) else [cmd]
            s = " ".join(str(a) for a in argv)
            r = MagicMock()
            r.stdout, r.stderr, r.returncode = "", "", 1
            matched = False
            for k, (out, rc) in cmds.items():
                if s.startswith(k):
                    r.stdout, r.returncode = out, rc
                    matched = True
                    break
            if not matched:
                if s.endswith("-noout -serial"):
                    # серийник: DER-попытка падает, PEM отвечает
                    if "-inform PEM" in s:
                        r.stdout, r.returncode = "serial=ABCD\n", 0
                # формат-чек DER ("-noout" без -serial) — остаётся rc=1
            return r

        with patch.object(m, "_core_module",
                          return_value=self._core), \
                patch.object(m, "_AWGS_SB_MOK_CANDIDATES",
                             (str(mok1), "/nonexistent")):
            self._core._run.side_effect = fake_run
            got = m._awgs_sb_modprobe_hint("Key was rejected by service")
        self.assertIn("mokutil --import /root/dkms-mok.der", got)
        self.assertIn("openssl x509", got)

    def test_readable_but_wrong_key_no_import(self):
        # ключ на диске другой: регистрация не поможет — команды нет
        got = self._hint(
            "Key was rejected by service",
            {"modinfo -F sig_id": "id\n",
             "modinfo -F signer": "s\n",
             "modinfo -F sig_key": "AA:BB\n",
             "openssl x509 -inform DER": "serial=001122\n"})
        self.assertIn("другой", got)
        self.assertIn("не поможет", got)
        self.assertNotIn("mokutil --import", got)

    def test_unverifiable_key_hint_with_caveat(self):
        # openssl молчит → сверить нечем: команда с оговоркой
        got = self._hint(
            "Key was rejected by service",
            {"modinfo -F sig_id": "id\n",
             "modinfo -F signer": "s\n",
             "modinfo -F sig_key": ""})
        self.assertIn("mokutil --import", got)
        self.assertIn("Сверить", got)


if __name__ == "__main__":
    unittest.main(verbosity=2)
