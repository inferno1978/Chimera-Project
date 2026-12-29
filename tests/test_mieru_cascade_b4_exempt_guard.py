"""Unit-тесты гварда _b4_exempt_active (инцидент 29-30.12.2026).

b4 ставился на ноду, потом умер (disabled), а exempt продолжал
отправлять route_domains (youtube/google/facebook/…) напрямую с ноды
под ТСПУ: TLS рвался, рабочий каскад простаивал. Контракт:
  • b4 ставился и жив → exempt работает как раньше;
  • b4 ставился и мёртв → exempt выключен (трафик через каскад);
  • b4 никогда не ставился → гвард не трогает (RU1: direct легитимен);
  • st['b4_exempt']=False → выключено принудительно, как и раньше.
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from chimera.modules import mieru_cascade


class TestB4ExemptServiceGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="b4-guard-test-"))
        self.state = self.tmp / "youtube_b4_state.json"

    def _run_mock(self, b4_alive):
        def fake_run(cmd, capture=False, check=False, timeout=None):
            m = MagicMock(returncode=0, stdout="", stderr="")
            if "is-active" in cmd and "b4" in cmd:
                m.returncode = 0 if b4_alive else 1
            return m
        return fake_run

    def _activate(self, b4_alive, installed=True, state_text=None):
        if installed:
            self.state.write_text(
                state_text or '{"installed": true, "enabled": false}')
        ps = [
            patch.object(mieru_cascade, "_B4_STATE_FILE", self.state),
            patch.object(mieru_cascade, "_run", self._run_mock(b4_alive)),
            patch.object(mieru_cascade.shutil, "which",
                         return_value="/usr/sbin/ipset"),
            patch.object(mieru_cascade, "_b4_exempt_domains",
                         return_value=["youtube.com"]),
        ]
        for p in ps:
            p.start()
        self._ps = ps

    def tearDown(self):
        for p in getattr(self, "_ps", []):
            p.stop()

    def test_b4_dead_disables_exempt(self):
        self._activate(b4_alive=False, installed=True)
        self.assertFalse(mieru_cascade._b4_exempt_active({"b4_exempt": None}))

    def test_b4_alive_keeps_exempt(self):
        self._activate(b4_alive=True, installed=True)
        self.assertTrue(mieru_cascade._b4_exempt_active({"b4_exempt": None}))

    def test_b4_never_installed_keeps_exempt(self):
        self._activate(b4_alive=False, installed=False)
        self.assertTrue(mieru_cascade._b4_exempt_active({"b4_exempt": None}))

    def test_forced_false_still_false(self):
        self._activate(b4_alive=True, installed=True)
        self.assertFalse(mieru_cascade._b4_exempt_active({"b4_exempt": False}))

    def test_state_file_corrupt_is_safe(self):
        self._activate(b4_alive=False, installed=True,
                       state_text="{broken json")
        # corrupt state → installed_ever False → гвард не срабатывает,
        # exempt остаётся (как до инцидента)
        self.assertTrue(mieru_cascade._b4_exempt_active({"b4_exempt": None}))


if __name__ == "__main__":
    unittest.main()
