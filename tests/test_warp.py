#!/usr/bin/env python3
"""
tests/test_warp.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/warp.py.

Покрывает:
  1. _wgcf_arch — маппинг архитектуры
  2. _inject_table_off — добавление Table = off в wg-конфиг
  3. _load_original_route — чтение оригинального маршрута
  4. _build_fallback_endpoints — генерация fallback endpoints
  5. _score_probe — скоринг probe-результата
  6. _detect_ssh_client_ip — определение IP SSH-клиента
  7. _warp_is_installed — проверка установки
  8. BUG 1.4 — авторитетная handshake-проба Endpoint (UDP, не TCP):
     _probe_endpoint_handshake (alive/dead/unverified, wg set/set-restore
     последовательность, восстановление исходного endpoint + allowed-ips +
     keepalive, подъём/остановка сервиса при опущенном туннеле, деградация
     без wg-утилиты/ключей, никакой TCP-пробы), _pick_best_endpoint
     (живость текущего по свежести runtime-handshake, не TCP),
     _change_warp_endpoint (handshake-гейт ДО изменений, идемпотентность,
     точные причины отказа: запись конфига / wg-quick / handshake-timeout,
     откат с восстановлением бэкапа).
  9. BUG 1.4 — SELECTIVE-диагностика Google AI: _diagnose_selective_target
     (классы endpoint_dead / not_routed / service_blocked / ok),
     _selective_diag_advice (разделение «эндпоинт мёртв» ≠ «сервис
     отвергает выходной IP Cloudflare»), _selective_diag_targets.
 10. BUG 1.4 — резолвер SELECTIVE: _doh_resolve_domain (DoH-первым, все
     A-записи, fallback), _resolve_domain_ipv4 (UNION ответов DoH +
     системного резолвера — Xray резолвит локальным 127.0.0.1:53, и на
     Google Anycast множества расходятся; баг-репорт 26.12.2026),
     _resolve_domains_detailed (честные отказы),
     _warp_apply_selective_mode (полный/частичный отказ резолва — явные
     предупреждения, не тихий «успех»), _standalone_sync (лог действий,
     консервативность: полный отказ — маршруты не трогаем, частичный — не
     снимаем старые).
 11. BUG 1.4 апгрейд — анонимная AI-проба Gemini в SELECTIVE-диагностике:
     _diagnose_selective_target для AI-целей (список google_ai /
     *gemini.google.com) — SERVING → ok с местом и Google-регионом (gl),
     REFUSED/CAPTCHA/DENIED → service_blocked с точной причиной +
     remember_rejection("gemini", ip, verdict), INCONCLUSIVE → старый
     HTTP-фолбэк + упоминание пробы в detail; не-AI цель — проба не
     вызывается; verify-after (туннель умер во время диагностики →
     endpoint_dead); _trace_exit_ip (парс ip= + warp=on); пункты меню
     WARP 11/12/13 (ленивые импорты подменю пула/памяти/пробы).
 12. Персистентность WARP_KEEPALIVE (меню 13): ключ в _WARP_STATE_MAP —
     save пишет в state.json, load восстанавливает после «рестарта»,
     отсутствие ключа в старом state → дефолт 25 без исключений.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


def _setup_core_in_sysmodules():
    core_path = _PROJECT_ROOT / "chimera" / "_core.py"
    src = core_path.read_text()
    g = {}
    with patch.object(Path, 'mkdir', lambda self, *a, **kw: None), \
         patch.object(Path, 'touch', lambda self, *a, **kw: None), \
         patch.object(Path, 'chmod', lambda self, *a, **kw: None), \
         patch('os.chown', lambda *a, **kw: None), \
         patch('os.geteuid', return_value=0):
        exec(compile(src, str(core_path), "exec"), g)
    import types
    fake_core = types.ModuleType("chimera._core")
    fake_core.__dict__.update(g)
    sys.modules["chimera._core"] = fake_core


class TestWgcfArch(unittest.TestCase):
    """_wgcf_arch — маппинг архитектуры."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_x86_64(self):
        from chimera.modules.warp import _wgcf_arch
        with patch("platform.machine", return_value="x86_64"):
            self.assertEqual(_wgcf_arch(), "amd64")

    def test_amd64(self):
        from chimera.modules.warp import _wgcf_arch
        with patch("platform.machine", return_value="amd64"):
            self.assertEqual(_wgcf_arch(), "amd64")

    def test_aarch64(self):
        from chimera.modules.warp import _wgcf_arch
        with patch("platform.machine", return_value="aarch64"):
            self.assertEqual(_wgcf_arch(), "arm64")

    def test_arm64(self):
        from chimera.modules.warp import _wgcf_arch
        with patch("platform.machine", return_value="arm64"):
            self.assertEqual(_wgcf_arch(), "arm64")

    def test_armv7l(self):
        from chimera.modules.warp import _wgcf_arch
        with patch("platform.machine", return_value="armv7l"):
            self.assertEqual(_wgcf_arch(), "arm")

    def test_i386(self):
        from chimera.modules.warp import _wgcf_arch
        with patch("platform.machine", return_value="i386"):
            self.assertEqual(_wgcf_arch(), "386")

    def test_unknown_returns_amd64(self):
        from chimera.modules.warp import _wgcf_arch
        with patch("platform.machine", return_value="mips"):
            self.assertEqual(_wgcf_arch(), "amd64")


class TestInjectTableOff(unittest.TestCase):
    """_inject_table_off — добавление Table = off."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_adds_table_off_to_interface(self):
        from chimera.modules.warp import _inject_table_off
        conf = "[Interface]\nPrivateKey = abc\n"
        result = _inject_table_off(conf)
        self.assertIn("Table = off", result)

    def test_removes_dns_lines(self):
        from chimera.modules.warp import _inject_table_off
        conf = "[Interface]\nPrivateKey = abc\nDNS = 1.1.1.1\n"
        result = _inject_table_off(conf)
        self.assertNotIn("DNS =", result)

    def test_preserves_peer_section(self):
        from chimera.modules.warp import _inject_table_off
        conf = "[Interface]\nPrivateKey = abc\n\n[Peer]\nPublicKey = xyz\n"
        result = _inject_table_off(conf)
        self.assertIn("[Peer]", result)
        self.assertIn("PublicKey = xyz", result)


class TestPersistentKeepalive(unittest.TestCase):
    """PersistentKeepalive серверного wg-warp.conf (баг-репорт 26.12.2026,
    предложение 3): без него stateful-фаерволы и NAT64-эндпоинты рвут
    mapping между сессиями. Ставится в install_warp (новые), в существующие
    — живым wg syncconf, и в warp_pool._build_conf_from_account (ротация
    пересобирает конфиг с нуля)."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_appends_when_absent(self):
        from chimera.modules.warp import _ensure_persistent_keepalive
        out = _ensure_persistent_keepalive(
            "[Interface]\nPrivateKey = a\n\n[Peer]\nPublicKey = b\n", 25)
        self.assertIn("PersistentKeepalive = 25", out)
        self.assertIn("[Peer]", out)

    def test_replaces_existing_value(self):
        from chimera.modules.warp import _ensure_persistent_keepalive
        conf = "[Peer]\nPublicKey = b\nPersistentKeepalive = 5\n"
        out = _ensure_persistent_keepalive(conf, 25)
        self.assertIn("PersistentKeepalive = 25", out)
        self.assertNotIn("PersistentKeepalive = 5", out)
        self.assertEqual(out.count("PersistentKeepalive"), 1)

    def test_zero_removes_line(self):
        from chimera.modules.warp import _ensure_persistent_keepalive
        conf = "[Peer]\nPublicKey = b\nPersistentKeepalive = 25\n"
        out = _ensure_persistent_keepalive(conf, 0)
        self.assertNotIn("PersistentKeepalive", out)
        self.assertIn("PublicKey = b", out)

    def test_idempotent(self):
        from chimera.modules.warp import _ensure_persistent_keepalive
        conf = "[Peer]\nPublicKey = b\n"
        once = _ensure_persistent_keepalive(conf, 25)
        self.assertEqual(once, _ensure_persistent_keepalive(once, 25))

    def test_effective_interval_from_state(self):
        from chimera.modules.warp import persistent_keepalive
        with patch("chimera.modules.warp._state_get",
                   side_effect=lambda k, d=None:
                   40 if k == "WARP_KEEPALIVE" else d):
            self.assertEqual(persistent_keepalive(), 40)
        # дефолт при пустом state
        with patch("chimera.modules.warp._state_get",
                   side_effect=lambda k, d=None: d):
            self.assertEqual(persistent_keepalive(), 25)

    def test_effective_interval_clamps_garbage(self):
        from chimera.modules.warp import persistent_keepalive
        for bad in ("мусор", None, -5, 70000):
            with patch("chimera.modules.warp._state_get",
                       side_effect=lambda k, d=None, _b=bad:
                       _b if k == "WARP_KEEPALIVE" else d):
                v = persistent_keepalive()
                self.assertIn(v, (0, 25, 65535))


class TestWarpStateKeepalivePersist(unittest.TestCase):
    """Меню WARP → 13 (PersistentKeepalive) обязано переживать рестарт
    процесса: WARP_KEEPALIVE входит в _WARP_STATE_MAP — save пишет ключ
    в state.json, load восстанавливает его в ядро. (Раньше пункт меню
    делал _state_set + save, но маппинг ключ молча выкидывал — после
    рестарта persistent_keepalive() возвращался к дефолту 25, а
    warp_pool._build_conf_from_account ребилдил конфиги ротации с дефолтом
    вместо пользовательского значения.)"""

    def setUp(self):
        _setup_core_in_sysmodules()
        import chimera.modules.warp as w
        self.w = w
        self.core = sys.modules["chimera._core"]
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state_file = Path(self.tmp.name) / "state.json"
        self.state_file.write_text("{}")
        self.core.STATE_FILE = self.state_file

    def test_keepalive_in_state_map(self):
        # защита от «потеряли пару при будущем редактировании маппинга»
        self.assertIn(("warp_keepalive", "WARP_KEEPALIVE"), self.w._WARP_STATE_MAP)

    def test_save_persists_and_load_restores(self):
        self.w._state_set("WARP_KEEPALIVE", 40)
        self.w._warp_state_save_autonomously()
        on_disk = json.loads(self.state_file.read_text())
        self.assertEqual(on_disk.get("warp_keepalive"), 40)
        # «новый процесс»: атрибут ядра забыт, state поднят с диска
        delattr(self.core, "WARP_KEEPALIVE")
        self.w._warp_state_load_autonomously()
        self.assertEqual(self.w.persistent_keepalive(), 40)

    def test_absent_key_falls_back_to_default(self):
        # state без warp_keepalive (старые установки) — дефолт 25, без исключений
        self.w._warp_state_load_autonomously()
        self.assertEqual(self.w.persistent_keepalive(), self.w.WARP_KEEPALIVE_DEFAULT)


class TestWarpStateLazyLoad(unittest.TestCase):
    """Класс «save без load» (инцидент 29.12.2026): cron-процессы (страж,
    exit-toggle) стартуют с дефолтами ядра — их save затирал диск:
    warp_ssh_ip / warp_protect_ips владельца превращались в пустые значения
    после каждого heal/apply, сделанного стражем. Первый доступ к state
    (_state_get/_state_set) обязан поднять state.json с диска ДО мутации."""

    def setUp(self):
        _setup_core_in_sysmodules()
        import chimera.modules.warp as w
        self.w = w
        self.core = sys.modules["chimera._core"]
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state_file = Path(self.tmp.name) / "state.json"
        self.core.STATE_FILE = self.state_file
        # «свежий процесс»: ленивый флаг сброшен, глобали ядра — дефолты
        self.w._STATE_LAZY_LOADED = False
        self.addCleanup(setattr, self.w, "_STATE_LAZY_LOADED", False)

    def test_set_loads_disk_state_before_mutation(self):
        # на диске — состояние владельца; в памяти процесса — дефолты
        self.state_file.write_text(json.dumps(
            {"warp_ssh_ip": "203.0.113.7",
             "warp_protect_ips": ["203.0.113.7"]}))
        self.w._state_set("WARP_CONNECTED", True)
        self.w._warp_state_save_autonomously()
        on_disk = json.loads(self.state_file.read_text())
        # мутация записана, соседние ключи НЕ затёрты дефолтами
        self.assertEqual(on_disk.get("warp_connected"), True)
        self.assertEqual(on_disk.get("warp_ssh_ip"), "203.0.113.7")
        self.assertEqual(on_disk.get("warp_protect_ips"), ["203.0.113.7"])

    def test_get_loads_disk_state(self):
        self.state_file.write_text(json.dumps({"warp_mode": "selective"}))
        self.assertEqual(self.w._state_get("WARP_MODE", ""), "selective")

    def test_explicit_load_stays_idempotent(self):
        # TUI/--sync/--auto-rollback вызывают load явно; повторный ленивый
        # load поверх обязан дать те же значения
        self.state_file.write_text(json.dumps({"warp_mode": "runet"}))
        self.w._warp_state_load_autonomously()
        self.w._state_get("WARP_MODE", "")
        self.assertEqual(self.w._state_get("WARP_MODE", ""), "runet")

    def test_broken_state_does_not_break_mutation(self):
        self.state_file.write_text("{битый json")
        # битый state не роняет ни мутацию, ни save (канон модуля)
        self.w._state_set("WARP_CONNECTED", True)
        self.w._warp_state_save_autonomously()
        self.assertTrue(self.core.WARP_CONNECTED)


class TestPromptSelectiveLists(unittest.TestCase):
    """WARP → 3 «Обновить списки IP/доменов» — защита пользовательских
    данных (баг-репорт 26.12.2026, пр. 4): прежний код на «n» молча
    затирал введённые вручную списки. Теперь: Добавить / Удалить /
    Заменить (с подтверждением), Enter — не трогать."""

    OLD_IPS = ["1.2.3.4/32"]
    OLD_DOMAINS = ["a.com", "b.com"]

    def setUp(self):
        _setup_core_in_sysmodules()
        import chimera.modules.warp as w
        self.warp = w
        self._patches = [
            patch.object(w, "_state_get",
                         side_effect=lambda k, d=None:
                         {"WARP_CUSTOM_IPS": list(self.OLD_IPS),
                          "WARP_CUSTOM_DOMAINS": list(self.OLD_DOMAINS)}
                         .get(k, d)),
            patch.object(w, "_box_row"),
            patch.object(w, "success"), patch.object(w, "warn"),
            patch.object(w, "info"),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def _run(self, inputs):
        with patch("builtins.input", side_effect=list(inputs)):
            return self.warp._prompt_selective_lists()

    def test_enter_keeps_current(self):
        ips, domains = self._run([""])
        self.assertEqual(ips, self.OLD_IPS)
        self.assertEqual(domains, self.OLD_DOMAINS)

    def test_add_mode_merges_with_dedup(self):
        ips, domains = self._run(["1", "1.2.3.4/32, 5.6.7.8/32",
                                  "b.com, c.com"])
        # дедуп: существующие не повторяются, порядок — сохранённые вперёд
        self.assertEqual(ips, ["1.2.3.4/32", "5.6.7.8/32"])
        self.assertEqual(domains, ["a.com", "b.com", "c.com"])

    def test_remove_mode_subtracts(self):
        ips, domains = self._run(["2", "", "b.com"])
        self.assertEqual(ips, self.OLD_IPS)          # IP не тронуты
        self.assertEqual(domains, ["a.com"])

    def test_replace_requires_confirmation(self):
        ips, domains = self._run(["3", "n"])
        self.assertEqual(ips, self.OLD_IPS)
        self.assertEqual(domains, self.OLD_DOMAINS)

    def test_replace_confirmed_overwrites(self):
        ips, domains = self._run(["3", "y", "9.9.9.9/32", "x.com"])
        self.assertEqual(ips, ["9.9.9.9/32"])
        self.assertEqual(domains, ["x.com"])

    def test_ctrl_c_keeps_current(self):
        with patch("builtins.input", side_effect=KeyboardInterrupt):
            ips, domains = self.warp._prompt_selective_lists()
        self.assertEqual(ips, self.OLD_IPS)
        self.assertEqual(domains, self.OLD_DOMAINS)

    def test_no_saved_lists_straight_input(self):
        with patch.object(self.warp, "_state_get",
                          side_effect=lambda k, d=None: d):
            ips, domains = self._run(["1.1.1.1/32", "y.com"])
        self.assertEqual(ips, ["1.1.1.1/32"])
        self.assertEqual(domains, ["y.com"])


class TestLoadOriginalRoute(unittest.TestCase):
    """_load_original_route — чтение оригинального маршрута."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._route = self._tmpdir / "original_route.conf"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch(self):
        return patch("chimera.modules.warp.ORIG_ROUTE_FILE", self._route)

    def test_returns_none_when_no_file(self):
        from chimera.modules.warp import _load_original_route
        with self._patch():
            self.assertIsNone(_load_original_route())

    def test_returns_gw_and_dev(self):
        from chimera.modules.warp import _load_original_route
        self._route.write_text("MAIN_GW=192.168.1.1\nMAIN_IF=eth0\n")
        with self._patch():
            result = _load_original_route()
        self.assertIsNotNone(result)
        gw, dev = result
        self.assertEqual(gw, "192.168.1.1")
        self.assertEqual(dev, "eth0")

    def test_returns_none_when_no_keys(self):
        from chimera.modules.warp import _load_original_route
        self._route.write_text("OTHER_KEY=value\n")
        with self._patch():
            self.assertIsNone(_load_original_route())


class TestScoreProbe(unittest.TestCase):
    """_score_probe — скоринг probe-результата."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_all_fail_returns_zero(self):
        from chimera.modules.warp import _score_probe
        result = {"tcp_ok": False, "icmp_ok": False, "rtt_ms": None}
        self.assertEqual(_score_probe(result), 0.0)

    def test_all_ok_zero_rtt_returns_max(self):
        from chimera.modules.warp import _score_probe
        result = {"tcp_ok": True, "icmp_ok": True, "rtt_ms": 0}
        # tcp_ok*50 + icmp_ok*30 + max(0, 20 - 0/10) = 50+30+20 = 100
        self.assertEqual(_score_probe(result), 100.0)

    def test_tcp_only(self):
        from chimera.modules.warp import _score_probe
        result = {"tcp_ok": True, "icmp_ok": False, "rtt_ms": 200}
        # 50 + 0 + 0 (rtt > 200ms → 20-20=0) = 50
        self.assertEqual(_score_probe(result), 50.0)

    def test_none_rtt_treated_as_zero_rtt_part(self):
        """rtt_ms=None → rtt_part=0."""
        from chimera.modules.warp import _score_probe
        result = {"tcp_ok": True, "icmp_ok": True, "rtt_ms": None}
        # 50 + 30 + 0 = 80
        self.assertEqual(_score_probe(result), 80.0)


class TestDetectSshClientIp(unittest.TestCase):
    """_detect_ssh_client_ip — определение IP SSH-клиента."""

    def setUp(self):
        _setup_core_in_sysmodules()

    def test_returns_empty_when_no_env(self):
        from chimera.modules.warp import _detect_ssh_client_ip
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(_detect_ssh_client_ip(), "")

    def test_returns_ip_from_ssh_client(self):
        from chimera.modules.warp import _detect_ssh_client_ip
        with patch.dict(os.environ, {"SSH_CLIENT": "1.2.3.4 55123 22"}, clear=True):
            self.assertEqual(_detect_ssh_client_ip(), "1.2.3.4")

    def test_returns_ip_from_ssh_connection(self):
        from chimera.modules.warp import _detect_ssh_client_ip
        with patch.dict(os.environ, {"SSH_CONNECTION": "5.6.7.8 12345 9.0.0.1 22"}, clear=True):
            self.assertEqual(_detect_ssh_client_ip(), "5.6.7.8")

    def test_ssh_client_takes_priority(self):
        from chimera.modules.warp import _detect_ssh_client_ip
        env = {"SSH_CLIENT": "1.2.3.4 55123 22", "SSH_CONNECTION": "5.6.7.8 12345 9.0.0.1 22"}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(_detect_ssh_client_ip(), "1.2.3.4")


class TestWarpIsInstalled(unittest.TestCase):
    """_warp_is_installed — проверка установки."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self._tmpdir = Path(tempfile.mkdtemp())
        self._cfg = self._tmpdir / "wg-warp.conf"

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _patch(self):
        return patch("chimera.modules.warp.WG_CONFIG", self._cfg)

    def test_returns_false_when_no_config(self):
        from chimera.modules.warp import _warp_is_installed
        with self._patch():
            self.assertFalse(_warp_is_installed())

    def test_returns_true_when_config_exists(self):
        from chimera.modules.warp import _warp_is_installed
        self._cfg.write_text("x")
        with self._patch():
            self.assertTrue(_warp_is_installed())


# ═════════════════════════════════════════════════════════════════════════════
#  BUG 1.4 — авторитетная handshake-проба Endpoint (UDP, не TCP)
# ═════════════════════════════════════════════════════════════════════════════
WG_CONF_KEYS = (
    "[Interface]\n"
    "PrivateKey = PRIVKEYBASE64\n"
    "Address = 172.16.0.2/32\n"
    "Table = off\n\n"
    "[Peer]\n"
    "PublicKey = PUBKEY\n"
    "Endpoint = 162.159.192.1:2408\n"
    "AllowedIPs = 0.0.0.0/0, ::/0\n"
    "PersistentKeepalive = 25\n"
)


class _FakeTime:
    """Контроль времени для handshake-пробы: sleep двигает часы (poll-циклы
    пролетают мгновенно), time() предсказуем."""

    def __init__(self, start=1_700_000_000.0):
        self.now = start
        self.sleeps: list[float] = []

    def time(self):
        return self.now

    def sleep(self, s):
        self.sleeps.append(float(s))
        self.now += float(s)

    def strftime(self, fmt, *a):  # на случай случайных вызовов
        import time as _t
        return _t.strftime(fmt, *_a)


class WgRunner:
    """Мок warp._run для handshake-пробы: сценарные ответы по подстроке
    (первое совпадение в порядке вставки — конкретные ключи раньше общих),
    журнал всех вызовов argv-строками, последовательные значения
    latest-handshakes (по одному на вызов, дальше default)."""

    def __init__(self, iface_up=True, endpoint="162.159.192.1:2408",
                 allowed=("0.0.0.0/0", "::/0"), handshake_seq=(),
                 handshake_default=0, set_rc=0, set_err="",
                 iface_after_start=False):
        self.iface_up = iface_up
        self.endpoint = endpoint
        self.allowed = list(allowed)
        self.handshake_seq = list(handshake_seq)
        self.handshake_default = handshake_default
        self.set_rc = set_rc
        self.set_err = set_err
        self.iface_after_start = iface_after_start
        self.calls: list[str] = []
        self.wg_sets: list[str] = []
        self._hs_calls = 0

    def _cp(self, cmd, rc=0, stdout="", stderr=""):
        return subprocess.CompletedProcess(cmd, rc, stdout=stdout, stderr=stderr)

    def __call__(self, cmd, capture=False, check=False, quiet=False,
                 cwd=None, env=None):
        cmd = [str(a) for a in cmd]
        j = " ".join(cmd)
        self.calls.append(j)
        # порядок сопоставления: специфичные ключи РАНЬШЕ общих
        if "wg show wg-warp latest-handshakes" in j:
            idx = self._hs_calls
            self._hs_calls += 1
            val = (self.handshake_seq[idx] if idx < len(self.handshake_seq)
                   else self.handshake_default)
            return self._cp(cmd, 0, stdout=f"PUBKEY\t{val}\n")
        if "wg show wg-warp endpoints" in j:
            return self._cp(cmd, 0, stdout=f"PUBKEY\t{self.endpoint}\n")
        if "wg show wg-warp allowed-ips" in j:
            return self._cp(cmd, 0, stdout="PUBKEY\t" + "\t".join(self.allowed) + "\n")
        if "wg show wg-warp peers" in j:
            return self._cp(cmd, 0, stdout="PUBKEY\n")
        if "wg show interfaces" in j:
            return self._cp(cmd, 0, stdout=("wg-warp\n" if self.iface_up else ""))
        if j.startswith("wg set"):
            self.wg_sets.append(j)
            return self._cp(cmd, self.set_rc, stderr=self.set_err)
        if "systemctl is-active" in j:
            return self._cp(cmd, 0, stdout="active\n")
        if "systemctl start" in j and self.iface_after_start:
            self.iface_up = True
            return self._cp(cmd, 0)
        return self._cp(cmd, 0)


class _ProbeCase(unittest.TestCase):
    """База для handshake-пробы: fake _core, tmp-конфиг с ключами, время."""

    def setUp(self):
        _setup_core_in_sysmodules()
        self.tmp = Path(tempfile.mkdtemp())
        sys.modules["chimera._core"].STATE_FILE = self.tmp / "state.json"
        import chimera.modules.warp as w
        self.warp = w
        self._patches = [
            patch.object(w, "WG_CONFIG", self.tmp / "wg-warp.conf"),
            patch.object(w, "WG_CONFIG_ENDPOINT_BACKUP",
                         self.tmp / "wg-warp.conf.endpoint-backup"),
            patch.object(w, "command_exists", return_value=True),
            patch.object(w, "info"),
            patch.object(w, "success"),
            patch.object(w, "warn"),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)
        (self.tmp / "wg-warp.conf").write_text(WG_CONF_KEYS)
        self.addCleanup(self._rmtree)

    def _rmtree(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestProbeEndpointHandshake(_ProbeCase):
    """_probe_endpoint_handshake — авторитетная UDP-handshake-проба (bug 1.4)."""

    def test_alive_and_original_endpoint_restored(self):
        """Handshake появился → alive; исходный endpoint/allowed-ips/keepalive
        ГАРАНТИРОВАННО восстановлены ( wg set ... endpoint <исходный> после
        пробы кандидата)."""
        runner = WgRunner(handshake_seq=[1_700_000_000, 1_700_000_006,
                                         1_700_000_008])
        fake_time = _FakeTime()
        with patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "time", fake_time):
            res = self.warp._probe_endpoint_handshake("162.159.192.7:2408")
        self.assertEqual(res["status"], "alive")
        self.assertIn("162.159.192.7:2408", res["reason"])

        sets = runner.wg_sets
        # кандидат: remove → re-add с endpoint=кандидат, keepalive=1
        self.assertTrue(any(
            "peer PUBKEY remove" in s for s in sets), msg=sets)
        cand_set = [s for s in sets if "endpoint 162.159.192.7:2408" in s
                    and "persistent-keepalive 1" in s]
        self.assertEqual(len(cand_set), 1, msg=sets)
        self.assertIn("allowed-ips 0.0.0.0/0,::/0", cand_set[0])
        # восстановление: исходный endpoint + allowed-ips + keepalive=1,
        # затем штатный keepalive=25 из конфига
        restore = [s for s in sets if "endpoint 162.159.192.1:2408" in s]
        self.assertEqual(len(restore), 2, msg=sets)  # keepalive=1 и keepalive=25
        self.assertIn("allowed-ips 0.0.0.0/0,::/0", restore[0])
        self.assertIn("persistent-keepalive 1", restore[0])
        self.assertIn("persistent-keepalive 25", restore[1])
        # восстановление — ПОСЛЕ установки кандидата
        self.assertLess(sets.index(cand_set[0]), sets.index(restore[0]))
        # конфиг не тронут (runtime-only проба)
        self.assertEqual((self.tmp / "wg-warp.conf").read_text(), WG_CONF_KEYS)

    def test_dead_no_handshake_bounded_wait(self):
        """Handshake не появился за ENDPOINT_HANDSHAKE_WAIT_SEC → dead (не
        unverified!), ожидание bounded: ровно wait/poll итераций."""
        runner = WgRunner(handshake_seq=[0], handshake_default=0)
        fake_time = _FakeTime()
        with patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "time", fake_time):
            res = self.warp._probe_endpoint_handshake("162.159.193.7:500")
        self.assertEqual(res["status"], "dead")
        self.assertIn("handshake", res["reason"])
        self.assertIn("не проходит", res["reason"])
        # bounded: 12.0 с × 2 попытки / 0.5 с = 48 poll-итераций
        # (окно 12 с ≥ 2×REKEY_TIMEOUT — ретрансмит initiation успевает;
        #  между попытками пир пересоздаётся — свежий initiation)
        expected = int(self.warp.ENDPOINT_HANDSHAKE_WAIT_SEC
                       / self.warp.ENDPOINT_HANDSHAKE_POLL_SEC) \
            * self.warp.ENDPOINT_HANDSHAKE_RETRIES
        self.assertEqual(len(fake_time.sleeps), expected, msg=fake_time.sleeps)
        # исходный endpoint всё равно восстановлен
        restore = [s for s in runner.wg_sets
                   if "endpoint 162.159.192.1:2408" in s]
        self.assertEqual(len(restore), 2, msg=runner.wg_sets)

    def test_no_tcp_probe_used(self):
        """Проба НЕ использует TCP-коннект — только wg set/show (сам баг 1.4:
        UDP-only WireGuard нельзя проверять TCP)."""
        runner = WgRunner(handshake_seq=[0, 1_700_000_005])
        with patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "time", _FakeTime()), \
             patch.object(self.warp, "_tcp_probe") as m_tcp, \
             patch.object(self.warp, "_icmp_probe") as m_icmp:
            res = self.warp._probe_endpoint_handshake("162.159.192.7:2408")
        self.assertEqual(res["status"], "alive")
        m_tcp.assert_not_called()
        m_icmp.assert_not_called()

    def test_unverified_no_wg_binary(self):
        """Нет утилиты wg → ЧЕСТНАЯ деградация «не можем проверить», не ложное
        «эндпоинт не отвечает»; ни одной команды не выполняется."""
        runner = WgRunner()
        with patch.object(self.warp, "command_exists", return_value=False), \
             patch.object(self.warp, "_run", runner):
            res = self.warp._probe_endpoint_handshake("162.159.192.7:2408")
        self.assertEqual(res["status"], "unverified")
        self.assertIn("wg", res["reason"])
        self.assertEqual(runner.calls, [])

    def test_unverified_no_keys(self):
        """Конфиг без ключей → unverified «нет ключей», без ложного отказа."""
        (self.tmp / "wg-warp.conf").write_text("[Interface]\nPrivateKey = x\n")
        runner = WgRunner()
        with patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "time", _FakeTime()):
            res = self.warp._probe_endpoint_handshake("162.159.192.7:2408")
        self.assertEqual(res["status"], "unverified")
        self.assertIn("нет ключей", res["reason"])

    def test_unverified_bad_endpoint_format(self):
        for bad in ("noport", "162.159.192.7:notaport", "nonexistent.invalid:2408"):
            with patch.object(self.warp, "_run", WgRunner()), \
                 patch.object(self.warp, "time", _FakeTime()), \
                 patch.object(self.warp.socket, "gethostbyname",
                              side_effect=OSError("no dns")):
                res = self.warp._probe_endpoint_handshake(bad)
            self.assertEqual(res["status"], "unverified", msg=bad)

    def test_unverified_wg_set_rejected_but_peer_restored(self):
        """wg set отклонил кандидата (rc≠0) → unverified с причиной, НО пир
        уже был удалён — восстановление исходного endpoint обязательно."""
        runner = WgRunner(set_rc=1, set_err="Invalid endpoint",
                          handshake_seq=[1_700_000_000])
        with patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "time", _FakeTime()):
            res = self.warp._probe_endpoint_handshake("162.159.192.7:2408")
        self.assertEqual(res["status"], "unverified")
        self.assertIn("wg set", res["reason"])
        restore = [s for s in runner.wg_sets
                   if "endpoint 162.159.192.1:2408" in s]
        self.assertEqual(len(restore), 2, msg=runner.wg_sets)

    def test_down_tunnel_started_and_stopped_by_probe(self):
        """Туннель опущен → проба поднимает сервис на время проверки и
        ОСТАНАВЛИВАЕТ обратно (состояние системы не меняется)."""
        runner = WgRunner(iface_up=False, iface_after_start=True,
                          handshake_seq=[0, 0, 1_700_000_020])
        with patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "time", _FakeTime()):
            res = self.warp._probe_endpoint_handshake("162.159.192.7:2408")
        self.assertEqual(res["status"], "alive")
        self.assertIn("systemctl start wg-quick@wg-warp", runner.calls)
        self.assertIn("systemctl stop wg-quick@wg-warp", runner.calls)
        # stop — после восстановления пира
        self.assertLess(runner.calls.index("systemctl stop wg-quick@wg-warp"),
                        len(runner.calls))

    def test_iface_never_ups_unverified_and_stopped(self):
        """Интерфейс не поднимается → unverified; сервис, поднятый пробой,
        останавливается обратно (не оставляем полусостояние)."""
        runner = WgRunner(iface_up=False)  # start не помогает
        fake_time = _FakeTime()
        with patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "time", fake_time):
            res = self.warp._probe_endpoint_handshake("162.159.192.7:2408")
        self.assertEqual(res["status"], "unverified")
        self.assertIn("не поднимается", res["reason"])
        self.assertIn("systemctl stop wg-quick@wg-warp", runner.calls)


class TestChangeWarpEndpoint(_ProbeCase):
    """_change_warp_endpoint — handshake-гейт, точные причины, идемпотентность."""

    def _apply_env(self, mode="selective"):
        """Окружение применения: state-геттеры, применение режима,
        пост-верификация (handshake OK, нода не в ЧС, Telegram 5/5)."""
        state = {"WARP_MODE": mode, "WARP_SSH_CLIENT_IP": "203.0.113.77",
                 "WARP_CUSTOM_IPS": [], "WARP_CUSTOM_DOMAINS": []}
        runner = WgRunner()
        return state, runner

    def test_dead_endpoint_rejected_before_any_change(self):
        """Мёртвый кандидат (handshake не проходит) отклоняется ДО записи
        конфига/рестарта — прежний endpoint сохранён (класс отказа №1)."""
        runner = WgRunner()
        with patch.object(self.warp, "_state_get",
                          side_effect=lambda k, d=None: d), \
             patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "_probe_endpoint_handshake",
                          return_value={"endpoint": "162.159.192.7:2408",
                                        "status": "dead",
                                        "reason": "handshake с 162.159.192.7:2408 "
                                                  "не проходит в течение 5 с"}) as m_probe, \
             patch.object(self.warp, "warn") as m_warn:
            ok = self.warp._change_warp_endpoint("162.159.192.7:2408", rtt_ms=57.0)
        self.assertFalse(ok)
        m_probe.assert_called_once_with("162.159.192.7:2408")
        warn_texts = [c.args[0] for c in m_warn.call_args_list]
        self.assertTrue(any("Эндпоинт недоступен: WireGuard handshake не проходит"
                            in t for t in warn_texts), msg=warn_texts)
        self.assertTrue(any("другой эндпоинт/порт из пула" in t
                            for t in warn_texts), msg=warn_texts)
        # конфиг не тронут, рестартов не было
        self.assertEqual((self.tmp / "wg-warp.conf").read_text(), WG_CONF_KEYS)
        self.assertFalse(any("systemctl" in c for c in runner.calls))

    def test_alive_applies_writes_config_and_verifies(self):
        """Живой кандидат: handshake подтверждён → конфиг записан → рестарт →
        пост-верификация → успех, бэкап удалён."""
        state, runner = self._apply_env()
        with patch.object(self.warp, "_state_get",
                          side_effect=lambda k, d=None: state.get(k, d)), \
             patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "_probe_endpoint_handshake",
                          return_value={"endpoint": "162.159.192.7:2408",
                                        "status": "alive", "reason": "ok"}), \
             patch.object(self.warp, "_verify_warp_handshake",
                          return_value=(True, True)) as m_verify, \
             patch.object(self.warp, "_apply_mode") as m_apply, \
             patch.object(self.warp, "_fetch_trace_meta",
                          return_value=("AMS", "NL", True)), \
             patch.object(self.warp, "_colo_blacklist", return_value=[]), \
             patch.object(self.warp, "_ext_state_save"), \
             patch.object(self.warp, "_endpoint_history_add") as m_hist, \
             patch.object(self.warp, "_state_set"), \
             patch.object(self.warp, "_warp_state_save_autonomously"), \
             patch.object(self.warp, "info") as m_info, \
             patch.object(self.warp, "success"), \
             patch.object(self.warp, "warn"), \
             patch("chimera.modules.warp_telegram_probe.probe_all_dcs",
                   return_value={"warp_up": True, "ok": True}) as m_tg, \
             patch("chimera.modules.warp_telegram_probe.telegram_status_str",
                   return_value="Telegram: 5/5"):
            ok = self.warp._change_warp_endpoint("162.159.192.7:2408", rtt_ms=57.0)
        self.assertTrue(ok)
        m_verify.assert_called_once()
        m_apply.assert_called_once()
        # История с метриками (спец. warp-health): rtt/colo/reason пишутся в
        # запись — список «выбрать из истории» показывает, ПОЧЕМУ применяли.
        m_hist.assert_called_once_with(
            "162.159.192.7:2408",
            metrics={"rtt_ms": 57.0, "colo": "AMS",
                     "reason": "handshake-проба/wg-set"})
        m_tg.assert_called_once()
        conf = (self.tmp / "wg-warp.conf").read_text()
        self.assertIn("Endpoint = 162.159.192.7:2408", conf)
        self.assertNotIn("162.159.192.1", conf)
        # формат остального конфига сохранён
        self.assertIn("PrivateKey = PRIVKEYBASE64", conf)
        self.assertIn("PersistentKeepalive = 25", conf)
        self.assertFalse((self.tmp / "wg-warp.conf.endpoint-backup").exists())
        # этапные сообщения: RTT-кандидат → handshake-проверка → жив
        info_texts = [c.args[0] for c in m_info.call_args_list]
        self.assertTrue(any("RTT-кандидат найден" in t and "57.0" in t
                            for t in info_texts), msg=info_texts)
        self.assertTrue(any("handshake-проверка" in t for t in info_texts),
                        msg=info_texts)

    def test_unverified_probe_proceeds_with_postverify(self):
        """Проба недоступна (нет wg/ключей) → честное «не можем проверить» и
        применение ПРОДОЛЖАЕТСЯ — страховка: пост-примен верификация."""
        state, runner = self._apply_env()
        with patch.object(self.warp, "_state_get",
                          side_effect=lambda k, d=None: state.get(k, d)), \
             patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "_probe_endpoint_handshake",
                          return_value={"endpoint": "162.159.192.7:2408",
                                        "status": "unverified",
                                        "reason": "утилита wg не найдена"}), \
             patch.object(self.warp, "_verify_warp_handshake",
                          return_value=(True, True)), \
             patch.object(self.warp, "_apply_mode"), \
             patch.object(self.warp, "_fetch_trace_meta",
                          return_value=(None, None, True)), \
             patch.object(self.warp, "_colo_blacklist", return_value=[]), \
             patch.object(self.warp, "_ext_state_save"), \
             patch.object(self.warp, "_endpoint_history_add"), \
             patch.object(self.warp, "_state_set"), \
             patch.object(self.warp, "_warp_state_save_autonomously"), \
             patch.object(self.warp, "info") as m_info, \
             patch.object(self.warp, "success"), \
             patch.object(self.warp, "warn"), \
             patch("chimera.modules.warp_telegram_probe.probe_all_dcs",
                   return_value={"warp_up": True, "ok": True}), \
             patch("chimera.modules.warp_telegram_probe.telegram_status_str",
                   return_value="Telegram: 5/5"):
            ok = self.warp._change_warp_endpoint("162.159.192.7:2408")
        self.assertTrue(ok)
        info_texts = [c.args[0] for c in m_info.call_args_list]
        self.assertTrue(any("Предварительная handshake-проверка недоступна"
                            in t and "утилита wg не найдена" in t
                            for t in info_texts), msg=info_texts)
        self.assertIn("Endpoint = 162.159.192.7:2408",
                      (self.tmp / "wg-warp.conf").read_text())

    def test_idempotent_same_endpoint_noop(self):
        """Повторное применение того же Endpoint — no-op с True, проба и
        рестарт не выполняются."""
        runner = WgRunner()
        with patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "_probe_endpoint_handshake") as m_probe:
            ok = self.warp._change_warp_endpoint("162.159.192.1:2408")
        self.assertTrue(ok)
        m_probe.assert_not_called()
        self.assertFalse(any("systemctl" in c for c in runner.calls))
        self.assertEqual((self.tmp / "wg-warp.conf").read_text(), WG_CONF_KEYS)

    def test_handshake_timeout_after_apply_rolls_back(self):
        """Рестарт OK, но handshake не проходит ПОСЛЕ применения → точная
        причина (класс №1) + откат бэкапа + переприменение режима."""
        state, runner = self._apply_env()
        with patch.object(self.warp, "_state_get",
                          side_effect=lambda k, d=None: state.get(k, d)), \
             patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "_probe_endpoint_handshake",
                          return_value={"endpoint": "162.159.192.7:2408",
                                        "status": "alive", "reason": "ok"}), \
             patch.object(self.warp, "_verify_warp_handshake",
                          return_value=(False, False)), \
             patch.object(self.warp, "_restore_endpoint_backup") as m_restore, \
             patch.object(self.warp, "_apply_mode") as m_apply, \
             patch.object(self.warp, "warn") as m_warn:
            ok = self.warp._change_warp_endpoint("162.159.192.7:2408")
        self.assertFalse(ok)
        m_restore.assert_called_once()
        m_apply.assert_called_once()
        warn_texts = [c.args[0] for c in m_warn.call_args_list]
        self.assertTrue(any("Смена Endpoint не удалась" in t
                            for t in warn_texts), msg=warn_texts)
        self.assertTrue(any("WireGuard handshake не проходит" in t
                            for t in warn_texts), msg=warn_texts)

    def test_wgquick_error_precise_reason(self):
        """Рестарт упал → точная причина «wg-quick не смог перезапустить»,
        не безликое «не подтверждено»."""
        state, runner = self._apply_env()

        class _RestartFail(WgRunner):
            def __call__(self, cmd, **kw):
                cp = super().__call__(cmd, **kw)
                if "systemctl restart" in " ".join(str(a) for a in cmd):
                    return subprocess.CompletedProcess(
                        [str(a) for a in cmd], 1, stdout="",
                        stderr="Job for wg-quick@wg-warp.service failed")
                return cp

        runner = _RestartFail()
        with patch.object(self.warp, "_state_get",
                          side_effect=lambda k, d=None: state.get(k, d)), \
             patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "_probe_endpoint_handshake",
                          return_value={"endpoint": "162.159.192.7:2408",
                                        "status": "alive", "reason": "ok"}), \
             patch.object(self.warp, "_restore_endpoint_backup"), \
             patch.object(self.warp, "_apply_mode"), \
             patch.object(self.warp, "warn") as m_warn:
            ok = self.warp._change_warp_endpoint("162.159.192.7:2408")
        self.assertFalse(ok)
        warn_texts = [c.args[0] for c in m_warn.call_args_list]
        self.assertTrue(any("wg-quick не смог перезапустить" in t
                            and "failed" in t for t in warn_texts),
                        msg=warn_texts)

    def test_config_write_error_precise_reason(self):
        """Запись конфига упала → точная причина «Не удалось записать конфиг»,
        бэкап удалён, прежний endpoint сохранён."""
        state, runner = self._apply_env()
        cfg = MagicMock()
        cfg.exists.return_value = True
        cfg.read_text.return_value = WG_CONF_KEYS
        cfg.write_text.side_effect = OSError("read-only file system")
        with patch.object(self.warp, "WG_CONFIG", cfg), \
             patch.object(self.warp, "_state_get",
                          side_effect=lambda k, d=None: state.get(k, d)), \
             patch.object(self.warp, "_run", runner), \
             patch.object(self.warp, "_probe_endpoint_handshake",
                          return_value={"endpoint": "162.159.192.7:2408",
                                        "status": "alive", "reason": "ok"}), \
             patch.object(self.warp, "_restore_endpoint_backup") as m_restore, \
             patch.object(self.warp, "warn") as m_warn:
            ok = self.warp._change_warp_endpoint("162.159.192.7:2408")
        self.assertFalse(ok)
        m_restore.assert_not_called()  # конфиг не изменился — рестартать нечего
        warn_texts = [c.args[0] for c in m_warn.call_args_list]
        self.assertTrue(any("Не удалось записать конфиг" in t
                            and "read-only" in t for t in warn_texts),
                        msg=warn_texts)
        self.assertFalse(
            (self.tmp / "wg-warp.conf.endpoint-backup").exists())

    def test_no_tcp_gate_in_source(self):
        """Контракт исходника: в _change_warp_endpoint больше нет TCP-гейта
        (bug 1.4 — корень ложных «эндпоинт не отвечает (TCP)»)."""
        src = (_PROJECT_ROOT / "chimera" / "modules" / "warp.py").read_text(
            encoding="utf-8")
        body = src.split("def _change_warp_endpoint")[1].split("\ndef ")[0]
        self.assertNotIn("tcp_ok", body)
        self.assertNotIn("не отвечает (TCP)", src)


class TestPickBestEndpoint(_ProbeCase):
    """_pick_best_endpoint — живость текущего по runtime-handshake, не TCP."""

    CAND = [{"endpoint": "162.159.192.7:2408", "tcp_ok": True,
             "icmp_ok": False, "rtt_ms": 40.0}]

    def test_current_dead_by_handshake_recommends_best(self):
        """Текущий без свежего handshake → рекомендован лучший кандидат,
        даже если у него нет ICMP (UDP-эндпоинты TCP/ICMP-зондам не доверяют)."""
        with patch.object(self.warp, "_get_warp_endpoint_full",
                          return_value="162.159.192.1:2408"), \
             patch.object(self.warp, "_tunnel_handshake_fresh",
                          return_value=False):
            best, reason = self.warp._pick_best_endpoint(self.CAND)
        self.assertEqual(best, "162.159.192.7:2408")
        self.assertIn("не подтверждён живым", reason)

    def test_current_alive_rtt_unmeasurable_keeps_current(self):
        """Туннель жив, но RTT текущего TCP-зондом не меряется (типичный кейс
        бага 1.4: TCP к портам WARP дропается) — «мёртвым» не объявляется."""
        with patch.object(self.warp, "_get_warp_endpoint_full",
                          return_value="162.159.192.1:2408"), \
             patch.object(self.warp, "_tunnel_handshake_fresh",
                          return_value=True), \
             patch.object(self.warp, "_probe_single_endpoint",
                          return_value={"tcp_ok": False, "icmp_ok": False,
                                        "rtt_ms": None}):
            best, reason = self.warp._pick_best_endpoint(self.CAND)
        self.assertIsNone(best)
        self.assertIn("не измеряется", reason)

    def test_current_alive_faster_candidate_recommended(self):
        with patch.object(self.warp, "_get_warp_endpoint_full",
                          return_value="162.159.192.1:2408"), \
             patch.object(self.warp, "_tunnel_handshake_fresh",
                          return_value=True), \
             patch.object(self.warp, "_probe_single_endpoint",
                          return_value={"tcp_ok": True, "icmp_ok": True,
                                        "rtt_ms": 100.0}):
            best, reason = self.warp._pick_best_endpoint(self.CAND)
        self.assertEqual(best, "162.159.192.7:2408")
        self.assertIn("быстрее", reason)

    def test_current_alive_small_gain_keeps_current(self):
        with patch.object(self.warp, "_get_warp_endpoint_full",
                          return_value="162.159.192.1:2408"), \
             patch.object(self.warp, "_tunnel_handshake_fresh",
                          return_value=True), \
             patch.object(self.warp, "_probe_single_endpoint",
                          return_value={"tcp_ok": True, "icmp_ok": True,
                                        "rtt_ms": 50.0}):
            best, _ = self.warp._pick_best_endpoint(self.CAND)
        self.assertIsNone(best)

    def test_empty_candidates(self):
        best, reason = self.warp._pick_best_endpoint([])
        self.assertIsNone(best)
        self.assertIn("пуст", reason)


# ═════════════════════════════════════════════════════════════════════════════
#  BUG 1.4 — SELECTIVE-диагностика (Google AI / Gemini)
# ═════════════════════════════════════════════════════════════════════════════
class TestSelectiveDiagnostics(_ProbeCase):
    """_diagnose_selective_target — классификация отказов SELECTIVE-целей."""

    def _diag(self, target="ai.example", service_active=True,
              handshake=None, trace=("AMS", "NL", True), resolve=None,
              route_get="203.0.113.10 dev wg-warp src 172.16.0.2",
              curl_rc=0, curl_stdout="404", curl_stderr=""):
        hs = handshake if handshake is not None else 1_700_000_000
        runner = WgRunner(handshake_default=hs)

        def fake_run(cmd, **kw):
            j = " ".join(str(a) for a in cmd)
            if j.startswith("curl"):
                return subprocess.CompletedProcess(
                    [str(a) for a in cmd], curl_rc, stdout=curl_stdout,
                    stderr=curl_stderr)
            return runner(cmd, **kw)

        resolve = resolve if resolve is not None else (["203.0.113.10"], None)
        with patch.object(self.warp, "_warp_service_active",
                          return_value=service_active), \
             patch.object(self.warp, "_wg_latest_handshake", return_value=hs), \
             patch.object(self.warp, "_fetch_trace_meta", return_value=trace), \
             patch.object(self.warp, "_resolve_domain_ipv4",
                          return_value=resolve), \
             patch.object(self.warp, "_route_get", return_value=route_get), \
             patch.object(self.warp, "_run", fake_run), \
             patch.object(self.warp, "time", _FakeTime()):
            return self.warp._diagnose_selective_target(target)

    def test_class_endpoint_dead_service_inactive(self):
        res = self._diag(service_active=False)
        self.assertEqual(res["class"], "endpoint_dead")
        self.assertIn("не активен", res["detail"])

    def test_class_endpoint_dead_no_handshake(self):
        res = self._diag(handshake=0)
        self.assertEqual(res["class"], "endpoint_dead")
        self.assertIn("handshake", res["detail"])

    def test_class_endpoint_dead_stale_handshake(self):
        fake_time = _FakeTime(start=1_700_000_000.0 + 10_000)
        with patch.object(self.warp, "_warp_service_active", return_value=True), \
             patch.object(self.warp, "_wg_latest_handshake",
                          return_value=1_700_000_000), \
             patch.object(self.warp, "time", fake_time):
            res = self.warp._diagnose_selective_target("ai.example")
        self.assertEqual(res["class"], "endpoint_dead")
        self.assertIn("несвежий", res["detail"])

    def test_class_endpoint_dead_trace_off(self):
        """trace-курл сам не прошёл (warp=off) → первый класс отказа."""
        res = self._diag(trace=(None, None, False))
        self.assertEqual(res["class"], "endpoint_dead")
        self.assertIn("warp=off", res["detail"])

    def test_class_not_routed_resolve_failure(self):
        """Цель не резолвится — SELECTIVE-правила не могут её покрыть."""
        res = self._diag(resolve=([], "gaierror: Name or service not known"))
        self.assertEqual(res["class"], "not_routed")
        self.assertIn("не резолвится", res["detail"])

    def test_class_not_routed_route_outside_tunnel(self):
        """Туннель жив, но ip route get уводит мимо wg-warp (ротация IP)."""
        res = self._diag(route_get="203.0.113.10 via 192.0.2.1 dev ens3")
        self.assertEqual(res["class"], "not_routed")
        self.assertIn("мимо wg-warp", res["detail"])

    def test_class_ok_on_404(self):
        """404 — сервис ГОВОРИТ с нами через туннель (путь жив)."""
        res = self._diag(curl_stdout="404")
        self.assertEqual(res["class"], "ok")
        self.assertIn("404", res["detail"])

    def test_class_service_blocked_on_403(self):
        """Туннель жив (warp=on), но 403 — выходной IP Cloudflare отвергнут."""
        res = self._diag(curl_stdout="403")
        self.assertEqual(res["class"], "service_blocked")
        self.assertIn("туннель жив", res["detail"])
        self.assertIn("403", res["detail"])

    def test_class_service_blocked_on_connect_error(self):
        """connect/TLS-ошибка при живом trace (warp=on) → второй класс, НЕ
        «эндпоинт недоступен»."""
        res = self._diag(curl_rc=7, curl_stdout="",
                         curl_stderr="curl: (7) Failed to connect to "
                                    "ai.example port 443: Connection reset")
        self.assertEqual(res["class"], "service_blocked")
        self.assertIn("Connection reset", res["detail"])


class TestSelectiveDiagAdvice(_ProbeCase):
    """_selective_diag_advice — тексты классов РАЗДЕЛЕНЫ (bug 1.4)."""

    def test_endpoint_dead_advice(self):
        headline, advice = self.warp._selective_diag_advice(
            {"class": "endpoint_dead", "detail": "handshake нет"})
        self.assertIn("Эндпоинт недоступен: WireGuard handshake не проходит",
                      headline)
        self.assertTrue(any("другой эндпоинт/порт из пула" in a for a in advice))

    def test_service_blocked_advice(self):
        headline, advice = self.warp._selective_diag_advice(
            {"class": "service_blocked", "detail": "HTTP 403"})
        self.assertIn("Туннель жив (handshake OK, warp=on)", headline)
        self.assertIn("выходной IP Cloudflare", headline)
        self.assertTrue(any("сменить эндпоинт" in a for a in advice))
        self.assertTrue(any("для Google AI (Gemini) пулы WARP часто непригодны"
                            in a for a in advice))
        self.assertTrue(any("AdGuard Home" in a for a in advice))

    def test_not_routed_advice(self):
        headline, advice = self.warp._selective_diag_advice(
            {"class": "not_routed", "detail": "мимо wg-warp"})
        self.assertIn("не маршрутизируется", headline)
        self.assertTrue(any("SELECTIVE" in a for a in advice))

    def test_ok_advice_no_warning(self):
        headline, advice = self.warp._selective_diag_advice(
            {"class": "ok", "detail": "HTTP 200"})
        self.assertIn("работает через WARP", headline)
        self.assertEqual(advice, [])


class TestSelectiveDiagTargets(_ProbeCase):
    """_selective_diag_targets — Google AI список первым, без хардкода."""

    def test_google_ai_list_first_then_custom(self):
        with patch.object(self.warp, "get_enabled_list_domains",
                          return_value=["ai-one.example", "ai-two.example"]), \
             patch.object(self.warp, "_state_get",
                          side_effect=lambda k, d=None:
                          {"WARP_CUSTOM_DOMAINS": ["mine.example"]}.get(k, d)):
            targets = self.warp._selective_diag_targets()
        self.assertEqual(targets, ["ai-one.example", "mine.example"])

    def test_custom_only_when_list_disabled(self):
        with patch.object(self.warp, "get_enabled_list_domains",
                          return_value=[]), \
             patch.object(self.warp, "_state_get",
                          side_effect=lambda k, d=None:
                          {"WARP_CUSTOM_DOMAINS": ["mine.example",
                                                   "other.example"]}.get(k, d)):
            targets = self.warp._selective_diag_targets()
        self.assertEqual(targets, ["mine.example"])

    def test_empty_when_nothing(self):
        with patch.object(self.warp, "get_enabled_list_domains",
                          return_value=[]), \
             patch.object(self.warp, "_state_get",
                          side_effect=lambda k, d=None: d):
            self.assertEqual(self.warp._selective_diag_targets(), [])


# ═════════════════════════════════════════════════════════════════════════════
#  BUG 1.4 — резолвер SELECTIVE (DoH-первым, честные отказы, лог синка)
# ═════════════════════════════════════════════════════════════════════════════
class TestResolveHardening(_ProbeCase):
    """DoH-резолв + честные отказы вместо тихих пустых правил."""

    def _curl_runner(self, doh_answers):
        """doh_answers: {подстрока URL: (rc, stdout)}; всё остальное rc=0."""

        class _R:
            def __init__(self):
                self.calls = []

            def __call__(self, cmd, **kw):
                j = " ".join(str(a) for a in cmd)
                self.calls.append(j)
                for key, (rc, out) in doh_answers.items():
                    if key in j:
                        return subprocess.CompletedProcess(
                            [str(a) for a in cmd], rc, stdout=out, stderr="")
                return subprocess.CompletedProcess(
                    [str(a) for a in cmd], 0, stdout="", stderr="")

        return _R()

    def test_doh_all_a_records(self):
        body = json.dumps({"Status": 0, "Answer": [
            {"type": 1, "data": "203.0.113.10"},
            {"type": 1, "data": "203.0.113.11"},
            {"type": 5, "data": "cname.example"},  # CNAME — не A
        ]})
        runner = self._curl_runner({"1.1.1.1/dns-query": (0, body)})
        with patch.object(self.warp, "_run", runner):
            ips = self.warp._doh_resolve_domain("ai.example")
        self.assertEqual(ips, ["203.0.113.10", "203.0.113.11"])

    def test_doh_second_provider_used(self):
        """Cloudflare DoH недоступен → Google 8.8.8.8 отдаёт ответ."""
        body = json.dumps({"Status": 0,
                           "Answer": [{"type": 1, "data": "203.0.113.20"}]})
        runner = self._curl_runner({"8.8.8.8/resolve": (0, body)})
        with patch.object(self.warp, "_run", runner):
            ips = self.warp._doh_resolve_domain("ai.example")
        self.assertEqual(ips, ["203.0.113.20"])

    def test_doh_dead_falls_back_to_getaddrinfo(self):
        """Оба DoH недоступны → системный резолвер (лучше так, чем никак)."""
        runner = self._curl_runner({})  # все curl rc=0, пустой stdout
        gai = [(2, 1, 6, "", ("203.0.113.30", 0))]
        with patch.object(self.warp, "_run", runner), \
             patch.object(self.warp.socket, "getaddrinfo", return_value=gai):
            ips, err = self.warp._resolve_domain_ipv4("ai.example")
        self.assertEqual(ips, ["203.0.113.30"])
        self.assertIsNone(err)

    def test_union_doh_and_system_answers(self):
        """РЕГРЕССИЯ (баг-репорт 26.12.2026): DoH 1.1.1.1 и системный
        резолвер (которым РЕАЛЬНО резолвит Xray — dns.servers, типично
        127.0.0.1:53) расходятся на Google Anycast (7 из 30 доменов
        google_ai) → /32-маршруты обязаны покрывать ОБА множества:
        Xray звонит по локальным ответам, DoH добавляет полноту.
        Раньше DoH-ответ полностью заменял системный — трафик тихо
        уходил мимо wg-warp (REGION: RU → REFUSED 1060)."""
        body = json.dumps({"Status": 0,
                           "Answer": [{"type": 1, "data": "203.0.113.10"}]})
        runner = self._curl_runner({"1.1.1.1/dns-query": (0, body)})
        gai = [(2, 1, 6, "", ("203.0.113.99", 0))]   # ДРУГАЯ подсеть локально
        with patch.object(self.warp, "_run", runner), \
                patch.object(self.warp.socket, "getaddrinfo", return_value=gai):
            ips, err = self.warp._resolve_domain_ipv4("ai.example")
        self.assertIsNone(err)
        self.assertEqual(ips, ["203.0.113.10", "203.0.113.99"])

    def test_union_dedupes_overlapping_answers(self):
        body = json.dumps({"Status": 0, "Answer": [
            {"type": 1, "data": "203.0.113.10"},
            {"type": 1, "data": "203.0.113.11"},
        ]})
        runner = self._curl_runner({"1.1.1.1/dns-query": (0, body)})
        gai = [(2, 1, 6, "", ("203.0.113.11", 0))]   # пересечение множеств
        with patch.object(self.warp, "_run", runner), \
                patch.object(self.warp.socket, "getaddrinfo", return_value=gai):
            ips, err = self.warp._resolve_domain_ipv4("ai.example")
        self.assertIsNone(err)
        self.assertEqual(ips, ["203.0.113.10", "203.0.113.11"])

    def test_union_both_sources_dead_reports_both(self):
        runner = self._curl_runner({})
        with patch.object(self.warp, "_run", runner), \
                patch.object(self.warp.socket, "getaddrinfo",
                             side_effect=OSError("Name or service not known")):
            ips, err = self.warp._resolve_domain_ipv4("ai.example")
        self.assertEqual(ips, [])
        self.assertIn("DoH", err)
        self.assertIn("Name or service not known", err)

    def test_resolve_failure_reported(self):
        """DoH мертвы + getaddrinfo gaierror → честная причина отказа."""
        runner = self._curl_runner({})
        with patch.object(self.warp, "_run", runner), \
             patch.object(self.warp.socket, "getaddrinfo",
                          side_effect=OSError("Name or service not known")):
            ips, err = self.warp._resolve_domain_ipv4("ai.example")
        self.assertEqual(ips, [])
        self.assertIn("Name or service not known", err)

    def test_detailed_resolution_collects_failures(self):
        body = json.dumps({"Status": 0,
                           "Answer": [{"type": 1, "data": "203.0.113.10"}]})
        runner = self._curl_runner({"ai.example": (0, body)})

        def resolve(domain):
            if domain == "ai.example":
                return ["203.0.113.10"], None
            return [], "gaierror: fail"

        with patch.object(self.warp, "_resolve_domain_ipv4",
                          side_effect=resolve):
            cidrs, failed = self.warp._resolve_domains_detailed(
                ["ai.example", "bad.example"])
        self.assertEqual(cidrs, ["203.0.113.10/32"])
        self.assertEqual(failed, [("bad.example", "gaierror: fail")])


class TestApplySelectiveModeHardening(_ProbeCase):
    """_warp_apply_selective_mode — отказы резолва НЕ тихие (bug 1.4)."""

    def _apply(self, resolved, failed, domains=("ai.example",)):
        with patch.object(self.warp, "_clear_active_routes"), \
             patch.object(self.warp, "_add_route") as m_add, \
             patch.object(self.warp, "_manage_cron") as m_cron, \
             patch.object(self.warp, "_warp_state_save_autonomously"), \
             patch.object(self.warp, "get_enabled_curated_domains",
                          return_value=[]), \
             patch.object(self.warp, "_resolve_domains_detailed",
                          return_value=(resolved, failed)) as m_res, \
             patch.object(self.warp, "info"), \
             patch.object(self.warp, "success") as m_ok, \
             patch.object(self.warp, "warn") as m_warn:
            self.warp._warp_apply_selective_mode([], list(domains))
        return m_add, m_cron, m_ok, m_warn

    def test_full_resolve_failure_warns_no_success(self):
        """Ни один домен не разрешён → предупреждение, «успеха» НЕТ."""
        m_add, m_cron, m_ok, m_warn = self._apply([], [("ai.example", "gaierror")])
        warn_texts = [c.args[0] for c in m_warn.call_args_list]
        self.assertTrue(any("Ни один из 1 доменов SELECTIVE не разрешён" in t
                            for t in warn_texts), msg=warn_texts)
        self.assertTrue(any("МИМО туннеля" in t for t in warn_texts),
                        msg=warn_texts)
        m_ok.assert_not_called()
        m_cron.assert_called_once_with(True)  # cron остаётся — повторит резолв

    def test_partial_failure_warns_but_applies(self):
        m_add, m_cron, m_ok, m_warn = self._apply(
            ["203.0.113.10/32"], [("bad.example", "gaierror")],
            domains=("ai.example", "bad.example"))
        warn_texts = [c.args[0] for c in m_warn.call_args_list]
        self.assertTrue(any("Не разрешены 1 из 2 доменов" in t
                            for t in warn_texts), msg=warn_texts)
        m_ok.assert_called_once()
        added = [c.args[0] for c in m_add.call_args_list]
        self.assertIn("203.0.113.10/32", added)

    def test_all_good_plain_success(self):
        m_add, m_cron, m_ok, m_warn = self._apply(["203.0.113.10/32"], [])
        m_ok.assert_called_once()
        m_warn.assert_not_called()


class TestStandaloneSyncHardening(_ProbeCase):
    """_standalone_sync — лог действий, консервативность при отказе резолва."""

    def _state_file(self, routes, domains=("ai.example",), ips=()):
        state = {"warp_mode": "selective",
                 "warp_custom_domains": list(domains),
                 "warp_custom_ips": list(ips),
                 "warp_active_routes": list(routes)}
        (self.tmp / "state.json").write_text(json.dumps(state))
        return self.tmp / "state.json"

    def _sync(self, resolved, failed):
        runner = WgRunner()
        logs = []
        core = sys.modules["chimera._core"]
        with patch.object(core, "log_to_file",
                          side_effect=lambda lvl, msg: logs.append((lvl, msg))), \
             patch.object(self.warp, "get_enabled_curated_domains",
                          return_value=[]), \
             patch.object(self.warp, "_resolve_domains_detailed",
                          return_value=(resolved, failed)), \
             patch.object(self.warp, "_run", runner):
            self.warp._standalone_sync()
        return runner, logs

    def test_full_resolve_failure_keeps_routes_and_logs(self):
        """Полный отказ резолва: маршруты НЕ трогаем (последний известный
        рабочий набор), WARN в лог — cron больше не молчит."""
        sf = self._state_file(routes=["203.0.113.10/32"])
        runner, logs = self._sync([], [("ai.example", "gaierror: fail")])
        self.assertFalse(any("ip route del" in c for c in runner.calls),
                         msg=runner.calls)
        self.assertFalse(any("ip route add" in c for c in runner.calls),
                         msg=runner.calls)
        state = json.loads(sf.read_text())
        self.assertEqual(state["warp_active_routes"], ["203.0.113.10/32"])
        self.assertTrue(any(lvl == "WARN" and "резолв не удался" in msg
                            for lvl, msg in logs), msg=logs)

    def test_partial_failure_keeps_old_routes_adds_new(self):
        """Частичный отказ: старые маршруты НЕ снимаются, новые добавляются."""
        sf = self._state_file(routes=["198.51.100.5/32"], ips=("203.0.113.99",))
        runner, logs = self._sync(["203.0.113.10/32"],
                                  [("bad.example", "gaierror")], )
        self.assertIn("ip route add 203.0.113.10/32 dev wg-warp", runner.calls)
        self.assertIn("ip route add 203.0.113.99/32 dev wg-warp", runner.calls)
        self.assertNotIn("ip route del 198.51.100.5/32 dev wg-warp", runner.calls)
        state = json.loads(sf.read_text())
        self.assertIn("203.0.113.10/32", state["warp_active_routes"])
        self.assertIn("203.0.113.99/32", state["warp_active_routes"])
        self.assertTrue(any(lvl == "WARN" and "не разрешаются" in msg
                            for lvl, msg in logs), msg=logs)

    def test_no_failure_rotates_routes_and_logs(self):
        """Обычная ротация (без отказов): и снятие, и добавление, INFO-лог о
        том, что сделано."""
        sf = self._state_file(routes=["198.51.100.5/32"])
        runner, logs = self._sync(["203.0.113.10/32"], [])
        self.assertIn("ip route del 198.51.100.5/32 dev wg-warp", runner.calls)
        self.assertIn("ip route add 203.0.113.10/32 dev wg-warp", runner.calls)
        self.assertTrue(any(lvl == "INFO" and "маршруты обновлены" in msg
                            for lvl, msg in logs), msg=logs)
        state = json.loads(sf.read_text())
        self.assertEqual(state["warp_active_routes"], ["203.0.113.10/32"])

    def test_no_changes_no_kernel_touch(self):
        sf = self._state_file(routes=["203.0.113.10/32"])
        runner, logs = self._sync(["203.0.113.10/32"], [])
        self.assertFalse(any("ip route" in c for c in runner.calls),
                         msg=runner.calls)


# ═════════════════════════════════════════════════════════════════════════════
#  BUG 1.4 апгрейд — анонимная AI-проба Gemini в SELECTIVE-диагностике
# ═════════════════════════════════════════════════════════════════════════════
class TestSelectiveDiagAiProbe(_ProbeCase):
    """_diagnose_selective_target для AI-целей: вердикт анонимной пробы
    Gemini (ai_probe) уточняет классы ok/service_blocked, отказ запоминается
    в warp_exit_memory, INCONCLUSIVE не меняет HTTP-фолбэк; verify-after;
    _trace_exit_ip; пункты меню WARP 11/12/13 (ленивые импорты)."""

    AI_TARGET = "ai.google.example"
    EXIT_IP = "198.51.100.77"

    def _diag_ai(self, target=AI_TARGET, in_google_ai=True,
                 verdict="SERVING", reason="модель ответила", place="Гамбург",
                 gl_region="DE", gl_ambiguous=False, exit_ip=EXIT_IP,
                 curl_rc=0, curl_stdout="404", curl_stderr="",
                 trace_seq=(("AMS", "NL", True), ("AMS", "NL", True))):
        """Прогон _diagnose_selective_target с замоканной пробой Gemini.
        trace_seq — последовательные ответы _fetch_trace_meta (шаг 2 +
        verify-after); exit_ip — тело cdn-cgi/trace для _trace_exit_ip
        (None — trace без warp=on → выходной IP не определён)."""
        runner = WgRunner(handshake_default=1_700_000_000)

        def fake_run(cmd, **kw):
            j = " ".join(str(a) for a in cmd)
            if "cdn-cgi/trace" in j:
                body = (f"fl=1\nh=www.cloudflare.com\nip={exit_ip}\n"
                        "warp=on\ncolo=AMS\n" if exit_ip else "fl=1\n")
                return subprocess.CompletedProcess(
                    [str(a) for a in cmd], 0, stdout=body, stderr="")
            if j.startswith("curl"):
                return subprocess.CompletedProcess(
                    [str(a) for a in cmd], curl_rc, stdout=curl_stdout,
                    stderr=curl_stderr)
            return runner(cmd, **kw)

        ai_domains = [target] if in_google_ai else []
        pr = {"verdict": verdict, "reason": reason, "detail": "", "place": place,
              "elapsed": 0.1, "via": "plain", "iface": "wg-warp"}
        gl = {"region": gl_region, "ambiguous": gl_ambiguous,
              "detail": "", "elapsed": 0.1}
        with patch.object(self.warp, "get_enabled_list_domains",
                          return_value=ai_domains), \
             patch.object(self.warp, "_warp_service_active",
                          return_value=True), \
             patch.object(self.warp, "_wg_latest_handshake",
                          return_value=1_700_000_000), \
             patch.object(self.warp, "_fetch_trace_meta",
                          side_effect=list(trace_seq)), \
             patch.object(self.warp, "_resolve_domain_ipv4",
                          return_value=(["203.0.113.10"], None)), \
             patch.object(self.warp, "_route_get",
                          return_value="203.0.113.10 dev wg-warp src 172.16.0.2"), \
             patch.object(self.warp, "_run", fake_run), \
             patch.object(self.warp, "time", _FakeTime()), \
             patch("chimera.modules.ai_probe.probe_gemini",
                   return_value=pr) as m_pr, \
             patch("chimera.modules.ai_probe.probe_google_region",
                   return_value=gl) as m_gl, \
             patch("chimera.modules.warp_exit_memory.remember_rejection"
                   ) as m_mem:
            res = self.warp._diagnose_selective_target(target)
        return res, m_pr, m_gl, m_mem

    def test_gemini_serving_class_ok_with_place_and_gl(self):
        """SERVING → ok; detail называет место и Google-регион, поле gl
        доезжает до рендера (строка «Google-регион выхода»)."""
        res, m_pr, m_gl, m_mem = self._diag_ai()
        self.assertEqual(res["class"], "ok")
        self.assertIn("место", res["detail"])
        self.assertIn("Гамбург", res["detail"])
        self.assertIn("Google-регион: DE", res["detail"])
        self.assertEqual(res["gl"], "DE")
        m_pr.assert_called_once()
        m_gl.assert_called_once()
        m_mem.assert_not_called()

    def test_gemini_refused_service_blocked_and_remember_rejection(self):
        """REFUSED → service_blocked с точной причиной; выходной IP
        запомнен парой ("gemini", ip, "REFUSED") — пул больше не выберет
        этот выход."""
        res, m_pr, m_gl, m_mem = self._diag_ai(
            verdict="REFUSED", reason="Gemini отвергает этот выходной IP")
        self.assertEqual(res["class"], "service_blocked")
        self.assertIn("туннель жив", res["detail"])
        self.assertIn("REFUSED", res["detail"])
        self.assertIn("Gemini отвергает этот выходной IP", res["detail"])
        m_mem.assert_called_once_with("gemini", self.EXIT_IP, "REFUSED")

    def test_gemini_captcha_and_denied_service_blocked(self):
        """CAPTCHA/DENIED — тот же класс service_blocked (антифрод Google
        отверг выход), IP запоминается."""
        for verdict in ("CAPTCHA", "DENIED"):
            with self.subTest(verdict=verdict):
                res, _pr, _gl, m_mem = self._diag_ai(verdict=verdict,
                                                     reason="антифрод")
                self.assertEqual(res["class"], "service_blocked")
                self.assertIn(verdict, res["detail"])
                m_mem.assert_called_once_with("gemini", self.EXIT_IP, verdict)

    def test_gemini_inconclusive_http_fallback_kept(self):
        """INCONCLUSIVE — проба НЕ решает: HTTP 404 → старый ok, вердикт
        пробы только дописан к detail; память не тронута."""
        res, _pr, _gl, m_mem = self._diag_ai(
            verdict="INCONCLUSIVE", reason="страница ответила без сессия-полей",
            curl_stdout="404")
        self.assertEqual(res["class"], "ok")
        self.assertIn("HTTP 404", res["detail"])
        self.assertIn("INCONCLUSIVE", res["detail"])
        m_mem.assert_not_called()

    def test_non_ai_target_probe_not_called(self):
        """Цель вне списка google_ai (и не *gemini.google.com) — проба
        Gemini вообще не запускается, gl остаётся None."""
        res, m_pr, m_gl, m_mem = self._diag_ai(
            target="plain.example", in_google_ai=False, curl_stdout="200")
        self.assertEqual(res["class"], "ok")
        m_pr.assert_not_called()
        m_gl.assert_not_called()
        self.assertIsNone(res.get("gl"))
        m_mem.assert_not_called()

    def test_ai_target_recognized_by_gemini_domain_suffix(self):
        """*gemini.google.com — AI-цель даже без включённого списка
        google_ai (диагностика не привязана к курируемым спискам)."""
        res, m_pr, _gl, _m_mem = self._diag_ai(
            target="gemini.google.com", in_google_ai=False)
        self.assertEqual(res["class"], "ok")
        m_pr.assert_called_once()
        self.assertEqual(res["gl"], "DE")

    def test_verify_after_tunnel_died_during_diag(self):
        """Туннель умер, пока шла диагностика: первый trace жив, повторный
        (verify-after) мёртв → endpoint_dead, а не ложный ok."""
        res, _pr, _gl, _m_mem = self._diag_ai(
            trace_seq=(("AMS", "NL", True), (None, None, False)))
        self.assertEqual(res["class"], "endpoint_dead")
        self.assertIn("туннель умер во время диагностики", res["detail"])
        self.assertIn("повторный trace не прошёл", res["detail"])

    def test_gl_ambiguous_keeps_class_and_none_field(self):
        """GL-регион неоднозначен (ambiguous) или не определён — поле gl
        None, класс от пробы не зависит (информационно, не гейт)."""
        res, _pr, m_gl, _m_mem = self._diag_ai(
            gl_region=None, gl_ambiguous=True)
        self.assertEqual(res["class"], "ok")
        self.assertIsNone(res.get("gl"))
        self.assertIn("Google-регион: ?", res["detail"])
        m_gl.assert_called_once()

    # ── _trace_exit_ip: свой мини-хелпер (не из warp_pool) ──────────────
    def _trace(self, rc=0, stdout=""):
        r = subprocess.CompletedProcess(["curl"], rc, stdout=stdout, stderr="")
        with patch.object(self.warp, "_run", return_value=r):
            return self.warp._trace_exit_ip()

    def test_trace_exit_ip_parses_ip_when_warp_on(self):
        self.assertEqual(
            self._trace(stdout="fl=1\nip=203.0.113.9\nwarp=on\n"),
            "203.0.113.9")

    def test_trace_exit_ip_warp_off_returns_none(self):
        self.assertIsNone(
            self._trace(stdout="fl=1\nip=203.0.113.9\nwarp=off\n"))

    def test_trace_exit_ip_curl_error_returns_none(self):
        self.assertIsNone(self._trace(rc=7, stdout=""))

    # ── меню WARP: пункты 11/12/13 с ленивыми импортами ─────────────────
    def test_warp_menu_items_11_12_13_lazy_imports(self):
        """Пункты 11/12/13 зарегистрированы в do_manage_warp, обработчики —
        ленивые импорты ВНУТРИ функции (канон против циклических
        импортов: warp_pool/ai_probe сами подтягивают warp-хелперы)."""
        import inspect
        src = inspect.getsource(self.warp.do_manage_warp)
        self.assertIn('ch == "11" and installed', src)
        self.assertIn('ch == "12" and installed', src)
        self.assertIn('ch == "13" and installed', src)
        self.assertIn("Пул регистраций WARP", src)
        self.assertIn("Память выходов WARP", src)
        self.assertIn("AI-проба", src)
        self.assertIn("from chimera.modules.warp_pool import "
                      "do_manage_warp_pool", src)
        self.assertIn("from chimera.modules.warp_exit_memory import "
                      "do_manage_exit_memory", src)
        self.assertIn("from chimera.modules.ai_probe import "
                      "do_manage_ai_probe", src)

    def test_service_blocked_advice_mentions_warp_pool_for_probe(self):
        """Вердикт пробы в detail → рекомендация про пул регистраций и
        память выходов; без вердикта пункт не дублируется."""
        for verdict in ("REFUSED", "CAPTCHA", "DENIED"):
            headline, advice = self.warp._selective_diag_advice(
                {"class": "service_blocked",
                 "detail": f"туннель жив (warp=on, нода AMS), но Gemini "
                           f"отвергает выходной IP: {verdict} — ошибка"})
            self.assertTrue(
                any("Пул регистраций WARP (меню WARP → 11)" in a
                    for a in advice), msg=verdict)
            self.assertTrue(
                any("памятью IP (меню WARP → 12)" in a for a in advice),
                msg=verdict)
        headline, advice = self.warp._selective_diag_advice(
            {"class": "service_blocked", "detail": "HTTP 403"})
        self.assertFalse(any("Пул регистраций WARP" in a for a in advice))
        self.assertTrue(any("AdGuard Home" in a for a in advice))


if __name__ == "__main__":
    unittest.main(verbosity=2)
