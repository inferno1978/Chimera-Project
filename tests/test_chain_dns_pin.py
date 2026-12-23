#!/usr/bin/env python3
"""
tests/test_chain_dns_pin.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты DNS-пина exit-доменов в dns.hosts entry-конфига (инцидент
02.12.2026, причина A — каскад RU(entry) → NL(exit):9443).

После миграции DNS-зоны кэши резолверов на entry отдавали старую
A-запись — xray набирал мёртвый IP (старая A-запись):9443 (i/o
timeout). Прод-фикс был ручным пином exit-домена на актуальный IPv4 в
dns.hosts /etc/xray/config.json, но регенерация конфига генератором его
стирала. Фикс в репо: chain_nodes._collect_exit_dns_pins() — генератор
пинует домены exit-нод сам.

Покрывает (generate_xray_config_chain_entry_multi / _entry):
  1. Доменная нода (замок резолва на фикстуру-IPv4) → в dns.hosts есть
     пин «домен»: «IPv4»; vnext.address остаётся доменом.
  2. pin_ip: false у ноды → пина НЕТ, резолвер не зовётся (DDNS opt-out).
  3. Резолв падает (None) → пина нет, генерация НЕ падает.
  4. IP-литерал в address → пина нет, резолвер не зовётся.
  5. Две доменные ноды → обе запинены.

Резолв мокается на уровне chain_nodes._resolve_exit_dns_pin_ipv4 —
реального DNS/сети в тестах нет. Ядро — фейк _core.py в sys.modules
(паттерн test_chain_nodes.py, копия из test_health.py).
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


def _setup_core_in_sysmodules():
    """Загружает _core.py через exec и регистрирует фейк в sys.modules.

    Патчит Path.mkdir/touch/chmod, os.chown, os.geteuid — чтобы код _core.py
    выполнялся без побочных эффектов на ФС и без требования root.
    Копируется из tests/test_chain_nodes.py без изменений (эталонный паттерн).
    """
    core_path = _PROJECT_ROOT / "chimera" / "_core.py"
    src = core_path.read_text()
    g = {}
    with patch.object(Path, 'mkdir', lambda self, *a, **kw: None), \
         patch.object(Path, 'touch', lambda self, *a, **kw: None), \
         patch.object(Path, 'chmod', lambda self, *a, **kw: None), \
         patch('os.chown', lambda *a, **kw: None), \
         patch('os.geteuid', return_value=0):
        exec(compile(src, str(core_path), "exec"), g)
    fake_core = types.ModuleType("chimera._core")
    fake_core.__dict__.update(g)
    sys.modules["chimera._core"] = fake_core
    return fake_core


# Фикстуры по мотивам инцидента 02.12.2026 (каскад RU → NL); реальные
# адреса кейса вычищены политикой SECURITY_LEAK_POLICY — TEST-NET
# семантически эквивалентны (домен + пин-IPv4 + порт).
_EXIT_DOMAIN = "exit.example.org"
_EXIT_PIN_IP  = "198.51.100.236"
_EXIT_PORT    = 9443


class _DnsPinTestBase(unittest.TestCase):
    """База: фейк-ядро + CONFIG_DIR во временном каталоге + подготовка
    core-глобалей для generate_xray_config_chain_entry_multi (reality)."""

    def setUp(self):
        self._fake_core = _setup_core_in_sysmodules()
        self._tmpdir = tempfile.mkdtemp()
        self._config_dir = Path(self._tmpdir) / "xray"
        self._config_dir.mkdir(parents=True)
        self._resolver = MagicMock(return_value=_EXIT_PIN_IP)

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmpdir, ignore_errors=True)

    def _prepare_fake_core(self, nodes: list, **overrides):
        """Заполняет fake_core для multi-генерации entry (reality-режим).

        Паттерн TestChainEntryMultiPreservesUsers._prepare из
        tests/test_chain_nodes.py.
        """
        c = self._fake_core
        c._assert_reality_dest_sane = lambda *a, **kw: None
        c._run = MagicMock(return_value=MagicMock(returncode=0, stdout="", stderr=""))
        c._build_xhttp_settings = MagicMock(return_value=(
            {"path": "/xh", "mode": "stream-up"}, {"tcpFastOpen": True}))
        c._build_tls_settings_xhttp = MagicMock(return_value={
            "serverName": "test.example.com", "certificates": []})
        c._build_sockopt = MagicMock(return_value={"tcpFastOpen": True})
        c._build_exit_xhttp_outbound_settings = MagicMock(return_value={
            "path": "/x", "mode": "stream-up"})
        c._xray_log_block = MagicMock(return_value={"loglevel": "info"})
        c._apply_stats_to_config = MagicMock()
        c._set_config_owner = MagicMock()
        c.build_split_tunnel_routing_rules = MagicMock(return_value=[])
        c.generate_xray_config = MagicMock()
        c.generate_xray_config_xhttp = MagicMock()
        c.info = MagicMock()
        c.warn = MagicMock()
        c.success = MagicMock()
        c.log_to_file = MagicMock()
        c._h2_reapply_transport_if_active = MagicMock()
        c.PROTOCOL_MODE = "reality"
        c.PARAM_DOMAIN = "entry.example.com"
        c.PARAM_UUID = "11111111-2222-3333-4444-555555555555"
        c.XTLS_FLOW = "xtls-rprx-vision"
        c.XHTTP_MODE = "stream-up"
        c.XHTTP_PATH = "/xh"
        c.XHTTP_BACKEND_PORT = 8443
        c.XHTTP_TCP_NO_DELAY = False
        c.XHTTP_ENABLE_SESSION_RESUMPTION = False
        c.AWG_EXIT_ENABLED = False
        c.H2_EXIT_ENABLED = False
        c.PARAM_REALITY_DEST = ""
        c.PARAM_SOCKET_PATH = "/var/run/xray/vless-reality.sock"
        c.PARAM_SPIDERX = "/"
        c.PARAM_PRIVATE_KEY = "PRIV"
        c.PARAM_PUBLIC_KEY = "PUB"
        c.PARAM_SHORTID = "abcd1234"
        c.SERVER_PORT = 443
        c.AWG_FWMARK = 1000
        c.SPLIT_TUNNEL_ENABLED = False
        c.IS_IPV6_AVAILABLE = False
        c.DNSCRYPT_LISTEN_PORT = 5300
        c.DNSCRYPT_LISTEN_ADDR = "127.0.0.1"
        c.DNSCRYPT_INSTALLED = False
        c.CHAIN_BALANCER_STRATEGY = "roundRobin"
        c.CHAIN_PINNED_NODE_INDEX = -1
        c.CONFIG_DIR = self._config_dir
        c.XRAY_BIN = "/usr/local/bin/xray"
        c.Any = object
        c.CHAIN_NODES = nodes
        c.CHAIN_EXIT_HOST = ""
        c.CHAIN_EXIT_PORT = _EXIT_PORT
        c.CHAIN_EXIT_UUID = ""
        c.CHAIN_EXIT_PUBKEY = ""
        c.CHAIN_EXIT_SHORTID = ""
        c.CHAIN_EXIT_SNI = ""
        c.CHAIN_EXIT_FP = "chrome"
        # users.json во временном каталоге — единый источник юзеров
        users_file = self._config_dir / "users.json"
        users_file.write_text(json.dumps([]))
        c.USERS_FILE = users_file
        for k, v in overrides.items():
            setattr(c, k, v)

    def _mk_node(self, host: str, **extra) -> dict:
        """Exit-нода каскада (домен/IP + ключи REALITY)."""
        nd = {
            "host":    host,
            "port":    _EXIT_PORT,
            "uuid":    "exit-uuid-1234",
            "pubkey":  "EXIT_PUB",
            "shortid": "exit0123",
            "sni":     host,
            "fp":      "chrome",
            "proto":   "reality",
        }
        nd.update(extra)
        return nd

    def _generate_multi(self):
        """Зовёт РЕАЛЬНУЮ generate_xray_config_chain_entry_multi() с
        замоканным резолвером пина; возвращает конфиг из config.json."""
        from chimera.modules import chain_nodes
        # /usr/local/etc/xray не должен существовать — skip symlink-блок
        _orig_exists = Path.exists

        def _exists(p):
            if "usr/local/etc/xray" in str(p):
                return False
            return _orig_exists(p)

        with patch.object(Path, "exists", _exists), \
             patch.object(chain_nodes, "_resolve_exit_dns_pin_ipv4",
                          self._resolver):
            chain_nodes.generate_xray_config_chain_entry_multi()
        cfg_path = self._config_dir / "config.json"
        self.assertTrue(cfg_path.exists(),
                        "config.json должен быть создан в CONFIG_DIR")
        return json.loads(cfg_path.read_text())


class TestChainDnsPinMulti(_DnsPinTestBase):

    def test_domain_node_gets_dns_host_pin(self):
        """Доменная exit-нода → dns.hosts содержит «домен»: «IPv4»-пин
        (переживёт регенерацию конфига); vnext.address остаётся доменом."""
        self._prepare_fake_core([self._mk_node(_EXIT_DOMAIN)])
        cfg = self._generate_multi()
        hosts = cfg["dns"]["hosts"]
        self.assertIn(_EXIT_DOMAIN, hosts,
                      "dns.hosts обязан содержать пин exit-домена")
        self.assertEqual(hosts[_EXIT_DOMAIN], _EXIT_PIN_IP)
        # Базовые hosts не затёрты пином
        self.assertEqual(hosts["dns.google"], "8.8.8.8")
        self.assertEqual(hosts["localhost"], "127.0.0.1")
        # vnext → flat (xray ≥ v26.12.22): address на уровне settings
        # (пин не подменяет адрес диала)
        self.assertEqual(cfg["outbounds"][0]["settings"]["address"], _EXIT_DOMAIN)
        self.assertEqual(cfg["outbounds"][0]["settings"]["port"], _EXIT_PORT)

    def test_pin_ip_false_opts_out(self):
        """pin_ip: false у ноды → пина НЕТ и резолвер НЕ зовётся
        (DDNS-нода: адрес живёт за DNS, пин вреден)."""
        self._prepare_fake_core(
            [self._mk_node(_EXIT_DOMAIN, pin_ip=False)])
        cfg = self._generate_multi()
        self.assertNotIn(_EXIT_DOMAIN, cfg["dns"]["hosts"],
                         "pin_ip: false — пин ставиться НЕ должен")
        self._resolver.assert_not_called()

    def test_resolve_failure_graceful_skip(self):
        """Резолв падает (None) → пина нет, генерация НЕ падает
        (graceful skip: домен остаётся на совести DNS)."""
        self._resolver = MagicMock(return_value=None)
        self._prepare_fake_core([self._mk_node(_EXIT_DOMAIN)])
        cfg = self._generate_multi()   # не должен бросить исключение
        self.assertNotIn(_EXIT_DOMAIN, cfg["dns"]["hosts"])
        # Базовые hosts живы — конфиг валиден
        self.assertEqual(cfg["dns"]["hosts"]["dns.google"], "8.8.8.8")

    def test_ip_literal_node_not_pinned(self):
        """IP-литерал в address → пина нет, резолвер не зовётся
        (резолвить нечего)."""
        self._prepare_fake_core([self._mk_node("203.0.113.209")])
        cfg = self._generate_multi()
        self.assertNotIn("203.0.113.209", cfg["dns"]["hosts"])
        self._resolver.assert_not_called()

    def test_two_domain_nodes_both_pinned(self):
        """Две доменные ноды → обе запинены в dns.hosts."""
        self._prepare_fake_core([
            self._mk_node(_EXIT_DOMAIN),
            self._mk_node("de.example.com"),
        ])
        cfg = self._generate_multi()
        hosts = cfg["dns"]["hosts"]
        self.assertEqual(hosts.get(_EXIT_DOMAIN), _EXIT_PIN_IP)
        self.assertEqual(hosts.get("de.example.com"), _EXIT_PIN_IP)


class TestChainDnsPinSingleEntry(_DnsPinTestBase):
    """Legacy single-node генератор (generate_xray_config_chain_entry):
    CHAIN_EXIT_HOST доменом → пин тоже ставится (инцидент тот же)."""

    def test_single_entry_pins_exit_domain(self):
        self._prepare_fake_core(
            [],  # CHAIN_NODES пуст — single-режим по CHAIN_EXIT_HOST
            CHAIN_EXIT_HOST=_EXIT_DOMAIN,
            CHAIN_EXIT_PORT=_EXIT_PORT,
            CHAIN_EXIT_UUID="exit-uuid-1234",
            CHAIN_EXIT_PUBKEY="EXIT_PUB",
            CHAIN_EXIT_SHORTID="exit0123",
            CHAIN_EXIT_SNI=_EXIT_DOMAIN,
        )
        from chimera.modules import chain_nodes
        _orig_exists = Path.exists

        def _exists(p):
            if "usr/local/etc/xray" in str(p):
                return False
            return _orig_exists(p)

        with patch.object(Path, "exists", _exists), \
             patch.object(chain_nodes, "_resolve_exit_dns_pin_ipv4",
                          self._resolver):
            chain_nodes.generate_xray_config_chain_entry()
        cfg = json.loads((self._config_dir / "config.json").read_text())
        self.assertEqual(cfg["dns"]["hosts"].get(_EXIT_DOMAIN), _EXIT_PIN_IP)
        # адрес диала — домен (не подменён пином); flat (xray ≥ v26.12.22)
        self.assertEqual(
            cfg["outbounds"][0]["settings"]["address"],
            _EXIT_DOMAIN)


if __name__ == "__main__":
    unittest.main()
