#!/usr/bin/env python3
"""
tests/test_warp_awg.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты транспорта WARP-over-AmneziaWG (chimera/modules/warp_awg.py) +
транспорт-абстракции warp.py (_wg_bin/_wg_link_type/_warp_service_name/
_transport_label/_awg_scout_junk_args) + движок-first цепочки
_change_warp_endpoint + транспорт-aware таблицы подсетей.

Покрывает (ровно 27 тестов):
  1. Сборка AWG-конфига из полей WARP — корректность junk S/H (6):
     пресеты без S1-S4/H1-H4 (пир CF — vanilla-WG, ground truth warpscout
     -p awg: ровно jc/jmin/jmax+i1), round-trip конфига (add → parse),
     побайтовая обратимость add ↔ strip + идемпотентность, custom hex/CPS
     I1-I5 (дамп Wireshark), форма junk-билдеров DNS/STUN/QUIC/SIP/random.
  2. Жизненный цикл интерфейса/транспорта (5): enable (юнит с ЯВНЫМ путём,
     CPS-бёрст, верификация, state), полный откат при провале верификации,
     откат при ИСКЛЮЧЕНИИ на середине, disable с восстановлением vanilla,
     откат disable обратно в AWG.
  3. Резолюция транспорта (4): метка, тип kernel-link (в т.ч. через
     конфиг — источник правды), бинарь wg/awg (вкл. graceful без awg),
     имя systemd-юнита.
  4. Scout junk-аргументы + алиас (3): форма jc/jmin/jmax+i1-i5, пропуск
     пустых I2-I5 и фолбэк параметров из конфига, тождество
     _awg_probe_junk_args is _awg_scout_junk_args.
  5. Движок-first в _change_warp_endpoint (4): working → применение без
     wg-set-пробы; dead/torn_down → отказ с причиной; unverified → честный
     fallback; движок отсутствует → legacy-путь.
  6. Транспорт-aware таблица подсетей (3): amneziaawg-линк + awg set с
     junk + метка транспорта в строке + ре-хендшейк прода уходит в
     AWG-юнит (rehandshake_prod), graceful-повтор без junk на старых
     amneziaawg-tools, vanilla-путь без изменений.
  7. Интеграционный smoke (2): ленивые lookups движка здоровья резолвятся
     в НАСТОЯЩИЕ функции warp.py (identity, без моков) + полный реальный
     цепочка движок → warp → warp_awg по junk-аргументам.

НИКАКОЙ сети и root: _run/сокеты/верификация патчатся; конфиги и state
перенаправляются во tmp. Авто-выключение движок-first консультации в
pytest (warp._ENGINE_CONSULT_ENABLED=None) проверяется явно (5.4).
"""
from __future__ import annotations

import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import warp as warp_mod
from chimera.modules import warp_awg as wawg
from chimera.modules import warp_subnet_table as wst
from chimera.modules import warp_endpoint_health as weh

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

AWG_CONF = (
    "[Interface]\n"
    "PrivateKey = PRIVKEYBASE64\n"
    "Address = 172.16.0.2/32\n"
    "Table = off\n"
    "Jc = 5\n"
    "Jmin = 40\n"
    "Jmax = 70\n"
    "I1 = <b 0xdeadbeef><r 16>\n"
    "I2 = <b 0x000100002112a442><r 12>\n\n"
    "[Peer]\n"
    "PublicKey = PUBKEY\n"
    "Endpoint = 162.159.192.1:2408\n"
    "AllowedIPs = 0.0.0.0/0, ::/0\n"
    "PersistentKeepalive = 25\n"
)


def _cp(cmd, rc=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([str(a) for a in cmd], rc,
                                       stdout=stdout, stderr=stderr)


class AwgRunner:
    """Мок wawg._run: журнал вызовов, rc=0/is-active=active по умолчанию;
    raise_on — единожды бросить исключение (сбой на середине flight)."""

    def __init__(self, raise_on: str = ""):
        self.calls: list[str] = []
        self.raise_on = raise_on
        self._raised = False

    def __call__(self, cmd, capture=True, quiet=False, check=False):
        j = " ".join(str(a) for a in cmd)
        self.calls.append(j)
        if self.raise_on and not self._raised and self.raise_on in j:
            self._raised = True
            raise RuntimeError("boom: " + j)
        return _cp(cmd, 0, stdout="active\n")

    def flat(self):
        return self.calls


# ═══════════════════════════════════════════════════════════════════════════
#  1. СБОРКА AWG-КОНФИГА ИЗ ПОЛЕЙ WARP — JUNK S/H (6)
# ═══════════════════════════════════════════════════════════════════════════
class TestAwgConfigBuild(unittest.TestCase):

    def test_params_all_presets_shape_no_s_h(self):
        """Все пресеты: jc/jmin/jmax в диапазонах пресета, jmax ≥ jmin,
        I1 непуст; S1-S4/H1-H4 НЕ генерируются НИКОГДА (пир CF —
        vanilla-WG: изменённые заголовки он не поймёт). Custom без I1 —
        честный ValueError (якорь цепочки обязателен)."""
        for name, spec in wawg.WAWG_PRESETS.items():
            with self.subTest(preset=name):
                if name == "custom":
                    with self.assertRaises(ValueError):
                        wawg.generate_params(name)
                    p = wawg.generate_params(name, custom={"i1": "deadbeefcafe"})
                else:
                    p = wawg.generate_params(name)
                self.assertTrue(spec["jc"][0] <= p["jc"] <= spec["jc"][1])
                self.assertTrue(spec["jmin"][0] <= p["jmin"] <= spec["jmin"][1])
                self.assertGreaterEqual(p["jmax"], p["jmin"])
                self.assertTrue(p["i1"], "I1 — якорь junk-цепочки")
                for bad in ("s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"):
                    self.assertNotIn(bad, p)
                text = wawg.awg_directives_text(p)
                for bad in wawg.WAWG_FORBIDDEN_DIRECTIVES:
                    self.assertNotIn(f"{bad} =", text)

    def test_directives_and_config_roundtrip(self):
        """add → parse round-trip: параметры переживают запись в конфиг
        и читаются обратно без потерь (то, что прочитает awg-quick)."""
        p = wawg.generate_params("standard", rng=random.Random(42))
        conf = wawg.config_add_awg(WG_CONF_KEYS, p)
        parsed = wawg.config_parse_awg_params(conf)
        self.assertIsNotNone(parsed)
        for k in ("jc", "jmin", "jmax"):
            self.assertEqual(parsed[k], p[k], k)
        for k in ("i1", "i2", "i3", "i4", "i5"):
            self.assertEqual(parsed.get(k, ""), p[k], k)
        # директивы — строго в [Interface], до [Peer]
        self.assertLess(conf.index("Jc ="), conf.index("[Peer]"))

    def test_config_add_strip_idempotent_byte_identical(self):
        """strip(add(vanilla)) == vanilla ПОбайтово; add идемпотентен
        (повторная вставка не дублирует); strip вычищает и чужие S/H."""
        p = wawg.generate_params("quic", rng=random.Random(7))
        awg_conf = wawg.config_add_awg(WG_CONF_KEYS, p)
        self.assertEqual(wawg.config_strip_awg(awg_conf), WG_CONF_KEYS)
        self.assertEqual(wawg.config_add_awg(awg_conf, p), awg_conf)
        self.assertEqual(wawg.config_strip_awg(WG_CONF_KEYS), WG_CONF_KEYS)
        polluted = AWG_CONF + "S1 = 30\nH1 = 12345\n"
        self.assertNotIn("S1", wawg.config_strip_awg(polluted))
        self.assertNotIn("H1", wawg.config_strip_awg(polluted))

    def test_custom_hex_and_cps_validation(self):
        """Custom: голый hex (дамп Wireshark) нормализуется в <b 0x…>,
        CPS-цепочка проходит as-is; мусор/короткий hex/нет I1 — ValueError
        с точной причиной."""
        p = wawg.generate_params("custom", custom={
            "i1": "deadbeef00112233", "i2": "<b 0xcafe><r 8>",
            "jc": 4, "jmin": 40, "jmax": 70})
        self.assertEqual(p["i1"], "<b 0xdeadbeef00112233>")
        self.assertEqual(p["i2"], "<b 0xcafe><r 8>")
        self.assertEqual(p["i3"], "")
        with self.assertRaises(ValueError):
            wawg.generate_params("custom", custom={"i1": "zzzz"})
        with self.assertRaises(ValueError):
            wawg.generate_params("custom", custom={"i1": "aabb"})  # < 4 байт
        with self.assertRaises(ValueError):
            wawg.generate_params("custom", custom={"i2": "<b 0xcafe>"})  # нет I1

    def test_junk_builders_shapes(self):
        """Билдеры дают пакеты правильной формы (CPS → байты): DNS — RD=1 +
        qname + A/IN; STUN — type 0x0001, magic cookie 0x2112A442, txid 12;
        QUIC — long-header + version 1; SIP — «INVITE sip:»; random — только
        энтропия."""
        rng = random.Random(1)
        dns = wawg.cps_chain_bytes(wawg.junk_dns(rng), rng=rng)
        self.assertEqual(dns[2:4], b"\x01\x00")           # flags: RD=1
        self.assertIn(b"\x00\x01\x00\x01", dns)        # qtype A, qclass IN
        self.assertIn(b"\x00", dns)                       # qname-терминатор

        stun = wawg.cps_chain_bytes(wawg.junk_stun(rng), rng=rng)
        self.assertEqual(stun[0:2], b"\x00\x01")          # Binding Request
        self.assertEqual(stun[2:4], b"\x00\x00")          # length 0
        self.assertEqual(stun[4:8], b"\x21\x12\xa4\x42")  # magic cookie
        self.assertGreaterEqual(len(stun), 16)            # + 12 байт txid

        quic = wawg.cps_chain_bytes(wawg.junk_quic(rng), rng=rng)
        self.assertEqual(quic[0] & 0xC0, 0xC0)            # long header
        self.assertEqual(quic[1:5], b"\x00\x00\x00\x01")  # version = 1
        self.assertEqual(quic[5], 8)                       # DCID len

        sip = wawg.cps_chain_bytes(wawg.junk_sip(rng), rng=rng)
        self.assertTrue(sip.startswith(b"INVITE sip:"))
        self.assertIn(b"SIP/2.0", sip)

        rnd_chain = wawg.junk_random(rng)
        self.assertRegex(rnd_chain, r"^<r \d+>$")
        self.assertGreaterEqual(len(wawg.cps_chain_bytes(rnd_chain, rng=rng)), 32)

    def test_forbidden_directives_never_rendered(self):
        """Даже если в params подсунули s1-s4/h1-h4 — рендер их НЕ выведет:
        WAWG_WRITTEN_DIRECTIVES все на месте, forbidden — ни одного."""
        poisoned = dict(wawg.generate_params("standard", rng=random.Random(3)),
                        s1=30, s2=40, s3=12, s4=20, h1=1, h2=2, h3=3, h4=4)
        text = wawg.awg_directives_text(poisoned)
        for good in ("Jc =", "Jmin =", "Jmax =", "I1 ="):
            self.assertIn(good, text)
        for bad in wawg.WAWG_FORBIDDEN_DIRECTIVES:
            self.assertNotIn(f"{bad} =", text)


# ═══════════════════════════════════════════════════════════════════════════
#  2. ЖИЗНЕННЫЙ ЦИКЛ ТРАНСПОРТА: UP/TEARDOWN + ОТКАТЫ (5)
# ═══════════════════════════════════════════════════════════════════════════
class TestTransportLifecycle(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="wawg-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.cfg = self.tmp / "wg-warp.conf"
        self.cfg.write_text(WG_CONF_KEYS)
        self._patches = [
            patch.object(warp_mod, "WG_CONFIG", self.cfg),
            patch.object(wawg, "WAWG_STATE_FILE", self.tmp / "warp_awg_state.json"),
            patch.object(wawg, "WAWG_UNIT_PATH", self.tmp / "chimera-warp-awg.service"),
            patch.object(wawg, "WAWG_CONF_BACKUP", self.tmp / "wg-warp.conf.awg-backup"),
            patch.object(wawg, "_verify_transport", return_value=(True, "ok")),
            patch.object(warp_mod, "_verify_warp_handshake", return_value=(True, True)),
            patch.object(warp_mod, "_get_warp_endpoint", return_value="162.159.192.1:2408"),
            patch.object(wawg, "_info"), patch.object(wawg, "_success"),
            patch.object(wawg, "_warn"), patch.object(warp_mod, "info"),
            patch.object(warp_mod, "success"), patch.object(warp_mod, "warn"),
            patch.object(warp_mod, "_tool_on_path", return_value=True),
        ]
        for p in self._patches:
            p.start()
            self.addCleanup(p.stop)

    def _state(self):
        return wawg.state_load()

    def test_enable_success_flow(self):
        """Включение: AWG-директивы в конфиге, юнит с ЯВНЫМ путём к
        /etc/wireguard/wg-warp.conf (Mode B: пакетный awg-quick@ ищет только
        /etc/amnezia/amneziawg/), vanilla глушится, CPS-бёрст реально уходит
        в Endpoint, верификация, state с параметрами."""
        runner = AwgRunner()
        sock = MagicMock()
        sock.__enter__.return_value = sock   # with socket.socket() as s → сам мок
        with patch.object(wawg, "_run", runner), \
             patch.object(wawg.socket, "socket", return_value=sock):
            ok, why = wawg.transport_enable()
        self.assertTrue(ok, why)
        # конфиг получил директивы, vanilla-строки не тронуты
        conf = self.cfg.read_text()
        self.assertIn("Jc = ", conf)
        self.assertIn("Endpoint = 162.159.192.1:2408", conf)
        self.assertFalse((self.tmp / "wg-warp.conf.awg-backup").exists())
        # юнит: ЯВНЫЙ путь к конфигу + awg-quick up (Mode B: пакетный
        # awg-quick@ ищет только /etc/amnezia/amneziawg/)
        unit = (self.tmp / "chimera-warp-awg.service").read_text()
        self.assertIn("awg-quick", unit)
        self.assertIn(f" up {self.cfg}", unit)
        self.assertIn(f" down {self.cfg}", unit)
        # порядок: юнит-файл установлен+daemon-reload ДО глушения vanilla,
        # awg-старт — ПОСЛЕ (имя интерфейса wg-warp освобождается только
        # после stop vanilla; сбой установки юнита не трогает живой прод)
        f = runner.flat()
        self.assertIn("systemctl enable --now chimera-warp-awg.service", f)
        self.assertIn("systemctl disable --now wg-quick@wg-warp", f)
        self.assertLess(f.index("systemctl daemon-reload"),
                        f.index("systemctl disable --now wg-quick@wg-warp"))
        self.assertLess(f.index("systemctl disable --now wg-quick@wg-warp"),
                        f.index("systemctl enable --now chimera-warp-awg.service"))
        # CPS-бёрст реально шёл через сокет в endpoint
        self.assertTrue(sock.sendto.called)
        sent_to = {c.args[1] for c in sock.sendto.call_args_list}
        self.assertIn(("162.159.192.1", 2408), sent_to)
        # state: включён, с параметрами и пресетом
        st = self._state()
        self.assertTrue(st["enabled"])
        self.assertEqual(st["preset"], "standard")
        self.assertIn("jc", st["params"])

    def test_enable_verify_fail_full_rollback(self):
        """Верификация не прошла → ПОЛНЫЙ откат: awg-юнит остановлен и
        удалён, конфиг побайтово vanilla, vanilla-юнит запущен, state
        выключен (узел не остаётся без туннеля)."""
        runner = AwgRunner()
        with patch.object(wawg, "_run", runner), \
             patch.object(wawg, "_verify_transport",
                          return_value=(False, "handshake не подтверждён")):
            ok, why = wawg.transport_enable()
        self.assertFalse(ok)
        self.assertIn("Откат", why)
        self.assertEqual(self.cfg.read_text(), WG_CONF_KEYS)
        self.assertFalse((self.tmp / "chimera-warp-awg.service").exists())
        self.assertFalse((self.tmp / "wg-warp.conf.awg-backup").exists())
        f = runner.flat()
        self.assertIn("systemctl stop chimera-warp-awg.service", f)
        self.assertIn("systemctl start wg-quick@wg-warp", f)
        self.assertFalse(self._state()["enabled"])

    def test_enable_exception_cleanup(self):
        """ИСКЛЮЧЕНИЕ на середине (systemctl enable упал) → тот же полный
        откат: исключение не покидает функцию, конфиг/state восстановлены."""
        runner = AwgRunner(raise_on="enable --now chimera-warp-awg")
        with patch.object(wawg, "_run", runner):
            ok, why = wawg.transport_enable()
        self.assertFalse(ok)
        self.assertIn("не удалось", why)
        self.assertIn("Откат", why)
        self.assertEqual(self.cfg.read_text(), WG_CONF_KEYS)
        self.assertFalse(self._state()["enabled"])
        self.assertIn("systemctl start wg-quick@wg-warp", runner.flat())
        self.assertFalse((self.tmp / "wg-warp.conf.awg-backup").exists())

    def test_disable_restores_vanilla(self):
        """Выключение: директивы вычищены (побайтово vanilla), awg-юнит
        disable --now, vanilla enable+start, state выключен, params сброшены."""
        params = wawg.generate_params("standard", rng=random.Random(5))
        self.cfg.write_text(wawg.config_add_awg(WG_CONF_KEYS, params))
        wawg.state_save({"enabled": True, "preset": "standard", "params": params})
        runner = AwgRunner()
        with patch.object(wawg, "_run", runner):
            ok, why = wawg.transport_disable()
        self.assertTrue(ok, why)
        self.assertEqual(self.cfg.read_text(), WG_CONF_KEYS)
        f = runner.flat()
        self.assertIn("systemctl disable --now chimera-warp-awg.service", f)
        self.assertIn("systemctl enable wg-quick@wg-warp", f)
        self.assertIn("systemctl start wg-quick@wg-warp", f)
        st = self._state()
        self.assertFalse(st["enabled"])
        self.assertIsNone(st["params"])
        self.assertFalse((self.tmp / "wg-warp.conf.awg-backup").exists())

    def test_disable_fail_rollback_to_awg(self):
        """Vanilla не вернулся → откат ОБРАТНО в AWG: конфиг с директивами
        восстановлен, awg-юнит запущен (отказ не оставляет узел без туннеля)."""
        params = wawg.generate_params("paranoid", rng=random.Random(9))
        conf_awg = wawg.config_add_awg(WG_CONF_KEYS, params)
        self.cfg.write_text(conf_awg)
        wawg.state_save({"enabled": True, "preset": "paranoid", "params": params})
        runner = AwgRunner()
        with patch.object(wawg, "_run", runner), \
             patch.object(wawg, "_verify_transport",
                          return_value=(False, "верификация vanilla не прошла")):
            ok, why = wawg.transport_disable()
        self.assertFalse(ok)
        self.assertIn("Откат", why)
        # конфиг снова AWG, юнит awg запущен обратно
        self.assertEqual(self.cfg.read_text(), conf_awg)
        self.assertIn("systemctl start chimera-warp-awg.service", runner.flat())


# ═══════════════════════════════════════════════════════════════════════════
#  3. РЕЗОЛЮЦИЯ ТРАНСПОРТА: МЕТКА / ТИП ЛИНКА / БИНАРЬ / ЮНИТ (4)
# ═══════════════════════════════════════════════════════════════════════════
class TestTransportResolution(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="wawg-res-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.cfg = self.tmp / "wg-warp.conf"
        self.cfg.write_text(WG_CONF_KEYS)
        p = patch.object(warp_mod, "WG_CONFIG", self.cfg)
        p.start()
        self.addCleanup(p.stop)

    def test_transport_label_resolution(self):
        """Метка: vanilla → 'WARP (kernel WG)', AWG → 'WARP-over-AmneziaWG'
        (реальная функция, переключение состояния под ней)."""
        with patch.object(warp_mod, "_awg_transport_state", return_value=False):
            self.assertEqual(warp_mod._transport_label(), "WARP (kernel WG)")
        with patch.object(warp_mod, "_awg_transport_state", return_value=True):
            self.assertEqual(warp_mod._transport_label(), "WARP-over-AmneziaWG")
        # iface-параметр принят (для пер-iface расширений) и не ломает метку
        with patch.object(warp_mod, "_awg_transport_state", return_value=True):
            self.assertEqual(warp_mod._transport_label("wg-warp"),
                             "WARP-over-AmneziaWG")

    def test_wg_link_type_resolution(self):
        """Тип kernel-link: False→wireguard, True→amneziaawg, None→unknown
        (честная деградация); КОНФИГ — источник правды: Jc в конфиге
        переключает тип без единого мока состояния."""
        for state, expected in ((False, "wireguard"), (True, "amneziaawg"),
                                (None, "unknown")):
            with patch.object(warp_mod, "_awg_transport_state",
                              return_value=state):
                self.assertEqual(warp_mod._wg_link_type(), expected)
                self.assertEqual(warp_mod._wg_link_type("wg-scout"), expected)
        # конфиг-сниф: Jc в конфиге → транспорт активен (ground truth)
        self.cfg.write_text(AWG_CONF)
        self.assertIs(warp_mod._awg_transport_state(), True)
        self.assertEqual(warp_mod._wg_link_type(), "amneziaawg")
        self.cfg.write_text(WG_CONF_KEYS)
        self.assertIs(warp_mod._awg_transport_state(), False)
        self.assertEqual(warp_mod._wg_link_type(), "wireguard")

    def test_wg_bin_resolution(self):
        """Бинарь: vanilla → wg; AWG + awg в PATH → awg; AWG, но awg-бинаря
        нет (стые tools) → graceful wg (вызывающий деградирует по rc)."""
        with patch.object(warp_mod, "_awg_transport_state", return_value=False), \
             patch.object(warp_mod, "_tool_on_path",
                          side_effect=lambda c: c == "wg"):
            self.assertEqual(warp_mod._wg_bin(), "wg")
        with patch.object(warp_mod, "_awg_transport_state", return_value=True), \
             patch.object(warp_mod, "_tool_on_path", return_value=True):
            self.assertEqual(warp_mod._wg_bin(), "awg")
        with patch.object(warp_mod, "_awg_transport_state", return_value=True), \
             patch.object(warp_mod, "_tool_on_path", return_value=False):
            self.assertEqual(warp_mod._wg_bin(), "wg")
        # wg-quick-вариант: wg отсутствует, awg есть (amneziaawg-tools) → awg
        with patch.object(warp_mod, "_awg_transport_state", return_value=False), \
             patch.object(warp_mod, "_tool_on_path",
                          side_effect=lambda c: c == "awg"):
            self.assertEqual(warp_mod._wg_bin(), "awg")

    def test_warp_service_name_resolution(self):
        """Юнит: vanilla → wg-quick@wg-warp; AWG → chimera-warp-awg.service
        (равен wawg.WAWG_SERVICE — юнит с ЯВНЫМ путём, Mode B)."""
        with patch.object(warp_mod, "_awg_transport_state", return_value=False):
            self.assertEqual(warp_mod._warp_service_name(),
                             "wg-quick@wg-warp")
        with patch.object(warp_mod, "_awg_transport_state", return_value=True):
            self.assertEqual(warp_mod._warp_service_name(),
                             "chimera-warp-awg.service")
            self.assertEqual(warp_mod._warp_service_name(), wawg.WAWG_SERVICE)
            self.assertEqual(warp_mod._warp_service_name(),
                             warp_mod.AWG_WARP_SERVICE)


# ═══════════════════════════════════════════════════════════════════════════
#  4. SCOUT JUNK-АРГУМЕНТЫ + АЛИАС (3)
# ═══════════════════════════════════════════════════════════════════════════
class TestScoutJunkArgs(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="wawg-junk-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.cfg = self.tmp / "wg-warp.conf"
        self.cfg.write_text(AWG_CONF)  # Jc в конфиге → транспорт активен
        self.state = self.tmp / "warp_awg_state.json"
        patches = [
            patch.object(warp_mod, "WG_CONFIG", self.cfg),
            patch.object(wawg, "WAWG_STATE_FILE", self.state),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_scout_junk_args_awg_shape(self):
        """AWG: ('jc', N, 'jmin', N, 'jmax', N, 'i1', цепочка, …) — из
        state-параметров; vanilla → () (wg set junk не принимает)."""
        params = wawg.generate_params("standard", rng=random.Random(11))
        wawg.state_save({"enabled": True, "preset": "standard",
                         "params": params})
        args = warp_mod._awg_scout_junk_args()
        self.assertIsInstance(args, tuple)
        self.assertEqual(args[0], "jc")
        self.assertEqual(args[1], str(params["jc"]))
        self.assertIn("jmin", args)
        self.assertIn("jmax", args)
        self.assertIn("i1", args)
        self.assertEqual(args[args.index("i1") + 1], params["i1"])
        # vanilla — пусто
        self.cfg.write_text(WG_CONF_KEYS)
        self.assertEqual(warp_mod._awg_scout_junk_args(), ())
        self.cfg.write_text(AWG_CONF)

    def test_scout_junk_args_skip_empty_and_config_fallback(self):
        """Пустые I2-I5 (light: только I1) не передаются — I1 якорь; state
        пуст → параметры честно берутся из КОНФИГА (то, что читает
        awg-quick); S/H в аргументах не бывает."""
        # light-пресет: только I1
        params = wawg.generate_params("light", rng=random.Random(2))
        wawg.state_save({"enabled": True, "preset": "light", "params": params})
        args = warp_mod._awg_scout_junk_args()
        for absent in ("i2", "i3", "i4", "i5"):
            self.assertNotIn(absent, args)
        self.assertIn("i1", args)
        for forbidden in ("s1", "h1"):
            self.assertNotIn(forbidden, args)
        # state без параметров → парс из конфига (AWG_CONF: jc=5/jmin=40/
        # jmax=70 + I1/I2, I3-I5 нет)
        self.state.unlink(missing_ok=True)
        args = warp_mod._awg_scout_junk_args()
        self.assertEqual(args[:6], ("jc", "5", "jmin", "40", "jmax", "70"))
        self.assertEqual(args[args.index("i1") + 1], "<b 0xdeadbeef><r 16>")
        self.assertEqual(args[args.index("i2") + 1],
                         "<b 0x000100002112a442><r 12>")

    def test_probe_alias_identity(self):
        """Алиас: warp._awg_probe_junk_args IS warp._awg_scout_junk_args —
        движок зовёт probe-имя, спека — scout-имя, оба резолвятся в ОДНУ
        реализацию; вызовы идентичны."""
        self.assertIs(warp_mod._awg_probe_junk_args, warp_mod._awg_scout_junk_args)
        params = wawg.generate_params("quic", rng=random.Random(4))
        wawg.state_save({"enabled": True, "preset": "quic", "params": params})
        self.assertEqual(warp_mod._awg_probe_junk_args(),
                         warp_mod._awg_scout_junk_args())


# ═══════════════════════════════════════════════════════════════════════════
#  5. _change_warp_endpoint: ДВИЖОК-FIRST ЦЕПОЧКА (4)
# ═══════════════════════════════════════════════════════════════════════════
class _ChangeCase(unittest.TestCase):
    """База смены Endpoint: fake _core, tmp-конфиг, окружение применения
    (selective), движок-first консультация ЯВНО включена."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="wawg-chg-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.cfg = self.tmp / "wg-warp.conf"
        self.cfg.write_text(WG_CONF_KEYS)
        state = {"WARP_MODE": "selective", "WARP_SSH_CLIENT_IP": "203.0.113.77",
                 "WARP_CUSTOM_IPS": [], "WARP_CUSTOM_DOMAINS": []}
        self.state = state
        patches = [
            patch.object(warp_mod, "WG_CONFIG", self.cfg),
            patch.object(warp_mod, "WG_CONFIG_ENDPOINT_BACKUP",
                         self.tmp / "wg-warp.conf.endpoint-backup"),
            patch.object(warp_mod, "command_exists", return_value=True),
            patch.object(warp_mod, "_state_get",
                         side_effect=lambda k, d=None: state.get(k, d)),
            patch.object(warp_mod, "_run", return_value=_cp(["true"])),
            patch.object(warp_mod, "_verify_warp_handshake",
                         return_value=(True, True)),
            patch.object(warp_mod, "_apply_mode"),
            patch.object(warp_mod, "_fetch_trace_meta",
                         return_value=("AMS", "NL", True)),
            patch.object(warp_mod, "_colo_blacklist", return_value=[]),
            patch.object(warp_mod, "_ext_state_save"),
            patch.object(warp_mod, "_endpoint_history_add"),
            patch.object(warp_mod, "_state_set"),
            patch.object(warp_mod, "_warp_state_save_autonomously"),
            patch.object(warp_mod, "info"),
            patch.object(warp_mod, "success"),
            patch.object(warp_mod, "warn"),
            patch("chimera.modules.warp_telegram_probe.probe_all_dcs",
                  return_value={"warp_up": True, "ok": True}),
            patch("chimera.modules.warp_telegram_probe.telegram_status_str",
                  return_value="Telegram: 5/5"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _engine_on(self, verdict, reason="движок: тест", loss=None, rtt=None,
                   colo=None):
        """Включает движок-first консультацию с заданным вердиктом
        test_drive (движок «может пробить»: root + утилиты)."""
        res = weh.HealthResult(endpoint="162.159.192.7:2408",
                               verdict=verdict, reason=reason,
                               loss_pct=loss, rtt_ms=rtt, colo=colo)
        ctx = [patch.object(warp_mod, "_ENGINE_CONSULT_ENABLED", True),
               patch("os.geteuid", return_value=0),
               patch.object(weh, "_command_exists", return_value=True),
               patch.object(weh, "best_from_report", return_value=None),
               patch.object(weh, "test_drive", return_value=res)]
        for c in ctx:
            c.start()
            self.addCleanup(c.stop)
        return res


class TestChangeEndpointEngineFirst(_ChangeCase):

    def test_engine_working_applies_without_legacy_probe(self):
        """Движок вернул working → применение БЕЗ повторной wg-set-пробы
        (движок уже проверил handshake И данные); конфиг применяется,
        success упоминает движок и метрики."""
        self._engine_on(weh.Verdict.WORKING, loss=0.0, rtt=41.5, colo="AMS")
        with patch.object(warp_mod, "_probe_endpoint_handshake") as m_probe:
            ok = warp_mod._change_warp_endpoint("162.159.192.7:2408",
                                                rtt_ms=57.0)
        self.assertTrue(ok)
        m_probe.assert_not_called()  # движок уже доказал — wg-set-проба не нужна
        conf = self.cfg.read_text()
        self.assertIn("Endpoint = 162.159.192.7:2408", conf)
        success_texts = [c.args[0] for c in warp_mod.success.call_args_list]
        self.assertTrue(any("Движок здоровья" in t and "162.159.192.7:2408" in t
                            for t in success_texts), msg=success_texts)

    def test_engine_dead_and_torn_refuse_before_any_change(self):
        """dead/torn_down → отказ с точной причиной ДО любых изменений
        (torn_down — «подключается, но рвёт данные» — невидим чистой
        handshake-пробе: ровно та слепота, что лечит движок)."""
        for verdict, word in ((weh.Verdict.DEAD, "dead"),
                              (weh.Verdict.TORN_DOWN, "torn_down")):
            with self.subTest(verdict=word):
                self._engine_on(verdict, reason=f"причина-{word}", loss=100.0)
                with patch.object(warp_mod, "_probe_endpoint_handshake") as m_probe:
                    ok = warp_mod._change_warp_endpoint("162.159.192.7:2408")
                self.assertFalse(ok)
                m_probe.assert_not_called()
                # конфиг не тронут, рестартов не было
                self.assertEqual(self.cfg.read_text(), WG_CONF_KEYS)
                self.assertFalse(any("restart" in " ".join(map(str, c.args))
                                     for c in warp_mod._run.call_args_list))
                warn_texts = [c.args[0] for c in warp_mod.warn.call_args_list]
                self.assertTrue(any("Движок здоровья" in t and word in t
                                    for t in warn_texts), msg=warn_texts)
                self.assertTrue(any(f"причина-{word}" in t
                                    for t in warn_texts), msg=warn_texts)

    def test_engine_unverified_falls_back_to_legacy_probe(self):
        """unverified от движка → ЧЕСТНЫЙ fallback на wg-set-пробу (bug 1.4
        не выпадает: применение продолжается, живость решает проба/пост-вер)."""
        self._engine_on(weh.Verdict.UNVERIFIED, reason="нет утилит ip/wg")
        with patch.object(warp_mod, "_probe_endpoint_handshake",
                          return_value={"endpoint": "162.159.192.7:2408",
                                        "status": "alive",
                                        "reason": "ok"}) as m_probe:
            ok = warp_mod._change_warp_endpoint("162.159.192.7:2408")
        self.assertTrue(ok)
        m_probe.assert_called_once_with("162.159.192.7:2408")
        info_texts = [c.args[0] for c in warp_mod.info.call_args_list]
        self.assertTrue(any("fallback" in t for t in info_texts),
                        msg=info_texts)
        self.assertIn("Endpoint = 162.159.192.7:2408", self.cfg.read_text())

    def test_engine_absent_and_pytest_autodisable_legacy(self):
        """Движок отсутствует (ImportError) → legacy-путь (проба+применение);
        авто-режим (флаг None) под pytest выключает консультацию — движок
        не зовётся вовсе, даже если модуль на месте."""
        # (а) движка «нет»: import падает → вердикт None → legacy
        with patch.dict(sys.modules,
                        {"chimera.modules.warp_endpoint_health": None}), \
             patch.object(warp_mod, "_probe_endpoint_handshake",
                          return_value={"endpoint": "162.159.192.7:2408",
                                        "status": "alive",
                                        "reason": "ok"}) as m_probe:
            ok = warp_mod._change_warp_endpoint("162.159.192.7:2408")
        self.assertTrue(ok)
        m_probe.assert_called_once()
        # (б) авто-режим под pytest: консультация выключена по умолчанию —
        # движок (реально импортируемый) не дёргается вовсе
        with patch.object(weh, "test_drive") as never_engine, \
             patch.object(weh, "best_from_report") as never_best:
            self.assertIsNone(warp_mod._engine_endpoint_verdict("1.2.3.4:1"))
            never_engine.assert_not_called()
            never_best.assert_not_called()


# ═══════════════════════════════════════════════════════════════════════════
#  6. ТРАНСПОРТ-AWARE ТАБЛИЦА ПОДСЕТЕЙ (3)
# ═══════════════════════════════════════════════════════════════════════════
class _ScoutCase(unittest.TestCase):
    """База scout-пробы: tmp-конфиг, state warp_awg, мок _ip."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="wawg-scout-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))
        self.cfg = self.tmp / "wg-warp.conf"
        self.cfg.write_text(WG_CONF_KEYS)
        patches = [
            patch.object(warp_mod, "WG_CONFIG", self.cfg),
            patch.object(wawg, "WAWG_STATE_FILE", self.tmp / "state.json"),
            patch.object(wst, "_trace_via",
                         return_value=("HEL", "RU", True, None)),
            patch.object(wst, "_tg_probe_via",
                         return_value={"reached_mask": 31, "ok": True}),
            patch.object(wst, "_default_route",
                         return_value=["via", "192.0.2.1", "dev", "eth0"]),
            patch.object(warp_mod, "info"), patch.object(warp_mod, "warn"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.fields = {"address": ["172.16.0.2/32"], "private_key": "PRIVKEY",
                       "public_key": "PUBKEY", "endpoint": "162.159.192.1:2408",
                       "keepalive": "25", "mtu": None, "dns": "1.1.1.1"}

    def _probe(self, fake):
        with patch.object(wst, "_ip", fake):
            return wst.probe_endpoint_egress(
                {"subnet": "162.159.192.0/24", "host": "162.159.192.6",
                 "endpoint": "162.159.192.6:2408", "rtt_ms": 57.0},
                self.fields, with_tg=False)


class FakeScoutIP:
    """Мок wst._ip: rc=1 на `awg/wg set` с junk (старые tools) — опционально."""

    def __init__(self, set_junk_rc=0):
        self.calls: list[str] = []
        self.set_junk_rc = set_junk_rc

    def __call__(self, args, timeout=8):
        j = " ".join(str(a) for a in args)
        self.calls.append(j)
        if j.startswith(("wg set", "awg set")) and " jc " in f" {j} ":
            return _cp(args, self.set_junk_rc,
                       stderr="Line unrecognized: jc" if self.set_junk_rc else "")
        if j.startswith("ip link add"):
            return _cp(args, 0)
        if j.startswith("ip route get"):
            return _cp(args, 0, stdout="1.2.3.4 via 192.0.2.1 dev eth0")
        return _cp(args, 0)


class TestSubnetTableTransportAware(_ScoutCase):

    def test_scout_awg_link_junk_and_transport_row(self):
        """AWG-транспорт: линк amneziaawg, `awg set … jc … i1 …` (те же
        junk-параметры, что у прода — из КОНФИГА), строка результата несёт
        метку транспорта WARP-over-AmneziaWG; ре-хендшейк прода после
        scout-проб уходит в AWG-юнит (chimera-warp-awg), не в vanilla."""
        self.cfg.write_text(AWG_CONF)  # Jc в конфиге → транспорт AWG (реально)
        fake = FakeScoutIP()
        with patch.object(warp_mod, "_tool_on_path", return_value=True):
            res = self._probe(fake)
        f = fake.calls
        self.assertIn("ip link add wg-scout type amneziaawg", f)
        set_cmd = next(c for c in f if c.startswith("awg set wg-scout"))
        self.assertIn("peer PUBKEY", set_cmd)
        self.assertIn("endpoint 162.159.192.6:2408", set_cmd)
        self.assertIn("jc 5", set_cmd)
        self.assertIn("jmin 40", set_cmd)
        self.assertIn("jmax 70", set_cmd)
        self.assertIn("i1 <b 0xdeadbeef><r 16>", set_cmd)
        self.assertEqual(res["transport"], "WARP-over-AmneziaWG")
        self.assertTrue(res["probe_ok"])
        self.assertIn("ip link del wg-scout", f)
        # ре-хендшейк прода под AWG: гейт и рестарт идут в AWG-юнит —
        # vanilla-гейт _warp_service_active ложно молчал бы «туннель лежит»
        re_runner = AwgRunner()
        with patch.object(warp_mod, "_run", re_runner), \
             patch.object(wst.time, "sleep"), \
             patch.object(warp_mod, "success"), \
             patch.object(warp_mod, "_apply_mode"), \
             patch.object(warp_mod, "_state_get",
                          side_effect=lambda k, d=None: d):
            wst.rehandshake_prod()
        rf = re_runner.flat()
        self.assertIn("systemctl is-active chimera-warp-awg.service", rf)
        self.assertIn("systemctl restart chimera-warp-awg.service", rf)
        self.assertNotIn("wg-quick@wg-warp", " ".join(rf))

    def test_scout_old_tools_graceful_retry_without_junk(self):
        """Старые amneziaawg-tools (awg set отверг junk-ключи, rc=1) →
        повтор БЕЗ junk: проба продолжается, вердикт честный, не отказ."""
        self.cfg.write_text(AWG_CONF)
        fake = FakeScoutIP(set_junk_rc=1)
        with patch.object(warp_mod, "_tool_on_path", return_value=True):
            res = self._probe(fake)
        sets = [c for c in fake.calls if c.startswith("awg set wg-scout")]
        self.assertEqual(len(sets), 2, msg=sets)
        self.assertIn(" jc 5", sets[0])        # первая — с junk
        self.assertNotIn(" jc ", sets[1])     # повтор — без junk
        # проба не сорвалась: интерфейс поднят и снесён, строка рабочая
        self.assertTrue(res["probe_ok"])
        self.assertIn("ip link del wg-scout", fake.calls)

    def test_scout_vanilla_default_unchanged(self):
        """Vanilla-транспорт: wireguard-линк, `wg set` БЕЗ junk-ключей,
        метка 'WARP (kernel WG)' — существующее поведение не изменилось."""
        fake = FakeScoutIP()
        res = self._probe(fake)
        f = fake.calls
        self.assertIn("ip link add wg-scout type wireguard", f)
        set_cmd = next(c for c in f if c.startswith("wg set wg-scout"))
        self.assertNotIn(" jc ", set_cmd)
        self.assertNotIn(" i1 ", set_cmd)
        self.assertEqual(res["transport"], "WARP (kernel WG)")
        self.assertEqual(len([c for c in f if c.startswith("wg set wg-scout")]), 1)


# ═══════════════════════════════════════════════════════════════════════════
#  7. ИНТЕГРАЦИОННЫЙ SMOKE: ЛЕНИВЫЕ LOOKUPS ДВИЖКА → РЕАЛЬНЫЙ warp.py (2)
# ═══════════════════════════════════════════════════════════════════════════
class TestEngineLazyLookupSmoke(unittest.TestCase):
    """Без моков функций: движок здоровья (ENGINE-A1) резолвит транспортные
    хелперы в НАСТОЯЩИЕ реализации warp.py — getattr-фолбэки больше не
    работают, апгрейд прозрачный."""

    def test_engine_lazy_lookups_resolve_real_warp_functions(self):
        engine_warp = weh._warp_mod()          # реальный ленивый импорт
        self.assertIs(engine_warp, warp_mod)   # тот же самый модуль-объект
        names = ("_wg_bin", "_warp_service_name", "_transport_label",
                 "_wg_link_type", "_awg_scout_junk_args",
                 "_awg_probe_junk_args", "_change_warp_endpoint",
                 "_parse_endpoint_host_port", "_warp_addr_v4_v6",
                 "_parse_wg_config_fields")
        for name in names:
            with self.subTest(name=name):
                fn = getattr(engine_warp, name, None)
                self.assertTrue(callable(fn), f"{name} не резолвится в warp")
                self.assertIs(fn, getattr(warp_mod, name),
                              f"{name}: движок видит не ту реализацию")
        # поведенчески: обёртки движка делегируют реальным функциям
        # (одинаковый результат в одном и том же окружении)
        self.assertEqual(weh._wg_bin(), warp_mod._wg_bin())
        self.assertEqual(weh._wg_link_type(), warp_mod._wg_link_type())
        self.assertEqual(weh._warp_service_name(), warp_mod._warp_service_name())
        self.assertEqual(weh._transport_label(), warp_mod._transport_label())
        self.assertEqual(weh._awg_probe_junk_args(),
                         warp_mod._awg_scout_junk_args())

    def test_engine_junk_args_full_real_chain(self):
        """Полная РЕАЛЬНАЯ цепочка движок → warp → warp_awg по junk-аргам:
        перенаправлены только ПУТИ (конфиг/state в tmp), ни одной моки
        функций — обёртка движка возвращает jc/jmin/jmax+i1 из реального
        парсера warp_awg по конфигу с директивами."""
        tmp = Path(tempfile.mkdtemp(prefix="wawg-smoke-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        cfg = tmp / "wg-warp.conf"
        cfg.write_text(AWG_CONF)
        with patch.object(warp_mod, "WG_CONFIG", cfg), \
             patch.object(wawg, "WAWG_STATE_FILE", tmp / "state.json"):
            # движковая обёртка (та самая, что питает WGProbeSession)
            args = weh._awg_probe_junk_args()
            self.assertEqual(args[:6], ("jc", "5", "jmin", "40", "jmax", "70"))
            self.assertIn("i1", args)
            self.assertEqual(args[args.index("i1") + 1], "<b 0xdeadbeef><r 16>")
            # и тип линка движка резолвится тем же путём (config → warp)
            self.assertEqual(weh._wg_link_type(), "amneziaawg")
            self.assertEqual(weh._transport_label(), "WARP-over-AmneziaWG")
            self.assertEqual(weh._warp_service_name(),
                             "chimera-warp-awg.service")
        # после снятия перенаправления — vanilla-окружение (state-файла нет)
        self.assertEqual(weh._awg_probe_junk_args(), ())


if __name__ == "__main__":
    unittest.main()
