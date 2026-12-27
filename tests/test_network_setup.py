#!/usr/bin/env python3
"""
tests/test_network_setup.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/network_setup.py — configure_firewall().

Покрывает регрессию port_registry-интеграции (кейс DE-стенда 2026-09-29):
UFW-правила 443/8443 существовали ДО установки Chimera →
_ufw_allow_if_missing делал ранний return и порт НЕ попадал в port_registry
→ реестр врал, что порты свободны (conflict detection не работал).

Теперь при существующем UFW-правиле порт регистрируется постфактум
(force=True) — реестр знает правду независимо от истории UFW-правил.

Сюда же (патч 28.12.2026) — RAM-тиры буферов/предохранителей стека
(функциональные рендеры 99-vless-performance.conf на фейковом ядре +
исходниковый контракт шаблона) и контракт мёртвых CFS-кнобов.
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))


def _setup_core_in_sysmodules():
    """Эталонный паттерн из tests/test_mtproto.py — патчит Path/os."""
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


_UFW_STATUS_ACTIVE = (
    "Status: active\n"
    "To                         Action      From\n"
    "--                         ------      ----\n"
    "22/tcp                     ALLOW IN    Anywhere\n"
    "80/tcp                     ALLOW IN    Anywhere\n"
    "443/tcp                    ALLOW IN    Anywhere\n"
)


class TestConfigureFirewallRegistersExistingRules(unittest.TestCase):
    """UFW-правило уже существует → порт всё равно регистрируется в реестре."""

    def setUp(self):
        self._core = _setup_core_in_sysmodules()

    def test_existing_ufw_rule_still_registers_port(self):
        from chimera.modules import network_setup as ns
        from chimera.modules import port_registry as pr

        tmpdir = Path(tempfile.mkdtemp())
        mark_file = tmpdir / "ufw" / "mark"

        def fake_run(cmd, **kw):
            m = MagicMock()
            m.returncode = 0
            m.stdout = _UFW_STATUS_ACTIVE if list(cmd[:2]) == ["ufw", "status"] else ""
            return m

        with patch.object(self._core, "command_exists",
                          side_effect=lambda c: c == "ufw"), \
             patch.object(self._core, "_run", side_effect=fake_run), \
             patch.object(self._core, "UFW_MARK_FILE", mark_file), \
             patch.object(self._core, "PROGRESS", MagicMock()), \
             patch.object(self._core, "info"), \
             patch.object(self._core, "warn"), \
             patch.object(self._core, "dim"), \
             patch.object(self._core, "success"), \
             patch.object(pr, "port_register",
                          return_value=(True, "ok")) as _mreg, \
             patch.object(pr, "ufw_open_port",
                          return_value=(True, "ok")) as _mopen:
            ns.configure_firewall()

        # Все три порта (22/80/443) уже открыты в UFW → порты обязаны
        # попасть в реестр (раньше — ранний return без регистрации).
        registered = sorted(
            (c.args[1] if len(c.args) > 1 else c.kwargs.get("port"))
            for c in _mreg.call_args_list
        )
        self.assertEqual(registered, [22, 80, 443])
        # UFW-правила НЕ дублируются — ufw_open_port не вызывался.
        _mopen.assert_not_called()
        # Файрволл завершён успешно.
        self.assertTrue(getattr(self._core, "STAGE_UFW_DONE", False))


class TestSysctlBufferAlignment(unittest.TestCase):
    """99-vless-performance.conf применяется ПОСЛЕДНИМ в /etc/sysctl.d
    (lexicographic: awg-standalone < csqtt < sysctl < telemt < vless).

    Раньше шаблон писал rmem/wmem_default = 1048576 и после ребута
    перезаписывал 7500000 из 99-awg-standalone.conf → AWG-диагностика
    показывала WARN на нодах с xray+AWG. Значения выровнены с
    AWGS_SYSCTL_TARGETS (см. также awg_constants.py).
    """

    def test_vless_conf_defaults_aligned_with_awg_target(self):
        src = (_PROJECT_ROOT / "chimera" / "modules" /
               "network_setup.py").read_text()
        self.assertIn("net.core.rmem_default = 7500000", src)
        self.assertIn("net.core.wmem_default = 7500000", src)
        # легаси-значение не должно возвращаться
        self.assertNotIn("net.core.rmem_default = 1048576", src)
        self.assertNotIn("net.core.wmem_default = 1048576", src)

    def test_awg_target_constants_match(self):
        """Синхрон: vless-шаблон = цели AWG (7500000) — сверка констант."""
        from chimera.modules.awg_constants import AWGS_SYSCTL_TARGETS
        self.assertEqual(AWGS_SYSCTL_TARGETS["net.core.rmem_default"], 7500000)
        self.assertEqual(AWGS_SYSCTL_TARGETS["net.core.wmem_default"], 7500000)


class TestIpForwardPreserve(unittest.TestCase):
    """fix 26.10 (cascade-exit «чёрная дыра»): шаблон не опускает ip_forward.

    E2E ee1 (203.0.113.210): лексический порядок sysctl.d —
    99-awg-standalone.conf < 99-vless-performance.conf — заставлял
    vless-файл побеждать при загрузке; его `else 0` гасил форвардинг
    AWG-exit-ноды: туннели живы (handshake свежий), MASQUERADE на
    месте, а данные не форвардятся — «чёрная дыра» каскада.
    Теперь: Mode B ИЛИ активное значение 1 → пишем 1.
    """

    def test_ip_forward_never_lowered_below_active(self):
        src = (_PROJECT_ROOT / "chimera" / "modules" /
               "network_setup.py").read_text()
        # preserve-if-1 форма в обеих строках шаблона
        self.assertIn(
            'net.ipv4.ip_forward = {1 if (INSTALL_MODE == "B" or _ipfwd_keep) else 0}',
            src)
        self.assertIn(
            'net.ipv6.conf.all.forwarding = {1 if (INSTALL_MODE == "B" or _ipfwd_keep) else 0}',
            src)
        # чтение активного значения присутствует
        self.assertIn('_ipfwd_keep = Path("/proc/sys/net/ipv4/ip_forward"', src)
        # старая форма (безусловный 0 в режиме A) не должна возвращаться
        self.assertNotIn('{1 if INSTALL_MODE == "B" else 0}', src)


class TestNetStackRamTiers(unittest.TestCase):
    """RAM-тиры буферов/предохранителей стека (патч 28.12.2026).

    До патча 99-vless-performance.conf носил big-box константы на любом
    железе: tcp_mem/udp_mem ~102 ГБ в страницах (глобальный предохранитель
    памяти TCP/UDP фактически снят на 1-2 ГБ нодах), rmem/wmem_max 128 МБ
    на 512-МБ нодах, netdev_max_backlog 250000, hashsize conntrack
    статичный 131072 при адаптивном max 2M (цепочки до 15 записей).
    """

    def _src(self) -> str:
        return (_PROJECT_ROOT / "chimera" / "modules" /
                "network_setup.py").read_text()

    def test_template_binds_tier_values(self):
        """Шаблон берёт буферы/предохранители/hashsize из tier-функции."""
        src = self._src()
        self.assertIn('net.core.rmem_max = {net["rmem_max"]}', src)
        self.assertIn('net.core.wmem_max = {net["rmem_max"]}', src)
        self.assertIn('net.ipv4.tcp_rmem = 4096 1048576 {net["rmem_max"]}', src)
        self.assertIn('net.ipv4.tcp_wmem = 4096 1048576 {net["rmem_max"]}', src)
        self.assertIn('net.ipv4.tcp_mem = {net["tcp_mem_low"]} '
                      '{net["tcp_mem_pressure"]} {net["tcp_mem_max"]}', src)
        self.assertIn('net.ipv4.udp_mem = {net["udp_mem_low"]} '
                      '{net["udp_mem_pressure"]} {net["udp_mem_max"]}', src)
        self.assertIn('net.core.netdev_max_backlog = {net["netdev_backlog"]}', src)
        self.assertIn('hashsize.write_text(str(net["conntrack_hashsize"]))', src)

    def test_big_box_constants_gone(self):
        """Big-box константы не должны возвращаться."""
        src = self._src()
        self.assertNotIn("26777216", src)        # tcp_mem ~102 ГБ в страницах
        self.assertNotIn("26214400", src)        # udp_mem ~100 ГБ
        self.assertNotIn("786432 1048576", src)   # старая тройка tcp/udp_mem
        self.assertNotIn("134217728", src)        # rmem/wmem_max 128 МБ статично
        self.assertNotIn("net.core.netdev_max_backlog = 250000", src)
        self.assertNotIn('hashsize.write_text("131072")', src)

    def test_dead_scheduler_knobs_removed(self):
        """CFS-кнобы sched_*/numa выкинуты (мусор в журнале + ложный warn).

        EEVDF (ядро 6.6+; Debian 13 = 6.12) этих файлов не имеет —
        sysctl --system шумит «cannot stat» и может отдавать ненулевой
        код возврата: пункт меню применения показывает ложную ошибку.
        numa_balancing=1 — дефолт ядра, запись ничего не меняла.
        """
        src = self._src()
        for dead in ("kernel.numa_balancing",
                     "kernel.sched_min_granularity_ns",
                     "kernel.sched_wakeup_granularity_ns"):
            self.assertNotIn(dead, src)

    def test_new_performance_knobs(self):
        """Выжимка 28.12.2026: notsent_lowat (память/латентность на сокете при
        bulk-раздаче) + retries2 (мёртвые конненты мобильных клиентов —
        освобождение вчетверо быстрее, легитимным keepalive не мешает)."""
        src = self._src()
        self.assertIn("net.ipv4.tcp_notsent_lowat = 131072", src)
        self.assertIn("net.ipv4.tcp_retries2 = 10", src)

    def _render(self, total_ram: int) -> str:
        """Функциональный рендер apply_network_optimizations на фейковом ядре.

        Path.write_text подменён на память (в т.ч. /sys-цели — тест на
        раннере-ноде не трогает прод-деревья), builtins.open охраняет
        /etc/modules-load.d/bbr.conf (append уходит в StringIO).
        """
        import io
        import types as _types
        fake_core = _types.ModuleType("chimera._core")
        adaptive = {"overcommit": "1", "swappiness": "10",
                    "conntrack": "2000000", "file_max": "2097152"}

        def fake_run(cmd, **kw):
            m = MagicMock()
            m.returncode = 0
            m.stdout = ""
            if cmd[:2] == ["uname", "-r"]:
                m.stdout = "6.1.0-18-amd64\n"
            elif cmd[:2] == ["sysctl", "net.ipv4.tcp_available_congestion_control"]:
                m.stdout = "net.ipv4.tcp_available_congestion_control = bbr cubic\n"
            return m

        fake_core.info = lambda *a, **kw: None
        fake_core.success = lambda *a, **kw: None
        fake_core._run = fake_run
        fake_core.PROGRESS = MagicMock()
        fake_core.get_adaptive_value = lambda p: adaptive.get(p, "")
        fake_core.command_exists = lambda c: False
        fake_core.TOTAL_RAM = total_ram
        fake_core.TOTAL_CPU = 2
        fake_core.INSTALL_MODE = "A"
        fake_core.OPTIMIZER_CONF = Path("/etc/sysctl.d/99-vless-performance.conf")
        fake_core.LIMITS_CONF = Path("/etc/security/limits.d/99-xray-limits.conf")
        fake_core.SYSTEMD_CONF = Path("/etc/systemd/system.conf.d/99-xray.conf")
        sys.modules["chimera._core"] = fake_core

        writes: dict = {}

        def fake_write(self, data, *a, **kw):
            writes[str(self)] = data
            return len(data)

        _real_open = open

        def guarded_open(f, *a, **kw):
            if "bbr.conf" in str(f):
                return io.StringIO()
            return _real_open(f, *a, **kw)

        from chimera.modules import network_setup as ns
        with patch.object(Path, "write_text", fake_write), \
             patch.object(Path, "mkdir", lambda self, *a, **kw: None), \
             patch.object(Path, "touch", lambda self, *a, **kw: None), \
             patch.object(Path, "chmod", lambda self, *a, **kw: None), \
             patch("builtins.open", guarded_open):
            ns.apply_network_optimizations()
        return writes.get("/etc/sysctl.d/99-vless-performance.conf", "")

    def test_render_small_node(self):
        """TOTAL_RAM=256: тир 8 МБ / tcp 128 МБ / backlog 2000 + выжимка."""
        content = self._render(256)
        self.assertTrue(content, "sysctl-файл не отрендерился")
        for needle in (
            "net.ipv4.tcp_congestion_control = bbr",
            "net.core.default_qdisc = fq",
            "net.core.rmem_max = 8388608",
            "net.core.wmem_max = 8388608",
            "net.ipv4.tcp_rmem = 4096 1048576 8388608",
            "net.ipv4.tcp_wmem = 4096 1048576 8388608",
            "net.ipv4.tcp_mem = 8192 16384 32768",
            "net.ipv4.udp_mem = 4096 8192 16384",
            "net.core.netdev_max_backlog = 2000",
            "net.netfilter.nf_conntrack_max = 2000000",
            "net.ipv4.tcp_notsent_lowat = 131072",
            "net.ipv4.tcp_retries2 = 10",
            "net.core.rmem_default = 7500000",
            "net.core.wmem_default = 7500000",
        ):
            self.assertIn(needle, content)
        for dead in ("numa_balancing", "sched_min_granularity",
                     "sched_wakeup_granularity", "26777216", "250000"):
            self.assertNotIn(dead, content)

    def test_render_big_node(self):
        """TOTAL_RAM=8192: верхний тир 64 МБ / tcp 1 ГБ / backlog 16000."""
        content = self._render(8192)
        for needle in (
            "net.core.rmem_max = 67108864",
            "net.ipv4.tcp_mem = 65536 131072 262144",
            "net.ipv4.udp_mem = 32768 65536 131072",
            "net.core.netdev_max_backlog = 16000",
        ):
            self.assertIn(needle, content)


if __name__ == "__main__":
    unittest.main(verbosity=2)
