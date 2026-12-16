#!/usr/bin/env python3
"""
tests/test_autoban.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты для chimera/modules/autoban.py.

Покрывает:
  1. _autoban_load / _autoban_save — JSON I/O с дефолтами
  2. _ban_report_append — добавление записи в отчёт
  3. Cron-шаблон: авто-резолвы не персистятся в пользовательский
     whitelist (кейс <node-2>: парковка REG.RU накидала ~80 IP)
"""
from __future__ import annotations
import inspect, json, os, re, stat, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

def _setup_core():
    core_path = _PROJECT_ROOT / "chimera" / "_core.py"
    src = core_path.read_text(); g = {}
    with patch.object(Path, 'mkdir', lambda s,*a,**k: None), \
         patch.object(Path, 'touch', lambda s,*a,**k: None), \
         patch.object(Path, 'chmod', lambda s,*a,**k: None), \
         patch('os.chown', lambda *a,**k: None), \
         patch('os.geteuid', return_value=0):
        exec(compile(src, str(core_path), "exec"), g)
    import types; m = types.ModuleType("chimera._core"); m.__dict__.update(g)
    sys.modules["chimera._core"] = m
    import chimera as _pkg310  # 3.10: mock._dot_lookup идёт через атрибут пакета
    _pkg310._core = m
class TestAutobanLoadSave(unittest.TestCase):
    def setUp(self):
        _setup_core()
        self._tmp = Path(tempfile.mkdtemp())
        self._state = self._tmp / "autoban.json"
    def tearDown(self):
        import shutil; shutil.rmtree(self._tmp, ignore_errors=True)
    def _patch(self):
        return patch("chimera.modules.autoban._XRAY_BAN_STATE", self._state)
    def test_load_returns_defaults_when_no_file(self):
        from chimera.modules.autoban import _autoban_load
        with self._patch():
            data = _autoban_load()
        self.assertFalse(data["enabled"])
        self.assertIn("banned", data)
        self.assertIn("whitelist", data)
    def test_load_returns_defaults_on_corrupt(self):
        from chimera.modules.autoban import _autoban_load
        self._state.write_text("{invalid")
        with self._patch():
            data = _autoban_load()
        self.assertFalse(data["enabled"])
    def test_save_then_load(self):
        from chimera.modules.autoban import _autoban_load, _autoban_save
        with self._patch():
            _autoban_save({"enabled": True, "banned": {"1.2.3.4": {"count": 5}}})
            loaded = _autoban_load()
        self.assertTrue(loaded["enabled"])
        self.assertIn("1.2.3.4", loaded["banned"])
    def test_save_adds_ban_history(self):
        from chimera.modules.autoban import _autoban_load, _autoban_save
        with self._patch():
            _autoban_save({"enabled": True, "banned": {}})
            loaded = _autoban_load()
        self.assertIn("ban_history", loaded)
    def test_save_sets_chmod_600(self):
        from chimera.modules.autoban import _autoban_save
        with self._patch():
            _autoban_save({"enabled": False})
        mode = stat.S_IMODE(os.stat(self._state).st_mode)
        self.assertEqual(mode, 0o600)


class TestBanHistoryMigration(unittest.TestCase):
    """
    Регрессия: ранее cron-скрипт банил IP, но не добавлял запись
    в ban_history. Из-за этого у существующих инсталляций пункт меню
    [6] «История банов» показывал «История пуста» хотя banned-список
    был непустой. _autoban_load() теперь мигрирует banned → ban_history
    при первом открытии.
    """
    def setUp(self):
        _setup_core()
        self._tmp = Path(tempfile.mkdtemp())
        self._state = self._tmp / "autoban.json"
    def tearDown(self):
        import shutil; shutil.rmtree(self._tmp, ignore_errors=True)
    def _patch(self):
        return patch("chimera.modules.autoban._XRAY_BAN_STATE", self._state)

    def test_migrates_banned_to_history_when_history_empty(self):
        """Существующие баны (без истории) переносятся в ban_history."""
        from chimera.modules.autoban import _autoban_load, _autoban_save
        # Симулируем старый сломанный state: 3 бана, ban_history пуст
        with self._patch():
            _autoban_save({
                "enabled": True,
                "banned": {
                    "1.2.3.4": {"count": 10, "banned_at": "2026-08-02T14:10:00",
                                "reason": "10 TLS errors in 10min"},
                    "5.6.7.8": {"count": 15, "banned_at": "2026-08-03T08:55:00",
                                "reason": "15 TLS errors in 10min"},
                    "9.10.11.12": {"count": 64, "banned_at": "2026-08-09T18:40:00",
                                   "reason": "64 TLS errors in 10min"},
                },
                # ban_history не указан — старый формат
            })
            loaded = _autoban_load()
        # После миграции ban_history должен содержать 3 записи
        self.assertEqual(len(loaded["ban_history"]), 3)
        ips_in_history = {r["ip"] for r in loaded["ban_history"]}
        self.assertEqual(ips_in_history, {"1.2.3.4", "5.6.7.8", "9.10.11.12"})
        # banned-словарь не должен пострадать
        self.assertEqual(len(loaded["banned"]), 3)
        # unbanned_at должен быть None (они ещё активны)
        for rec in loaded["ban_history"]:
            self.assertIsNone(rec["unbanned_at"])

    def test_no_migration_when_history_already_present(self):
        """Если ban_history уже есть — миграция не трогает его."""
        from chimera.modules.autoban import _autoban_load, _autoban_save
        with self._patch():
            _autoban_save({
                "enabled": True,
                "banned": {"1.2.3.4": {"count": 10, "banned_at": "2026-08-02T14:10:00"}},
                "ban_history": [
                    {"ip": "9.9.9.9", "banned_at": "2026-01-01T00:00:00",
                     "unbanned_at": "2026-01-02T00:00:00", "count": 5, "reason": "old"}
                ],
            })
            loaded = _autoban_load()
        # История осталась как была — 1 запись, не 2
        self.assertEqual(len(loaded["ban_history"]), 1)
        self.assertEqual(loaded["ban_history"][0]["ip"], "9.9.9.9")

    def test_no_migration_when_banned_empty(self):
        """Если banned пуст — миграция не создаёт пустой ban_history."""
        from chimera.modules.autoban import _autoban_load, _autoban_save
        with self._patch():
            _autoban_save({"enabled": True, "banned": {}})
            loaded = _autoban_load()
        self.assertEqual(loaded["ban_history"], [])


class TestCronScriptWritesHistory(unittest.TestCase):
    """
    Регрессия: проверяем что встроенный Python-скрипт внутри
    _autoban_install_cron() содержит код добавления ban_history.
    Раньше он только инициализировал пустой список, но не append'ил.
    """
    def test_cron_script_contains_ban_history_append(self):
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        # Извлекаем тело встроенного скрипта
        import re
        m = re.search(r'py_body = f"""(.*?)"""', src, re.DOTALL)
        self.assertIsNotNone(m, "py_body f-string не найден в исходнике")
        body = m.group(1)
        # Проверяем наличие ключевых маркеров фикса
        self.assertIn("cfg['ban_history'].append(", body,
                      "cron-скрипт не append'ит в ban_history — регрессия!")
        self.assertIn("'unbanned_at': None", body,
                      "cron-скрипт не задаёт unbanned_at=None в записях истории")
        self.assertIn("'banned_at':   _ban_ts", body,
                      "cron-скрипт не сохраняет banned_at в записях истории")

    def test_cron_script_truncates_history_at_500(self):
        """История не должна расти бесконечно — лимит 500 записей."""
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        import re
        m = re.search(r'py_body = f"""(.*?)"""', src, re.DOTALL)
        body = m.group(1)
        self.assertIn("len(cfg['ban_history']) > 500", body)
        self.assertIn("cfg['ban_history'][-500:]", body)


class TestCronHeaderCanon(unittest.TestCase):
    """Волна-3: заголовок бана «🚫 [имя · домен · IP]» — канон
    node_identity.server_header (рантайм из telegram.json/state.json),
    фолбэк — hostname (прежний вид «🚫 [host | ip]»)."""

    def _body(self) -> str:
        import re
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        m = re.search(r'py_body = f"""(.*?)"""', src, re.DOTALL)
        self.assertIsNotNone(m, "py_body f-string не найден в исходнике")
        return m.group(1)

    def test_header_canon_assembled(self):
        body = self._body()
        # имя из telegram.json server_name, фолбэк — hostname
        self.assertIn("c.get('server_name')", body)
        self.assertIn("_sock.gethostname().split('.')[0]", body)
        # домен из state.json
        self.assertIn("state.json", body)
        # сборка «имя · домен · IP» с эмодзи 🚫 (FIX-2 сохранён)
        self.assertIn("' · '.join(_parts)", body)
        self.assertIn("'\\U0001f6ab [' + ' · '.join(_parts) + '] '", body)
        # прежний формат «[host | ip]» ушёл
        self.assertNotIn("'] ' if not _sip else ' | '", body)

    def test_body_is_valid_python(self):
        """py_body (после раскрытия {{}}) компилируется."""
        body = self._body().replace("{{", "{").replace("}}", "}")
        compile(body, "<autoban-cron>", "exec")


class TestServerOwnIPsWhitelist(unittest.TestCase):
    """
    Регрессия: сервер не должен банить свой собственный IP.
    Раньше _autoban_get_chain_ips() добавлял только IP нод каскада,
    но не собственные IP сервера. При TLS-handshake ошибках от
    loopback/health-check сервер банил сам себя.
    """
    def setUp(self):
        _setup_core()
    def test_get_server_own_ips_function_exists(self):
        """Функция _get_server_own_ips() определена."""
        from chimera.modules import autoban
        self.assertTrue(callable(getattr(autoban, '_get_server_own_ips', None)),
                        "_get_server_own_ips() не определена")

    def test_get_server_own_ips_returns_list(self):
        """Возвращает список строк (даже если пустой)."""
        from chimera.modules import autoban
        ips = autoban._get_server_own_ips()
        self.assertIsInstance(ips, list)
        for ip in ips:
            self.assertIsInstance(ip, str)

    def test_chain_ips_includes_server_own_ips(self):
        """_autoban_get_chain_ips() включает собственные IP сервера."""
        from chimera.modules import autoban
        own_ips = set(autoban._get_server_own_ips())
        chain_ips = set(autoban._autoban_get_chain_ips())
        # Все собственные IP должны быть в chain_ips
        for ip in own_ips:
            self.assertIn(ip, chain_ips,
                         f"Собственный IP {ip} не попал в chain_ips — сервер может забанить сам себя")

    def test_cron_script_detects_server_own_ips(self):
        """Cron-скрипт определяет собственные IP сервера и добавляет в рантайм-сет auto_wl."""
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        import re
        m = re.search(r'py_body = f"""(.*?)"""', src, re.DOTALL)
        self.assertIsNotNone(m, "py_body f-string не найден")
        body = m.group(1)
        # Проверяем наличие команд определения IP сервера
        self.assertIn("'ip', 'route', 'get'", body,
                      "cron-скрипт не определяет primary IP через ip route get")
        self.assertIn("'ip', '-4', 'addr'", body,
                      "cron-скрипт не получает все интерфейсные IP через ip -4 addr show")
        self.assertIn("auto_wl.add(_candidate)", body,
                      "cron-скрипт не добавляет primary IP в auto_wl (защита само-бана)")
        self.assertIn("auto_wl.add(_ip)", body,
                      "cron-скрипт не добавляет интерфейсные IP в auto_wl (защита само-бана)")


class TestBanReportFileSync(unittest.TestCase):
    """
    Регрессия: файл отчёта /var/log/xray-ban-report.txt должен создаваться
    при миграции ban_history и при банах из cron-скрипта.
    Раньше: пункт [6] показывал историю (из JSON), а файл отчёта был пуст
    со статусом «не создан (появится после первого бана)» — несостыковка.
    """
    def test_migration_writes_to_report_file(self):
        """При миграции banned→ban_history также пишем в файл отчёта."""
        from chimera.modules import autoban
        tmp = Path(tempfile.mkdtemp())
        state_file = tmp / "autoban.json"
        report_file = tmp / "xray-ban-report.txt"
        import shutil
        try:
            # Create a fake core module with _lookup_asn returning empty dict
            import types
            fake_core = types.ModuleType("chimera._core_fake")
            fake_core._lookup_asn = lambda ip: {}
            fake_core.STATE_FILE = tmp / "nonexistent_state.json"

            with patch("chimera.modules.autoban._XRAY_BAN_STATE", state_file), \
                 patch("chimera.modules.autoban._XRAY_BAN_REPORT", report_file), \
                 patch("chimera.modules.autoban._core_module", return_value=fake_core):
                # Pre-existing state: 2 bans, no ban_history
                state_file.write_text(json.dumps({
                    "enabled": True,
                    "banned": {
                        "1.2.3.4": {"count": 10, "banned_at": "2026-08-13T02:20:00",
                                    "reason": "10 TLS errors in 10min"},
                        "5.6.7.8": {"count": 15, "banned_at": "2026-08-13T00:25:00",
                                    "reason": "15 TLS errors in 10min"},
                    },
                }))
                # Trigger migration via _autoban_load
                loaded = autoban._autoban_load()
            # After migration: ban_history has 2 entries
            self.assertEqual(len(loaded["ban_history"]), 2)
            # Report file should now exist (created during migration)
            self.assertTrue(report_file.exists(),
                           "Файл отчёта не создан при миграции — несостыковка с историей")
            # Report file should contain both IPs
            content = report_file.read_text()
            self.assertIn("1.2.3.4", content)
            self.assertIn("5.6.7.8", content)
            self.assertIn("ЗАБЛОКИРОВАН:", content)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_cron_script_writes_to_report_file(self):
        """Cron-скрипт пишет в файл отчёта при банах."""
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        import re
        m = re.search(r'py_body = f"""(.*?)"""', src, re.DOTALL)
        self.assertIsNotNone(m, "py_body f-string не найден")
        body = m.group(1)
        self.assertIn("xray-ban-report.txt", body,
                      "cron-скрипт не пишет в файл отчёта")
        self.assertIn("ЗАБЛОКИРОВАН:", body,
                      "cron-скрипт не форматирует запись отчёта")


class TestFwRuleOrdering(unittest.TestCase):
    """
    Регрессия кейса AS25369 (2026-09-21): `ufw deny from X` добавляется
    в КОНЕЦ ufw-user-input — ПОСЛЕ allow-правил портов (configure_firewall
    → ufw allow 22/80/SERVER_PORT) → first-match-wins пропускал
    нарушителей на открытые порты: баны росли в state, трафик тек.
    Теперь deny ставится ПЕРВОЙ строкой (ufw insert 1) — в TUI-пути
    и в cron-скрипте; для существующих банов — миграция через
    _fw_repair_order (меню [F]).
    """

    def test_fw_ban_uses_ufw_insert_1(self):
        from chimera.modules import autoban
        src = inspect.getsource(autoban._fw_ban)
        self.assertIn('"ufw", "insert", "1", "deny"', src,
                      "_fw_ban не ставит deny первой строкой ufw-user-input")

    def test_fw_repair_order_exists(self):
        from chimera.modules import autoban
        self.assertTrue(callable(getattr(autoban, "_fw_repair_order", None)),
                        "_fw_repair_order не определена (миграция старых правил)")

    def test_cron_script_uses_ufw_insert_1(self):
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        import re
        m = re.search(r'py_body = f"""(.*?)"""', src, re.DOTALL)
        self.assertIsNotNone(m, "py_body не найден")
        body = m.group(1)
        # PATH-гард (багрепорт 16.12.2026): бинаррь резолвится через
        # _bin() — абсолютные пути для cron-окружения без /usr/sbin
        self.assertIn("'insert','1','deny'", body,
                      "cron-скрипт не ставит deny первой строкой")
        self.assertIn("_bin('ufw')", body,
                      "cron-скрипт не резолвит ufw через _bin (PATH-гард)")
        self.assertNotIn("['ufw','deny','from',ip", body,
                         "cron-скрипт вернулся к deny в конец ufw-user-input")
        self.assertNotIn("['ufw','deny','from',ip", body,
                         "cron-скрипт вернулся к deny в конец ufw-user-input")


class TestCronScriptAsnLookup(unittest.TestCase):
    """
    Регрессия кейса vds9902 (2026-09-20): история банов из cron шла с
    прочерками «ASN: — (cron-скрипт, без ASN-lookup)». Теперь cron сам
    делает lookup (ip-api.com, тот же endpoint что asn_cache) с
    файл-кешем, пишет asn/isp/org в ban_history и в отчёт.
    """

    def _py_body(self) -> str:
        import re
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        m = re.search(r'py_body = f"""(.*?)"""', src, re.DOTALL)
        self.assertIsNotNone(m, "py_body не найден")
        return m.group(1)

    def test_lookup_asn_function_in_cron(self):
        body = self._py_body()
        self.assertIn("def lookup_asn(ip):", body)
        # py_body — ШАБЛОН f-string: литеральные скобки удвоены
        self.assertIn("ip-api.com/json/{{ip}}?fields=as,org,isp,status", body)
        self.assertIn("autoban_asn_cache.json", body,
                      "нет файл-кеша ASN (повторные баны дёргают API)")
        self.assertIn("ASN_CACHE_TTL", body)

    def test_ban_history_entry_contains_asn_fields(self):
        body = self._py_body()
        self.assertIn("'asn':         _asn.get('asn', '')", body)
        self.assertIn("'isp':         _asn.get('isp', '')", body)
        self.assertIn("'org':         _asn.get('org', '')", body)

    def test_report_block_has_real_values(self):
        body = self._py_body()
        self.assertIn("ASN:         {{_asn_v}}", body)
        self.assertIn("Провайдер:   {{_isp_v}}", body)
        self.assertIn("Организация: {{_org_v}}", body)
        self.assertNotIn("ASN:         — (cron-скрипт", body,
                         "возврат к прочерку без ASN-lookup")

    def test_lookup_asn_cache_roundtrip(self):
        """Сгенерированный lookup_asn реально работает: API-мок + кеш."""
        import re as _re
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        m = _re.search(r'py_body = f"""(.*?)"""', src, _re.DOTALL)
        #  CDN-фикстура (фикс 2026-10-29): шаблон интерполирует список
        # CIDR прокси-сетей (гвард автобана) — eval'у нужен _cdn_json,
        # как и threshold/window.
        from chimera.modules.cdn_ranges import cdn_cidrs_compact
        generated = eval(f'f"""{m.group(1)}"""',
                         {"threshold": 20, "window": 10,
                          "_cdn_json": json.dumps(cdn_cidrs_compact())})
        m2 = _re.search(
            r"ASN_CACHE_F\s*=.*?(?=\n#  DoH-resolver|\ndef _resolve_fresh)",
            generated, _re.DOTALL)
        self.assertIsNotNone(m2, "фрагмент lookup_asn не найден")
        snippet = m2.group(0)

        tmp = Path(tempfile.mkdtemp())
        cache_f = tmp / "asn_cache.json"
        snippet = snippet.replace(
            "Path('/var/lib/xray-installer/autoban_asn_cache.json')",
            f"Path('{cache_f}')")

        # мок urlopen: ip-api возвращает success-JSON (контекст-менеджер)
        _resp = MagicMock()
        _resp.read.return_value = json.dumps(
            {"status": "success", "as": "AS63737 VIETSERVER",
             "org": "YUH", "isp": "VIETSERVER"}).encode()
        _resp.__enter__.return_value = _resp
        import urllib.request as _ur
        g: dict = {}
        exec("import json, re, time\nfrom pathlib import Path\n" + snippet, g)
        with patch.object(_ur, "urlopen", return_value=_resp):
            info = g["lookup_asn"]("203.0.113.118")
        self.assertEqual(info["asn"], "AS63737 VIETSERVER")
        self.assertEqual(info["isp"], "VIETSERVER")
        self.assertEqual(info["org"], "YUH")
        self.assertTrue(cache_f.exists(), "кеш-файл не создан")

        # второй вызов — из памяти, urlopen не нужен
        with patch.object(_ur, "urlopen",
                          side_effect=AssertionError("не из кеша")):
            info2 = g["lookup_asn"]("203.0.113.118")
        self.assertEqual(info2["asn"], "AS63737 VIETSERVER")


class TestTuiHistoryAsnFields(unittest.TestCase):
    """TUI-скан (_autoban_run_once) и меню [6]: ASN-поля в записях."""

    def test_run_once_history_contains_asn_fields(self):
        from chimera.modules import autoban
        src = inspect.getsource(autoban._autoban_run_once)
        self.assertIn('"asn":         _asn.get("asn", "")', src)
        self.assertIn('"isp":         _asn.get("isp", "")', src)
        self.assertIn('"org":         _asn.get("org", "")', src)

    def test_history_menu_prefers_stored_fields(self):
        """Меню [6] берёт ASN из записи (если есть), иначе lookup на лету."""
        from chimera.modules import autoban
        src = inspect.getsource(autoban.do_manage_autoban)
        self.assertIn('rec.get("asn") or rec.get("isp") or rec.get("org")', src)
        self.assertIn("_lookup_asn(_ip)", src)


class TestFwRepairOrderBatch(unittest.TestCase):
    """
    Кейс vds9902 (2026-09-21): пункт [F] на 199 IP «висел» 10-20 минут —
    _fw_repair_order делал 2 ufw-CLI-вызова на IP, а каждый вызов ufw
    ре-апплит весь ruleset (iptables-restore). Теперь быстрый путь —
    одна правка /etc/ufw/user.rules + ОДИН `ufw reload` (батч);
    ufw CLI — только фолбэк с прогрессом.
    """

    def setUp(self):
        _setup_core()
        self._tmp = Path(tempfile.mkdtemp())
        self._rules = self._tmp / "user.rules"
        # типичная структура user.rules (iptables-save формат ufw):
        # allow-правила портов сверху, deny-баны в хвосте (старый баг)
        self._rules.write_text(
            "*filter\n"
            ":ufw-user-input - [0:0]\n"
            ":ufw-user-output - [0:0]\n"
            ":ufw-user-forward - [0:0]\n"
            "### RULES ###\n"
            "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n"
            "-A ufw-user-input -p tcp --dport 443 -j ACCEPT\n"
            "-A ufw-user-input -s 1.2.3.4/32 -j DROP\n"
            "-A ufw-user-input -s 5.6.7.8/32 -m comment --comment xray-autoban -j DROP\n"
            "-A ufw-user-output -j ACCEPT\n"
            "COMMIT\n"
        )
        self._banned = {"1.2.3.4": {"count": 20}, "5.6.7.8": {"count": 15}}
        self._calls: list = []

    def tearDown(self):
        import shutil; shutil.rmtree(self._tmp, ignore_errors=True)

    def _runner(self, rc=0, stdout=""):
        def _run(cmd, check=False, quiet=True, **kw):
            self._calls.append(cmd)
            r = MagicMock(); r.returncode = rc; r.stdout = stdout
            return r
        return _run

    def test_deny_moves_above_allow_with_single_reload(self):
        """Батч: deny-правила до allow, ровно 3 вызова, бэкап, без tmp."""
        from chimera.modules import autoban
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_reorder_rules_file(self._banned, self._runner())
        self.assertEqual(n, 2)
        # только status + reload + iptables -S — НЕ 2xN CLI-вызовов
        self.assertEqual(len(self._calls), 3)
        self.assertEqual(self._calls[0], ["ufw", "status"])
        self.assertEqual(self._calls[1], ["ufw", "reload"])
        self.assertEqual(self._calls[2], ["iptables", "-S", "ufw-user-input"])
        text = self._rules.read_text()
        # deny теперь ДО allow-правил портов
        self.assertLess(text.index("-s 1.2.3.4/32"), text.index("--dport 22"))
        self.assertLess(text.index("-s 5.6.7.8/32"), text.index("--dport 22"))
        # относительный порядок deny между собой сохранён
        self.assertLess(text.index("-s 1.2.3.4/32"), text.index("-s 5.6.7.8/32"))
        # бэкап создан, tmp не мусорит
        self.assertTrue(Path(str(self._rules) + ".chimera-bak").exists())
        self.assertFalse(Path(str(self._rules) + ".chimera-tmp").exists())

    def test_idempotent_run_does_nothing(self):
        """Если deny уже сверху — ни файла, ни ufw не трогаем."""
        from chimera.modules import autoban
        self._rules.write_text(
            "*filter\n"
            ":ufw-user-input - [0:0]\n"
            "### RULES ###\n"
            "-A ufw-user-input -s 1.2.3.4/32 -j DROP\n"
            "-A ufw-user-input -s 5.6.7.8/32 -j DROP\n"
            "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n"
            "COMMIT\n"
        )
        before = self._rules.read_text()
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_reorder_rules_file(self._banned, self._runner())
        self.assertEqual(n, 2)
        self.assertEqual(self._calls, [],
                         "идемпотентный вызов не должен трогать ufw")
        self.assertEqual(self._rules.read_text(), before)

    def test_no_deny_rules_returns_zero(self):
        from chimera.modules import autoban
        self._rules.write_text(
            "*filter\n:ufw-user-input - [0:0]\n"
            "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_reorder_rules_file(self._banned, self._runner())
        self.assertEqual(n, 0)
        self.assertEqual(self._calls, [])

    def test_file_missing_returns_none_for_cli_fallback(self):
        from chimera.modules import autoban
        with patch.object(autoban, "_UFW_USER_RULES", self._tmp / "missing.rules"):
            n = autoban._ufw_reorder_rules_file(self._banned, self._runner())
        self.assertIsNone(n)

    def test_reload_failure_rolls_back_file(self):
        """Упавший reload → файл откачен из бэкапа → None (CLI-фолбэк)."""
        from chimera.modules import autoban
        original = self._rules.read_text()
        def _run(cmd, check=False, quiet=True, **kw):
            self._calls.append(cmd)
            r = MagicMock(); r.stdout = ""
            # status ок, reload падает
            r.returncode = 0 if cmd[:2] == ["ufw", "status"] else 1
            return r
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_reorder_rules_file(self._banned, _run)
        self.assertIsNone(n)
        self.assertEqual(self._rules.read_text(), original)

    def test_status_failure_rolls_back_file(self):
        """ufw не смог прочитать файл (status rc≠0) → откат, None."""
        from chimera.modules import autoban
        original = self._rules.read_text()
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_reorder_rules_file(self._banned, self._runner(rc=1))
        self.assertIsNone(n)
        self.assertEqual(self._rules.read_text(), original)

    def test_verification_failure_rolls_back_file(self):
        """Первая строка цепочки после reload НЕ deny → откат, None."""
        from chimera.modules import autoban
        original = self._rules.read_text()
        def _run(cmd, check=False, quiet=True, **kw):
            self._calls.append(cmd)
            r = MagicMock(); r.returncode = 0; r.stdout = ""
            if cmd[:2] == ["iptables", "-S"]:
                r.stdout = "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n"
            return r
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_reorder_rules_file(self._banned, _run)
        self.assertIsNone(n)
        self.assertEqual(self._rules.read_text(), original)

    def test_fw_repair_order_uses_batch_path(self):
        """Оркестратор: ufw есть, файл есть → батч (3 вызова, не 2×N)."""
        import sys as _sys
        from chimera.modules import autoban
        core = _sys.modules["chimera._core"]
        with patch.object(autoban, "_UFW_USER_RULES", self._rules), \
             patch("shutil.which", return_value="/usr/sbin/ufw"), \
             patch.object(core, "_run", self._runner()):
            n = autoban._fw_repair_order(self._banned)
        self.assertEqual(n, 2)
        self.assertEqual(len(self._calls), 3)

    def test_fw_repair_order_falls_back_to_cli_when_file_missing(self):
        """Файл недоступен → CLI-фолбэк: insert 1 на каждый бан."""
        import sys as _sys
        from chimera.modules import autoban
        core = _sys.modules["chimera._core"]
        with patch.object(autoban, "_UFW_USER_RULES", self._tmp / "missing.rules"), \
             patch("shutil.which", return_value="/usr/sbin/ufw"), \
             patch.object(core, "_run", self._runner()):
            n = autoban._fw_repair_order(self._banned)
        self.assertEqual(n, 2)
        inserts = [c for c in self._calls if c[:3] == ["ufw", "insert", "1"]]
        self.assertEqual(len(inserts), 2)

    def test_repair_order_has_batch_and_fallback(self):
        """Регрессия: оркестратор обязан звать батч-путь и CLI-фолбэк."""
        from chimera.modules import autoban
        src = inspect.getsource(autoban._fw_repair_order)
        self.assertIn("_ufw_reorder_rules_file", src, "нет батч-пути")
        self.assertIn("_fw_repair_order_cli", src, "нет CLI-фолбэка")

    def test_fw_unban_tries_both_comment_variants(self):
        """_fw_unban пробует delete без comment и с comment."""
        from chimera.modules import autoban
        src = inspect.getsource(autoban._fw_unban)
        self.assertIn('"comment", "xray-autoban"', src)


class TestHistoryClearResurrection(unittest.TestCase):
    """
    Кейс vds9902 (2026-09-21): «История банов → C → y» не очищала
    историю. Причины: (1) _autoban_load() миграцией воскрешал
    ban_history из banned при следующей итерации меню (cron за 5 минут
    перебанивал пару IP → banned непуст → история «оставалась»);
    (2) файл-отчёт под таблицей [6] никто не чистил. Флаг
    history_migrated + unlink отчёта закрывают обе.
    """

    def setUp(self):
        _setup_core()
        self._tmp = Path(tempfile.mkdtemp())
        self._state = self._tmp / "autoban.json"
        self._report = self._tmp / "xray-ban-report.txt"
    def tearDown(self):
        import shutil; shutil.rmtree(self._tmp, ignore_errors=True)
    def _patch(self):
        from unittest.mock import patch as _patch
        return _patch("chimera.modules.autoban._XRAY_BAN_STATE", self._state)
    def _report_patch(self):
        from unittest.mock import patch as _patch
        return _patch("chimera.modules.autoban._XRAY_BAN_REPORT", self._report)

    def _write_state(self, banned: dict, hist: list, flag: bool):
        data = {"enabled": True, "banned": banned, "ban_history": hist}
        if flag:
            data["history_migrated"] = True
        self._state.write_text(json.dumps(data))

    def test_migration_still_works_for_legacy_state(self):
        """Legacy (флага нет, история пуста, banned непуст) → миграция
        выполняется и ставит флаг — одноразовость гарантирована."""
        from chimera.modules import autoban
        self._write_state(
            banned={"1.2.3.4": {"count": 10, "banned_at": "2026-08-01T00:00:00"}},
            hist=[], flag=False)
        with self._patch(), self._report_patch(), _nop_asn():
            loaded = autoban._autoban_load()
        self.assertEqual(len(loaded["ban_history"]), 1)
        self.assertTrue(loaded.get("history_migrated"),
                        "после миграции флаг должен стоять")

    def test_cleared_history_not_resurrected(self):
        """После очистки (флаг стоит) история НЕ воскресает, даже если
        banned непуст (cron перебанил). Регрессия «C не работает»."""
        from chimera.modules import autoban
        # пользователь очистил историю, но cron уже перебанил 2 IP
        self._write_state(
            banned={"1.2.3.4": {"count": 9}, "5.6.7.8": {"count": 15}},
            hist=[], flag=True)
        with self._patch():
            loaded = autoban._autoban_load()
        self.assertEqual(loaded["ban_history"], [],
                         "миграция воскресила очищенную историю")

    def test_resurrection_without_flag(self):
        """Документируем старое поведение: без флага очистка воскресала."""
        from chimera.modules import autoban
        self._write_state(
            banned={"1.2.3.4": {"count": 9}}, hist=[], flag=False)
        with self._patch(), self._report_patch(), _nop_asn():
            loaded = autoban._autoban_load()
        self.assertEqual(len(loaded["ban_history"]), 1,
                         "legacy-миграция должна работать")

    def test_menu_clear_sets_flag_and_removes_report(self):
        """[C] ставит history_migrated и удаляет файл-отчёт."""
        from chimera.modules import autoban
        src = inspect.getsource(autoban.do_manage_autoban)
        self.assertIn('cfg["history_migrated"] = True', src,
                      "[C] не ставит флаг — история воскреснет")
        self.assertIn("_XRAY_BAN_REPORT.unlink", src,
                      "[C] не чистит файл-отчёт")


def _nop_asn():
    """Глушим _lookup_asn в миграции (не дёргать сеть в тестах)."""
    from unittest.mock import patch as _patch
    return _patch("chimera._core._lookup_asn", lambda ip: {})


class TestFwUnbanBatch(unittest.TestCase):
    """
    Кейс vds9902 (2026-09-21): «Разбанить IP → all» на 199 IP висел
    ~5 минут — по-IP ufw delete, каждый вызов ре-апплит весь ruleset.
    Теперь _fw_unban_batch: батч-удаление строк из user.rules + ОДИН
    reload (один IP — CLI; ufw нет — iptables по-IP, kernel-only).
    """

    def setUp(self):
        _setup_core()
        self._tmp = Path(tempfile.mkdtemp())
        self._rules = self._tmp / "user.rules"
        self._rules.write_text(
            "*filter\n"
            ":ufw-user-input - [0:0]\n"
            "### RULES ###\n"
            "-A ufw-user-input -s 1.2.3.4/32 -j DROP\n"
            "-A ufw-user-input -s 5.6.7.8/32 -m comment --comment xray-autoban -j DROP\n"
            "-A ufw-user-input -s 5.6.7.8/32 -j DROP\n"      # дубль
            "-A ufw-user-input -s 9.9.9.9/32 -j DROP\n"      # чужой — не трогать
            "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n"
            "COMMIT\n"
        )
        self._calls: list = []

    def tearDown(self):
        import shutil; shutil.rmtree(self._tmp, ignore_errors=True)

    def _runner(self, rc=0, stdout=""):
        def _run(cmd, check=False, quiet=True, **kw):
            self._calls.append(cmd)
            r = MagicMock(); r.returncode = rc; r.stdout = stdout
            return r
        return _run

    def test_removes_only_target_lines_with_single_reload(self):
        """Удаляются все строки целевых IP (в т.ч. дубли), чужие и allow
        остаются; ровно 3 вызова (status + reload + iptables -S)."""
        from chimera.modules import autoban
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_remove_rules_file(
                ["1.2.3.4", "5.6.7.8"], self._runner())
        self.assertEqual(n, 3)   # 1 + 2 (дубль 5.6.7.8)
        self.assertEqual(len(self._calls), 3)
        self.assertEqual(self._calls[0], ["ufw", "status"])
        self.assertEqual(self._calls[1], ["ufw", "reload"])
        self.assertEqual(self._calls[2], ["iptables", "-S", "ufw-user-input"])
        text = self._rules.read_text()
        self.assertNotIn("1.2.3.4", text)
        self.assertNotIn("5.6.7.8", text)
        self.assertIn("9.9.9.9", text, "чужой deny удалён по ошибке")
        self.assertIn("--dport 22", text, "allow-правило удалено по ошибке")
        self.assertTrue(Path(str(self._rules) + ".chimera-bak").exists())
        self.assertFalse(Path(str(self._rules) + ".chimera-tmp").exists())

    def test_no_target_rules_returns_zero(self):
        from chimera.modules import autoban
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_remove_rules_file(["8.8.8.8"], self._runner())
        self.assertEqual(n, 0)
        self.assertEqual(self._calls, [])

    def test_reload_failure_rolls_back(self):
        from chimera.modules import autoban
        original = self._rules.read_text()
        def _run(cmd, check=False, quiet=True, **kw):
            self._calls.append(cmd)
            r = MagicMock(); r.stdout = ""
            r.returncode = 0 if cmd[:2] == ["ufw", "status"] else 1
            return r
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_remove_rules_file(["1.2.3.4"], _run)
        self.assertIsNone(n)
        self.assertEqual(self._rules.read_text(), original)

    def test_verification_failure_rolls_back(self):
        """Целевой IP остался в живой цепочке → откат, None → CLI-фолбэк."""
        from chimera.modules import autoban
        original = self._rules.read_text()
        def _run(cmd, check=False, quiet=True, **kw):
            self._calls.append(cmd)
            r = MagicMock(); r.returncode = 0; r.stdout = ""
            if cmd[:2] == ["iptables", "-S"]:
                r.stdout = ("-A ufw-user-input -s 1.2.3.4/32 -j DROP\n"
                            "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n")
            return r
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_remove_rules_file(["1.2.3.4"], _run)
        self.assertIsNone(n)
        self.assertEqual(self._rules.read_text(), original)

    def test_verification_no_prefix_false_positive(self):
        """После удаления 1.2.3.4 в цепочке остался 1.2.3.40 — это НЕ
        повод для откката (точное сравнение -s <ip>, не подстрокой)."""
        from chimera.modules import autoban
        self._rules.write_text(
            "*filter\n:ufw-user-input - [0:0]\n"
            "-A ufw-user-input -s 1.2.3.4/32 -j DROP\n"
            "-A ufw-user-input -s 1.2.3.40/32 -j DROP\n"
            "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        def _run(cmd, check=False, quiet=True, **kw):
            self._calls.append(cmd)
            r = MagicMock(); r.returncode = 0
            r.stdout = "Status: active"
            if cmd[:2] == ["iptables", "-S"]:
                # в живой цепочке остался НЕ целевой 1.2.3.40 — это нормально
                r.stdout = "-A ufw-user-input -s 1.2.3.40/32 -j DROP\n"
            return r
        with patch.object(autoban, "_UFW_USER_RULES", self._rules):
            n = autoban._ufw_remove_rules_file(["1.2.3.4"], _run)
        self.assertEqual(n, 1)   # удалён только 1.2.3.4, без откката
        text = self._rules.read_text()
        self.assertNotIn("1.2.3.4/32", text)
        self.assertIn("1.2.3.40/32", text)

    def test_batch_uses_file_path_for_multiple(self):
        import sys as _sys
        from chimera.modules import autoban
        core = _sys.modules["chimera._core"]
        with patch.object(autoban, "_UFW_USER_RULES", self._rules), \
             patch("shutil.which", return_value="/usr/sbin/ufw"), \
             patch.object(core, "_run", self._runner()):
            n = autoban._fw_unban_batch(["1.2.3.4", "5.6.7.8"])
        self.assertEqual(n, 3)
        # 5 вызовов: ufw status + reload + iptables -S (файловый батч) +
        # ipset del × 2 — чистка зеркала xray_autoban для обоих IP (bug 1.1)
        self.assertEqual(len(self._calls), 5)
        self.assertEqual(self._calls[0][:2], ["ufw", "status"])
        self.assertEqual(self._calls[1][:2], ["ufw", "reload"])
        self.assertEqual(self._calls[2], ["iptables", "-S", "ufw-user-input"])
        ipset_dels = [c for c in self._calls
                      if c[:3] == ["ipset", "del", "xray_autoban"]]
        self.assertEqual(len(ipset_dels), 2)
        self.assertTrue(any("1.2.3.4" in c for c in ipset_dels))
        self.assertTrue(any("5.6.7.8" in c for c in ipset_dels))

    def test_single_ip_uses_cli(self):
        import sys as _sys
        from chimera.modules import autoban
        core = _sys.modules["chimera._core"]
        with patch.object(autoban, "_UFW_USER_RULES", self._rules), \
             patch("shutil.which", return_value="/usr/sbin/ufw"), \
             patch.object(core, "_run", self._runner()):
            n = autoban._fw_unban_batch(["9.9.9.9"])
        self.assertEqual(n, 1)
        # одиночный IP — CLI delete, файл не трогаем; bug 1.1: разбан
        # чистит и зеркало xray_autoban (иначе бан жил бы на PK-портах)
        self.assertEqual(self._calls,
                         [["ufw", "delete", "deny", "from", "9.9.9.9", "to", "any"],
                          ["ipset", "del", "xray_autoban", "9.9.9.9"]])

    def test_no_ufw_uses_iptables_per_ip(self):
        import sys as _sys
        from chimera.modules import autoban
        core = _sys.modules["chimera._core"]
        with patch.object(autoban, "_UFW_USER_RULES", self._rules), \
             patch("shutil.which", return_value=None), \
             patch.object(core, "_run", self._runner()):
            n = autoban._fw_unban_batch(["1.2.3.4", "9.9.9.9"])
        self.assertEqual(n, 2)
        # каждый IP: iptables -D (снятие правила) + ipset del xray_autoban
        # (чистка зеркала — bug 1.1: иначе бан жил бы на PK-портах)
        ipt_calls = [c for c in self._calls if c[0] == "iptables"]
        self.assertEqual(len(ipt_calls), 2)
        for c in ipt_calls:
            self.assertEqual(c[1:3], ["-D", "INPUT"])
        ipset_dels = [c for c in self._calls
                      if c[:3] == ["ipset", "del", "xray_autoban"]]
        self.assertEqual(len(ipset_dels), 2)

    def test_cli_fallback_when_file_missing(self):
        import sys as _sys
        from chimera.modules import autoban
        core = _sys.modules["chimera._core"]
        with patch.object(autoban, "_UFW_USER_RULES", self._tmp / "missing.rules"), \
             patch("shutil.which", return_value="/usr/sbin/ufw"), \
             patch.object(core, "_run", self._runner()):
            n = autoban._fw_unban_batch(["1.2.3.4", "9.9.9.9"])
        self.assertEqual(n, 2)
        deletes = [c for c in self._calls if c[:2] == ["ufw", "delete"]]
        self.assertEqual(len(deletes), 2)

    def test_menu_unban_uses_batch(self):
        """Регрессия: меню [3] обязан звать _fw_unban_batch, не цикл
        _fw_unban по-одному (кейс «all висел 5 минут»)."""
        from chimera.modules import autoban
        src = inspect.getsource(autoban.do_manage_autoban)
        self.assertIn("_fw_unban_batch(targets)", src)
        # старый по-IP вызов из цикла разбана исчез
        self.assertNotIn("_fw_unban(target)", src)


class TestCronWhitelistNoPersist(unittest.TestCase):
    """
    Регрессия (кейс <node-2>, 2026-09-21): cron-скрипт сливал авто-резолвы
    (домены каскада через DoH + собственные IP сервера) в пользовательский
    cfg['whitelist'] и персистил их навсегда. Домен без A-записи на DNS
    регистратора (ns*.reg.ru) резолвится в парковочный кластер round-robin
    (ParkingCrew, 194.67.71.0/24) — за месяцы в «Пользовательском whitelist»
    накопилось ~80 чужих IP; DDNS-ротация нод оседала всей историей.

    Теперь авто-IP живут в рантайм-сете auto_wl (ровно один прогон, каждые
    5 минут пересчитывается), cfg['whitelist'] навсегда = только ручные
    записи из меню [5] «Управление whitelist».
    """

    def _body(self):
        """Исходник cron-шаблона (f-string до подстановки порога/окна)."""
        import re
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        m = re.search(r'py_body = f"""(.*?)"""', src, re.DOTALL)
        self.assertIsNotNone(m, "py_body f-string не найден в исходнике")
        return m.group(1)

    def test_auto_wl_runtime_set_declared(self):
        """В шаблоне объявлен отдельный рантайм-сет auto_wl."""
        self.assertIn("auto_wl = set()", self._body())

    def test_no_whitelist_add_left_in_cron(self):
        """Главный маркер регрессии: в cron-шаблоне не осталось ни одного
        whitelist.add(...) — авто-IP добавляются только в auto_wl."""
        self.assertNotIn("whitelist.add(", self._body(),
                         "cron-скрипт снова добавляет авто-IP в пользовательский whitelist")

    def test_scan_skips_whitelist_and_auto_wl(self):
        """Сканер TLS-ошибок пропускает IP из обоих сетов.

        ipmask-1: точное сравнение заменено на _wl_hit() — точное
        совпадение + CIDR-containment (запись 176.9.0.0/16 из маски
        176.9.*.* накрывает все свои IP).
        """
        body = self._body()
        self.assertIn("_wl_hit(im.group(1))", body)
        self.assertIn("ip in whitelist or ip in auto_wl", body)  # быстрый путь в _wl_hit
        # Сети действительно считаются по ОБЕИМ сетам
        self.assertIn("_wl_nets(whitelist | auto_wl)", body)
        # Старое точное сравнение в цикле скана больше не используется
        self.assertNotIn("im.group(1) in whitelist or im.group(1) in auto_wl", body)

    def test_user_whitelist_still_persisted(self):
        """Прошлый FIX сохранён: cfg['whitelist'] записывается обратно в
        autoban.json — ручные записи пользователя не теряются."""
        self.assertIn("cfg['whitelist'] = sorted(whitelist)", self._body())

    def test_cron_run_does_not_persist_auto_ips(self):
        """E2E: генерируем cron-скрипт НАСТОЯЩЕЙ функцией _autoban_install_cron()
        (f-string интерполируется как в проде), подменяем захардкоженные пути
        на tmp, исполняем. Ожидание: нода каскада из state.json НЕ забанена
        (auto_wl), посторонний забанен, а пользовательский whitelist в
        autoban.json НЕ вырос."""
        import re, shutil
        from datetime import datetime
        _setup_core()
        from chimera.modules import autoban
        tmp = Path(tempfile.mkdtemp())
        try:
            script_f = tmp / "xray-autoban.sh"
            cron_f   = tmp / "xray-autoban.cron"
            with patch.object(autoban, "_XRAY_BAN_SCRIPT", script_f), \
                 patch.object(autoban, "_XRAY_BAN_CRON", cron_f):
                autoban._autoban_install_cron(10, 10)
            sh = script_f.read_text()
            # Вырезаем python-тело из bash-обёртки (heredoc)
            m = re.search(r"python3 - <<'PYEOF'\n(.*)\nPYEOF", sh, re.DOTALL)
            self.assertIsNotNone(m, "python-тело не найдено в сгенерированном .sh")
            body = m.group(1)
            # Подмена путей на песочницу (порядок важен: сначала частные)
            body = body.replace("'/var/log/xray-autoban.log'",
                                f"'{tmp}/xray-autoban.log'")
            body = body.replace("'/var/log/xray-ban-report.txt'",
                                f"'{tmp}/xray-ban-report.txt'")
            body = body.replace("'/var/log/xray/error.log'",
                                f"'{tmp}/error.log'")
            body = body.replace("'/var/lib/xray-installer/", f"'{tmp}/")
            self.assertIn(f"'{tmp}/autoban.json'", body,
                          "подмена пути BAN_STATE не сработала — тест сломан")

            # state.json: нода каскада с literal-IP (резолв не нужен, сеть не трогаем)
            (tmp / "state.json").write_text(json.dumps({
                "chain_nodes": [{"host": "203.0.113.10"}],
            }))
            # error.log: по 10 TLS-ошибок от ноды (203.0.113.10) и от постороннего (198.51.100.7)
            now = datetime.now()
            lines = []
            for ip in ("203.0.113.10", "198.51.100.7"):
                for _ in range(10):
                    lines.append(
                        f"{now:%Y/%m/%d %H:%M:%S} [Warning] v2ray/core: "
                        f"failed to read request from {ip}: tls: handshake failure")
            (tmp / "error.log").write_text("\n".join(lines) + "\n")
            # Начальный state: только пользовательский whitelist
            (tmp / "autoban.json").write_text(json.dumps({
                "enabled": True,
                "whitelist": ["127.0.0.1", "::1"],
                "banned": {},
            }, ensure_ascii=False))

            g = {"__name__": "cron_script_test"}
            run_mock = MagicMock(return_value=MagicMock(returncode=0))
            with patch("subprocess.run", run_mock), \
                 patch("urllib.request.urlopen", side_effect=OSError("no network")):
                exec(compile(body, "<cron-script>", "exec"), g)

            cfg = json.loads((tmp / "autoban.json").read_text())
            # 1) Пользовательский whitelist не вырос — авто-IP не персистятся
            self.assertEqual(cfg["whitelist"], ["127.0.0.1", "::1"],
                             "cron-скрипт записал авто-IP в пользовательский whitelist — регрессия кейса <node-2>!")
            # 2) Нода каскада НЕ забанена (защита auto_wl работает)
            self.assertNotIn("203.0.113.10", cfg["banned"],
                             "нода каскада забанена — auto_wl не защищает")
            # 3) Посторонний IP забанен (авто-бан работает)
            self.assertIn("198.51.100.7", cfg["banned"],
                          "посторонний IP не забанен — авто-бан сломан")
            self.assertEqual(cfg["banned"]["198.51.100.7"]["count"], 10)
            # 4) История пополнилась записью (FIX кейса vds9902 не сломан)
            self.assertEqual(len(cfg.get("ban_history", [])), 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestWhitelistBatchOperations(unittest.TestCase):
    """
    FEAT (кейс <node-2>, 2026-09-21): пакетные операции в меню [5]
    «Управление whitelist» — добавление списком, удаление по номерам
    ('3', '1,3,5', '2-25'), 'all' и по IP — тем же синтаксисом, что и
    разбан в меню [3]. Раньше удаление было только по одному номеру:
    вычищать 90 записей «лапками» — чокнуться можно.
    """

    def _parse(self, raw, items, known=None):
        from chimera.modules.autoban import _parse_selection_targets
        return _parse_selection_targets(raw, items, known=known)

    def test_parse_single_number(self):
        targets, warns = self._parse("3", ["a", "b", "c"])
        self.assertEqual(targets, ["c"])
        self.assertEqual(warns, [])

    def test_parse_comma_list(self):
        targets, warns = self._parse("1,3,5", ["a", "b", "c", "d", "e"])
        self.assertEqual(targets, ["a", "c", "e"])

    def test_parse_number_range(self):
        targets, warns = self._parse("2-4", ["a", "b", "c", "d", "e"])
        self.assertEqual(targets, ["b", "c", "d"])

    def test_parse_range_reversed(self):
        targets, _ = self._parse("4-2", ["a", "b", "c", "d", "e"])
        self.assertEqual(targets, ["b", "c", "d"])

    def test_parse_range_clamped(self):
        targets, _ = self._parse("3-99", ["a", "b", "c"])
        self.assertEqual(targets, ["c"])

    def test_parse_all_variants(self):
        for raw in ("all", "все", "*"):
            targets, _ = self._parse(raw, ["a", "b"])
            self.assertEqual(targets, ["a", "b"])

    def test_parse_exact_ip(self):
        items = ["127.0.0.1", "8.8.8.8"]
        targets, _ = self._parse("8.8.8.8", items)
        self.assertEqual(targets, ["8.8.8.8"])

    def test_parse_mixed_comma_numbers_and_ips(self):
        items = ["1.1.1.1", "2.2.2.2", "3.3.3.3"]
        targets, warns = self._parse("2,3.3.3.3", items)
        self.assertEqual(targets, ["2.2.2.2", "3.3.3.3"])

    def test_parse_out_of_range_warns(self):
        targets, warns = self._parse("9", ["a"])
        self.assertEqual(targets, [])
        self.assertTrue(any("вне диапазона" in w for w in warns))

    def test_parse_not_found_warns(self):
        targets, warns = self._parse("9.9.9.9", ["1.1.1.1"])
        self.assertEqual(targets, [])
        self.assertTrue(any("не найден" in w for w in warns))

    def test_parse_dedup(self):
        targets, _ = self._parse("1,1,2-2", ["a", "b"])
        self.assertEqual(targets, ["a", "b"])

    def _add_many(self, wl, raw):
        from chimera.modules.autoban import _whitelist_add_many
        return _whitelist_add_many(wl, raw)

    def test_add_many_valid_list(self):
        wl = ["127.0.0.1"]
        added, warns = self._add_many(wl, "203.0.113.142, 203.0.113.143, 203.0.113.144")
        self.assertEqual(added, ["203.0.113.142", "203.0.113.143", "203.0.113.144"])
        self.assertEqual(warns, [])
        self.assertEqual(len(wl), 4)

    def test_add_many_duplicate_skipped(self):
        wl = ["1.2.3.4"]
        added, warns = self._add_many(wl, "1.2.3.4, 5.6.7.8")
        self.assertEqual(added, ["5.6.7.8"])
        self.assertTrue(any("уже в whitelist" in w for w in warns))

    def test_add_many_cidr_accepted_and_normalized(self):
        # ipmask-1 (кейс <node-2> закрыт): whitelist больше НЕ сравнивает
        # точные строки — скан проверяет CIDR-containment, поэтому CIDR
        # принимается и нормализуется (host-биты обрезаются).
        wl = []
        added, warns = self._add_many(wl, "203.0.113.141/24")
        self.assertEqual(added, ["203.0.113.0/24"])
        self.assertEqual(warns, [])

    def test_add_many_mask_normalized(self):
        # Wildcard-маска → CIDR (фича ipmask-1)
        wl = []
        added, warns = self._add_many(wl, "176.9.*.*")
        self.assertEqual(added, ["176.9.0.0/16"])
        self.assertEqual(warns, [])

    def test_add_many_invalid_rejected(self):
        wl = []
        added, warns = self._add_many(wl, "not-an-ip, ::1")
        self.assertEqual(added, ["::1"])  # IPv6 валиден
        self.assertTrue(any("не похоже на IP" in w for w in warns))

    def test_menu_uses_batch_helpers(self):
        """Source-маркеры: [5] использует общий парсер и много-IP добавление,
        [3] — общий парсер (симметрия UX разбана и whitelist)."""
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        self.assertIn("_whitelist_add_many(wl, raw_ips)", src)
        self.assertIn("_parse_selection_targets(raw_n, wl)", src)
        self.assertIn("_parse_selection_targets(raw, ban_list", src)


if __name__ == "__main__":
    unittest.main(verbosity=2)


# ══════════════════════════════════════════════════════════════════════════════
#  Багрепорт 16.12.2026 (внешний): PATH в cron-скрипте на Debian 13,
#  auto_wl (NameError _re / chain_nodes null в Режиме A), парсер
#  app/proxyman/outbound (само-бан собственного IP)
# ══════════════════════════════════════════════════════════════════════════════

class TestCronPathDebian13(unittest.TestCase):
    """R1-1: cron Debian 13 стартует задачи с PATH=/usr/bin:/bin, а
    ufw/iptables/ipset лежат в /usr/sbin — 12 крашей FileNotFoundError
    в /var/log/xray-autoban.log, баны не применялись, state не сохранялся."""

    def _install_src(self) -> str:
        from chimera.modules import autoban
        return inspect.getsource(autoban._autoban_install_cron)

    def test_sh_wrapper_exports_full_path(self):
        src = self._install_src()
        self.assertIn("export PATH=", src,
                      "обёртка xray-autoban.sh не экспортирует PATH")
        self.assertIn("/usr/sbin", src)
        # export стоит ДО запуска python3 с py_body
        self.assertLess(src.index("export PATH="),
                        src.index("python3 - <<'PYEOF'"))

    def test_cron_d_file_sets_path(self):
        """PATH=... отдельной строкой в /etc/cron.d/xray-autoban
        (по образцу /etc/cron.d/certbot)."""
        src = self._install_src()
        self.assertIn('f"PATH={_full_path}\\n"', src)

    def test_fw_ban_bin_fallback_and_crash_guard(self):
        """py_body fw_ban: _bin()-резолв абсолютных путей + try/except —
        отсутствие бинарря больше не роняет прогон до сохранения state."""
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        m = re.search(r'py_body = f"""(.*?)"""', src, re.DOTALL)
        self.assertIsNotNone(m, "py_body не найден")
        body = m.group(1)
        self.assertIn("def _bin(name):", body)
        self.assertIn("'/usr/sbin/'+name", body)
        fw_frag = body[body.index("def fw_ban(ip):"):
                       body.index("#  FIX (кейс vds9902")]
        self.assertIn("try:", fw_frag,
                      "fw_ban без try/except — FileNotFoundError ронял прогон")
        self.assertIn("except Exception:", fw_frag)


class TestAutoWlSelfProtection(unittest.TestCase):
    """R2-1: auto_wl в cron-скрипте выживал только при непустом
    chain_nodes — `import re as _re` внутри цикла + .get('chain_nodes', [])
    при null в Режиме A оставляли auto_wl ПУСТЫМ (NameError/TypeError под
    пустым except) → сервер банил сам себя за 10 штатных connection reset."""

    def _auto_wl_snippet(self) -> str:
        src = (_PROJECT_ROOT / "chimera" / "modules" / "autoban.py").read_text()
        m = re.search(r'py_body = f"""(.*?)"""', src, re.DOTALL)
        self.assertIsNotNone(m)
        from chimera.modules.cdn_ranges import cdn_cidrs_compact
        body = eval(f'f"""{m.group(1)}"""',
                    {"threshold": 10, "window": 5,
                     "_cdn_json": json.dumps(cdn_cidrs_compact())})
        m2 = re.search(r'auto_wl = set\(\).*?(?=\nimport ipaddress)',
                       body, re.DOTALL)
        self.assertIsNotNone(m2, "фрагмент auto_wl не найден")
        return m2.group(0)

    def test_own_ips_collected_with_null_chain_nodes(self):
        """Режим A (chain_nodes: null, chain_exit_host: null): собственные
        IP сервера всё равно попадают в auto_wl — раньше оба блока молча
        умирали (NameError _re) и сервер банил сам себя."""
        from types import SimpleNamespace
        snippet = self._auto_wl_snippet()
        tmp = Path(tempfile.mkdtemp())
        try:
            (tmp / "state.json").write_text(json.dumps(
                {"install_mode": "A", "chain_nodes": None,
                 "chain_exit_host": None}))
            snippet = snippet.replace(
                "Path('/var/lib/xray-installer/state.json')",
                f"Path('{tmp / 'state.json'}')")
            g: dict = {}
            prelude = ("import json, os, re, subprocess, sys, time, shutil\n"
                       "from pathlib import Path\n"
                       "from datetime import datetime\n"
                       "def _resolve_fresh(h):\n    return ''\n")
            with patch("subprocess.run") as m_run:
                m_run.return_value = SimpleNamespace(
                    returncode=0,
                    stdout="8.8.8.8 via 10.0.0.1 dev eth0 "
                           "src 203.0.113.77 uid 0\n")
                exec(prelude + snippet, g)
            self.assertIn("203.0.113.77", g["auto_wl"],
                          "auto_wl пуст — регресс NameError _re / "
                          "chain_nodes None вернулся")
        finally:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)

    def test_chain_list_resolved_without_per_loop_import(self):
        """Каскад из 2 нод: IP-хост сразу в auto_wl, домен — через
        _resolve_fresh; per-loop `import re as _re` удалён."""
        from types import SimpleNamespace
        snippet = self._auto_wl_snippet()
        code_lines = [l.strip() for l in snippet.splitlines()]
        self.assertFalse(
            any(l.startswith("import re as _re") for l in code_lines),
            "per-loop import re as _re вернулся")
        tmp = Path(tempfile.mkdtemp())
        try:
            (tmp / "state.json").write_text(json.dumps({
                "chain_nodes": [{"host": "203.0.113.5"},
                                {"host": "exit.example.com"}],
                "chain_exit_host": "198.51.100.7"}))
            snippet = snippet.replace(
                "Path('/var/lib/xray-installer/state.json')",
                f"Path('{tmp / 'state.json'}')")
            g: dict = {}
            prelude = ("import json, os, re, subprocess, sys, time, shutil\n"
                       "from pathlib import Path\n"
                       "from datetime import datetime\n"
                       "def _resolve_fresh(h):\n    return '198.51.100.5'\n")
            with patch("subprocess.run") as m_run:
                m_run.return_value = SimpleNamespace(returncode=0,
                                                     stdout="")
                exec(prelude + snippet, g)
            self.assertIn("203.0.113.5", g["auto_wl"])
            self.assertIn("198.51.100.5", g["auto_wl"])   # резолв домена
            self.assertIn("198.51.100.7", g["auto_wl"])   # chain_exit_host
        finally:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


class TestParserSkipsOutboundNoise(unittest.TestCase):
    """R2-2: app/proxyman/outbound и proxy/freedom — штатные обрывы
    клиентских TCP (сокет <SERVER>:443-><CLIENT>:port) — больше не
    считаются атакой; в стрелочных строках атакующий = адрес ПОСЛЕ
    стрелки (до неё — локальный сокет)."""

    def setUp(self):
        _setup_core()
        self._tmp = Path(tempfile.mkdtemp())
        self._state = self._tmp / "autoban.json"
        self._errlog = self._tmp / "error.log"
        self._state.write_text(json.dumps({
            "enabled": True, "threshold": 10, "window_min": 10,
            "whitelist": ["127.0.0.1", "::1"],
            "banned": {}, "ban_history": [],
        }))

    def tearDown(self):
        import shutil
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _run(self):
        from chimera.modules import autoban
        banned_calls: list = []
        with patch.object(autoban, "_XRAY_BAN_STATE", self._state), \
             patch.object(autoban, "_XRAY_ERROR_LOG", self._errlog), \
             patch.object(autoban, "_autoban_get_chain_ips", lambda: []), \
             patch.object(autoban, "_fw_ban",
                          lambda ip: (banned_calls.append(ip), True)[1]), \
             patch.object(autoban, "_fw_unban_batch", lambda ips: 0):
            autoban._autoban_run_once()
        return banned_calls

    def test_proxyman_outbound_not_counted(self):
        """10 штатных proxyman/outbound-обрывов с <SERVER_IP>:443->... —
        сервер НЕ баниет сам себя (инцидент 11:41:02 BAN <SERVER_IP>)."""
        from datetime import datetime
        ts = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
        lines = []
        for i in range(10):
            lines.append(
                f"{ts} [Info] [tag] app/proxyman/outbound: "
                f"failed to process request > proxy/freedom: "
                f"read tcp 203.0.113.77:443->198.51.100.9:{40000 + i}: "
                f"read: connection reset by peer")
        for i in range(12):   # реальные сканер-зонды REALITY
            lines.append(
                f"{ts} [Info] transport/internet/tcp: REALITY: processed "
                f"invalid connection from 203.0.113.66:{41000 + i}: "
                f"failed to read client hello")
        self._errlog.write_text("\n".join(lines) + "\n")
        banned = self._run()
        self.assertEqual(banned, ["203.0.113.66"],
                         f"proxyman/outbound-шум посчитан атакой: {banned}")
        cfg = json.loads(self._state.read_text())
        self.assertNotIn("203.0.113.77", cfg["banned"])
        self.assertIn("203.0.113.66", cfg["banned"])

    def test_arrow_line_takes_remote_not_local(self):
        """Строка со стрелкой без proxyman-маркера: атакующий — адрес
        ПОСЛЕ стрелки; первый IPv4 до стрелки (локальный сокет) — нет."""
        from datetime import datetime
        ts = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
        lines = [f"{ts} [Warning] transport/internet/tcp: "
                 f"read tcp 203.0.113.77:443->203.0.113.66:41441: "
                 f"tls: handshake failure: connection reset by peer"] * 12
        self._errlog.write_text("\n".join(lines) + "\n")
        banned = self._run()
        self.assertEqual(banned, ["203.0.113.66"],
                         "локальный адрес до стрелки ошибочно атакующий")
