#!/usr/bin/env python3
"""
tests/test_ai_probe.py
───────────────────────────────────────────────────────────────────────────────
Unit-тесты анонимных AI/Google-проб (chimera/modules/ai_probe.py).

ИЗОЛЯЦИЯ И СЕТЬ
    CHIMERA_TEST_ISOLATE=1 (ставит tests/__init__.py под раннером; сабпроцесс
    — через tests/_ci_site/sitecustomize.py). Реальной сети НЕТ: curl
    подменяется фейковым бинарником — исполняемым sh-скриптом в tmpdir,
    который по запрошенному URL определяет шаг пробы (page/model/search/yt),
    разыгрывает сценарий из файлов-фикстур рядом с собой (<шаг>_body/_head/
    _code, rc_<шаг> для «curl упал») и пишет все свои аргументы в calls.log.
    PATH подменяется patch.dict(os.environ). Отдельный фейковый
    curl_chrome133 живёт в tmp-каталоге impersonate.

Покрывает:
  1. probe_gemini — все 6 вердиктов: SERVING (место), REFUSED (1060),
     CAPTCHA (302+/sorry — только impersonate, plain не имеет права),
     DENIED (слепая зона + страна из deny_regions), INCONCLUSIVE (нет
     сессия-полей / wrb.fr без места / нет ответа / слепая зона с чужой
     страной / без страны / при выключенной проверке страны / curl-ошибки
     на каждом шаге), ERROR (impersonate без бинарника — ДО запросов).
  2. /sorry в теле ответа — слепая зона в обоих режимах (semantics
     источника: капча для хендшейка plain curl ничего не решает).
  3. curl-проводка — куки-jar (-b/-c одним путём), --interface (задан /
     не задан при direct), impersonate-бинарнику НЕ передаются -A и
     Accept-Language, страница+сообщение одним бинарником, POST-URL
     (bl/f.sid/hl/_reqid/rt=c) и payload f.req.
  4. probe_google_region — GL одно (в т.ч. повторённое и экранированное
     \\"GL\\":\\"XX\\"), два разных (ambiguous), отсутствие, сетевая ошибка.
  5. ai_probe_cfg — мерж валидных значений из state.json, игнор
     невалидных типов (str вместо int, 0, bool, пустой URL, str вместо
     списка) и неизвестных ключей.
  6. classify_gemini_verdict_for_diag — все ветки маппинга.
  7. TUI — рендер/выход, пробы из подменю, правка настройки с сохранением
     в state.json (flock-паттерн), impersonate вкл/выкл + каталог
     (несуществующий каталог отвергается), deny_regions +/-.
  8. CLI — коды выхода 0/1/3/2/5, --json, человекочитаемая строка,
     --iface, запуск сабпроцессом с фейковым curl.
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import ai_probe as ap


# ── Фейковый curl: сценарии по URL, лог вызовов ───────────────────────────
# Каждый вызов пишется в calls.log: строка BIN:$0, затем по строке на
# аргумент, затем маркер ===CALL=== (аргументы с пробелами остаются одной
# строкой — "$@" квотируется). Шаг определяется по URL; файлы-сценарии
# (page_/model_/search_/yt_ body|head|code, rc_<шаг>) лежат рядом со
# скриптом — у impersonate-бинарника свои.
FAKE_CURL_SH = """#!/bin/sh
d="$(dirname "$0")"
printf '%s\\n' "BIN:$0" "$@" >> "$d/calls.log"
printf '%s\\n' '===CALL===' >> "$d/calls.log"
out=""; hdr=""; url=""; prev=""
for a in "$@"; do
  case "$prev" in
    -o) out="$a" ;;
    -D) hdr="$a" ;;
  esac
  case "$a" in
    https://*|http://*) url="$a" ;;
  esac
  prev="$a"
done
case "$url" in
  *gemini.google.com/app*) step="page" ;;
  *StreamGenerate*) step="model" ;;
  *google.com/*) step="search" ;;
  *youtube.com*) step="yt" ;;
  *) step="other" ;;
esac
[ -f "$d/rc_$step" ] && exit "$(cat "$d/rc_$step")"
code="200"
[ -f "$d/${step}_code" ] && code="$(cat "$d/${step}_code")"
if [ -n "$hdr" ]; then
  [ -f "$d/${step}_head" ] && cat "$d/${step}_head" > "$hdr" || : > "$hdr"
fi
if [ -n "$out" ]; then
  [ -f "$d/${step}_body" ] && cat "$d/${step}_body" > "$out" || : > "$out"
  printf '%s' "$code"
else
  [ -f "$d/${step}_body" ] && cat "$d/${step}_body"
  printf '%s' "$code"
fi
exit 0
"""

# ── Фикстуры тел/заголовков (семантика grep-паттернов источника) ──────────
PAGE_OK = ('<!DOCTYPE html><html><script>WIZ_global_data = '
           '{"cfb2h":"boq_assistant-bard-web-server_20260101.00_p00",'
           '"FdrFJe":"77412283","oPEP7c":"1"}</script></html>')

# Ответ с местом: кадр wrb.fr, внутри экранированного JSON — место и
# маркер SWML_DESCRIPTION (регекс \\"...\\",\\"SWML_DESCRIPTION источника).
MODEL_SERVING = (')]}\'\n\n[["wrb.fr",null,"[\\"2cd01931\\",\\"Moscow, Russia\\",'
                 '\\"SWML_DESCRIPTION\\":\\"geo\\"]"],["wrb.fr",null,null,"generic"]]')

# 1060 открывает массив ошибки: 'BardErrorInfo",[1060' (внешний JSON).
MODEL_REFUSED = ')]}\'\n\n[["er","BardErrorInfo",[1060,null,"not supported"]]]'

# Кадр ответа есть, места нет.
MODEL_WRB = ')]}\'\n\n[["wrb.fr",null,"[\\"Привет! Чем помочь?\\"]"]]'

# Ответ — страница капчи вместо ответа модели.
MODEL_SORRY = ')]}\'\n\n[["er",null,"https://www.google.com/sorry/index?continue=x"]]'

SORRY_HEAD = ("HTTP/2 302\r\n"
              "location: https://www.google.com/sorry/index?"
              "continue=https://gemini.google.com/app\r\n"
              "content-type: text/html; charset=UTF-8\r\n")

SEARCH_RU = '<html itemscope lang="en-RU">'
SEARCH_IR = '<html lang="en-IR">'
SEARCH_NO_COUNTRY = '<html lang="en">'

YT_DE = '{"GL":"DE","hl":"ru"},{"GL":"DE","gcr":"de"}'
YT_MIXED = '{"GL":"US","hl":"en"},\\"GL\\":\\"DE\\"'
YT_NO_GL = '<html><body>no region here</body></html>'


def _fake_core(state_file: Path):
    """Минимальный поддельный chimera._core: STATE_FILE в tmp + тихий лог
    (ленивый _core_module() находит его в sys.modules)."""
    import types
    mod = types.ModuleType("chimera._core")
    mod.STATE_FILE = state_file
    mod.log_to_file = lambda level, msg: None
    return mod


class _FakeCurlCase(unittest.TestCase):
    """База: tmpdir + фейковый curl на PATH + быстрые таймауты в cfg."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpd = Path(self.tmp.name)
        self.bindir = self.tmpd / "bin"
        self.bindir.mkdir()
        self._install_fake(self.bindir / "curl")
        self.cfg = dict(ap.DEFAULT_CFG)
        self.cfg.update({
            "page_timeout": 3, "model_timeout": 3, "search_timeout": 3,
            "deny_regions": ["RU"],
        })
        self._patches = []
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for p in self._patches:
            p.stop()
        self.tmp.cleanup()

    def _install_fake(self, binpath: Path) -> None:
        binpath.write_text(FAKE_CURL_SH)
        binpath.chmod(0o755)

    def _set(self, step: str, body: str = None, code: str = None,
             head: str = None, rc: int = None, bindir: Path = None) -> None:
        d = bindir or self.bindir
        if body is not None:
            (d / f"{step}_body").write_text(body)
        if code is not None:
            (d / f"{step}_code").write_text(code)
        if head is not None:
            (d / f"{step}_head").write_text(head)
        if rc is not None:
            (d / f"rc_{step}").write_text(str(rc))

    def _path(self):
        """PATH с фейковым curl первым (subprocess наследует os.environ)."""
        return patch.dict(os.environ,
                          {"PATH": f"{self.bindir}:{os.environ.get('PATH', '')}"})

    def _calls(self, bindir: Path = None) -> list:
        """Вызовы фейкового curl: [[BIN:..., arg1, ...], ...]."""
        log = (bindir or self.bindir) / "calls.log"
        if not log.exists():
            return []
        calls, cur = [], []
        for line in log.read_text().splitlines():
            if line == "===CALL===":
                if cur:
                    calls.append(cur)
                cur = []
            else:
                cur.append(line)
        if cur:
            calls.append(cur)
        return calls

    def _flat(self, bindir: Path = None) -> list:
        return [a for call in self._calls(bindir) for a in call]

    def _impersonate(self, name: str = "curl_chrome133") -> Path:
        """Каталог impersonate с фейковым бинарником; сценарии — _set(..., bindir=imp)."""
        d = self.tmpd / "imp"
        d.mkdir(exist_ok=True)
        self._install_fake(d / name)
        self.cfg["impersonate_enabled"] = True
        self.cfg["impersonate_dir"] = str(d)
        return d


# ═════════════════════════════════════════════════════════════════════════
# 1. Вердикты probe_gemini
# ═════════════════════════════════════════════════════════════════════════
class TestGeminiVerdicts(_FakeCurlCase):
    def _page_ok(self):
        self._set("page", body=PAGE_OK)

    def test_serving_with_place(self):
        self._page_ok()
        self._set("model", body=MODEL_SERVING)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "SERVING")
        self.assertEqual(res["place"], "Moscow, Russia")
        self.assertIn("Moscow, Russia", res["reason"])
        self.assertEqual(res["via"], "plain")
        self.assertEqual(res["iface"], "")
        self.assertGreaterEqual(res["elapsed"], 0.0)

    def test_serving_iface_and_direct_fields(self):
        self._page_ok()
        self._set("model", body=MODEL_SERVING)
        with self._path():
            r1 = ap.probe_gemini(iface="wg-warp", cfg=self.cfg)
            r2 = ap.probe_gemini(iface="wg-warp", direct=True, cfg=self.cfg)
        self.assertEqual(r1["verdict"], "SERVING")
        self.assertEqual(r1["iface"], "wg-warp")
        self.assertEqual(r2["iface"], "direct")  # direct перекрывает iface

    def test_refused_error_1060(self):
        self._page_ok()
        self._set("model", body=MODEL_REFUSED)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "REFUSED")
        self.assertIn("1060", res["reason"])
        self.assertIn("1060", res["detail"])
        self.assertIsNone(res["place"])

    def test_inconclusive_page_without_session_fields(self):
        self._set("page", body="<html>please sign in</html>", code="200")
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIn("без сессия-полей", res["reason"])
        self.assertIn("200", res["reason"])
        # модель не спрашивалась: ровно один запрос
        self.assertEqual(len(self._calls()), 1)

    def test_inconclusive_wrb_fr_without_place(self):
        self._page_ok()
        self._set("model", body=MODEL_WRB)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIn("без места", res["reason"])

    def test_inconclusive_no_reply(self):
        self._page_ok()
        # модель ответала 200 с пустым телом (файлов-сценариев нет)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIn("нет ответа", res["reason"])

    def test_inconclusive_page_curl_error(self):
        self._set("page", rc=28)  # timeout curl
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIn("rc=28", res["reason"])
        self.assertIn("страница", res["reason"])

    def test_inconclusive_model_curl_error(self):
        self._page_ok()
        self._set("model", rc=6)  # couldn't resolve host
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIn("rc=6", res["reason"])
        self.assertIn("модели", res["reason"])

    def test_never_raises_missing_binary(self):
        self.cfg["curl_bin"] = "/nonexistent/curl-xyz"
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)      # FileNotFoundError внутрь
            res2 = ap.probe_google_region(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIsNone(res2["region"])


# ═════════════════════════════════════════════════════════════════════════
# 2. CAPTCHA и слепая зона /sorry
# ═════════════════════════════════════════════════════════════════════════
class TestCaptchaAndBlindSpot(_FakeCurlCase):
    def test_captcha_impersonate_page_redirect(self):
        imp = self._impersonate()
        self._set("page", code="302", head=SORRY_HEAD, bindir=imp)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "CAPTCHA")
        self.assertEqual(res["via"], "impersonate")
        self.assertIn("/sorry", res["detail"])
        # Gemini не спрашивалась: ровно ОДИН запрос (страница)
        self.assertEqual(len(self._calls(imp)), 1)
        self.assertEqual(self._calls(), [])  # plain curl не тронут

    def test_captcha_not_allowed_for_plain_curl(self):
        # 302 → /sorry для plain-хендшейка — НЕ капча (решает только
        # браузерный хендшейк): доходим до «нет сессия-полей».
        self._set("page", code="302", head=SORRY_HEAD)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIn("без сессия-полей", res["reason"])

    def test_blind_spot_message_302_denied(self):
        imp = self._impersonate()
        self._set("page", body=PAGE_OK, bindir=imp)
        self._set("model", code="302", head=SORRY_HEAD, bindir=imp)
        self._set("search", body=SEARCH_RU, bindir=imp)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "DENIED")
        self.assertIn("RU", res["reason"])
        self.assertIn("Google Search", res["reason"])

    def test_blind_spot_foreign_country_inconclusive(self):
        imp = self._impersonate()
        self._set("page", body=PAGE_OK, bindir=imp)
        self._set("model", code="302", head=SORRY_HEAD, bindir=imp)
        self._set("search", body=SEARCH_IR, bindir=imp)  # IR ∉ deny_regions
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIn("IR", res["reason"])

    def test_blind_spot_no_country_inconclusive(self):
        imp = self._impersonate()
        self._set("page", body=PAGE_OK, bindir=imp)
        self._set("model", code="302", head=SORRY_HEAD, bindir=imp)
        self._set("search", body=SEARCH_NO_COUNTRY, bindir=imp)  # голый "en"
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIn("нет страны", res["reason"])

    def test_blind_spot_country_check_disabled(self):
        imp = self._impersonate()
        self.cfg["search_country_check"] = False
        self._set("page", body=PAGE_OK, bindir=imp)
        self._set("model", code="302", head=SORRY_HEAD, bindir=imp)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIn("выключена", res["reason"])
        # Search не запрашивался вовсе (последний аргумент вызова — URL);
        # hl=en есть и в URL StreamGenerate, поэтому сверяем точный URL Search
        urls = [c[-1] for c in self._calls(imp)]
        self.assertNotIn(self.cfg["search_url"], urls)

    def test_sorry_in_body_denied_plain_mode(self):
        # /sorry в ТЕЛЕ ответа — слепая зона и для plain curl тоже
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SORRY)
        self._set("search", body=SEARCH_RU)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "DENIED")

    def test_sorry_in_body_search_error_inconclusive(self):
        # Search упал в слепой зоне — страна неизвестна, ничего не решено
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SORRY)
        self._set("search", rc=5)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "INCONCLUSIVE")
        self.assertIn("Google Search не ответил", res["reason"])


# ═════════════════════════════════════════════════════════════════════════
# 3. Impersonate: выбор бинарника и заголовки
# ═════════════════════════════════════════════════════════════════════════
class TestImpersonate(_FakeCurlCase):
    def test_error_enabled_but_no_binary(self):
        d = self.tmpd / "empty_imp"
        d.mkdir()
        self.cfg["impersonate_enabled"] = True
        self.cfg["impersonate_dir"] = str(d)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "ERROR")
        self.assertIn("curl_chromeNN", res["reason"])
        self.assertEqual(self._calls(), [])  # ни одного запроса вообще

    def test_error_enabled_dir_missing(self):
        self.cfg["impersonate_enabled"] = True
        self.cfg["impersonate_dir"] = "/nonexistent/imp-dir"
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "ERROR")

    def test_error_enabled_dir_empty(self):
        self.cfg["impersonate_enabled"] = True
        self.cfg["impersonate_dir"] = ""
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "ERROR")
        self.assertEqual(res["via"], "")  # ничего никуда не шло

    def test_picks_largest_chrome_version(self):
        d = self.tmpd / "imp"
        d.mkdir()
        for n in ("curl_chrome99", "curl_chrome116", "curl_chrome133"):
            self._install_fake(d / n)
        self.cfg["impersonate_enabled"] = True
        self.cfg["impersonate_dir"] = str(d)
        self._set("page", body=PAGE_OK, bindir=d)
        self._set("model", body=MODEL_SERVING, bindir=d)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "SERVING")
        self.assertEqual(res["via"], "impersonate")
        calls = self._calls(d)
        self.assertEqual(len(calls), 2)  # страница + сообщение
        self.assertTrue(all(c[0].endswith("curl_chrome133") for c in calls),
                        msg=[c[0] for c in calls])

    def test_non_executable_binary_skipped(self):
        d = self.tmpd / "imp"
        d.mkdir()
        broken = d / "curl_chrome200"
        broken.write_text(FAKE_CURL_SH)
        broken.chmod(0o644)  # не исполняемый
        # один не-исполняемый → ERROR
        self.cfg["impersonate_enabled"] = True
        self.cfg["impersonate_dir"] = str(d)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "ERROR")
        # рядом валидный → берётся валидный
        self._install_fake(d / "curl_chrome133")
        self._set("page", body=PAGE_OK, bindir=d)
        self._set("model", body=MODEL_SERVING, bindir=d)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        self.assertEqual(res["verdict"], "SERVING")
        self.assertTrue(all(c[0].endswith("curl_chrome133")
                            for c in self._calls(d)))

    def test_impersonate_binary_gets_no_own_headers(self):
        imp = self._impersonate()
        self._set("page", body=PAGE_OK, bindir=imp)
        self._set("model", body=MODEL_SERVING, bindir=imp)
        with self._path():
            ap.probe_gemini(cfg=self.cfg)
        page_call, model_call = self._calls(imp)
        # Браузерная сборка шлёт СВОИ когерентные заголовки
        self.assertNotIn("-A", page_call)
        self.assertFalse(any(a.startswith("Accept-Language")
                             for a in page_call))
        # но куки-jar — на месте
        self.assertIn("-b", page_call)
        self.assertIn("-c", page_call)
        # POST-заголовки модели передаются и impersonate-бинарнику
        for header in ("Content-Type: application/x-www-form-urlencoded;"
                       "charset=utf-8",
                       "Origin: https://gemini.google.com",
                       "Referer: https://gemini.google.com/",
                       "X-Same-Domain: 1"):
            self.assertIn(header, model_call)

    def test_plain_curl_gets_own_headers(self):
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        with self._path():
            ap.probe_gemini(cfg=self.cfg)
        page_call = self._calls()[0]
        self.assertIn("-A", page_call)
        self.assertIn(self.cfg["user_agent"], page_call)
        self.assertIn(f"Accept-Language: {self.cfg['accept_language']}",
                      page_call)

    def test_page_and_model_same_binary(self):
        imp = self._impersonate()
        self._set("page", body=PAGE_OK, bindir=imp)
        self._set("model", body=MODEL_SERVING, bindir=imp)
        with self._path():
            ap.probe_gemini(cfg=self.cfg)
        # оба шага — одним impersonate-бинарником (PR #6 источника)
        imp_urls = [c[-1] for c in self._calls(imp)]
        self.assertTrue(any("gemini.google.com/app" in u for u in imp_urls))
        self.assertTrue(any("StreamGenerate" in u for u in imp_urls))
        self.assertEqual(self._calls(), [])  # plain curl не участвовал


# ═════════════════════════════════════════════════════════════════════════
# 4. curl-проводка: jar, --interface, POST
# ═════════════════════════════════════════════════════════════════════════
class TestCurlPlumbing(_FakeCurlCase):
    def test_cookie_jar_passed(self):
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        with self._path():
            ap.probe_gemini(cfg=self.cfg)
        flat = self._flat()
        self.assertIn("-b", flat)
        self.assertIn("-c", flat)
        calls = self._calls()
        jar_page = calls[0][calls[0].index("-b") + 1]
        jar_model = calls[1][calls[1].index("-c") + 1]
        self.assertTrue(jar_page.endswith("jar"))
        self.assertEqual(jar_page, jar_model)  # одна сессия на оба шага

    def test_interface_passed_when_iface_set(self):
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        with self._path():
            ap.probe_gemini(iface="wg-warp", cfg=self.cfg)
            ap.probe_google_region(iface="wg-warp", cfg=self.cfg)
        flat = self._flat()
        self.assertIn("--interface", flat)
        self.assertIn("wg-warp", flat)

    def test_interface_absent_when_direct(self):
        self._set("page", body=PAGE_OK)
        self._set("yt", body=YT_DE)
        with self._path():
            ap.probe_gemini(iface="wg-warp", direct=True, cfg=self.cfg)
            ap.probe_google_region(iface="wg-warp", direct=True, cfg=self.cfg)
        flat = self._flat()
        self.assertNotIn("--interface", flat)

    def test_interface_absent_when_no_iface(self):
        self._set("yt", body=YT_DE)
        with self._path():
            ap.probe_google_region(cfg=self.cfg)
        self.assertNotIn("--interface", self._flat())

    def test_post_url_and_payload(self):
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        with self._path():
            ap.probe_gemini(cfg=self.cfg)
        model_call = self._calls()[1]
        url = model_call[-1]
        self.assertTrue(url.startswith(ap.DEFAULT_CFG["stream_url_base"]))
        self.assertIn("bl=boq_assistant-bard-web-server_20260101.00_p00", url)
        self.assertIn("f.sid=77412283", url)
        self.assertIn("hl=en", url)
        self.assertIn("_reqid=", url)
        self.assertTrue(url.endswith("rt=c"))
        i = model_call.index("--data-urlencode")
        self.assertEqual(model_call[i + 1],
                         'f.req=[null,"[[\\"hi\\"],null,null]"]')


# ═════════════════════════════════════════════════════════════════════════
# 5. probe_google_region (GL)
# ═════════════════════════════════════════════════════════════════════════
class TestRegion(_FakeCurlCase):
    def test_region_single_gl_repeated(self):
        self._set("yt", body=YT_DE)  # одно значение, два вхождения
        with self._path():
            res = ap.probe_google_region(cfg=self.cfg)
        self.assertEqual(res["region"], "DE")
        self.assertFalse(res["ambiguous"])

    def test_region_escaped_gl(self):
        # GL внутри экранированного JSON: \"GL\":\"DE\"
        self._set("yt", body='payload: {\\"GL\\":\\"DE\\"}')
        with self._path():
            res = ap.probe_google_region(cfg=self.cfg)
        self.assertEqual(res["region"], "DE")

    def test_region_ambiguous(self):
        self._set("yt", body=YT_MIXED)  # US и DE одновременно
        with self._path():
            res = ap.probe_google_region(cfg=self.cfg)
        self.assertIsNone(res["region"])
        self.assertTrue(res["ambiguous"])
        self.assertIn("US", res["detail"])
        self.assertIn("DE", res["detail"])

    def test_region_missing_gl(self):
        self._set("yt", body=YT_NO_GL)
        with self._path():
            res = ap.probe_google_region(cfg=self.cfg)
        self.assertIsNone(res["region"])
        self.assertFalse(res["ambiguous"])
        self.assertIn("GL отсутствует", res["detail"])

    def test_region_network_error(self):
        self._set("yt", rc=7)
        with self._path():
            res = ap.probe_google_region(cfg=self.cfg)
        self.assertIsNone(res["region"])
        self.assertIn("rc=7", res["detail"])

    def test_region_never_raises(self):
        self.cfg["curl_bin"] = "/nonexistent/curl-xyz"
        with self._path():
            res = ap.probe_google_region(cfg=self.cfg)
        self.assertIsNone(res["region"])
        self.assertFalse(res["ambiguous"])

    def test_region_iface_and_ua(self):
        self._set("yt", body=YT_DE)
        with self._path():
            ap.probe_google_region(iface="wg-warp", cfg=self.cfg)
        flat = self._flat()
        self.assertIn("-A", flat)
        self.assertIn("--interface", flat)
        yt_call = self._calls()[0]
        self.assertEqual(yt_call[-1], self.cfg["youtube_url"])


# ═════════════════════════════════════════════════════════════════════════
# 6. ai_probe_cfg: мерж state.json + валидация
# ═════════════════════════════════════════════════════════════════════════
class TestCfg(unittest.TestCase):
    def test_merge_valid_overrides(self):
        saved = {"ai_probe": {
            "model_timeout": 240,
            "deny_regions": ["IR", "RU"],
            "impersonate_enabled": True,
            "impersonate_dir": "/opt/imp",
            "app_url": "https://gemini.google.com/app-alt",
        }}
        with patch.object(ap, "_state_read", return_value=saved):
            cfg = ap.ai_probe_cfg()
        self.assertEqual(cfg["model_timeout"], 240)
        self.assertEqual(cfg["deny_regions"], ["IR", "RU"])
        self.assertTrue(cfg["impersonate_enabled"])
        self.assertEqual(cfg["impersonate_dir"], "/opt/imp")
        self.assertEqual(cfg["app_url"], "https://gemini.google.com/app-alt")
        # не указанные — дефолты
        self.assertEqual(cfg["page_timeout"], ap.DEFAULT_CFG["page_timeout"])
        self.assertEqual(cfg["curl_bin"], ap.DEFAULT_CFG["curl_bin"])

    def test_invalid_types_ignored(self):
        saved = {"ai_probe": {
            "page_timeout": "30",        # str вместо int
            "model_timeout": 0,          # int, но не > 0
            "search_timeout": True,      # bool — не int (True != 1 секунда)
            "app_url": "",               # пустой URL
            "user_agent": None,          # None вместо str
            "deny_regions": "RU",        # str вместо списка
            "impersonate_enabled": "yes",  # str вместо bool
        }}
        with patch.object(ap, "_state_read", return_value=saved), \
             patch.object(ap, "_log") as m_log:
            cfg = ap.ai_probe_cfg()
        self.assertEqual(cfg, dict(ap.DEFAULT_CFG))  # всё отфильтровано
        self.assertEqual(m_log.call_count, 7)        # каждое — с WARN

    def test_unknown_and_non_dict_ignored(self):
        with patch.object(ap, "_state_read",
                          return_value={"ai_probe": {"hacker_key": 1}}), \
             patch.object(ap, "_log") as m_log:
            cfg = ap.ai_probe_cfg()
        self.assertEqual(cfg, dict(ap.DEFAULT_CFG))
        m_log.assert_not_called()  # чужой ключ — молча, без WARN
        with patch.object(ap, "_state_read",
                          return_value={"ai_probe": "junk-string"}):
            self.assertEqual(ap.ai_probe_cfg(), dict(ap.DEFAULT_CFG))


# ═════════════════════════════════════════════════════════════════════════
# 7. classify_gemini_verdict_for_diag
# ═════════════════════════════════════════════════════════════════════════
class TestClassify(unittest.TestCase):
    def test_all_branches(self):
        f = ap.classify_gemini_verdict_for_diag
        self.assertEqual(f({"verdict": "SERVING"}), "ok")
        for v in ("REFUSED", "CAPTCHA", "DENIED"):
            self.assertEqual(f({"verdict": v}), "service_blocked")
        for v in ("INCONCLUSIVE", "ERROR", "SOMETHING", ""):
            self.assertIsNone(f({"verdict": v}))
        self.assertIsNone(f({}))
        self.assertIsNone(f(None))


# ═════════════════════════════════════════════════════════════════════════
# 8. TUI
# ═════════════════════════════════════════════════════════════════════════
class _TuiCase(_FakeCurlCase):
    """TUI: фейковое ядро (state.json в tmp), заглушка clear/sleep."""

    def setUp(self):
        super().setUp()
        self.state = self.tmpd / "state.json"
        fake = _fake_core(self.state)
        for p in (patch.dict(sys.modules, {"chimera._core": fake}),
                  patch("os.system", return_value=0),
                  patch.object(ap.time, "sleep")):
            p.start()
            self._patches.append(p)

    def _run_menu(self, inputs):
        out = io.StringIO()
        with redirect_stdout(out), \
             patch("builtins.input", side_effect=inputs), \
             self._path():
            ap.do_manage_ai_probe()
        return out.getvalue()


class TestTui(_TuiCase):
    def test_render_and_exit(self):
        text = self._run_menu(["0"])
        self.assertIn("AI-ПРОБЫ", text)
        self.assertIn("Назад", text)
        self.assertIn("deny_regions", text)

    def test_gemini_probe_direct_from_menu(self):
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        text = self._run_menu(["1", "2", "", "0", "0"])
        self.assertIn("SERVING", text)
        self.assertIn("Moscow, Russia", text)
        self.assertIn("Идёт проба", text)

    def test_gemini_probe_refused_rendered_red(self):
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_REFUSED)
        text = self._run_menu(["1", "2", "", "0", "0"])
        self.assertIn("REFUSED", text)
        self.assertIn("1060", text)

    def test_region_probe_from_menu(self):
        self._set("yt", body=YT_DE)
        text = self._run_menu(["2", "1", "", "0", "0"])
        self.assertIn("DE", text)

    def test_settings_edit_timeout_saved(self):
        text = self._run_menu(["3", "3", "60", "", "0", "0"])
        self.assertIn("Сохранено", text)
        data = json.loads(self.state.read_text())
        self.assertEqual(data["ai_probe"]["page_timeout"], 60)
        # чужие ключи state.json не затёрлись — их просто нет, но и
        # целый файл не перезаписан «с нуля»: ключ ai_probe внутри
        self.assertIn("ai_probe", data)

    def test_settings_invalid_value_not_saved(self):
        text = self._run_menu(["3", "3", "abc", "", "0", "0"])
        self.assertIn("Неверное значение", text)
        self.assertFalse(self.state.exists())  # записи не было вообще

    def test_settings_empty_url_rejected(self):
        text = self._run_menu(["3", "6", "", "", "0", "0"])  # 6 = app_url
        self.assertIn("Неверное значение", text)
        self.assertFalse(self.state.exists())

    def test_settings_country_check_toggle(self):
        text = self._run_menu(["3", "c", "0", "0"])
        self.assertIn("выключена", text)
        data = json.loads(self.state.read_text())
        self.assertFalse(data["ai_probe"]["search_country_check"])

    def test_impersonate_toggle_saved(self):
        text = self._run_menu(["4", "1", "0", "0"])
        self.assertIn("включён", text)
        data = json.loads(self.state.read_text())
        self.assertTrue(data["ai_probe"]["impersonate_enabled"])

    def test_impersonate_toggle_warns_without_binary(self):
        text = self._run_menu(["4", "1", "0", "0"])
        self.assertIn("ERROR", text)  # бинарника нет — честное предупреждение

    def test_impersonate_dir_saved(self):
        d = self.tmpd / "myimp"
        d.mkdir()
        text = self._run_menu(["4", "2", str(d), "", "0", "0"])
        self.assertIn("сохранён", text)
        data = json.loads(self.state.read_text())
        self.assertEqual(data["ai_probe"]["impersonate_dir"], str(d))

    def test_impersonate_dir_nonexistent_rejected(self):
        text = self._run_menu(["4", "2", "/nonexistent/xyz", "", "0", "0"])
        self.assertIn("не существующий каталог", text)
        self.assertFalse(self.state.exists())

    def test_deny_regions_add_and_remove(self):
        text = self._run_menu(["5", "1", "ir", "", "0", "0"])  # lower → IR
        self.assertIn("Добавлен IR", text)
        data = json.loads(self.state.read_text())
        self.assertEqual(data["ai_probe"]["deny_regions"], ["RU", "IR"])
        text = self._run_menu(["5", "2", "RU", "", "0", "0"])
        data = json.loads(self.state.read_text())
        self.assertEqual(data["ai_probe"]["deny_regions"], ["IR"])

    def test_deny_regions_invalid_rejected(self):
        text = self._run_menu(["5", "1", "russia", "", "0", "0"])
        self.assertIn("две заглавные", text)
        self.assertFalse(self.state.exists())


# ═════════════════════════════════════════════════════════════════════════
# 9. CLI
# ═════════════════════════════════════════════════════════════════════════
class TestCli(_TuiCase):
    """CLI: _cli_main in-process (фейковое ядро даёт state для impersonate)
    + один сабпроцесс-дымовой тест."""

    def _cli(self, args):
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), self._path():
            rc = ap._cli_main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_gemini_exit_codes(self):
        # SERVING → 0
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        rc, out, _ = self._cli(["--gemini", "--direct"])
        self.assertEqual(rc, 0)
        self.assertIn("SERVING:", out)
        # REFUSED → 1
        self._set("model", body=MODEL_REFUSED)
        rc, _, _ = self._cli(["--gemini", "--direct"])
        self.assertEqual(rc, 1)
        # CAPTCHA → 3 (impersonate из state.json)
        imp = self.tmpd / "cli_imp"
        imp.mkdir()
        self._install_fake(imp / "curl_chrome133")
        self._set("page", code="302", head=SORRY_HEAD, bindir=imp)
        self.state.write_text(json.dumps(
            {"ai_probe": {"impersonate_enabled": True,
                          "impersonate_dir": str(imp)}}))
        rc, _, _ = self._cli(["--gemini"])
        self.assertEqual(rc, 3)
        # INCONCLUSIVE → 2 (302/head от капчи перетираем — imp-режим
        # продолжает ходить через curl_chrome133)
        self._set("page", body="no fields", code="200", head="",
                  bindir=imp)
        rc, _, _ = self._cli(["--gemini"])
        self.assertEqual(rc, 2)
        # ERROR → 5 (каталог без бинарника)
        empty = self.tmpd / "cli_empty"
        empty.mkdir()
        self.state.write_text(json.dumps(
            {"ai_probe": {"impersonate_enabled": True,
                          "impersonate_dir": str(empty)}}))
        rc, _, _ = self._cli(["--gemini"])
        self.assertEqual(rc, 5)

    def test_gemini_json_output(self):
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        rc, out, _ = self._cli(["--gemini", "--direct", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(data["verdict"], "SERVING")
        self.assertEqual(data["place"], "Moscow, Russia")
        self.assertEqual(data["iface"], "direct")

    def test_gemini_iface_option_passed(self):
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        rc, _, _ = self._cli(["--gemini", "--iface", "wg-warp"])
        self.assertEqual(rc, 0)
        self.assertIn("wg-warp", self._flat())

    def test_region_exit_codes(self):
        self._set("yt", body=YT_DE)
        rc, out, _ = self._cli(["--region", "--direct"])
        self.assertEqual(rc, 0)
        self.assertIn("REGION: DE", out)
        self._set("yt", body=YT_NO_GL)
        rc, out, _ = self._cli(["--region", "--direct", "--json"])
        self.assertEqual(rc, 2)
        data = json.loads(out.strip().splitlines()[-1])
        self.assertIsNone(data["region"])

    def test_no_mode_usage_exit_2(self):
        rc, _, err = self._cli([])
        self.assertEqual(rc, 2)
        self.assertIn("Использование", err)
        rc, _, _ = self._cli(["--nonsense"])
        self.assertEqual(rc, 2)

    def test_help_exit_0(self):
        rc, out, _ = self._cli(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("--gemini", out)

    def test_cli_ipv6_flag_passed_to_probe(self):
        """--ipv6 → проба получает cfg={"ip_version": "6"} (пр. 1
        баг-репорта 26.12.2026: проверка аккаунтов по WARP IPv6)."""
        with patch.object(ap, "probe_google_region",
                          return_value={"region": "DE", "detail": "",
                                        "elapsed": 0.1,
                                        "ip_version": "6"}) as m:
            rc = ap._cli_main(["--region", "--ipv6"])
        self.assertEqual(rc, 0)
        m.assert_called_once_with(iface=None, direct=False,
                                  cfg={"ip_version": "6"})

    def test_cli_ipv4_flag_passed_to_probe(self):
        with patch.object(ap, "probe_gemini",
                          return_value={"verdict": "SERVING", "reason": "",
                                        "detail": "", "place": None,
                                        "elapsed": 0.1, "via": "",
                                        "iface": "",
                                        "ip_version": "4"}) as m:
            ap._cli_main(["--gemini", "--ipv4", "--json"])
        m.assert_called_once_with(iface=None, direct=False,
                                  cfg={"ip_version": "4"})

    def test_cli_no_ip_flag_no_cfg(self):
        # без --ipv4/--ipv6 cfg не подменяется (проба берёт state.json)
        with patch.object(ap, "probe_google_region",
                          return_value={"region": "DE", "detail": "",
                                        "elapsed": 0.1}) as m:
            ap._cli_main(["--region"])
        m.assert_called_once_with(iface=None, direct=False, cfg=None)

    def test_subprocess_smoke_serving(self):
        """Сабпроцесс-дым: реальный python, фейковый curl, изоляция через
        sitecustomize — код выхода 0 и JSON с SERVING."""
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        env = dict(os.environ)
        env["PATH"] = f"{self.bindir}:{env.get('PATH', '')}"
        env["CHIMERA_TEST_ISOLATE"] = "1"
        env["PYTHONPATH"] = (f"{_PROJECT_ROOT / 'tests' / '_ci_site'}:"
                             f"{_PROJECT_ROOT}")
        proc = subprocess.run(
            [sys.executable,
             str(_PROJECT_ROOT / "chimera" / "modules" / "ai_probe.py"),
             "--gemini", "--direct", "--json"],
            capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr[-500:])
        self.assertIn("SERVING", proc.stdout)


# ═════════════════════════════════════════════════════════════════════════════
# 10. ip_version — путь пакета пробы (баг-репорт 26.12.2026, пр. 1)
# ═════════════════════════════════════════════════════════════════════════════
class TestIpVersion(_FakeCurlCase):
    """ip_version: «4» — как раньше (curl -4); «6» — WARP IPv6-егресс
    (curl -6): Google AI на v6-пулах Cloudflare чист от RU-клейма IPv4."""

    def test_default_is_ipv4(self):
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        with self._path():
            res = ap.probe_gemini(cfg=self.cfg)
        flat = self._flat()
        self.assertIn("-4", flat)
        self.assertNotIn("-6", flat)
        self.assertEqual(res["ip_version"], "4")

    def test_ipv6_uses_minus_six_and_reports_field(self):
        self._set("page", body=PAGE_OK)
        self._set("model", body=MODEL_SERVING)
        cfg = dict(self.cfg, ip_version="6")
        with self._path():
            res = ap.probe_gemini(cfg=cfg)
        flat = self._flat()
        self.assertIn("-6", flat)
        self.assertNotIn("-4", flat)
        self.assertEqual(res["ip_version"], "6")

    def test_region_probe_ipv6(self):
        self._set("yt", body='"GL":"DE"')
        with self._path():
            res = ap.probe_google_region(cfg={"ip_version": "6"})
        flat = self._flat()
        self.assertIn("-6", flat)
        self.assertEqual(res["region"], "DE")
        self.assertEqual(res["ip_version"], "6")

    def test_partial_cfg_merged_over_state(self):
        """Частичный cfg — ПОВЕРХ state.json, а не голых дефолтов:
        ip_version-переопределение из warp_pool/CLI не должно молча
        отключать пользовательские настройки (impersonate, таймауты;
        баг-репорт 27.12.2026)."""
        saved = {"ai_probe": {"model_timeout": 240,
                              "impersonate_enabled": True}}
        with patch.object(ap, "_state_read", return_value=saved):
            merged = ap._effective_cfg({"ip_version": "6"})
        self.assertEqual(merged["ip_version"], "6")
        self.assertEqual(merged["model_timeout"], 240)
        self.assertTrue(merged["impersonate_enabled"])
        # не указанные ни в state, ни в cfg — дефолты
        self.assertEqual(merged["page_timeout"], ap.DEFAULT_CFG["page_timeout"])
        # явный ключ cfg сильнее state.json
        with patch.object(ap, "_state_read", return_value=saved):
            merged2 = ap._effective_cfg({"ip_version": "6",
                                         "model_timeout": 60})
        self.assertEqual(merged2["model_timeout"], 60)

    def test_cfg_value_ok_table(self):
        self.assertTrue(ap._cfg_value_ok("ip_version", "4"))
        self.assertTrue(ap._cfg_value_ok("ip_version", "6"))
        self.assertFalse(ap._cfg_value_ok("ip_version", "5"))
        self.assertFalse(ap._cfg_value_ok("ip_version", None))
        self.assertFalse(ap._cfg_value_ok("ip_version", 6))    # не int

    def test_invalid_state_value_ignored(self):
        """Мусор из state.json (int 6) не протекает в пробы — дефолт 4."""
        with patch.object(ap, "_state_read", return_value={
                "ai_probe": {"ip_version": 6}}):
            cfg = ap.ai_probe_cfg()
        self.assertEqual(cfg["ip_version"], "4")


if __name__ == "__main__":
    unittest.main(verbosity=2)
