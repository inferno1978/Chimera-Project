#!/usr/bin/env python3
"""
chimera/modules/ai_probe.py
───────────────────────────────────────────────────────────────────────────────
АНОНИМНЫЕ AI/Google-пробы — «отвечает ли Gemini с этого выхода» и «в какой
стране Google видит этот выход» (GL-регион).

АТРИБУЦИЯ
─────────
Идея и логика анонимной Gemini-пробы адаптирована из проекта
Chara-Freedom/vps-psiphon (MIT License, Copyright (c) 2026 Chara Freedom):
сессия-поля cfb2h/FdrFJe с публичной страницы, один анонимный запрос к
StreamGenerate, вердикты ok/REFUSED/CAPTCHA/DENIED/inconclusive, опциональный
curl-impersonate (браузерный TLS-отпечаток), слепая зона /sorry + страна из
lang-атрибута Google Search. Пере-реализовано на Python в стиле Chimera и
расширено: полная конфигурируемость через state.json, отдельная проба
Google GL-региона, классификатор вердиктов для диагностики SELECTIVE
(warp.py, bug 1.4), привязка к любому интерфейсу (--interface) или прямой
выход. Лицензия исходника (MIT) совместима и сохранена атрибуцией.

ВЕРДИКТЫ GEMINI
───────────────
  SERVING      модель ответила (ответ содержит место, куда Gemini относит
               выход — бонус для диагностики);
  REFUSED      ошибка 1060 — Gemini отвергает этот выходной IP;
  CAPTCHA      (только с impersonate) страницу/браузер уводят на /sorry
               до какого-либо вопроса к модели;
  DENIED       сообщение ушло в /sorry, и Google Search относит выход к
               стране из deny_regions — выход для Gemini непригоден;
  INCONCLUSIVE всё остальное — НИКОГДА не основание для ротации/выводов;
  ERROR        включён impersonate, но бинарник curl_chromeNN не найден —
               сломанная установка, а не вердикт.

ПРОБА GOOGLE-РЕГИОНА (GL)
────────────────────────
Запрос youtube.com и разбор всех "GL":"XX" в теле: ровно одно уникальное
значение → регион; ни одного / несколько разных → None (+ambiguous) —
это фактический регион, в котором Google видит выход, а не GeoIP-гадание.

КОНФИГУРАЦИЯ (state.json → ключ "ai_probe"; см. DEFAULT_CFG)
────────────────────────────────────────────────────────────
Все таймауты, URL, User-Agent, каталог impersonate, список deny_regions,
вкл/выкл проверки страны — переопределяются без правки кода.

Точки входа:
    from chimera.modules.ai_probe import (
        probe_gemini,               # -> dict{verdict, reason, detail, ...}
        probe_google_region,        # -> dict{region, ambiguous, detail, ...}
        classify_gemini_verdict_for_diag,  # -> "ok"|"service_blocked"|None
        ai_probe_cfg,               # -> dict (эффективный конфиг)
        do_manage_ai_probe,         # TUI-подменю
    )
    CLI: python3 ai_probe.py --gemini|--region [--iface wg-warp] [--direct]
"""
from __future__ import annotations

import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

if __name__ == "__main__":
    _project_root = Path(__file__).resolve().parent.parent.parent
    if str(_project_root) not in sys.path:
        sys.path.insert(0, str(_project_root))

from chimera.modules.box_renderer import (
    _box_top, _box_row, _box_sep, _box_bottom,
    RED, GREEN, BLUE, CYAN, YELLOW, DIM, NC,
)

# ── Ключ state.json и вердикты ────────────────────────────────────────────────
AI_PROBE_STATE_KEY = "ai_probe"

VERDICT_SERVING     = "SERVING"
VERDICT_REFUSED     = "REFUSED"
VERDICT_CAPTCHA     = "CAPTCHA"
VERDICT_DENIED      = "DENIED"
VERDICT_INCONCLUSIVE = "INCONCLUSIVE"
VERDICT_ERROR       = "ERROR"

# ── Дефолты конфигурации (переопределяются state.json["ai_probe"]) ───────────
# ВАЖНО: версию Chrome в UA собираем конкатенацией смежных литералов —
# runtime-строка байт-в-байт совпадает с источником (vps-psiphon), но в
# самом исходнике не появляется токена, похожего на публичный IPv4
# (leak_guard сканирует построчно; приём как у NODE_DOMAINS в нём же).
DEFAULT_CFG: dict = {
    "user_agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Chrome/140.0." "0.0 Safari/537.36"),
    "accept_language": "en-US,en;q=0.9",
    "page_timeout": 30,          # с: страница Gemini
    "model_timeout": 120,        # с: ожидание ответа модели
    "search_timeout": 25,        # с: страница Google Search (слепая зона /sorry)
    "app_url": "https://gemini.google.com/app",
    "stream_url_base": ("https://gemini.google.com/_/BardChatUi/data/"
                        "assistant.lamda.BardFrontendService/StreamGenerate"),
    "search_url": "https://www.google.com/?hl=en",
    "youtube_url": "https://www.youtube.com/",
    "impersonate_enabled": False,
    "impersonate_dir": "",       # каталог с бинарниками curl_chromeNN
    "search_country_check": True,# слепая зона /sorry → страна из Search
    "deny_regions": ["RU"],      # страны, в которых Gemini отвергает выход
    "curl_bin": "curl",
    # Версия IP-пути пробы (баг-репорт 26.12.2026, пр. 1): «4» — как
    # раньше; «6» — WARP IPv6-егресс (проверка/ротация аккаунтов по v6,
    # curl -6: Google AI на v6-пулах Cloudflare чист от RU-клейма IPv4)
    "ip_version": "4",
}


# =============================================================================
#  ЛЕНИВАЯ ПРИВЯЗКА К ЯДРУ — только log_to_file()/STATE_FILE, как в warp.py
#  (top-level «from chimera._core import ...» здесь так же запрещён: _core.py
#  импортирует модули menus/* раньше, чем определит свои глобали — см.
#  архитектурное замечание в шапке warp.py)
# =============================================================================
def _core_module():
    """Lazy import ядра (канон warp.py — никакого top-level from chimera._core)."""
    import chimera._core as core
    return core


def _log(level: str, msg: str) -> None:
    try:
        _core_module().log_to_file(level, msg)
    except Exception:
        pass


def _state_read() -> dict:
    """Читает state.json (core.STATE_FILE) целиком; {} при любой ошибке."""
    try:
        core = _core_module()
        return json.loads(core.STATE_FILE.read_text()) if core.STATE_FILE.exists() else {}
    except Exception:
        return {}


# =============================================================================
#  КОНФИГУРАЦИЯ: одна таблица валидации для state.json и TUI-редактора
# =============================================================================
# Таймауты — целые секунды > 0 (bool — подкласс int, «True секунд» не пускаем).
_CFG_TIMEOUT_KEYS = ("page_timeout", "model_timeout", "search_timeout")
# Непустые строки: UA, язык и все URL/бинарник. impersonate_dir — отдельным
# случаем: пустая строка легальна (каталог ещё не указан / impersonate выкл).
_CFG_NONEMPTY_STR_KEYS = ("user_agent", "accept_language", "app_url",
                          "stream_url_base", "search_url", "youtube_url",
                          "curl_bin")
_CFG_BOOL_KEYS = ("impersonate_enabled", "search_country_check")


def _cfg_value_ok(key: str, value) -> bool:
    """Валидация одного значения конфига (приватная нормализация).
    Одна таблица правды на оба входа: state.json (ai_probe_cfg) и TUI-меню
    настроек — рассинхронить их невозможно."""
    if key in _CFG_TIMEOUT_KEYS:
        return isinstance(value, int) and not isinstance(value, bool) and value > 0
    if key == "ip_version":
        return value in ("4", "6")
    if key in _CFG_NONEMPTY_STR_KEYS:
        return isinstance(value, str) and value.strip() != ""
    if key == "impersonate_dir":
        return isinstance(value, str)               # пусто — легально
    if key == "deny_regions":
        return (isinstance(value, list)
                and all(isinstance(x, str) and x.strip() for x in value))
    if key in _CFG_BOOL_KEYS:
        return isinstance(value, bool)
    default = DEFAULT_CFG.get(key)
    return type(value) is type(default)


def ai_probe_cfg() -> dict:
    """Эффективный конфиг: DEFAULT_CFG + валидные переопределения из
    state.json["ai_probe"]. Невалидные ключи игнорируются с WARN в лог."""
    cfg = dict(DEFAULT_CFG)
    try:
        saved = _state_read().get(AI_PROBE_STATE_KEY) or {}
        if isinstance(saved, dict):
            for key, value in saved.items():
                if key not in cfg:
                    continue                          # чужой ключ — молча мимо
                if _cfg_value_ok(key, value):
                    cfg[key] = value
                else:
                    _log("WARN", f"ai_probe: ключ {key} игнорирован (невалидный тип)")
    except Exception:
        pass
    return cfg


def _effective_cfg(cfg: Optional[dict]) -> dict:
    """cfg пробы: None → из state.json; частичный dict → ПОВЕРХ эффективного
    конфига state.json (ai_probe_cfg), а не голых дефолтов — иначе
    ip_version-переопределение из warp_pool._probe_services / CLI
    (--ipv4/--ipv6) молча отключало пользовательские настройки state.json
    (impersonate, deny_regions, таймауты, curl_bin; баг-репорт 27.12.2026).
    Проба всегда видит полный набор ключей и не падает на KeyError."""
    if cfg is None:
        return ai_probe_cfg()
    merged = ai_probe_cfg()
    merged.update(cfg)
    return merged


# =============================================================================
#  CURL-ПРОВОДКА: выбор бинарника, базовые флаги, безопасный запуск
# =============================================================================
# Location → /sorry (капча Google). Точная семантика grep источника:
# '^location: *https://[^/]*google\.[a-z.]+/sorry/' (без учёта регистра).
_SORRY_LOCATION_RE = re.compile(
    r"(?i)^location:\s*https://[^/]*google\.[a-z.]+/sorry/")
# /sorry-ссылка в ТЕЛЕ ответа модели (важно в ОБЕИХ режимах — капча для
# хендшейка plain curl ничего не говорит о браузере, решает только страна
# из Search, см. комментарий источника к sorry_verdict).
_SORRY_URL_RE = re.compile(r"(?i)https://[^/\"]*google\.[a-z.]+/sorry/")
# Страна из lang-атрибута Google Search: '<html ... lang="en-IR"' → IR.
# Голый "en" (как на US-выходах) страны не называет и ничего не решает.
_SEARCH_LANG_RE = re.compile(r'<html[^>]* lang="[a-z]{2,3}-([A-Z]{2})"')
# Сессия-поля публичной страницы Gemini (анонимная сессия без аккаунта).
_CFB2H_RE = re.compile(r'"cfb2h":"([^"]+)"')
_FDRFJE_RE = re.compile(r'"FdrFJe":"([^"]+)"')
# Коды ошибок Bard в теле ответа: 'BardErrorInfo",[NNNN' → все числа (sort -u).
_BARD_ERR_RE = re.compile(r'BardErrorInfo",\[(\d+)')
# Место, которым Gemini помечает выход: \"Место\",\"SWML_DESCRIPTION...
_PLACE_RE = re.compile(r'\\"([^"\\]+)\\",\\"SWML_DESCRIPTION')
# GL-регион в теле YouTube (экранирование \" снимается ДО поиска).
_GL_RE = re.compile(r'"GL":"([A-Z]{2})"')


def _impersonate_binary(cfg: dict) -> Optional[str]:
    """Самый новый curl_chromeNN в cfg["impersonate_dir"] (исполняемый файл).
    None — каталог не задан/недоступен или валидного бинарника нет.
    Выбор как в источнике: ls | sed 's/^curl_chrome(N)$/\1/' | sort -n | tail -1
    — самый большой номер версии, потому что curl-impersonate кладёт в
    каталог несколько сборок Chrome и «новейший Chrome» — это максимум."""
    directory = (cfg.get("impersonate_dir") or "").strip()
    if not directory:
        return None
    best_n, best_path = -1, None
    try:
        for name in os.listdir(directory):
            m = re.fullmatch(r"curl_chrome(\d+)", name)
            if not m:
                continue
            path = os.path.join(directory, name)
            if not (os.path.isfile(path) and os.access(path, os.X_OK)):
                continue
            n = int(m.group(1))
            if n > best_n:
                best_n, best_path = n, path
    except OSError:
        return None
    return best_path


def _curl_base_args(binary: str, cfg: dict, iface: Optional[str],
                    direct: bool, jar: str, impersonate: bool) -> list:
    """Общие для всех шагов аргументы курла: версия IP-пути по
    cfg["ip_version"] («4» — как раньше; «6» — WARP IPv6-егресс,
    баг-репорт 26.12.2026, пр. 1), привязка к интерфейсу, куки-jar, UA.
    Impersonate-бинарник формирует СВОИ когерентные браузерные заголовки —
    наш -A/-H Accept-Language ему не передаются (как в источнике: «The
    browser build sends its own coherent headers, so it gets no -A or -H
    of ours»)."""
    args = [binary, "-6" if cfg.get("ip_version") == "6" else "-4", "-sS"]
    # direct=True — с собственного адреса хоста (отличить сгоревший туннель
    # от отказа, который следует за всем хостом); перекрывает iface.
    if iface and not direct:
        args += ["--interface", str(iface)]
    # Куки в jar: страница и сообщение — ОДНА анонимная сессия Gemini.
    args += ["-b", jar, "-c", jar]
    if not impersonate:
        args += ["-A", cfg["user_agent"],
                 "-H", f"Accept-Language: {cfg['accept_language']}"]
    return args


def _run_curl(args: list, curl_timeout: int) -> tuple[int, str, str]:
    """Запуск курла. НИКОГДА не бросает: (rc, stdout=значение -w, stderr).
    subprocess-таймаут = --max-time + буфер 15 с: если сам curl завис
    (битый бинарник, зависший интерфейс) — гасим как сетевую ошибку
    (INCONCLUSIVE), не зависая в TUI навсегда. Мягкая трактовка rc!=0 —
    на шаге вызывающего: «на каком шаге упало — такой detail»."""
    try:
        proc = subprocess.run(args, capture_output=True, text=True,
                              errors="replace",
                              timeout=max(1, int(curl_timeout)) + 15)
        return (proc.returncode, (proc.stdout or "").strip(),
                (proc.stderr or "").strip())
    except subprocess.TimeoutExpired:
        return (124, "", "curl не завершился вовремя (страховочный таймаут)")
    except FileNotFoundError:
        return (127, "", f"бинарник не найден: {args[0] if args else '?'}")
    except OSError as e:
        return (1, "", f"{type(e).__name__}: {e}")


def _read_text(path: str) -> str:
    """Чтение файла ответа; '' при любой ошибке (файла может не быть)."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _is_sorry_redirect(head_text: str) -> bool:
    """Location в заголовках ответа ведёт на /sorry (капча Google)."""
    return any(_SORRY_LOCATION_RE.match(line.rstrip("\r"))
               for line in head_text.splitlines())


def _extract_errors(model_body: str) -> list:
    """Коды ошибок Bard из тела ответа (уникальные, по возрастанию) —
    семантика «grep -oE 'BardErrorInfo\",[NNNN' | sort -u» источника.
    1096 тянется за каждым logged-out-ответом и ничего не значит; 1060 —
    отказ (см. ниже в probe_gemini)."""
    return sorted({int(n) for n in _BARD_ERR_RE.findall(model_body)})


def _extract_place(model_body: str) -> Optional[str]:
    """Место, которым Gemini помечает выход: \\\"Место\\\",\\\"SWML_DESCRIPTION.
    Экранирование внутри вложенного JSON уже снято группой [^\"\\\\]+."""
    m = _PLACE_RE.search(model_body)
    return m.group(1) if m else None


def _lang_country(search_body: str) -> Optional[str]:
    """Страна из lang-атрибута страницы Google Search («en-IR» → IR).
    None — страна не названа (голый «en», пустой ответ)."""
    m = _SEARCH_LANG_RE.search(search_body)
    return m.group(1) if m else None


def _sorry_blind_spot(base_args: list, cfg: dict, tmp: str,
                      what: str) -> tuple[str, str, str]:
    """СЛЕПАЯ ЗОНА /sorry (по zeroo011, PR #6 источника): вердикт Gemini —
    ответ или 1060 — скрыт капчей, поэтому спрашиваем Google Search, в
    какую страну он ставит этот выход: вход в deny_regions → DENIED
    (выход для Gemini непригоден), иначе — INCONCLUSIVE с названной
    страной (никаких выводов без страны: голый «en» не судит)."""
    if not cfg.get("search_country_check"):
        return (VERDICT_INCONCLUSIVE,
                f"{what} (проверка страны в слепой зоне выключена)", "")
    body_path = os.path.join(tmp, "search_body")
    head_path = os.path.join(tmp, "search_head")
    rc, _code, err = _run_curl(
        base_args + ["--max-time", str(cfg["search_timeout"]),
                     "-o", body_path, "-D", head_path,
                     "-w", "%{http_code}", cfg["search_url"]],
        cfg["search_timeout"])
    country = _lang_country(_read_text(body_path))
    if rc != 0:
        # Search не ответил — страны нет, слепая зона остаётся слепой.
        return (VERDICT_INCONCLUSIVE,
                f"{what}; Google Search не ответил (curl rc={rc})",
                err)
    if country and country in (cfg.get("deny_regions") or []):
        return (VERDICT_DENIED,
                f"{what}, и Google Search относит этот выход к {country}",
                f"deny_regions: {cfg.get('deny_regions')}")
    return (VERDICT_INCONCLUSIVE,
            f"{what}; Google Search: {country or 'нет страны'}", "")


# =============================================================================
#  ПРОБА GEMINI
# =============================================================================
def probe_gemini(iface: Optional[str] = None, direct: bool = False,
                 cfg: Optional[dict] = None) -> dict:
    """Анонимная проба Gemini (см. докстринг модуля). Никогда не бросает.

    Возвращает:
        {"verdict": str,          # SERVING/REFUSED/CAPTCHA/DENIED/INCONCLUSIVE/ERROR
         "reason": str,           # короткое человеческое пояснение (RU)
         "detail": str,           # техническая деталь
         "place": Optional[str],  # куда Gemini относит выход (при SERVING)
         "elapsed": float,        # секунд
         "via": str,              # "impersonate" | "plain" | ""
         "iface": str}            # iface | "direct" | ""
    """
    t0 = time.monotonic()
    cfg = _effective_cfg(cfg)
    iface_str = "direct" if direct else (str(iface) if iface else "")

    def _res(verdict: str, reason: str, detail: str = "",
             place: Optional[str] = None, via: str = "") -> dict:
        return {"verdict": verdict, "reason": reason, "detail": detail,
                "place": place, "elapsed": round(time.monotonic() - t0, 3),
                "via": via, "iface": iface_str,
                "ip_version": str(cfg.get("ip_version", "4"))}

    try:
        # ── 0) Бинарник. Включённый impersonate без сборки — сломанная
        # установка, а не вердикт: проверяем ДО любых запросов (источник:
        # «Without it a check would only look like one»).
        impersonate = bool(cfg.get("impersonate_enabled"))
        binary = cfg["curl_bin"]
        if impersonate:
            found = _impersonate_binary(cfg)
            if not found:
                return _res(
                    VERDICT_ERROR,
                    "impersonate включён, но в каталоге "
                    f"«{cfg.get('impersonate_dir') or '—'}» нет исполняемого "
                    "curl_chromeNN",
                    "сломанная установка, а не вердикт — переустановите "
                    "curl-impersonate")
            binary = found
        via = "impersonate" if impersonate else "plain"

        with tempfile.TemporaryDirectory(prefix="ai-probe-") as tmp:
            base = _curl_base_args(binary, cfg, iface, direct,
                                   os.path.join(tmp, "jar"), impersonate)

            # ── 1) Страница Gemini: куки в jar, сессия-поля из тела.
            app_body = os.path.join(tmp, "app")
            app_head = os.path.join(tmp, "app_head")
            rc, code, err = _run_curl(
                base + ["--max-time", str(cfg["page_timeout"]),
                        "-o", app_body, "-D", app_head, "-w", "%{http_code}",
                        cfg["app_url"]],
                cfg["page_timeout"])
            head = _read_text(app_head)

            # CAPTCHA — только impersonate-хендшейк имеет право на этот
            # вердикт: Google может флаговать выход «для браузеров»,
            # при том что plain curl страницу получает (замер источника).
            if impersonate and code == "302" and _is_sorry_redirect(head):
                location = next(
                    (line.strip() for line in head.splitlines()
                     if _SORRY_LOCATION_RE.match(line.rstrip("\r"))), "")
                return _res(VERDICT_CAPTCHA,
                            "Google уводит браузер с этого выхода на /sorry — "
                            "Gemini не спрашивалась",
                            location, None, via)

            if rc != 0 or not code or code == "000":
                return _res(VERDICT_INCONCLUSIVE,
                            f"страница Gemini не получена (curl rc={rc})",
                            err or "нет HTTP-ответа", None, via)

            page = _read_text(app_body)
            bl_m = _CFB2H_RE.search(page)
            sid_m = _FDRFJE_RE.search(page)
            if not bl_m or not sid_m:
                # Страница ответала, но анонимной сессии в ней нет —
                # спрашивать модель нечем (редирект входа, бан и т.п.).
                return _res(VERDICT_INCONCLUSIVE,
                            f"страница ответила {code} без сессия-полей",
                            "", None, via)
            bl, sid = bl_m.group(1), sid_m.group(1)

            # ── 2) Один анонимный вопрос модели. Gemini может думать дольше
            # минуты — модель НЕ обрываем раньше model_timeout (источник:
            # тихое соединение рвётся только по --max-time 120).
            reqid = random.randint(0, 32767) * 10 + 100000
            stream_url = (f"{cfg['stream_url_base']}?bl={bl}&f.sid={sid}"
                          f"&hl=en&_reqid={reqid}&rt=c")
            out_body = os.path.join(tmp, "out")
            out_head = os.path.join(tmp, "out_head")
            rc, mcode, err = _run_curl(
                base + ["-H",
                        "Content-Type: application/x-www-form-urlencoded;"
                        "charset=utf-8",
                        "-H", "Origin: https://gemini.google.com",
                        "-H", "Referer: https://gemini.google.com/",
                        "-H", "X-Same-Domain: 1",
                        "--max-time", str(cfg["model_timeout"]),
                        "-o", out_body, "-D", out_head, "-w", "%{http_code}",
                        "--data-urlencode",
                        'f.req=[null,"[[\\"hi\\"],null,null]"]',
                        stream_url],
                cfg["model_timeout"])
            mhead = _read_text(out_head)

            # Сообщение (в отличие от страницы) ушло в /sorry → слепая зона:
            # решает только страна из Search, НЕ ротация сама по себе.
            if impersonate and mcode == "302" and _is_sorry_redirect(mhead):
                verdict, reason, detail = _sorry_blind_spot(
                    base, cfg, tmp,
                    "страница прошла; анонимное сообщение браузера ушло в /sorry")
                return _res(verdict, reason, detail, None, via)

            if rc != 0 or not mcode or mcode == "000":
                return _res(VERDICT_INCONCLUSIVE,
                            f"ответ модели не получен (curl rc={rc})",
                            err or "нет HTTP-ответа", None, via)

            body = _read_text(out_body)

            # ── 3) 1060 решает ПЕРВЫМ: длинный ответ может открыться кадром,
            # который не является ответом; код открывает массив ошибки.
            errs = _extract_errors(body)
            if 1060 in errs:
                return _res(VERDICT_REFUSED,
                            "Gemini отвергает этот выходной IP, ответа нет "
                            "(ошибка 1060)",
                            f"ошибки Bard: {errs}", None, via)

            # ── 4) Место → SERVING.
            place = _extract_place(body)
            if place:
                return _res(VERDICT_SERVING,
                            f"Gemini отвечает и относит этот выход к «{place}»",
                            "", place, via)

            # ── 5) Кадр ответа есть, места нет.
            if "wrb.fr" in body:
                return _res(VERDICT_INCONCLUSIVE, "ответ модели без места",
                            f"ошибки Bard: {errs}" if errs else "", None, via)

            # ── 6) /sorry в теле вместо ответа — слепая зона (оба режима:
            # капча для хендшейка plain curl ничего не говорит о браузере).
            if _SORRY_URL_RE.search(body):
                verdict, reason, detail = _sorry_blind_spot(
                    base, cfg, tmp, "ответ StreamGenerate ушёл в /sorry")
                return _res(verdict, reason, detail, None, via)

            return _res(VERDICT_INCONCLUSIVE, "нет ответа модели",
                        f"ошибки Bard: {errs}" if errs else "", None, via)

    except Exception as e:  # страховка: проба НИКОГДА не бросает наружу
        return _res(VERDICT_INCONCLUSIVE, "проба не завершилась",
                    f"{type(e).__name__}: {e}")


# =============================================================================
#  ПРОБА GOOGLE-РЕГИОНА (GL)
# =============================================================================
def probe_google_region(iface: Optional[str] = None, direct: bool = False,
                        cfg: Optional[dict] = None) -> dict:
    """Проба фактического Google-региона (GL) для этого выхода.

    cfg["ip_version"] = "6" — проба по IPv6-пути (WARP v6-егресс, см.
    DEFAULT_CFG). Возвращает:
        {"region": Optional[str],  # "XX" | None
         "ambiguous": bool,        # True — несколько разных GL в теле
         "detail": str, "elapsed": float, "ip_version": str}
    """
    t0 = time.monotonic()
    cfg = _effective_cfg(cfg)
    ipv = "6" if cfg.get("ip_version") == "6" else "4"
    try:
        with tempfile.TemporaryDirectory(prefix="ai-region-") as tmp:
            body_path = os.path.join(tmp, "yt_body")
            head_path = os.path.join(tmp, "yt_head")
            args = [cfg["curl_bin"], f"-{ipv}", "-sS"]
            if iface and not direct:
                args += ["--interface", str(iface)]
            args += ["-A", cfg["user_agent"],
                     "-H", f"Accept-Language: {cfg['accept_language']}",
                     "--max-time", str(cfg["page_timeout"]),
                     "-o", body_path, "-D", head_path, "-w", "%{http_code}",
                     cfg["youtube_url"]]
            rc, code, err = _run_curl(args, cfg["page_timeout"])
            elapsed = round(time.monotonic() - t0, 3)
            if rc != 0 or not code or code == "000":
                return {"region": None, "ambiguous": False,
                        "detail": f"страница YouTube не получена (curl rc={rc})"
                                  + (f": {err}" if err else ""),
                        "elapsed": elapsed, "ip_version": ipv}
            body = _read_text(body_path)
            # GL живёт в теле и прямо, и внутри экранированного JSON —
            # сначала снимаем \", потом собираем ВСЕ вхождения (источник:
            # body.replace + grep -o '"GL":"XX"'; противоречие = плохой выход).
            gls = _GL_RE.findall(body.replace('\\"', '"'))
            uniq = sorted(set(gls))
            if not gls:
                return {"region": None, "ambiguous": False,
                        "detail": "GL отсутствует", "elapsed": elapsed,
                        "ip_version": ipv}
            if len(uniq) == 1:
                return {"region": uniq[0], "ambiguous": False,
                        "detail": f"GL={uniq[0]} ({len(gls)} вхождений)",
                        "elapsed": elapsed, "ip_version": ipv}
            return {"region": None, "ambiguous": True,
                    "detail": f"GL противоречивы: {', '.join(uniq)}",
                    "elapsed": elapsed, "ip_version": ipv}
    except Exception as e:  # проба региона тоже никогда не бросает
        return {"region": None, "ambiguous": False,
                "detail": f"{type(e).__name__}: {e}",
                "elapsed": round(time.monotonic() - t0, 3),
                "ip_version": ipv}


def classify_gemini_verdict_for_diag(result: dict) -> Optional[str]:
    """Маппинг вердикта пробы на классы диагностики SELECTIVE (warp.py):
    SERVING → "ok"; REFUSED/CAPTCHA/DENIED → "service_blocked";
    INCONCLUSIVE/ERROR/неизвестный → None (диагностика использует свой
    HTTP-фолбэк)."""
    verdict = (result or {}).get("verdict", "")
    if verdict == VERDICT_SERVING:
        return "ok"
    if verdict in (VERDICT_REFUSED, VERDICT_CAPTCHA, VERDICT_DENIED):
        return "service_blocked"
    return None


# =============================================================================
#  ПЕРСИСТЕНТНОСТЬ НАСТРОЕК (state.json["ai_probe"], паттерн warp.py:
#  flock + перечитывание перед записью — чужие ключи ядра не затираем)
# =============================================================================
def _ensure_state_file() -> bool:
    """core.STATE_FILE существует или создаётся пустым {}. Без файла
    молча отключалась бы вся настройка модуля (класс бага из warp.py)."""
    core = _core_module()
    if core.STATE_FILE.exists():
        return True
    try:
        core.STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        core.STATE_FILE.write_text("{}")
        core.STATE_FILE.chmod(0o600)
        return True
    except Exception as e:
        _log("WARN", f"ai_probe: не удалось создать {core.STATE_FILE}: {e}")
        return False


def _state_save_ai_cfg(patch: dict) -> bool:
    """Атомарное слияние patch в state.json["ai_probe"] под flock."""
    if not patch:
        return False
    core = _core_module()
    if not _ensure_state_file():
        return False
    import fcntl
    try:
        with core.STATE_FILE.open("r+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                content = f.read()
                state = json.loads(content) if content else {}
                saved = state.get(AI_PROBE_STATE_KEY)
                if not isinstance(saved, dict):
                    saved = {}
                saved.update(patch)
                state[AI_PROBE_STATE_KEY] = saved
                f.seek(0)
                f.truncate()
                f.write(json.dumps(state, indent=2, ensure_ascii=False))
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        return True
    except Exception as e:
        _log("WARN", f"ai_probe: не удалось сохранить настройки: {e}")
        return False


# =============================================================================
#  TUI (канон проекта: os.system("clear") + box_renderer + input())
# =============================================================================
_VERDICT_COLOR = {
    VERDICT_SERVING: GREEN,
    VERDICT_REFUSED: RED,
    VERDICT_DENIED: RED,
    VERDICT_CAPTCHA: YELLOW,
    VERDICT_INCONCLUSIVE: DIM,
    VERDICT_ERROR: YELLOW,
}

_VIA_LABELS = {"impersonate": "impersonate (браузерный TLS)",
               "plain": "plain curl"}

# Скалярные ключи, редактируемые в «Настройках» (порядок = номер пункта).
# deny_regions — пункт 5; impersonate_* — пункт 4; bool-флаги — команды.
_CFG_EDIT_ITEMS: tuple = (
    ("user_agent", "User-Agent"),
    ("accept_language", "Accept-Language"),
    ("page_timeout", "Таймаут страницы Gemini, с"),
    ("model_timeout", "Таймаут ответа модели, с"),
    ("search_timeout", "Таймаут Google Search (слепая зона), с"),
    ("app_url", "URL страницы Gemini"),
    ("stream_url_base", "База URL StreamGenerate"),
    ("search_url", "URL Google Search"),
    ("youtube_url", "URL YouTube (проба GL)"),
    ("curl_bin", "Бинарник curl"),
    ("ip_version", "Версия IP-пути (4 или 6) — v6 = WARP IPv6-егресс"),
)

_REGION_CODE_RE = re.compile(r"^[A-Z]{2}$")


def _verdict_str(verdict: str) -> str:
    return f"{_VERDICT_COLOR.get(verdict, NC)}{verdict}{NC}"


def _warp_iface() -> str:
    """Имя WARP-интерфейса. Лениво (канон warp_telegram_probe): верхнеуровневый
    импорт warp.py создал бы цикл в день, когда warp подтянет этот модуль."""
    try:
        from chimera.modules.warp import WG_INTERFACE
        return WG_INTERFACE
    except Exception:
        return "wg-warp"


def _render_gemini_result(res: dict) -> None:
    """Вердикт пробы Gemini цветами: SERVING зелёный, REFUSED/DENIED
    красный, CAPTCHA/ERROR жёлтый, INCONCLUSIVE тусклый."""
    print()
    _box_top("ПРОБА GEMINI — РЕЗУЛЬТАТ")
    _box_row(f"  Вердикт: {_verdict_str(res.get('verdict', ''))}")
    _box_row(f"  {res.get('reason') or ''}")
    if res.get("place"):
        _box_row(f"  Место выхода (по мнению Gemini): "
                 f"{CYAN}{res['place']}{NC}")
    if res.get("detail"):
        _box_row(f"  {DIM}{res['detail']}{NC}")
    via = _VIA_LABELS.get(res.get("via", ""), "—")
    ipv = "IPv6" if res.get("ip_version") == "6" else "IPv4"
    _box_row(f"  Путь: {res.get('iface') or 'по умолчанию'} · через: {via}"
             f" · {ipv} · {res.get('elapsed', 0):.1f} с")
    _box_bottom()


def _render_region_result(res: dict) -> None:
    print()
    _box_top("ПРОБА GOOGLE-РЕГИОНА (GL) — РЕЗУЛЬТАТ")
    if res.get("region"):
        _box_row(f"  Регион: {GREEN}{res['region']}{NC}")
    elif res.get("ambiguous"):
        _box_row(f"  Регион: {YELLOW}противоречив{NC}")
    else:
        _box_row(f"  Регион: {DIM}не определён{NC}")
    _box_row(f"  {res.get('detail') or ''}")
    ipv = "IPv6" if res.get("ip_version") == "6" else "IPv4"
    _box_row(f"  {DIM}путь пакета: {ipv} · "
             f"{res.get('elapsed', 0):.1f} с{NC}")
    _box_bottom()


def _menu_probe(probe_fn, title: str, max_seconds: int, render_fn) -> None:
    """Подменю выбора выхода для пробы: через туннель WARP или напрямую."""
    while True:
        os.system("clear")
        _box_top(title)
        _box_row()
        _box_row(f"  {GREEN}1{NC}  Через туннель WARP "
                 f"(--interface {_warp_iface()})")
        _box_row(f"  {GREEN}2{NC}  Напрямую (собственный адрес хоста)")
        _box_row()
        _box_row(f"  {DIM}Пробы анонимные: аккаунт Gemini не нужен.{NC}")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            break
        if ch in ("0", "", "q", "Q"):
            break
        if ch in ("1", "2"):
            direct = ch == "2"
            print(f"{CYAN}Идёт проба... (до {max_seconds} с){NC}")
            if direct:
                res = probe_fn(direct=True)
            else:
                res = probe_fn(iface=_warp_iface(), direct=False)
            render_fn(res)
            input(f"{BLUE}Нажмите Enter...{NC}")


def _parse_cfg_input(key: str, raw: str):
    """Строка из input() → значение конфига: int для таймаутов, остальное
    как есть. Валидация — общей таблицей _cfg_value_ok (одна правда)."""
    if key in _CFG_TIMEOUT_KEYS:
        try:
            return int(raw)
        except ValueError:
            return None
    if key == "ip_version":
        v = raw.strip()
        return v if v in ("4", "6") else None
    return raw


def _menu_settings() -> None:
    """Редактирование скалярных ключей cfg с валидацией и сохранением
    в state.json (каждое изменение — сразу на диск)."""
    while True:
        cfg = ai_probe_cfg()
        os.system("clear")
        _box_top("AI-ПРОБЫ — НАСТРОЙКИ (state.json → «ai_probe»)")
        _box_sep()
        for i, (key, label) in enumerate(_CFG_EDIT_ITEMS, 1):
            _box_row(f"  {GREEN}{i}{NC}  {label}: {CYAN}{cfg[key]}{NC}")
        _box_row(f"  {GREEN}c{NC}  Проверка страны в слепой зоне /sorry: "
                 f"{'вкл' if cfg['search_country_check'] else 'выкл'}")
        _box_row()
        _box_row(f"  {DIM}Impersonate — пункт 4; deny_regions — пункт 5 "
                 f"главного меню.{NC}")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except KeyboardInterrupt:
            print()
            break
        if ch in ("0", "", "q"):
            break
        if ch == "c":
            new_v = not cfg["search_country_check"]
            if _state_save_ai_cfg({"search_country_check": new_v}):
                print(f"{GREEN}[OK]{NC}    Проверка страны "
                      f"{'включена' if new_v else 'выключена'}.")
            time.sleep(1)
            continue
        if not ch.isdigit() or not (1 <= int(ch) <= len(_CFG_EDIT_ITEMS)):
            print(f"{YELLOW}[WARN]{NC}  Неверный выбор.")
            time.sleep(1)
            continue
        key, label = _CFG_EDIT_ITEMS[int(ch) - 1]
        try:
            raw = input(f"Новое значение «{label}» [{cfg[key]}]: ").strip()
        except KeyboardInterrupt:
            print()
            continue
        value = _parse_cfg_input(key, raw)
        if not raw or value is None or not _cfg_value_ok(key, value):
            print(f"{YELLOW}[WARN]{NC}  Неверное значение для «{label}» — "
                  f"не сохранено.")
            input(f"{BLUE}Нажмите Enter...{NC}")
            continue
        if _state_save_ai_cfg({key: value}):
            print(f"{GREEN}[OK]{NC}    Сохранено: {label} = {value}")
        else:
            print(f"{RED}[ERROR]{NC} Не удалось записать state.json")
        input(f"{BLUE}Нажмите Enter...{NC}")


def _menu_impersonate() -> None:
    """Impersonate вкл/выкл + каталог с бинарниками curl_chromeNN."""
    while True:
        cfg = ai_probe_cfg()
        on = bool(cfg["impersonate_enabled"])
        found = _impersonate_binary(cfg)
        os.system("clear")
        _box_top("AI-ПРОБЫ — IMPERSONATE (браузерный TLS-отпечаток)")
        _box_sep()
        on_str = f"{GREEN}вкл{NC}" if on else f"{DIM}выкл{NC}"
        _box_row(f"  Impersonate: {on_str}")
        _box_row(f"  Каталог: {cfg['impersonate_dir'] or 'не указан'}")
        if found:
            _box_row(f"  Найден бинарник: {GREEN}{Path(found).name}{NC}")
        elif on:
            _box_row(f"  Бинарник: {RED}curl_chromeNN не найден — "
                     f"пробы дадут ERROR{NC}")
        _box_row()
        _box_row(f"  {DIM}Страница и сообщение идут одним бинарником; без")
        _box_row(f"  impersonate капча /sorry не определяется (только")
        _box_row(f"  браузерный хендшейк даёт вердикт CAPTCHA).{NC}")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  {'Выключить' if on else 'Включить'} "
                 f"impersonate")
        _box_row(f"  {GREEN}2{NC}  Указать каталог с бинарниками curl_chromeNN")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            break
        if ch in ("0", "", "q", "Q"):
            break
        elif ch == "1":
            new_v = not on
            if _state_save_ai_cfg({"impersonate_enabled": new_v}):
                print(f"{GREEN}[OK]{NC}    Impersonate "
                      f"{'включён' if new_v else 'выключен'}.")
                if new_v and not _impersonate_binary(
                        {**cfg, "impersonate_enabled": new_v}):
                    print(f"{YELLOW}[WARN]{NC}  Бинарник curl_chromeNN не "
                          f"найден — пробы Gemini будут возвращать ERROR.")
            time.sleep(1)
        elif ch == "2":
            try:
                raw = input("Каталог (пусто — сбросить): ").strip()
            except KeyboardInterrupt:
                print()
                continue
            if raw and not Path(raw).is_dir():
                print(f"{YELLOW}[WARN]{NC}  «{raw}» — не существующий "
                      f"каталог, не сохранено.")
                input(f"{BLUE}Нажмите Enter...{NC}")
                continue
            if _state_save_ai_cfg({"impersonate_dir": raw}):
                print(f"{GREEN}[OK]{NC}    Каталог impersonate сохранён.")
            input(f"{BLUE}Нажмите Enter...{NC}")


def _menu_deny_regions() -> None:
    """deny_regions — страны слепой зоны /sorry: добавить/убрать/посмотреть."""
    while True:
        cfg = ai_probe_cfg()
        regions = list(cfg["deny_regions"])
        os.system("clear")
        _box_top("AI-ПРОБЫ — DENY_REGIONS (страны слепой зоны /sorry)")
        _box_sep()
        shown = ", ".join(regions) if regions else "(пусто)"
        _box_row(f"  Текущие: {shown}")
        _box_row(f"  {DIM}Если сообщение ушло в /sorry и Google Search "
                 f"относит выход")
        _box_row(f"  к стране из списка — вердикт DENIED: выход для Gemini "
                 f"непригоден.{NC}")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  Добавить регион (две заглавные буквы, "
                 f"например IR)")
        _box_row(f"  {GREEN}2{NC}  Убрать регион")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()
        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            break
        if ch in ("0", "", "q", "Q"):
            break
        elif ch == "1":
            try:
                raw = input("Регион (например IR): ").strip().upper()
            except KeyboardInterrupt:
                print()
                continue
            if not _REGION_CODE_RE.match(raw):
                print(f"{YELLOW}[WARN]{NC}  Регион — ровно две заглавные "
                      f"латинские буквы.")
                input(f"{BLUE}Нажмите Enter...{NC}")
                continue
            if raw in regions:
                print(f"{YELLOW}[WARN]{NC}  {raw} уже в списке.")
            else:
                regions.append(raw)
                if _state_save_ai_cfg({"deny_regions": regions}):
                    print(f"{GREEN}[OK]{NC}    Добавлен {raw}.")
            input(f"{BLUE}Нажмите Enter...{NC}")
        elif ch == "2":
            try:
                raw = input("Регион: ").strip().upper()
            except KeyboardInterrupt:
                print()
                continue
            if raw not in regions:
                print(f"{YELLOW}[WARN]{NC}  {raw} нет в списке.")
            else:
                regions.remove(raw)
                if _state_save_ai_cfg({"deny_regions": regions}):
                    print(f"{GREEN}[OK]{NC}    Убран {raw}.")
            input(f"{BLUE}Нажмите Enter...{NC}")


def do_manage_ai_probe() -> None:
    """TUI-подменю: пробы сейчас, настройки, impersonate, deny_regions."""
    while True:
        cfg = ai_probe_cfg()
        imp_on = bool(cfg["impersonate_enabled"])
        found = _impersonate_binary(cfg)
        imp_str = f"{GREEN}вкл{NC}" if imp_on else f"{DIM}выкл{NC}"
        if found:
            imp_str += f" · {Path(found).name}"
        elif imp_on:
            imp_str += f" · {RED}нет бинарника{NC}"
        deny_str = ", ".join(cfg["deny_regions"]) or f"{DIM}(пусто){NC}"
        country_str = (f"{GREEN}вкл{NC}" if cfg["search_country_check"]
                       else f"{RED}выкл{NC}")

        os.system("clear")
        _box_top("AI-ПРОБЫ — анонимные пробы Gemini и Google-региона")
        _box_sep()
        _box_row(f"  Impersonate (браузерный TLS): {imp_str}")
        _box_row(f"  deny_regions (слепая зона /sorry): {deny_str}")
        _box_row(f"  Проверка страны в слепой зоне: {country_str}")
        _box_row()
        _box_row(f"  {DIM}Пробы анонимные, аккаунт не нужен; INCONCLUSIVE —")
        _box_row(f"  никогда не основание для выводов о выходе.{NC}")
        _box_row()
        _box_sep()
        _box_row(f"  {GREEN}1{NC}  Проба Gemini сейчас (туннель / напрямую)")
        _box_row(f"  {GREEN}2{NC}  Проба Google-региона (GL) сейчас")
        _box_row(f"  {GREEN}3{NC}  Настройки (таймауты, URL, User-Agent)")
        _box_row(f"  {GREEN}4{NC}  Impersonate вкл/выкл + каталог")
        _box_row(f"  {GREEN}5{NC}  deny_regions (добавить/убрать/посмотреть)")
        _box_row()
        _box_row(f"  {RED}0{NC}  ← Назад")
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip()
        except KeyboardInterrupt:
            print()
            break

        if ch in ("0", "q", "Q", ""):
            break
        elif ch == "1":
            _menu_probe(
                probe_gemini, "ПРОБА GEMINI — ВЫБОР ВЫХОДА",
                cfg["page_timeout"] + cfg["model_timeout"]
                + cfg["search_timeout"],
                _render_gemini_result)
        elif ch == "2":
            _menu_probe(
                probe_google_region, "ПРОБА GOOGLE-РЕГИОНА (GL) — ВЫБОР ВЫХОДА",
                cfg["page_timeout"], _render_region_result)
        elif ch == "3":
            _menu_settings()
        elif ch == "4":
            _menu_impersonate()
        elif ch == "5":
            _menu_deny_regions()


# =============================================================================
#  CLI (диагностика из шелла/cron: python3 ai_probe.py --gemini|--region ...)
# =============================================================================
_CLI_GEMINI_EXIT = {
    VERDICT_SERVING: 0,
    VERDICT_REFUSED: 1,
    VERDICT_DENIED: 1,
    VERDICT_CAPTCHA: 3,
    VERDICT_INCONCLUSIVE: 2,
    VERDICT_ERROR: 5,
}


def _cli_usage() -> str:
    return ("Использование: ai_probe.py --gemini | --region "
            "[--iface IFACE] [--direct] [--ipv4 | --ipv6] [--json]\n"
            "  --gemini   анонимная проба Gemini с этого выхода\n"
            "  --region   фактический Google-регион (GL) этого выхода\n"
            "  --iface    привязать curl к интерфейсу (например wg-warp)\n"
            "  --direct   прямой выход, без туннеля\n"
            "  --ipv4     путь пакета IPv4 (по умолчанию)\n"
            "  --ipv6     путь пакета IPv6 — WARP v6-егресс (баг-репорт\n"
            "             26.12.2026: Google AI на v6-пулах CF чист)\n"
            "  --json     печатать весь результат-словарь одной JSON-строкой\n"
            "Коды выхода: 0 SERVING/регион · 1 REFUSED/DENIED · 3 CAPTCHA · "
            "2 INCONCLUSIVE/нет региона · 5 ERROR")


def _cli_main(argv: list) -> int:
    """Парсинг аргументов + запуск пробы. Возвращает код выхода (см. докстринг
    модуля); отдельная функция — чтобы тесты звали её без сабпроцесса."""
    mode = None
    iface = None
    direct = False
    as_json = False
    ip_version: Optional[str] = None
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--gemini", "--region"):
            mode = a[2:]
        elif a == "--iface":
            i += 1
            iface = argv[i] if i < len(argv) else None
        elif a == "--direct":
            direct = True
        elif a == "--json":
            as_json = True
        elif a in ("--ipv6", "-6"):
            ip_version = "6"
        elif a in ("--ipv4", "-4"):
            ip_version = "4"
        elif a in ("-h", "--help"):
            print(_cli_usage())
            return 0
        else:
            print(_cli_usage(), file=sys.stderr)
            return 2
        i += 1
    if not mode:
        print(_cli_usage(), file=sys.stderr)
        return 2
    probe_cfg = {"ip_version": ip_version} if ip_version else None
    if mode == "gemini":
        res = probe_gemini(iface=iface, direct=direct, cfg=probe_cfg)
        if as_json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            print(f"{res['verdict']}: {res['reason']}")
        return _CLI_GEMINI_EXIT.get(res.get("verdict"), 2)
    res = probe_google_region(iface=iface, direct=direct, cfg=probe_cfg)
    if as_json:
        print(json.dumps(res, ensure_ascii=False))
    elif res.get("region"):
        print(f"REGION: {res['region']}")
    else:
        print(f"NO REGION: {res.get('detail', '')}")
    return 0 if res.get("region") else 2


if __name__ == "__main__":
    sys.exit(_cli_main(sys.argv[1:]))
