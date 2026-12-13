"""
chimera/modules/geo_guard.py
───────────────────────────────────────────────────────────────────────────────
Geo Guard — авто-страж гео-правил split tunneling (geosite:/geoip: в routing).

Контекст (живой кейс 13.12.2026, каскадные ноды [IP] / [IP] /
[IP]): «Полная диагностика одной кнопкой» (Диагностика → 8) периодически
показывала «[ERR] Geo-правил нет — split tunneling включён в state, но правила
отсутствуют в конфиге». Лечилось вручную: Сеть → 1 → 6 (обновить geo-файлы) →
7 (пересоздать конфиг). Два источника пропажи гео-правил:

  (1) НЕинтерактивные пересборки конфига. Smart-Balancer cron (*/15 мин,
      xray-smart-balancer.sh → main.py --smart-balance), pinned-fallback и
      relay-failover вызывают _rebuild_and_restart_xray() в СВЕЖЕМ процессе,
      где SPLIT_TUNNEL_ENABLED=False (дефолт при импорте: state.json его не
      восстанавливал) → generate_xray_config_chain_entry_multi() писал
      routing без гео-правил, а restore-цепочка (пользователи/RIPE/AS-direct/
      YouTube/…) гео-правила не восстанавливала. state.json продолжал
      говорить «включено» → рассинхрон = [ERR] в диагностике.
  (2) geo-self-heal. При провале `xray run -test` (битый/чужой geosite.dat,
      усечённая зеркальная копия) генераторы ВЫРЕЗАЮТ geosite:/geoip:-правила
      (strip_geo_rules — «живой Xray важнее split tunneling»). До обновления
      geo-файлов и ручного rebuild их никто не возвращал.

Компаньоны этого модуля (тот же коммит): фикс корня — _load_state_into_globals()
теперь восстанавливает SPLIT_TUNNEL_ENABLED (+extras) из state/custom, а
_rebuild_and_restart_xray() вызывает restore_split_tunnel_geo_if_needed() в
семье restore-хуков. Geo Guard — верхний уровень: ловит ЛЮБУЮ будущую
разсинхронизацию (в т.ч. чужие скрипты, geo-self-heal, ручные правки) и
возвращает гео-правила без участия человека.

Принципы:
  • check/fix разделены: check никогда не меняет систему (кроме
    auto_copy geo-файлов, выключаемого флагом);
  • fix_mode=patch — хирургический возврат ТОЛЬКО гео-правил (без полной
    пересборки конфига, клиенты не замечают); fix_mode=rebuild — канонический
    путь меню (Сеть → 1 → 7): полная пересборка через _rebuild_and_restart_xray;
  • каждое восстановление конфига валидируется `xray run -test` ДО записи:
    живой конфиг не может быть сломан гвардом;
  • рестарт xray — через _xray_safe_restart (start-limit-fix) + nginx-синк
    для REALITY+unix-socket (EOF-баг);
  • битые geo-файлы (отсутствуют/меньше MIN_SIZES) сначала лечатся
    geo_update_command (по умолчанию боевой скрипт xray-geo-update.sh,
    19 зеркал + emergency curl, полностью неинтерактивный), потом правила;
  • всё настраивается конфигом — см. DEFAULT_CFG; каждый тумблер можно
    выключить, ни одно действие не выполняется без явного разрешения;
  • идемпотентно: повторный проход по здоровой ноде = no-op.

Режимы (main.py --geo-guard* / TUI «Диагностика → GG» / cron /etc/cron.d/
chimera-geo-guard):
  check — сверка state/custom vs config.json vs geo-файлы, отчёт;
  fix   — check + авто-восстановление (если auto_fix=True), TG-сводка.

Файлы:
  /var/lib/xray-installer/geo-guard.json        — конфиг (тумблеры)
  /var/lib/xray-installer/geo-guard-last.json   — последний отчёт
  /var/log/chimera-geo-guard.log                — журнал
  /etc/cron.d/chimera-geo-guard                 — cron-расписание
  /usr/local/bin/chimera-geo-guard.sh           — cron-обёртка

Публичный API:
    run_once(mode, dry_run, reason) → dict   — один проход (check/fix)
    check_state()               → dict       — только сверка, без изменений
    apply_fix(report, cfg, dry_run) → dict   — восстановление по отчёту
    load_cfg() / save_cfg()     → dict/None
    is_installed()              → bool
    install() / uninstall()     → (bool, str)
    do_geo_guard_menu()         → None       — TUI-меню
    cli_main(argv)              → int        — main.py --geo-guard*
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# ── Пути (вынесены в константы — мокируются в тестах, как в system_doctor) ────
GG_DIR          = Path("/var/lib/xray-installer")
GG_CONFIG_FILE  = GG_DIR / "geo-guard.json"
GG_LAST_FILE    = GG_DIR / "geo-guard-last.json"
GG_LOG_FILE     = Path("/var/log/chimera-geo-guard.log")
CRON_FILE       = Path("/etc/cron.d/chimera-geo-guard")
CRON_SCRIPT     = Path("/usr/local/bin/chimera-geo-guard.sh")

# Канонические пути Xray (единые с split_tunnel.py / ru_subnets.py)
CONFIG_JSON    = Path("/etc/xray/config.json")
CONFIG_JSON_ALT = Path("/usr/local/etc/xray/config.json")
STATE_JSON     = Path("/var/lib/xray-installer/state.json")
CUSTOM_JSON    = Path("/etc/xray/split_tunnel_custom.json")
GEOSITE_DAT    = Path("/etc/xray/geosite.dat")
GEOIP_DAT      = Path("/etc/xray/geoip.dat")

# Пороговые размеры geo-файлов: берём боевые MIN_SIZES из geo_mirrors
# (инцидент «10-МБ усечённая копия с jsDelivr прошла старый порог»), но
# позволяем переопределить их в конфиге — ноды с кастомными дат-файлами.
try:
    from chimera.modules.geo_mirrors import MIN_SIZES as _GEO_MIN_SIZES
except Exception:  # standalone-импорт (тесты) — консервативные пороги
    _GEO_MIN_SIZES = {"geosite.dat": 20_000_000, "geoip.dat": 1_000_000}

# ── Конфиг по умолчанию (каждый тумблер — кастомизируем) ─────────────────────
DEFAULT_CFG = {
    # Мастер-выключатель cron-прохода: False → check бежит, но fix всегда no-op.
    "enabled": True,
    # Чинить автоматически (False = только оповещение о проблеме).
    "auto_fix": True,
    # patch  — хирургический возврат гео-правил без пересборки (рекомендуется:
    #          не трогает outbounds/inbounds/users, минимум риска);
    # rebuild — полная пересборка через _rebuild_and_restart_xray (канонический
    #          путь меню «Сеть → 1 → 7»; тяжелее, но восстанавливает всё).
    "fix_mode": "patch",
    # Интервал cron-прохода, минут (1..1440).
    "interval_minutes": 5,
    # Перезапускать xray после патча (правила живут только после рестарта).
    "restart_xray": True,
    # Ждать активного xray после рестарта, сек (start-limit-fix ожидание).
    "restart_wait_active": 45,
    # Синхронизировать nginx после рестарта (REALITY+unix-socket EOF-баг).
    "nginx_sync": True,
    # Пробовать скачать/обновить geo-файлы, если они битые (см. команду ниже).
    "download_geo_if_broken": True,
    # Неинтерактивная команда обновления geo-файлов. Боевой скрипт проекта
    # (19 зеркал + emergency curl). Python download_geo_files() НЕ подходит
    # для cron: в failure-пути у него input(). Кастомизируется freely.
    "geo_update_command": "/usr/local/bin/xray-geo-update.sh",
    # Таймаут команды обновления geo-файлов, сек (файлы по ~93 МБ).
    "geo_update_timeout": 600,
    # Уведомления в Telegram (штатный _tg_notify_event → tg_bot).
    "notify_tg": True,
    # Не спамить: TG только когда что-то починено (False = и про проблемы,
    # которые починить не удалось).
    "notify_only_on_fix": True,
    # Проверять наличие категорий в geosite.dat (category-ru — рабочий
    # минимум; ru-available-only-inside — необязательная, warn при отсутствии).
    "check_geosite_categories": True,
    # Тихий cron: не писать в лог «OK»-проходы (только события).
    "quiet_when_ok": True,
    # Хранить последние N строк журнала (ротация при каждом проходе).
    "log_retention_lines": 2000,
}


# ══════════════════════════════════════════════════════════════════════════════
#  Логирование (паттерн smart_balancer: свой журнал + чистый ANSI-стрип)
# ══════════════════════════════════════════════════════════════════════════════
def _log(level: str, msg: str) -> None:
    try:
        GG_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with GG_LOG_FILE.open("a") as f:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            clean = re.sub(r"\x1b\[[0-9;]*m", "", str(msg))
            f.write(f"[{ts}] [{level}] {clean}\n")
    except Exception:
        pass


def _rotate_log(retention_lines: int) -> None:
    """Держит журнал в рамках log_retention_lines (без logrotate-зависимости)."""
    try:
        if not GG_LOG_FILE.exists():
            return
        lines = GG_LOG_FILE.read_text(errors="replace").splitlines()
        if len(lines) > retention_lines:
            GG_LOG_FILE.write_text("\n".join(lines[-retention_lines:]) + "\n")
    except Exception:
        pass


def _core_module():
    """Ленивый доступ к chimera._core (cron-запуск: полный importlib)."""
    import importlib
    return importlib.import_module("chimera._core")


def _tg_notify(event: str, detail: str = "") -> None:
    """TG-уведомление через штатный _tg_notify_event (никогда не бросает)."""
    try:
        core = _core_module()
        core._tg_notify_event(event, detail)
    except Exception:
        pass


def _run(cmd: list, timeout: int = 60, capture: bool = True):
    try:
        return subprocess.run(
            cmd, capture_output=capture, text=True,
            encoding="utf-8", errors="replace", timeout=timeout)
    except Exception as e:
        class _R:
            returncode = 124
            stdout = ""
            stderr = str(e)
        return _R()


# ══════════════════════════════════════════════════════════════════════════════
#  Конфиг
# ══════════════════════════════════════════════════════════════════════════════
def load_cfg() -> dict:
    """Конфиг слиянием с DEFAULT_CFG (новые ключи получают дефолты,
    чужие/битые значения — санитизируются). Никогда не бросает."""
    cfg = dict(DEFAULT_CFG)
    try:
        if GG_CONFIG_FILE.exists():
            data = json.loads(GG_CONFIG_FILE.read_text())
            if isinstance(data, dict):
                cfg.update({k: v for k, v in data.items() if k in DEFAULT_CFG})
    except Exception as e:
        _log("WARN", f"битый конфиг {GG_CONFIG_FILE}: {e} — использую дефолты")
    # Санитизация
    try:
        cfg["interval_minutes"] = max(1, min(1440, int(cfg["interval_minutes"])))
    except Exception:
        cfg["interval_minutes"] = DEFAULT_CFG["interval_minutes"]
    if cfg["fix_mode"] not in ("patch", "rebuild"):
        cfg["fix_mode"] = "patch"
    for b in ("enabled", "auto_fix", "restart_xray", "nginx_sync",
              "download_geo_if_broken", "notify_tg", "notify_only_on_fix",
              "check_geosite_categories", "quiet_when_ok"):
        cfg[b] = bool(cfg.get(b, DEFAULT_CFG[b]))
    try:
        cfg["restart_wait_active"] = max(5, min(300, int(cfg["restart_wait_active"])))
    except Exception:
        cfg["restart_wait_active"] = DEFAULT_CFG["restart_wait_active"]
    try:
        cfg["geo_update_timeout"] = max(60, min(3600, int(cfg["geo_update_timeout"])))
    except Exception:
        cfg["geo_update_timeout"] = DEFAULT_CFG["geo_update_timeout"]
    try:
        cfg["log_retention_lines"] = max(200, min(100_000, int(cfg["log_retention_lines"])))
    except Exception:
        cfg["log_retention_lines"] = DEFAULT_CFG["log_retention_lines"]
    return cfg


def save_cfg(cfg: dict) -> None:
    GG_DIR.mkdir(parents=True, exist_ok=True)
    GG_CONFIG_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n")


# ══════════════════════════════════════════════════════════════════════════════
#  Сверка состояния (check — ничего не меняет)
# ══════════════════════════════════════════════════════════════════════════════
def _split_state_source() -> tuple:
    """(should_be_enabled, source) — семантика ЕДИНА с фиксом
    _load_state_into_globals (custom-файл = live-истина, state.json =
    снапшот установки; custom отсутствует/битый → state.json).

    ДО фикса 13.12.2026 диагностика считала «включён = state ИЛИ custom» —
    после выключения split в меню (custom.enabled=False) state.json навсегда
    оставался True (пишется только при полной установке) → ложные [ERR].
    """
    if CUSTOM_JSON.exists():
        try:
            data = json.loads(CUSTOM_JSON.read_text())
            return bool(data.get("enabled", False)), "custom"
        except Exception:
            pass  # битый custom → фолбэк на state-снапшот
    try:
        if STATE_JSON.exists():
            st = json.loads(STATE_JSON.read_text())
            return bool(st.get("split_tunnel", False)), "state"
    except Exception:
        pass
    return False, "none"


def _geo_rules_in_cfg(cfg_json: dict) -> int:
    """Считает routing-правила с geosite:/geoip: ссылками (детектор
    strip_geo_rules, но без мутации)."""
    rules = (cfg_json.get("routing") or {}).get("rules") or []
    n = 0

    def _has_geo(obj) -> bool:
        if isinstance(obj, str):
            return obj.startswith("geosite:") or obj.startswith("geoip:")
        if isinstance(obj, list):
            return any(_has_geo(x) for x in obj)
        return False

    for r in rules:
        if isinstance(r, dict) and (_has_geo(r.get("domain")) or _has_geo(r.get("ip"))):
            n += 1
    return n


def _geo_files_report(min_sizes: dict | None = None) -> dict:
    """Наличие/размеры geo-файлов в трёх директориях поиска Xray."""
    mins = min_sizes or _GEO_MIN_SIZES
    out = {}
    for name, min_size in mins.items():
        found = []
        for d in (Path("/etc/xray"), Path("/usr/local/share/xray"),
                  Path("/usr/local/etc/xray")):
            p = d / name
            if p.exists() and p.stat().st_size > 0:
                found.append({"path": str(p), "size": p.stat().st_size})
        primary = Path("/etc/xray") / name
        size = primary.stat().st_size if primary.exists() else 0
        out[name] = {
            "primary": str(primary),
            "size": size,
            "min": int(min_size),
            "ok": size >= int(min_size),
            "found": found,
        }
    return out


def check_state(cfg: dict | None = None) -> dict:
    """Полная сверка: должен ли split tunneling быть включён / что в
    конфиге / живы ли geo-файлы. Ничего не меняет на диске."""
    cfg = cfg or load_cfg()
    should, source = _split_state_source()

    rep = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "should_be_enabled": should,
        "split_source": source,
        "config": str(CONFIG_JSON),
        "config_exists": CONFIG_JSON.exists(),
        "geo_rules": 0,
        "rules_total": 0,
        "balancers": False,
        "geo_files": {},
        "geo_files_ok": False,
        "geosite_categories": {},
        "problems": [],
        "verdict": "OK",
    }

    if not CONFIG_JSON.exists():
        rep["verdict"] = "NO_CONFIG"
        rep["problems"].append("config.json не найден — нода не установлена?")
        return rep

    try:
        cfg_json = json.loads(CONFIG_JSON.read_text())
    except Exception as e:
        rep["verdict"] = "CONFIG_BROKEN"
        rep["problems"].append(f"config.json не читается: {e}")
        return rep

    rep["geo_rules"] = _geo_rules_in_cfg(cfg_json)
    rep["rules_total"] = len((cfg_json.get("routing") or {}).get("rules") or [])
    rep["balancers"] = bool((cfg_json.get("routing") or {}).get("balancers"))
    rep["geo_files"] = _geo_files_report()
    rep["geo_files_ok"] = all(v["ok"] for v in rep["geo_files"].values())

    if cfg.get("check_geosite_categories", True) and rep["geo_files_ok"]:
        try:
            from chimera.modules.split_tunnel import _geosite_has_category
            rep["geosite_categories"] = {
                "category-ru": _geosite_has_category("category-ru"),
                # необязательная: warn-уровень, не блокирует восстановление
                "ru-available-only-inside": _geosite_has_category(
                    "ru-available-only-inside"),
            }
        except Exception:
            pass

    # ── Вердикт ──────────────────────────────────────────────────────────────
    if not rep["should_be_enabled"]:
        # Split выключен осознанно: гео-правил быть НЕ должно. Если они
        # есть — это мусор от старой установки, но ломать живой конфиг
        # гвард не будет (только отчёт; чистка — ручной rebuild меню).
        rep["verdict"] = "SPLIT_DISABLED"
    elif rep["geo_rules"] == 0:
        rep["problems"].append(
            "split tunneling включён (state/custom), но гео-правил "
            "(geosite:/geoip:) в routing нет — «Геоправил нет» из "
            "диагностики 4→8")
        if not rep["geo_files_ok"]:
            bad = [f"{k}: {v['size']} байт < {v['min']}" if v["size"]
                   else f"{k}: отсутствует"
                   for k, v in rep["geo_files"].items() if not v["ok"]]
            rep["problems"].append("geo-файлы битые/отсутствуют: " + "; ".join(bad))
            rep["verdict"] = "GEO_FILES_BROKEN"
        else:
            rep["verdict"] = "RULES_MISSING"
    elif not rep["geo_files_ok"]:
        # Правила в конфиге ЕСТЬ, но файлы битые: следующая пересборка
        # уронит xray -test → geo-self-heal вырежет правила. Рискованное
        # состояние — фиксируем и чиним файлы.
        rep["problems"].append(
            "гео-правила в конфиге есть, но geo-файлы битые — следующий "
            "rebuild/xray -test вырежет правила (geo-self-heal)")
        rep["verdict"] = "GEO_FILES_BROKEN"
    else:
        if not rep["geosite_categories"].get("category-ru", True):
            rep["problems"].append(
                "geosite.dat без категории category-ru — правило РФ-доменов "
                "будет пропущено при следующей пересборке (обновите geo-файлы)")
            rep["verdict"] = "GEO_FILES_BROKEN"

    return rep


# ══════════════════════════════════════════════════════════════════════════════
#  Восстановление (fix)
# ══════════════════════════════════════════════════════════════════════════════
def _update_geo_files(cfg: dict) -> tuple:
    """Обновляет geo-файлы настройской geo_update_command (неинтерактивно).
    Python download_geo_files() для cron НЕ подходит: input() в failure-пути.
    Возвращает (ok, detail)."""
    cmd = str(cfg.get("geo_update_command") or "").strip()
    timeout = int(cfg.get("geo_update_timeout", 600))
    if not cmd:
        return False, "geo_update_command пуст"
    if not Path(cmd).exists():
        return False, f"команда не найдена: {cmd}"
    _log("INFO", f"обновление geo-файлов: {cmd} (таймаут {timeout}s)")
    r = _run(["bash", cmd], timeout=timeout)
    ok = r.returncode == 0
    tail = (r.stdout or r.stderr or "").strip().splitlines()[-3:]
    detail = " | ".join(tail) if tail else ("ok" if ok else f"rc={r.returncode}")
    _log("INFO" if ok else "WARN", f"geo-файлы: {'OK' if ok else 'FAIL'} — {detail}")
    return ok, detail


def _restart_xray_and_sync(cfg: dict) -> tuple:
    """Безопасный рестарт xray (start-limit-fix) + nginx-синк для
    REALITY+unix-socket. Возвращает (ok, detail)."""
    try:
        core = _core_module()
        wait_active = int(cfg.get("restart_wait_active", 45))
        _safe = getattr(core, "_xray_safe_restart", None)
        if callable(_safe):
            ok = _safe(wait_active=wait_active, attempts=2)
        else:
            _run(["systemctl", "reset-failed", "xray"])
            _run(["systemctl", "restart", "xray"])
            ok = False
            for _ in range(wait_active):
                r = _run(["systemctl", "is-active", "xray"])
                if (r.stdout or "").strip() == "active":
                    ok = True
                    break
                time.sleep(1)
        detail = "active" if ok else "не поднялся за отведённое время"
        if not ok:
            _log("ERROR", f"xray не активен после рестарта: {detail}")
            return False, detail
        # nginx-синк (EOF-баг unix-сокета) — тем же хелпером, что и у
        # ru_subnets/smart-balancer.
        if cfg.get("nginx_sync", True):
            try:
                core._nginx_restart_if_reality()
            except Exception:
                pass
        return True, detail
    except Exception as e:
        return False, str(e)


def apply_fix(report: dict, cfg: dict | None = None, dry_run: bool = False) -> dict:
    """Восстанавливает гео-правила по отчёту check_state().

    Возвращает {"fixed": [шаги], "errors": [провалы], "restarted": bool,
    "dry_run": bool}. Порядок: сначала битые geo-файлы (иначе правила
    уронят xray), потом сами правила, потом рестарт."""
    cfg = cfg or load_cfg()
    out = {"fixed": [], "errors": [], "restarted": False, "dry_run": dry_run}

    verdict = report.get("verdict", "OK")
    if verdict in ("OK", "SPLIT_DISABLED", "NO_CONFIG"):
        return out  # чинить нечего

    if not cfg.get("enabled", True):
        out["errors"].append("гвард выключен в конфиге (enabled=false)")
        return out
    if not cfg.get("auto_fix", True):
        out["errors"].append("авто-фикс выключен (auto_fix=false) — только отчёт")
        return out

    # ── Шаг 1: битые geo-файлы ───────────────────────────────────────────────
    if not report.get("geo_files_ok", False) and verdict == "GEO_FILES_BROKEN":
        if cfg.get("download_geo_if_broken", True):
            if dry_run:
                out["fixed"].append(
                    f"[dry-run] обновление geo-файлов: {cfg.get('geo_update_command')}")
            else:
                ok, detail = _update_geo_files(cfg)
                if ok:
                    out["fixed"].append(f"geo-файлы обновлены ({detail})")
                else:
                    out["errors"].append(f"geo-файлы не обновились: {detail}")
                    # без файлов правила ставить нельзя — xray умрёт
                    return out
        else:
            out["errors"].append("geo-файлы битые, авто-скачивание выключено")
            return out

    # ── Шаг 2: возврат гео-правил ────────────────────────────────────────────
    mode = cfg.get("fix_mode", "patch")
    if report.get("geo_rules", 0) > 0 and verdict == "GEO_FILES_BROKEN":
        # Правила уже в конфиге, файлы починили — рестарт подхватит файлы.
        pass
    elif mode == "rebuild":
        if dry_run:
            out["fixed"].append("[dry-run] полная пересборка конфига (rebuild)")
        else:
            try:
                core = _core_module()
                # Канонический путь меню «Сеть → 1 → 7»: полный state в
                # глобали (с фиксом 13.12.2026 — включая split tunnel),
                # затем единая точка пересборки.
                core._load_state_into_globals()
                try:
                    core._load_split_tunnel_custom()
                except Exception:
                    pass
                core._rebuild_and_restart_xray(
                    "Xray перезапущен — гео-правила split tunneling восстановлены")
                out["fixed"].append("конфиг пересобран, гео-правила в routing")
                out["restarted"] = True
            except Exception as e:
                out["errors"].append(f"rebuild провалился: {e}")
                return out
    else:  # patch — хирургический возврат ТОЛЬКО гео-правил
        if dry_run:
            out["fixed"].append("[dry-run] хирургический патч гео-правил (patch)")
        else:
            try:
                from chimera.modules.split_tunnel import (
                    restore_split_tunnel_geo_if_needed)
                # restore_split_tunnel_geo_if_needed сам выставляет
                # SPLIT_TUNNEL_ENABLED/extras из state/custom перед
                # генерацией правил (не полагается на глобали процесса).
                if restore_split_tunnel_geo_if_needed(silent=False):
                    out["fixed"].append("гео-правила вставлены в routing (patch)")
                else:
                    out["errors"].append(
                        "restore_split_tunnel_geo_if_needed вернул False "
                        "(см. /var/log/chimera.log)")
                    return out
            except Exception as e:
                out["errors"].append(f"patch провалился: {e}")
                return out

    # ── Шаг 3: рестарт ───────────────────────────────────────────────────────
    if not dry_run and cfg.get("restart_xray", True) and not out["restarted"]:
        ok, detail = _restart_xray_and_sync(cfg)
        out["restarted"] = ok
        if ok:
            out["fixed"].append(f"xray перезапущен ({detail})")
        else:
            out["errors"].append(f"рестарт xray: {detail}")

    return out


# ══════════════════════════════════════════════════════════════════════════════
#  Один проход (cron / CLI / TUI)
# ══════════════════════════════════════════════════════════════════════════════
def run_once(mode: str = "check", dry_run: bool = False, reason: str = "manual") -> dict:
    """Один проход гварда. mode='check' — только сверка; mode='fix' —
    сверка + восстановление (по тумблерам конфига). Пишет отчёт в
    geo-guard-last.json, журнал — в chimera-geo-guard.log, TG — при починке
    (или при неудаче, если notify_only_on_fix=False)."""
    cfg = load_cfg()
    _rotate_log(int(cfg.get("log_retention_lines", 2000)))
    rep = check_state(cfg)
    rep["mode"] = mode
    rep["reason"] = reason

    fixed, errors = [], []
    if mode == "fix":
        fix = apply_fix(rep, cfg, dry_run=dry_run)
        fixed, errors = fix.get("fixed", []), fix.get("errors", [])
        # повторная сверка после фикса — честный итог в отчёте
        rep2 = check_state(cfg)
        rep["after_fix"] = {
            "verdict": rep2.get("verdict"),
            "geo_rules": rep2.get("geo_rules", 0),
            "geo_files_ok": rep2.get("geo_files_ok", False),
        }
    rep["fixed"] = fixed
    rep["errors"] = errors

    # ── Журнал ───────────────────────────────────────────────────────────────
    if rep["verdict"] == "OK" and not fixed and not errors:
        # OK-проход: пишем только если выключен тихий режим, ручной запуск
        # или dry-run (посмотреть, что БЫ сделал фикс).
        if (not cfg.get("quiet_when_ok", True)
                or reason != "cron" or dry_run):
            _log("INFO", f"[{reason}] OK: гео-правила в порядке "
                         f"({rep['geo_rules']} шт, файлов ok={rep['geo_files_ok']})")
    else:
        lvl = "ERROR" if errors else "WARN"
        _log(lvl, f"[{reason}] verdict={rep['verdict']}: "
                  + "; ".join(rep["problems"] or ["—"]))
        for f in fixed:
            _log("INFO", f"[{reason}] FIXED: {f}")
        for e in errors:
            _log("ERROR", f"[{reason}] {e}")

    # ── Отчёт на диск ────────────────────────────────────────────────────────
    try:
        GG_DIR.mkdir(parents=True, exist_ok=True)
        GG_LAST_FILE.write_text(json.dumps(rep, indent=2, ensure_ascii=False))
    except Exception:
        pass

    # ── Telegram ─────────────────────────────────────────────────────────────
    if cfg.get("notify_tg", True):
        if fixed:
            lines = ["<b>🛡 Geo Guard</b> — гео-правила восстановлены", ""]
            lines += [f"✅ {f}" for f in fixed]
            if rep.get("after_fix"):
                lines.append(f"Итог: правил {rep['after_fix']['geo_rules']}, "
                             f"verdict={rep['after_fix']['verdict']}")
            lines.append(f"<i>{socket_hostname()} · {reason}</i>")
            _tg_notify("geo_guard", "\n".join(lines))
        elif errors and not cfg.get("notify_only_on_fix", True):
            lines = ["<b>🛡 Geo Guard</b> — проблема НЕ исправлена", ""]
            lines += [f"⚠️ {p}" for p in rep.get("problems", [])]
            lines += [f"❌ {e}" for e in errors]
            lines.append(f"<i>{socket_hostname()} · {reason}</i>")
            _tg_notify("geo_guard", "\n".join(lines))

    return rep


def socket_hostname() -> str:
    try:
        return os.uname().nodename
    except Exception:
        return "node"


# ══════════════════════════════════════════════════════════════════════════════
#  Расписание (cron.d + обёртка — паттерн system_doctor)
# ══════════════════════════════════════════════════════════════════════════════
def is_installed() -> bool:
    return CRON_FILE.exists()


def _installer_root() -> Path:
    """Каталог с main.py (для PYTHONPATH обёртки)."""
    p = Path(__file__).resolve()
    for parent in p.parents:
        if (parent / "main.py").exists():
            return parent
    return Path("/opt/chimera")


def _find_python() -> str:
    return sys.executable or "/usr/bin/python3"


def install(cfg: dict | None = None) -> tuple:
    """Ставит cron-расписание по interval_minutes (режим — auto_fix?fix:check).
    Идемпотентно: повторная установка перезаписывает cron."""
    try:
        cfg = cfg or load_cfg()
        interval = int(cfg.get("interval_minutes", 5))
        mode = "fix" if cfg.get("auto_fix", True) else "check"
        root = _installer_root()
        python = _find_python()

        CRON_SCRIPT.parent.mkdir(parents=True, exist_ok=True)
        CRON_SCRIPT.write_text(f"""#!/bin/bash
# chimera-geo-guard.sh — страж гео-правил split tunneling (Chimera geo_guard)
export PYTHONPATH="{root}:$PYTHONPATH"
{python} -c "
import sys
sys.path.insert(0, '{root}')
from chimera.modules.geo_guard import run_once
run_once(mode='{mode}', reason='cron')
" 2>>/var/log/chimera-geo-guard.log
""", encoding="utf-8")
        CRON_SCRIPT.chmod(0o750)

        CRON_FILE.parent.mkdir(parents=True, exist_ok=True)
        # */N — валидный step-cron для N<=59; для больших интервалов —
        # списком часов (cron шаг по часам), точность до часа.
        if interval <= 59:
            sched = f"*/{interval}"
        else:
            hours = max(1, 1440 // interval)
            sched = f"0 0/{hours}"
        CRON_FILE.write_text(
            "# chimera-geo-guard — страж гео-правил split tunneling (Chimera)\n"
            f"{sched} * * * * root {CRON_SCRIPT} "
            ">>/var/log/chimera-geo-guard.log 2>&1\n",
            encoding="utf-8")
        CRON_FILE.chmod(0o644)
        _log("INFO", f"установлен: cron каждые {interval} мин, режим {mode}")
        return True, (f"Geo Guard установлен: каждые {interval} мин, режим {mode}")
    except Exception as e:
        return False, f"Ошибка установки: {e}"


def uninstall() -> tuple:
    """Снимает расписание (конфиг/отчёты/журнал остаются)."""
    try:
        for p in (CRON_FILE, CRON_SCRIPT):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        _log("INFO", "удалён (cron + обёртка; конфиг и отчёты сохранены)")
        return True, "Geo Guard удалён (конфиг и отчёты сохранены)"
    except Exception as e:
        return False, f"Ошибка удаления: {e}"


# ══════════════════════════════════════════════════════════════════════════════
#  TUI-меню (Диагностика и Мониторинг → GG)
# ══════════════════════════════════════════════════════════════════════════════
def _box(colors: bool = True):
    """Импорт боксов (лениво — cron вообще не тянет рендерер)."""
    from chimera.modules.box_renderer import (
        _box_top, _box_row, _box_sep, _box_bottom, _box_back, _box_ok,
        _box_warn, _box_item,
        GREEN, YELLOW, RED, CYAN, BOLD, DIM, NC, BLUE)
    return dict(_box_top=_box_top, _box_row=_box_row, _box_sep=_box_sep,
                _box_bottom=_box_bottom, _box_back=_box_back, _box_ok=_box_ok,
                _box_warn=_box_warn, _box_item=_box_item,
                GREEN=GREEN, YELLOW=YELLOW, RED=RED, CYAN=CYAN, BOLD=BOLD,
                DIM=DIM, NC=NC, BLUE=BLUE)


def _verdict_label(rep: dict, C: dict) -> str:
    v = rep.get("verdict", "?")
    m = {
        "OK": (C["GREEN"], "ГЕО-ПРАВИЛА В ПОРЯДКЕ"),
        "SPLIT_DISABLED": (C["YELLOW"], "SPLIT TUNNELING ВЫКЛЮЧЕН (норма)"),
        "RULES_MISSING": (C["RED"], "ГЕО-ПРАВИЛ НЕТ — нужен фикс"),
        "GEO_FILES_BROKEN": (C["RED"], "GEO-ФАЙЛЫ БИТЫЕ"),
        "CONFIG_BROKEN": (C["RED"], "CONFIG.JSON НЕ ЧИТАЕТСЯ"),
        "NO_CONFIG": (C["RED"], "CONFIG.JSON ОТСУТСТВУЕТ"),
    }
    color, label = m.get(v, (C["YELLOW"], v))
    return f"{color}{label}{C['NC']}"


def _status_block(C: dict, cfg: dict) -> dict:
    """Рендер статус-панели по свежему check. Возвращает rep для меню."""
    b = _box()
    rep = check_state(cfg)
    st_on = f"{C['GREEN']}ВКЛ{C['NC']}" if cfg.get('enabled') else f"{C['RED']}ВЫКЛ{C['NC']}"
    af_on = f"{C['GREEN']}ВКЛ{C['NC']}" if cfg.get('auto_fix') else f"{C['YELLOW']}ВЫКЛ{C['NC']}"
    should = f"{C['GREEN']}да ({rep.get('split_source')}){C['NC']}" \
        if rep.get("should_be_enabled") else f"{C['YELLOW']}нет{C['NC']}"
    gr = rep.get("geo_rules", 0)
    gr_s = f"{C['GREEN']}{gr}{C['NC']}" if gr > 0 else f"{C['RED']}{gr}{C['NC']}"
    files_ok = rep.get("geo_files_ok", False)
    files_s = f"{C['GREEN']}OK{C['NC']}" if files_ok else f"{C['RED']}БИТЫЕ{C['NC']}"
    installed_s = f"{C['GREEN']}стоит{C['NC']} (каждые {cfg.get('interval_minutes')} мин)" \
        if is_installed() else f"{C['YELLOW']}не стоит{C['NC']}"

    b["_box_top"]("🛡  GEO GUARD — СТРАЖ ГЕО-ПРАВИЛ SPLIT TUNNELING")
    b["_box_row"]()
    b["_box_row"](f"  Статус:      {_verdict_label(rep, C)}")
    b["_box_row"](f"  Гвард:       {st_on} | авто-фикс: {af_on} | "
                  f"режим: {cfg.get('fix_mode')} | расписание: {installed_s}")
    b["_box_row"](f"  Split вкл:   {should} | правил в конфиге: {gr_s} "
                  f"(всего {rep.get('rules_total', 0)})")
    b["_box_row"](f"  Geo-файлы:   {files_s}")
    for name, f in (rep.get("geo_files") or {}).items():
        b["_box_row"](f"    {name}: {f['size'] // 1024} КБ "
                      f"{C['DIM']}(мин. {f['min'] // 1024} КБ){C['NC']}")
    cats = rep.get("geosite_categories") or {}
    if cats:
        cat_s = ", ".join(
            (f"{C['GREEN']}{k}✓{C['NC']}" if v else f"{C['YELLOW']}{k}✗{C['NC']}")
            for k, v in cats.items())
        b["_box_row"](f"  Категории:   {cat_s}")
    for p in rep.get("problems", []):
        b["_box_warn"](f"  {p}")
    return rep


def do_geo_guard_menu() -> None:
    """TUI: статус + действия + настройки (Диагностика → GG)."""
    b = _box()
    C = {k: v for k, v in b.items() if k.isupper()}

    def _pause():
        try:
            input(f"{C['BLUE']}Enter — назад...{C['NC']}")
        except (EOFError, KeyboardInterrupt):
            pass

    while True:
        os.system("clear")
        print()
        cfg = load_cfg()
        _status_block(C, cfg)
        b["_box_sep"]()
        b["_box_row"]()
        b["_box_item"]("1", "🔍 Проверить сейчас (check — только сверка)")
        b["_box_item"]("2", "🔧 Проверить и починить (check + fix)")
        b["_box_item"]("3", "⚙️  Настройки (авто-фикс / режим / интервал / TG)")
        b["_box_item"]("4", "📅 Установить расписание (cron)")
        b["_box_item"]("5", "🗑  Удалить расписание")
        b["_box_item"]("6", "📋 Журнал (последние события)")
        b["_box_item"]("7", "💾 Показать конфиг (geo-guard.json)")
        b["_box_row"]()
        b["_box_back"]()
        b["_box_bottom"]()
        try:
            ch = input(f"{C['CYAN']}Выбор:{C['NC']} ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            break

        if ch == "1":
            os.system("clear")
            print()
            rep = check_state(cfg)
            _status_block(C, cfg)
            b["_box_bottom"]()
            _pause()
        elif ch == "2":
            os.system("clear")
            print()
            rep = run_once(mode="fix", reason="manual")
            _status_block(C, cfg)
            if rep.get("fixed"):
                b["_box_ok"]("  " + "; ".join(rep["fixed"]))
            if rep.get("errors"):
                for e in rep["errors"]:
                    b["_box_warn"](f"  {e}")
            b["_box_bottom"]()
            _pause()
        elif ch == "3":
            _settings_menu()
        elif ch == "4":
            ok, msg = install(cfg)
            (b["_box_ok"] if ok else b["_box_warn"])(f"  {msg}")
            b["_box_bottom"]()
            _pause()
        elif ch == "5":
            ok, msg = uninstall()
            (b["_box_ok"] if ok else b["_box_warn"])(f"  {msg}")
            b["_box_bottom"]()
            _pause()
        elif ch == "6":
            os.system("clear")
            print()
            b["_box_top"]("🛡  GEO GUARD — ЖУРНАЛ")
            try:
                lines = GG_LOG_FILE.read_text(errors="replace").splitlines()
                for ln in lines[-40:]:
                    b["_box_row"](f"  {ln}")
            except Exception:
                b["_box_row"](f"  {C['DIM']}журнал пуст{C['NC']}")
            b["_box_bottom"]()
            _pause()
        elif ch == "7":
            os.system("clear")
            print()
            b["_box_top"]("🛡  GEO GUARD — КОНФИГ")
            for k, v in cfg.items():
                b["_box_row"](f"  {k:24} = {v}")
            b["_box_row"](f"  {C['DIM']}{GG_CONFIG_FILE}{C['NC']}")
            b["_box_bottom"]()
            _pause()
        elif ch in ("q", "0", ""):
            break


def _settings_menu() -> None:
    """Подменю настроек — каждый тумблер гварда, правка с записью в конфиг."""
    b = _box()
    C = {k: v for k, v in b.items() if k.isupper()}

    def _on(v: bool) -> str:
        return f"{C['GREEN']}ВКЛ{C['NC']}" if v else f"{C['YELLOW']}ВЫКЛ{C['NC']}"

    while True:
        os.system("clear")
        print()
        cfg = load_cfg()
        b["_box_top"]("🛡  GEO GUARD — НАСТРОЙКИ")
        b["_box_row"]()
        b["_box_row"](f"  1. Гвард включён:          {_on(cfg['enabled'])}")
        b["_box_row"](f"  2. Авто-фикс:              {_on(cfg['auto_fix'])}")
        b["_box_row"](f"  3. Режим фикса:            {C['BOLD']}{cfg['fix_mode']}{C['NC']} "
                      f"{C['DIM']}(patch=только гео-правила | rebuild=полная пересборка){C['NC']}")
        b["_box_row"](f"  4. Интервал, мин:          {C['BOLD']}{cfg['interval_minutes']}{C['NC']}")
        b["_box_row"](f"  5. Рестарт xray:           {_on(cfg['restart_xray'])} "
                      f"{C['DIM']}(wait {cfg['restart_wait_active']}s){C['NC']}")
        b["_box_row"](f"  6. nginx-синк:             {_on(cfg['nginx_sync'])}")
        b["_box_row"](f"  7. Скачивать битые файлы:  {_on(cfg['download_geo_if_broken'])}")
        b["_box_row"](f"  8. Команда обновления:     {C['BOLD']}{cfg['geo_update_command']}{C['NC']}")
        b["_box_row"](f"  9. TG-уведомления:         {_on(cfg['notify_tg'])} "
                      f"{C['DIM']}(только о фиксах: {_on(cfg['notify_only_on_fix'])}){C['NC']}")
        b["_box_row"](f" 10. Проверять категории:    {_on(cfg['check_geosite_categories'])}")
        b["_box_row"](f" 11. Тихий OK-лог:           {_on(cfg['quiet_when_ok'])}")
        b["_box_row"]()
        b["_box_row"](f"  {C['DIM']}Правка: номер пункта; значение вводится следом.{C['NC']}")
        b["_box_back"]()
        b["_box_bottom"]()
        try:
            ch = input(f"{C['CYAN']}Выбор:{C['NC']} ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            return
        if ch in ("q", "0", ""):
            return

        bool_keys = {
            "1": ("enabled", None), "2": ("auto_fix", None),
            "5": ("restart_xray", None), "6": ("nginx_sync", None),
            "7": ("download_geo_if_broken", None), "10": ("check_geosite_categories", None),
            "11": ("quiet_when_ok", None),
        }
        if ch in bool_keys:
            k = bool_keys[ch][0]
            cfg[k] = not cfg.get(k, False)
            save_cfg(cfg)
            _log("INFO", f"настройка {k} = {cfg[k]} (TUI)")
        elif ch == "3":
            cfg["fix_mode"] = "rebuild" if cfg.get("fix_mode") == "patch" else "patch"
            save_cfg(cfg)
        elif ch == "4":
            try:
                v = int(input(f"{C['CYAN']}Интервал, минут (1-1440):{C['NC']} ").strip())
                cfg["interval_minutes"] = max(1, min(1440, v))
                save_cfg(cfg)
                if is_installed():
                    install(cfg)  # переустановка cron с новым интервалом
            except (ValueError, KeyboardInterrupt, EOFError):
                pass
        elif ch == "8":
            try:
                v = input(f"{C['CYAN']}Команда обновления geo-файлов:{C['NC']} ").strip()
                if v:
                    cfg["geo_update_command"] = v
                    save_cfg(cfg)
            except (KeyboardInterrupt, EOFError):
                pass
        elif ch == "9":
            cfg["notify_tg"] = not cfg.get("notify_tg", True)
            if cfg["notify_tg"]:
                cfg["notify_only_on_fix"] = not cfg.get("notify_only_on_fix", True)
            save_cfg(cfg)


# ══════════════════════════════════════════════════════════════════════════════
#  CLI (main.py --geo-guard*)
# ══════════════════════════════════════════════════════════════════════════════
def cli_main(argv: list) -> int:
    """main.py --geo-guard [menu] | --geo-guard-check | --geo-guard-fix
    | --geo-guard-status | --geo-guard-install | --geo-guard-uninstall
    (опции: --dry-run к fix). Возвращает код выхода: 0=OK, 1=warn, 2=crit."""
    args = list(argv)
    dry = "--dry-run" in args

    def _has(flag: str) -> bool:
        return flag in args

    if _has("--geo-guard-check"):
        rep = run_once(mode="check", reason="cli")
        print(_cli_report(rep))
        return _exit_code(rep)
    if _has("--geo-guard-fix"):
        rep = run_once(mode="fix", dry_run=dry, reason="cli")
        print(_cli_report(rep))
        return _exit_code(rep)
    if _has("--geo-guard-status"):
        rep = check_state()
        print(_cli_report(rep))
        return _exit_code(rep)
    if _has("--geo-guard-install"):
        ok, msg = install()
        print(("[OK] " if ok else "[FAIL] ") + msg)
        return 0 if ok else 1
    if _has("--geo-guard-uninstall"):
        ok, msg = uninstall()
        print(("[OK] " if ok else "[FAIL] ") + msg)
        return 0 if ok else 1
    # без подкоманды — интерактивное меню
    do_geo_guard_menu()
    return 0


def _exit_code(rep: dict) -> int:
    if rep.get("errors"):
        return 2
    v = rep.get("verdict")
    if v in ("RULES_MISSING", "GEO_FILES_BROKEN", "CONFIG_BROKEN", "NO_CONFIG"):
        return 2 if rep.get("mode") == "check" else (0 if rep.get("fixed") else 2)
    return 0


def _cli_report(rep: dict) -> str:
    lines = [f"[Geo Guard] verdict: {rep.get('verdict')} | "
             f"split_source={rep.get('split_source')} | "
             f"geo_rules={rep.get('geo_rules')} "
             f"(всего {rep.get('rules_total')}) | "
             f"geo_files_ok={rep.get('geo_files_ok')}"]
    for p in rep.get("problems", []):
        lines.append("  [PROBLEM] " + p)
    for f in rep.get("fixed", []):
        lines.append("  [FIXED]   " + f)
    for e in rep.get("errors", []):
        lines.append("  [ERROR]   " + e)
    af = rep.get("after_fix")
    if af:
        lines.append(f"  [AFTER]   verdict={af.get('verdict')}, "
                     f"geo_rules={af.get('geo_rules')}")
    return "\n".join(lines)


if __name__ == "__main__":  # прямой запуск для отладки
    sys.exit(cli_main(sys.argv[1:]))
