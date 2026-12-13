"""Пакет тестов Химеры.

Env-изоляция прод-деревьев (/var/lib/xray-installer, /etc/xray, ...)
ставится ДО импорта любого tests.test_* модуля — тесты видят ту же
«чистую среду», под которую писались (см. tests/_env_isolation.py).

Режимы CHIMERA_TEST_ISOLATE:
  • "1" — принудительно включить (канон CI: scripts/ci_suite.sh);
  • "0" — принудительно выключить (явный opt-out);
  • НЕ ЗАДАНО — АВТО-РЕЖИМ: включается сам при запуске раннером
    (pytest/unittest в sys.modules). Инцидент 13.12.2026 (каскадная
    entry-нода): «голый» регрессионный прогон на живой ноде БЕЗ
    изоляции — сценарии полного цикла users_watchdog/fw_guard дошли
    до реального Telegram-транспорта (chimera._core импортировался и
    прочитал живой telegram.json) и уведомили чат владельца
    фикстурным контентом (12 фиктивных алертов). Класс «прогон без
    изоляции» закрыт навсегда: раннер = изоляция по умолчанию.
    Env-переменная при этом экспортируется в окружение, чтобы
    САБПРОЦЕССЫ тестов (tests/_ci_site/sitecustomize.py) наследовали
    ту же изоляцию — ровно как в каноническом CI.
"""
import os as _os
import sys as _sys

_mode = _os.environ.get("CHIMERA_TEST_ISOLATE", "")
_auto = _mode not in ("0", "1") and (
    "pytest" in _sys.modules or "unittest" in _sys.modules)

if _mode == "1" or _auto:
    if _auto:
        # наследие сабпроцессов (sitecustomize смотрит ту же переменную)
        _os.environ["CHIMERA_TEST_ISOLATE"] = "1"
    try:
        from . import _env_isolation as _env_isolation_mod
        _env_isolation_mod.install()
    except Exception:  # pragma: no cover — изоляция не должна ломать сбор тестов
        pass
