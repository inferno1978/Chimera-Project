"""
chimera/modules/split_tunnel.py
───────────────────────────────────────────────────────────────────────────────
Раздельное туннелирование (split tunneling) — заблокированные в РФ ресурсы
идут через VPN (exit-нода), остальной трафик (банки, маркетплейсы,
госсервисы) — напрямую.

Содержит 8 функций, вынесенных из _core.py:

  • ``prompt_split_tunnel()``                       — интерактивный опрос
    при первичной установке (включить split tunnel, добавить домены/IP).
  • ``_save_split_tunnel_custom()`` / ``_load_split_tunnel_custom()``` —
    persistence-слой: JSON-файл ``/etc/xray/split_tunnel_custom.json``.
  • ``build_split_tunnel_routing_rules(...)``       — формирует routing
    rules для Xray (пользовательские домены/IP + geosite:category-ru /
    geoip:ru через ``direct``, остальное → exit-нода).
  • ``_xray_count_ru_subnet_rules()``               — счётчик правил
    ru_subnets_ripe в config.json (для статуса меню).
  • ``_show_xray_routing_rules()``                  — просмотр всех
    routing-правил Xray в рамке.
  • ``do_manage_split_tunnel()``                    — меню управления из
    главного меню (включить/выключить, добавить/очистить, обновить
    geo-файлы, применить, просмотреть правила).
  • ``_apply_split_tunnel_config_from_state()``     — пересоздаёт config.json
    с актуальными настройками split tunneling (загружает state.json +
    custom.json, мутирует глобали ядра, вызывает _rebuild_and_restart_xray).

Точки входа из _core.py:
    from chimera.modules.split_tunnel import (
        prompt_split_tunnel, _save_split_tunnel_custom, _load_split_tunnel_custom,
        build_split_tunnel_routing_rules, _xray_count_ru_subnet_rules,
        _show_xray_routing_rules, do_manage_split_tunnel,
        _apply_split_tunnel_config_from_state,
    )

Глобалы ядра (SPLIT_TUNNEL_ENABLED / SPLIT_TUNNEL_EXTRA_DOMAINS /
SPLIT_TUNNEL_EXTRA_IPS, а также INSTALL_MODE / PROTOCOL_MODE / PARAM_* /
CHAIN_* / AWG_EXIT_ENABLED в _apply_split_tunnel_config_from_state)
мутируются через ``setattr(core, "X", value)`` — это сохраняет ту же
семантику, что и ``global X; X = value``, поскольку ``_core`` и есть сам
модуль ядра. Каноническое хранилище этих глобалей остаётся в _core.py.

Доступ к helpers ядра (``_box_*``, цвета, ``warn``/``info``/``success``,
``_rebuild_and_restart_xray``, ``download_geo_files``, ``STATE_FILE``,
``GEOSITE_DAT``/``GEOIP_DAT``, ``SPLIT_TUNNEL_CUSTOM_FILE``) — через
importlib (lazy binding), как и в других извлечённых модулях
(warp.py, reconfigure.py, standalone_screens.py и т.д.).
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from chimera.modules.geo_mirrors import MIN_SIZES


# =============================================================================
#  ОТЛОЖЕННАЯ ПРИВЯЗКА К ЯДРУ (_core.py)
# =============================================================================
def _core_module():
    """Возвращает модуль chimera._core, импортируя его лениво.

    При запуске через cron (python -c 'from ... import ...') модуль ещё не
    загружен — importlib полноценно его импортирует. При вызове из
    интерактивного инсталлятора модуль уже в sys.modules — это просто lookup.
    """
    import importlib
    return importlib.import_module("chimera._core")


# =============================================================================
#  ВСПОМОГАТЕЛЬНАЯ: проверка geo-файлов во всех директориях Xray
# =============================================================================

# ── РЕАЛЬНЫЙ порядок поиска geo-файлов Xray-core ─────────────────────────
# ПРОВЕРЕНО по исходникам Xray-core (common/platform/others.go, GetAssetLocation):
#   1. env  xray.location.asset (или XRAY_LOCATION_ASSET)
#   2. каталог БИНАРНИКА (/usr/local/bin — где живёт бинарник Chimera)
#   3. /usr/local/share/xray/
#   4. /usr/share/xray/
#   5. /opt/share/xray/
# ВАЖНО:
#   • /etc/xray в списке ПОИСКА ОТСУТСТВУЕТ;
#   • поле routing.geoDataBasePath в config.json Xray-core НЕ ПОДДЕРЖИВАЕТ
#     и молча игнорирует (оно появилось в проекте по ошибке);
#   • эмпирика: конфиг с geosite:category-ru при отсутствии geosite.dat
#     в пути поиска → xray exit 23; в юните стоит RestartPreventExitStatus=23
#     → служба ОСТАЁТСЯ МЁРТВОЙ → порт 443 закрыт → «i/o timeout» ЛЮБОГО
#     подключения (клиент видит полностью мёртвый сервер).
# Каноническое хранилище Chimera — /etc/xray (сюда пишут все загрузчики),
# поэтому юнит выставляет Environment=xray.location.asset=/etc/xray
# (create_xray_service), а _geo_files_available ЗЕРКАЛИТ файлы в
# /usr/local/share/xray — для юнитов без env и для ручных запусков.
XRAY_REAL_ASSET_DIRS = [
    Path("/usr/local/share/xray"),   # путь поиска №3 Xray-core
    Path("/usr/share/xray"),         # путь поиска №4
    Path("/opt/share/xray"),         # путь поиска №5
]


def _mirror_geo_to_share_dir(geosite_src: Path, geoip_src: Path) -> bool:
    """зеркалит канонические geo-файлы в /usr/local/share/xray
    РЕАЛЬНЫЙ путь поиска Xray-core (когда env xray.location.asset не задан).

    Гарантирует, что файл, который ПРОВЕРЯЕТ проект (grep по /etc/xray),
    и файл, который ЗАГРУЖАЕТ Xray (/usr/local/share/xray), — идентичны.
    Инцидент: /etc/xray содержал runetfreedom-geosite (73 МБ, с
    категорией ru-available-only-inside), а /usr/local/share/xray — стоковый
    geosite.dat из zip XTLS (без категории) → правило добавлено по grep'у
    /etc/xray → Xray загрузил стоковый файл → «code not found in
    geosite.dat» → exit 23 → служба мертва → ВЕСЬ каскадный режим
    «не работает, i/o timeout» (в Режиме A без split geo-правил нет —
    потому Режим A и работал).
    """
    import shutil
    mirrored = False
    share_dir = XRAY_REAL_ASSET_DIRS[0]
    try:
        share_dir.mkdir(parents=True, exist_ok=True)
        for src in (geosite_src, geoip_src):
            dst = share_dir / src.name
            need_copy = True
            if dst.exists():
                try:
                    if dst.stat().st_size == src.stat().st_size:
                        need_copy = False
                except Exception:
                    need_copy = True
            if need_copy:
                shutil.copy2(str(src), str(dst))
                try:
                    dst.chmod(0o644)
                except Exception:
                    pass
                mirrored = True
    except Exception:
        pass
    return mirrored


def strip_geo_rules(config: dict) -> bool:
    """удаляет из routing.rules правила с geosite:/geoip: ссылками и
    geoDataBasePath. Возвращает True если что-то удалено.

    ПОЧЕМУ: если geosite.dat/geoip.dat не загрузились (нет в пути поиска
    Xray, битые, стоковые без нужной категории) — Xray ОТКАЗЫВАЕТСЯ
    СТАРТОВАТЬ (exit 23; RestartPreventExitStatus=23 → служба мертва,
    порт 443 закрыт, ВСЕ клиенты получают i/o timeout). Деградация
    «geo-правила выключены, Xray жив» лучше мёртвого сервера: весь
    трафик идёт через exit-ноду (или direct в Режиме A) — туннель жив.
    Вызывается генераторами при провале `xray run -test`.
    """
    routing = config.get("routing")
    if not isinstance(routing, dict):
        return False
    changed = False

    def _has_geo_ref(obj) -> bool:
        if isinstance(obj, str):
            return obj.startswith("geosite:") or obj.startswith("geoip:")
        if isinstance(obj, list):
            return any(_has_geo_ref(x) for x in obj)
        return False

    rules = routing.get("rules")
    if isinstance(rules, list):
        kept = []
        for r in rules:
            if isinstance(r, dict) and (_has_geo_ref(r.get("domain"))
                                        or _has_geo_ref(r.get("ip"))):
                changed = True
                continue
            kept.append(r)
        routing["rules"] = kept
    if "geoDataBasePath" in routing:
        routing.pop("geoDataBasePath")
        changed = True
    return changed


def restore_split_tunnel_geo_if_needed(silent: bool = False) -> bool:
    """Восстанавливает гео-правила split tunneling в config.json, если
    split включён (state/custom), а гео-правил (geosite:/geoip:) в routing
    нет. Компаньон strip_geo_rules: strip вырезает правила как аварийный
    failsafe (мёртвый Xray хуже деградировавшего), restore — возвращает их
    обратно, когда условия позволяют.

    ВЫЗЫВАЕТСЯ ИЗ:
      - _core._rebuild_and_restart_xray (restore-семья: пользователи →
        RIPE → AS-direct → GEO → YouTube → …) — закрывает класс «генератор
        в свежем процессе не знал про включённый split tunnel»;
      - geo_guard (крон-страж «Диагностика → GG», fix_mode=patch) — ловит
        пропажу гео-правил из ЛЮБОГО источника (geo-self-heal strip,
        чужие скрипты, ручные правки).

    БЕЗОПАСНОСТЬ:
      • сначала выставляет SPLIT_TUNNEL_ENABLED/extras из state/custom —
        не полагается на глобали вызывающего процесса;
      • требует живые geo-файлы (_geo_files_available + MIN_SIZES) —
        правила без файлов = мёртвый xray (exit 23);
      • валидирует конфиг `xray run -test` на ВРЕМЕННОМ файле ДО записи:
        живой config.json не может быть сломан restore'ом (провал теста →
        откат, warn, False);
      • НЕ рестартит xray — рестарт делает вызывающий (как у
        _ru_subnets_restore_if_needed).

    Возвращает True если гео-правила вставлены хотя бы в один конфиг.
    """
    import tempfile
    import subprocess
    core = _core_module()
    CONFIG_DIR              = core.CONFIG_DIR
    STATE_FILE              = core.STATE_FILE
    SPLIT_TUNNEL_CUSTOM_FILE = core.SPLIT_TUNNEL_CUSTOM_FILE
    XRAY_BIN                = getattr(core, "XRAY_BIN", Path("/usr/local/bin/xray"))
    AWG_EXIT_ENABLED        = getattr(core, "AWG_EXIT_ENABLED", False)
    _set_config_owner       = core._set_config_owner
    info = (lambda m: None) if silent else core.info
    warn = (lambda m: None) if silent else core.warn

    # ── 1. Должен ли split tunneling быть включён (custom = live-истина) ──
    _enabled, _src = False, "none"
    if SPLIT_TUNNEL_CUSTOM_FILE.exists():
        try:
            _custom = json.loads(SPLIT_TUNNEL_CUSTOM_FILE.read_text())
            _enabled, _src = bool(_custom.get("enabled", False)), "custom"
            _extra_d = list(_custom.get("extra_domains", []) or [])
            _extra_i = list(_custom.get("extra_ips", []) or [])
        except Exception:
            _custom = None
    if _src == "none":
        try:
            if STATE_FILE.exists():
                _st = json.loads(STATE_FILE.read_text())
                _enabled, _src = bool(_st.get("split_tunnel", False)), "state"
                _extra_d = list(_st.get("split_extra_domains", []) or [])
                _extra_i = list(_st.get("split_extra_ips", []) or [])
        except Exception:
            pass
    if not _enabled:
        return False  # split выключен осознанно — гео-правил быть не должно

    # ── 2. Geo-файлы обязаны быть живыми (иначе правила уронят xray) ──────
    if not _geo_files_available(auto_copy=True):
        warn("Geo-restore: geo-файлы не найдены — восстановление пропущено "
             "(обновите: Настройки сети → 1 → 6)")
        return False
    try:
        from chimera.modules.geo_mirrors import MIN_SIZES as _MIN_SIZES
        if (Path(core.GEOSITE_DAT).stat().st_size < _MIN_SIZES["geosite.dat"]
                or Path(core.GEOIP_DAT).stat().st_size < _MIN_SIZES["geoip.dat"]):
            warn("Geo-restore: geo-файлы слишком малы (усечённая копия?) — "
                 "восстановление пропущено")
            return False
    except Exception:
        pass  # пороги недоступны — решение по _geo_files_available выше

    # ── 3. Выставляем глобали ядра (fresh-процесс: были False) ────────────
    setattr(core, "SPLIT_TUNNEL_ENABLED", True)
    try:
        core.SPLIT_TUNNEL_EXTRA_DOMAINS[:] = _extra_d
        core.SPLIT_TUNNEL_EXTRA_IPS[:] = _extra_i
    except Exception:
        setattr(core, "SPLIT_TUNNEL_EXTRA_DOMAINS", _extra_d)
        setattr(core, "SPLIT_TUNNEL_EXTRA_IPS", _extra_i)

    written: set = set()
    ok = False
    for cfg_path in (CONFIG_DIR / "config.json",
                     Path("/usr/local/etc/xray/config.json")):
        if not cfg_path.exists():
            continue
        try:
            real = str(cfg_path.resolve())
        except Exception:
            real = str(cfg_path)
        if real in written:
            continue
        written.add(real)
        try:
            cfg     = json.loads(cfg_path.read_text())
            routing = cfg.setdefault("routing", {})
            rules   = routing.setdefault("rules", [])
            outbounds = cfg.setdefault("outbounds", [])

            # Уже есть гео-правила → идемпотентность. Детектор — ТОЛЬКО
            # geosite:/geoip: в routing.rules (geoDataBasePath не в счёт:
            # он остаётся в конфиге и после strip_geo_rules-фолбэка, когда
            # самих правил уже нет — и не должен блокировать восстановление).
            def _has_geo_ref(o):
                if isinstance(o, str):
                    return o.startswith("geosite:") or o.startswith("geoip:")
                if isinstance(o, list):
                    return any(_has_geo_ref(x) for x in o)
                return False
            if any(isinstance(r, dict) and (_has_geo_ref(r.get("domain"))
                                            or _has_geo_ref(r.get("ip")))
                   for r in rules):
                continue  # уже на месте (генератор успел) — тихий no-op

            # Теги как в generate_xray_config_chain_entry_multi:
            # AWG: РФ → direct-local (без fwmark), остальное → direct (awg0);
            # классика: РФ → direct, остальное → chain-balancer/chain-exit-1.
            balancers = bool(routing.get("balancers"))
            if AWG_EXIT_ENABLED:
                direct_t = "direct-local"
                proxy_t  = "direct"
                if not any(ob.get("tag") == "direct-local" for ob in outbounds):
                    from chimera.modules.domain_strategy import make_freedom_outbound
                    outbounds.insert(0, make_freedom_outbound("direct-local", "UseIPv4"))
                    info("Geo-restore: добавлен outbound direct-local (AWG)")
            else:
                direct_t = "direct"
                _svc = {"direct", "direct-local", "BLOCK", "block",
                        "xray-stats-api", "blackhole"}
                proxy_t = "chain-balancer" if balancers else next(
                    (ob.get("tag") for ob in outbounds
                     if ob.get("tag") and ob.get("tag") not in _svc), "direct")
                if not any(ob.get("tag") == "direct" for ob in outbounds):
                    outbounds.append({"protocol": "freedom", "tag": "direct"})

            st_rules = build_split_tunnel_routing_rules(
                proxy_tag=proxy_t, direct_tag=direct_t)
            if not st_rules:
                warn("Geo-restore: генератор не вернул правил (geo-файлы?)")
                continue

            # Валидация кандидата на ВРЕМЕННОМ файле — живой конфиг неприкосновенен
            cfg_test = json.loads(json.dumps(cfg))
            cfg_test["routing"]["rules"] = st_rules + cfg_test["routing"]["rules"]
            cfg_test["routing"]["geoDataBasePath"] = str(CONFIG_DIR)
            _tmp = None
            try:
                with tempfile.NamedTemporaryFile(
                        mode="w", suffix=".json", delete=False,
                        prefix="geo-restore-") as _tf:
                    _tf.write(json.dumps(cfg_test, indent=2, ensure_ascii=False))
                    _tmp = _tf.name
                r = subprocess.run(
                    [str(XRAY_BIN), "run", "-test", "-config", _tmp],
                    capture_output=True, text=True, timeout=60)
                if r.returncode != 0:
                    warn(f"Geo-restore: xray -test провалился на кандидате — "
                         f"живой конфиг НЕ тронут ({(r.stderr or '')[-200:]})")
                    continue
            finally:
                if _tmp:
                    try:
                        os.unlink(_tmp)
                    except OSError:
                        pass

            routing["rules"] = st_rules + rules
            routing["geoDataBasePath"] = str(CONFIG_DIR)
            cfg_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False))
            _set_config_owner(cfg_path)
            info(f"Geo-restore: {len(st_rules)} гео-правил восстановлено в "
                 f"{cfg_path} (src={_src}, direct={direct_t}, proxy={proxy_t})")
            ok = True
        except Exception as e:
            warn(f"Geo-restore: ошибка патча {cfg_path}: {e}")
    return ok


def _geo_files_available(auto_copy: bool = True) -> bool:
    """Проверяет наличие geosite.dat и geoip.dat в директориях где Xray
    их ищет. Возвращает True если оба файла найдены.

     добавлено логирование для диагностики — если функция возвращает
    False, выводит какой именно файл не найден и в каких директориях искали.
    """
    import shutil
    core = _core_module()
    GEOSITE_DAT = core.GEOSITE_DAT  # /etc/xray/geosite.dat
    GEOIP_DAT   = core.GEOIP_DAT    # /etc/xray/geoip.dat
    warn        = core.warn

    lookup_dirs = [
        Path("/usr/local/share/xray"),
        Path("/etc/xray"),
        Path("/usr/local/etc/xray"),
    ]

    def _find(name: str) -> Path | None:
        """Ищет файл по всем lookup_dirs, возвращает первый найденный путь."""
        for d in lookup_dirs:
            p = d / name
            if p.exists() and p.stat().st_size > 0:
                return p
        return None

    geosite_src = _find("geosite.dat")
    geoip_src   = _find("geoip.dat")

    if not geosite_src or not geoip_src:
        #  диагностическое сообщение — какой файл отсутствует.
        missing = []
        if not geosite_src:
            missing.append("geosite.dat")
        if not geoip_src:
            missing.append("geoip.dat")
        warn(f"Geo-файлы не найдены: {', '.join(missing)}. "
             f"Искали в: {', '.join(str(d) for d in lookup_dirs)}. "
             f"Обновите: Настройки сети → 1 (Split Tunneling) → 6 (Обновить).")
        return False

    # Если файлы найдены но НЕ в /etc/xray/ — копируем туда (каноническое
    # хранилище; юнит указывает xray.location.asset=/etc/xray).
    if auto_copy and geosite_src != GEOSITE_DAT:
        try:
            GEOSITE_DAT.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(str(geosite_src), str(GEOSITE_DAT))
        except Exception:
            pass
    if auto_copy and geoip_src != GEOIP_DAT:
        try:
            GEOIP_DAT.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(str(geoip_src), str(GEOIP_DAT))
        except Exception:
            pass

    # зеркалим канонические копии в /usr/local/share/xray — РЕАЛЬНЫЙ
    # путь поиска Xray-core для юнитов без xray.location.asset. Поле
    # geoDataBasePath Xray игнорирует, /etc/xray сам по себе НЕ ищется.
    if auto_copy:
        try:
            _gs = GEOSITE_DAT if GEOSITE_DAT.exists() else geosite_src
            _gi = GEOIP_DAT if GEOIP_DAT.exists() else geoip_src
            if _mirror_geo_to_share_dir(_gs, _gi):
                getattr(core, "info", lambda msg: None)(
                    "Geo: файлы зеркалированы в /usr/local/share/xray "
                    "(реальный путь поиска Xray-core)")
        except Exception:
            pass

    return True


def _geosite_has_category(category: str) -> bool:
    """Проверяет что geosite.dat содержит указанную категорию.

    Использует grep по бинарному содержимому файла (как _xray_geo_is_runetfreedom
    в xray_install.py). Это единственный надёжный способ — Xray падает при
    старте если правило ссылается на несуществующую категорию.

    Ищет во всех директориях где Xray может искать geo-файлы.

     FIX: добавлен флаг -i (case-insensitive). Теги в geosite.dat
    хранятся в ВЕРХНЕМ регистре (CATEGORY-RU), а мы передаём строчные
    (category-ru). Без -i grep не находил существующие категории →
    правила geosite:category-ru терялись даже с валидным geosite.dat.
    """
    if not category:
        return False
    # Нормализуем: geosite:category-ru → category-ru
    cat = category.replace("geosite:", "").strip()
    if not cat:
        return False
    import subprocess as _sp
    # Xray ищет geo-файлы в нескольких местах.
    candidates = [
        Path("/etc/xray/geosite.dat"),
        Path("/usr/local/share/xray/geosite.dat"),
        Path("/usr/local/etc/xray/geosite.dat"),
    ]
    for p in candidates:
        if not p.exists():
            continue
        try:
            # -i = case-insensitive (теги в geosite.dat в ВЕРХНЕМ регистре).
            # -a = treat binary file as text (geosite.dat — protobuf binary).
            # -F = fixed string (не regex).
            # -q = quiet (только exit code).
            r = _sp.run(
                ["grep", "-qaFi", cat, str(p)],
                capture_output=True,
            )
            if r.returncode == 0:
                return True
        except Exception:
            pass
    return False


# =============================================================================
#  ИНТЕРАКТИВНЫЙ ОПРОС ПРИ УСТАНОВКЕ
# =============================================================================
def prompt_split_tunnel() -> None:
    """Интерактивный опрос о раздельном туннелировании."""
    core = _core_module()
    _box_top    = core._box_top
    _box_row    = core._box_row
    _box_bottom = core._box_bottom
    _box_item   = core._box_item
    CYAN   = core.CYAN
    NC     = core.NC
    DIM    = core.DIM
    RED    = core.RED
    info    = core.info
    warn    = core.warn
    success = core.success

    _box_top("РАЗДЕЛЬНОЕ ТУННЕЛИРОВАНИЕ (SPLIT TUNNELING)")
    _box_row(f"  Заблокированные в РФ ресурсы → через VPN (Exit Node)")
    _box_row(f"  Остальной трафик (банки, маркетплейсы, госсервисы) → прямо")
    _box_row(f"  Списки geosite/geoip: runetfreedom (github)")
    _box_bottom()
    print()
    _box_top(f"Включить раздельное туннелирование?")
    _box_item("Y", f"Да — заблокированное через VPN, остальное напрямую")
    _box_item("N", f"Нет — весь трафик через VPN (текущее поведение)")
    _box_row()
    _box_row(f"  {RED}⚠ Нужно только в Режиме B (каскад): не-RU трафик идёт{NC}")
    _box_row(f"  {RED}  на exit-ноду, которой в Режиме A нет.{NC}")
    _box_bottom()

    while True:
        try:
            choice = input(f"{CYAN}Выбор [Y/N]: {NC}").strip().lower()
        except KeyboardInterrupt:
            print()
            raise
        if choice in ('y', 'д'):
            setattr(core, "SPLIT_TUNNEL_ENABLED", True)
            break
        elif choice in ('n', 'н', ''):
            setattr(core, "SPLIT_TUNNEL_ENABLED", False)
            info("Раздельное туннелирование отключено — весь трафик через VPN")
            return
        warn("Введите Y или N")

    success("Раздельное туннелирование включено")
    print()

    # Предложение добавить домены вручную
    print(f"{CYAN}Добавить домены/IP вручную для туннелирования (через VPN)?{NC}")
    print(f"  {DIM}Например: blocked-site.com, 203.0.113.0/24{NC}")
    print(f"  {DIM}Введите домены/IP через запятую, или нажмите Enter для пропуска:{NC}")
    print()

    try:
        extra_raw = input(f"{CYAN}Дополнительные домены/IP:{NC} ").strip()
    except KeyboardInterrupt:
        print()
        raise
    if extra_raw:
        # Списки хранятся в ядре; мутируем их по ссылке (in-place append).
        SPLIT_TUNNEL_EXTRA_DOMAINS = getattr(core, "SPLIT_TUNNEL_EXTRA_DOMAINS", [])
        SPLIT_TUNNEL_EXTRA_IPS     = getattr(core, "SPLIT_TUNNEL_EXTRA_IPS",     [])
        for entry in extra_raw.split(','):
            entry = entry.strip()
            if not entry:
                continue
            # Определяем: это IP/CIDR или домен
            if re.match(r'^\d+\.\d+\.\d+\.\d+', entry) or re.match(r'^[0-9a-fA-F:]+/', entry):
                SPLIT_TUNNEL_EXTRA_IPS.append(entry)
            else:
                SPLIT_TUNNEL_EXTRA_DOMAINS.append(entry)

        if SPLIT_TUNNEL_EXTRA_DOMAINS:
            success(f"Добавлено доменов: {len(SPLIT_TUNNEL_EXTRA_DOMAINS)}: "
                    f"{', '.join(SPLIT_TUNNEL_EXTRA_DOMAINS[:5])}"
                    f"{'...' if len(SPLIT_TUNNEL_EXTRA_DOMAINS) > 5 else ''}")
        if SPLIT_TUNNEL_EXTRA_IPS:
            success(f"Добавлено IP/CIDR: {len(SPLIT_TUNNEL_EXTRA_IPS)}: "
                    f"{', '.join(SPLIT_TUNNEL_EXTRA_IPS[:5])}"
                    f"{'...' if len(SPLIT_TUNNEL_EXTRA_IPS) > 5 else ''}")

    _save_split_tunnel_custom()


# =============================================================================
#  PERSISTENCE: СОХРАНЕНИЕ / ЗАГРУЗКА ПОЛЬЗОВАТЕЛЬСКИХ ДОБАВОК
# =============================================================================
def _save_split_tunnel_custom() -> None:
    """Сохраняет пользовательские дополнения в JSON-файл."""
    core = _core_module()
    SPLIT_TUNNEL_CUSTOM_FILE   = core.SPLIT_TUNNEL_CUSTOM_FILE
    warn = core.warn
    try:
        SPLIT_TUNNEL_CUSTOM_FILE.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "enabled":        getattr(core, "SPLIT_TUNNEL_ENABLED",       False),
            "extra_domains":  getattr(core, "SPLIT_TUNNEL_EXTRA_DOMAINS", []),
            "extra_ips":      getattr(core, "SPLIT_TUNNEL_EXTRA_IPS",     []),
            "updated_at":     datetime.now(timezone.utc).isoformat(),
        }
        SPLIT_TUNNEL_CUSTOM_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False))
        SPLIT_TUNNEL_CUSTOM_FILE.chmod(0o640)
    except Exception as e:
        warn(f"Не удалось сохранить пользовательские настройки split tunnel: {e}")


def _load_split_tunnel_custom() -> None:
    """Загружает пользовательские дополнения из JSON-файла."""
    core = _core_module()
    SPLIT_TUNNEL_CUSTOM_FILE = core.SPLIT_TUNNEL_CUSTOM_FILE
    warn = core.warn
    if not SPLIT_TUNNEL_CUSTOM_FILE.exists():
        return
    try:
        data = json.loads(SPLIT_TUNNEL_CUSTOM_FILE.read_text())
        setattr(core, "SPLIT_TUNNEL_ENABLED",       data.get("enabled", False))
        setattr(core, "SPLIT_TUNNEL_EXTRA_DOMAINS", data.get("extra_domains", []))
        setattr(core, "SPLIT_TUNNEL_EXTRA_IPS",     data.get("extra_ips", []))
    except Exception as e:
        warn(f"Не удалось загрузить настройки split tunnel: {e}")


# =============================================================================
#  ФОРМИРОВАНИЕ ROUTING-ПРАВИЛ XRAY
# =============================================================================

# Домены IP-проверок — всегда идут напрямую (через entry-IP) в AWG-режиме,
# чтобы пользователь мог проверить работу туннеля: 2ip.ru покажет entry-IP,
# а speedtest.net — exit-IP. Без этого правила 2ip.ru уходит через awg0
# (exit-VPS) и показывает exit-IP, что не позволяет отличить "туннель работает"
# от "туннель не работает".
IP_CHECK_DOMAINS = [
    "domain:2ip.ru",
    "domain:2ip.io",
    "domain:myip.ru",
    "domain:whoer.net",
]

# Известные IP-адреса IP-проверочных доменов.
# Нужны для случая, когда клиентский TUN-резолвер (sing-box/Nekobox в TUN-режиме)
# сам резолвит DNS (через DoT/DoH к 1.1.1.1:853) и отправляет на сервер уже IP,
# а не домен. В этом случае domain-правило не срабатывает — нужно IP-правило.
# Xray требует, чтобы domain и ip были в РАЗНЫХ правилах (в одном правиле они
# объединяются логическим AND — никогда не сработает).
# Список может устареть (IP-проверочные сервисы меняют адреса), но для базовой
# диагностики этого достаточно. При устаревании IP — domain-правило всё равно
# работает для клиентов, которые не резолвят DNS сами (Proxy-режим).
IP_CHECK_IPS = [
    # 2ip.ru (Hetzner, DE — но сайт считается "псевдо-РФ" по аудитории)
    "188.40.167.82",
]


def build_awg_ip_check_rule(direct_tag: str = "direct-local") -> list:
    """Возвращает список routing rules для IP-проверочных доменов → direct-local.

    Возвращает СПИСОК из 1-2 правил (не dict!):
      1. domain-правило — для клиентов, которые отправляют домен (Proxy-режим)
      2. ip-правило — для клиентов, которые сами резолвят DNS (TUN-режим с DoT)

    В AWG-режиме эти домены/IP должны идти напрямую (через entry-IP), а не через
    exit-туннель. Применяется ВСЕГДА при AWG_EXIT_ENABLED=True, независимо от
    SPLIT_TUNNEL_ENABLED — это базовая диагностика туннеля.

    Возвращает list (не dict) — вызывающий код должен делать extend/+=, не insert.
    """
    rules = [{
        "type":        "field",
        "domain":      list(IP_CHECK_DOMAINS),
        "outboundTag": direct_tag,
        "comment":     "awg: IP-проверочные домены напрямую (без туннеля)",
    }]
    if IP_CHECK_IPS:
        rules.append({
            "type":        "field",
            "ip":          list(IP_CHECK_IPS),
            "outboundTag": direct_tag,
            "comment":     "awg: IP-проверочные IP напрямую (TUN-резолвер на клиенте)",
        })
    return rules


def build_split_tunnel_routing_rules(
    proxy_tag: str = "direct",
    direct_tag: str = "direct",
) -> list[dict]:
    """
    Формирует routing rules для split tunneling.
    proxy_tag  — тег outbound, через который идёт заблокированный трафик
    direct_tag — тег outbound для незаблокированного трафика (прямой)

    В Режиме A (одиночный сервер): весь трафик уже пришёл через VPN-туннель,
    поэтому для выхода используется "direct" — сервер сам маршрутизирует.
    В Режиме B (каскад): proxy_tag указывает на exit-ноду за рубежом.
    """
    core = _core_module()
    GEOSITE_DAT = core.GEOSITE_DAT
    GEOIP_DAT   = core.GEOIP_DAT
    warn        = core.warn

    SPLIT_TUNNEL_ENABLED       = getattr(core, "SPLIT_TUNNEL_ENABLED",       False)
    SPLIT_TUNNEL_EXTRA_DOMAINS = getattr(core, "SPLIT_TUNNEL_EXTRA_DOMAINS", [])
    SPLIT_TUNNEL_EXTRA_IPS     = getattr(core, "SPLIT_TUNNEL_EXTRA_IPS",     [])

    if not SPLIT_TUNNEL_ENABLED:
        return []

    geo_files_ok = _geo_files_available(auto_copy=True)
    rules: list[dict] = []

    # --- Пользовательские домены (наивысший приоритет) ---
    if SPLIT_TUNNEL_EXTRA_DOMAINS:
        rules.append({
            "type":        "field",
            "domain":      SPLIT_TUNNEL_EXTRA_DOMAINS,
            "outboundTag": proxy_tag,
            "comment":     "split_tunnel: пользовательские домены",
        })

    # --- Пользовательские IP/CIDR ---
    if SPLIT_TUNNEL_EXTRA_IPS:
        rules.append({
            "type":        "field",
            "ip":          SPLIT_TUNNEL_EXTRA_IPS,
            "outboundTag": proxy_tag,
            "comment":     "split_tunnel: пользовательские IP",
        })

    if geo_files_ok:
        # --- Явные домены IP-проверок и РФ — ВСЕГДА через direct (наивысший приоритет) ---
        # ВАЖНО: российские домены/IP идут первыми — первое совпадение побеждает.
        # Xray применяет правила в порядке списка.
        #
        # v4.25 FIX: проверяем наличие каждой geosite-категории перед добавлением.
        # Раньше geosite:ru-available-only-inside добавлялся без проверки —
        # если geosite.dat старый или от другого источника (не runetfreedom),
        # Xray падал при старте с "code not found in geosite.dat".
        #
        #  REVERT (2026-07-22): категория ru-available-only-inside
        # ВОЗВРАЩЕНА. Коммит a9c7377 удалил её на основе проверки протухшего
        # geosite.dat (10 МБ, ~200 дней) — файл был с того времени, когда
        # категория ещё не появилась в апстриме. После фиксов хардкоженных
        # порогов в cron-скрипте (a20c0f1) и sha256-верификации (e90f255)
        # проблема устаревших файлов решена. Поверено на свежескачанном
        # напрямую с raw.githubusercontent.com файле:
        #   Размер:  73 307 077 байт (≈70 МБ)
        #   SHA256:  cc1fb4c7c5d730ea7541cce4e8573efe3ec13eeb4b4f6c755f72b1691ac0a7ef
        #   strings | grep -i "ru-available-only-inside" → "RU-AVAILABLE-ONLY-INSIDE" ✓
        #   strings | grep -i "category-ru"              → "CATEGORY-RU"             ✓
        # Graceful-skip поведение сохранено: если категория отсутствует
        # (старый/чужой geosite.dat) — правило пропускается с warn, не падает.
        geosite_domains = list(IP_CHECK_DOMAINS)
        if _geosite_has_category("category-ru"):
            geosite_domains.append("geosite:category-ru")
        else:
            warn("geosite:category-ru не найден в geosite.dat — правило пропущено")
        if _geosite_has_category("ru-available-only-inside"):
            geosite_domains.append("geosite:ru-available-only-inside")
        else:
            warn("geosite:ru-available-only-inside не найден в geosite.dat — правило пропущено. "
                 "Обновите geo-файлы: Настройки сети → 1 (Split Tunneling) → 6 (Обновить).")

        rules.append({
            "type":        "field",
            "domain":      geosite_domains,
            "outboundTag": direct_tag,
            "comment":     "split_tunnel: российские домены напрямую",
        })
        rules.append({
            "type":        "field",
            "ip":          ["geoip:ru"],
            "outboundTag": direct_tag,
            "comment":     "split_tunnel: российские IP напрямую",
        })

        # Правила ru-blocked убраны как избыточные:
        # всё что не попало в direct (geoip:ru / geosite:category-ru)
        # уходит через дефолтное правило tcp,udp → chain-balancer.
    else:
        warn("Geo-файлы не найдены — split tunneling будет работать только с пользовательскими правилами")

    return rules


# =============================================================================
#  ПРОСМОТР / ПОДСЧЁТ ROUTING-ПРАВИЛ XRAY
# =============================================================================
def _xray_count_ru_subnet_rules() -> int:
    """Считает количество routing-правил модуля ru_subnets_ripe в конфиге Xray."""
    for cfg_path in (Path("/etc/xray/config.json"),
                     Path("/usr/local/etc/xray/config.json")):
        if not cfg_path.exists():
            continue
        try:
            cfg   = json.loads(cfg_path.read_text())
            rules = cfg.get("routing", {}).get("rules", [])
            return sum(1 for r in rules if r.get("comment") == "ru_subnets_ripe")
        except Exception:
            pass
    return 0


def _show_xray_routing_rules() -> None:
    """
    Читает config.json и выводит все routing-правила в читаемом виде.
    Правила модуля ru_subnets_ripe подсвечиваются и суммируются (не листаются).
    """
    core = _core_module()
    _box_top   = core._box_top
    _box_row   = core._box_row
    _box_sep   = core._box_sep
    _box_bottom = core._box_bottom
    _wcslen    = core._wcslen
    _plain     = core._plain
    _BOX_W     = core._BOX_W
    warn       = core.warn
    DIM        = core.DIM
    NC         = core.NC
    CYAN       = core.CYAN
    BOLD       = core.BOLD
    GREEN      = core.GREEN
    YELLOW     = core.YELLOW
    RED        = core.RED
    MAGENTA    = core.MAGENTA
    _re = re  # в исходном _core.py здесь был недокументированный _re.split(...)

    cfg_path = None
    for p in (Path("/etc/xray/config.json"),
              Path("/usr/local/etc/xray/config.json")):
        if p.exists():
            cfg_path = p
            break

    print()
    if cfg_path is None:
        warn("Конфиг Xray не найден (/etc/xray/config.json)")
        return

    try:
        cfg = json.loads(cfg_path.read_text())
    except Exception as e:
        warn(f"Ошибка чтения конфига: {e}")
        return

    rules = cfg.get("routing", {}).get("rules", [])
    domain_strategy = cfg.get("routing", {}).get("domainStrategy", "AsIs")

    # ── Вспомогательная функция: перенос длинной строки внутри рамки ──
    def _box_row_wrap(text: str, indent: str = "     ") -> None:
        """
        Выводит строку внутри рамки. Если видимая ширина превышает _BOX_W,
        разбивает по пробелам/разделителям и печатает продолжение с отступом.
        """
        if _wcslen(text) <= _BOX_W:
            _box_row(text)
            return
        # Делим plain-текст по ' | ' чтобы перенести matchers на новые строки
        plain_text = _plain(text)
        # Находим все позиции ' | ' во вхождении в plain и делим
        # Простая стратегия: ищем последний ' | ' или ' ' в пределах BOX_W
        # Работаем посимвольно по оригинальному (с ANSI) тексту через chunks
        # Разбиваем по видимым пробелам, сохраняя ANSI-коды
        chunks = _re.split(r'( \| )', text)
        line   = ""
        first  = True
        pfx    = indent  # отступ для строк-продолжений
        for chunk in chunks:
            candidate = line + chunk if line else chunk
            if _wcslen(candidate) <= _BOX_W:
                line = candidate
            else:
                if line:
                    _box_row(line)
                    line = pfx + chunk.lstrip(" |")
                    first = False
                else:
                    # Один chunk длиннее BOX_W — обрезаем жёстко
                    _box_row(chunk[:_BOX_W])
                    line = ""
        if line:
            _box_row(line)

    _box_top("ROUTING ПРАВИЛА XRAY")
    # Файл и стратегия — на отдельных строках чтобы не переполнять
    _box_row(f"  Файл: {DIM}{cfg_path}{NC}")
    _box_row(f"  domainStrategy: {CYAN}{domain_strategy}{NC}   "
             f"Всего правил: {BOLD}{len(rules)}{NC}")
    _box_sep()

    ru_rules   = [r for r in rules if r.get("comment") == "ru_subnets_ripe"]
    other_rules = [r for r in rules if r.get("comment") != "ru_subnets_ripe"]

    # ── РФ подсети (суммарно) ────────────────────────────────────────
    if ru_rules:
        total_cidrs = sum(len(r.get("ip", [])) for r in ru_rules)
        _box_row(f"  {GREEN}[РФ подсети RIPE]{NC}  "
                 f"{GREEN}{len(ru_rules)} правил{NC} → "
                 f"{total_cidrs} CIDR → outbound: {GREEN}direct{NC}")
        _ru_file = Path("/etc/xray/ru_subnets_ripe.txt")
        if _ru_file.exists():
            _mtime = datetime.fromtimestamp(_ru_file.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
            _box_row(f"  {DIM}Файл подсетей обновлён: {_mtime}{NC}")
    else:
        _box_row(f"  {YELLOW}РФ подсети RIPE: правила не найдены в конфиге{NC}")

    _box_sep()
    # ── Остальные правила ────────────────────────────────────────────
    if not other_rules:
        _box_row(f"  {DIM}Других routing-правил нет{NC}")
    else:
        _box_row(f"  {BOLD}Прочие правила ({len(other_rules)}):{NC}")
        _box_sep()
        for idx, r in enumerate(other_rules, 1):
            # outboundTag или balancerTag (правила с балансировщиком)
            balancer_tag = r.get("balancerTag", "")
            tag          = r.get("outboundTag", "")
            comment      = r.get("comment", "")

            if balancer_tag:
                balancers = cfg.get("routing", {}).get("balancers", [])
                bal       = next((b for b in balancers if b.get("tag") == balancer_tag), {})
                selector  = bal.get("selector", [])
                strategy  = bal.get("strategy", {}).get("type", "roundRobin")
                sel_str   = ", ".join(selector) if selector else "?"
                tag_col   = f"{MAGENTA}balancer:{balancer_tag}{NC} [{strategy}]"
                # Показываем ноды балансировщика на отдельной строке если длинные
                sel_col   = f"{CYAN}{sel_str}{NC}"
            elif tag.lower() in ("block", "blackhole"):
                tag_col = f"{RED}{tag}{NC}"
                sel_col = ""
            elif tag == "direct":
                tag_col = f"{GREEN}{tag}{NC}"
                sel_col = ""
            elif tag in ("proxy", "vless-out", "chain-proxy", "xray-stats-api"):
                tag_col = f"{CYAN}{tag}{NC}"
                sel_col = ""
            elif tag:
                tag_col = f"{YELLOW}{tag}{NC}"
                sel_col = ""
            else:
                tag_col = f"{DIM}(нет тега){NC}"
                sel_col = ""

            # Что матчит
            matchers = []
            if r.get("inboundTag"):
                matchers.append(f"inbound:{','.join(r['inboundTag'])}")
            if r.get("domain"):
                d = r["domain"]
                matchers.append(f"domain[{len(d)}]: {', '.join(d[:3])}{'...' if len(d)>3 else ''}")
            if r.get("geoip"):
                matchers.append(f"geoip:{','.join(r['geoip'])}")
            if r.get("ip"):
                ips = r["ip"]
                matchers.append(f"ip[{len(ips)}]: {', '.join(ips[:2])}{'...' if len(ips)>2 else ''}")
            if r.get("protocol"):
                matchers.append(f"proto:{','.join(r['protocol'])}")
            if r.get("network"):
                matchers.append(f"network:{r['network']}")
            if r.get("port"):
                matchers.append(f"port:{r['port']}")
            if not matchers:
                matchers = ["(все)"]

            # Строка номер + тег
            prefix  = f"  {DIM}{idx:>3}.{NC} → {tag_col}"
            matcher_str = " | ".join(matchers)

            # Строка с комментарием — отдельно снизу если есть
            _box_row_wrap(f"{prefix}  {matcher_str}", indent="        ")

            # Ноды балансировщика — отдельная строка с отступом
            if balancer_tag and sel_col:
                _box_row_wrap(f"       {DIM}↳ nodes:{NC} {sel_col}", indent="              ")

            # Комментарий — отдельная строка
            if comment:
                _box_row(f"       {DIM}# {comment}{NC}")

    _box_bottom()


# =============================================================================
#  МЕНЮ УПРАВЛЕНИЯ ИЗ ГЛАВНОГО МЕНЮ
# =============================================================================
def do_manage_split_tunnel() -> None:
    """Меню управления раздельным туннелированием из главного меню."""
    core = _core_module()
    _box_top    = core._box_top
    _box_row    = core._box_row
    _box_sep    = core._box_sep
    _box_back   = core._box_back
    _box_bottom = core._box_bottom
    info    = core.info
    warn    = core.warn
    success = core.success
    GEOSITE_DAT = core.GEOSITE_DAT
    GEOIP_DAT   = core.GEOIP_DAT
    CYAN   = core.CYAN
    NC     = core.NC
    DIM    = core.DIM
    BOLD   = core.BOLD
    BLUE   = core.BLUE
    GREEN  = core.GREEN
    YELLOW = core.YELLOW
    RED    = core.RED
    download_geo_files = core.download_geo_files

    _load_split_tunnel_custom()

    while True:
        print()
        # Списки мутируются in-place (.append/.clear), поэтому bind по ссылке
        # один раз — актуальны до тех пор, пока никто не перепривяжет имя в
        # core. _load_split_tunnel_custom() выше мог перепривязать; читаем
        # актуальные ссылки на каждой итерации для надёжности.
        SPLIT_TUNNEL_ENABLED       = getattr(core, "SPLIT_TUNNEL_ENABLED",       False)
        SPLIT_TUNNEL_EXTRA_DOMAINS = getattr(core, "SPLIT_TUNNEL_EXTRA_DOMAINS", [])
        SPLIT_TUNNEL_EXTRA_IPS     = getattr(core, "SPLIT_TUNNEL_EXTRA_IPS",     [])
        st_status = f"{GREEN}ВКЛЮЧЕНО{NC}" if SPLIT_TUNNEL_ENABLED else f"{YELLOW}ОТКЛЮЧЕНО{NC}"
        geo_ok = _geo_files_available(auto_copy=False)
        geo_str = f"{GREEN}OK{NC}" if geo_ok else f"{RED}НЕТ{NC}"
        dom_count = len(SPLIT_TUNNEL_EXTRA_DOMAINS)
        ip_count  = len(SPLIT_TUNNEL_EXTRA_IPS)
        # --- РФ подсети RIPE ---
        _ru_file = Path("/etc/xray/ru_subnets_ripe.txt")
        _ru_active = _xray_count_ru_subnet_rules()
        if _ru_file.exists():
            _ru_lines = [l for l in _ru_file.read_text().splitlines() if l and not l.startswith("#")]
            _ru_mtime = datetime.fromtimestamp(_ru_file.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
            _ru_str   = f"{GREEN}{len(_ru_lines)} подсетей{NC} (файл {_ru_mtime})"
        else:
            _ru_str   = f"{YELLOW}не загружены{NC}"
        _ru_xray_str = f"{GREEN}{_ru_active} правил в Xray{NC}" if _ru_active else f"{RED}не применены{NC}"

        _box_top("УПРАВЛЕНИЕ РАЗДЕЛЬНЫМ ТУННЕЛИРОВАНИЕМ")
        _box_row()
        _box_row(f"  Статус:            {st_status}")
        _box_row(f"  Geo-файлы:         {geo_str}")
        _box_row(f"  Доп. доменов: {dom_count} | Доп. IP: {ip_count}")
        _box_row(f"  РФ подсети RIPE:   {_ru_str}")
        _box_row(f"  Правил в Xray:     {_ru_xray_str}")
        _box_row()
        _box_sep()
        _box_row(f"  {CYAN}[1]{NC} {'Отключить' if SPLIT_TUNNEL_ENABLED else 'Включить'} раздельное туннелирование")
        _box_row(f"  {CYAN}[2]{NC} Добавить домен(ы) для туннелирования")
        _box_row(f"  {CYAN}[3]{NC} Добавить IP/CIDR для туннелирования")
        _box_row(f"  {CYAN}[4]{NC} Показать текущие пользовательские правила")
        _box_row(f"  {CYAN}[5]{NC} Очистить пользовательские правила")
        _box_row(f"  {CYAN}[6]{NC} Обновить geo-файлы (runetfreedom)")
        _box_row(f"  {CYAN}[7]{NC} Применить настройки (пересоздать конфиг Xray)")
        _box_row(f"  {CYAN}[8]{NC} Просмотр активных routing-правил Xray")
        _box_row()
        _box_back()
        _box_bottom()
        choice = input(f"{CYAN}Выбор:{NC} ").strip().lower()

        if choice == '1':
            new_val = not SPLIT_TUNNEL_ENABLED
            setattr(core, "SPLIT_TUNNEL_ENABLED", new_val)
            SPLIT_TUNNEL_ENABLED = new_val
            _save_split_tunnel_custom()
            status = "включено" if SPLIT_TUNNEL_ENABLED else "отключено"
            success(f"Раздельное туннелирование {status}")
            if SPLIT_TUNNEL_ENABLED and not _geo_files_available(auto_copy=False):
                warn("Geo-файлы не скачаны!")
                warn("Без них geosite:category-ru / geoip:ru не будут работать и Xray упадёт.")
                warn("Выберите [6] для загрузки geo-файлов перед применением [7].")

        elif choice == '2':
            raw = input(f"{CYAN}Домены (через запятую):{NC} ").strip()
            added = 0
            for d in raw.split(','):
                d = d.strip()
                if d and d not in SPLIT_TUNNEL_EXTRA_DOMAINS:
                    SPLIT_TUNNEL_EXTRA_DOMAINS.append(d)
                    added += 1
            _save_split_tunnel_custom()
            success(f"Добавлено {added} домен(ов). Итого: {len(SPLIT_TUNNEL_EXTRA_DOMAINS)}")

        elif choice == '3':
            raw = input(f"{CYAN}IP/CIDR (через запятую):{NC} ").strip()
            added = 0
            for ip in raw.split(','):
                ip = ip.strip()
                if ip and ip not in SPLIT_TUNNEL_EXTRA_IPS:
                    SPLIT_TUNNEL_EXTRA_IPS.append(ip)
                    added += 1
            _save_split_tunnel_custom()
            success(f"Добавлено {added} IP/CIDR. Итого: {len(SPLIT_TUNNEL_EXTRA_IPS)}")

        elif choice == '4':
            print()
            if SPLIT_TUNNEL_EXTRA_DOMAINS:
                print(f"{BOLD}Домены ({len(SPLIT_TUNNEL_EXTRA_DOMAINS)}):{NC}")
                for d in SPLIT_TUNNEL_EXTRA_DOMAINS:
                    print(f"  • {d}")
            else:
                print(f"{DIM}Пользовательских доменов нет{NC}")
            print()
            if SPLIT_TUNNEL_EXTRA_IPS:
                print(f"{BOLD}IP/CIDR ({len(SPLIT_TUNNEL_EXTRA_IPS)}):{NC}")
                for ip in SPLIT_TUNNEL_EXTRA_IPS:
                    print(f"  • {ip}")
            else:
                print(f"{DIM}Пользовательских IP нет{NC}")

        elif choice == '5':
            conf = input(f"{RED}Очистить всё? [y/N]:{NC} ").strip().lower()
            if conf == 'y':
                SPLIT_TUNNEL_EXTRA_DOMAINS.clear()
                SPLIT_TUNNEL_EXTRA_IPS.clear()
                _save_split_tunnel_custom()
                success("Пользовательские правила очищены")

        elif choice == '6':
            if download_geo_files():
                success("Geo-файлы обновлены")
                # BUGFIX: после скачивания geo-файлов Xray нужно перезапустить,
                # чтобы подхватить новые файлы. Используем _apply_split_tunnel_config_from_state,
                # которая пересобирает конфиг (с учётом режима B) и вызывает _rebuild_and_restart_xray
                # — он дожидается нового Unix-сокета и перезапускает nginx, иначе клиенты
                # получают EOF из-за устаревшего upstream.
                info("Применяю конфиг и перезапускаю Xray (подхватить новые geo-файлы)...")
                _apply_split_tunnel_config_from_state()
            else:
                warn("Не удалось обновить geo-файлы")

        elif choice == '7':
            # Загружаем state и пересоздаём конфиг
            _apply_split_tunnel_config_from_state()
            # Показываем актуальный счётчик сразу после применения
            _ru_after = _xray_count_ru_subnet_rules()
            _st_after = f"{GREEN}ВКЛЮЧЕНО{NC}" if getattr(core, "SPLIT_TUNNEL_ENABLED", False) else f"{YELLOW}ОТКЛЮЧЕНО{NC}"
            print()
            print(f"  Итог после применения:")
            print(f"    Split tunnel:    {_st_after}")
            if _ru_after:
                print(f"    RIPE-правил:     {GREEN}{_ru_after} правил в Xray{NC}")
            else:
                _ru_file_chk = Path("/etc/xray/ru_subnets_ripe.txt")
                if _ru_file_chk.exists():
                    print(f"    RIPE-правил:     {YELLOW}файл есть, но правила не вписались{NC}")
                    print(f"    {DIM}→ проверьте: python3 {sys.argv[0]} (раздел РФ подсети → Применить){NC}")
                else:
                    print(f"    RIPE-правил:     {DIM}файл не скачан (нормально если не используется){NC}")
            print()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif choice == '8':
            _show_xray_routing_rules()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif choice in ('q', ''):
            return

        else:
            warn("Неверный выбор")


# =============================================================================
#  ПРИМЕНЕНИЕ КОНФИГА ИЗ STATE (state.json + custom.json)
# =============================================================================
def _apply_split_tunnel_config_from_state() -> None:
    """Пересоздаёт конфиг Xray с актуальными настройками split tunneling."""
    core = _core_module()
    STATE_FILE              = core.STATE_FILE
    SPLIT_TUNNEL_CUSTOM_FILE = core.SPLIT_TUNNEL_CUSTOM_FILE
    GEOSITE_DAT             = core.GEOSITE_DAT
    GEOIP_DAT               = core.GEOIP_DAT
    CYAN   = core.CYAN
    NC     = core.NC
    YELLOW = core.YELLOW
    warn    = core.warn
    info    = core.info
    download_geo_files            = core.download_geo_files
    _rebuild_and_restart_xray     = core._rebuild_and_restart_xray

    if not STATE_FILE.exists():
        warn("state.json не найден — сначала выполните установку (пункт 1)")
        return

    try:
        state = json.loads(STATE_FILE.read_text())
        setattr(core, "INSTALL_MODE",          state.get("install_mode",   "A"))
        setattr(core, "PROTOCOL_MODE",         state.get("protocol_mode",  "reality"))
        setattr(core, "PARAM_DOMAIN",          state.get("domain",         ""))
        setattr(core, "PARAM_UUID",            state.get("uuid",           ""))
        setattr(core, "PARAM_PUBLIC_KEY",      state.get("public_key",     ""))
        setattr(core, "PARAM_PRIVATE_KEY",     state.get("private_key",    ""))
        setattr(core, "PARAM_SHORTID",         state.get("short_id",       ""))
        setattr(core, "PARAM_SPIDERX",         state.get("spiderx",        ""))
        setattr(core, "PARAM_SOCKET_PATH",     state.get("socket",         ""))
        setattr(core, "PARAM_DOMAIN_STRATEGY", state.get("strategy",       ""))
        setattr(core, "PARAM_USE_DNSCRYPT",    state.get("use_dnscrypt",   False))
        setattr(core, "IS_IPV6_AVAILABLE",     bool(state.get("ipv6",      "")))
        setattr(core, "IPV6_PREFLIGHT",        state.get("ipv6",           ""))
        setattr(core, "SERVER_PORT",           state.get("server_port",    443))
        setattr(core, "XHTTP_PORT",            state.get("server_port",    443))
        setattr(core, "XHTTP_MODE",            state.get("xhttp_mode",     "stream-up"))
        setattr(core, "XHTTP_PATH",            state.get("xhttp_path",     "/"))
        setattr(core, "CHAIN_BALANCER_STRATEGY", state.get("chain_balancer_strategy", "roundRobin"))
        setattr(core, "CHAIN_NODES",           state.get("chain_nodes",    []))
        setattr(core, "CHAIN_EXIT_HOST",       state.get("chain_exit_host",   ""))
        setattr(core, "CHAIN_EXIT_PORT",       state.get("chain_exit_port",   443))
        setattr(core, "CHAIN_EXIT_UUID",       state.get("chain_exit_uuid",   ""))
        setattr(core, "CHAIN_EXIT_PUBKEY",     state.get("chain_exit_pubkey", ""))
        setattr(core, "CHAIN_EXIT_SHORTID",    state.get("chain_exit_shortid",""))
        setattr(core, "CHAIN_EXIT_SNI",        state.get("chain_exit_sni",    ""))
        setattr(core, "CHAIN_EXIT_FP",         state.get("chain_exit_fp",     "chrome"))
        setattr(core, "AWG_EXIT_ENABLED",      state.get("awg_exit_enabled",  False))
        setattr(core, "PARAM_REALITY_DEST",    state.get("reality_dest",      ""))
        # Split tunneling — всегда читаем из custom.json (актуальное состояние),
        # state.json обновляется только при полной установке и может быть устаревшим.
        # .clear() мутирует существующие списки в ядре (in-place), не разрывая
        # ссылки, которые могут держать другие модули.
        getattr(core, "SPLIT_TUNNEL_EXTRA_DOMAINS", []).clear()
        getattr(core, "SPLIT_TUNNEL_EXTRA_IPS",     []).clear()
        setattr(core, "SPLIT_TUNNEL_ENABLED", False)
        if SPLIT_TUNNEL_CUSTOM_FILE.exists():
            try:
                _custom = json.loads(SPLIT_TUNNEL_CUSTOM_FILE.read_text())
                setattr(core, "SPLIT_TUNNEL_ENABLED",       _custom.get("enabled", False))
                setattr(core, "SPLIT_TUNNEL_EXTRA_DOMAINS", list(_custom.get("extra_domains", [])))
                setattr(core, "SPLIT_TUNNEL_EXTRA_IPS",     list(_custom.get("extra_ips", [])))
            except Exception:
                pass
        # Фолбэк: если custom-файла нет — берём из state.json
        if not SPLIT_TUNNEL_CUSTOM_FILE.exists():
            setattr(core, "SPLIT_TUNNEL_ENABLED",       state.get("split_tunnel", False))
            setattr(core, "SPLIT_TUNNEL_EXTRA_DOMAINS", list(state.get("split_extra_domains", [])))
            setattr(core, "SPLIT_TUNNEL_EXTRA_IPS",     list(state.get("split_extra_ips", [])))
    except Exception as e:
        warn(f"Ошибка чтения state.json: {e}")
        return

    PARAM_DOMAIN = getattr(core, "PARAM_DOMAIN", "")
    if not PARAM_DOMAIN:
        warn("Параметры установки не найдены в state.json")
        return

    SPLIT_TUNNEL_ENABLED = getattr(core, "SPLIT_TUNNEL_ENABLED", False)
    # --- BUGFIX: проверяем наличие geo-файлов ДО генерации конфига ---
    # Если split tunneling включён, но geo-файлы отсутствуют/повреждены,
    # конфиг будет содержать geosite:category-ru — и Xray упадёт при старте.
    if SPLIT_TUNNEL_ENABLED:
        # auto_copy=True: если файлы в /usr/local/share/xray/ но не в /etc/xray/ —
        # копируем автоматически, чтобы Xray (geoDataBasePath=/etc/xray/) их нашёл.
        geo_missing = not _geo_files_available(auto_copy=True)
        geo_too_small = False
        if not geo_missing:
            # Стандартный geosite.dat от v2fly/xray ~1-2 МБ — не содержит
            # категорию BLOCKED. Нужный файл от runetfreedom весит ~73 МБ.
            #  FIX: пороги берутся из MIN_SIZES (geo_mirrors.py),
            # а не хардкод 3 МБ / 10 КБ — иначе усечённая 10-МБ кэшированная
            # копия с jsDelivr проходит проверку как валидная. См. комментарий
            # в geo_mirrors.py:191-217 с описанием инцидента на проде.
            # После auto_copy выше — файлы точно в /etc/xray/, проверяем размер.
            geo_too_small = (
                GEOSITE_DAT.stat().st_size < MIN_SIZES["geosite.dat"]
                or GEOIP_DAT.stat().st_size < MIN_SIZES["geoip.dat"]
            )
        if geo_missing or geo_too_small:
            reason = "отсутствуют" if geo_missing else "повреждены (слишком малый размер)"
            warn(f"Geo-файлы {reason} — geosite:category-ru/geoip:ru вызовут падение Xray!")
            ans = input(f"{CYAN}Скачать geo-файлы сейчас? [Y/n]:{NC} ").strip().lower()
            if ans in ("", "y"):
                ok = download_geo_files()
                if not ok:
                    warn("Geo-файлы не удалось скачать.")
                    ans2 = input(
                        f"{YELLOW}Применить конфиг БЕЗ geosite/geoip правил (только польз. правила)? [y/N]:{NC} "
                    ).strip().lower()
                    if ans2 != "y":
                        warn("Применение отменено. Xray не перезапускался.")
                        return
                    # Временно форсируем отсутствие geo-файлов — build_split_tunnel_routing_rules
                    # сам пропустит geosite/geoip блок, если файлов нет.
                    # Просто продолжаем — файлов нет, логика уже учтена.
            else:
                ans2 = input(
                    f"{YELLOW}Применить конфиг БЕЗ geosite/geoip правил (только польз. правила)? [y/N]:{NC} "
                ).strip().lower()
                if ans2 != "y":
                    warn("Применение отменено. Xray не перезапускался.")
                    return

    info("Пересоздание конфига Xray с учётом split tunneling...")
    try:
        st_label = "ВКЛЮЧЁН" if getattr(core, "SPLIT_TUNNEL_ENABLED", False) else "ОТКЛЮЧЁН"
        _rebuild_and_restart_xray(f"Xray перезапущен. Split tunnel: {st_label}")
    except Exception as e:
        warn(f"Ошибка применения конфига: {e}")
