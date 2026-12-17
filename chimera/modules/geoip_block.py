"""
chimera/modules/geoip_block.py
───────────────────────────────────────────────────────────────────────────────
Блокировка по GeoIP и интернет-сканерам (routing rules в Xray).

Содержит интерактивный экран «Блокировка по GeoIP» и набор helpers для
манипуляции routing-правилами Xray (outboundTag=block + blackhole outbound):

  • do_manage_geoip_block()        — главное меню (allowlist / blocklist /
                                      сканеры / удаление / РФ-подсети /
                                      AS-маршрутизация)
  • _geoip_block_get_rules()       — читает текущие правила модуля из config.json
  • _geoip_apply_routing(extra)    — применяет новые правила: вставка ПЕРЕД
                                      catch-all (после системных/пользовательских),
                                      валидация кандидата `xray run -test` на
                                      временном файле ДО записи, бэкап и полный
                                      откат при неподнятии Xray
  • _geoip_set_allowlist(codes)    — принимать только указанные страны
  • _geoip_add_country_block(codes)— заблокировать конкретные страны
  • _geoip_add_scanner_block()     — заблокировать подсети Shodan/Censys/...
  • _geoip_remove_all()            — удалить все правила модуля и blackhole outbound

СЕМАНТИКА (bugreport 17.12.2026): правила модуля — SOURCE-основанные
("source": ["geoip:cc"] / IP-CIDR) — фильтруют КЛИЕНТОВ по стране/IP
источника на этапе routing Xray. Поле "ip" (адрес назначения) для этих
задач семантически неверно: оно резало бы клиентам доступ К сайтам
этих стран. Ключ "geoip" в routing.rules не существует в Xray-core
(это синтаксис sing-box) — Xray игнорирует неизвестное поле, правило
остаётся без условий и роняет сервис (this rule has no effective fields).

ВХОДЯЩИЙ трафик на порт сервера (TCP-сканеры) до этапа routing не
доходит (отваливаются на TLS/VLESS handshake) — реальную защиту входа
обеспечивают фаервол-модули: [G] ingress_geoip / [RG] RKN-Guard (меню
«Безопасность»). Правила модуля — routing-уровень для прошедших
handshake подключений (в т.ч. с украденными кредами).

ИДЕНТИФИКАЦИЯ правил модуля: маркер "comment": "geoip_block" (паттерн
ru_subnets_ripe / custom:). Откат и повторное применение ищут правила
по маркеру (+легаси-формы старых версий), а не по outboundTag —
allowlist-правило уходит в direct/direct-local и раньше переживало
«откат», оставляя Xray лежащим.

Точки входа из _core.py:
    from chimera.modules.geoip_block import (
        do_manage_geoip_block,
        _geoip_block_get_rules,
        _geoip_apply_routing,
        _geoip_set_allowlist,
        _geoip_add_country_block,
        _geoip_add_scanner_block,
        _geoip_remove_all,
    )

Доступ к helpers ядра (_box_*, _run, цвета, AS-routing helpers, ...) — через
importlib (lazy binding), как и в других извлечённых модулях
(standalone_screens.py, asn_cache.py, warp.py и т.д.).
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Optional


# Маркер правил модуля в routing.rules (паттерн ru_subnets_ripe / custom:).
# По нему apply-идемпотентность и remove-откат находят правила независимо
# от outboundTag (allowlist-правило уходит в direct/direct-local).
_GEOIP_RULE_COMMENT = "geoip_block"


# ── Ленивый доступ к ядру ────────────────────────────────────────────────────
def _core_module():
    """Возвращает модуль chimera._core (импорт лениво, как в warp.py)."""
    import importlib
    return importlib.import_module("chimera._core")


# ── Чистые функции (тестируемые без файловой системы) ─────────────────────────
def _is_geoip_module_rule(rule: dict) -> bool:
    """Правило принадлежит модулю geoip_block?

    Порядок проверки:
      1. свежий маркер "comment": "geoip_block";
      2. легаси-ключ "geoip" — невалиден в Xray-core, его писал только этот
         модуль (старые версии) — такое правило мёртвое и должно уйти;
      3. легаси-правила без comment с outboundTag=block (blocklist/сканеры/
         allowlist catch-all старых версий) — но НЕ трогаем правила
         пользовательского менеджера (comment "custom:...") и чужие модули
         (ru_subnets_ripe и пр. — любой непустой comment).
    """
    if not isinstance(rule, dict):
        return False
    comment = (rule.get("comment") or "").strip()
    if comment == _GEOIP_RULE_COMMENT:
        return True
    if comment:
        return False        # чужое маркированное правило (custom:/ru_subnets_ripe/...)
    if "geoip" in rule:      # легаси-мусор от старых версий модуля
        return True
    return rule.get("outboundTag") == "block"


def _find_wide_terminal_index(rules: list) -> int:
    """Индекс первого «широкого терминального» правила — catch-all
    (network: tcp,udp без других условий) или balancer-правила, съедающего
    весь трафик. Правила модуля вставляются ПЕРЕД ним (после системных
    stats-api / localhost / bittorrent / пользовательских custom:) —
    prepend ломал их (bugreport 17.12.2026), append после catch-all
    делал бы наши правила мёртвыми (первое совпадение побеждает).
    """
    _MATCH_KEYS = {"ip", "source", "domain", "port", "protocol",
                   "inboundTag", "user"}
    for i, r in enumerate(rules):
        if not isinstance(r, dict):
            continue
        keys = set(r.keys())
        # catch-all: network=tcp,udp без матчей (type/outboundTag/comment — не матчи)
        if (r.get("network") in ("tcp,udp", "tcp", "udp")
                and not (keys & _MATCH_KEYS)):
            return i
        # balancer-catch-all: balancerTag без матчей — забирает весь трафик
        if (r.get("balancerTag")
                and not (keys & _MATCH_KEYS)):
            return i
    return len(rules)


def _rule_has_geoip_ref(rules: list) -> bool:
    """Есть ли в правилах ссылки geoip: (для них нужен живой geoip.dat —
    иначе Xray откажется стартовать, exit 23)."""
    def _has(o):
        if isinstance(o, str):
            return o.startswith("geoip:")
        if isinstance(o, list):
            return any(_has(x) for x in o)
        return False
    return any(isinstance(r, dict) and _has(r.get("source")) for r in rules)


# ============================================================================
#  ГЛАВНОЕ МЕНЮ: БЛОКИРОВКА ПО GEOIP
# ============================================================================
def do_manage_geoip_block() -> None:
    """Добавляет routing-правила в Xray для GeoIP-блокировки."""
    core = _core_module()
    _box_top               = core._box_top
    _box_row               = core._box_row
    _box_item              = core._box_item
    _box_bottom            = core._box_bottom
    _xray_count_ru_subnet_rules = core._xray_count_ru_subnet_rules
    _as_suggest_server_asn = core._as_suggest_server_asn
    _as_direct_list_load   = core._as_direct_list_load
    _as_action_label       = core._as_action_label
    _resolve_asn_from_input = core._resolve_asn_from_input
    _as_normalize          = core._as_normalize
    _as_validate           = core._as_validate
    _as_ask_action         = core._as_ask_action
    _fetch_prefixes_for_asn = core._fetch_prefixes_for_asn
    _as_direct_save        = core._as_direct_save
    _as_direct_apply_to_xray = core._as_direct_apply_to_xray
    _as_direct_list_save   = core._as_direct_list_save
    _log_change            = core._log_change
    do_manage_ru_subnet_direct = core.do_manage_ru_subnet_direct
    do_manage_as_direct    = core.do_manage_as_direct
    info                   = core.info
    warn                   = core.warn
    success                = core.success
    BLUE = core.BLUE
    BOLD = core.BOLD
    CYAN = core.CYAN
    DIM = core.DIM
    GREEN = core.GREEN
    NC = core.NC
    RED = core.RED
    YELLOW = core.YELLOW
    BOLD, NC, RED, GREEN, YELLOW, DIM, CYAN, BLUE = (
        core.BOLD, core.NC, core.RED, core.GREEN, core.YELLOW, core.DIM, core.CYAN, core.BLUE
    )

    # Авто-определение ASN хостинга при первом открытии (патч: задача #3)
    _as_suggest_server_asn()
    while True:
        os.system("clear")
        print()
        _box_top(f"Блокировка по GeoIP")

        current_rules = _geoip_block_get_rules()
        if current_rules:
            _box_row(f"  {BOLD}Текущие правила блокировки:{NC}")
            for r in current_rules:
                src_str = ", ".join((r.get("source") or [])[:3])
                _box_row(f"    {RED}✗{NC} [{r.get('outboundTag','block')}] {src_str or '(прочие)'}")
        else:
            _box_row(f"  {DIM}Нет правил блокировки{NC}")

        # Статус РФ подсетей в шапке меню
        _ru_active_geo = _xray_count_ru_subnet_rules()
        _ru_file_geo   = Path("/etc/xray/ru_subnets_ripe.txt")
        if _ru_active_geo:
            _ru_geo_str = f"{GREEN}✓ {_ru_active_geo} правил в Xray{NC}"
        elif _ru_file_geo.exists():
            _ru_geo_str = f"{YELLOW}файл есть, не применены{NC}"
        else:
            _ru_geo_str = f"{DIM}не настроены{NC}"
        _box_row(f"  {DIM}РФ подсети RIPE: {_ru_geo_str}{NC}")
        _box_row(f"  {DIM}Фильтруются КЛИЕНТЫ (источник); вход на порт — фаервол:{NC}")
        _box_row(f"  {DIM}[G] Блокировка входящих из РФ · [RG] RKN-Guard (меню Безопасность){NC}")
        _box_item("1", f"Allowlist — принимать только из выбранных стран")
        _box_item("2", f"Blocklist — заблокировать конкретные страны")
        _box_item("3", f"Заблокировать диапазоны сканеров (Shodan, Censys и др.)")
        _box_item("4", f"{RED}Удалить все правила GeoIP-блокировки{NC}")
        _box_item("5", f"{GREEN}РФ подсети (RIPE NCC) → direct{NC}  [защита от цензора]")
        # Показываем активные AS прямо в шапке пункта [6]
        _geo_as_entries = _as_direct_list_load()
        if _geo_as_entries:
            _geo_as_parts = []
            for _e in _geo_as_entries:
                _geo_as_parts.append(f"{BOLD}{_e['asn']}{NC}[{_as_action_label(_e['action'])}]")
            _geo_as_hint = "  активны: " + "  ".join(_geo_as_parts)
            _box_item("6", f"{GREEN}AS-маршрутизация{NC}  [по ASN хостера/провайдера]")
            _box_row(f"       {DIM}{_geo_as_hint}{NC}")
        else:
            _box_item("6", f"{GREEN}AS-маршрутизация{NC}  [по ASN хостера/провайдера]")
        _box_item("7", f"Управление AS-маршрутами  [изменить/удалить/обновить]")
        _box_item("Q", f"Назад")
        _box_bottom()
        ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()

        if ch == "1":
            print()
            raw = input("  Коды стран через запятую (напр.: RU,BY,KZ): ").strip().upper()
            if not raw:
                warn("Пусто — отмена")
                input(f"{BLUE}Нажмите Enter...{NC}")
                continue
            codes = [c.strip() for c in raw.split(",") if c.strip()]
            _geoip_set_allowlist(codes)
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "2":
            print()
            raw = input("  Коды стран для блокировки (напр.: CN,US): ").strip().upper()
            if not raw:
                warn("Пусто — отмена")
                input(f"{BLUE}Нажмите Enter...{NC}")
                continue
            codes = [c.strip() for c in raw.split(",") if c.strip()]
            _geoip_add_country_block(codes)
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "3":
            _geoip_add_scanner_block()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "4":
            ans = input(f"  {YELLOW}Удалить все GeoIP-правила? [y/N]:{NC} ").strip().lower()
            if ans == "y":
                _geoip_remove_all()
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "5":
            do_manage_ru_subnet_direct()

        elif ch == "6":
            # ── Добавление AS прямо в меню GeoIP (батч + поиск по IP/домену) ─
            print()
            info(f"Введите ASN(ы) через пробел/запятую — или IP/домен для авто-определения")
            info(f"Примеры: {BOLD}AS8359{NC}  {BOLD}8359 1234{NC}  {BOLD}google.com{NC}  {BOLD}8.8.8.8{NC}")
            raw = input(f"  Введите: ").strip()
            if not raw:
                continue

            # Авто-определение ASN по IP/домену
            import re as _re_geo
            tokens = [t for t in _re_geo.split(r'[\s,;]+', raw) if t]
            resolved_tokens = []
            for tok in tokens:
                # Если это явно не ASN-формат — пробуем определить через API
                if not _re_geo.match(r'^(?:AS)?\d+$', tok, _re_geo.IGNORECASE):
                    info(f"  Определяю ASN для {tok}...")
                    r_asn, r_org = _resolve_asn_from_input(tok)
                    if r_asn:
                        success(f"  {tok} → {r_asn}  ({r_org})")
                        resolved_tokens.append(r_asn)
                    else:
                        warn(f"  Не удалось определить ASN для {tok!r} — пропуск")
                else:
                    resolved_tokens.append(tok)

            if not resolved_tokens:
                input(f"{BLUE}Нажмите Enter...{NC}")
                continue

            # Нормализуем и валидируем все токены
            valid_asns = []
            for tok in resolved_tokens:
                asn = _as_normalize(tok)
                _asn_ok, _asn_err = _as_validate(asn)
                if not _asn_ok:
                    warn(f"Неверный ASN {tok!r}: {_asn_err}")
                else:
                    valid_asns.append(asn)

            if not valid_asns:
                input(f"{BLUE}Нажмите Enter...{NC}")
                continue

            # Для батча из нескольких — спрашиваем действие один раз
            _cur_entries = _as_direct_list_load()
            _cur_map     = {e["asn"]: e for e in _cur_entries}

            # Фильтруем уже добавленные
            new_asns = []
            for asn in valid_asns:
                if asn in _cur_map:
                    info(f"{asn} уже добавлен [{_as_action_label(_cur_map[asn]['action'])}] — пропуск")
                else:
                    new_asns.append(asn)

            if not new_asns:
                input(f"{BLUE}Нажмите Enter...{NC}")
                continue

            # Показываем имена организаций для новых ASN (задача #10)
            if len(new_asns) == 1:
                action = _as_ask_action(new_asns[0])
            else:
                print()
                info(f"Будет добавлено {len(new_asns)} AS: {', '.join(new_asns)}")
                action = _as_ask_action()
            if not action:
                info("Отмена")
                input(f"{BLUE}Нажмите Enter...{NC}")
                continue

            # Добавляем каждый ASN
            for asn in new_asns:
                print()
                info(f"Загрузка префиксов для {asn} из RIPE Stat API...")
                cidrs = _fetch_prefixes_for_asn(asn)
                if not cidrs:
                    warn(f"Не удалось получить префиксы для {asn} — пропуск")
                    continue
                success(f"Получено {len(cidrs)} префиксов для {asn}")
                _as_direct_save(asn, cidrs)
                ok = _as_direct_apply_to_xray(asn, cidrs, action)
                if ok:
                    _cur_entries.append({"asn": asn, "action": action})
                    _as_direct_list_save(_cur_entries)
                    _cur_map[asn] = {"asn": asn, "action": action}
                    _log_change("as_routing", f"{asn} добавлен → {action}")
                    success(f"{asn} добавлен → {_as_action_label(action)}")
            input(f"{BLUE}Нажмите Enter...{NC}")

        elif ch == "7":
            do_manage_as_direct()

        elif ch in ("q", "Q", ""):
            break
        else:
            warn("Неверный выбор")
            time.sleep(1)


def _geoip_block_get_rules() -> list:
    core = _core_module()
    CONFIG_DIR = core.CONFIG_DIR

    for cfg_path in (CONFIG_DIR / "config.json",
                     Path("/usr/local/etc/xray/config.json")):
        if not cfg_path.exists():
            continue
        try:
            cfg   = json.loads(cfg_path.read_text())
            rules = cfg.get("routing", {}).get("rules", [])
            # Правила модуля — по маркеру/легаси-детектору (не по outboundTag:
            # allowlist-правило уходит в direct/direct-local)
            return [r for r in rules if _is_geoip_module_rule(r)]
        except Exception:
            pass
    return []


def _validate_candidate_xray(cfg: dict) -> tuple:
    """Валидация кандидата-конфига `xray run -test` на временном файле
    (паттерн split_tunnel.geo-restore): живой config.json не может быть
    сломан — провал теста → кандидат отклоняется ДО записи.

    Возвращает (ok: bool, tail: str). Если бинарь Xray не найден —
    (True, "xray не найден — валидация пропущена") — на сервере с
    /etc/xray/config.json бинарь обязан быть; мягкая деградация только
    для экзотических сред.
    """
    core = _core_module()
    XRAY_BIN = Path(getattr(core, "XRAY_BIN", "/usr/local/bin/xray"))
    if not XRAY_BIN.exists():
        return True, "xray не найден — валидация пропущена"
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False,
                prefix="geoip-cand-") as tf:
            tf.write(json.dumps(cfg, indent=2, ensure_ascii=False))
            tmp = tf.name
        try:
            r = subprocess.run(
                [str(XRAY_BIN), "run", "-test", "-config", tmp],
                capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            return False, "xray run -test: таймаут 60 сек"
        if r.returncode != 0:
            return False, ((r.stderr or "")[-300:] or (r.stdout or "")[-300:])
        return True, ""
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _geoip_apply_routing(extra_rules: list) -> bool:
    """Применяет routing-правила к Xray конфигу. Добавляет blackhole outbound.

    Дизайн (bugreport 17.12.2026):
      • идемпотентность — перед вставкой убираются старые правила модуля
        (маркер + легаси-детектор), а не «все block» как раньше
        (allowlist-direct раньше дублировался при повторном apply);
      • вставка ПЕРЕД catch-all/balancer-терминалом, но ПОСЛЕ системных
        (stats-api/localhost/bittorrent) и пользовательских (custom:)
        правил — prepend перекрывал их, append был бы мёртв;
      • валидация кандидата `xray run -test` на временном файле ДО записи;
      • geo-файлы: правила с geoip:-ссылками требуют живой geoip.dat
        (иначе Xray умрёт с exit 23) — проверяем через split_tunnel
        (_geo_files_available, auto-copy в /etc/xray);
      • бэкап исходного текста в памяти: Xray не поднялся → полный
        откат файла и повторный рестарт (раньше remove_all не удалял
        allowlist-direct и Xray оставался лежать).

    В AWG-режиме также гарантирует наличие outbound "direct-local" (freedom без
    fwmark) — он нужен, если в extra_rules есть правила с outboundTag="direct-local"
    (например, allowlist). Без этого outbound Xray упадёт при старте с
    "no such outbound".
    """
    core = _core_module()
    CONFIG_DIR               = core.CONFIG_DIR
    _set_config_owner        = core._set_config_owner
    _run                     = core._run
    _nginx_restart_if_reality = core._nginx_restart_if_reality
    warn                     = core.warn
    success                  = core.success
    AWG_EXIT_ENABLED         = getattr(core, "AWG_EXIT_ENABLED", False)

    # geo-файлы для geoip:-ссылок (allowlist/blocklist по странам)
    if _rule_has_geoip_ref(extra_rules):
        try:
            from chimera.modules.split_tunnel import _geo_files_available
            if not _geo_files_available(auto_copy=True):
                warn("geoip.dat не найден — правила со странами его требуют "
                     "(Xray умрёт с exit 23). Обновите: Настройки сети → "
                     "1 (Split Tunneling) → 6 (Обновить)")
                return False
        except ImportError:
            pass  # модуль недоступен — финальный гвард xray run -test решит

    written: set = set()
    candidates: list = []   # (cfg_path, original_text, cfg_dict)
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
            original_text = cfg_path.read_text()
            cfg = json.loads(original_text)
            routing = cfg.setdefault("routing", {})
            # идемпотентность: убрать старые правила модуля (маркер/легаси)
            rules = [r for r in routing.setdefault("rules", [])
                     if not _is_geoip_module_rule(r)]
            outbounds = cfg.setdefault("outbounds", [])
            if extra_rules and not any(ob.get("tag") == "block" for ob in outbounds):
                outbounds.append({
                    "protocol": "blackhole",
                    "tag": "block",
                    "settings": {"response": {"type": "none"}},
                })
            # AWG-режим: если в extra_rules есть ссылка на "direct-local" —
            # убеждаемся что этот outbound существует. Без fwmark → default route ОС.
            # См. аналогичный паттерн в ru_subnets.py:_ru_subnets_apply_to_xray.
            if AWG_EXIT_ENABLED and any(r.get("outboundTag") == "direct-local"
                                        for r in extra_rules):
                if not any(ob.get("tag") == "direct-local" for ob in outbounds):
                    # Дуал-запись domainStrategy (settings + sockopt) — см.
                    # modules/domain_strategy.py.
                    from chimera.modules.domain_strategy import make_freedom_outbound
                    outbounds.append(
                        make_freedom_outbound("direct-local", "UseIPv4"))
                    warn("AWG: добавлен outbound direct-local для GeoIP-allowlist")
            # вставка ПЕРЕД catch-all/balancer-терминалом
            idx = _find_wide_terminal_index(rules)
            cfg["routing"]["rules"] = rules[:idx] + list(extra_rules) + rules[idx:]
            # geoip: ссылки требуют geoDataBasePath (канонич. /etc/xray) —
            # паттерн split_tunnel.geo-restore; только если ещё не задан
            if (_rule_has_geoip_ref(extra_rules)
                    and not routing.get("geoDataBasePath")):
                cfg["routing"]["geoDataBasePath"] = str(CONFIG_DIR)
            # валидация кандидата ДО записи — живой конфиг неприкосновенен
            ok, tail = _validate_candidate_xray(cfg)
            if not ok:
                warn(f"Кандидат отвергнут xray run -test — конфиг НЕ тронут: {tail}")
                return False
            candidates.append((cfg_path, original_text, cfg))
        except Exception as e:
            warn(f"Ошибка патча {cfg_path}: {e}")

    if not candidates:
        return False

    for cfg_path, _original, cfg in candidates:
        try:
            cfg_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False))
            _set_config_owner(cfg_path)
        except Exception as e:
            warn(f"Ошибка записи {cfg_path}: {e}")
            return False

    # (start-limit-fix): reset-failed перед рестартом
    _run(["systemctl", "reset-failed", "xray"], check=False, quiet=True)
    _run(["systemctl", "restart", "xray"], check=False, quiet=True)
    _nginx_restart_if_reality()
    time.sleep(1)
    r = _run(["systemctl", "is-active", "xray"], capture=True, check=False)
    if r.stdout.strip() == "active":
        success("Правила применены, Xray перезагружен")
        return True
    # ПОЛНЫЙ откат: восстановить исходный текст конфигов (не remove_all —
    # он не знал про allowlist-direct и оставлял Xray лежащим)
    warn("Xray не запустился — откатываю конфиги к исходному состоянию")
    for cfg_path, original_text, _cfg in candidates:
        try:
            cfg_path.write_text(original_text)
            _set_config_owner(cfg_path)
        except Exception as e:
            warn(f"Откат {cfg_path} не удался: {e} — проверьте конфиг вручную!")
    _run(["systemctl", "reset-failed", "xray"], check=False, quiet=True)
    _run(["systemctl", "restart", "xray"], check=False, quiet=True)
    _nginx_restart_if_reality()
    time.sleep(1)
    r2 = _run(["systemctl", "is-active", "xray"], capture=True, check=False)
    if r2.stdout.strip() == "active":
        success("Откат выполнен — Xray поднят на исходном конфиге")
    else:
        warn("Xray не поднялся даже после отката — проверьте journalctl -u xray")
    return False


def _geoip_set_allowlist(codes: list) -> bool:
    """Принимаем только из указанных стран, остальное — block.

    SOURCE-семантика (bugreport 17.12.2026): фильтруются КЛИЕНТЫ по
    стране источника ("source": ["geoip:cc"]) — как обещает меню
    «принимать только из выбранных стран». Раньше использовался
    невалидный ключ "geoip" (Xray падал на старте) и "ip" (адрес
    НАЗНАЧЕНИЯ — блокировал бы клиентам доступ К сайтам этих стран).

    В AWG-режиме outbound "direct" имеет sockopt.mark=AWG_FWMARK → трафик
    уходит через awg0 (exit-VPS). Для allowlist нужна семантика "напрямую,
    без туннеля" — используем "direct-local" (freedom без fwmark → default
    route ОС). См. аналогичный фикс в ru_subnets.py / as_direct.py /
    chain_nodes.py / xray_install.py.
    """
    core = _core_module()
    info    = core.info
    success = core.success
    warn    = core.warn
    AWG_EXIT_ENABLED = getattr(core, "AWG_EXIT_ENABLED", False)

    # AWG-режим: allowlist-трафик должен идти напрямую (eth0/default route),
    # а не через awg0 (exit-VPS). Используем "direct-local" без fwmark.
    _allow_outbound = "direct-local" if AWG_EXIT_ENABLED else "direct"
    info(f"Настройка allowlist: {', '.join(codes)} (outbound={_allow_outbound})")
    # Разрешить из allowlist → direct(-local), всё остальное → block.
    # Источник клиентов — "source" (не "ip" и не синг-боксовский "geoip").
    rules = [
        {"type": "field", "source": [f"geoip:{c.lower()}" for c in codes],
         "outboundTag": _allow_outbound, "comment": _GEOIP_RULE_COMMENT},
        {"type": "field", "source": ["0.0.0.0/0", "::/0"],
         "outboundTag": "block", "comment": _GEOIP_RULE_COMMENT},
    ]
    ok = _geoip_apply_routing(rules)
    if ok:
        success(f"Allowlist: {', '.join(codes)} (outbound={_allow_outbound})")
        warn("Подключения из стран вне списка блокируются на routing-уровне "
             "Xray. SSH-доступ к серверу НЕ затрагивается — он не проходит "
             "через Xray (но проверьте, что СТРАНА ВАШИХ VPN-клиентов в списке).")
    return ok


def _geoip_add_country_block(codes: list) -> bool:
    """Блокируем КЛИЕНТОВ из указанных стран (source: geoip:cc → block).
    Раньше — невалидный ключ "geoip" (Xray падал) с "ip"-семантикой
    адреса назначения."""
    core = _core_module()
    info    = core.info
    success = core.success

    info(f"Блокировка стран: {', '.join(codes)}")
    rule = {"type": "field", "source": [f"geoip:{c.lower()}" for c in codes],
            "outboundTag": "block", "comment": _GEOIP_RULE_COMMENT}
    ok = _geoip_apply_routing([rule])
    if ok:
        success(f"Заблокированы: {', '.join(codes)}")
    return ok


def _geoip_add_scanner_block() -> bool:
    """Блокирует известные диапазоны IP крупнейших интернет-сканеров.

    SOURCE-семантика: сканеры не могут ПРОЙТИ через прокси (source-CIDR →
    block). Внимание (bugreport 17.12.2026): TCP-сканеры, не прошедшие
    TLS/VLESS handshake, до routing не доходят — фаервол-уровень входа
    (меню Безопасность: [G] ingress_geoip / [RG] RKN-Guard) отрежет их
    раньше; эти правила — routing-уровень для прошедших handshake
    подключений (в т.ч. с украденными кредами)."""
    core = _core_module()
    info    = core.info
    success = core.success

    scanner_ips = [
        # Shodan
        "198.20.69.74/31", "198.20.69.96/27", "198.20.99.130/31",
        "198.20.99.132/30", "104.131.0.69",
        # Censys
        "162.142.125.0/24", "167.248.133.0/24",
        # GreyNoise
        "45.83.66.0/24", "45.83.67.0/24",
        # Rapid7 / Sonar
        "71.6.135.131", "71.6.167.142", "71.6.199.23",
        # BinaryEdge
        "45.129.14.0/24", "45.129.15.0/24",
        # LeakIX
        "176.119.7.0/24",
        # Internet Archive scanners
        "207.241.224.0/20",
    ]
    info("Блокировка диапазонов интернет-сканеров...")
    rule = {"type": "field", "source": scanner_ips,
            "outboundTag": "block", "comment": _GEOIP_RULE_COMMENT}
    ok = _geoip_apply_routing([rule])
    if ok:
        success(f"Заблокированы {len(scanner_ips)} диапазонов сканеров (источник)")
        info("Вход на порт сервера (до handshake) — фаервол: [G] ingress_geoip / "
             "[RG] RKN-Guard в меню «Безопасность»")
    return ok


def _geoip_remove_all() -> bool:
    """Удаляет ВСЕ правила модуля (маркер geoip_block + легаси-формы:
    ключ "geoip" и безкомментарные block-правила старых версий) и
    blackhole outbound. Раньше удалял только outboundTag=="block" —
    allowlist-direct переживал откат и Xray оставался лежать."""
    core = _core_module()
    CONFIG_DIR               = core.CONFIG_DIR
    _set_config_owner        = core._set_config_owner
    _run                     = core._run
    _nginx_restart_if_reality = core._nginx_restart_if_reality
    warn                     = core.warn
    success                  = core.success

    written: set = set()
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
            cfg = json.loads(cfg_path.read_text())
            routing = cfg.get("routing", {})
            routing["rules"] = [r for r in routing.get("rules", [])
                                if not _is_geoip_module_rule(r)]
            cfg["outbounds"] = [ob for ob in cfg.get("outbounds", [])
                                if ob.get("tag") != "block"]
            cfg_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False))
            _set_config_owner(cfg_path)
        except Exception as e:
            warn(f"Ошибка {cfg_path}: {e}")
    # (start-limit-fix): reset-failed перед рестартом
    _run(["systemctl", "reset-failed", "xray"], check=False, quiet=True)
    _run(["systemctl", "restart", "xray"], check=False, quiet=True)
    _nginx_restart_if_reality()
    success("Все GeoIP-правила удалены")
    return True
