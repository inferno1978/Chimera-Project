"""
chimera/modules/domain_strategy.py
───────────────────────────────────────────────────────────────────────────────
Смена domainStrategy на живом /etc/xray/config.json (меню «Настройки сети → 6»).

Зачем отдельный модуль: логика патча — чистая функция над dict, тестируется
без тяжёлого _core (конвенция репо: чистые хелперы в modules, _core — только
IO/меню-обвязка).

Кейс (стенд 2026-10-26): сервер установлен «в режиме IPv6» (шаг 8/11 →
UseIPv6v4), IPv6 на хостинге отвалился. Xray продолжает резолвить AAAA и
звонить по мёртвому v6 → сайты виснут/EOF у клиентов. Лечение без
переустановки: перевести исходящие на UseIPv4.

ЧТО ПРАВИТСЯ (apply_domain_strategy_to_config):
  • freedom-outbound'ы (direct / direct-local, кроме xray-stats-api и
    управляемых тегов — см. managed_freedom_skip_tags(): кастомные
    outbound'ы custom_outbounds и тег warp модуля youtube_warp_route;
    их стратегия принадлежит владельцу/модулю, глобальная смена её
    не затирает):
    ДУАЛ-ЗАПИСЬ domainStrategy — и в settings.domainStrategy (легаси-форма),
    и в streamSettings.sockopt.domainStrategy (каноничная форма для Xray
    26.9.30+); существующие ключи sockopt (mark/tfo/tcpFastOpen/…) — мержатся,
    не затираются;
  • dns.queryStrategy = new_ds — именно это управляет A/AAAA-приоритетом
    встроенного DNS Xray: freedom c UseIPv6v4 при queryStrategy=UseIPv4
    получает только A-записи и звонит по IPv4 (сам freedom-флаг при этом
    безвреден);
  • при new_ds == "UseIPv4": из dns.servers вычищаются IPv6-адреса —
    мёртвый v6 превращает DNS-запросы в таймауты (v6-серверы стоят первыми
    с skipFallback=False). Если после фильтра не осталось ни одного
    primary (skipFallback=False) — первым становится лучший v4-сервер;
    если серверов не осталось совсем — подставляется v4-fallback как в
    генераторе xray_install (ветка IS_IPV6_AVAILABLE=False):
    1.1.1.1 / 8.8.8.8 / 9.9.9.9. Локальные резолверы (127.0.0.1 AGH,
    dnscrypt:5300) и DoH/DoT-URL не трогаются — двоеточий в адресе нет.

ПОЧЕМУ ДУАЛ-ЗАПИСЬ, А НЕ ТОЛЬКО sockopt (исследование совместимости,
проба по тегам Xray-core raw.githubusercontent, 2026-10-26):
  • freedom.settings.domainStrategy объявлен deprecated в Xray 26.9.30+
    (journal: «The "freedom.domainStrategy" setting is deprecated and will
    be removed…migrated to "sockopt.domainStrategy"»); начиная с 26.9.30
    freedom-прокси читает стратегию ИЗ sockopt (proxy/freedom/freedom.go:57:
    h.resolveStrategy = streamSettings.SocketSettings.DomainStrategy), а
    conf-слой при загрузке авто-мигрирует значение из settings → sockopt;
  • до v26.7.x включительно — наоборот: freedom читал ТОЛЬКО свой
    settings.domainStrategy, sockopt-поле для freedom было инертно;
  • switch значений в sockopt.domainStrategy принимает UseIPv4v6/UseIPv6v4
    во ВСЕХ проверенных тегах от v1.8.24 до v26.10.21 (в v1.0.0–v1.8.0
    этих значений нет, но эти ядра физически не могут исполнить конфиги
    Химеры — REALITY/postquantum требуют 24.x+; реальный флот ≥ 24.9.30).
    Значит: дуал-запись с ОДИНАКОВЫМ значением в обоих полях даёт
    идентичное поведение на любом ядре флота (каждая версия читает
    «своё» поле, значения совпадают), а после будущего удаления
    легаси-формы конфиг продолжит работать через sockopt. Если ядро
    когда-нибудь откатят назад — заработает легаси-поле. Цена —
    косметический Warning в journal на 26.9.30+ (settings непустой) —
    поведение не меняется.

ЧТО НЕ ПРАВИТСЯ (осознанно, баг-фикс):
  • routing.domainStrategy — ДРУГАЯ настройка (AsIs / IPIfNonMatch /
    IPOnDemand): она регулирует резолв доменов ДЛЯ ПРАВИЛ маршрутизации,
    а не IPv4/IPv6-приоритет исходящих. Прежний код меню писал туда
    UseIPv4: Xray 26.x молча принимает неизвестное значение как AsIs
    (default-ветка парсера infra/conf/router.go; проверено на 26.10.21
    через `xray run -test` — конфиг «OK», но семантика тихо другая) →
    IPIfNonMatch деградирует до AsIs → ip/geoip-правила (geoip:ru,
    RIPE-префиксы РФ-direct) перестают матчить доменный трафик.

Точки входа из _core.py (do_change_domain_strategy) и генераторов
конфигов (xray_install / chain_nodes / ru_subnets / geoip_block /
as_direct / dpi_bypass / youtube_route / youtube_warp_route):
    from chimera.modules.domain_strategy import (
        apply_domain_strategy_to_config,
        make_freedom_outbound,
        set_freedom_domain_strategy,
    )
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import re
from typing import Any, Optional

# Служебный outbound статистики — стратегию не трогаем (как и прежний код меню).
NON_STRATEGY_FREEDOM_TAGS = ("xray-stats-api",)

# v4-fallback для dns.servers (зеркалит ветку IS_IPV6_AVAILABLE=False
# генераторов xray_install: первичный + запасной + skipFallback-хвост).
V4_DNS_FALLBACK: list[dict[str, Any]] = [
    {"address": "1.1.1.1", "port": 53, "network": "udp", "skipFallback": False},
    {"address": "8.8.8.8", "port": 53, "network": "udp", "skipFallback": False},
    {"address": "9.9.9.9", "port": 53, "network": "udp", "skipFallback": True},
]

# IPv6-литерал: только hex/двоеточия/точки/скобки И хотя бы одно двоеточие.
# Не матчит v4 («1.1.1.1»), домены («dns.google») и URL («https://…», «udp://…» —
# есть слэши/буквы вне hex).
_V6_LITERAL_RE = re.compile(r"^[\[\]:.0-9a-fA-F]+$")


def _is_v6_address(addr: Any) -> bool:
    """True, если адрес — IPv6-литерал (а не v4/домен/URL)."""
    if not isinstance(addr, str) or ":" not in addr:
        return False
    return bool(_V6_LITERAL_RE.match(addr))


def is_domain_address(addr: Any) -> bool:
    """True, если адрес — домен (буквы/точки), а не IP-литерал v4/v6.

    Дуальный классификатор к _is_v6_address(): v4-литерал — только
    цифры и точки; всё остальное без двоеточий (есть буквы) — домен.
    Используется пин-логикой диалов: domainStrategy имеет смысл ТОЛЬКО
    на доменных адресах (на IP-литерале резолвить нечего — поле инертно).
    """
    a = (addr or "").strip() if isinstance(addr, str) else ""
    if not a or ":" in a:                       # v6-литерал / пусто
        return False
    return not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", a)


# Стратегии, бесполезные/вредные без живого IPv6 (мёртвый v6 → таймауты/EOF
# вместо мгновенного фолбэка) — деградируют до UseIPv4.
_V6_REQUIRING = frozenset({"UseIPv6v4", "UseIPv4v6", "UseIPv6"})


def resolve_outbound_strategy(preferred: str = "",
                              ipv6_available: bool = False) -> str:
    """
    Фактическая domainStrategy исходящих для генераторов конфигов.

    Приоритет (кейс 91.х: state «strategy»=UseIPv4, а конфиг сгенерён
    UseIPv6v4 из-за хардкода):
      1. выбор юзера при установке (state.json «strategy» /
         PARAM_DOMAIN_STRATEGY) — «как указано при установке»;
      2. пустой выбор — адаптивно по живому IPv6 ноды («как нужно»):
         UseIPv6v4 при v6, иначе UseIPv4 (та же рекомендация, что
         показывает установщик на шаге 8);
      3. v6-приоритетная стратегия при отсутствии живого IPv6 —
         деградация до UseIPv4 (кейс «IPv6 отвалился после установки»).

    :param preferred: значение из state/промпта ("" = не задано).
    :param ipv6_available: живой статус IPv6 (IS_IPV6_AVAILABLE —
        preflight при установке, quick-verify при загрузке state).
    """
    pref = (preferred or "").strip()
    if not pref:
        return "UseIPv6v4" if ipv6_available else "UseIPv4"
    if not ipv6_available and pref in _V6_REQUIRING:
        return "UseIPv4"
    return pref


def resolve_exit_node_strategy(preferred: str = "") -> str:
    """
    Стратегия для конфигов exit-нод, ГЕНЕРИРУЕМЫХ С ENTRY и копируемых
    вручную (/root/xray_config_exit_node*.json → /etc/xray/config.json).

    IPv6-статус exit-ноды неизвестен (её state.json недоступен с entry),
    поэтому «как нужно» = самоподстраивающийся UseIPv6v4: freedom
    резолвит обе семьи и при недоступности v6 откатывается на v4
    (proxy/freedom/freedom.go: retry.ExponentialBackoff + HasStrategy).
    Явный UseIPv4 из state entry — сигнал владельца «v4-only инфраструктура»,
    уважаем; UseIP/UseIPv6 — passthrough.

    :param preferred: PARAM_DOMAIN_STRATEGY entry-ноды.
    """
    pref = (preferred or "").strip()
    if pref in ("", "UseIPv6v4", "UseIPv4v6"):
        return "UseIPv6v4"
    return pref


# ────────────────────────────────────────────────────────────────────────────
# НАТИВНЫЙ IPv6: детект для диалов chain-exit/хоп-доменов (кейс №10, 30.11.2026)
# ────────────────────────────────────────────────────────────────────────────

# Туннельные/виртуальные интерфейсы: v6-путь через них — НЕ «нативный»
# (wg-warp = Cloudflare WARP; awg* = AmneziaWG-каскад; tun/tap — VPN;
# veth/br- — docker-мосты). Физика флота (eth*/ens*/enp*/eno*/venet*/bond*)
# не матчится ни одним префиксом.
_TUNNEL_IFACE_RE = re.compile(
    r"^(?:wg|awg|tun|tap|ppp|pppoe|ovpn|openvpn|gretap|gre|ip6tnl|sit|"
    r"vti6?|erspan|tailscale|zerotier|zero|l2tp|ifb|metals|docker|veth|br-)",
    re.IGNORECASE,
)


def _gua_hextet(addr_v6: str) -> bool:
    """GUA (2000::/3)? Первый hextet >> 13 == 1 (2606✓; fd66/fe80 ✗)."""
    try:
        return (int(addr_v6.split(":", 1)[0], 16) >> 13) == 1
    except ValueError:
        return False


def has_native_ipv6() -> bool:
    """Нативный (физический интерфейс) IPv6 на ЭТОЙ ноде — не туннельный.

    Отличен от IS_IPV6_AVAILABLE / _verify_ipv6_connectivity_quick()
    из _core: те честно отвечают «есть ли работающий v6-путь ВООБЩЕ» —
    wg-warp (GUA 2606:…/128 + default-маршрут) даёт «да». Для прямых
    соединений это правда; для диалов chain-exit/хоп-доменов — яд
    (кейс №10, 30.11.2026): WARP-егресс 2a09:bac* SHARED и забанен на
    выходах (fail2ban банит сканеров с тех же адресов) → TCP-хендшейк
    проходит, data-фаза молча умирает при полностью живых нодах.

    Критерий нативности — ОБА условия:
      1. глобальный v6-адрес (GUA 2000::/3; ULA fd*/fe80 не в счёт) на
         НЕ-туннельном интерфейсе;
      2. default v6-маршрут через НЕ-туннельный интерфейс.

    Отказ (нет ip / таймаут / битый вывод) → False: безопасное
    направление — генератор пинует диал на v4 (A-записи живых exit'ов
    работают всегда; деградация — потеря v6-преференса, НЕ
    коннективность). Натив-v6 нода от ложного False не страдает
    катастрофически: v4-диалы exit'ов остаются полностью рабочими.

    NB: не кеширует — для частых вызовов см. node_has_native_ipv6().
    """
    import subprocess
    try:
        r = subprocess.run(["ip", "-6", "addr", "show", "scope", "global"],
                           capture_output=True, text=True, timeout=5)
        gua_on_native = False
        iface = ""
        for ln in (r.stdout or "").splitlines():
            m = re.match(r"^\d+:\s+([^:@\s]+)[@:]", ln)
            if m:
                iface = m.group(1)
                continue
            m = re.match(r"\s*inet6\s+([0-9a-fA-F:]+)/", ln)
            if m and iface and _gua_hextet(m.group(1)) \
                    and not _TUNNEL_IFACE_RE.match(iface):
                gua_on_native = True
        if not gua_on_native:
            return False
        r2 = subprocess.run(["ip", "-6", "route", "show", "default"],
                            capture_output=True, text=True, timeout=5)
        for ln in (r2.stdout or "").splitlines():
            m = re.search(r"\bdev\s+(\S+)", ln)
            if m and not _TUNNEL_IFACE_RE.match(m.group(1)):
                return True
        return False
    except Exception:
        return False


_NATIVE_V6_CACHE: Optional[bool] = None


def node_has_native_ipv6() -> bool:
    """has_native_ipv6() с кешем на процесс (генераторы/зонды зовут часто).

    Свежесть вердикта = время жизни процесса (TUI-сессия, cron-прогон
    health-monitor): топология меняется ребутом/перенастройкой туннелей —
    процесс перезапускается, вердикт пересчитывается. Тесты могут
    сбрасывать кеш напрямую (_NATIVE_V6_CACHE = None) либо патчить
    has_native_ipv6.
    """
    global _NATIVE_V6_CACHE
    if _NATIVE_V6_CACHE is None:
        _NATIVE_V6_CACHE = has_native_ipv6()
    return _NATIVE_V6_CACHE


def set_freedom_domain_strategy(ob: dict[str, Any],
                                 domain_strategy: str) -> bool:
    """
    Дуал-запись domainStrategy в один freedom-outbound (in-place).

    Пишет settings.domainStrategy (легаси, живёт до удаления в Xray) И
    streamSettings.sockopt.domainStrategy (канонично с 26.9.30+).
    Существующие ключи sockopt (mark, tcpFastOpen, …) и settings
    мержатся, не затираются; корневое поле outbound sendThrough не
    трогается вовсе (привязка источника — не стратегия).

    :return: True, если хоть одно поле изменилось.
    """
    if not isinstance(ob, dict) or ob.get("protocol") != "freedom":
        return False
    if ob.get("tag") in NON_STRATEGY_FREEDOM_TAGS:
        return False
    changed = False
    settings = ob.setdefault("settings", {})
    if not isinstance(settings, dict):
        return False
    if settings.get("domainStrategy") != domain_strategy:
        settings["domainStrategy"] = domain_strategy
        changed = True
    sockopt = (ob.setdefault("streamSettings", {}).setdefault("sockopt", {}))
    if isinstance(sockopt, dict) and sockopt.get("domainStrategy") != domain_strategy:
        sockopt["domainStrategy"] = domain_strategy
        changed = True
    return changed


def make_freedom_outbound(tag: str, domain_strategy: str,
                           mark: int | None = None,
                           send_through: str | None = None) -> dict[str, Any]:
    """
    Собрать freedom-outbound с дуал-записью domainStrategy.

    Единая точка правды для генераторов конфигов (xray_install,
    chain_nodes, ru_subnets, …): конфиг сразу содержит обе формы —
    легаси settings.domainStrategy (для ядер ≤ 26.7.x и отката назад)
    и streamSettings.sockopt.domainStrategy (для 26.9.30+ и будущего
    удаления легаси-формы). Значения всегда одинаковые → поведение
    идентично на любом ядре (см. докстринг модуля).

    :param mark: fwmark (AWG policy routing) — мержится в sockopt.
    :param send_through: привязка source-адреса — КОРНЕВОЕ поле
        outbound («sendThrough» рядом с protocol/tag), НЕ settings:
        ядро (проверено 26.12.22 cb0b20e живым сравнением) молча
        игнорирует settings.sendThrough — `xray run -test` проходит,
        но привязка не работает, трафик уходит мимо туннеля с IP
        хоста (баг-репорт 26.12.2026: WARP-v6 «warp=off colo=FRA»).
    """
    settings: dict[str, Any] = {"domainStrategy": domain_strategy}
    sockopt: dict[str, Any] = {"domainStrategy": domain_strategy}
    if mark is not None:
        sockopt["mark"] = mark
    out: dict[str, Any] = {
        "protocol": "freedom",
        "tag": tag,
        "settings": settings,
        "streamSettings": {"sockopt": sockopt},
    }
    if send_through is not None:
        out["sendThrough"] = send_through
    return out


def managed_freedom_skip_tags() -> set:
    """
    Теги freedom-outbound'ов, чья domainStrategy НЕ трогается глобальной
    сменой стратегии (меню «Настройки сети → 6», v6_adaptive, chain_nodes).

    Принадлежат владельцам, а не глобальной политике ноды:
      • кастомные outbound'ы (custom_outbounds.co_state_tags()) —
        например direct-v4/warp-v6 с осознанным пином стратегии;
      • YouTube→WARP (youtube_warp_route.py, тег «warp») — стратегию и
        sendThrough пересчитывает сам модуль по состоянию туннеля;
      • WARP-pool (warp_pool.py, теги «warp-slot-*») — sequential-v6
        egress «warp-slot-seq» (freedom с sendThrough=<warp_v6> и
        UseIPv6: глобальная смена не должна переписывать стратегию при
        живом v6-егрессе, баг-репорт 27.12.2026) + теги живых
        параллельных слотов (freedom + fwmark).

    Ленивый импорт — без цикла (custom_outbounds и warp_pool не
    импортируют domain_strategy на уровне модуля; на момент вызова все
    загружены). Ошибка чтения state → пустое множество (недоступность
    модуля не должна ронять смену стратегии).
    """
    tags: set = set()
    try:
        from chimera.modules.custom_outbounds import co_state_tags
        tags |= {t for t in co_state_tags() if t}
    except Exception:
        pass
    try:
        from chimera.modules import warp_pool
        tags.add(warp_pool.SEQ_XRAY_TAG)
        for ob in warp_pool.xray_outbound_entries():
            _t = ob.get("tag")
            if _t:
                tags.add(_t)
    except Exception:
        pass
    tags.add("warp")
    return tags


def apply_domain_strategy_to_config(config: dict[str, Any],
                                    new_ds: str,
                                    skip_tags: "set | None" = None) -> list[str]:
    """
    Патчит config.json (в in-place) под новую domainStrategy.

    :param config: разобранный JSON конфига Xray (mutated)
    :param new_ds: UseIPv6v4 | UseIPv4v6 | UseIP | UseIPv4
    :param skip_tags: теги freedom-outbound'ов, чью стратегию не трогаем
        (managed_freedom_skip_tags() — кастомные outbound'ы и warp;
        глобальная смена не должна затирать осознанные пины владельца,
        баг-репорт 26.12.2026: после смены «Настройки сети → 6» у
        direct-v4/warp-v6 перезаписывалась strategy → WARP-схема
        молча ломалась)
    :return: список человекочитаемых изменений (для лога меню); пустой —
             конфиг уже соответствовал стратегии.
    """
    changes: list[str] = []
    skip = set(skip_tags or ())

    # 1) freedom-outbound'ы (кроме служебного xray-stats-api и
    #    управляемых модулями тегов) — дуал-запись
    for ob in config.get("outbounds", []) or []:
        if not isinstance(ob, dict) or ob.get("protocol") != "freedom":
            continue
        _tag = ob.get("tag", "?")
        if _tag in NON_STRATEGY_FREEDOM_TAGS or _tag in skip:
            continue
        if set_freedom_domain_strategy(ob, new_ds):
            changes.append(
                f"outbound «{_tag}»: domainStrategy → {new_ds} "
                f"(settings + sockopt)")

    # 2) dns.queryStrategy (+ 3) v4-only: вычистить мёртвые IPv6-DNS)
    dns = config.get("dns")
    if isinstance(dns, dict):
        cur_q = dns.get("queryStrategy", "")
        if cur_q != new_ds:
            dns["queryStrategy"] = new_ds
            changes.append(
                f"dns.queryStrategy: {cur_q or '(не задан)'} → {new_ds}")

        if new_ds == "UseIPv4":
            servers = dns.get("servers")
            if isinstance(servers, list) and servers:
                kept: list[Any] = []
                for s in servers:
                    addr = s.get("address") if isinstance(s, dict) else s
                    if _is_v6_address(addr):
                        continue
                    kept.append(s)
                removed = len(servers) - len(kept)
                if not kept:
                    dns["servers"] = [dict(s) for s in V4_DNS_FALLBACK]
                    changes.append(
                        "dns.servers: все серверы были IPv6 — подставлен "
                        "v4-fallback (1.1.1.1 / 8.8.8.8 / 9.9.9.9)")
                elif removed:
                    # Хотя бы один primary (skipFallback=False) должен
                    # остаться — иначе весь список «fallback-only».
                    dict_kept = [s for s in kept if isinstance(s, dict)]
                    if dict_kept and all(s.get("skipFallback") for s in dict_kept):
                        first = dict_kept[0]
                        first["skipFallback"] = False
                    dns["servers"] = kept
                    changes.append(
                        f"dns.servers: удалено {removed} IPv6-сервер(ов), "
                        f"осталось {len(kept)}")

    return changes
