#!/usr/bin/env python3
"""
Chimera Project — Entry Point
======================================
Multi-Protocol Anti-DPI Installer

Запуск: sudo python3 main.py

Этот файл — тонкая обёртка. Вся логика находится в chimera/_core.py.
Версия берётся динамически из chimera.__version__ — при бампе
версии в __init__.py не нужно вручную обновлять хардкод здесь.
"""

import sys
import os
import json
from pathlib import Path

# =============================================================================
#  Загружаем весь код установщика из монолита
# =============================================================================
# Используем exec чтобы _core.py выполнился в глобальном пространстве имён —
# так все его переменные, функции и monkey-patch input() работают точно так же
# как в оригинальном install.py
_core_path = Path(__file__).parent / "chimera" / "_core.py"
with open(_core_path, encoding="utf-8") as _f:
    _core_src = _f.read()

exec(compile(_core_src, str(_core_path), "exec"), globals())  # noqa: S102

# =============================================================================
#  Регистрируем __main__ как chimera._core в sys.modules
#  КРИТИЧНО: без этого _core_module() в вынесенных модулях создаёт ОТДЕЛЬНЫЙ
#  экземпляр _core.py (через importlib), и setattr(core, "PARAM_DOMAIN", ...)
#  пишет в другой namespace — do_full_install и main_menu не видят изменения.
#  С этой строкой _core_module() возвращает __main__ — тот же namespace,
#  где _core.py был exec'нут, и мутации глобалей распространяются корректно.
# =============================================================================
sys.modules["chimera._core"] = sys.modules["__main__"]

# =============================================================================
#  Точка входа (перенесена из оригинального if __name__ == "__main__":)
# =============================================================================

# --- Headless переключение режима (вызывается из auto-fallback cron) ---
if "--switch-mode-a" in sys.argv or "--switch-mode-b" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    _init_pkg_mgr()
    target = "A" if "--switch-mode-a" in sys.argv else "B"
    if not STATE_FILE.exists():
        print("ERROR: state.json не найден", file=sys.stderr)
        sys.exit(1)
    try:
        _st = json.loads(STATE_FILE.read_text())
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
    current = _st.get("install_mode", "A")
    if current == target:
        log_to_file("INFO", f"--switch-mode-{target.lower()}: режим уже {target}, пропуск.")
        sys.exit(0)
    import builtins as _builtins
    _orig_input = _builtins.input
    _builtins.input = lambda _="": "y"
    try:
        switch_mode_ab()
    finally:
        _builtins.input = _orig_input
    sys.exit(0)

# --- Полный REALITY-зонд одной exit-ноды (мост failover-watchdog, волна-5) ---
# Голый TCP к REALITY-порту — бан-фуд fail2ban/DPI-detector на ноде-цели
# (живой кейс окт.2026 №3): watchdog зондирует exit-ноды полным
# REALITY-зондом (паттерн HM), TCP — только последний рубеж.
# stdout: "up"/"down"; exit 0/1/2. root не нужен (зонд безпривилегирован).
if "--hm-check" in sys.argv:
    _idx = sys.argv.index("--hm-check")
    _tgt = sys.argv[_idx + 1].strip() if _idx + 1 < len(sys.argv) else ""
    from chimera.modules.node_health_monitor import hm_check_cli
    sys.exit(hm_check_cli(_tgt))

# --- Режим ежесуточного обновления РФ подсетей ---
if "--update-ru-subnets" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    _ru_subnets_cli_update()
    sys.exit(0)

# --- Режим ежесуточного обновления AS-direct префиксов ---
if "--update-as-direct" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    _as_direct_cli_update()
    sys.exit(0)

# --- RKN-Guard: обновление списков подсетей по таймеру ---
if "--rkn-update" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.rkn_guard import rkn_cli_update
    sys.exit(rkn_cli_update())

# --- Сброс SQLite-кэша ASN-префиксов ---
if "--clear-asn-cache" in sys.argv:
    idx = sys.argv.index("--clear-asn-cache")
    target = sys.argv[idx + 1].strip() if idx + 1 < len(sys.argv) else "all"
    if target.lower() in ("all", ""):
        try:
            if ASN_CACHE_DB.exists():
                conn = _asn_cache_connect()
                rows = conn.execute("SELECT key FROM prefix_cache").fetchall()
                conn.execute("DELETE FROM prefix_cache")
                conn.commit()
                conn.close()
                print(f"[ASN кэш] Удалено {len(rows)} записей из {ASN_CACHE_DB}")
            else:
                print("[ASN кэш] БД не существует — нечего сбрасывать")
        except Exception as e:
            print(f"[ASN кэш] Ошибка: {e}", file=sys.stderr)
            sys.exit(1)
    elif target.lower() in ("ru", "ru_delegated"):
        _asn_cache_delete("ru_delegated")
        print("[ASN кэш] Удалена запись 'ru_delegated'")
    else:
        asn = target.upper()
        if not asn.startswith("AS"):
            asn = f"AS{asn}"
        key = f"asn:{asn}"
        _asn_cache_delete(key)
        print(f"[ASN кэш] Удалена запись '{key}'")
    sys.exit(0)

# --- DPI-детектор (из cron каждые 5 мин) ---
if "--dpi-check" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.dpi_detector import _dpi_run_once
    n = _dpi_run_once()
    if n:
        print(f"[DPI] Заблокировано: {n}")
    sys.exit(0)

# --- DPI-Response: авто-реакция на DPI-атаку (из cron каждые 5 мин) ---
if "--dpi-response" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.dpi_response import dpi_response_run_once
    out = dpi_response_run_once()
    if out.get("level", 0) > 0:
        print(f"[DPI-RESPONSE] level={out['level']} actions={out['actions']}")
    sys.exit(0)

# --- Mask Gate: гейт маскировки (live-захват + nDPI/tshark/builtin) ---
if "--mask-gate" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root (tcpdump)", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.mask_gate import (
        run_mask_gate, get_xray_port, generate_probe_traffic,
        get_server_ip_from_state)
    _port = None
    _argv = sys.argv[sys.argv.index("--mask-gate") + 1:]
    if _argv and _argv[0].isdigit():
        _port = int(_argv[0])
    if _port is None:
        _port = get_xray_port()  # state.json → /etc/xray/config.json
    if _port is None:
        print("ERROR: порт Xray не найден в state.json и /etc/xray/config.json"
              " (укажите: --mask-gate <port>)",
              file=sys.stderr)
        sys.exit(1)
    _ip = get_server_ip_from_state()
    if _ip:
        generate_probe_traffic(_ip, _port, count=3)
    _rep = run_mask_gate(port=_port, live=True)
    print(f"[MASK-GATE] verdict={_rep['verdict']} flows={_rep['flows']} "
          f"clean={_rep['clean_flows']} suspect={_rep['suspect_flows']} "
          f"fail={_rep['fail_flows']}")
    for _r in _rep.get("reasons", []):
        print(f"  • {_r}")
    sys.exit(0 if _rep["verdict"] in ("PASS", "SUSPECT") else 1)

# --- Mask Gate: offline-оценка готового PCAP ---
if "--mask-gate-pcap" in sys.argv:
    _idx = sys.argv.index("--mask-gate-pcap")
    if _idx + 1 >= len(sys.argv):
        print("ERROR: укажите путь: --mask-gate-pcap <file.pcap> [port]",
              file=sys.stderr)
        sys.exit(1)
    _pcap = sys.argv[_idx + 1]
    _port = int(sys.argv[_idx + 2]) if _idx + 2 < len(sys.argv) and sys.argv[_idx + 2].isdigit() else None
    from chimera.modules.mask_gate import run_mask_gate
    _rep = run_mask_gate(pcap_path=_pcap, port=_port, live=False)
    print(f"[MASK-GATE] verdict={_rep['verdict']} flows={_rep['flows']} "
          f"clean={_rep['clean_flows']} suspect={_rep['suspect_flows']} "
          f"fail={_rep['fail_flows']}")
    for _r in _rep.get("reasons", []):
        print(f"  • {_r}")
    sys.exit(0 if _rep["verdict"] in ("PASS", "SUSPECT") else 1)

# --- DPI Gate: оценка PCAP через GBDT-модель ---
if "--dpi-gate-eval" in sys.argv:
    _idx = sys.argv.index("--dpi-gate-eval")
    if _idx + 1 >= len(sys.argv):
        print("ERROR: укажите путь: --dpi-gate-eval <file.pcap> [udp_port]",
              file=sys.stderr)
        sys.exit(1)
    _pcap = sys.argv[_idx + 1]
    _port = int(sys.argv[_idx + 2]) if _idx + 2 < len(sys.argv) and sys.argv[_idx + 2].isdigit() else None
    from chimera.modules.dpi_gate import evaluate_pcap, save_report
    try:
        _rep = evaluate_pcap(Path(_pcap), port=_port)
    except Exception as _e:
        print(f"ERROR: {_e}", file=sys.stderr)
        sys.exit(2)
    if not _rep.get("ok"):
        print(f"ERROR: {_rep.get('detail', 'ошибка')}", file=sys.stderr)
        sys.exit(2)
    _p = save_report(_rep)
    print(f"[DPI-GATE] overall={_rep['overall']} flows={_rep['flows']} "
          f"tunnel={_rep['tunnel_flows']} benign={_rep['benign_flows']}")
    for _fr in _rep.get("flow_reports", [])[:20]:
        print(f"  {_fr['flow']} pkts={_fr['packets']:>4} → {_fr['verdict']:<10} "
              f"p_tunnel_max={_fr['p_tunnel_max']:.3f}")
    if _p:
        print(f"  отчёт: {_p}")
    sys.exit(0 if _rep["overall"] != "tunnel" else 1)

# --- Smart Balancer (из cron каждые N минут) ---
if "--smart-balance" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.smart_balancer import _awg_guard_cron, _smart_balancer_run_once
    if not _awg_guard_cron("SmartBalancer"):
        _smart_balancer_run_once()
    sys.exit(0)

# --- Наблюдатель переключений exit-нод (из cron / вручную) ---
# Кейс окт.2026 №8: ротация ушла нативному chain-balancer Xray —
# уведы о переключениях пропали; наблюдатель возвращает их.
if "--exit-watcher" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.exit_switch_watcher import run_once as _ew_run_once
    force = "--force" in sys.argv
    _ew_run_once(force=force)
    sys.exit(0)

# --- v6-adaptive: авто-стратегия DNS/domain по живому IPv6 ---
# Кейс 03.11.2026 (203.0.113.55): адрес+шлюз есть, маршрутизация /64
# мертва -> preflight ставит UseIPv4; watcher сам вернёт UseIPv6v4,
# когда хостер починит маршрут. Действует только при strategy="" (auto).
# --v6-adaptive on|off|status — управление; --v6-adaptive-check — прогон.
if "--v6-adaptive" in sys.argv or "--v6-adaptive-check" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.v6_adaptive import main as _v6a_main
    sys.exit(_v6a_main(sys.argv[1:]))

# --- System Doctor: медосмотр ОС + безопасные авто-фиксы (кейс №13) ---
# --system-doctor            — только проверка (безопасный дефолт)
# --system-doctor --fix      — чинить по тумблерам конфига
# --system-doctor --dry-run  — показать план фиксов, ничего не менять
# --system-doctor --only a,b — подмножество проверок
# --system-doctor --install  — поставить ежедневный cron
if "--system-doctor" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.system_doctor import (
        build_console_report, install_system_doctor, run_once)
    if "--install" in sys.argv:
        ok, msg = install_system_doctor()
        print(("[OK] " if ok else "[FAIL] ") + msg)
        sys.exit(0 if ok else 1)
    only = None
    if "--only" in sys.argv:
        i = sys.argv.index("--only")
        if i + 1 < len(sys.argv):
            only = [x.strip() for x in sys.argv[i + 1].split(",") if x.strip()]
    mode = "fix" if "--fix" in sys.argv else "check"
    rep = run_once(mode=mode, only=only, dry_run="--dry-run" in sys.argv)
    print(build_console_report(rep))
    c = rep.get("counts") or {}
    sys.exit(2 if (c.get("crit") or rep.get("fix_errors")) else
             (1 if c.get("warn") else 0))

# --- Pinned-нода: проверка доступности и авто-fallback (из cron) ---
if "--pinned-fallback-check" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.smart_balancer import _awg_guard_cron
    from chimera.modules.dpi_detector import _pinned_node_check_and_fallback
    if _awg_guard_cron("PinnedFallback"):
        sys.exit(0)
    if STATE_FILE.exists():
        try:
            _st = json.loads(STATE_FILE.read_text())
            CHAIN_NODES             = _st.get("chain_nodes", [])
            CHAIN_PINNED_NODE_INDEX = _st.get("chain_pinned_node_index", -1)
            INSTALL_MODE            = _st.get("install_mode", "A")
            CHAIN_BALANCER_STRATEGY = _st.get("chain_balancer_strategy", "roundRobin")
        except Exception:
            pass
    switched = _pinned_node_check_and_fallback()
    if switched:
        print("[PINNED-FALLBACK] Нода заменена — см. /var/log/xray-auto-fallback.log")
    sys.exit(0)

# --- Geo Guard: авто-страж гео-правил split tunneling (кейс 13.12.2026) ---
# --geo-guard            — TUI-меню (Диагностика → GG)
# --geo-guard-check      — сверка (cron/ручной)
# --geo-guard-fix        — сверка + авто-восстановление [--dry-run]
# --geo-guard-status     — разовый отчёт без журнала/TG
# --geo-guard-install    — поставить cron-расписание
# --geo-guard-uninstall  — снять расписание
if any(a in sys.argv for a in ("--geo-guard", "--geo-guard-check",
                               "--geo-guard-fix", "--geo-guard-status",
                               "--geo-guard-install", "--geo-guard-uninstall")):
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.geo_guard import cli_main as _gg_cli_main
    sys.exit(_gg_cli_main(sys.argv[1:]))

# --- WARP Guard: страж туннеля WARP (деградация → гигиена → новый endpoint) ---
# --warp-guard            — TUI-меню (WARP → 11 Страж туннеля)
# --warp-guard-check      — тик: пробы через туннель + оценка окна (без действий)
# --warp-guard-heal       — тик + пересборка при деградации [--dry-run]
# --warp-guard-status     — сводка из state (без проб/TG/журнала)
# --warp-guard-install    — поставить cron-расписание (режим auto)
# --warp-guard-uninstall  — снять расписание
if any(a in sys.argv for a in ("--warp-guard", "--warp-guard-check",
                               "--warp-guard-heal", "--warp-guard-status",
                               "--warp-guard-install", "--warp-guard-uninstall")):
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.warp_guard import cli_main as _wg_cli_main
    sys.exit(_wg_cli_main(sys.argv[1:]))

# --- Быстрый статус без меню ---
if "--status" in sys.argv:
    _init_pkg_mgr()
    do_quick_status()
    sys.exit(0)

# --- Разовый авто-бан (из cron) ---
if "--autoban" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    _autoban_run_once()
    sys.exit(0)

# --- Автоматический бэкап по расписанию (вызывается из cron) ---
if "--scheduled-backup" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    _scheduled_backup_run()
    sys.exit(0)

# --- Отправка TG-уведомления (вызывается из bash-скриптов watchdog и autoupdate) ---
if "--tg-event" in sys.argv:
    idx = sys.argv.index("--tg-event")
    if idx + 2 < len(sys.argv):
        _tg_notify_event(sys.argv[idx + 1], sys.argv[idx + 2])
    elif idx + 1 < len(sys.argv):
        _tg_notify_event(sys.argv[idx + 1])
    sys.exit(0)

# --- Fail2Ban: TG-уведомления о банах (кейс 27.12.2026; меню [5]→[9]) ---
# on/off/status для action chimera-telegram + скрипта отправки.
# digest-on/digest-off/digest-send — дайджест-режим (кейс 28.12.2026:
# 60+ уведов за 40 минут от сканер-подсетей): баны копятся в журнал,
# одно агрегированное сообщение раз в сутки (время/формат — меню [5]→[9]→[4]).
if "--f2b-notify" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.fail2ban_setup import (
        install_f2b_notify, remove_f2b_notify, f2b_notify_status,
        f2b_digest_set_mode, _F2B_DIGEST_SCRIPT)
    _i = sys.argv.index("--f2b-notify")
    _mode = sys.argv[_i + 1].strip().lower() if _i + 1 < len(sys.argv) else "status"
    if _mode in ("on", "install"):
        sys.exit(0 if install_f2b_notify() else 1)
    if _mode in ("off", "remove"):
        sys.exit(0 if remove_f2b_notify() else 1)
    if _mode == "digest-on":
        sys.exit(0 if f2b_digest_set_mode("digest") else 1)
    if _mode == "digest-off":
        sys.exit(0 if f2b_digest_set_mode("instant") else 1)
    if _mode == "digest-send":
        # --force: расписание игнорируется (тест дайджеста в чат)
        if not _F2B_DIGEST_SCRIPT.exists():
            print("ERROR: дайджест не установлен "
                  "(сначала --f2b-notify on)", file=sys.stderr)
            sys.exit(1)
        import subprocess as _sp
        sys.exit(_sp.run([str(_F2B_DIGEST_SCRIPT), "--force"]).returncode)
    if _mode == "status":
        _st = f2b_notify_status()
        print("action_installed: %s" % _st["files"])
        print("tg_configured:    %s" % _st["tg_configured"])
        print("event_enabled:    %s" % _st["event_enabled"])
        print("fail2ban_active:  %s" % _st["f2b_active"])
        print("mode:             %s (%s)" % (
            _st["mode"], "дайджест раз в сутки" if _st["mode"] == "digest"
            else "мгновенные уведы"))
        print("digest_time:      %s" % _st["digest_time"])
        print("digest_installed: %s" % _st["digest_installed"])
        print("digest_journal:   %s bans" % _st["digest_journal"])
        _dl = _st.get("digest_last")
        if _dl and _dl.get("ts"):
            import time as _t
            print("digest_last:      %s — %s bans (%s)" % (
                _t.strftime("%d.%m %H:%M", _t.localtime(_dl["ts"])),
                _dl.get("count"), _dl.get("status")))
        sys.exit(0)
    print("Использование: --f2b-notify on|off|status|digest-on|digest-off|digest-send",
          file=sys.stderr)
    sys.exit(2)

# --- Проверка TTL-пользователей (из cron каждые 30 мин) ---
if "--ttl-check" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    removed = _ttl_check_and_expire()
    if removed:
        print(f"[TTL] Удалено {removed} пользователей с истёкшим сроком")
    else:
        print("[TTL] Истёкших пользователей нет")
    sys.exit(0)

# --- Проверка лимитов трафика (из cron каждые 15 мин) ---
# Единая точка входа через user_lifecycle.check_traffic_limits() —
# централизованная multi-protocol блокировка при превышении лимита.
if "--traffic-check" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    try:
        from chimera.modules.user_lifecycle import check_traffic_limits
        blocked = check_traffic_limits()
        if blocked:
            print(f"[TRAFFIC] Заблокировано {blocked} пользователей превысивших лимит")
        else:
            print("[TRAFFIC] Превышений лимита нет")
    except Exception as e:
        print(f"[TRAFFIC] Ошибка: {e}", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)

# --- Единый lifecycle cleanup (TTL + traffic + AWG peers) ---
# Заменяет несколько разрозненных cron-задач одной. Можно вызывать из cron
# каждые 5 минут вместо отдельных --ttl-check / --traffic-check.
if "--lifecycle-cleanup" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    try:
        from chimera.modules.user_lifecycle import run_cleanup
        result = run_cleanup()
        print(f"[LIFECYCLE] TTL blocked: {result['ttl_blocked']}, "
              f"traffic blocked: {result['traffic_blocked']}, "
              f"AWG peers removed: {result['awg_peers_removed']}")
    except Exception as e:
        print(f"[LIFECYCLE] Ошибка: {e}", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)

# --- Обновление ingress GeoIP блокировки (из cron еженедельно) ---
if "--ingress-geoip-update" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.ingress_geoip import _ingress_remove, _ingress_enable, _ingress_state_load
    _st = _ingress_state_load()
    if not _st.get("enabled"):
        print("[ingress-geoip] Блокировка не включена — пропуск")
        sys.exit(0)
    port = _st.get("port", 443)
    print(f"[ingress-geoip] Обновляю РФ-подсети, порт {port}...")
    _ingress_remove()
    _ingress_enable(port)
    print("[ingress-geoip] Готово")
    sys.exit(0)

# --- Обновление GeoIP-баз Telemt Panel (из cron ежемесячно) ---
if "--telemt-panel-geoip-update" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules import telemt_panel as _tp
    if not _tp._is_installed():
        print("[telemt-panel-geoip] Панель не установлена — пропуск")
        sys.exit(0)
    use_maxmind = "--maxmind" in sys.argv
    city_db, asn_db = _tp._geoip_auto_download(use_maxmind_mirror=use_maxmind)
    if not city_db:
        print("[telemt-panel-geoip] Не удалось скачать City-базу", file=sys.stderr)
        sys.exit(1)
    _tp._geoip_patch_config(city_db, asn_db)
    _tp._run(["systemctl", "restart", _tp.SERVICE_NAME])
    print("[telemt-panel-geoip] GeoIP базы обновлены, панель перезапущена")
    sys.exit(0)

# --- Hysteria2: установка Exit-ноды ---
if "--h2-install-exit" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.hysteria2_exit_mgr import h2_exit_install
    _h2_raw = ""
    if "--h2-port" in sys.argv:
        _idx = sys.argv.index("--h2-port")
        _h2_raw = sys.argv[_idx + 1] if _idx + 1 < len(sys.argv) else "443"
    _h2_ports = [int(p.strip()) for p in _h2_raw.split(",")
                 if p.strip().isdigit()] if _h2_raw else [443]
    h2_exit_install(ports=_h2_ports)
    sys.exit(0)

# --- Hysteria2: статус ---
if "--h2-status" in sys.argv:
    from chimera.modules.hysteria2_exit_mgr import h2_exit_status
    print(json.dumps(h2_exit_status(), indent=2, ensure_ascii=False))
    sys.exit(0)

# --- Hysteria2: health check (из cron) ---
if "--h2-health" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    from chimera.modules.hysteria2_health import h2_health_check_cron
    h2_health_check_cron()
    sys.exit(0)

# --- TrustTunnel: health check (из cron) ---
if "--trusttunnel-health" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    from chimera.modules.trusttunnel_health import trusttunnel_health_check_cron
    trusttunnel_health_check_cron()
    sys.exit(0)

# --- TrustTunnel: traffic stats (из cron) ---
if "--trusttunnel-stats" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    from chimera.modules.trusttunnel_stats import trusttunnel_stats_cron
    trusttunnel_stats_cron()
    sys.exit(0)

# --- Hysteria2: watchdog (из cron каждые 2 мин) ---
if "--h2-watchdog-run" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    from chimera.modules.hysteria2_watchdog import h2_watchdog_run
    h2_watchdog_run()
    sys.exit(0)

# --- nginx: watchdog (из systemd-timer каждые 2 мин или вручную) ---
# Запускает _nginx_watchdog_run() — полную проверку с port-availability:
# systemctl is-active nginx + check VLESS port (детект firewall/knocking
# блоков) + check xray unix-socket (Reality) + restart при падении +
# TG-уведомление (xray_up/xray_down/port_blocked).
if "--nginx-watchdog-run" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    from chimera.modules.nginx_watchdog import _nginx_watchdog_run
    _nginx_watchdog_run()
    sys.exit(0)

# --- users: watchdog целостности clients (из systemd-timer или вручную) ---
# Сверяет clients в config.json с users.json (и снапшотами прочих
# инбаундов): пропавшие/артефактные/битые-UUID клиенты → бэкап →
# атомарная замена → xray -test → restart → автооткат при неудаче.
# Конфиг: /var/lib/xray-installer/users-watchdog.json (интервал,
# действие, cooldown, лимиты — см. TUI: Безопасность → Users Watchdog).
if "--users-watchdog-run" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    from chimera.modules.users_watchdog import users_watchdog_run
    sys.exit(users_watchdog_run())

# --- Hysteria2: автообновление (из cron ежесуточно) ---
if "--h2-autoupdate" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    from chimera.modules.hysteria2_auto_update import h2_autoupdate_cron
    h2_autoupdate_cron()
    sys.exit(0)

# --- WPP Web Panel: автообновление фронта (из cron ежесуточно, 03:30) ---
# v88: cron /etc/cron.d/wpp-autoupdate запускает main.py --wpp-autoupdate.
# Не-интерактивно: проверка GitHub API → fetch_package(WPP_FRONT_SPEC) →
# atomic-swap staging→www → systemctl restart wpp-web → smoke GET / →
# rollback при провале. Делегирует в chimera.modules.wpp_autoupdate.
if "--wpp-autoupdate" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    from chimera.modules.wpp_autoupdate import wpp_autoupdate_cron
    wpp_autoupdate_cron()
    sys.exit(0)

# --- Upstream-модули (Turnable/CSQTT/qWDTT): автообновление из апстримов ---
# v75: вызывается systemd-таймером chimera-upstream-update.timer (04:40)
# или вручную. Не-интерактивно: проверка GitHub API → fetch_package →
# сборка (layout-probe) → smoke-тест → откат при провале.
if "--upstream-autoupdate" in sys.argv:
    if os.geteuid() != 0:
        print("ERROR: требуются права root", file=sys.stderr)
        sys.exit(1)
    from chimera.modules.upstream_updates import run_agent
    sys.exit(run_agent())

# --- Hysteria2: мониторинг сертификата (из cron еженедельно) ---
if "--h2-cert-monitor" in sys.argv:
    from chimera.modules.hysteria2_cert_mgr import h2_cert_monitor
    h2_cert_monitor()
    sys.exit(0)

# --- Hysteria2: DPI авто-фолбэк (из cron) ---
if "--h2-dpi-check" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    from chimera.modules.hysteria2_dpi import h2_dpi_auto_fallback
    h2_dpi_auto_fallback()
    sys.exit(0)

# --- Hysteria2: статистика трафика ---
if "--h2-traffic" in sys.argv:
    from chimera.modules.hysteria2_traffic import h2_traffic_report
    print(h2_traffic_report())
    sys.exit(0)

# --- Hysteria2: отчёт качества ---
if "--h2-quality-report" in sys.argv:
    from chimera.modules.hysteria2_quality import h2_quality_report
    print(h2_quality_report(send_tg="--tg" in sys.argv))
    sys.exit(0)

# --- Hysteria2: логи ---
if "--h2-logs" in sys.argv:
    import subprocess as _sp
    for _lf in ("/var/log/hysteria.log",
                "/var/log/hysteria-watchdog.log",
                "/var/log/hysteria-health.log"):
        if Path(_lf).exists():
            print(f"\n=== {_lf} ===")
            _sp.run(["tail", "-n", "60", _lf])
    sys.exit(0)

# --- Hysteria2: переключение транспорта ---
if "--h2-transport" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    _idx = sys.argv.index("--h2-transport")
    _val = sys.argv[_idx + 1] if _idx + 1 < len(sys.argv) else "h2"
    if _val.lower() == "awg":
        from chimera.modules.hysteria2_transport import h2_transport_remove
        h2_transport_remove()
    else:
        from chimera.modules.hysteria2_transport import h2_transport_apply
        h2_transport_apply()
    sys.exit(0)

# --- Hysteria2: кластерные операции ---
if "--h2-cluster" in sys.argv:
    if os.geteuid() != 0:
        sys.exit(1)
    _idx = sys.argv.index("--h2-cluster")
    _op  = sys.argv[_idx + 1] if _idx + 1 < len(sys.argv) else "status"
    from chimera.modules.hysteria2_cluster import h2_cluster_run
    h2_cluster_run(_op)
    sys.exit(0)

# --- Hysteria2: smoke test ---
if "--h2-smoke" in sys.argv:
    from chimera.modules.hysteria2_smoke_test import h2_smoke_test
    sys.exit(0 if h2_smoke_test(verbose=True) else 1)

# --- Hysteria2: веса балансировщика ---
if "--h2-weights" in sys.argv:
    _idx = sys.argv.index("--h2-weights")
    _raw = sys.argv[_idx + 1] if _idx + 1 < len(sys.argv) else ""
    if _raw:
        from chimera.modules.hysteria2_common import _load_h2_state, _save_h2_state
        _h2s = _load_h2_state()
        for _pair in _raw.split(","):
            if ":" in _pair:
                _pip, _pw = _pair.rsplit(":", 1)
                for _n in _h2s.get("exit_nodes", []):
                    if _n.get("ip") == _pip.strip():
                        try:
                            _n["weight"] = float(_pw)
                        except ValueError:
                            pass
        _save_h2_state(_h2s)
    sys.exit(0)

# =============================================================================
#  ОСНОВНОЙ ИНТЕРАКТИВНЫЙ ЗАПУСК
# =============================================================================
import time as _time
from datetime import datetime as _datetime

_CHECKPOINT_FILE = Path("/var/lib/xray-installer/checkpoint.json")

def _checkpoint_save(stage: str) -> None:
    try:
        _CHECKPOINT_FILE.write_text(json.dumps({
            "stage": stage,
            "ts":    _datetime.now().isoformat(),
        }))
    except Exception:
        pass

def _checkpoint_load() -> dict:
    try:
        if _CHECKPOINT_FILE.exists():
            return json.loads(_CHECKPOINT_FILE.read_text())
    except Exception:
        pass
    return {}

def _checkpoint_clear() -> None:
    try:
        _CHECKPOINT_FILE.unlink(missing_ok=True)
    except Exception:
        pass

_MAX_RETRIES = 5

for _attempt in range(_MAX_RETRIES + 1):
    try:
        if _attempt == 0:
            _init_pkg_mgr()

            if os.geteuid() != 0:
                die(f"Запустите от root: sudo python3 {sys.argv[0]}")

            _checkpoint_save("ensure_startup_dependencies")
            ensure_startup_dependencies()

            print_banner()
            print()
            _cc, _cn, _flag = get_server_country_cached()
            # Динамическая версия — берётся из chimera.__version__,
            # чтобы при бампе версии не нужно было вручную обновлять хардкод.
            try:
                from chimera import __version__ as _ver
            except Exception:
                _ver = "unknown"
            info(f"Chimera Project v{_ver} | RAM: {TOTAL_RAM}MB | CPU: {TOTAL_CPU} | {_flag} {_cn} ({_cc})")
            print()
            _time.sleep(1)

        else:
            print()
            info(f"Повторная попытка после установки пакета (попытка {_attempt}/{_MAX_RETRIES})...")
            print()

        _checkpoint_save("main_menu")
        # Фоновая проверка обновлений (daemon-тред, один fetch за сессию):
        # результат пишется в кэш update_check.json, главное меню читает
        # только кэш — сети из отрисовки меню нет. Ошибки глотаются целиком.
        try:
            from chimera.modules.updater import start_background_check
            start_background_check()
        except Exception:
            pass
        main_menu()
        _checkpoint_clear()
        break

    except KeyboardInterrupt:
        print()
        print(f"{GREEN}До свидания! 👋{NC}")
        log_to_file("INFO", "Скрипт завершён пользователем (Ctrl+C)")
        _checkpoint_clear()
        sys.exit(0)

    except FileNotFoundError as _fnf:
        _recovered = _smart_recover(_fnf)
        if not _recovered:
            print()
            print(f"{RED}Восстановление невозможно. Скрипт остановлен.{NC}")
            print(f"{DIM}Лог: {LOG_FILE}{NC}")
            sys.exit(1)
        print()
        print(f"{CYAN}{'═'*64}{NC}")
        print(f"{CYAN}  Пакет установлен. Как продолжить?{NC}")
        print(f"{CYAN}{'═'*64}{NC}")
        print(f"  {DIM}[{NC}{WHITE}{BOLD}C{NC}{DIM}]{NC}  {GREEN}Продолжить с текущего места{NC}")
        print(f"  {DIM}[{NC}{WHITE}{BOLD}R{NC}{DIM}]{NC}  Начать установку заново (с нуля)")
        print(f"  {DIM}[{NC}{RED}{BOLD}Q{NC}{DIM}]{NC}  Выйти")
        print()
        try:
            _cont = input(f"{CYAN}  Выбор [C/R/Q]:{NC} ").strip().upper()
        except (KeyboardInterrupt, EOFError):
            _cont = "Q"

        if _cont == "Q":
            print(f"{YELLOW}Выход.{NC}")
            sys.exit(1)
        elif _cont == "R":
            info("Перезапуск установки с нуля...")
            _checkpoint_clear()
            os.execv(sys.executable, [sys.executable] + sys.argv)
        else:
            info("Продолжаю с текущего места...")
            continue

    except SystemExit:
        raise

    except Exception as _exc:
        import traceback as _tb
        print()
        print(f"{RED}[CRITICAL]{NC} Неожиданная ошибка: {_exc}")
        print(f"{DIM}{_tb.format_exc()}{NC}")
        log_to_file("ERROR", f"Неожиданная ошибка: {_exc}\n{_tb.format_exc()}")
        print(f"{DIM}Лог: {LOG_FILE}{NC}")
        sys.exit(1)

else:
    print()
    print(f"{RED}[ERROR]{NC} Исчерпан лимит авто-восстановлений ({_MAX_RETRIES}).")
    print(f"{YELLOW}[HINT]{NC}  Запустите: ensure_startup_dependencies() вручную или")
    print(f"         проверьте лог: {LOG_FILE}")
    sys.exit(1)
