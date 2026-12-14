"""
chimera/modules/fragment_config.py
───────────────────────────────────────────────────────────────────────────────
Генератор конфигов с TCP-фрагментацией ClientHello.

Фрагментация работает на уровне TCP-сегментов исходящего соединения:
Xray разбивает первые N байт TLS ClientHello на мелкие куски, что
препятствует DPI-анализу провайдера.

Схема Xray-core (единственно валидная — infra/conf/freedom.go): fragment и
noises живут в settings freedom-outbound, основной outbound набирает своё
соединение ЧЕРЕЗ него (streamSettings.sockopt.dialerProxy, transport_sockopt.go):
  • packets  — "1-3" / "tlshello"  (первые 1–3 TCP-сегмента / весь ClientHello)
  • length   — "1-5"          (размер каждого фрагмента в байтах)
  • interval — "10-20"        (задержка между фрагментами, мс)

Поля fragment/noise ВНУТРИ sockopt ядром НЕ поддерживаются и молча
игнорировались (плацебо до фикса 2026-10-28).

DUAL-схема finalmask (31.10.2026): валидация Xray 26.10.29 предупреждает —
freedom.fragment «deprecated, будет мигрировать в streamSettings.finalmask.tcp»
(«Final Mask», пастбин DPI/CHECKER). Химера проставляет finalmask ВДОБАВОК к
legacy-паре (freedom-outbound settings.fragment + sockopt.dialerProxy), а не
вместо неё: ядра, не знающие finalmask (все от 1.8.3 до миграции), поле молча
игнорируют (encoding/json) и работают по legacy-паре как раньше; ядра после
миграции (freedom.fragment удалён) читают finalmask. Рубильник:
CHIMERA_FRAGMENT_FINALMASK=0. См. build_stream_finalmask().

DUAL-схема noise-зеркала (18.11.2026): freedom.noises мигрирует туда же —
предупреждение ядра (26.10.29, infra/conf/freedom.go, commit 613d8147):
`"noises" in Freedom` → `"noise" in "streamSettings.finalmask.udp"`.
Химера зеркалит noises в finalmask.udp ВДОБАВОК к legacy-паре. Точная схема
(infra/conf/transport_finalmask.go, NoiseMask/NoiseItem):
  finalmask.udp = [{"type": "noise",
                    "settings": {"noise": [{"rand": "20-50",
                                             "delay": "10-20"}]}}]
  • rand  — Int32Range, длина случайного шума: перенос легаси-поля packet
    при type="rand" (в NoiseItem «type» = ТИП КОНТЕНТА фиксированного packet:
    str/hex/base64/array; переносить туда легаси "rand" НЕЛЬЗЯ —
    «unknown type», отказ конфига)
  • delay — Int32Range, диапазон мс (как легаси)
  • reset не задаём: ResetMax=0 → шум one-shot на адрес (transport/internet/
    finalmask/noise/conn.go:111) — семантика легаси firstWrite
Совместимость (сверено по тегам репозитория Xray-core): маска "noise" в
udpmaskLoader и поля rand/delay NoiseItem стабильны с v26.7.28 (июль 2026)
и присутствуют во ВСЕХ ядрах, знающих finalmask, — т.е. та же матрица, что у
fragment-dual: ядра до finalmask поле игнорируют целиком (молча), ядра
v26.7.28+ парсят noise-маску валидно, пост-миграционные (noises удалён) —
читают её как единственный источник шума. Рубильник точечный:
CHIMERA_FINALMASK_NOISE=0 (общий CHIMERA_FRAGMENT_FINALMASK=0 глушит
finalmask целиком). См. build_stream_finalmask_noise().

ВАЖНО: фрагментация применяется ТОЛЬКО к исходящим соединениям (outbounds),
и ТОЛЬКО в клиентском конфиге (не в серверном xray/config.json на VPS).
Серверный config.json этим модулем не затрагивается ни при каких условиях.

Точка входа из _core.py / fragment_fuzzer.py:
    from chimera.modules.fragment_config import (
        build_fragment_outbound,
        build_fragment_sockopt,
        generate_fragment_client_config,
        do_fragment_config_menu,
        resolve_generation_uuid,        # баг 1.2: валидация/выбор живого UUID
        fragment_configs_summary,       # баг 2.2: сводка по fragment_configs/
        render_fragment_configs_summary,
        fragment_configs_status_line,
    )
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Optional

# ── Цвета (самодостаточные, как во всех других модулях) ────────────────────
def _detect_colors() -> dict:
    _light = os.environ.get("VLESS_THEME", "").lower() == "light"
    if sys.stdout.isatty():
        if _light:
            return dict(
                RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[0;33m',
                CYAN='\033[0;34m', BLUE='\033[0;35m', BOLD='\033[1m',
                DIM='\033[2m', WHITE='\033[0;30m', NC='\033[0m',
            )
        else:
            return dict(
                RED='\033[0;31m', GREEN='\033[0;32m', YELLOW='\033[1;33m',
                CYAN='\033[0;36m', BLUE='\033[0;34m', BOLD='\033[1m',
                DIM='\033[2m', WHITE='\033[1;37m', NC='\033[0m',
            )
    return {k: '' for k in ('RED','GREEN','YELLOW','CYAN','BLUE','BOLD','DIM','WHITE','NC')}

_C = _detect_colors()
RED    = _C['RED'];   GREEN  = _C['GREEN'];  YELLOW = _C['YELLOW']
CYAN   = _C['CYAN'];  BLUE   = _C['BLUE'];   BOLD   = _C['BOLD']
DIM    = _C['DIM'];   WHITE  = _C['WHITE'];  NC     = _C['NC']

# ── Логирование ────────────────────────────────────────────────────────────
_LOG_FILE = Path("/var/log/chimera.log")

def _log(level: str, msg: str) -> None:
    try:
        import re as _re
        _LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with _LOG_FILE.open("a") as f:
            from datetime import datetime
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            clean = _re.sub(r'\x1b\[[0-9;]*m', '', msg)
            f.write(f"[{ts}] [FRAGMENT] {clean}\n")
    except Exception:
        pass

def _info(msg: str)    -> None: print(f"{CYAN}[INFO]{NC}  {msg}");    _log("INFO",    msg)
def _success(msg: str) -> None: print(f"{GREEN}[OK]{NC}    {msg}");   _log("SUCCESS", msg)
def _warn(msg: str)    -> None: print(f"{YELLOW}[WARN]{NC}  {msg}");  _log("WARN",    msg)

# ── Импорт box-рендерера ──────────────────────────────────────────────────
from chimera.modules.box_renderer import (
    _box_top, _box_sep, _box_bottom, _box_row, _box_item, _box_back,
    _box_info, _box_warn, _box_ok, _box_desc, _get_box_width,
)

# ── Константы ─────────────────────────────────────────────────────────────
_STATE_FILE       = Path("/var/lib/xray-installer/state.json")
_FRAGMENT_DIR     = Path("/var/lib/xray-installer/fragment_configs")
# Баг 1.2: живой сервер для валидации UUID из state.json. Канонические
# пути config.json как XRAY_CONFIG_PATHS в xhttp_extra/pq_vless/mtproto
# (CONFIG_DIR/config.json — основной, /usr/local/etc/xray/config.json —
# в режиме B симлинк на него). users.json — единая база пользователей
# (режим B; CANON: USERS_FILE = CONFIG_DIR / "users.json" в _core.py).
_XRAY_CONFIG_PATHS: tuple[Path, ...] = (
    Path("/etc/xray/config.json"),
    Path("/usr/local/etc/xray/config.json"),
)
_USERS_FILE       = Path("/etc/xray/users.json")
# Плейсхолдер, который _users_apply_to_config ставит при полном отключении
# пользователей — живым клиентом НЕ является.
_PLACEHOLDER_UUID = "00000000-0000-0000-0000-000000000000"
_FRAGMENT_PRESETS = {
    "aggressive": {
        "packets":  "1-3",
        "length":   "1-3",
        "interval": "5-10",
        "desc":     "Агрессивная (1–3 байта) — максимальный обход DPI, медленнее",
    },
    "balanced": {
        "packets":  "1-3",
        "length":   "3-7",
        "interval": "10-20",
        "desc":     "Сбалансированная (3–7 байт) — рекомендуется для большинства провайдеров",
    },
    "light": {
        "packets":  "1-2",
        "length":   "5-15",
        "interval": "20-50",
        "desc":     "Лёгкая (5–15 байт) — минимальный оверхед, базовая защита",
    },
    "tlshello": {
        "packets":  "tlshello",
        "length":   "10-20",
        "interval": "10-20",
        "desc":     "tlshello-рецепт (DPI/CHECKER) — ClientHello целиком, 10–20 б / 10–20 мс",
    },
    "custom": {
        "packets":  "",
        "length":   "",
        "interval": "",
        "desc":     "Пользовательская — ввести параметры вручную",
    },
}

# v4.31: эффективный FP для генерации (кастомизируемый, не прибит гвоздями).
# Хелпер из fingerprint_manager: override → state.fingerprint → chrome.
def _effective_fp(state: dict, override: Optional[str] = None) -> str:
    from chimera.modules.fingerprint_manager import resolve_client_fp
    return resolve_client_fp(state, override)


# ═════════════════════════════════════════════════════════════════════════
#  Баг 1.2: валидация UUID из state.json перед генерацией конфигов
# ═════════════════════════════════════════════════════════════════════════
# Инцидент: после установки state.json['uuid'] указывает на дефолтного
# пользователя; админ создаёт реальных пользователей и удаляет дефолтного
# из users.json/config.json — а генераторы [F1]/[F2]/[F4]/[F] продолжали
# читать state.json['uuid'] вслепую. Все 19 файлов (11 frag_* + 8 fuzz_*)
# создавались с несуществующим UUID → в клиентах EOF на URL-тесте, Xray
# рвёт соединение: proxy/vless/encoding: invalid request user id.
#
# Решение: единый валидатор resolve_generation_uuid() — источник истины
# «живой uuid» = clients живого config.json Xray (то, что ядро фактически
# примет). Мёртвый uuid → интерактивный выбор живого пользователя (выбор
# пишется обратно в state.json — фикс персистентен) либо отказ; файлы с
# мёртвым UUID не создаются ни при каких условиях (fail-safe).

def _uuid_short(u: str) -> str:
    """Короткая запись UUID для сообщений: 'a1b2c3d4…' (пустой → '—')."""
    u = (u or "").strip()
    return (u[:8] + "…") if len(u) > 8 else (u or "—")


def _is_interactive() -> bool:
    """TUI-контекст: и stdin, и stdout — терминалы. В тестах/скриптах —
    False → валидатор работает в fail-safe режиме (без промптов)."""
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except Exception:
        return False


def _read_live_clients() -> dict:
    """
    Живые клиенты Xray из серверного config.json → {uuid: email}.

    Сканирует ВСЕ inbounds первого найденного конфига (канонические пути
    _XRAY_CONFIG_PATHS, как _users_get_config/_unified_load_users в
    users_manager.py): uuid, присутствующий хотя бы в одном clients[],
    Xray фактически примет. Плейсхолдер (все пользователи отключены)
    живым не считается.

    Пустой dict = конфиг не найден/не читается ИЛИ клиентов нет —
    валидация невозможна (генераторы падают в legacy-режим: state uuid
    как есть, без промптов — не ломаем свежие/частичные установки и
    тестовые окружения без сервера).
    """
    for cfg_path in _XRAY_CONFIG_PATHS:
        try:
            if not cfg_path.exists():
                continue
            cfg = json.loads(cfg_path.read_text())
        except Exception:
            continue
        clients: dict = {}
        for inb in cfg.get("inbounds", []) or []:
            settings = inb.get("settings", {}) or {}
            for cl in settings.get("clients", []) or []:
                uid = str(cl.get("id", "") or "").strip()
                if not uid or uid == _PLACEHOLDER_UUID:
                    continue
                clients.setdefault(uid, str(cl.get("email", "") or ""))
        if clients:
            return clients
    return {}


def live_users_for_generation() -> list:
    """
    Живые пользователи для выбора в генераторах: [{"uuid", "email"}].

    Основа — clients живого config.json (что Xray фактически примет);
    email уточняется из users.json (режим B: там канонические email/имена
    пользователей). Порядок стабилен — порядок следования clients в
    конфиге. Пустой список = живых пользователей нет/конфиг недоступен.
    """
    clients = _read_live_clients()
    users_emails: dict = {}
    try:
        if _USERS_FILE.exists():
            for u in json.loads(_USERS_FILE.read_text()) or []:
                if isinstance(u, dict):
                    uid = str(u.get("uuid", "") or "").strip()
                    email = str(u.get("email", "") or "").strip()
                    if uid and email:
                        users_emails.setdefault(uid, email)
    except Exception:
        pass
    out = []
    for uid, cl_email in clients.items():
        email = users_emails.get(uid) or cl_email or f"{uid[:8]}@xray"
        out.append({"uuid": uid, "email": email})
    return out


def _save_state_uuid(new_uuid: str, note: str) -> bool:
    """
    Перепривязывает state.json['uuid'] (остальные ключи state сохраняет).

    Баг 1.2: выбранного при генерации пользователя пишем обратно в
    state.json — фикс персистентен для всех последующих генераций
    ([F1]/[F2]/[F4]/[F] и дефолтного экспорта). note — человекочитаемое
    пояснение (ключ state['uuid_note']).
    """
    st: dict = {}
    if _STATE_FILE.exists():
        try:
            st = json.loads(_STATE_FILE.read_text())
        except Exception:
            st = {}
        if not isinstance(st, dict):
            st = {}
    old_uuid = str(st.get("uuid", "") or "")
    st["uuid"] = new_uuid
    st["uuid_note"] = note
    try:
        _STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        _STATE_FILE.write_text(json.dumps(st, indent=2, ensure_ascii=False))
        _log("INFO", f"state.json['uuid'] перепривязан: "
                     f"{_uuid_short(old_uuid)} → {_uuid_short(new_uuid)} ({note})")
        return True
    except Exception as e:
        _warn(f"Не удалось записать state.json: {e}")
        return False


def _select_live_user_interactive(live: list) -> Optional[dict]:
    """
    Интерактивный выбор живого пользователя: список email + короткий UUID,
    ввод по номеру, 0/пустой ввод/неверный ввод — отмена.

    Возвращает dict {"uuid","email"} или None (отмена). Вызывается только
    в TUI-контексте (см. _is_interactive).
    """
    print()
    _warn("UUID из state.json отсутствует среди живых клиентов Xray — "
          "конфиги с ним нерабочие (Xray рвёт соединение: "
          "«invalid request user id»).")
    print()
    print(f"  {BOLD}Живые пользователи:{NC}")
    for i, u in enumerate(live, 1):
        print(f"  {GREEN}{i}.{NC} {CYAN}{u['email']}{NC}  "
              f"{DIM}({_uuid_short(u['uuid'])}){NC}")
    print(f"  {DIM}0 — отмена генерации{NC}")
    try:
        raw = input(f"{CYAN}Под каким пользователем генерировать конфиги? "
                    f"[1-{len(live)}, 0=отмена]:{NC} ").strip()
    except (KeyboardInterrupt, EOFError):
        print()
        return None
    if not raw.isdigit() or not (1 <= int(raw) <= len(live)):
        return None
    return live[int(raw) - 1]


def resolve_generation_uuid(state: dict,
                            interactive: Optional[bool] = None) -> Optional[str]:
    """
    Валидирует UUID из state.json перед генерацией клиентских конфигов.

    Единая точка правды для всех генераторов фрагментации (баг 1.2):
    [F1] generate_fragment_client_config, [F2] fragment_fuzzer,
    [F4] fragment_presets, [F] fragment_link.

    Семантика:
      • uuid жив (есть среди clients живого config.json) → uuid как есть,
        БЕЗ промптов и записи state.json (обратная совместимость);
      • uuid мёртв/пуст, есть живые пользователи:
          - интерактивно (TUI): выбор живого пользователя из списка →
            выбранный uuid пишется обратно в state.json (персистентный
            фикс, ключ uuid_note) и возвращается;
          - неинтерактивно (скрипты/тесты): ОТКАЗ — None с actionable-
            сообщением; файлы с мёртвым UUID не создаются (fail-safe);
      • живой config.json недоступен (сервер не установлен/клиентов нет)
        → валидация невозможна: прежнее поведение (state uuid как есть) —
        не ломаем частичные установки и окружения без сервера.

    Мутирует state["uuid"] при успешной перепривязке (вызывающий код
    работает с консистентным state). Возвращает строку-uuid или None.
    """
    state_uuid = str((state or {}).get("uuid", "") or "").strip()
    live = live_users_for_generation()
    if not live:
        # Живой config.json недоступен — валидировать нечем: legacy-режим.
        return state_uuid or None
    live_uuids = {u["uuid"] for u in live}
    if state_uuid and state_uuid in live_uuids:
        return state_uuid

    # ── state uuid мёртвый/пустой → выбор живого пользователя ──────────
    if interactive is None:
        interactive = _is_interactive()
    if not interactive:
        _warn(f"UUID из state.json ({_uuid_short(state_uuid)}) отсутствует "
              f"среди живых клиентов Xray (живых пользователей: {len(live)}). "
              "Генерация отменена — файлы с мёртвым UUID не создаются.")
        _warn("Запустите генератор в интерактивном меню (TUI) и выберите "
              "живого пользователя, либо исправьте state.json['uuid'] "
              "вручную на uuid из /etc/xray/config.json (clients).")
        return None
    chosen = _select_live_user_interactive(live)
    if chosen is None:
        _warn("Выбор отменён — конфиги не сгенерированы "
              "(файлы с мёртвым UUID не создаются).")
        return None
    from datetime import datetime, timezone
    note = ("перепривязан генератором конфигов с фрагментацией: мёртвый "
            f"{_uuid_short(state_uuid)} → {chosen['email']} "
            f"({datetime.now(timezone.utc).isoformat(timespec='seconds')})")
    if _save_state_uuid(chosen["uuid"], note):
        _success(f"UUID перепривязан на {chosen['email']} "
                 f"({_uuid_short(chosen['uuid'])}) — записан в state.json, "
                 "действует для всех генераторов конфигов")
    else:
        # state.json не записался (read-only и т.п.) — генерируем с
        # выбранным uuid всё равно: он живой, файл будет рабочим.
        _warn("state.json недоступен для записи — перепривязка не "
              "сохранится, конфиг сгенерирован с выбранным живым UUID")
    state["uuid"] = chosen["uuid"]
    return chosen["uuid"]


# ═════════════════════════════════════════════════════════════════════════
#  Баг 2.2: сводка по папке fragment_configs/
# ═════════════════════════════════════════════════════════════════════════
# [F4] (11 frag_*.json) и [F2] (8 fuzz_*.json) складывают файлы в общую
# папку _FRAGMENT_DIR без предварительной сводки: сколько конфигов уже
# создано, от каких модулей, валиден ли их UUID относительно config.json,
# нужно ли пересоздавать. Сводка показывается ДО генерации; компактный
# статус — в меню [F] (fragment_link).

# Атрибуция файла по имени: frag_* → пресеты [F4], fuzz_* → fuzzer [F2],
# остальное (fragment_* от [F1], fragment_recommended от победителя
# fuzzer'а и пр.) → «прочие».
_SUMMARY_MODULES = {
    "presets": "пресеты [F4]",
    "fuzzer":  "fuzzer [F2]",
    "other":   "прочие",
}


def _extract_config_uuid(cfg_data: dict) -> Optional[str]:
    """
    UUID из сгенерированного клиентского конфига: первый vless-outbound →
    settings.vnext[0].users[0].id (формат всех генераторов Химеры:
    proxy-outbound идёт первым в outbounds).
    """
    for ob in (cfg_data or {}).get("outbounds", []) or []:
        if not isinstance(ob, dict) or ob.get("protocol") != "vless":
            continue
        try:
            vnext = (ob.get("settings", {}) or {}).get("vnext", []) or []
            users = (vnext[0] or {}).get("users", []) or []
            uid = str((users[0] or {}).get("id", "") or "").strip()
            if uid:
                return uid
        except Exception:
            continue
    return None


def fragment_configs_summary() -> dict:
    """
    Сводка по папке fragment_configs/ (баг 2.2).

    Сканирует _FRAGMENT_DIR/*.json и возвращает:
        {
          "dir":      str,                    # путь папки
          "total":    int,                    # всего файлов
          "files":    [{"name", "module",     # module: presets/fuzzer/other
                        "uuid",               # uuid из файла (может None)
                        "valid"}],            # True/False/None (неизвестно)
          "by_module": {"presets": n, "fuzzer": n, "other": n},
          "valid":     int,                   # uuid живой
          "stale":     int,                   # uuid мёртвый
          "unknown":   int,                   # uuid нет/валидность не проверить
          "live_clients_readable": bool,      # живой config.json доступен
          "live_users": int,                  # живых клиентов в config.json
        }

    valid=None (unknown) — живой config.json недоступен: валидность UUID
    проверить нельзя. Идемпотентна, при отсутствии папки — пустая сводка.
    """
    files = []
    by_module = {"presets": 0, "fuzzer": 0, "other": 0}
    valid = stale = unknown = 0
    live = _read_live_clients()
    live_readable = bool(live)
    live_uuids = set(live)
    if _FRAGMENT_DIR.exists():
        for f in sorted(_FRAGMENT_DIR.glob("*.json")):
            if f.name.startswith("frag_"):
                mod = "presets"
            elif f.name.startswith("fuzz_"):
                mod = "fuzzer"
            else:
                mod = "other"
            by_module[mod] += 1
            uuid_val = None
            try:
                uuid_val = _extract_config_uuid(json.loads(f.read_text()))
            except Exception:
                uuid_val = None
            if not uuid_val:
                # без uuid (битый/чужой файл) валидность не определима
                validity = None
            elif not live_readable:
                validity = None
            elif uuid_val in live_uuids:
                validity = True
            else:
                validity = False
            if validity is True:
                valid += 1
            elif validity is False:
                stale += 1
            else:
                unknown += 1
            files.append({
                "name":   f.name,
                "module": mod,
                "uuid":   uuid_val,
                "valid":  validity,
            })
    return {
        "dir":     str(_FRAGMENT_DIR),
        "total":   len(files),
        "files":   files,
        "by_module": dict(by_module),
        "valid":   valid,
        "stale":   stale,
        "unknown": unknown,
        "live_clients_readable": live_readable,
        "live_users": len(live_uuids),
    }


def render_fragment_configs_summary(summary: Optional[dict] = None) -> None:
    """
    Печатает сводку fragment_configs в box-стиле репо (баг 2.2).

    Формат: «Сводка fragment_configs: 19 файлов — 11 frag_* (пресеты
    [F4]), 8 fuzz_* (fuzzer [F2]); UUID валиден: 11, устарел: 8 —
    рекомендуется пересоздание». Используется генераторами [F2]/[F4] до
    генерации и пунктом «Полная сводка» меню [F] (fragment_link).
    """
    s = summary if summary is not None else fragment_configs_summary()
    _box_top("📦  СВОДКА FRAGMENT_CONFIGS")
    if s["total"] == 0:
        _box_info(f"Папка {s['dir']} пуста — конфигов с фрагментацией пока нет")
        _box_bottom()
        return
    parts = []
    for key in ("presets", "fuzzer", "other"):
        n = s["by_module"].get(key, 0)
        if n:
            parts.append(f"{n} {'frag_*' if key == 'presets' else 'fuzz_*' if key == 'fuzzer' else 'прочие'}"
                         f" ({_SUMMARY_MODULES[key]})")
    _box_row(f"  Всего файлов: {BOLD}{s['total']}{NC} — {', '.join(parts)}")
    if not s["live_clients_readable"]:
        _box_warn("Живой config.json недоступен — валидность UUID "
                  "проверить нельзя")
    else:
        line = (f"UUID валиден: {GREEN}{s['valid']}{NC}, "
                f"устарел: {RED}{s['stale']}{NC}")
        if s["unknown"]:
            line += f", без UUID: {DIM}{s['unknown']}{NC}"
        _box_row(f"  {line}")
        if s["stale"]:
            _box_warn(f"Устаревших файлов: {s['stale']} — рекомендуется "
                      "пересоздание: [F4]/[F2] перепривяжут UUID на живого "
                      "пользователя (баг 1.2)")
    _box_row(f"  {DIM}Папка: {s['dir']}{NC}")
    _box_bottom()


def fragment_configs_status_line(summary: Optional[dict] = None) -> str:
    """
    Компактный однострочный статус для меню [F] (fragment_link, баг 2.2):
    «fragment_configs: 19 файлов, 8 с устаревшим UUID — рекомендуется
    пересоздание» / «…все UUID валидны» / «папка пуста».
    """
    s = summary if summary is not None else fragment_configs_summary()
    if s["total"] == 0:
        return f"{DIM}fragment_configs: папка пуста (конфигов с фрагментацией пока нет){NC}"
    if not s["live_clients_readable"]:
        return (f"{DIM}fragment_configs: {s['total']} файлов "
                f"(валидность UUID проверить нельзя — config.json недоступен){NC}")
    if s["stale"] > 0:
        return (f"{YELLOW}fragment_configs: {s['total']} файлов, "
                f"{s['stale']} с устаревшим UUID — рекомендуется пересоздание"
                f" ([F4]/[F2]){NC}")
    return (f"{GREEN}fragment_configs: {s['total']} файлов, "
            f"все UUID валидны{NC}")


def do_fragment_summary_screen() -> None:
    """
    Экран «Полная сводка и управление фрагментацией» (баг 2.2).

    Рендерит render_fragment_configs_summary() + подсказку, где живёт
    полный набор инструментов фрагментации (пункты [F1]…[F9] находятся в
    разделе «Диагностика», а [F] — в «Управлении пользователями»: сводка
    снимает путаницу «неочевидно, откуда какой пункт берёт UUID»).
    Вызывается из fragment_link (меню [F]); предложено к подключению в
    _core.py (см. TASK BUGFIX-FRAG, баг 2.2c).
    """
    os.system("clear")
    print()
    render_fragment_configs_summary()
    print()
    _box_top("🔧  УПРАВЛЕНИЕ ФРАГМЕНТАЦИЕЙ")
    _box_info("Ссылки + конфиги под конкретного пользователя — "
              "Управление пользователями → [F]")
    _box_info("Полный набор инструментов фрагментации — "
              "Диагностика → [F1]…[F9]:")
    _box_row(f"  {DIM}[F1] один пресет · [F2] Fuzzer (8 fuzz_*.json) · "
             f"[F4] ВСЕ конфиги (11 frag_*.json){NC}")
    _box_row(f"  {DIM}[F3] визуализация в логах · [F5] гайд · [F6] noise · "
             f"[F7] mux · [F8] watchdog · [F9] статистика{NC}")
    _box_row()
    _box_info("Генераторы [F2]/[F4] сами проверяют UUID и предложат живого "
              "пользователя, если state.json устарел (баг 1.2)")
    _box_bottom()


# ── Публичные функции ──────────────────────────────────────────────────────

FRAGMENT_OUTBOUND_TAG = "fragment"


def _base_tcp_sockopt() -> dict:
    """Базовый TCP-тюнинг sockopt (TFO — только если включён в tfo_settings;
    дефолт ВЫКЛ — инцидент 28.08.2026: DPI резал data-in-SYN)."""
    from chimera.modules.tfo_settings import tfo_sockopt
    return {
        **tfo_sockopt(),
        "tcpKeepAliveInterval": 15,
        "tcpKeepAliveIdle":   60,
        "tcpUserTimeout":     30000,
        "tcpCongestion":      "bbr",
    }


def build_fragment_outbound(
    packets: str = "1-3",
    length: str = "3-7",
    interval: str = "10-20",
    noise_packet: Optional[str] = None,
    noise_delay: Optional[str] = None,
    tag: str = FRAGMENT_OUTBOUND_TAG,
) -> dict:
    """
    freedom-outbound с settings.fragment (+ опц. noises) — ЕДИНСТВЕННО
    валидное место fragment/noise в схеме Xray-core (infra/conf/freedom.go:
    Fragment *Fragment `json:"fragment"` / Noises []*Noise `json:"noises"`;
    сингулярный "noise" из Xray-core удалён — только массив noises).

    Цепочка: основной outbound получает streamSettings.sockopt.dialerProxy
    = tag (см. build_fragment_sockopt) — его TCP-соединение набирается через
    этот freedom-outbound, который дробит записи (fragment) и/или шлёт шум
    (noises). TCP-тюнинг продублирован здесь: фактический dial выполняет
    именно freedom-outbound.
    """
    settings: dict = {
        "fragment": {
            "packets":  packets,
            "length":   length,
            "interval": interval,
        }
    }
    if noise_packet and noise_delay:
        settings["noises"] = [
            {
                "type":   "rand",
                "packet": noise_packet,
                "delay":  noise_delay,
            }
        ]
    return {
        "tag":            tag,
        "protocol":       "freedom",
        "settings":       settings,
        "streamSettings": {"sockopt": _base_tcp_sockopt()},
    }


def build_fragment_sockopt(
    packets: str = "1-3",
    length: str = "3-7",
    interval: str = "10-20",
) -> dict:
    """
    sockopt ОСНОВНОГО (proxy) outbound: TCP-тюнинг + dialerProxy.

    Валидная схема Xray-core: фрагментацию выполняет freedom-outbound
    (build_fragment_outbound), основной outbound набирает соединение ЧЕРЕЗ
    него — sockopt.dialerProxy (поле есть в infra/conf/transport_sockopt.go).
    Прежняя схема — fragment прямо в sockopt — была невалидна: sockopt
    такого поля не имеет, ядро молча его игнорировало (плацебо).

    Параметры packets/length/interval сохранены для совместимости сигнатуры
    (вызовы в fragment_link / fragment_mux / fragment_fuzzer); значения
    фрагментации читает build_fragment_outbound().

    Пример результата (TFO выключен — базовый случай):
        {
            "tcpKeepAliveInterval": 15,
            ... ,
            "dialerProxy": "fragment"
        }
    """
    return {
        **_base_tcp_sockopt(),
        "dialerProxy": FRAGMENT_OUTBOUND_TAG,
    }


def _finalmask_enabled() -> bool:
    """Рубильник dual-схемы finalmask: CHIMERA_FRAGMENT_FINALMASK=0 — выкл."""
    return os.environ.get("CHIMERA_FRAGMENT_FINALMASK", "1").strip().lower() \
        not in ("0", "off", "no", "false")


def _finalmask_noise_enabled() -> bool:
    """Рубильник noise-зеркала: CHIMERA_FINALMASK_NOISE=0 — выкл (дефолт вкл).
    Точечный: глушит только finalmask.udp noise-запись, не весь finalmask
    (общий CHIMERA_FRAGMENT_FINALMASK=0 глушит finalmask целиком)."""
    return os.environ.get("CHIMERA_FINALMASK_NOISE", "1").strip().lower() \
        not in ("0", "off", "no", "false")


def build_stream_finalmask(
    packets: str = "",
    length: str = "",
    interval: str = "",
) -> Optional[dict]:
    """
    streamSettings.finalmask основного (proxy) outbound — мишень миграции
    Xray-core (валидация 26.10.29: freedom.fragment «deprecated, будет
    мигрировать в streamSettings.finalmask.tcp»).

    Формат — «Final Mask» (пастбин DPI/CHECKER, Remnawave):
        {"tcp": [{"type": "fragment",
                  "settings": {"packets": ..., "length": ..., "interval": ...}}]}

    DUAL-схема Химеры: finalmask проставляется ВДОБАВОК к legacy-паре
    (freedom-outbound settings.fragment + sockopt.dialerProxy), а не вместо.
    Ядра, не знающие finalmask (всё от 1.8.3 до миграции), поле молча
    игнорируют (encoding/json) и работают по legacy-паре — как раньше;
    ядра после миграции (freedom.fragment удалён) читают finalmask.
    Рубильник: CHIMERA_FRAGMENT_FINALMASK=0.

    None — если параметры фрагментации неполные или рубильник выключен:
    proxy-outbound остаётся чистым (как при пресете «0»).
    """
    if not _finalmask_enabled():
        return None
    if not (packets and length and interval):
        return None
    return {
        "tcp": [{
            "type": "fragment",
            "settings": {
                "packets":  packets,
                "length":   length,
                "interval": interval,
            },
        }],
    }


def build_stream_finalmask_noise(
    noise_packet: str = "",
    noise_delay: str = "",
) -> Optional[dict]:
    """
    finalmask.udp noise-запись — зеркало легаси freedom.settings.noises.

    Формат (infra/conf/transport_finalmask.go, NoiseMask/NoiseItem):
        {"type": "noise",
         "settings": {"noise": [
             {"rand": "<packet>", "delay": "<delay>"}]}}

    Легаси-поле packet при type="rand" (диапазон длины случайного шума)
    переносится в NoiseItem.rand (Int32Range), НЕ в NoiseItem.type: «type»
    здесь — тип контента фиксированного packet (str/hex/base64/array),
    «rand» как type ядро не знает — отказ конфига. delay — Int32Range,
    формат «min-max» идентичен легаси.

    None — если параметры шума неполные или рубильник
    CHIMERA_FINALMASK_NOISE выключен: noise-зеркало не проставляется,
    fragment-dual не тронут.
    """
    if not _finalmask_noise_enabled():
        return None
    if not (noise_packet and noise_delay):
        return None
    return {
        "type": "noise",
        "settings": {
            "noise": [
                {
                    "rand":  noise_packet,
                    "delay": noise_delay,
                },
            ],
        },
    }


def apply_stream_finalmask(outbound: dict, packets: str, length: str,
                           interval: str, noise_packet: Optional[str] = None,
                           noise_delay: Optional[str] = None) -> Optional[dict]:
    """
    Проставляет streamSettings.finalmask на основной (proxy) outbound.
    Вызывается генераторами (link/noise/mux/fuzzer/config) после сборки
    outbound; возвращает finalmask (или None) для проверок вызывающего кода.

    v-noise (18.11.2026): при заданных noise_packet+noise_delay к tcp-
    фрагмент-записи добавляется udp noise-запись — DUAL-зеркало легаси
    freedom.settings.noises (миграция ядра: "noises" in Freedom →
    "noise" in "streamSettings.finalmask.udp"). Оба рубильника — общий
    CHIMERA_FRAGMENT_FINALMASK и точечный CHIMERA_FINALMASK_NOISE.
    """
    fm = build_stream_finalmask(packets, length, interval)
    noise_mask = None
    if noise_packet and noise_delay:
        noise_mask = build_stream_finalmask_noise(noise_packet, noise_delay)
    if not _finalmask_enabled():
        # общий рубильник глушит finalmask ЦЕЛИКОМ (включая noise-запись)
        return None
    if fm is None:
        # фрагмент выключен (пресет «0»), но шум может быть включён один —
        # финальная маска тогда состоит из одной noise-записи
        if noise_mask is None:
            return None
        fm = {"udp": [noise_mask]}
    elif noise_mask is not None:
        fm = {**fm, "udp": [noise_mask]}
    if fm:
        outbound.setdefault("streamSettings", {})["finalmask"] = fm
    return fm


def generate_fragment_client_config(
    packets: str = "1-3",
    length: str = "3-7",
    interval: str = "10-20",
    label: str = "fragment",
    noise_packet: Optional[str] = None,
    noise_delay: Optional[str] = None,
    fp_override: Optional[str] = None,
) -> Optional[Path]:
    """
    Генерирует клиентский конфиг Xray с фрагментацией и сохраняет его
    в /var/lib/xray-installer/fragment_configs/<label>.json.

    noise_packet/noise_delay (опционально, обе или ни одной): добавляют
    noises в settings freedom-outbound — комбо «fragment + noise»
    одной генерацией (шум перед ClientHello: если DPI научился
    распознавать фрагменты).

    fp_override (опционально, v4.31): TLS-fingerprint для этого конфига;
    None → дефолт ноды (state.fingerprint), см. _effective_fp().

    Баг 1.2: UUID берётся из state.json ТОЛЬКО после валидации против
    живых клиентов config.json (resolve_generation_uuid): мёртвый uuid →
    интерактивный выбор живого пользователя (TUI, выбор персистится в
    state.json) либо отказ. Файлы с мёртвым UUID не создаются.

    Конфиг является КЛИЕНТСКИМ — он работает на устройстве пользователя
    и проксирует трафик через VPS. Серверный /etc/xray/config.json
    этой функцией не затрагивается.

    Возвращает Path к созданному файлу или None при ошибке.
    """
    # Читаем параметры сервера из state.json
    if not _STATE_FILE.exists():
        _warn("state.json не найден — сначала установите VLESS-сервер")
        return None

    try:
        state = json.loads(_STATE_FILE.read_text())
    except Exception as e:
        _warn(f"Не удалось прочитать state.json: {e}")
        return None

    protocol_mode = state.get("protocol_mode", "reality")
    server_host   = state.get("domain", "")
    server_port   = state.get("server_port", 443)
    # Баг 1.2: UUID из state.json не берём вслепую — валидируем против
    # живых клиентов config.json. Мёртвый uuid → интерактивный выбор
    # живого пользователя (TUI) с записью обратно в state.json либо
    # отказ (файлы с мёртвым UUID не создаются — fail-safe).
    uuid_val      = resolve_generation_uuid(state)
    if uuid_val:
        state["uuid"] = uuid_val
    pub_key       = state.get("public_key", "")
    short_id      = state.get("short_id", "")
    reality_dest  = state.get("reality_dest", "")
    xtls_flow     = state.get("xtls_flow", "xtls-rprx-vision")
    fp_eff        = _effective_fp(state, fp_override)

    if not server_host or not uuid_val:
        _warn("В state.json нет domain/uuid — конфиг не может быть сгенерирован")
        return None

    # Валидная схема Xray-core: fragment(+опц. noises) — в settings
    # freedom-outbound, основной outbound цепляется через sockopt.dialerProxy
    # (комбо «fragment + noise» — одной генерацией: noises на том же outbound).
    fragment_outbound = build_fragment_outbound(
        packets, length, interval, noise_packet, noise_delay)
    sockopt = build_fragment_sockopt(packets, length, interval)

    # ── Строим outbound в зависимости от протокола ─────────────────────────
    if protocol_mode == "xhttp":
        xhttp_path = state.get("xhttp_path", "/")
        xhttp_mode = state.get("xhttp_mode", "stream-up")
        outbound = {
            "tag":      "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": server_host,
                    "port":    server_port,
                    "users":   [{"id": uuid_val, "encryption": "none"}],
                }],
            },
            "streamSettings": {
                "network":  "xhttp",
                "security": "tls",
                "sockopt":  sockopt,
                "tlsSettings": {
                    "serverName":    server_host,
                    "allowInsecure": False,
                    "fingerprint":   fp_eff,  # v4.31: единый настраиваемый FP
                },
                "xhttpSettings": {
                    "path": xhttp_path,
                    "mode": xhttp_mode,
                },
            },
        }
    elif protocol_mode == "xhttp_reality":
        # xHTTP + REALITY: транспорт xhttp + REALITY TLS, БЕЗ flow
        # (xhttp несовместим с xtls-rprx-vision — users без flow,
        # xhttpSettings + realitySettings в одном streamSettings;
        # фрагментация совместима — она на уровне TCP/TLS ClientHello).
        xhttp_path = state.get("xhttp_path", "/")
        xhttp_mode = state.get("xhttp_mode", "stream-up")
        fp         = fp_eff  # v4.31: настраиваемый FP (не прибит гвоздями)
        # SNI по канону xhttp_reality (как _resolve_sni в fragment_link.py):
        # Mode B + AWG-exit → reality_dest (совпадает с serverNames сервера),
        # иначе — domain. Легаси-ветку reality ниже не трогаем.
        awg_dest = state.get("reality_dest", "")
        if (state.get("awg_exit_enabled") and state.get("install_mode") == "B"
                and awg_dest):
            sni = awg_dest.split(":")[0]
        else:
            sni = server_host
        outbound = {
            "tag":      "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": server_host,
                    "port":    server_port,
                    "users":   [{"id": uuid_val, "encryption": "none"}],
                }],
            },
            "streamSettings": {
                "network":  "xhttp",
                "security": "reality",
                "sockopt":  sockopt,
                "xhttpSettings": {
                    "path": xhttp_path,
                    "mode": xhttp_mode,
                },
                "realitySettings": {
                    "show":        False,
                    "fingerprint": fp,
                    "serverName":  sni,
                    "publicKey":   pub_key,
                    "shortId":     short_id,
                    "spiderX":     "/",
                },
            },
        }
    else:
        # REALITY — канонический SNI-рул (sni_hygiene.client_sni_for_state):
        # Mode B + AWG-exit + reality_dest → reality_dest (совпадает с
        # serverNames сервера), иначе — domain (свой домен). Прежний
        # безусловный reality_dest с фолбэком www.cloudflare.com ломал Mode A
        # (SNI не совпадал с serverNames=[domain]) и светил известный домен.
        from chimera.modules.sni_hygiene import client_sni_for_state
        sni = client_sni_for_state(state) or server_host
        outbound = {
            "tag":      "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": server_host,
                    "port":    server_port,
                    "users":   [{
                        "id":         uuid_val,
                        "encryption": "none",
                        **({"flow": xtls_flow} if xtls_flow else {}),
                    }],
                }],
            },
            "streamSettings": {
                "network":  "tcp",
                "security": "reality",
                "sockopt":  sockopt,
                "realitySettings": {
                    "show":        False,
                    "fingerprint": fp_eff,  # v4.31: настраиваемый (был hardcode chrome)
                    "serverName":  sni,
                    "publicKey":   pub_key,
                    "shortId":     short_id,
                    "spiderX":     "/",
                },
            },
        }

    # DUAL-схема (31.10.2026): + streamSettings.finalmask вдобавок к
    # legacy-паре freedom.fragment+dialerProxy — подготовка к миграции
    # Xray-core (26.10.29: freedom.fragment deprecated → finalmask.tcp).
    # v-noise (18.11.2026): + finalmask.udp noise-запись при комбо
    # fragment+noise (зеркало легаси freedom.settings.noises).
    apply_stream_finalmask(outbound, packets, length, interval,
                           noise_packet, noise_delay)

    client_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag":      "socks",
                "protocol": "socks",
                "listen":   "127.0.0.1",
                "port":     10808,
                "settings": {"auth": "noauth", "udp": True},
            },
            {
                "tag":      "http",
                "protocol": "http",
                "listen":   "127.0.0.1",
                "port":     10809,
                "settings": {},
            },
        ],
        "outbounds": [
            outbound,
            fragment_outbound,
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip":     ["geoip:private"], "outboundTag": "direct"},
                {"type": "field", "domain": ["geosite:private"], "outboundTag": "direct"},
            ],
        },
    }

    # ── Сохраняем файл ─────────────────────────────────────────────────────
    _FRAGMENT_DIR.mkdir(parents=True, exist_ok=True)
    safe_label = "".join(c for c in label if c.isalnum() or c in "-_")
    out_path = _FRAGMENT_DIR / f"{safe_label}.json"
    try:
        out_path.write_text(json.dumps(client_cfg, ensure_ascii=False, indent=2))
        _log("INFO", f"Клиентский конфиг с фрагментацией сохранён: {out_path}")
        return out_path
    except Exception as e:
        _warn(f"Не удалось сохранить конфиг: {e}")
        return None


def _validate_range_str(value: str, what: str) -> bool:
    """Проверяет, что строка имеет вид 'N' или 'N-M' с целыми числами > 0.

    Спец-значение для what='packets': 'tlshello' — дробить TLS ClientHello
    на отдельные handshake-сообщения (Xray-core freedom.settings.fragment
    .packets, case "tlshello" в infra/conf/freedom.go).
    Рецепт волны DPI/CHECKER (окт-2026): packets=tlshello length=10-20
    interval=10-20.
    """
    # freedom.settings.fragment.packets допускает спец-строку "tlshello"
    # вместо числового диапазона — валидна ТОЛЬКО для поля packets.
    if what == "packets" and value.strip().lower() == "tlshello":
        return True
    parts = value.strip().split("-")
    if len(parts) not in (1, 2):
        _warn(f"{what}: ожидается формат 'N' или 'N-M', например '3-7'")
        return False
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        _warn(f"{what}: значения должны быть целыми числами")
        return False
    if any(n <= 0 for n in nums):
        _warn(f"{what}: значения должны быть > 0")
        return False
    if len(nums) == 2 and nums[0] > nums[1]:
        _warn(f"{what}: нижняя граница должна быть ≤ верхней")
        return False
    return True


# ── Fragment в дефолтном экспорте клиентских конфигов (тумблер) ────────────
#
# state.json → "client_fragment":
#     {"enabled": true, "packets": "1-3", "length": "10-20", "interval": "10-20"}
#
# ВКЛ: do_generate_client_config (client_config_export.py) ДОПОЛНИТЕЛЬНО
# кладёт в /root/xray-client-configs/ (аддитивно, существующие файлы
# экспорта не меняются):
#   xray-client-fragment.json    — v2rayN/v2rayNG/Nekoray(Xray)/xray CLI
#   singbox-client-fragment.json — Hiddify/NekoBox (только reality-ветка:
#                                   xhttp-транспорт sing-box не поддерживает)
#   vless-links-fragment.txt     — Happ/Incy/Nekoray (fragment прямо в URI)
#
# ВЫКЛ (ключа нет / enabled=false — дефолт): поведение дефолтного экспорта
# байт-в-байт прежнее. Управление — пункт 5 меню do_fragment_config_menu
# (Меню 4 «Диагностика и мониторинг» → F1).

def get_client_fragment_settings(state: dict) -> Optional[dict]:
    """Настройки fragment-аддона дефолтного экспорта.

    Возвращает {"packets", "length", "interval"[, "fp"]} или None = выключено
    (в т.ч. при неполных параметрах — честный экспорт не врёт).
    "fp" (v4.31) — необязательный ключ: FP конкретно для fragment-аддона;
    отсутствует → экспорт использует дефолт ноды (state.fingerprint).
    """
    cf = state.get("client_fragment") if isinstance(state, dict) else None
    if not isinstance(cf, dict) or not cf.get("enabled"):
        return None
    packets  = str(cf.get("packets", "") or "").strip()
    length   = str(cf.get("length", "") or "").strip()
    interval = str(cf.get("interval", "") or "").strip()
    if not (packets and length and interval):
        return None
    out = {"packets": packets, "length": length, "interval": interval}
    fp = str(cf.get("fp", "") or "").strip().lower()
    if fp:
        out["fp"] = fp
    return out


def _save_client_fragment_state(cf: dict) -> bool:
    """Записывает блок client_fragment в state.json (сохраняя остальное)."""
    st: dict = {}
    if _STATE_FILE.exists():
        try:
            st = json.loads(_STATE_FILE.read_text())
        except Exception:
            st = {}
        if not isinstance(st, dict):
            st = {}
    st["client_fragment"] = cf
    try:
        _STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        _STATE_FILE.write_text(json.dumps(st, indent=2, ensure_ascii=False))
        return True
    except Exception as e:
        _warn(f"Не удалось записать state.json: {e}")
        return False


def do_export_fragment_toggle_menu() -> None:
    """
    Тумблер «fragment в дефолтном экспорте клиентских конфигов».

    ВКЛ: do_generate_client_config (меню экспорта) дополнительно
    генерирует fragment-варианты конфигов — Xray JSON (v2rayNG/v2rayN),
    Sing-box JSON (Hiddify/NekoBox) и ссылки Happ/Incy/Nekoray с
    fragment в URI. Существующие файлы экспорта не меняются.

    v4.31: + пресет tlshello, + FP для fragment-аддона (ключ client_fragment.fp
    — если не задан, экспорт использует дефолт ноды state.fingerprint).

    Вызывается пунктом 5 меню do_fragment_config_menu (Меню 4 «Диагностика
    и мониторинг» → F1 → пункт 5).
    """
    from chimera.modules.fingerprint_manager import (
        XRAY_FP_LIST, reality_fp_warning, save_default_fingerprint,
        FP_CLIENT_ONLY, FP_MIN_CORE_VERSION,
    )
    # Текущее состояние
    state: dict = {}
    if _STATE_FILE.exists():
        try:
            state = json.loads(_STATE_FILE.read_text())
        except Exception:
            state = {}
    cur = get_client_fragment_settings(state)

    os.system("clear")
    print()
    _box_top("📦  FRAGMENT В ДЕФОЛТНОМ ЭКСПОРТЕ")
    _box_desc(
        "Когда ВКЛ: экспорт клиентских конфигов дополнительно кладёт "
        "fragment-варианты — Xray JSON (v2rayNG/v2rayN), Sing-box JSON "
        "(Hiddify/NekoBox) и ссылки Happ/Incy/Nekoray с fragment в URI. "
        "Существующие файлы экспорта не меняются."
    )
    _box_sep()
    if cur:
        _box_row(f"  {GREEN}● ВКЛЮЧЕНО{NC}: packets={cur['packets']}  "
                 f"length={cur['length']}б  interval={cur['interval']}мс")
        _box_row(f"     FP fragment-аддона: {BOLD}{cur.get('fp', '(дефолт ноды: ' + str(state.get('fingerprint', 'chrome')) + ')')}{NC}")
    else:
        _box_row(f"  {DIM}○ ВЫКЛЮЧЕНО (дефолт){NC}")
    _box_sep()
    _box_item("1", f"Включить — агрессивная  {DIM}packets=1-3 length=1-3б interval=5-10мс{NC}")
    _box_item("2", f"Включить — сбалансированная  {DIM}packets=1-3 length=3-7б interval=10-20мс{NC}")
    _box_item("3", f"Включить — лёгкая  {DIM}packets=1-2 length=5-15б interval=20-50мс{NC}")
    _box_item("4", f"Включить — tlshello-рецепт  {DIM}packets=tlshello length=10-20б "
                   f"interval=10-20мс (DPI/CHECKER){NC}")
    _box_item("5", f"Включить — своя  {DIM}ввести packets/length/interval вручную{NC}")
    _box_item("F", f"FP для fragment-аддона  {DIM}выбор fingerprint "
                   f"(Enter = дефолт ноды){NC}")
    _box_sep()
    _box_item("0", f"{RED}Выключить{NC}  {DIM}(вернуть дефолтный экспорт без fragment){NC}")
    _box_row()
    _box_back()
    _box_bottom()

    try:
        ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
    except KeyboardInterrupt:
        return

    preset_map = {
        "1": {"packets": "1-3", "length": "1-3",  "interval": "5-10"},
        "2": {"packets": "1-3", "length": "3-7",  "interval": "10-20"},
        "3": {"packets": "1-2", "length": "5-15", "interval": "20-50"},
        "4": {"packets": "tlshello", "length": "10-20", "interval": "10-20"},
    }

    if ch in ("q", ""):
        return

    if ch == "0":
        if _save_client_fragment_state({"enabled": False}):
            _success("Fragment-аддон экспорта ВЫКЛЮЧЕН")
        input(f"\n{BLUE}Нажмите Enter...{NC}")
        return

    if ch == "f":
        # v4.31: FP именно для fragment-аддона (client_fragment.fp)
        print()
        _info("FP для fragment-аддона (пустой ввод = сброс на дефолт ноды):")
        print(f"  {DIM}Доступные: {', '.join(XRAY_FP_LIST)}{NC}")
        # Форк-имена (XTLS uTLS): помечаем требование к ядру клиента
        _co = [f"{n} — ядро ≥ {FP_MIN_CORE_VERSION.get(n, '?')}"
               for n in XRAY_FP_LIST if n in FP_CLIENT_ONLY]
        if _co:
            print(f"  {DIM}Только свежие Xray-клиенты: {'; '.join(_co)}{NC}")
        try:
            raw = input(f"  {CYAN}FP (имя/Enter=сброс):{NC} ").strip().lower()
        except KeyboardInterrupt:
            return
        if not raw:
            if cur:
                cf = dict(cur); cf.pop("fp", None)
                if _save_client_fragment_state({"enabled": True, **cf}):
                    _success("FP fragment-аддона сброшен — экспорт будет "
                             "использовать дефолт ноды")
            else:
                _warn("Сначала включите аддон (1–5), затем задайте FP")
            input(f"\n{BLUE}Нажмите Enter...{NC}")
            return
        if raw not in XRAY_FP_LIST:
            _warn(f"Неизвестный FP: {raw!r} (ядро 26.10.29 отвергает "
                  "неизвестные имена при парсинге)")
            time.sleep(2)
            return
        w = reality_fp_warning(raw)
        if w:
            _warn(w)
        if raw in FP_CLIENT_ONLY:
            # Форк-имя (XTLS uTLS): предупреждаем о требовании к ядру;
            # sing-box-вариант экспорта автоматически получит chrome.
            _warn(f"FP '{raw}' запустится только в клиентах с "
                  f"Xray-core ≥ {FP_MIN_CORE_VERSION.get(raw, '?')} "
                  "(старым клиентам и mihomo — chrome; sing-box-файл "
                  "экспорта получит chrome автоматически)")
        cf = dict(cur or {})
        if _save_client_fragment_state({"enabled": True, **cf, "fp": raw}):
            _success(f"FP fragment-аддона: {raw} (применится в xray/singbox "
                     "JSON и ссылках Happ/Incy/Neko)")
        input(f"\n{BLUE}Нажмите Enter...{NC}")
        return

    if ch in preset_map:
        cf = {"enabled": True, **preset_map[ch]}
    elif ch == "5":
        print()
        _info("Введите параметры (packets: N, N-M или tlshello):")
        print()
        try:
            raw_packets  = input(f"  {CYAN}packets {DIM}(напр. 1-3 или tlshello){NC}:  ").strip() or "1-3"
            raw_length   = input(f"  {CYAN}length  {DIM}(байты,    напр. 10-20){NC}:  ").strip() or "10-20"
            raw_interval = input(f"  {CYAN}interval{DIM}(мс,       напр. 10-20){NC}: ").strip() or "10-20"
        except KeyboardInterrupt:
            return
        ok = (
            _validate_range_str(raw_packets,  "packets")
            and _validate_range_str(raw_length,   "length")
            and _validate_range_str(raw_interval, "interval")
        )
        if not ok:
            time.sleep(2)
            return
        cf = {"enabled": True, "packets": raw_packets,
              "length": raw_length, "interval": raw_interval}
    else:
        _warn("Неверный выбор.")
        time.sleep(1)
        return

    # v4.31: сохраняем выбранный ранее FP аддона, если он был
    if cur and cur.get("fp"):
        cf["fp"] = cur["fp"]

    if _save_client_fragment_state(cf):
        _success(f"Fragment-аддон экспорта ВКЛЮЧЁН: packets={cf['packets']} "
                 f"length={cf['length']}б interval={cf['interval']}мс")
        _info("Применится при следующей генерации клиентских конфигов "
              "(экспорт/share) — дополнительными файлами "
              "*-fragment.json + vless-links-fragment.txt")
    input(f"\n{BLUE}Нажмите Enter...{NC}")


def do_fragment_config_menu() -> None:
    """
    Интерактивное меню генератора клиентских конфигов с фрагментацией.
    Вызывается из _menu_diagnostics() в _core.py (Меню 4 → F1).

    v4.31 «Fragment & FP Customizer»:
      • пресеты данных (агрессивная/сбалансированная/лёгкая/tlshello)
        — единый источник _FRAGMENT_PRESETS, ничего не прибито гвоздями;
      • пункт FP — выбор fingerprint для генерации (сессия меню) с опцией
        «сохранить как дефолт ноды» (state.json → все будущие генерации);
      • пункты 1–5 генерируют с эффективным FP сессии.
    """
    from chimera.modules.fingerprint_manager import (
        XRAY_FP_LIST, reality_fp_warning, save_default_fingerprint,
        FP_CLIENT_ONLY, FP_MIN_CORE_VERSION,
    )

    state: dict = {}
    if _STATE_FILE.exists():
        try:
            state = json.loads(_STATE_FILE.read_text())
        except Exception:
            state = {}

    # FP сессии меню: Enter по всем пунктам = дефолт ноды
    session_fp: Optional[str] = None

    while True:
        os.system("clear")
        print()
        eff_fp = _effective_fp(state, session_fp)
        _box_top("🔀  ГЕНЕРАТОР КОНФИГОВ С ФРАГМЕНТАЦИЕЙ")
        _box_desc(
            "Фрагментация разбивает TLS ClientHello на мелкие TCP-сегменты, "
            "обходя DPI провайдера. Применяется в клиентском конфиге Xray."
        )
        _box_sep()
        _box_row(f"  FP генерации: {BOLD}{eff_fp}{NC}"
                 f"  {DIM}(state={'дефолт ноды' if session_fp is None else 'выбран в сессии'}){NC}")
        _box_row()
        _box_item("1", f"⚡ Агрессивная  {DIM}{_FRAGMENT_PRESETS['aggressive']['desc']}{NC}")
        _box_item("2", f"✅ Сбалансированная  {DIM}{_FRAGMENT_PRESETS['balanced']['desc']}{NC}")
        _box_item("3", f"🔆 Лёгкая  {DIM}{_FRAGMENT_PRESETS['light']['desc']}{NC}")
        _box_item("4", f"🧩 tlshello-рецепт  {DIM}{_FRAGMENT_PRESETS['tlshello']['desc']}{NC}")
        _box_item("5", f"⚙️  Пользовательская  {DIM}(ввести length / interval / packets){NC}")
        _box_sep()
        _box_item("F", f"🔑 Fingerprint для генерации  {DIM}(полный список: "
                       f"{len(XRAY_FP_LIST)} FP, Enter = текущий){NC}")
        _box_item("6", f"📦 Fragment в дефолтном экспорте  {DIM}(тумблер: доп. файлы "
                       f"v2rayNG/Hiddify/Happ){NC}")
        _box_sep()
        _box_item("L", f"📂 Показать сохранённые конфиги")
        _box_row(f"       {DIM}{_FRAGMENT_DIR}{NC}")
        _box_row()
        _box_back()
        _box_bottom()

        try:
            ch = input(f"{CYAN}Выбор:{NC} ").strip().lower()
        except KeyboardInterrupt:
            break

        if ch == "q" or ch == "":
            break

        # ── FP сессии: выбор + опция сохранения в state ────────────────
        if ch == "f":
            print()
            _info(f"Текущий FP: {eff_fp}. Ввод: имя из списка или номер.")
            print(f"  {DIM}Список: {', '.join(XRAY_FP_LIST)}{NC}")
            # Форк-имена (XTLS uTLS): помечаем требование к ядру клиента
            _co = [f"{n} — ядро ≥ {FP_MIN_CORE_VERSION.get(n, '?')}"
                   for n in XRAY_FP_LIST if n in FP_CLIENT_ONLY]
            if _co:
                print(f"  {DIM}Только свежие Xray-клиенты: {'; '.join(_co)}{NC}")
            try:
                raw = input(f"  {CYAN}FP (Enter = {eff_fp}):{NC} ").strip().lower()
            except KeyboardInterrupt:
                continue
            if not raw:
                session_fp = None
                _info("FP сессии сброшен — используется дефолт ноды")
                continue
            if raw in XRAY_FP_LIST:
                w = reality_fp_warning(raw)
                if w:
                    _warn(w)
                if raw in FP_CLIENT_ONLY:
                    # Форк-имя (XTLS uTLS): предупреждаем о требовании к ядру
                    _warn(f"FP '{raw}' запустится только в клиентах с "
                          f"Xray-core ≥ {FP_MIN_CORE_VERSION.get(raw, '?')} "
                          "— старым клиентам и mihomo-семье оставляйте "
                          "chrome")
                session_fp = raw
                _success(f"FP сессии: {raw}")
                try:
                    keep = input(f"  {CYAN}Сохранить как дефолт ноды (state.json)? "
                                 f"[y/N]:{NC} ").strip().lower()
                except KeyboardInterrupt:
                    continue
                if keep in ("y", "yes", "д", "да"):
                    if save_default_fingerprint(raw):
                        state["fingerprint"] = raw
                        session_fp = None  # теперь это дефолт ноды
                        _success(f"Дефолт ноды: {raw} (все будущие генерации/экспорт)")
            else:
                _warn(f"Неизвестный FP: {raw!r} — ядро 26.10.29 отвергает "
                      "неизвестные имена при парсинге конфига")
                time.sleep(1)
            continue

        # ── Выбор пресета ─────────────────────────────────────────────
        preset_map = {"1": "aggressive", "2": "balanced", "3": "light",
                      "4": "tlshello"}
        if ch in preset_map:
            key = preset_map[ch]
            p = _FRAGMENT_PRESETS[key]
            _info(f"Пресет: {p['desc']}")
            _info(f"  packets={p['packets']}  length={p['length']}  interval={p['interval']} мс  fp={_effective_fp(state, session_fp)}")
            print()
            path = generate_fragment_client_config(
                packets=p["packets"],
                length=p["length"],
                interval=p["interval"],
                label=f"fragment_{key}",
                fp_override=session_fp,
            )
            if path:
                _success(f"Конфиг сохранён: {path}")
                _info("Скопируйте на клиентское устройство и подключите в Xray/v2rayNG/Nekoray")
            input(f"\n{BLUE}Нажмите Enter...{NC}")

        elif ch == "5":
            # Пользовательский ввод
            print()
            _info("Введите параметры фрагментации (диапазон: N или N-M, например 3-7):")
            print()

            try:
                raw_packets  = input(f"  {CYAN}packets {DIM}(сегменты, напр. 1-3 или tlshello){NC}: ").strip() or "1-3"
                raw_length   = input(f"  {CYAN}length  {DIM}(байты,    напр. 3-7){NC}: ").strip() or "3-7"
                raw_interval = input(f"  {CYAN}interval{DIM}(мс,       напр. 10-20){NC}: ").strip() or "10-20"
            except KeyboardInterrupt:
                continue

            ok = (
                _validate_range_str(raw_packets,  "packets")
                and _validate_range_str(raw_length,   "length")
                and _validate_range_str(raw_interval, "interval")
            )
            if not ok:
                time.sleep(2)
                continue

            print()
            path = generate_fragment_client_config(
                packets=raw_packets,
                length=raw_length,
                interval=raw_interval,
                label="fragment_custom",
                fp_override=session_fp,
            )
            if path:
                _success(f"Конфиг сохранён: {path}")
            input(f"\n{BLUE}Нажмите Enter...{NC}")

        elif ch == "6":
            do_export_fragment_toggle_menu()

        elif ch == "l":
            # Список сохранённых конфигов
            print()
            _box_top("📂  Сохранённые конфиги")
            if not _FRAGMENT_DIR.exists() or not list(_FRAGMENT_DIR.glob("*.json")):
                _box_info("Конфигов пока нет — создайте через пункты 1–5")
            else:
                for f in sorted(_FRAGMENT_DIR.glob("*.json")):
                    try:
                        data = json.loads(f.read_text())
                        # Извлекаем параметры fragment из freedom-outbound
                        frag = {}
                        fp_used = ""
                        for _ob in data.get("outbounds", []):
                            _fr = (_ob.get("settings", {}) or {}).get("fragment")
                            if isinstance(_fr, dict):
                                frag = _fr
                                break
                        for _ob in data.get("outbounds", []):
                            _rs = (_ob.get("streamSettings", {}) or {}).get("realitySettings", {})
                            if isinstance(_rs, dict) and _rs.get("fingerprint"):
                                fp_used = _rs["fingerprint"]
                                break
                        tag = (f"packets={frag.get('packets','-')} "
                               f"length={frag.get('length','-')} "
                               f"interval={frag.get('interval','-')}"
                               + (f"  fp={fp_used}" if fp_used else ""))
                        _box_row(f"  {GREEN}•{NC} {f.name}  {DIM}{tag}{NC}")
                    except Exception:
                        _box_row(f"  {DIM}• {f.name}{NC}")
            _box_bottom()
            input(f"\n{BLUE}Нажмите Enter...{NC}")

        else:
            _warn("Неверный выбор.")
            time.sleep(1)
