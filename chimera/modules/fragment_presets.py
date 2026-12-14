"""
chimera/modules/fragment_presets.py
───────────────────────────────────────────────────────────────────────────────
Генератор ВСЕХ клиентских конфигов с фрагментацией одной командой.

Что делает этот модуль:
  1. Генерирует полный набор конфигов с разными пресетами фрагментации —
     от агрессивных (мелкие пакеты, жёсткий DPI) до лёгких (крупные пакеты,
     минимальный оверхед) и одного без фрагментации (эталон).
  2. Сохраняет все файлы в /var/lib/xray-installer/fragment_configs/.
  3. Показывает пользователю чёткую инструкцию: что скачать, как импортировать,
     как выбрать лучший.

Баг 1.2: перед генерацией UUID из state.json валидируется против живых
клиентов config.json (resolve_generation_uuid из fragment_config) — мёртвый
uuid → выбор живого пользователя (выбор персистится в state.json) либо
отказ; файлы с мёртвым UUID не создаются.

Баг 2.2: ДО генерации показывается сводка fragment_configs
(fragment_configs_summary): сколько файлов уже создано, от каких модулей
([F4]/[F2]/прочие), валиден ли их UUID — и запрос подтверждения, если есть
файлы с устаревшим UUID.

Почему именно так:
  Фрагментация работает на пути КЛИЕНТ → VPS, то есть через DPI провайдера
  пользователя. Сервер (VPS) не может протестировать это соединение за
  пользователя — у VPS другой провайдер. Единственный правильный способ
  подобрать параметры — дать пользователю несколько конфигов и попросить
  попробовать каждый на своём устройстве.

Матрица пресетов охватывает три диапазона:
  • Агрессивные  — мелкие пакеты (1–5 байт). Обходят строгий DPI,
                   но могут замедлять соединение.
  • Средние      — пакеты 10–50 байт. Часто работают там, где мелкие
                   не помогают (DPI настроен на фильтрацию крошечных
                   пакетов как известной сигнатуры обхода).
  • Лёгкие       — пакеты 50–200 байт. Минимальный оверхед, обходят
                   только поверхностный DPI.
  • Без фрагментации — эталонный конфиг для сравнения скорости.

ВАЖНО: серверный /etc/xray/config.json не затрагивается ни при каких условиях.

Точка входа из _core.py:
    from chimera.modules.fragment_presets import do_fragment_presets_menu
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Optional

# ── Цвета ─────────────────────────────────────────────────────────────────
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
        from datetime import datetime
        _LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with _LOG_FILE.open("a") as f:
            ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            clean = _re.sub(r'\x1b\[[0-9;]*m', '', msg)
            f.write(f"[{ts}] [PRESETS] [{level}] {clean}\n")
    except Exception:
        pass

def _info(msg: str)    -> None: print(f"{CYAN}[INFO]{NC}  {msg}");    _log("INFO",    msg)
def _success(msg: str) -> None: print(f"{GREEN}[OK]{NC}    {msg}");   _log("SUCCESS", msg)
def _warn(msg: str)    -> None: print(f"{YELLOW}[WARN]{NC}  {msg}");  _log("WARN",    msg)

# ── Импорт зависимостей ────────────────────────────────────────────────────
from chimera.modules.box_renderer import (
    _box_top, _box_sep, _box_bottom, _box_row, _box_row_auto, _box_item, _box_back,
    _box_info, _box_warn, _box_desc, _box_ok, _get_box_width,
)
from chimera.modules.fragment_config import (
    generate_fragment_client_config,
    resolve_generation_uuid,
    fragment_configs_summary,
    render_fragment_configs_summary,
)
from chimera.modules.fingerprint_manager import (
    XRAY_FP_LIST, reality_fp_warning, resolve_client_fp, save_default_fingerprint,
    FP_CLIENT_ONLY, FP_MIN_CORE_VERSION,
)

# ── Константы ─────────────────────────────────────────────────────────────
_FRAGMENT_DIR = Path("/var/lib/xray-installer/fragment_configs")
_STATE_FILE   = Path("/var/lib/xray-installer/state.json")

# ── Расширенная матрица пресетов ───────────────────────────────────────────
#
# Три диапазона length намеренно:
#   1-5   — агрессивные: обходят жёсткий DPI, но известны как сигнатура обхода
#  10-50  — средние: работают там, где мелкие уже фильтруются
#  50-200 — лёгкие: минимальный оверхед, обходят только поверхностный DPI
#
# Каждый пресет имеет уникальный label — имя файла при сохранении.
#
PRESET_MATRIX = [
    # ── Агрессивные (мелкие пакеты) ────────────────────────────────────
    {
        "label":    "frag_01_aggressive_ultra",
        "group":    "aggressive",
        "name":     "Агрессивная ультра",
        "hint":     "1–1 байт / 1–3 пак / 5–10 мс — жёсткий DPI (Иран, ТСПУ)",
        "packets":  "1-3",
        "length":   "1-1",
        "interval": "5-10",
    },
    {
        "label":    "frag_02_aggressive_strong",
        "group":    "aggressive",
        "name":     "Агрессивная сильная",
        "hint":     "1–3 байт / 1–3 пак / 5–10 мс — рекомендуется для Ирана",
        "packets":  "1-3",
        "length":   "1-3",
        "interval": "5-10",
    },
    {
        "label":    "frag_03_aggressive_std",
        "group":    "aggressive",
        "name":     "Агрессивная стандарт",
        "hint":     "1–5 байт / 1–3 пак / 10–20 мс — баланс обхода и скорости",
        "packets":  "1-3",
        "length":   "1-5",
        "interval": "10-20",
    },
    # ── Средние (пакеты 10–50 байт) ────────────────────────────────────
    {
        "label":    "frag_04_medium_fast",
        "group":    "medium",
        "name":     "Средняя быстрая",
        "hint":     "10–20 байт / 1–3 пак / 10–20 мс — Россия, большинство ISP",
        "packets":  "1-3",
        "length":   "10-20",
        "interval": "10-20",
    },
    {
        "label":    "frag_04b_medium_tlshello",
        "group":    "medium",
        "name":     "Средняя tlshello",
        "hint":     "10–20 байт / tlshello / 10–20 мс — ClientHello целиком "
                    "(рецепт волны DPI/CHECKER окт-2026)",
        "packets":  "tlshello",
        "length":   "10-20",
        "interval": "10-20",
    },
    {
        "label":    "frag_05_medium_std",
        "group":    "medium",
        "name":     "Средняя стандарт",
        "hint":     "20–50 байт / 1–3 пак / 20–40 мс — когда мелкие не работают",
        "packets":  "1-3",
        "length":   "20-50",
        "interval": "20-40",
    },
    {
        "label":    "frag_06_medium_slow",
        "group":    "medium",
        "name":     "Средняя медленная",
        "hint":     "20–50 байт / 1–2 пак / 30–60 мс — надёжно, но с задержкой",
        "packets":  "1-2",
        "length":   "20-50",
        "interval": "30-60",
    },
    # ── Лёгкие (пакеты 50–200 байт) ────────────────────────────────────
    {
        "label":    "frag_07_light_fast",
        "group":    "light",
        "name":     "Лёгкая быстрая",
        "hint":     "50–100 байт / 1–2 пак / 10–20 мс — минимальный оверхед",
        "packets":  "1-2",
        "length":   "50-100",
        "interval": "10-20",
    },
    {
        "label":    "frag_08_light_std",
        "group":    "light",
        "name":     "Лёгкая стандарт",
        "hint":     "100–200 байт / 1–1 пак / 5–10 мс — почти без задержки",
        "packets":  "1-1",
        "length":   "100-200",
        "interval": "5-10",
    },
    # ── Комбо fragment + noise (одной генерацией) ───────────────────
    {
        "label":    "frag_09_noise_std",
        "group":    "combo",
        "name":     "Средняя + шум",
        "hint":     "10–20 байт / 1–3 пак / 10–20 мс + noise 10–20 б — "
                    "если DPI ловит фрагментированные паттерны",
        "packets":  "1-3",
        "length":   "10-20",
        "interval": "10-20",
        "noise_packet": "10-20",
        "noise_delay":  "5-10",
    },
    # ── Без фрагментации (эталон) ───────────────────────────────────────
    {
        "label":    "frag_00_no_fragment",
        "group":    "baseline",
        "name":     "Без фрагментации",
        "hint":     "Эталонный конфиг — сравни скорость с остальными",
        "packets":  None,   # None = не добавлять fragment в sockopt
        "length":   None,
        "interval": None,
    },
]

# Группы для отображения
_GROUP_LABELS = {
    "aggressive": f"⚡ Агрессивные  {DIM}(мелкие пакеты, жёсткий DPI){NC}",
    "medium":     f"⚖️  Средние      {DIM}(когда мелкие не работают){NC}",
    "light":      f"🔆 Лёгкие       {DIM}(минимальный оверхед){NC}",
    "combo":      f"🧩 Комбо        {DIM}(fragment + noise одной генерацией){NC}",
    "baseline":   f"📋 Эталон       {DIM}(без фрагментации, для сравнения){NC}",
}


# ── Генерация одного пресета ───────────────────────────────────────────────

def _generate_one(preset: dict, fp_override: Optional[str] = None) -> Optional[Path]:
    """Генерирует один конфиг по пресету. None = не генерировать sockopt fragment.

    v4.31: fp_override — FP этой генерации (None → дефолт ноды state.fingerprint);
    фикс хардкода хрома в reality-ветке.
    """
    if preset["packets"] is None:
        # Конфиг без фрагментации — generate_fragment_client_config не подходит,
        # генерируем вручную через build_fragment_sockopt с пустым fragment
        import json
        from chimera.modules.fragment_config import (
            build_fragment_sockopt, _STATE_FILE as SF,
        )
        if not SF.exists():
            return None
        try:
            state = json.loads(SF.read_text())
        except Exception:
            return None

        protocol_mode = state.get("protocol_mode", "reality")
        server_host   = state.get("domain", "")
        server_port   = state.get("server_port", 443)
        # Баг 1.2: валидация UUID из state.json против живых клиентов
        # config.json (мёртвый → выбор/отказ; файлы с мёртвым UUID не пишем).
        uuid_val      = resolve_generation_uuid(state)
        if not uuid_val:
            return None
        pub_key       = state.get("public_key", "")
        short_id      = state.get("short_id", "")
        reality_dest  = state.get("reality_dest", "")
        xtls_flow     = state.get("xtls_flow", "xtls-rprx-vision")
        fp_eff        = resolve_client_fp(state, fp_override)  # v4.31

        if not server_host or not uuid_val:
            return None

        # sockopt без fragment.
        # TFO — только по настройке tfo_settings (дефолт ВЫКЛ,
        # инцидент 28.08.2026: DPI резал data-in-SYN).
        from chimera.modules.tfo_settings import tfo_sockopt
        sockopt = {
            **tfo_sockopt(),
            "tcpKeepAliveInterval": 15,
            "tcpKeepAliveIdle":     60,
            "tcpUserTimeout":       30000,
            "tcpCongestion":        "bbr",
        }

        if protocol_mode == "xhttp":
            xhttp_path = state.get("xhttp_path", "/")
            xhttp_mode = state.get("xhttp_mode", "stream-up")
            outbound = {
                "tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": server_host, "port": server_port,
                    "users": [{"id": uuid_val, "encryption": "none"}]}]},
                "streamSettings": {
                    "network": "xhttp", "security": "tls", "sockopt": sockopt,
                    "tlsSettings": {"serverName": server_host, "allowInsecure": False,
                                    "fingerprint": fp_eff},
                    "xhttpSettings": {"path": xhttp_path, "mode": xhttp_mode},
                },
            }
        elif protocol_mode == "xhttp_reality":
            # xHTTP + REALITY: транспорт xhttp + REALITY TLS, БЕЗ flow
            # (xhttp несовместим с xtls-rprx-vision; формат — как
            # generate_fragment_client_config в fragment_config.py).
            # SNI по канону xhttp_reality (как _resolve_sni в fragment_link.py):
            # Mode B + AWG-exit → reality_dest (serverNames сервера),
            # иначе — domain. Легаси-ветку reality ниже не трогаем.
            xhttp_path = state.get("xhttp_path", "/")
            xhttp_mode = state.get("xhttp_mode", "stream-up")
            fp         = state.get("fingerprint", "chrome") or "chrome"
            awg_dest   = state.get("reality_dest", "")
            if (state.get("awg_exit_enabled") and state.get("install_mode") == "B"
                    and awg_dest):
                sni = awg_dest.split(":")[0]
            else:
                sni = server_host
            outbound = {
                "tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": server_host, "port": server_port,
                    "users": [{"id": uuid_val, "encryption": "none"}]}]},
                "streamSettings": {
                    "network": "xhttp", "security": "reality", "sockopt": sockopt,
                    "xhttpSettings": {"path": xhttp_path, "mode": xhttp_mode},
                    "realitySettings": {
                        "show": False, "fingerprint": fp,
                        "serverName": sni, "publicKey": pub_key,
                        "shortId": short_id, "spiderX": "/",
                    },
                },
            }
        else:
            # REALITY — канонический SNI-рул (sni_hygiene)
            from chimera.modules.sni_hygiene import client_sni_for_state
            sni = client_sni_for_state(state) or server_host
            outbound = {
                "tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": server_host, "port": server_port,
                    "users": [{"id": uuid_val, "encryption": "none",
                        **({} if not xtls_flow else {"flow": xtls_flow})}]}]},
                "streamSettings": {
                    "network": "tcp", "security": "reality", "sockopt": sockopt,
                    "realitySettings": {
                        "show": False, "fingerprint": fp_eff,  # v4.31: настраиваемый (был hardcode chrome)
                        "serverName": sni, "publicKey": pub_key,
                        "shortId": short_id, "spiderX": "/",
                    },
                },
            }

        client_cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {"tag": "socks", "protocol": "socks", "listen": "127.0.0.1",
                 "port": 10808, "settings": {"auth": "noauth", "udp": True}},
                {"tag": "http", "protocol": "http", "listen": "127.0.0.1",
                 "port": 10809, "settings": {}},
            ],
            "outbounds": [
                outbound,
                {"protocol": "freedom", "tag": "direct"},
                {"protocol": "blackhole", "tag": "block"},
            ],
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "ip":     ["geoip:private"],    "outboundTag": "direct"},
                    {"type": "field", "domain": ["geosite:private"],  "outboundTag": "direct"},
                ],
            },
        }
        _FRAGMENT_DIR.mkdir(parents=True, exist_ok=True)
        out_path = _FRAGMENT_DIR / f"{preset['label']}.json"
        try:
            out_path.write_text(json.dumps(client_cfg, ensure_ascii=False, indent=2))
            return out_path
        except Exception:
            return None
    else:
        # noise-параметры пресета (группа combo) пробрасываются в
        # generate_fragment_client_config — комбо «fragment + noise»
        # одной генерацией; у обычных пресетов ключей нет → None.
        return generate_fragment_client_config(
            packets=preset["packets"],
            length=preset["length"],
            interval=preset["interval"],
            label=preset["label"],
            noise_packet=preset.get("noise_packet"),
            noise_delay=preset.get("noise_delay"),
            fp_override=fp_override,
        )


# ── Генерация всех пресетов ────────────────────────────────────────────────

def generate_all_presets(fp_override: Optional[str] = None) -> list[dict]:
    """
    Генерирует все конфиги из PRESET_MATRIX.
    Возвращает список результатов:
        [{"preset": {...}, "path": Path | None, "ok": bool}, ...]

    v4.31: fp_override применяется ко ВСЕМ пресетам матрицы
    (None → дефолт ноды state.fingerprint).

    Баг 1.2: валидация/выбор UUID выполняется ОДИН раз до генерации
    матрицы (мёртвый uuid → интерактивный выбор живого пользователя,
    выбор пишется в state.json и действует на все пресеты). При отказе
    (неинтерактивный запуск/отмена выбора) — честный ok=False по всей
    матрице: файлы с мёртвым UUID не создаются ни по одному пресету.
    """
    # ── Баг 1.2: пре-валидация UUID одним вызовом ─────────────────────
    if _STATE_FILE.exists():
        try:
            _st = json.loads(_STATE_FILE.read_text())
        except Exception:
            _st = {}
        if resolve_generation_uuid(_st) is None:
            # uuid мёртв, выбор отменён/невозможен — вся матрица честно
            # падает без единого файла (валидатор уже вывел причину)
            return [{"preset": p, "path": None, "ok": False}
                    for p in PRESET_MATRIX]
    results = []
    for preset in PRESET_MATRIX:
        path = _generate_one(preset, fp_override=fp_override)
        results.append({
            "preset": preset,
            "path":   path,
            "ok":     path is not None,
        })
    return results


# ── Интерактивное меню ────────────────────────────────────────────────────

def do_fragment_presets_menu() -> None:
    """
    Меню «Сгенерировать все конфиги с фрагментацией».
    Генерирует полный набор пресетов одной командой и выводит инструкцию
    как пользователю скачать и протестировать их на своём устройстве.

    v4.31: шаг Fingerprint перед генерацией — FP применяется ко ВСЕМ
    пресетам матрицы (12 имён: 11 классических + hellochrome_155 —
    форк uTLS, только клиенты с ядром ≥ 26.11.9; REALITY-guard,
    опция «сохранить как дефолт ноды»).

    Баг 1.2: UUID из state.json валидируется до генерации (мёртвый →
    интерактивный выбор живого пользователя с записью в state.json).

    Баг 2.2: перед подтверждением — сводка fragment_configs (сколько
    файлов, от каких модулей, валидность UUID); при наличии устаревших —
    явное «будут пересозданы под актуального пользователя — продолжить?».

    Вызывается из _menu_diagnostics() в _core.py.
    """
    os.system("clear")
    print()
    _box_top("📦  ГЕНЕРАЦИЯ ВСЕХ КОНФИГОВ С ФРАГМЕНТАЦИЕЙ")
    _box_desc(
        "Создаёт полный набор конфигов Xray с разными параметрами фрагментации. "
        "Скачайте все на устройство, попробуйте каждый "
        "и оставьте тот, где лучше скорость."
    )
    _box_sep()

    # Показываем что будет сгенерировано
    current_group = None
    for preset in PRESET_MATRIX:
        g = preset["group"]
        if g != current_group:
            _box_row()
            _box_row_auto(f"  {_GROUP_LABELS.get(g, g)}")
            current_group = g
        _box_row(f"    {DIM}• {preset['name']}{NC}")
        _box_row(f"       {DIM}{preset['hint']}{NC}")

    _box_row()
    _box_info(f"Итого: {len(PRESET_MATRIX)} конфигов")
    _box_info(f"Папка: {_FRAGMENT_DIR}")
    _box_sep()
    _box_warn(
        "Тестируйте конфиги НА СВОЁМ УСТРОЙСТВЕ — только так можно "
        "проверить обход DPI вашего провайдера."
    )
    _box_bottom()
    print()

    # ── v4.31: шаг Fingerprint (до подтверждения) ─────────────────────
    state: dict = {}
    if _STATE_FILE.exists():
        try:
            state = json.loads(_STATE_FILE.read_text())
        except Exception:
            state = {}
    eff_fp = resolve_client_fp(state)
    print()
    _box_top("🔑  FINGERPRINT ДЛЯ ВСЕЙ МАТРИЦЫ")
    _box_row(f"  Текущий (дефолт ноды): {BOLD}{eff_fp}{NC}")
    _box_row()
    for i, name in enumerate(XRAY_FP_LIST, 1):
        mark = f" {GREEN}← текущий{NC}" if name == eff_fp else ""
        if name in ("random", "randomized", "randomizednoalpn"):
            dim = f" {YELLOW}(REALITY: несовместим){NC}"
        elif name in FP_CLIENT_ONLY:
            # Форк-имя (XTLS uTLS): работает только в свежих Xray-клиентах
            dim = (f" {DIM}(клиент: ядро ≥ "
                   f"{FP_MIN_CORE_VERSION.get(name, '?')}){NC}")
        else:
            dim = ""
        _box_item(str(i), f"{name}{mark}{dim}")
    _box_row()
    _box_back()
    _box_bottom()
    try:
        raw_fp = input(f"{CYAN}FP (номер/имя, Enter = {eff_fp}):{NC} ").strip().lower()
    except KeyboardInterrupt:
        return
    fp_override: Optional[str] = None
    if raw_fp:
        chosen = ""
        if raw_fp.isdigit() and 1 <= int(raw_fp) <= len(XRAY_FP_LIST):
            chosen = XRAY_FP_LIST[int(raw_fp) - 1]
        elif raw_fp in XRAY_FP_LIST:
            chosen = raw_fp
        if not chosen:
            _warn(f"Неизвестный FP: {raw_fp!r} — ядро 26.10.29 отвергает "
                  "неизвестные имена при парсинге.")
            time.sleep(1)
            return
        w = reality_fp_warning(chosen)
        if w:
            _warn(w)
        fp_override = chosen
        _info(f"FP матрицы: {chosen}")
        try:
            keep = input(f"{CYAN}Сохранить как дефолт ноды (state.json)? [y/N]:{NC} "
                         ).strip().lower()
        except KeyboardInterrupt:
            keep = ""
        if keep in ("y", "yes", "д", "да") and save_default_fingerprint(chosen):
            state["fingerprint"] = chosen
            fp_override = None  # теперь это дефолт ноды
            _success(f"Дефолт ноды: {chosen}")

    # ── Баг 2.2: сводка по fragment_configs ДО генерации ──────────────
    # [F4] и [F2] складывают файлы в общую папку без предварительной
    # сводки: сколько конфигов уже есть, от каких модулей, валиден ли их
    # UUID. Показываем до подтверждения + предупреждение о пересоздании.
    print()
    _sum = fragment_configs_summary()
    render_fragment_configs_summary(_sum)

    try:
        if _sum["stale"] > 0:
            # Есть файлы с устаревшим UUID: генерация перепривяжет их на
            # актуального пользователя (валидация/выбор — баг 1.2).
            confirm = input(
                f"{CYAN}Файлы с устаревшим UUID ({_sum['stale']} шт.) будут "
                f"пересозданы под актуального пользователя — продолжить? [Y/n]:{NC}"
            ).strip().lower()
            if confirm in ("n", "no", "н", "нет"):
                return
        else:
            confirm = input(f"{CYAN}Сгенерировать все конфиги? [y/N]:{NC} ").strip().lower()
            if confirm not in ("y", "yes", "д", "да"):
                return
    except KeyboardInterrupt:
        return

    print()
    _info("Генерирую конфиги...")
    print()

    results = generate_all_presets(fp_override=fp_override)

    ok_count  = sum(1 for r in results if r["ok"])
    err_count = len(results) - ok_count

    for r in results:
        p = r["preset"]
        if r["ok"]:
            print(f"  {GREEN}✓{NC}  {p['name']:<28} {DIM}{r['path'].name}{NC}")
        else:
            print(f"  {RED}✗{NC}  {p['name']:<28} {YELLOW}ошибка генерации{NC}")

    print()
    if ok_count > 0:
        _success(f"Готово: {ok_count} конфигов в {_FRAGMENT_DIR}")
        if err_count:
            _warn(f"Не удалось создать: {err_count} (проверьте state.json)")
    else:
        _warn("Ни одного конфига не создано — сначала установите VLESS-сервер")
        input(f"\n{BLUE}Нажмите Enter...{NC}")
        return

    # ── Инструкция ─────────────────────────────────────────────────────
    print()
    print(f"{CYAN}{'─' * 60}{NC}")
    print(f"  {BOLD}Что делать дальше:{NC}")
    print(f"{CYAN}{'─' * 60}{NC}")
    print(f"  {WHITE}1.{NC}  Скачайте папку {CYAN}{_FRAGMENT_DIR}{NC} на своё устройство")
    print(f"       {DIM}(scp, SFTP или share через веб — см. пункт F5 в меню){NC}")
    print()
    print(f"  {WHITE}2.{NC}  Импортируйте файлы в Xray-клиент:")
    print(f"       {DIM}v2rayNG:  Импорт → Из файла{NC}")
    print(f"       {DIM}Nekoray:  File → Import → From File{NC}")
    print(f"       {DIM}Hiddify:  Добавить профиль → Из файла{NC}")
    print()
    print(f"  {WHITE}3.{NC}  Проверьте каждый конфиг:")
    print(f"       {DIM}Подключитесь → откройте speedtest.net или fast.com{NC}")
    print(f"       {DIM}Запишите пинг и скорость{NC}")
    print()
    print(f"  {WHITE}4.{NC}  {GREEN}Оставьте конфиг с лучшим результатом{NC}")
    print(f"       {DIM}Начните с frag_04 (средняя быстрая) — обычно лучший{NC}")
    print(f"       {DIM}Если не работает вообще — попробуйте frag_01 или frag_02{NC}")
    print(f"       {DIM}Если всё работает без фрагментации — оставьте frag_00{NC}")
    print(f"{CYAN}{'─' * 60}{NC}")

    input(f"\n{BLUE}Нажмите Enter...{NC}")
