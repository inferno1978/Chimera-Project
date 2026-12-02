#!/usr/bin/env python3
"""
chimera/scripts/upstream_telemt_sync.py
───────────────────────────────────────────────────────────────────────────────
Дев-инструмент синка telemt-стека Химеры с ДВУМЯ апстримами:
  • github.com/Liafanx/MTProxyL            (эксперт-каталог, DC-watchdog,
    шейпинг, блок-лист, движок, Zapret2-механика)
  • github.com/Mekotofeuka/MTPROTO_FIX_By_MEKO  (PQ/SNI-чекер, GEOIP-обход,
    Caddy PQ-заглушка, Zapret2 v4-профили, SYN-пресеты)

Telemt-модули — ПЕРЕПИСАННЫЕ порты (bash/python → Python в стиле Химеры),
не форки: git-merge апстримов невозможен в принципе, авто-обновление кода
тоже. Скрипт автоматизирует всё, что автоматизируется, и репортит остальное
(та же доктрина, что у upstream_awg_sync.py):

  CHECK (дефолт). Для каждого апстрима сравнивает маркер в
  chimera/modules/telemt_constants.py с тегами (git ls-remote — без
  GitHub API и рейт-лимитов). Есть новые теги →
    • MTProxyL: секции CHANGELOG.md («## vX.Y.Z — дата»);
    • MEKO: changelog'а нет — subjects коммитов между тегами (clone);
    • классификация изменённых файлов (git diff --name-status между
      тегами, clone во временный каталог): какой модуль Химеры
      затрагивает каждое изменение;
    • единый отчёт «что появилось / куда переносить».

Коды выхода: 0 — оба апстрима синкаются; 1 — есть новые версии
(для cron/CI); 2 — ошибка (сеть/парсинг).

Запуск:  python3 chimera/scripts/upstream_telemt_sync.py [--report PATH]
         [--json] [--repo mtproxyl|meko]   (без --repo — оба)
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from chimera.modules.telemt_constants import (  # noqa: E402
    TELEMT_MTPROXYL_SYNCED_TAG, TELEMT_MEKO_SYNCED_TAG,
)

RAW_BASE = "https://raw.githubusercontent.com/"

# Карта «префикс пути апстрима → (вердикт, цель в Химере)». Порядок важен:
# первым матчится более конкретный префикс.
UPSTREAMS: list = [
    {
        "key": "mtproxyl",
        "name": "Liafanx/MTProxyL",
        "url": "https://github.com/Liafanx/MTProxyL.git",
        "synced": TELEMT_MTPROXYL_SYNCED_TAG,
        "changelog": "CHANGELOG.md",   # секции «## vX.Y.Z — дата»
        "targets": [
            ("lib/expert_catalog.sh", "port",
             "chimera/modules/telemt_expert.py (каталог ~190 параметров)"),
            ("lib/dc.sh", "port",
             "chimera/modules/telemt_dc_watch.py (watchdog-лестница)"),
            ("lib/shaping.sh", "port",
             "chimera/modules/telemt_shaping.py (дерево htb, формулы)"),
            ("lib/ipblock.sh", "port",
             "chimera/modules/telemt_ipblock.py (nft-транзакция)"),
            ("lib/nft.sh", "port",
             "chimera/modules/telemt_zapret2.py + telemt_ipblock.py "
             "(nft-механика)"),
            ("zapret2.md", "port",
             "chimera/modules/telemt_zapret2.py (профили/параметры)"),
            ("engine/", "port",
             "chimera/modules/telemt_engine.py (свой бинарник, лимиты)"),
            ("mtproxyl.sh", "port",
             "менеджер: распределить по telemt_*-модулям (выборочно)"),
            ("install.sh", "port",
             "установочная логика: глянуть выборочно (у Химеры своя установка)"),
            ("version", "info", "номер версии апстрима"),
            ("CHANGELOG", "info", "источник синк-отчёта"),
            ("mtproxyl-panel/", "ignore", "панель — свой аналог (telemt_panel)"),
            ("mtproxyl-tgbot/", "ignore", "TG-бот — вне telemt-фокуса Химеры"),
            ("mtproxyl-static/", "ignore", "статика сборки"),
            ("templates_html/", "ignore", "—"),
            ("tests/", "ignore", "—"),
            ("docs/", "ignore", "—"),
            ("api.md", "info", "REST API — сверить с telemt_runtime.py"),
            ("README", "ignore", "—"),
            ("mtproxyl.png", "ignore", "—"),
            ("LICENSE", "ignore", "—"),
        ],
    },
    {
        "key": "meko",
        "name": "Mekotofeuka/MTPROTO_FIX_By_MEKO",
        "url": "https://github.com/Mekotofeuka/MTPROTO_FIX_By_MEKO.git",
        "synced": TELEMT_MEKO_SYNCED_TAG,
        "changelog": None,   # changelog'а нет — subjects коммитов
        "targets": [
            ("proxy_checker.py", "port",
             "chimera/modules/telemt_pq_check.py (PQ/SNI-чекер)"),
            ("data/rules.sh", "port",
             "chimera/modules/telemt_geoip_bypass.py + telemt_syn_limiter.py"),
            ("proxys/caddy_pq.sh", "port",
             "chimera/modules/telemt_caddy_pq.py (Caddy PQ-заглушка)"),
            ("data/zapret2_fix.sh", "port",
             "chimera/modules/telemt_zapret2.py (профили v1/v2/v3/v4)"),
            ("data/shaping.sh", "port",
             "chimera/modules/telemt_shaping.py (MEKO-вариант шейпинга)"),
            ("data/extra_menu.sh", "port",
             "меню-логика: глянуть выборочно"),
            ("data/backup_panel.sh", "info",
             "бэкапы — у Химеры своя подсистема (backup_manager)"),
            ("data/security.sh", "info",
             "security-скрипты — сверить с ssh_hardening/autoban"),
            ("data/services_menu.sh", "info", "меню служб — выборочно"),
            ("data/dictionary", "ignore", "словари локализации"),
            ("data/manifest.txt", "info", "манифест файлов"),
            ("data/webconfig.txt", "info", "веб-конфиг — справочно"),
            ("proxys/telemt", "info",
             "установщики движков — у Химеры своя установка telemt"),
            ("proxys/mtdd", "ignore", "движок mtdd — вне telemt-фокуса"),
            ("proxys/mtg", "ignore", "движок mtg — вне telemt-фокуса"),
            ("proxys/mtprotozig", "ignore", "движок mtproto.zig — вне фокуса"),
            ("proxys/proxymenu.sh", "info", "меню выбора движка"),
            ("proxys/telemt_panel_amirotin.sh", "info",
             "панель Amirotin — у Химеры telemt_panel.py"),
            ("proxys/telemt_in_docker", "info", "docker-вариант — справочно"),
            ("remote_ctl", "ignore", "SSH-менеджер — покрыт cluster-подсистемой"),
            ("install", "port",
             "установочная логика: глянуть выборочно"),
            ("main.sh", "port", "менеджер: распределить по модулям (выборочно)"),
            ("3x-ui_menu.sh", "ignore", "3x-ui — вне telemt-фокуса"),
            ("docs/", "ignore", "—"),
            ("README", "ignore", "—"),
            ("LICENSE", "ignore", "—"),
        ],
    },
]

VERDICT_LABEL = {
    "auto": "СИНК АВТОМАТИЧЕСКИ",
    "port": "ТРЕБУЕТСЯ ПОРТ-АНАЛИЗ",
    "info": "справочно",
    "ignore": "не переносить",
}


# ── теги ────────────────────────────────────────────────────────────────────

def parse_tag(tag: str):
    """'v1.8.12' → (1, 8, 12); 'v2.2'/'v1.94' → (X, Y, 0); None — не семвер.

    Гибкий формат: у MTProxyL трёхкомпонентные теги (v1.8.9), у MEKO —
    двухкомпонентные (v2.2). Префиксные теги вида 'warpscout-0.14.0' или
    'mtproxyl-panel-v1.4.6' не матчатся — в хронологию не входят.
    """
    m = re.match(r"^v(\d+)(?:\.(\d+))?(?:\.(\d+))?$", tag.strip())
    if not m:
        return None
    return tuple(int(x) if x else 0 for x in m.groups())


def tags_after(tags: list, synced: str) -> list:
    """Семверные теги строго ПОСЛЕ synced, по возрастанию (хронология)."""
    s = parse_tag(synced)
    if s is None:
        return []
    out = [t for t in tags if (p := parse_tag(t)) and p > s]
    return sorted(out, key=parse_tag)


def list_remote_tags(url: str) -> list:
    """git ls-remote --tags: все теги апстрима (без GitHub API)."""
    r = subprocess.run(["git", "ls-remote", "--tags", url],
                       capture_output=True, text=True, timeout=60, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"git ls-remote не удался: {r.stderr[:300]}")
    tags = []
    for line in r.stdout.splitlines():
        # '<sha>\trefs/tags/v2.2' + аннотированные 'refs/tags/v2.2^{}'
        if line.rstrip().endswith("^{}"):
            continue  # deref-строки аннотированных тегов
        m = re.search(r"refs/tags/(.+)$", line.strip())
        if m:
            tags.append(m.group(1))
    return sorted((t for t in set(tags) if parse_tag(t)), key=parse_tag)


# ── changelog ───────────────────────────────────────────────────────────────

def extract_mtproxyl_sections(text: str, versions: list) -> dict:
    """Из CHANGELOG.md MTProxyL — секции '## vX.Y.Z — дата' до следующей '## '."""
    sections: dict = {}
    for m in re.finditer(r"^## (v[\d.]+)[^\n]*\n(.*?)(?=^## |\Z)",
                         text, re.M | re.S):
        ver = m.group(1).strip().rstrip(".")
        if ver in versions:
            sections[ver] = m.group(2).strip()
    return sections


def fetch_url(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Chimera-Sync"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def git_log_subjects(clone_dir: str, from_tag: str, to_tag: str) -> list:
    """Subjects коммитов между тегами (changelog-заменитель для MEKO)."""
    r = subprocess.run(
        ["git", "-C", clone_dir, "log", "--oneline", f"{from_tag}..{to_tag}"],
        capture_output=True, text=True, timeout=60, check=False)
    if r.returncode != 0:
        return []
    return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]


# ── классификация файлов ────────────────────────────────────────────────────

def classify_path(path: str, targets: list):
    for prefix, verdict, target in targets:
        if path == prefix or path.startswith(prefix):
            return verdict, target
    return "port", f"НОВЫЙ файл апстрима, маппинга нет — глянуть вручную: {path}"


def diff_files_between_tags(clone_dir: str, from_tag: str, to_tag: str) -> list:
    r = subprocess.run(
        ["git", "-C", clone_dir, "diff", "--name-status",
         f"{from_tag}..{to_tag}"],
        capture_output=True, text=True, timeout=120, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"git diff {from_tag}..{to_tag}: {r.stderr[:300]}")
    files = []
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            files.append(parts[-1].strip())
    return sorted(set(files))


def shallow_clone(url: str, dest: str) -> str:
    r = subprocess.run(["git", "clone", "--quiet", url, dest],
                       capture_output=True, text=True, timeout=300, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"git clone: {r.stderr[:300]}")
    return dest


# ── отчёт ───────────────────────────────────────────────────────────────────

def check_upstream(up: dict) -> dict:
    """Полный CHECK одного апстрима: теги/changelog/дифф → структура отчёта."""
    synced = up["synced"]
    all_tags = list_remote_tags(up["url"])
    latest = all_tags[-1] if all_tags else synced
    new_tags = tags_after(all_tags, synced)

    rep = {
        "upstream": up["name"],
        "synced": synced,
        "latest": latest,
        "new_tags": new_tags,
        "changelog": {},
        "log": [],
        "files": {},
        "needs_port": False,
        "error": None,
    }
    if not new_tags:
        return rep

    owner_repo = up["name"]
    # changelog: MTProxyL — CHANGELOG.md; MEKO — subjects коммитов (ниже, из клона)
    if up["changelog"]:
        try:
            raw = fetch_url(f"{RAW_BASE}{owner_repo}/{latest}/{up['changelog']}"
                            ).decode("utf-8", "replace")
            rep["changelog"] = extract_mtproxyl_sections(raw, new_tags)
        except Exception as e:
            print(f"[WARN] {owner_repo}: changelog не скачался: {e}")

    try:
        with tempfile.TemporaryDirectory(prefix="telemt-upstream-") as tmp:
            shallow_clone(up["url"], tmp)
            changed = diff_files_between_tags(tmp, synced, latest)
            if not up["changelog"]:
                rep["log"] = git_log_subjects(tmp, synced, latest)
    except Exception as e:
        print(f"[WARN] {owner_repo}: дифф недоступен ({e}) — отчёт по тегам")
        rep["error"] = str(e)[:200]
        changed = []

    for f in changed:
        verdict, target = classify_path(f, up["targets"])
        rep["files"].setdefault(verdict, []).append(
            {"file": f, "target": target})
    rep["needs_port"] = bool(rep["files"].get("port"))
    return rep


def render_upstream(rep: dict) -> list:
    lines = []
    lines.append(f"══ {rep['upstream']} ══")
    lines.append(f"Перенесено до: {rep['synced']} | У апстрима: {rep['latest']}")
    if not rep["new_tags"]:
        lines.append("Новых версий нет — синкается.")
        return lines
    lines.append(f"Новые версии: {', '.join(rep['new_tags'])}")
    lines.append("")
    for tag in rep["new_tags"]:
        section = rep["changelog"].get(tag)
        lines.append(f"── {tag} " + "─" * max(0, 58 - len(tag)))
        if section:
            head = [ln for ln in section.splitlines() if ln.strip()][:6]
            lines.extend(head)
        elif rep["log"]:
            # MEKO: subjects коммитов между маркером и этим тегом
            lines.append("(changelog'а нет — коммиты между тегами: см. блок ниже)")
        else:
            lines.append("(описания нет — глянуть релизы/коммиты вручную)")
        lines.append("")
    if rep["log"]:
        lines.append("Коммиты между тегами (без changelog):")
        for ln in rep["log"][:12]:
            lines.append(f"  {ln}")
        if len(rep["log"]) > 12:
            lines.append(f"  … и ещё {len(rep['log']) - 12}")
        lines.append("")
    if rep["files"]:
        lines.append("Изменённые файлы → цели в Химере:")
        for verdict in ("auto", "port", "info"):
            for item in rep["files"].get(verdict, []):
                lines.append(f"  [{VERDICT_LABEL[verdict]}] {item['file']}")
                lines.append(f"      → {item['target']}")
        if rep["files"].get("ignore"):
            ign = ", ".join(f["file"] for f in rep["files"]["ignore"])
            lines.append(f"  [не переносить] {ign}")
    elif rep["new_tags"]:
        lines.append("(дифф файлов недоступен — офлайн? смотрите описания выше)")
    if rep["needs_port"]:
        lines.append("")
        lines.append(f">>> Есть «порт-анализ»: перенесите нужное и бампните "
                     f"маркер в chimera/modules/telemt_constants.py "
                     f"({'TELEMT_MTPROXYL_SYNCED_TAG' if 'MTProxyL' in rep['upstream'] else 'TELEMT_MEKO_SYNCED_TAG'}).")
    return lines


# ── main ────────────────────────────────────────────────────────────────────

def main() -> int:
    ap = argparse.ArgumentParser(
        description="Синк-трекер Liafanx/MTProxyL + Mekotofeuka/"
                    "MTPROTO_FIX_By_MEKO для telemt-стека Химеры")
    ap.add_argument("--report", metavar="PATH",
                    help="записать отчёт в файл (markdown-совместимый текст)")
    ap.add_argument("--json", action="store_true",
                    help="машиночитаемый JSON вместо текста (stdout)")
    ap.add_argument("--repo", choices=["mtproxyl", "meko"],
                    help="проверить только один апстрим (дефолт — оба)")
    args = ap.parse_args()

    ups = [u for u in UPSTREAMS if not args.repo or u["key"] == args.repo]

    reports = []
    for up in ups:
        try:
            reports.append(check_upstream(up))
        except Exception as e:
            print(f"[ERR] {up['name']}: {e}")
            return 2

    has_new = any(r["new_tags"] for r in reports)
    if args.json:
        print(json.dumps(reports, ensure_ascii=False, indent=1))
    else:
        blocks = ["Синк telemt-стека Химеры ← MTProxyL + MTPROTO_FIX_By_MEKO",
                  ""]
        for rep in reports:
            blocks.extend(render_upstream(rep))
            blocks.append("")
        text = "\n".join(blocks)
        print(text)
        if args.report:
            Path(args.report).write_text(text + "\n", encoding="utf-8")
            print(f"[OK] отчёт: {args.report}")
    if not has_new:
        print("Оба апстрима синкаются.")
        return 0
    # 1 = есть обновления (для cron/CI), это НЕ ошибка скрипта
    return 1


if __name__ == "__main__":
    sys.exit(main())
