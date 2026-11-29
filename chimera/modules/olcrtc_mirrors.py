"""
chimera/modules/olcrtc_mirrors.py
───────────────────────────────────────────────────────────────────────────────
Централизованный реестр зеркал для скачивания olcrtc source tarball.

ИСТОЧНИК (после слияния Wave 7 — см. olcrtc.py v2.0):
  Раньше: openlibrecommunity/olcrtc, branch master — архивный апстрим
  (заморожен, PR #157; старый crypto record format → OLC2 без fallback).
  Теперь: ghostlane-project/olcrtc, branch proofkit — живой форк,
  тот же core, который бандлит lucx-ui (pack-sidecars.sh: v0.15.1,
  commit 42dd44d2). Провайдеры сверх jitsi: telemost, wbstream,
  salutejazz (Сбер), vkcalls (VK), mtslink (МТС), max (VK MAX).

РЕШЕНИЕ (Variant A, без git):
  • HTTP tarball через github_mirrors.build_source_archive_mirror_urls():
    прямой GitHub + codeload + 3 gh-proxy = 5 URL.
  • Build: `go build` (pure Go, не требует .git/).
  • Commit SHA для state file: через отдельный GitHub API call
    к /commits/proofkit (вместо `git rev-parse --short HEAD`).

Особенности olcrtc (форк):
  • Branch: proofkit (живая ветка релизов форка; НЕ main).
  • Build: `go build -trimpath -ldflags "-s -w" -o /usr/local/bin/olcrtc
    ./cmd/olcrtc` (env: CGO_ENABLED=0, GOOS=linux, GOARCH={amd64,arm64},
    GOTOOLCHAIN=auto — go.mod требует Go 1.26.3, авто-скачивание
    тулчейна при локальном go 1.26.0).
  • Панель lucx-ui бандлит ЭТОТ ЖЕ core из ЭТОГО ЖЕ репозитория —
    версия core в /usr/local/bin/olcrtc и в sidecar-бинарнике панели
    (/usr/local/x-ui/bin/olcrtc-linux-<arch>) совместимы по wire-формату
    (OLC2 + OLVC v5).

Пути ручного размещения:
  /root/  ← РЕКОМЕНДУЕТСЯ (WinSCP-friendly)
  /tmp/   ← альтернатива

Точки входа:
    from chimera.modules.olcrtc_mirrors import (
        get_olcrtc_source_mirrors,
        OLCRTC_SOURCE_MIRRORS_COUNT,
        MANUAL_UPLOAD_PATHS_OLCRTC,
        recommended_manual_path,
    )
───────────────────────────────────────────────────────────────────────────────
"""
from __future__ import annotations

from pathlib import Path

from chimera.modules.github_mirrors import build_source_archive_mirror_urls


# ============================================================================
#  ПУБЛИЧНЫЕ КОНСТАНТЫ — репозиторий
# ============================================================================
# Wave 7: апстрим openlibrecommunity/olcrtc архивирован (заморожен),
# core живёт в форке ghostlane-project/olcrtc, ветка proofkit.
# Тот же источник, из которого собирает olcRTC sidecar панель lucx-ui
# (см. её bin/pack-sidecars.sh: ghostlane-project/olcrtc v0.15.1, 42dd44d2).
_OLCRTC_OWNER = "ghostlane-project"
_OLCRTC_REPO  = "olcrtc"
_OLCRTC_BRANCH = "proofkit"   # живая ветка форка (релизы v0.15.x)

# GitHub API endpoint для получения SHA последнего коммита.
# Используется вместо `git rev-parse --short HEAD` (т.к. .git/ отсутствует
# при Variant A — HTTP tarball).
_OLCRTC_COMMITS_API = (
    f"https://api.github.com/repos/{_OLCRTC_OWNER}/{_OLCRTC_REPO}/commits/{_OLCRTC_BRANCH}"
)


# ============================================================================
#  СБОРЩИК URL
# ============================================================================
def get_olcrtc_source_mirrors() -> list[str]:
    """Упорядоченный список URL для скачивания olcrtc source tarball.

    Использует build_source_archive_mirror_urls (прямой GitHub + codeload +
    3 gh-proxy = 5 URL). Branch: proofkit (форк ghostlane-project).

    Build: `go build` (pure Go, не требует .git/).
    """
    return build_source_archive_mirror_urls(
        owner=_OLCRTC_OWNER,
        repo=_OLCRTC_REPO,
        branch=_OLCRTC_BRANCH,
    )


def get_olcrtc_commits_api_url() -> str:
    """Возвращает URL GitHub API для получения SHA последнего коммита.

    Используется вместо `git rev-parse --short HEAD` при Variant A.
    """
    return _OLCRTC_COMMITS_API


# Количество зеркал — 1 прямой + 1 codeload + 3 прокси = 5.
OLCRTC_SOURCE_MIRRORS_COUNT: int = len(get_olcrtc_source_mirrors())


# ============================================================================
#  ПУТИ РУЧНОГО РАЗМЕЩЕНИЯ
# ============================================================================
# /root/ — РЕКОМЕНДУЕТСЯ (зелёным в TUI), WinSCP-friendly.
# /tmp/ — альтернатива.
MANUAL_UPLOAD_PATHS_OLCRTC: list[Path] = [
    Path("/root"),
    Path("/tmp"),
]


def recommended_manual_path() -> Path:
    """Возвращает рекомендуемый путь для ручного размещения."""
    return MANUAL_UPLOAD_PATHS_OLCRTC[0]
