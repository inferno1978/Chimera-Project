#!/usr/bin/env python3
"""
tests/test_updater_heal.py
──────────────────────────────────────────────────────────────────────────────
Интеграционные тесты автолечения автоапдейтера Chimera
(chimera/modules/updater_heal.py) — на РЕАЛЬНОМ git.

Канон test_cron_subprocess_integration: юнит-тесты с моками updater._git
проверяли логику, но не сам git. Здесь каждое «нестандартное» состояние
репозитория (дивергенция/грязное дерево/detached/зависший merge/устаревший
lock/битый .git) воспроизводится НАСТОЯЩИМИ git-командами в tmp, и
пайплайн heal_and_update() обязан его вылечить. Origin — локальный bare
(file://), сети нет.

Покрывает:
  1. Конфиг: дефолты/merge/валидация мусора/сброс (кастомизация).
  2. Санитизация L1: устаревший lock (гварды возраста/живого процесса),
     зависшие merge/rebase/cherry-pick — прерываются.
  3. Диагностика: diagnose/doctor_lines находят грязное дерево/detached/
     дивергенцию, doctor ничего не мутирует.
  4. Дивергенция (кейс 07.12.2026 «divergent branches»):
     backup-reset — локальные коммиты живы в ветке-бэкапе, HEAD==origin;
     rebase/merge-стратегии; skip — честный отказ.
  5. Грязное дерево: stash — правки переживают обновление и возвращаются;
     карантин-стратегия.
  6. Untracked-блокер: файл, который перезапишет входящий коммит, —
     уносится в карантин, pull проходит.
  7. Detached HEAD: ветка-бэкап + checkout -B на origin.
  8. Reclone: битый .git (мусор в HEAD) → пересбор, untracked-файлы живы;
     зеркальные ремоуты (github/gitlab) переживают пересбор — свежий clone
     знает только origin, а синк зеркал без ремоутов умирает молча
     (кейс 28.11.2026: 142 прогона FAIL); pushurl ≠ url (парсер).
  9. Пайплайн e2e: чистое ff-обновление; «кухонная раковина»
     (дивергенция+грязь+блокер разом); up-to-date; healed-only;
     mode=off — прежний отказ; mode=ask unattended — не деструктивим.
 10. Интеграция updater.py: manage_cron (2 задания + расписание),
     cron_tick → heal_and_update (делегирование), check_tick, подсказка
     «требует внимания» при heal_status=failed, слияние кэша
     (update_info НЕ затирает heal-конфиг).
 11. События: bounded-50, рендер отчёта/журнала не падает.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from chimera.modules import updater, updater_heal as uh

# git с fallback-ident (канон updater_heal._run) — коммиты в тестах
_GIT_ENV = os.environ.copy()
_GIT_ENV.setdefault("GIT_AUTHOR_NAME", "chimera-tests")
_GIT_ENV.setdefault("GIT_AUTHOR_EMAIL", "tests@chimera.local")
_GIT_ENV.setdefault("GIT_COMMITTER_NAME", "chimera-tests")
_GIT_ENV.setdefault("GIT_COMMITTER_EMAIL", "tests@chimera.local")
_GIT_ENV["GIT_TERMINAL_PROMPT"] = "0"


def _g(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    """git в каталоге repo (с ident-env); по умолчанию check=True."""
    return subprocess.run(["git", "-C", str(repo), *args], check=check,
                          capture_output=True, text=True, env=_GIT_ENV,
                          timeout=60)


class HealTempBase(unittest.TestCase):
    """База: tmp + патч констант updater/updater_heal (кэш/лог/карантин/
    rescue/cron — как UpdaterTempBase в test_updater.py; heal читает
    updater.CACHE_FILE лениво — достаточно патча updater-констант)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="heal-test-")
        self.base = Path(self._tmp.name)
        self.cache_file = self.base / "update_check.json"
        self.log_file = self.base / "chimera-update.log"
        self.qdir = self.base / "quarantine"
        self.rdir = self.base / "rescue"
        self.cron_file = self.base / "cron.d" / "chimera-auto-update"
        self.cron_file.parent.mkdir(parents=True)
        self._saved = (updater.CACHE_FILE, updater.CRON_FILE,
                       updater.LOG_FILE, uh.QUARANTINE_DIR, uh.RESCUE_DIR)
        updater.CACHE_FILE = self.cache_file
        updater.CRON_FILE = self.cron_file
        updater.LOG_FILE = self.log_file
        uh.QUARANTINE_DIR = self.qdir
        uh.RESCUE_DIR = self.rdir
        self._saved_core = (updater._session_head,
                            updater._disk_head, updater._disk_head_known)
        updater._write_cache({})

    def tearDown(self):
        updater.CACHE_FILE, updater.CRON_FILE, updater.LOG_FILE, \
            uh.QUARANTINE_DIR, uh.RESCUE_DIR = self._saved
        updater._session_head, updater._disk_head, \
            updater._disk_head_known = self._saved_core
        self._tmp.cleanup()

    # ── фикстуры репозиториев (реальный git, file:// origin) ───────────────
    def mk_pair(self) -> tuple:
        """(origin bare, work-клон, victim-клон): work пушит новые коммиты,
        victim — «установка», которую лечим."""
        origin = self.base / "origin.git"
        origin.mkdir()
        _g(origin, "init", "--bare", "-b", "main", check=False)
        seed = self.base / "seed"
        seed.mkdir()
        _g(seed, "init", "-b", "main")
        (seed / "README.md").write_text("v1\n", encoding="utf-8")
        _g(seed, "add", "-A")
        _g(seed, "commit", "-q", "-m", "c1")
        _g(seed, "remote", "add", "origin", str(origin))
        _g(seed, "push", "-q", "origin", "main")
        work = self.base / "work"
        _g(self.base, "clone", "-q", str(origin), str(work))
        victim = self.base / "victim"
        _g(self.base, "clone", "-q", str(origin), str(victim))
        return origin, work, victim

    def origin_commit(self, work: Path, fname: str, content: str, msg: str) -> str:
        (work / fname).write_text(content, encoding="utf-8")
        _g(work, "add", "-A")
        _g(work, "commit", "-q", "-m", msg)
        _g(work, "push", "-q", "origin", "main")
        return _g(work, "rev-parse", "HEAD").stdout.strip()

    def local_commit(self, victim: Path, fname: str, content: str, msg: str) -> str:
        """Коммит ТОЛЬКО fname (без add -A: сторонние untracked-файлы
        остаются untracked — иначе тесты карантина бессмысленны)."""
        (victim / fname).write_text(content, encoding="utf-8")
        _g(victim, "add", fname)
        _g(victim, "commit", "-q", "-m", msg)
        return _g(victim, "rev-parse", "HEAD").stdout.strip()

    def head(self, repo: Path) -> str:
        return _g(repo, "rev-parse", "HEAD").stdout.strip()

    def cfg(self, **patch_) -> dict:
        """Конфиг с дефолтами + патч (пишется в кэш, читается пайплайном)."""
        cfg = uh.get_config()
        cfg.update(patch_)
        updater._write_cache({**updater._read_cache(), "heal": cfg})
        return cfg


# ── 1. Конфиг ────────────────────────────────────────────────────────────────
class TestHealConfig(HealTempBase):

    def test_defaults_full_mode(self):
        cfg = uh.get_config()
        self.assertEqual(cfg["mode"], "full")
        self.assertEqual(cfg["divergence"], "backup-reset")
        self.assertEqual(cfg["dirty"], "stash")
        self.assertEqual(cfg["untracked_conflict"], "quarantine")
        self.assertEqual(cfg["conflict"], "reset")
        self.assertEqual(cfg["detached"], "rebranch")
        self.assertEqual(cfg["reclone"], "auto")

    def test_set_and_read_back(self):
        uh.set_config({"divergence": "rebase", "backups_keep": 5})
        cfg = uh.get_config()
        self.assertEqual(cfg["divergence"], "rebase")
        self.assertEqual(cfg["backups_keep"], 5)

    def test_invalid_values_fall_back(self):
        uh.set_config({"mode": "MUSOR", "divergence": 42, "backups_keep": "x"})
        cfg = uh.get_config()
        self.assertEqual(cfg["mode"], "full")
        self.assertEqual(cfg["divergence"], "backup-reset")
        self.assertEqual(cfg["backups_keep"], 30)

    def test_reset_config(self):
        uh.set_config({"mode": "ask"})
        uh.reset_config()
        self.assertEqual(uh.get_config()["mode"], "full")

    def test_unknown_keys_ignored(self):
        uh.set_config({"from_the_future": "42"})
        self.assertNotIn("from_the_future", uh.get_config())


# ── 2. Санитизация L1 ────────────────────────────────────────────────────────
class TestSanitize(HealTempBase):

    def test_stale_lock_removed(self):
        _, _, victim = self.mk_pair()
        lock = victim / ".git" / "index.lock"
        lock.write_text("")
        os.utime(lock, (time.time() - 3600, time.time() - 3600))
        cfg = self.cfg()
        acts = []
        uh._sanitize_locks(victim, cfg, lambda *a: acts.append(a))
        self.assertFalse(lock.exists())
        self.assertTrue(any(a[1] == "stale-lock" and a[0] == "ok" for a in acts))

    def test_fresh_lock_kept(self):
        _, _, victim = self.mk_pair()
        lock = victim / ".git" / "index.lock"
        lock.write_text("")
        cfg = self.cfg()
        acts = []
        uh._sanitize_locks(victim, cfg, lambda *a: acts.append(a))
        self.assertTrue(lock.exists())
        self.assertTrue(any(a[0] == "skip" for a in acts))

    def test_lock_kept_when_git_running(self):
        _, _, victim = self.mk_pair()
        lock = victim / ".git" / "index.lock"
        lock.write_text("")
        os.utime(lock, (time.time() - 3600, time.time() - 3600))
        cfg = self.cfg()
        with patch.object(uh, "_git_running", return_value=True):
            uh._sanitize_locks(victim, cfg, lambda *a: None)
        self.assertTrue(lock.exists())

    def test_merge_in_progress_aborted(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "README.md", "v2 master\n", "c2")
        (victim / "README.md").write_text("ЛОКАЛЬНОЕ\n", encoding="utf-8")
        _g(victim, "add", "-A")
        _g(victim, "commit", "-q", "-m", "local")
        _g(victim, "fetch", "-q", "origin")
        _g(victim, "merge", "origin/main", check=False)   # конфликт → MERGE_HEAD
        self.assertTrue((victim / ".git" / "MERGE_HEAD").exists())
        cfg = self.cfg()
        acts = []
        uh._abort_in_progress(victim, cfg, lambda *a: acts.append(a))
        self.assertFalse((victim / ".git" / "MERGE_HEAD").exists())
        self.assertTrue(any(a[1] == "in-progress" and a[0] == "ok" for a in acts))
        # репо снова консистентно: rev-parse жив
        self.assertEqual(uh.current_branch(victim), "main")

    def test_rebase_in_progress_aborted(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "README.md", "v2 master\n", "c2")
        (victim / "README.md").write_text("ЛОКАЛЬНОЕ\n", encoding="utf-8")
        _g(victim, "add", "-A")
        _g(victim, "commit", "-q", "-m", "local")
        _g(victim, "pull", "--rebase", check=False)       # конфликт → rebase
        gd = victim / ".git"
        self.assertTrue((gd / "rebase-merge").is_dir()
                        or (gd / "rebase-apply").is_dir())
        cfg = self.cfg()
        uh._abort_in_progress(victim, cfg, lambda *a: None)
        self.assertFalse((gd / "rebase-merge").is_dir()
                         and (gd / "rebase-merge").is_dir())
        self.assertEqual(uh.current_branch(victim), "main")

    def test_cherry_pick_in_progress_aborted(self):
        origin, work, victim = self.mk_pair()
        # коммит в origin, который сделает cherry-pick конфликтным
        self.origin_commit(work, "A.txt", "origin A\n", "c2")
        (victim / "A.txt").write_text("ЛОКАЛЬНОЕ A\n", encoding="utf-8")
        _g(victim, "add", "-A")
        _g(victim, "commit", "-q", "-m", "local")
        sha = _g(work, "rev-parse", "HEAD").stdout.strip()
        _g(victim, "fetch", "-q", "origin")
        _g(victim, "cherry-pick", sha, check=False)       # конфликт
        self.assertTrue((victim / ".git" / "CHERRY_PICK_HEAD").exists())
        cfg = self.cfg()
        uh._abort_in_progress(victim, cfg, lambda *a: None)
        self.assertFalse((victim / ".git" / "CHERRY_PICK_HEAD").exists())

    def test_sanitize_in_progress_disabled(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "README.md", "v2 master\n", "c2")
        (victim / "README.md").write_text("ЛОКАЛЬНОЕ\n", encoding="utf-8")
        _g(victim, "add", "-A")
        _g(victim, "commit", "-q", "-m", "local")
        _g(victim, "fetch", "-q", "origin")
        _g(victim, "merge", "origin/main", check=False)
        cfg = self.cfg(in_progress="skip")
        uh._abort_in_progress(victim, cfg, lambda *a: None)
        self.assertTrue((victim / ".git" / "MERGE_HEAD").exists())


# ── 3. Диагностика ───────────────────────────────────────────────────────────
class TestDiagnose(HealTempBase):

    def test_healthy_repo_no_problems(self):
        _, _, victim = self.mk_pair()
        _g(victim, "fetch", "-q", "origin")
        d = uh.diagnose(victim)
        self.assertEqual(d["problems"], [])

    def test_dirty_detected(self):
        _, _, victim = self.mk_pair()
        (victim / "README.md").write_text("правка\n", encoding="utf-8")
        codes = [p["code"] for p in uh.diagnose(victim)["problems"]]
        self.assertIn("dirty", codes)

    def test_detached_detected(self):
        _, _, victim = self.mk_pair()
        _g(victim, "checkout", "-q", "--detach", "HEAD")
        d = uh.diagnose(victim)
        codes = [p["code"] for p in d["problems"]]
        self.assertIn("detached", codes)
        self.assertIsNone(d["branch"])

    def test_divergent_detected(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "B.txt", "origin\n", "c2")
        self.local_commit(victim, "C.txt", "local\n", "local")
        _g(victim, "fetch", "-q", "origin")
        d = uh.diagnose(victim)
        codes = [p["code"] for p in d["problems"]]
        self.assertIn("divergent", codes)
        self.assertEqual(d["behind"], 1)
        self.assertEqual(d["ahead"], 1)

    def test_not_git(self):
        plain = self.base / "plain"
        plain.mkdir()
        d = uh.diagnose(plain)
        self.assertEqual(d["problems"][0]["code"], "not-git")

    def test_doctor_is_read_only(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "B.txt", "origin\n", "c2")
        self.local_commit(victim, "C.txt", "local\n", "local")
        (victim / "README.md").write_text("грязь\n", encoding="utf-8")
        _g(victim, "fetch", "-q", "origin")
        before = self.head(victim)
        lines = uh.doctor_lines(victim)
        self.assertTrue(lines)
        self.assertEqual(self.head(victim), before)       # ничего не мутировало
        text = "\n".join(lines)
        self.assertIn("дивергенция", text.lower())

    def test_git_missing_reported(self):
        with patch.object(uh, "_run", return_value=subprocess.CompletedProcess(
                ["git"], returncode=127, stdout="", stderr="not found")):
            d = uh.diagnose(self.base / "victim")
        self.assertEqual(d["problems"][0]["code"], "git-missing")


# ── 4. Дивергенция (кейс пользователя «divergent branches») ─────────────────
class TestDivergence(HealTempBase):

    def test_backup_reset_default(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "B.txt", "origin-new\n", "c2-remote")
        local_sha = self.local_commit(victim, "C.txt", "local\n", "c3-local")
        _g(victim, "fetch", "-q", "origin")
        cfg = self.cfg()                                  # backup-reset
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        remote = _g(victim, "rev-parse", "origin/main").stdout.strip()
        self.assertEqual(self.head(victim), remote)
        # локальные коммиты живы в ветке-бэкапе
        backups = _g(victim, "for-each-ref",
                     "--format=%(refname:short)", "refs/heads/chimera-auto/*"
                     ).stdout.split()
        self.assertTrue(backups, "ветка-бэкап не создана")
        self.assertEqual(_g(victim, "rev-parse", backups[0]).stdout.strip(),
                         local_sha)
        self.assertEqual(R["backup_branch"] or backups[0], backups[0])

    def test_divergence_skip_strategy(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "B.txt", "origin-new\n", "c2-remote")
        before = self.local_commit(victim, "C.txt", "local\n", "c3-local")
        _g(victim, "fetch", "-q", "origin")
        self.cfg(divergence="skip")
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "skipped")
        self.assertEqual(self.head(victim), before)       # ничего не тронули

    def test_rebase_strategy(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "B.txt", "origin-new\n", "c2-remote")
        self.local_commit(victim, "C.txt", "local\n", "c3-local")
        _g(victim, "fetch", "-q", "origin")
        self.cfg(divergence="rebase")
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        # оба коммита в истории: origin c2 и локальный c3
        log = _g(victim, "log", "--format=%s").stdout
        self.assertIn("c2-remote", log)
        self.assertIn("c3-local", log)
        self.assertEqual(_g(victim, "rev-list", "--count",
                            "origin/main..HEAD").stdout.strip(), "1")

    def test_merge_strategy(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "B.txt", "origin-new\n", "c2-remote")
        self.local_commit(victim, "C.txt", "local\n", "c3-local")
        _g(victim, "fetch", "-q", "origin")
        self.cfg(divergence="merge")
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        log = _g(victim, "log", "--format=%s").stdout
        self.assertIn("c2-remote", log)
        self.assertIn("c3-local", log)
        self.assertEqual(_g(victim, "rev-list", "--count",
                            "origin/main..HEAD").stdout.strip(), "2")

    def test_merge_conflict_policy_reset(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "README.md", "origin v2\n", "c2-remote")
        self.local_commit(victim, "README.md", "local v2\n", "c3-local")
        _g(victim, "fetch", "-q", "origin")
        self.cfg(divergence="merge", conflict="reset")
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        remote = _g(victim, "rev-parse", "origin/main").stdout.strip()
        self.assertEqual(self.head(victim), remote)
        # локальная версия — в бэкап-ветке, не потеряна
        backups = _g(victim, "for-each-ref", "--format=%(refname:short)",
                     "refs/heads/chimera-auto/*").stdout.split()
        self.assertTrue(backups)
        self.assertIn("local v2", _g(victim, "show",
                                     f"{backups[0]}:README.md").stdout)

    def test_mode_off_divergence_fails_pull(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "B.txt", "origin-new\n", "c2-remote")
        self.local_commit(victim, "C.txt", "local\n", "c3-local")
        _g(victim, "fetch", "-q", "origin")
        self.cfg(mode="off")
        R = uh.heal_and_update(victim)
        # прежнее поведение: ff-only невозможен → fail
        self.assertEqual(R["result"], "failed")
        self.assertEqual(R["error"], "pull-failed")

    def test_mode_ask_unattended_not_destructive(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "B.txt", "origin-new\n", "c2-remote")
        before = self.local_commit(victim, "C.txt", "local\n", "c3-local")
        _g(victim, "fetch", "-q", "origin")
        self.cfg(mode="ask")
        R = uh.heal_and_update(victim, unattended=True)
        self.assertEqual(R["result"], "skipped")
        self.assertEqual(self.head(victim), before)


# ── 5. Грязное дерево ────────────────────────────────────────────────────────
class TestDirtyStrategies(HealTempBase):

    def test_stash_returns_changes_on_new_tree(self):
        origin, work, victim = self.mk_pair()
        (victim / "README.md").write_text("НЕКОММИЧЕННАЯ правка\n",
                                          encoding="utf-8")
        self.origin_commit(work, "B.txt", "origin-new\n", "c2-remote")
        self.cfg()                                        # dirty=stash
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        self.assertIn("НЕКОММИЧЕННАЯ правка",
                      (victim / "README.md").read_text(encoding="utf-8"))
        # обновление тоже применилось
        self.assertTrue((victim / "B.txt").exists())
        # stash пуст (pop прошёл)
        self.assertEqual(_g(victim, "stash", "list").stdout.strip(), "")

    def test_dirty_quarantine_strategy(self):
        origin, work, victim = self.mk_pair()
        (victim / "README.md").write_text("ПРАВКА\n", encoding="utf-8")
        self.origin_commit(work, "B.txt", "origin-new\n", "c2-remote")
        self.cfg(dirty="quarantine")
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        self.assertEqual((victim / "README.md").read_text(encoding="utf-8"),
                         "v1\n")
        # правка жива в карантине
        found = list(self.qdir.rglob("README.md"))
        self.assertTrue(found, "правка не в карантине")
        self.assertIn("ПРАВКА", found[0].read_text(encoding="utf-8"))

    def test_dirty_skip_blocks(self):
        origin, work, victim = self.mk_pair()
        (victim / "README.md").write_text("ПРАВКА\n", encoding="utf-8")
        # входящий коммит трогает ТОТ ЖЕ файл → ff-pull откажется на грязи
        # (разные файлы git протаскивает молча — skip честно позволяет это)
        self.origin_commit(work, "README.md", "origin v2\n", "c2-remote")
        self.cfg(dirty="skip")
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "failed")
        self.assertEqual(R["error"], "pull-failed")
        self.assertIn("ПРАВКА",
                      (victim / "README.md").read_text(encoding="utf-8"))

    def test_stash_pop_conflict_keeps_stash_and_clean_tree(self):
        origin, work, victim = self.mk_pair()
        (victim / "README.md").write_text("ЛОКАЛЬНАЯ правка\n",
                                          encoding="utf-8")
        # входящий коммит меняет ТОТ ЖЕ файл → pop даст конфликт
        self.origin_commit(work, "README.md", "origin v2\n", "c2-remote")
        self.cfg()
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        # stash жив (правка не потеряна)
        self.assertNotEqual(_g(victim, "stash", "list").stdout.strip(), "")
        # дерево — чистое (код новый, без конфликтных маркеров)
        status = _g(victim, "status", "--porcelain").stdout
        self.assertNotIn("UU", status)
        text = (victim / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("<<<<<<<", text)


# ── 6. Untracked-блокер ──────────────────────────────────────────────────────
class TestUntrackedQuarantine(HealTempBase):

    def test_incoming_file_overwrites_untracked(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "NEW.txt", "origin-content\n", "c2-remote")
        # untracked-файл с тем же именем у victim — pull без карантина упал бы
        (victim / "NEW.txt").write_text("МОЙ ЛОКАЛЬНЫЙ ФАЙЛ\n",
                                        encoding="utf-8")
        self.cfg()
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        self.assertEqual((victim / "NEW.txt").read_text(encoding="utf-8"),
                         "origin-content\n")
        found = list(self.qdir.rglob("NEW.txt"))
        self.assertTrue(found, "untracked-блокер не в карантине")
        self.assertIn("МОЙ ЛОКАЛЬНЫЙ ФАЙЛ",
                      found[0].read_text(encoding="utf-8"))

    def test_untracked_unrelated_not_touched(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "NEW.txt", "origin-content\n", "c2-remote")
        (victim / "unrelated.txt").write_text("не блокер\n", encoding="utf-8")
        self.cfg()
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        self.assertEqual((victim / "unrelated.txt").read_text(encoding="utf-8"),
                         "не блокер\n")
        self.assertFalse(list(self.qdir.rglob("unrelated.txt")))


# ── 7. Detached HEAD ─────────────────────────────────────────────────────────
class TestDetached(HealTempBase):

    def test_detached_healed_and_updated(self):
        origin, work, victim = self.mk_pair()
        detached_sha = self.head(victim)
        self.origin_commit(work, "B.txt", "origin-new\n", "c2-remote")
        _g(victim, "checkout", "-q", "--detach", detached_sha)
        self.assertIsNone(uh.current_branch(victim))
        self.cfg()
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        self.assertEqual(uh.current_branch(victim), "main")
        remote = _g(victim, "rev-parse", "origin/main").stdout.strip()
        self.assertEqual(self.head(victim), remote)
        # бывший detached-коммит жив в бэкап-ветке
        backups = _g(victim, "for-each-ref", "--format=%(refname:short)",
                     "refs/heads/chimera-auto/*").stdout.split()
        self.assertTrue(backups)

    def test_detached_skip(self):
        origin, work, victim = self.mk_pair()
        _g(victim, "checkout", "-q", "--detach", "HEAD")
        self.cfg(detached="skip")
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "failed")
        self.assertEqual(R["error"], "detached")
        self.assertIsNone(uh.current_branch(victim))


# ── 8. Reclone (битый .git) ──────────────────────────────────────────────────
class TestReclone(HealTempBase):

    def test_broken_head_recloned_untracked_survives(self):
        origin, work, victim = self.mk_pair()
        self.origin_commit(work, "B.txt", "origin v2\n", "c2-remote")
        (victim / "state.json").write_text('{"данные": "не в git"}',
                                           encoding="utf-8")   # untracked
        # ломаем HEAD (мусор) — rev-parse падает
        (victim / ".git" / "HEAD").write_text("garbage-no-ref\n",
                                              encoding="utf-8")
        self.assertIsNone(uh._head(victim))
        self.cfg()                                        # reclone=auto
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        self.assertEqual(uh.current_branch(victim), "main")
        remote = _g(victim, "rev-parse", "origin/main").stdout.strip()
        self.assertEqual(self.head(victim), remote)
        # untracked пережил пересбор
        self.assertEqual((victim / "state.json").read_text(encoding="utf-8"),
                         '{"данные": "не в git"}')
        # rescue: tar-бэкап и старый .git на месте
        self.assertTrue(list(self.rdir.glob("chimera-repo-*.tar.gz")))
        self.assertTrue(list(self.rdir.glob("git-broken-*")))

    def test_reclone_off_reports_failure(self):
        origin, work, victim = self.mk_pair()
        (victim / ".git" / "HEAD").write_text("garbage\n", encoding="utf-8")
        self.cfg(reclone="off")
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "failed")
        self.assertIn(R["error"], ("broken-head", "repo-corrupt"))

    def test_reclone_preserves_mirror_remotes(self):
        # зеркальные ремоуты (github/gitlab, docs/MIRROR_SYNC.md) обязаны
        # пережить пересбор .git: свежий clone знает только origin, а синк
        # зеркал без ремоутов молча умирает (кейс 28.11.2026: 142 FAIL)
        origin, _, victim = self.mk_pair()
        _g(victim, "remote", "add", "github",
           "https://github.com/inferno1978/Chimera-Project.git")
        _g(victim, "remote", "add", "gitlab",
           "https://gitlab.com/netwalker071778/chimera-project.git")
        (victim / ".git" / "HEAD").write_text("garbage\n", encoding="utf-8")
        self.cfg()
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        for name, url in (
            ("github", "https://github.com/inferno1978/Chimera-Project.git"),
            ("gitlab", "https://gitlab.com/netwalker071778/chimera-project.git"),
        ):
            got = _g(victim, "config", "--get",
                     f"remote.{name}.url").stdout.strip()
            self.assertEqual(got, url, f"remote {name} не пережил reclone")
        self.assertTrue(any("github" in str(a) for a in R["actions"]),
                        f"в отчёте нет упоминания переноса ремоутов: {R['actions']}")

    def test_reclone_prunes_old_rescue(self):
        origin, _, victim = self.mk_pair()
        self.rdir.mkdir(parents=True, exist_ok=True)
        # 3 старых артефакта + удержание 1 → после пересбора живёт только новый
        old = time.time() - 10 * 86400
        for i in range(3):
            p = self.rdir / f"chimera-repo-old{i}.tar.gz"
            p.write_text("x")
            os.utime(p, (old, old))
        self.cfg(rescue_keep=1)
        (victim / ".git" / "HEAD").write_text("garbage\n", encoding="utf-8")
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        remains = list(self.rdir.iterdir())
        self.assertLessEqual(len(remains), 2)   # tar + git-broken нового пересбора


# ── 8.1. Парсер зеркальных ремоутов (юнит) ──────────────────────────────────
class TestExtraRemoteUrls(unittest.TestCase):
    """_extra_remote_urls: не-origin ремоуты из .git/config прямым разбором
    (git-команды по битому .git падают); pushurl ≠ url (линейный анкер);
    отсутствующий файл → пусто."""

    def test_parses_sections_pushurl_ignored(self):
        body = (
            '[core]\n\tbare = false\n'
            '[remote "origin"]\n\turl = https://forgejo.example/chimera.git\n'
            '\t\tfetch = +refs/heads/*:refs/remotes/origin/*\n'
            '[remote "github"]\n\tpushurl = https://ghproxy.example/x/y\n'
            '\turl = https://github.com/inferno1978/Chimera-Project.git\n'
            '[remote "gitlab"]\n\turl = https://gitlab.com/n/chimera.git\n'
        )
        with tempfile.TemporaryDirectory(prefix="heal-urls-") as td:
            p = Path(td) / "config"
            p.write_text(body, encoding="utf-8")
            got = uh._extra_remote_urls(p)
        self.assertEqual(got, {
            "github": "https://github.com/inferno1978/Chimera-Project.git",
            "gitlab": "https://gitlab.com/n/chimera.git",
        })

    def test_missing_file_returns_empty(self):
        with tempfile.TemporaryDirectory(prefix="heal-urls-") as td:
            got = uh._extra_remote_urls(Path(td) / "nope")
        self.assertEqual(got, {})


# ── 9. Пайплайн e2e ──────────────────────────────────────────────────────────
class TestPipeline(HealTempBase):

    def test_clean_ff_update(self):
        origin, work, victim = self.mk_pair()
        new_sha = self.origin_commit(work, "B.txt", "origin-new\n", "c2")
        self.cfg()
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated", R["actions"])
        self.assertEqual(R["old_head"] != R["new_head"], True)
        self.assertEqual(self.head(victim), new_sha)
        # pending_restart в кэше — подсказка «перезапустите TUI»
        cache = updater._read_cache()
        self.assertTrue(cache.get("pending_restart"))
        self.assertEqual(cache.get("local"), new_sha)

    def test_kitchen_sink_divergence_dirty_blocker(self):
        origin, work, victim = self.mk_pair()
        # входящий коммит: меняет README (конфликт с локальной правкой) и
        # создаёт NEW.txt (конфликт с untracked)
        self.origin_commit(work, "README.md", "origin v2\n", "c2-remote")
        self.origin_commit(work, "NEW.txt", "origin new\n", "c3-remote")
        (victim / "NEW.txt").write_text("МОЙ ФАЙЛ\n", encoding="utf-8")
        (victim / "README.md").write_text("ЛОКАЛЬНАЯ правка\n",
                                          encoding="utf-8")
        local_sha = self.local_commit(victim, "LOCAL.txt", "local\n",
                                      "c4-local")
        self.cfg()                                        # полностью дефолт
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "updated",
                         [(a["level"], a["code"], a["text"])
                          for a in R["actions"]])
        remote = _g(victim, "rev-parse", "origin/main").stdout.strip()
        self.assertEqual(self.head(victim), remote)
        # ЛОКАЛЬНАЯ правка вернулась поверх нового кода (stash → pop ok:
        # README менялся и локально и в origin — конфликт pop: проверим что
        # локальный коммит жив в бэкапе, а дерево консистентно)
        backups = _g(victim, "for-each-ref", "--format=%(refname:short)",
                     "refs/heads/chimera-auto/*").stdout.split()
        self.assertTrue(backups)
        self.assertEqual(_g(victim, "rev-parse", backups[0]).stdout.strip(),
                         local_sha)
        # блокер в карантине, NEW.txt = версия origin
        self.assertEqual((victim / "NEW.txt").read_text(encoding="utf-8"),
                         "origin new\n")
        self.assertTrue(list(self.qdir.rglob("NEW.txt")))
        # дерево без конфликтных маркеров
        for f in victim.rglob("*.txt"):
            self.assertNotIn("<<<<<<<", f.read_text(encoding="utf-8"))

    def test_up_to_date(self):
        origin, _, victim = self.mk_pair()
        self.cfg()
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "up-to-date")
        self.assertFalse(R["updated"])

    def test_ahead_only_no_destructive(self):
        origin, _, victim = self.mk_pair()
        before = self.local_commit(victim, "LOCAL.txt", "local\n", "c2")
        self.cfg()
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "up-to-date")
        self.assertEqual(self.head(victim), before)       # коммит НЕ тронут

    def test_heal_only_no_update(self):
        origin, work, victim = self.mk_pair()
        (victim / "README.md").write_text("ПРАВКА\n", encoding="utf-8")
        self.origin_commit(work, "B.txt", "origin-new\n", "c2")
        self.cfg()
        R = uh.heal_and_update(victim, apply=False)
        self.assertEqual(R["result"], "healed-only", R["actions"])
        # правка вернута, обновление НЕ применено
        self.assertIn("ПРАВКА",
                      (victim / "README.md").read_text(encoding="utf-8"))
        self.assertFalse((victim / "B.txt").exists())

    def test_disk_full_skips(self):
        origin, _, victim = self.mk_pair()
        self.cfg(min_free_mb=1 << 30)                     # нереально много
        R = uh.heal_and_update(victim)
        self.assertEqual(R["result"], "failed")
        self.assertEqual(R["error"], "disk-full")

    def test_not_git_installation(self):
        plain = self.base / "plain"
        plain.mkdir()
        self.cfg()
        R = uh.heal_and_update(plain)
        self.assertEqual(R["result"], "skipped")
        self.assertEqual(R["error"], "not-git")

    def test_dead_upstream_fallback_and_retrack(self):
        origin, work, victim = self.mk_pair()
        # ломаем upstream-конфиг: ветка «feature-x», которой нет на origin
        _g(victim, "checkout", "-q", "-b", "feature-x")
        self.origin_commit(work, "B.txt", "origin-new\n", "c2-remote")
        self.cfg()
        R = uh.heal_and_update(victim)
        # фолбэк на дефолтную ветку origin + retrack
        self.assertIn(R["result"], ("updated", "skipped"),
                      [(a["level"], a["code"], a["text"])
                       for a in R["actions"]])
        self.assertEqual(uh.upstream_branch(victim, "feature-x"), "main")
        # local branch получила изменения origin (через retrack+pull)
        self.assertTrue((victim / "B.txt").exists()
                        or R["result"] == "skipped")


# ── 10. Интеграция updater.py ────────────────────────────────────────────────
class TestUpdaterIntegration(HealTempBase):

    def test_manage_cron_delegates_schedule(self):
        # 06.12+: manage_cron → update_scheduler.manage_apply_cron —
        # расписание из dict-ключа "schedule", файл — updater.CRON_FILE
        updater._write_cache({**updater._read_cache(),
                              "schedule": {"apply_time": "05:00",
                                           "apply_days": "1-5"}})
        self.assertTrue(updater.manage_cron(True))
        content = self.cron_file.read_text(encoding="utf-8")
        self.assertIn(" root ", content)
        self.assertIn("--cron", content)
        self.assertIn("0 5 * * 1-5", content)
        self.assertIn("updater.py", content)

    def test_manage_cron_default_without_settings(self):
        self.assertTrue(updater.manage_cron(True))
        content = self.cron_file.read_text(encoding="utf-8")
        self.assertIn("30 4 * * *", content)      # канон без настроек
        self.assertTrue(updater.manage_cron(False))
        self.assertFalse(updater.cron_enabled())

    def test_cron_tick_delegates_to_heal(self):
        _, _, victim = self.mk_pair()
        fake = {"result": "updated", "ok": True, "actions":
                [{"level": "ok", "code": "update", "text": "код обновлён"}],
                "error": None}
        with patch.object(updater, "find_repo_root", return_value=victim), \
             patch("chimera.modules.updater_heal.heal_and_update",
                   return_value=fake) as m:
            rc = updater.cron_tick()
        self.assertEqual(rc, 0)
        m.assert_called_once()
        self.assertTrue(m.call_args[1].get("unattended"))
        # лог получил сводку действий
        log = self.log_file.read_text(encoding="utf-8")
        self.assertIn("ok:update", log)

    def test_cron_tick_skip_and_fail_codes(self):
        _, _, victim = self.mk_pair()
        for result, rc in (("skipped", 0), ("failed", 1),
                           ("up-to-date", 0), ("healed-only", 0)):
            with patch.object(updater, "find_repo_root", return_value=victim), \
                 patch("chimera.modules.updater_heal.heal_and_update",
                       return_value={"result": result, "actions": [],
                                     "error": "x"}):
                self.assertEqual(updater.cron_tick(), rc, result)

    def test_cron_tick_not_git(self):
        with patch.object(updater, "find_repo_root", return_value=None):
            self.assertEqual(updater.cron_tick(), 0)
        self.assertIn("не git-установка",
                      self.log_file.read_text(encoding="utf-8"))

    def test_check_tick_delegates_to_update_scheduler(self):
        # 06.12+: --check — делегирование update_scheduler.check_tick
        # (fetch+кэш+TG-предложение — вся логика периодики там)
        _, _, victim = self.mk_pair()
        with patch.object(updater, "find_repo_root", return_value=victim), \
             patch("chimera.modules.update_scheduler.check_tick",
                   return_value=0) as us_check:
            self.assertEqual(updater.check_tick(), 0)
        us_check.assert_called_once_with()

    def test_check_tick_survives_missing_scheduler(self):
        _, _, victim = self.mk_pair()
        with patch.object(updater, "find_repo_root", return_value=victim), \
             patch.dict("sys.modules",
                        {"chimera.modules.update_scheduler": None}):
            self.assertEqual(updater.check_tick(), 0)   # ImportError глотается

    def test_cron_tick_notifies_applied_on_success(self):
        _, _, victim = self.mk_pair()
        fake = {"result": "updated", "ok": True, "error": None,
                "old_head": "aaa111", "new_head": "bbb222", "behind": 3,
                "actions": []}
        with patch.object(updater, "find_repo_root", return_value=victim), \
             patch("chimera.modules.updater_heal.heal_and_update",
                   return_value=fake), \
             patch("chimera.modules.update_scheduler.notify_applied",
                   return_value=True) as na:
            self.assertEqual(updater.cron_tick(), 0)
        na.assert_called_once_with("aaa111", "bbb222", 3)

    def test_hint_line_attention_on_heal_failure(self):
        _, _, victim = self.mk_pair()
        updater._session_head = self.head(victim)
        updater._disk_head_known = False
        updater._write_cache({
            "repo": str(victim), "branch": "main",
            "local": self.head(victim), "remote": self.head(victim),
            "behind": 0, "ahead": 0, "new_commits": [],
            "fetched_at": int(time.time()), "error": None,
            "heal_status": "failed", "heal_status_ts": int(time.time()),
        })
        with patch.object(updater, "find_repo_root", return_value=victim):
            hint = updater.update_hint_line()
        self.assertIsNotNone(hint)
        self.assertIn("требует внимания", hint)

    def test_hint_line_no_attention_when_healed(self):
        _, _, victim = self.mk_pair()
        updater._session_head = self.head(victim)
        updater._disk_head_known = False
        updater._write_cache({
            "repo": str(victim), "branch": "main",
            "local": self.head(victim), "remote": self.head(victim),
            "behind": 0, "ahead": 0, "new_commits": [],
            "fetched_at": int(time.time()), "error": None,
            "heal_status": "healed", "heal_status_ts": int(time.time()),
        })
        with patch.object(updater, "find_repo_root", return_value=victim):
            self.assertIsNone(updater.update_hint_line())

    def test_update_info_does_not_wipe_heal_config(self):
        # update_info с фейковым git пишет свой результат, НЕ затирая heal
        _, _, victim = self.mk_pair()
        self.cfg(mode="ask", dirty="quarantine")
        def fake_git(args, repo, timeout=updater.GIT_TIMEOUT):
            a = list(args)
            if a[0] == "fetch":
                return subprocess.CompletedProcess(["git"], 0, stdout="", stderr="")
            if a[0] == "rev-parse":
                if "--abbrev-ref" in a:
                    return subprocess.CompletedProcess(["git"], 0, stdout="main\n", stderr="")
                ref = a[-1] if len(a) > 1 else "HEAD"
                val = self.head(victim) + "\n" if ref == "HEAD" else "deadbeefcafe\n"
                return subprocess.CompletedProcess(["git"], 0, stdout=val, stderr="")
            if a[:2] == ["rev-list", "--count"]:
                return subprocess.CompletedProcess(["git"], 0,
                                                   stdout="0\n", stderr="")
            if a[0] == "log":
                return subprocess.CompletedProcess(["git"], 0, stdout="", stderr="")
            return subprocess.CompletedProcess(["git"], 0, stdout="", stderr="")
        with patch.object(updater, "find_repo_root", return_value=victim), \
             patch.object(updater, "_git", side_effect=fake_git), \
             patch.object(updater, "_git_retry",
                          side_effect=lambda a, r, **kw: fake_git(a, r)):
            info = updater.update_info(refresh=True)
        self.assertIsNone(info["error"])
        cache = updater._read_cache()
        self.assertEqual(cache["heal"]["mode"], "ask")
        self.assertEqual(cache["heal"]["dirty"], "quarantine")

    def test_start_background_check_single_shot(self):
        # 06.12+: периодика — у cron'а update_scheduler; стартовый тред —
        # один fetch за сессию (прежний канон)
        _, _, victim = self.mk_pair()
        calls = []
        def fake_info(refresh=False):
            calls.append(refresh)
            return {"error": None}
        with patch.object(updater, "find_repo_root", return_value=victim), \
             patch.object(updater, "autocheck_enabled", return_value=True), \
             patch.object(updater, "update_info", side_effect=fake_info):
            updater.start_background_check()
            time.sleep(0.2)     # даём daemon-треду отработать
        self.assertEqual(calls, [True])               # один раз, без цикла


# ── 11. События и рендер ─────────────────────────────────────────────────────
class TestEventsAndRender(HealTempBase):

    def test_events_bounded(self):
        for i in range(60):
            uh._emit("ok", "test", f"событие {i}")
        ev = uh.events_tail(100)
        self.assertEqual(len(ev), uh.HEAL_EVENTS_KEEP)
        self.assertEqual(ev[-1]["text"], "событие 59")
        cache = updater._read_cache()
        self.assertEqual(cache["heal_status"], "healed")

    def test_events_tail_limit(self):
        for i in range(20):
            uh._emit("ok", "test", f"событие {i}")
        self.assertEqual(len(uh.events_tail(5)), 5)

    def test_emit_writes_log_file(self):
        uh._emit("warn", "code-x", "тестовая запись")
        self.assertIn("HEAL warn:code-x: тестовая запись",
                      self.log_file.read_text(encoding="utf-8"))

    def test_notify_cmd_called_on_warn(self):
        marker = self.base / "notify.txt"
        self.cfg(notify_cmd=f"echo x > {marker}")
        uh._emit("fail", "big", "стало плохо", notify_cmd=f"echo x > {marker}")
        self.assertTrue(marker.exists())
        # ok-уровень notify не дёргает
        marker2 = self.base / "notify2.txt"
        uh._emit("ok", "fine", "всё хорошо", notify_cmd=f"echo x > {marker2}")
        self.assertFalse(marker2.exists())

    def test_render_report_and_events_print(self):
        import io
        from contextlib import redirect_stdout
        R = {"result": "updated", "ok": True, "error": None,
             "actions": [{"ts": 1, "level": "ok", "code": "divergence",
                          "text": "reset --hard origin/main"}],
             "old_head": "aaaa1111", "new_head": "bbbb2222",
             "behind": 2, "ahead": 1}
        buf = io.StringIO()
        with redirect_stdout(buf):
            uh.render_report(R)
            uh.render_events(3)
        out = buf.getvalue()
        self.assertIn("АВТООБНОВЛЕНИЕ", out)
        self.assertIn("reset --hard", out)
        self.assertIn("обновлён", out)
        self.assertIn("ЖУРНАЛ", out)

    def test_doctor_lines_healthy(self):
        _, _, victim = self.mk_pair()
        _g(victim, "fetch", "-q", "origin")
        lines = uh.doctor_lines(victim)
        self.assertEqual(len(lines), 1)
        self.assertIn("здорово", lines[0])


if __name__ == "__main__":
    unittest.main()


# ══════════════════════════════════════════════════════════════════════════════
#  Багрепорт 16.12.2026 (внешний, R2-3): post-update перегенерация
#  автономного cron-скрипта xray-autoban.sh
# ══════════════════════════════════════════════════════════════════════════════

class TestRefreshGeneratedCrons(unittest.TestCase):
    """Автообновление тянуло код, но не перегенерировало установленный
    /usr/local/bin/xray-autoban.sh (генератор интерполирует логику при
    установке) — ноды на автообновлении месяцами гоняли старый скрипт.
    Правило: /etc/cron.d/xray-autoban существует (= AutoBan включён) →
    перегенерировать с порогами из autoban.json."""

    def _acts(self):
        collected: list = []
        return collected, (lambda level, code, text:
                           collected.append((level, code, text)))

    def test_noop_when_cron_absent(self):
        """AutoBan не включён (нет cron-файла) — перегенерации нет."""
        import chimera.modules.updater_heal as uh
        _acts, act = self._acts()
        absent = Path(tempfile.mkdtemp()) / "xray-autoban"
        with patch.dict(os.environ, {"CHIMERA_TEST_ISOLATE": "0"}), \
             patch.object(uh, "AUTOBAN_CRON_FILE", absent), \
             patch("chimera.modules.autoban._autoban_install_cron") as m_inst:
            uh._refresh_generated_crons(act)
        m_inst.assert_not_called()

    def test_regenerates_when_cron_present(self):
        """Cron-файл есть → _autoban_install_cron(threshold, window) с
        порогами из autoban.json, act('ok', 'refresh-autoban-cron')."""
        import chimera.modules.updater_heal as uh
        import chimera.modules.autoban as ab
        _acts, act = self._acts()
        tmp = Path(tempfile.mkdtemp())
        cron_f = tmp / "xray-autoban"
        cron_f.write_text("* * * * * root /usr/local/bin/xray-autoban.sh\n")
        state = tmp / "autoban.json"
        state.write_text(json.dumps({"threshold": 7, "window_min": 3}))
        with patch.dict(os.environ, {"CHIMERA_TEST_ISOLATE": "0"}), \
             patch.object(uh, "AUTOBAN_CRON_FILE", cron_f), \
             patch.object(ab, "_XRAY_BAN_STATE", state), \
             patch.object(ab, "_autoban_install_cron") as m_inst:
            uh._refresh_generated_crons(act)
        m_inst.assert_called_once_with(7, 3)
        self.assertTrue(any(l == "ok" and c == "refresh-autoban-cron"
                            for l, c, _t in _acts), _acts)

    def test_defaults_when_state_unreadable(self):
        """autoban.json битый → дефолтные пороги модуля (10/10)."""
        import chimera.modules.updater_heal as uh
        import chimera.modules.autoban as ab
        _acts, act = self._acts()
        tmp = Path(tempfile.mkdtemp())
        cron_f = tmp / "xray-autoban"
        cron_f.write_text("* * * * * root x\n")
        state = tmp / "autoban.json"
        state.write_text("{ not json")
        with patch.dict(os.environ, {"CHIMERA_TEST_ISOLATE": "0"}), \
             patch.object(uh, "AUTOBAN_CRON_FILE", cron_f), \
             patch.object(ab, "_XRAY_BAN_STATE", state), \
             patch.object(ab, "_autoban_install_cron") as m_inst:
            uh._refresh_generated_crons(act)
        m_inst.assert_called_once_with(
            ab._BAN_THRESHOLD_DEFAULT, ab._BAN_WINDOW_MINUTES)

    def test_test_isolation_guard_skips(self):
        """CHIMERA_TEST_ISOLATE=1 (CI) — прод-артефакты не трогаем,
        даже если cron-файл существует на живом раннере."""
        import chimera.modules.updater_heal as uh
        _acts, act = self._acts()
        tmp = Path(tempfile.mkdtemp())
        cron_f = tmp / "xray-autoban"
        cron_f.write_text("* * * * * root x\n")
        with patch.dict(os.environ, {"CHIMERA_TEST_ISOLATE": "1"}), \
             patch.object(uh, "AUTOBAN_CRON_FILE", cron_f), \
             patch("chimera.modules.autoban._autoban_install_cron") as m_inst:
            uh._refresh_generated_crons(act)
        m_inst.assert_not_called()
        self.assertEqual(_acts, [])

    def test_failure_does_not_raise(self):
        """Сбой перегенерации НЕ роняет обновление — act('warn')."""
        import chimera.modules.updater_heal as uh
        _acts, act = self._acts()
        tmp = Path(tempfile.mkdtemp())
        cron_f = tmp / "xray-autoban"
        cron_f.write_text("* * * * * root x\n")

        def _boom():
            raise RuntimeError("boom")

        with patch.dict(os.environ, {"CHIMERA_TEST_ISOLATE": "0"}), \
             patch.object(uh, "AUTOBAN_CRON_FILE", cron_f), \
             patch("chimera.modules.autoban._autoban_load", _boom):
            uh._refresh_generated_crons(act)   # не бросает
        self.assertTrue(any(l == "warn" and c == "refresh-autoban-cron"
                            for l, c, _t in _acts), _acts)
