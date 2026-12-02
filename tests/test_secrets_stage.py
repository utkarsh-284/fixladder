"""The secrets stage: which files it reads, and that it never reports a value.

Until v0.1 the stage only ran when the scanned folder was the ROOT of a git repository.
Scanning a subfolder, or a folder that was not a repository, read nothing and reported zero
hits: an empty result that looked exactly like a clean one.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from fixladder.security_pipeline import stage_secrets

# AWS's published documentation example. Never a real key.
EXAMPLE_KEY = "AKIAIOSFODNN7EXAMPLE"
HAS_GIT = shutil.which("git") is not None
needs_git = pytest.mark.skipif(not HAS_GIT, reason="git not installed")


def plant(folder: Path, name: str = "settings.py") -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_text(f'KEY = "{EXAMPLE_KEY}"\n', encoding="utf-8")
    return path


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_a_plain_folder_is_read_from_disk_and_says_so(tmp_path: Path) -> None:
    plant(tmp_path)
    out = stage_secrets(tmp_path)
    assert out["git_repo"] is False
    assert [(h["file"], h["line"]) for h in out["secret_hits"]] == [("settings.py", 1)]
    assert any("Not inside a git repository" in note for note in out["notes"])


def test_dependency_folders_are_skipped_on_disk(tmp_path: Path) -> None:
    plant(tmp_path / "node_modules" / "pkg")
    assert stage_secrets(tmp_path)["secret_hits"] == []


@needs_git
def test_a_subfolder_of_a_repository_reads_its_tracked_files(tmp_path: Path) -> None:
    """The case that used to read nothing at all."""
    git(tmp_path, "init", "-q")
    plant(tmp_path / "app" / "conf")
    git(tmp_path, "add", ".")
    out = stage_secrets(tmp_path / "app")
    assert out["git_repo"] is True
    assert [(h["file"], h["line"]) for h in out["secret_hits"]] == [("conf/settings.py", 1)]


@needs_git
def test_untracked_files_in_a_repository_are_not_read(tmp_path: Path) -> None:
    """Inside a repository the stage reads what git tracks, not scratch files lying about."""
    git(tmp_path, "init", "-q")
    plant(tmp_path, "scratch.py")
    assert stage_secrets(tmp_path)["secret_hits"] == []


@needs_git
def test_env_ignored_by_a_parent_gitignore_counts(tmp_path: Path) -> None:
    git(tmp_path, "init", "-q")
    (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    assert stage_secrets(tmp_path / "sub")["env_gitignored"] is True


def test_the_value_never_appears_in_the_output(tmp_path: Path) -> None:
    plant(tmp_path)
    assert EXAMPLE_KEY not in repr(stage_secrets(tmp_path))
