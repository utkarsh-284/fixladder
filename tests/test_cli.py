"""The `fixladder` command and the packaging it depends on.

Two promises are checked here:

- the command dispatches to the modules that own each job, and keeps their exit codes;
- the pinned Semgrep rules ship INSIDE the package, so an installed fixladder can scan
  source with no checkout. Before v0.1 they sat at the repository root, and `pip install`
  produced a scanner that could not scan source code.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from fixladder import cli, sast

REPO = Path(__file__).resolve().parent.parent


def test_help_lists_every_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    for name in cli.COMMANDS:
        assert name in out


def test_no_arguments_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([]) == 2
    assert "usage: fixladder" in capsys.readouterr().out


def test_unknown_command_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["no-such-command"]) == 2
    assert "unknown command" in capsys.readouterr().err


def test_sast_keeps_its_failed_scan_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A scan that could not run exits 2 through the CLI too, never 0."""
    empty_rules = tmp_path / "rules"
    empty_rules.mkdir()
    code = cli.main(["sast", "--project", str(tmp_path), "--rules", str(empty_rules)])
    assert code == 2
    assert "not clean" in capsys.readouterr().err


def test_default_rules_live_inside_the_package() -> None:
    package_dir = Path(sast.__file__).resolve().parent
    assert sast.DEFAULT_RULES_DIR == package_dir / "rules"
    shipped = sorted(p.name for p in sast.DEFAULT_RULES_DIR.glob("*.yaml"))
    assert shipped == ["javascript-security.yaml", "python-security.yaml"]


def test_rules_are_declared_as_package_data() -> None:
    """Files inside the package folder are NOT installed unless declared. This is the line
    that makes `pip install fixladder` able to scan source code."""
    config = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    assert "rules/*.yaml" in config["tool"]["setuptools"]["package-data"]["fixladder"]
    assert config["project"]["scripts"]["fixladder"] == "fixladder.cli:main"
