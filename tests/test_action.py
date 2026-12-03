"""The GitHub Action and workflows keep three security rules. Read line by line, no YAML library.

1. Every third-party action is pinned to a full 40-character commit hash, with the version in
   a comment. A tag such as @v4 can be moved by whoever controls that repository; a hash
   cannot. (Local actions, `uses: ./`, are part of this repository and need no pin.)
2. No `${{ ... }}` expression appears inside a `run:` script. GitHub pastes the value into the
   script before the shell sees it, so a crafted input or branch name becomes code. Values go
   in through `env:` instead, where the shell treats them as data.
3. Every workflow states its permissions, so a job never runs with the broad default token.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
FILES = [REPO / "action.yml", *sorted((REPO / ".github" / "workflows").glob("*.yml"))]
USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)(.*)$")
PINNED = re.compile(r"^[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}$")


def lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def run_script_lines(path: Path) -> list[tuple[int, str]]:
    """(line number, text) of every line that belongs to a `run:` script."""
    out: list[tuple[int, str]] = []
    block_indent: int | None = None
    for number, line in enumerate(lines(path), 1):
        indent = len(line) - len(line.lstrip())
        if block_indent is not None:
            if line.strip() == "" or indent > block_indent:
                out.append((number, line))
                continue
            block_indent = None
        match = re.match(r"^(\s*)-?\s*run:\s*(.*)$", line)
        if match:
            rest = match.group(2)
            if rest.startswith(("|", ">")):
                block_indent = indent
            else:
                out.append((number, rest))
    return out


def test_there_is_something_to_check() -> None:
    names = [p.name for p in FILES]
    assert "action.yml" in names and "selftest.yml" in names


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_commit_hash(path: Path) -> None:
    bad = []
    for number, line in enumerate(lines(path), 1):
        match = USES.match(line)
        if not match or line.lstrip().startswith("#"):
            continue
        target, rest = match.group(1), match.group(2)
        if target.startswith("./"):
            continue
        if not PINNED.match(target) or "# v" not in rest:
            bad.append(f"line {number}: {line.strip()}")
    assert bad == [], "pin to a full commit hash with '# vX.Y.Z' beside it:\n" + "\n".join(bad)


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.name)
def test_no_expression_is_pasted_into_a_script(path: Path) -> None:
    scripts = run_script_lines(path)
    assert scripts, f"{path.name}: found no run: scripts, so the check would prove nothing"
    bad = [f"line {n}: {text.strip()}" for n, text in scripts if "${{" in text]
    assert bad == [], "pass values through env: instead:\n" + "\n".join(bad)


@pytest.mark.parametrize(
    "path", [p for p in FILES if p.parent.name == "workflows"], ids=lambda p: p.name
)
def test_every_workflow_states_its_permissions(path: Path) -> None:
    assert any(line.startswith("permissions:") for line in lines(path))


def test_the_checks_can_fail(tmp_path: Path) -> None:
    """The two line-based checks catch the mistakes they exist for."""
    bad = tmp_path / "bad.yml"
    bad.write_text(
        "steps:\n  - uses: actions/checkout@v4\n  - run: |\n      echo ${{ inputs.path }}\n",
        encoding="utf-8",
    )
    assert not PINNED.match(USES.match(lines(bad)[1]).group(1))
    assert any("${{" in text for _, text in run_script_lines(bad))
