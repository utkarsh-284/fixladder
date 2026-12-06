"""The Docker image's rules, checked from the files. No Docker needed to run these.

Building and running the image is checked by hand and, later, in CI. These tests guard the
properties that are easy to lose in an edit and expensive to lose in public:

- base images pinned by digest, so a re-pointed tag cannot change what we ship;
- the container runs as a non-root user;
- the build context is an allow-list, so private files (.context/, CLAUDE.md, .git) can never
  be copied into an image, however the folder changes;
- the entrypoint keeps LF line endings, without which it fails inside a Linux container.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOCKERFILE = (REPO / "Dockerfile").read_text(encoding="utf-8")
DOCKERIGNORE = (REPO / ".dockerignore").read_text(encoding="utf-8")


def instructions(keyword: str) -> list[str]:
    return [
        line.strip()
        for line in DOCKERFILE.splitlines()
        if line.strip().upper().startswith(keyword + " ")
    ]


def test_every_base_image_is_pinned_by_digest() -> None:
    froms = instructions("FROM")
    assert froms, "no FROM lines found"
    for line in froms:
        image = line.split()[1]
        assert re.search(r"@sha256:[0-9a-f]{64}$", image), f"not pinned by digest: {line}"


def test_the_container_does_not_run_as_root() -> None:
    users = instructions("USER")
    assert users, "no USER line: the container would run as root"
    assert users[-1].split()[1] not in ("root", "0"), users[-1]


def test_the_build_context_is_an_allow_list() -> None:
    rules = [r.strip() for r in DOCKERIGNORE.splitlines() if r.strip() and not r.startswith("#")]
    assert rules[0] == "*", "the first rule must ignore everything"
    admitted = {r[1:].rstrip("/") for r in rules if r.startswith("!")}
    assert admitted <= {
        "pyproject.toml",
        "README.md",
        "LICENSE",
        "fixladder",
        "docker-entrypoint.sh",
    }
    for private in (".context", "CLAUDE.md", ".git", "data", ".claude"):
        assert private not in admitted


def test_everything_copied_is_admitted_by_the_allow_list() -> None:
    """A COPY of a path .dockerignore excludes fails the build; catch it here instead."""
    admitted = {r.strip()[1:].rstrip("/") for r in DOCKERIGNORE.splitlines() if r.startswith("!")}
    for line in instructions("COPY"):
        if "--from=" in line:
            continue
        for source in line.split()[1:-1]:
            assert source.rstrip("/") in admitted, f"{source} is copied but not admitted"


def test_the_entrypoint_gives_an_unknown_user_a_writable_home() -> None:
    """Run as `--user $(id -u)`, HOME is "/" and Semgrep crashes writing $HOME/.semgrep.

    Found by the first CI run on GitHub: the scan exited 2 with "semgrep output has no results
    field". The entrypoint must move HOME somewhere writable before running anything.
    """
    script = (REPO / "docker-entrypoint.sh").read_text(encoding="utf-8")
    guard = script.find('if [ ! -w "${HOME:-/}" ]')
    assert guard != -1, "no check that HOME is writable"
    assert "HOME=/tmp/" in script[guard:], "HOME is not moved to a writable folder"
    assert guard < script.find("fixladder fetch"), "HOME must be fixed before anything runs"


def test_the_entrypoint_has_lf_line_endings() -> None:
    raw = (REPO / "docker-entrypoint.sh").read_bytes()
    assert raw.startswith(b"#!/bin/sh\n")
    assert b"\r\n" not in raw, "CRLF line endings: the script fails inside a Linux container"
    attributes = (REPO / ".gitattributes").read_text(encoding="utf-8")
    assert "*.sh text eol=lf" in attributes, "git would check the script out with CRLF on Windows"
