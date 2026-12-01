#!/usr/bin/env python3
"""Eval E0 - is this repo safe for an agent to work in?

Phase 0's gate, from IMPLEMENTATION-PLAN.md 6b. Six checks, all must pass.

    python scripts/eval_phase0.py

Exit 0 = 6/6. Exit 1 = at least one failed, and the output says which.

HONESTY NOTE, because an eval that overstates itself is worse than none:
check 4 verifies that the deny RULES ARE CONFIGURED, not that Claude Code refused a
write at runtime - a script cannot observe another process's permission prompt. It is
reported as "configured", never as "blocked". Do not relabel it.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
PY = sys.executable

Result = tuple[bool, str]


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, **kw)


# ── 1. required files ────────────────────────────────────────────────────────


def check_files() -> Result:
    required = [
        "AGENTS.md",
        "CLAUDE.md",
        "pyproject.toml",
        ".gitignore",
        ".claude/settings.json",
        ".githooks/commit-msg",
        "scripts/verify.py",
        "tests/test_build_actions.py",
    ]
    missing = [f for f in required if not (REPO / f).exists()]
    if missing:
        return False, f"missing: {', '.join(missing)}"

    agents = (REPO / "AGENTS.md").read_text(encoding="utf-8")
    # The instruction file must stay short. Long files crowd out the task.
    if len(agents) > 8000:
        return False, f"AGENTS.md is {len(agents)} chars - keep it under ~8000"
    return True, f"{len(required)} files present, AGENTS.md {len(agents)} chars"


# ── 2. every command AGENTS.md names is runnable ─────────────────────────────


def check_documented_commands() -> Result:
    """Each script named in AGENTS.md must at least parse its own arguments.

    Full pipeline runs need a target project and network access, so this proves the
    entry points resolve - not that a whole scan succeeds. That is Phase 4's eval.
    """
    agents = (REPO / "AGENTS.md").read_text(encoding="utf-8")
    named = sorted(set(re.findall(r"python (\S+\.py)", agents)))
    if not named:
        return False, "AGENTS.md names no runnable commands"

    broken = []
    for script in named:
        if not (REPO / script).exists():
            broken.append(f"{script} (missing)")
            continue
        proc = _run([PY, script, "--help"], timeout=60)
        # argparse exits 0 on --help; a script without argparse may exit non-zero but
        # must not fail on import (SyntaxError/ImportError show up as a traceback).
        if "Traceback" in (proc.stderr or ""):
            broken.append(f"{script} (import/runtime error)")
    if broken:
        return False, "; ".join(broken)
    return True, f"{len(named)} documented commands resolve: {', '.join(named)}"


# ── 3. verify is one command and it is green ─────────────────────────────────


def check_verify() -> Result:
    proc = _run([PY, "scripts/verify.py"], timeout=600)
    if proc.returncode != 0:
        tail = (proc.stdout or "").strip().splitlines()[-6:]
        return False, "verify failed: " + " | ".join(tail)
    return True, "lint, format and tests all green"


# ── 4. the guardrails are configured ─────────────────────────────────────────


def check_permissions_configured() -> Result:
    """See the honesty note in the module docstring: configured, not runtime-enforced."""
    try:
        cfg = json.loads((REPO / ".claude/settings.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"settings.json unreadable: {exc}"

    perms = cfg.get("permissions") or {}
    deny = " ".join(perms.get("deny") or [])
    ask = " ".join(perms.get("ask") or [])

    problems = []
    if "data/**" not in deny:
        problems.append("data/** not denied (it is measurement evidence)")
    if ".env" not in deny:
        problems.append(".env not denied")
    if "git push" not in ask and "git push" not in deny:
        problems.append("git push is not gated")
    if not (cfg.get("hooks") or {}).get("Stop"):
        problems.append("no Stop hook - nothing stops a turn ending on a broken build")

    if problems:
        return False, "; ".join(problems)
    return True, "deny/ask rules and Stop hook configured (not runtime-verified)"


# ── 5. the commit hook strips AI attribution ─────────────────────────────────


def check_attribution_hook() -> Result:
    hook = REPO / ".githooks/commit-msg"
    hooks_path = _run(["git", "config", "--get", "core.hooksPath"]).stdout.strip()
    if hooks_path != ".githooks":
        return False, f"core.hooksPath is {hooks_path!r}, expected '.githooks'"

    # mkstemp returns an OPEN fd. Leaving it open locks the file on Windows.
    fd, msg_path = tempfile.mkstemp(suffix=".txt")
    os.close(fd)
    msg = pathlib.Path(msg_path)
    msg.write_text(
        "feat: a change\n\nBody.\n\n"
        "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>\n\n"
        "\N{ROBOT FACE} Generated with [Claude Code](https://claude.com/claude-code)\n",
        encoding="utf-8",
    )
    proc = _run(["sh", str(hook), str(msg)], timeout=60)
    if proc.returncode != 0:
        return False, f"hook exited {proc.returncode}: {proc.stderr.strip()[:120]}"

    after = msg.read_text(encoding="utf-8")
    msg.unlink(missing_ok=True)
    leaked = [w for w in ("Claude", "anthropic", "Co-Authored-By", "Generated with") if w in after]
    if leaked:
        return False, f"hook left attribution in place: {', '.join(leaked)}"
    if "feat: a change" not in after or "Body." not in after:
        return False, "hook removed real message content"
    return True, "attribution stripped, message content preserved"


# ── 6. the tests actually bite ───────────────────────────────────────────────


def check_tests_discriminate() -> Result:
    """A green suite proves nothing if the tests assert the wrong thing.

    This is the check that stops Phase 0 from passing on a suite of tautologies.
    """
    proc = _run([PY, "scripts/mutation_check.py"], timeout=900)
    m = re.search(r"(\d+)/(\d+) mutations caught", proc.stdout or "")
    if not m:
        return False, "mutation check produced no verdict (did it run?)"
    caught, total = int(m.group(1)), int(m.group(2))
    if proc.returncode != 0 or caught < total:
        return False, f"only {caught}/{total} mutations caught - tests miss a contract"
    return True, f"{caught}/{total} deliberate breakages caught by the suite"


CHECKS = [
    ("required files exist and AGENTS.md is short", check_files),
    ("documented commands resolve", check_documented_commands),
    ("verify is green", check_verify),
    ("guardrails configured", check_permissions_configured),
    ("commit hook strips AI attribution", check_attribution_hook),
    ("tests catch deliberate breakage", check_tests_discriminate),
]


def main() -> int:
    print("=" * 72)
    print("EVAL E0 - is this repo safe for an agent to work in?")
    print("=" * 72)

    results = []
    for name, fn in CHECKS:
        print(f"\n[{len(results) + 1}/{len(CHECKS)}] {name} ... ", end="", flush=True)
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, f"check itself errored: {exc!r}"
        print("PASS" if ok else "FAIL")
        print(f"      {detail}")
        results.append((name, ok, detail))

    passed = sum(1 for _, ok, _ in results if ok)
    print("\n" + "=" * 72)
    for name, ok, _ in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nE0: {passed}/{len(results)}  pass mark 6/6")
    print("=" * 72)

    if passed < len(results):
        print("\nPhase 0 is NOT done. Fix the failures above and re-run.")
        return 1
    print("\nPhase 0 gate PASSED. Phase 1 (the finding schema) may start.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
