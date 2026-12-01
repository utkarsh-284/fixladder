#!/usr/bin/env python3
"""The one command that runs every check.

    python scripts/verify.py            lint + format + tests
    python scripts/verify.py --full     also runs the mutation check (slower)

One entry point on purpose. It is what AGENTS.md names, what the Stop hook runs, and what
CI runs. When those three drift apart, the agent starts passing locally and failing review.

Exit 0 = everything green. Exit 1 = something failed, and the output says what.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys
import time

REPO = pathlib.Path(__file__).resolve().parent.parent

CHECKS: list[tuple[str, list[str]]] = [
    ("lint", [sys.executable, "-m", "ruff", "check", "."]),
    # Format only what we own. fixladder/security_pipeline.py and the notebooks are lint-checked for
    # real defects but never restyled — see the per-file-ignores note in pyproject.toml.
    ("format", [sys.executable, "-m", "ruff", "format", "--check", "tests", "scripts"]),
    ("tests", [sys.executable, "-m", "pytest"]),
]

FULL_ONLY: list[tuple[str, list[str]]] = [
    ("mutation", [sys.executable, "scripts/mutation_check.py"]),
]


def run(name: str, cmd: list[str]) -> bool:
    print(f"\n=== {name} " + "=" * (60 - len(name)))
    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=REPO)
    took = time.monotonic() - started
    ok = proc.returncode == 0
    print(f"--- {name}: {'PASS' if ok else 'FAIL'} ({took:.1f}s, exit {proc.returncode})")
    return ok


def main() -> int:
    full = "--full" in sys.argv
    checks = CHECKS + (FULL_ONLY if full else [])

    results = [(name, run(name, cmd)) for name, cmd in checks]

    print("\n" + "=" * 68)
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    failed = [n for n, ok in results if not ok]

    if failed:
        print(f"\nVERIFY FAILED: {', '.join(failed)}")
        if not full:
            print("(run with --full to include the mutation check)")
        return 1

    print("\nVERIFY PASSED" + ("" if full else "  (mutation check skipped; use --full)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
