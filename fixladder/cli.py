"""The `fixladder` command: one entry point in front of the tools that already exist.

    fixladder scan PATH                  every check, ranked; report.md, scan.json, scan.sarif
    fixladder fetch                      download EPSS and KEV risk data into the cache
    fixladder sast --project PATH        source scan with the pinned Semgrep rules
    fixladder pipeline --project PATH    dependencies, secrets, (opt-in) live checks, ranking
    fixladder deps PATH [OUT.json]       dependency scan only
    fixladder wake --feed F --inventory I
    fixladder run --project PATH --i-own-this

Each subcommand hands the rest of the command line, unchanged, to the module that already
owns it. There is deliberately no second parser here that could drift from the real one:
`fixladder sast --help` is exactly `python -m fixladder.sast --help`.

Exit codes are the subcommand's own. In particular `sast` exits 2 when Semgrep could not
run, which is never the same as "ran and found nothing".
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Sequence


def _version() -> str:
    """The installed version. pyproject.toml is the only place the number is written."""
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("fixladder")
    except PackageNotFoundError:
        return "unknown (not installed)"


def _sast(argv: list[str]) -> int:
    from fixladder.sast import main

    return main(argv)


def _pipeline(argv: list[str]) -> int:
    from fixladder.security_pipeline import main

    return main(argv)


def _scan(argv: list[str]) -> int:
    from fixladder.scan import main

    return main(argv)


def _fetch(argv: list[str]) -> int:
    from fixladder.riskdata import main

    return main(argv)


def _deps(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help") or len(argv) > 2:
        print("usage: fixladder deps PROJECT_ROOT [OUT.json]")
        print("Dependency-only scan: manifests -> OSV.dev -> findings.")
        print("OUT.json defaults to scan_results.json.")
        return 0 if argv and argv[0] in ("-h", "--help") else 2
    from fixladder.scan_project import main

    main(argv[0], argv[1] if len(argv) > 1 else "scan_results.json")
    return 0


def _wake(argv: list[str]) -> int:
    from fixladder.wake import main

    return main(argv)


def _run(argv: list[str]) -> int:
    from fixladder.run import main

    return main(argv)


COMMANDS: dict[str, tuple[Callable[[list[str]], int], str]] = {
    "scan": (_scan, "scan a project: dependencies, secrets, source; write report and SARIF"),
    "fetch": (_fetch, "download EPSS and CISA KEV risk data into the local cache"),
    "sast": (_sast, "scan source code with the pinned Semgrep rules"),
    "pipeline": (_pipeline, "dependencies, secrets and ranking by EPSS and KEV"),
    "deps": (_deps, "dependency scan only (OSV.dev)"),
    "wake": (_wake, "match an advisory feed against what a project ships"),
    "run": (_run, "advisory to change request: scan, fix, prove, hand over"),
}


def _usage() -> str:
    width = max(len(name) for name in COMMANDS)
    lines = [
        f"fixladder {_version()}",
        "",
        "usage: fixladder <command> [options]",
        "",
        "commands:",
        *(f"  {name:<{width}}  {text}" for name, (_, text) in COMMANDS.items()),
        "",
        "Run `fixladder <command> --help` for that command's options.",
    ]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(_usage())
        return 0 if args else 2
    if args[0] == "--version":
        print(f"fixladder {_version()}")
        return 0
    command = COMMANDS.get(args[0])
    if command is None:
        print(f"fixladder: unknown command {args[0]!r}\n", file=sys.stderr)
        print(_usage(), file=sys.stderr)
        return 2
    handler, _ = command
    # argparse names the program after sys.argv[0]; without this, `fixladder sast --help`
    # would print "usage: cli.py ..." and send the reader looking for a file.
    sys.argv[0] = f"fixladder {args[0]}"
    return handler(args[1:])


if __name__ == "__main__":
    sys.exit(main())
