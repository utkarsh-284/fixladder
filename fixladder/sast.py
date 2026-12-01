"""Source scanning with Semgrep - reading our own code, not just our dependencies.

Phase 4 of IMPLEMENTATION-PLAN.md. Deterministic. No AI anywhere.

## The gap this closes

Until now we read package manifests and asked OSV which borrowed code has known flaws.
We never read a line of our own source. So a SQL injection one of our developers wrote
last Tuesday was completely invisible - it is in no advisory database, because nobody
outside this repository has ever seen it.

## The one rule that shapes this whole module

    A scanner that cannot run must never report "clean".

That is the worst failure a security tool has, because it looks exactly like good news.
So `scan_source` raises `SastUnavailable` when Semgrep is missing, broken, or times
out. It never returns an empty list to mean "could not check". The caller then fails
the Look -> Think gate closed, as AGENTS.md convention 2 requires.

The same instinct produced the OSV truncation guard in Phase 1: a short response used
to silently under-report, and now it is recorded and surfaced.

## Rules live in this repository

`fixladder/rules/*.yaml` are ours, pinned, and version-controlled like code. They ship
inside the package as package data, so `pip install fixladder` can scan source with no
checkout. `--rules` / `rules_dir=` still overrides them. We deliberately do
not pull from the Semgrep registry at scan time:

  - a registry config can change under us, so the same commit would produce a different
    verdict and our provenance promise would be a lie;
  - fetching rules over the network makes the scan fail when the network does, which is
    the moment a silent zero is most dangerous.

## Diff-scoping

Pass `paths=` to scan only what changed. That is the single biggest cost lever in the
plan: most changes touch a handful of files, so cost tracks change volume rather than
repository size. With no `paths`, the whole tree is scanned.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from fixladder.finding import Finding, Provenance

SCANNER_VERSION = "1"
DEFAULT_TIMEOUT_S = 600

# The pinned rules, resolved from wherever the package is installed, never from the
# current directory: a scan run from inside some other project must not pick up a
# `rules/` folder that happens to sit there.
DEFAULT_RULES_DIR = Path(__file__).resolve().parent / "rules"

# Semgrep's severities, mapped onto our vocabulary. INFO is deliberately "low" rather
# than dropped: a rule author chose to write it, and silently discarding findings is
# how a scanner starts lying.
SEVERITY_MAP = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
}

Runner = Callable[[Sequence[str], Path], "subprocess.CompletedProcess[str]"]


class SastUnavailable(RuntimeError):
    """Semgrep could not run. This is a FAILED scan, never an empty one.

    Raised rather than returning [] on purpose. An empty result and an impossible
    result look identical to a caller that does not distinguish them, and for a
    security scanner that confusion is the expensive direction.
    """


class SastResult:
    """Findings, plus what the scan could not do.

    `incomplete` carries Semgrep's own per-file errors - a file it could not parse, a
    rule it had to skip. Those are not findings, but they ARE gaps, and a caller
    deciding whether to trust a clean result needs to see them.
    """

    def __init__(
        self,
        findings: list[Finding],
        *,
        scanned: list[str],
        incomplete: list[dict[str, Any]],
        rules_hash: str,
        semgrep_version: str,
    ) -> None:
        self.findings = findings
        self.scanned = scanned
        self.incomplete = incomplete
        self.rules_hash = rules_hash
        self.semgrep_version = semgrep_version

    @property
    def complete(self) -> bool:
        """True when every target parsed and every rule ran."""
        return not self.incomplete

    def __repr__(self) -> str:
        return (
            f"SastResult({len(self.findings)} findings, {len(self.scanned)} files, "
            f"complete={self.complete})"
        )


def _real_runner(cmd: Sequence[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=DEFAULT_TIMEOUT_S,
    )


def semgrep_executable() -> str | None:
    """Where Semgrep is, or None. `python -m semgrep` is deprecated, so we use the binary."""
    return shutil.which("semgrep")


def rules_fingerprint(rules_dir: Path) -> str:
    """A hash over every rule file, so a verdict can be traced to the exact ruleset.

    Sorted by name and hashed over content, so it is stable across machines and changes
    the moment any rule does.
    """
    import hashlib

    digest = hashlib.sha256()
    for path in sorted(rules_dir.rglob("*.y*ml")):
        digest.update(path.name.encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()[:16]


def normalise_check_id(check_id: str) -> str:
    """Strip the config path Semgrep prefixes onto a rule id.

    When --config points at a directory, Semgrep namespaces every rule by the dotted
    path it was loaded from:

        home.dev.project.rules.sqli-dynamic-query

    That is machine-specific, and `rule_id` is identity-bearing for `finding_id`. Left
    alone, the SAME flaw would get a different id on a colleague's laptop, in CI, and on
    a client's box - so the ledger would treat one long-lived finding as a stream of new
    ones, and the exposure window would be meaningless.

    We therefore keep only the final segment, which is the id we wrote in the YAML.
    This is why **rule ids in fixladder/rules/*.yaml must not contain a dot**; the Phase 4 eval
    asserts that, so the constraint cannot be broken quietly.
    """
    return check_id.rsplit(".", 1)[-1] if "." in check_id else check_id


def scan_source(
    root: Path | str,
    *,
    asset_id: str,
    rules_dir: Path | str | None = None,
    paths: Sequence[str] | None = None,
    runner: Runner = _real_runner,
    semgrep: str | None = None,
) -> SastResult:
    """Scan source under `root` with our pinned rules.

    `paths` limits the scan to those files, relative to root - the diff-scoping lever.
    `runner` is injected so tests can replay a recorded Semgrep response without
    needing Semgrep installed, the same way the clock is injected in `ledger.py`.

    Raises SastUnavailable if Semgrep cannot run. Never returns [] to mean that.
    """
    base = Path(root)
    # Resolved, because semgrep runs with cwd=root: a relative rules path would be looked
    # up inside the tree being scanned, and semgrep reports that as a config error rather
    # than as a missing directory. Absolute here means the caller's path always wins.
    rules = Path(rules_dir).resolve() if rules_dir else DEFAULT_RULES_DIR

    if not rules.is_dir():
        raise SastUnavailable(f"no rules directory at {rules}")
    if not any(rules.rglob("*.y*ml")):
        raise SastUnavailable(f"no rule files in {rules}")

    binary = semgrep or semgrep_executable()
    if binary is None:
        raise SastUnavailable(
            "semgrep is not on PATH. Install it with `pip install semgrep`. "
            "Refusing to report a clean scan we did not run."
        )

    targets = list(paths) if paths else ["."]
    cmd = [
        binary,
        "scan",
        "--config",
        str(rules),
        "--json",
        "--quiet",
        "--no-git-ignore",  # the caller decides what to scan, not .gitignore
        "--disable-version-check",
        "--metrics=off",  # never phone home about a client's source
        *targets,
    ]

    try:
        proc = runner(cmd, base)
    except FileNotFoundError as exc:
        raise SastUnavailable(f"could not start semgrep: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise SastUnavailable(f"semgrep timed out after {exc.timeout}s") from exc

    # Semgrep exits 0 with findings and 1 with findings-and-blocking-config in some
    # modes. Anything above that is a real failure, not a result.
    if proc.returncode not in (0, 1):
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise SastUnavailable(
            f"semgrep exited {proc.returncode}: {detail[-1] if detail else '(no output)'}"
        )

    try:
        report = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise SastUnavailable(f"semgrep produced output we cannot parse: {exc}") from exc

    if "results" not in report:
        raise SastUnavailable("semgrep output has no results field; treating as a failed scan")

    fingerprint = rules_fingerprint(rules)
    findings = [
        _to_finding(match, base, asset_id, fingerprint) for match in report.get("results") or []
    ]

    return SastResult(
        findings=sorted(findings, key=lambda f: f.finding_id),
        scanned=list((report.get("paths") or {}).get("scanned") or []),
        incomplete=list(report.get("errors") or []),
        rules_hash=fingerprint,
        semgrep_version=str(report.get("version") or "unknown"),
    )


def _to_finding(match: dict[str, Any], root: Path, asset_id: str, rules_hash: str) -> Finding:
    """One Semgrep match becomes one Finding.

    This is the only place that knows Semgrep's output shape. Nothing downstream may
    read a raw match, which is the tool-handler rule from docs/HARNESS-PRACTICES.md 17.
    """
    extra = match.get("extra") or {}
    metadata = extra.get("metadata") or {}
    check_id = normalise_check_id(str(match.get("check_id") or "unknown"))

    raw_path = str(match.get("path") or "")
    try:
        rel = Path(raw_path).resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        rel = Path(raw_path).as_posix()

    return Finding(
        source="semgrep",
        rule_id=f"semgrep/{check_id}",
        asset_id=asset_id,
        location={
            "kind": "file",
            "file": rel,
            "line": int((match.get("start") or {}).get("line") or 0),
        },
        provenance=Provenance(
            scanner="fixladder.sast",
            scanner_version=SCANNER_VERSION,
            ruleset_hash=rules_hash,
        ),
        severity=SEVERITY_MAP.get(str(extra.get("severity") or "").upper(), "unknown"),
        # A pattern match proves the code exists, never that an attacker can reach it.
        # Establishing that is taint analysis, which is a different and harder job.
        reachable=None,
        detail={
            "why": " ".join(str(extra.get("message") or "").split()),
            "cwe": metadata.get("cwe", ""),
            "category": metadata.get("category", ""),
            "end_line": int((match.get("end") or {}).get("line") or 0),
            # Deliberately NOT extra["lines"]: that is the matched source text, and a
            # finding is often the one place a hardcoded secret would get copied into
            # a report. Same discipline as stage_secrets and hostconfig.
        },
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point, so a human can run the same scan the harness runs."""
    import argparse

    ap = argparse.ArgumentParser(description="Scan source with our pinned Semgrep rules.")
    ap.add_argument("--project", required=True, help="directory to scan")
    ap.add_argument("--asset-id", default="localhost")
    ap.add_argument(
        "--rules", default=None, help="rules directory (default: the rules shipped with fixladder)"
    )
    ap.add_argument("--path", action="append", dest="paths", help="limit to this path; repeatable")
    args = ap.parse_args(list(argv) if argv is not None else None)

    try:
        result = scan_source(
            args.project, asset_id=args.asset_id, rules_dir=args.rules, paths=args.paths
        )
    except SastUnavailable as exc:
        print(f"SCAN FAILED (not clean): {exc}", file=sys.stderr)
        return 2  # distinct from "ran and found nothing"

    for f in result.findings:
        loc = f.location
        print(f"{f.severity:8} {loc['file']}:{loc['line']}  {f.rule_id}")
        print(f"         {f.detail['why']}")

    print(
        f"\n{len(result.findings)} finding(s) across {len(result.scanned)} file(s). "
        f"semgrep {result.semgrep_version}, ruleset {result.rules_hash}."
    )
    if not result.complete:
        print(f"WARNING: {len(result.incomplete)} file(s) or rule(s) could not be processed.")
        print("This scan is INCOMPLETE. Do not read it as clean.")
    return 0


__all__ = [
    "SEVERITY_MAP",
    "SastResult",
    "SastUnavailable",
    "normalise_check_id",
    "rules_fingerprint",
    "scan_source",
    "semgrep_executable",
]


if __name__ == "__main__":
    sys.exit(main())
