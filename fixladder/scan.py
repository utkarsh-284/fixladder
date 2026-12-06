"""`fixladder scan PATH`: every deterministic check, one report, three files.

    fixladder scan .
    fixladder scan . --fail-on high              # exit 1 if anything high or worse is found
    fixladder scan . --url https://app.example.com --i-own-this

Stages, in order:

  1. risk data   EPSS and KEV from the cache `fixladder fetch` fills. Missing: stop here.
  2. dependencies  manifests -> OSV.dev -> advisories
  3. secrets     credentials written into files (git-tracked files inside a repository)
  4. source      our pinned Semgrep rules
  5. live        HTTP headers of a site you own. Only with --url AND --i-own-this
  6. ranking     the backtested EPSS/KEV ranking of the dependency advisories

Writes `report.md` (for people), `scan.json` (for machines, and for `fixladder run
--inventory`) and `scan.sarif` (for GitHub's Security tab) into --out-dir.

## Exit codes (decision D3, 2 December 2026)

  0  every stage that was asked for ran
  1  only with --fail-on: a finding at or above that severity exists
  2  a stage could not run, or ran incompletely. Wins over 1.

A stage that could not run is never shown as clean. Its row in the report says FAILED,
the verdict says the report is incomplete, and the exit code is 2. A stage that was simply
not asked for (live checks without --url) is "skipped" and does not count against the run.

Semgrep's per-file parse errors are the one partial result that does NOT make the run exit
2: the rest of the tree was scanned, and real repositories nearly always contain a file
Semgrep cannot parse. They are listed in the report under "Gaps" by file name instead.
An OSV response that came back short DOES exit 2, because whole packages went unchecked.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fixladder import security_pipeline as sp
from fixladder.adapters import findings_from_pipeline
from fixladder.finding import Finding
from fixladder.plainly import plain_for
from fixladder.riskdata import STALE_AFTER_DAYS, RiskDataStatus, require
from fixladder.sarif import to_sarif
from fixladder.sast import SastResult, SastUnavailable, scan_source

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_COULD_NOT_RUN = 2

SEVERITY_ORDER = ["low", "medium", "high", "critical"]
BAND = {0: "CONFIRMED EXPLOITED", 1: "DO FIRST", 2: "THEN", 3: "ROUTINE", 4: "BUILD TOOLING"}


@dataclass
class Stage:
    name: str
    status: str  # "ran" | "failed" | "incomplete" | "skipped"
    detail: str = ""

    @property
    def counts_as_failure(self) -> bool:
        return self.status in ("failed", "incomplete")


@dataclass
class ScanResult:
    project: str
    root: Path
    stages: list[Stage]
    risk: RiskDataStatus
    findings: list[Finding] = field(default_factory=list)
    pipeline: dict[str, Any] = field(default_factory=dict)
    sast: SastResult | None = None

    @property
    def complete(self) -> bool:
        return not any(s.counts_as_failure for s in self.stages)

    def at_or_above(self, severity: str) -> list[Finding]:
        floor = SEVERITY_ORDER.index(severity)
        return [
            f
            for f in self.findings
            if f.severity in SEVERITY_ORDER and SEVERITY_ORDER.index(f.severity) >= floor
        ]


def _version() -> str:
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("fixladder")
    except PackageNotFoundError:
        return "unknown"


def _repo_prefix(root: Path) -> str:
    """The scanned folder's path inside its git repository, or "" outside one."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--show-prefix"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


# ── the scan ─────────────────────────────────────────────────────────────────


def run_scan(
    root: Path | str,
    *,
    cache_dir: Path | str | None = None,
    rules_dir: Path | str | None = None,
    url: str | None = None,
    i_own_this: bool = False,
    dependencies: Callable[[Path], dict] = sp.stage_dependencies,
    secrets: Callable[[Path], dict] = sp.stage_secrets,
    source: Callable[..., SastResult] = scan_source,
    live: Callable[[str], dict] = sp.stage_live,
    load_scoring: Callable[[Path], tuple[dict, dict]] = sp.load_scoring,
) -> ScanResult:
    """Run every stage. Raises RiskDataMissing before scanning anything if EPSS/KEV are absent.

    The stage functions are parameters so tests can run the whole command offline.
    """
    base = Path(root)
    risk = require(cache_dir)  # raises RiskDataMissing: ranking without it is not allowed
    asset_id = base.resolve().name
    stages: list[Stage] = []

    # 2. dependencies
    deps: dict[str, Any] = {"sources": [], "package_count": 0, "findings": []}
    try:
        deps = dependencies(base)
        if deps.get("incomplete_batches"):
            stages.append(
                Stage(
                    "dependencies",
                    "incomplete",
                    f"{len(deps['incomplete_batches'])} OSV batch(es) came back short; "
                    "some packages were not checked",
                )
            )
        else:
            stages.append(
                Stage(
                    "dependencies",
                    "ran",
                    f"{deps['package_count']} packages in {len(deps['sources'])} manifest(s), "
                    f"{len(deps['findings'])} advisories",
                )
            )
    except Exception as exc:  # network down, OSV error: the stage did not run
        stages.append(Stage("dependencies", "failed", f"{type(exc).__name__}: {exc}"))

    # 3. secrets
    secret_out: dict[str, Any] = {"secret_hits": [], "files_scanned": 0, "notes": []}
    try:
        secret_out = secrets(base)
        where = "git-tracked files" if secret_out.get("git_repo") else "files on disk"
        stages.append(
            Stage(
                "secrets",
                "ran",
                f"{secret_out['files_scanned']} {where}, "
                f"{len(secret_out['secret_hits'])} possible secret(s)",
            )
        )
    except Exception as exc:
        stages.append(Stage("secrets", "failed", f"{type(exc).__name__}: {exc}"))

    # 4. source
    sast_result: SastResult | None = None
    try:
        sast_result = source(base, asset_id=asset_id, rules_dir=rules_dir)
        gaps = ""
        if not sast_result.complete:
            gaps = f", {len(sast_result.incomplete)} file(s) could not be parsed"
        stages.append(
            Stage(
                "source",
                "ran",
                f"{len(sast_result.findings)} finding(s) in {len(sast_result.scanned)} file(s), "
                f"semgrep {sast_result.semgrep_version}{gaps}",
            )
        )
    except SastUnavailable as exc:
        stages.append(Stage("source", "failed", str(exc)))

    # 5. live (opt-in, twice over)
    live_out = None
    if url and i_own_this:
        try:
            live_out = live(url)
            stages.append(Stage("live", "ran", f"{url}: reachable={live_out.get('reachable')}"))
        except Exception as exc:
            stages.append(Stage("live", "failed", f"{type(exc).__name__}: {exc}"))
    elif url:
        stages.append(Stage("live", "skipped", "--url given without --i-own-this"))
    else:
        stages.append(Stage("live", "skipped", "not requested (needs --url and --i-own-this)"))

    # 6. ranking
    actions: list[dict[str, Any]] = []
    deps_ran = any(s.name == "dependencies" and s.status != "failed" for s in stages)
    if deps_ran:
        epss_map, kev_map = load_scoring(risk.cache_dir)
        actions = sp.build_actions(deps["findings"], epss_map, kev_map, live_out)
        stages.append(Stage("ranking", "ran", f"{len(actions)} upgrade action(s)"))
    else:
        stages.append(Stage("ranking", "failed", "no dependency results to rank"))

    pipeline = {"deps": deps, "secrets": secret_out, "live": live_out, "actions": actions}
    epss_date = (risk.meta.get("epss") or {}).get("score_date")
    findings = findings_from_pipeline(pipeline, asset_id=asset_id, epss_snapshot=epss_date)
    if sast_result is not None:
        findings.extend(sast_result.findings)
    for finding in findings:
        finding.validate()

    return ScanResult(
        project=asset_id,
        root=base,
        stages=stages,
        risk=risk,
        findings=findings,
        pipeline=pipeline,
        sast=sast_result,
    )


# ── writing it down ──────────────────────────────────────────────────────────


def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def render_report(result: ScanResult, *, fail_on: str | None = None) -> str:
    """report.md. Markdown for a person; every row traces to a file, a line or a package."""
    by_source: dict[str, list[Finding]] = {}
    for f in result.findings:
        by_source.setdefault(f.source, []).append(f)

    lines: list[str] = []
    add = lines.append
    add(f"# fixladder report: {result.project}\n")
    add(
        f"Generated {datetime.now(UTC):%Y-%m-%d %H:%M} UTC by fixladder {_version()}. "
        f"Risk data: {result.risk.describe().split(', in ')[0]}.\n"
    )

    if not result.complete:
        failed = ", ".join(s.name for s in result.stages if s.counts_as_failure)
        add(
            f"> **INCOMPLETE.** These checks could not run fully: {failed}. This report is "
            "not a clean bill of health; anything those checks would have found is missing.\n"
        )
    if result.risk.stale:
        add(
            f"> **Old risk data.** EPSS and KEV are more than {STALE_AFTER_DAYS} days old. "
            "Run `fixladder fetch` and scan again.\n"
        )

    add("## What ran\n")
    add("| Check | Status | Result |")
    add("|---|---|---|")
    for s in result.stages:
        status = s.status.upper() if s.counts_as_failure else s.status
        add(f"| {s.name} | {status} | {_cell(s.detail)} |")
    add("")

    counts = {sev: 0 for sev in reversed(SEVERITY_ORDER)}
    for f in result.findings:
        if f.severity in counts:
            counts[f.severity] += 1
    add("## Summary\n")
    add("| Severity | Findings |")
    add("|---|---|")
    for sev, n in counts.items():
        add(f"| {sev} | {n} |")
    add("")
    if fail_on:
        hits = len(result.at_or_above(fail_on))
        add(f"`--fail-on {fail_on}`: {hits} finding(s) at or above it.\n")

    deps = by_source.get("osv", [])
    if deps:
        add("## Dependencies to upgrade\n")
        add("Ranked by real-world risk: confirmed exploitation first, then likelihood (EPSS).\n")
        add("| Rank | Package | Installed | Upgrade to | CVEs | Max EPSS | Why |")
        add("|---|---|---|---|---|---|---|")
        ordered = sorted(deps, key=lambda f: (f.detail.get("rank", 9), -(f.epss or 0)))
        for f in ordered:
            d, loc = f.detail, f.location
            epss = f"{f.epss:.3f}" if f.epss is not None else "-"
            why = d.get("why") or d.get("context") or ""  # the ranking's own reason
            add(
                f"| {BAND.get(d.get('rank'), '?')} | {d.get('ecosystem')}/{loc['package']} | "
                f"{loc['version']} | {d.get('upgrade_to')} | {d.get('n_cves')} | {epss} | "
                f"{_cell(why)} |"
            )
        add("")

    code = sorted(
        by_source.get("semgrep", []),
        key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.location["file"], f.location["line"]),
    )
    if code:
        add("## Flaws in the source code\n")
        add("| Severity | Where | Rule | What it is |")
        add("|---|---|---|---|")
        for f in code:
            plain = plain_for(f.rule_id)
            what = plain.headline if plain else f.detail.get("why", "")
            add(
                f"| {f.severity} | `{f.location['file']}:{f.location['line']}` | "
                f"`{f.rule_id}` | {_cell(what)} |"
            )
        add("")

    secrets = by_source.get("secrets", [])
    if secrets:
        add("## Possible secrets\n")
        add("The values are never shown. Treat each as known to others: revoke it first.\n")
        add("| Where | Type |")
        add("|---|---|")
        for f in secrets:
            loc = f.location
            add(f"| `{loc['file']}:{loc['line']}` | {f.detail.get('secret_type')} |")
        add("")

    live_findings = by_source.get("live", [])
    if live_findings:
        add("## Live site\n")
        for f in live_findings:
            add(f"- {f.severity}: `{f.rule_id}`")
        add("")

    add("## Gaps and limits\n")
    add(
        "- A finding means the flawed code or package is present. Whether an attacker can "
        "reach it is not computed (`reachable` is left empty, never guessed)."
    )
    add(
        "- Secrets are found by pattern. A secret in an unusual format, or in a file git "
        "does not track, is not seen."
    )
    if result.sast is not None and not result.sast.complete:
        files = sorted({str(e.get("path") or e.get("file") or "?") for e in result.sast.incomplete})
        add(f"- Semgrep could not parse {len(files)} file(s): {', '.join(files[:10])}")
    if not any(s.name == "live" and s.status == "ran" for s in result.stages):
        add("- No live site was checked.")
    add("")
    return "\n".join(lines)


def write_outputs(result: ScanResult, out_dir: Path, *, fail_on: str | None = None) -> list[Path]:
    """report.md, scan.json and scan.sarif. Returns the paths written."""
    out_dir.mkdir(parents=True, exist_ok=True)
    report = out_dir / "report.md"
    report.write_text(render_report(result, fail_on=fail_on), encoding="utf-8")

    doc = {
        "fixladder": _version(),
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "project": result.project,  # the folder name only: never this machine's path
        "complete": result.complete,
        "stages": [s.__dict__ for s in result.stages],
        "risk_data": {
            "downloaded_at": result.risk.downloaded_at,
            "stale": result.risk.stale,
            "epss": result.risk.meta.get("epss"),
            "kev": result.risk.meta.get("kev"),
        },
        # The pipeline's own shape, so `fixladder run --inventory scan.json` keeps working.
        **result.pipeline,
        "source": None
        if result.sast is None
        else {
            "rules_hash": result.sast.rules_hash,
            "semgrep_version": result.sast.semgrep_version,
            "files_scanned": len(result.sast.scanned),
            "incomplete": result.sast.incomplete,
        },
        "findings": [f.to_dict() for f in result.findings],
    }
    data = out_dir / "scan.json"
    data.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")

    log, _ = to_sarif(
        result.findings,
        root=result.root,
        sources=result.pipeline["deps"].get("sources") or [],
        tool_version=_version(),
        uri_prefix=_repo_prefix(result.root),
    )
    sarif = out_dir / "scan.sarif"
    sarif.write_text(json.dumps(log, indent=2), encoding="utf-8")
    return [report, data, sarif]


def exit_code(result: ScanResult, fail_on: str | None) -> int:
    if not result.complete:
        return EXIT_COULD_NOT_RUN
    if fail_on and result.at_or_above(fail_on):
        return EXIT_FINDINGS
    return EXIT_OK


# ── command line ─────────────────────────────────────────────────────────────


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    from fixladder.riskdata import RiskDataMissing

    ap = argparse.ArgumentParser(
        description="Scan a project: dependencies, secrets, source code, and a ranked report."
    )
    ap.add_argument("path", help="the project folder to scan")
    ap.add_argument("--out-dir", default="fixladder-report", help="default: ./fixladder-report")
    ap.add_argument(
        "--fail-on",
        choices=SEVERITY_ORDER,
        default=None,
        help="exit 1 if any finding is at or above this severity (default: never)",
    )
    ap.add_argument("--url", default=None, help="a live site to check (needs --i-own-this)")
    ap.add_argument("--i-own-this", action="store_true", help="confirm you own or may test --url")
    ap.add_argument("--rules", default=None, help="Semgrep rules (default: shipped with fixladder)")
    ap.add_argument("--cache-dir", default=None, help="risk data cache (default: per-user)")
    args = ap.parse_args(list(argv) if argv is not None else None)

    root = Path(args.path)
    if not root.is_dir():
        print(f"fixladder scan: not a folder: {root}", file=sys.stderr)
        return EXIT_COULD_NOT_RUN

    print(f"fixladder scan: {root.resolve().name}")
    try:
        result = run_scan(
            root,
            cache_dir=args.cache_dir,
            rules_dir=args.rules,
            url=args.url,
            i_own_this=args.i_own_this,
        )
    except RiskDataMissing as exc:
        print(f"CANNOT RANK: {exc}", file=sys.stderr)
        return EXIT_COULD_NOT_RUN

    for s in result.stages:
        print(
            f"  {s.name:<13}{s.status.upper() if s.counts_as_failure else s.status:<11}{s.detail}"
        )
    if result.risk.stale:
        print(f"  WARNING: risk data is older than {STALE_AFTER_DAYS} days. Run `fixladder fetch`.")
    try:
        written = write_outputs(result, Path(args.out_dir), fail_on=args.fail_on)
    except OSError as exc:
        # The scan ran, but nobody can read a result that was never written: exit 2, in a line.
        print(f"CANNOT WRITE THE REPORT to {args.out_dir}: {exc.strerror or exc}", file=sys.stderr)
        print("Choose a folder you can write to with --out-dir.", file=sys.stderr)
        return EXIT_COULD_NOT_RUN
    for path in written:
        print(f"  wrote {path}")

    code = exit_code(result, args.fail_on)
    if code == EXIT_COULD_NOT_RUN:
        print("INCOMPLETE: at least one check could not run. Exit 2. See report.md.")
    elif code == EXIT_FINDINGS:
        n = len(result.at_or_above(args.fail_on))
        print(f"{n} finding(s) at or above --fail-on {args.fail_on}. Exit 1.")
    else:
        print(f"{len(result.findings)} finding(s). Every requested check ran.")
    return code


if __name__ == "__main__":
    sys.exit(main())
