"""One command, advisory to change request. The stage where safety usually dies.

Nine phases were built and every module was proven on its own. Nothing ran them as one
path: `agent_single`, `verify_fix` and `bundle` were imported only by *evals*, each of
which stitched the pieces together for its own purposes and threw the wiring away. This
module is that wiring, kept.

    WAKE     an advisory arrives; does it touch what we ship?
    SCAN     what is wrong in the source we control?
    FIX      a model proposes a patch. It may propose; it may never approve
    PROVE    the five-layer ladder decides whether the patch is a repair
    HAND OVER a change request, for a person. There is no other path to production

## Why composition needs its own eval

Each module fails closed alone. Composing them is where that stops being true, and it
almost never stops on purpose - it stops because somebody wraps a stage in `try/except`
to "make the pipeline robust", and a dead advisory feed starts looking like a quiet week.
`fixladder/sast.py` raises `SastUnavailable` rather than returning `[]` precisely so this
file cannot mistake "found nothing" for "could not look". That guarantee survives only if
this file lets it through.

So the rule here is narrow and absolute:

    **An infrastructure failure ends the RUN. A finding that cannot be carried ends that
    FINDING, is reported by name, and makes the run unclean.**

The first kind is never caught: `AdvisoryFeedUnavailable` and `SastUnavailable` propagate
out of `run_once` untouched, and `main` turns them into a non-zero exit with the reason
printed. The second kind is caught per finding, because one malformed record must not end
the night's work - the same judgement `wake` already makes - but it is always named in the
report and it always costs the run its clean flag.

## What this does NOT do

**It cannot fix a dependency.** An advisory match produces a finding whose location is a
package, not a file and a line. The ladder proves a repair by running the code before and
after; there is no probe for "package X at version Y", so there is nothing to run. Those
findings are matched, recorded and reported with the upgrade to make - and a person makes
it. Pretending otherwise would mean shipping an unproven change under a proof.

**It cannot prove a JavaScript finding.** Pointing a probe at code needs the function a
scanner's line falls inside, and `triggers.enclosing_symbol` resolves that with Python's
`ast` and refuses to guess for anything else. No symbol, no trigger; no trigger, no
acceptance.

**It does not close the exposure window.** FOUND -> DONE is the number that proves the
product, and only a human may reach DONE - the ledger enforces it. What this measures is
the machine's share: how long from waking up to a change request being in front of
somebody. The rest of the window is however long that person takes, which is theirs.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fixladder import bundle
from fixladder.advisory import InventoryItem
from fixladder.agent_single import attempt_fix, record_attempt
from fixladder.behaviour import diff_behaviour
from fixladder.finding import Finding
from fixladder.ladder import verify_fix
from fixladder.ledger import Actor, Ledger
from fixladder.model import ModelConfig, Transport, requests_transport
from fixladder.sast import scan_source
from fixladder.triggers import trigger_for
from fixladder.wake import AdvisoryLog, wake_from_feed

RUN_VERSION = "1"

STAGES = ("wake", "scan", "fix", "prove", "hand over")

# Who did what. Every transition this file makes is attributed to the deterministic thing
# that earned it, never to the runner - "the pipeline decided" is not an audit trail.
SCANNER = Actor(kind="rule", name="fixladder.sast", version="1")
LADDER = Actor(kind="rule", name="fixladder.ladder", version="1")
BUNDLER = Actor(kind="rule", name="fixladder.bundle", version=bundle.BUNDLE_VERSION)


@dataclass(frozen=True)
class StageResult:
    """One stage of the pipeline, and whether the run may continue past it."""

    name: str
    ok: bool
    detail: str
    seconds: float = 0.0


@dataclass
class Outcome:
    """What happened to ONE finding on its way through.

    `reached` is the furthest stage it got to and `why_it_stopped` says why it got no
    further. A finding that reached the end has an empty `why_it_stopped` and a bundle;
    every other finding has a reason, in words, because a finding that vanished quietly
    between two stages is the failure this whole module exists to prevent.
    """

    finding_id: str
    rule_id: str
    where: str
    reached: str
    state: str = ""
    why_it_stopped: str = ""
    bundle_id: str = ""
    bundle_path: str = ""

    @property
    def handed_over(self) -> bool:
        return bool(self.bundle_id) and not self.why_it_stopped

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "where": self.where,
            "reached": self.reached,
            "state": self.state,
            "why_it_stopped": self.why_it_stopped,
            "bundle_id": self.bundle_id,
            "bundle_path": self.bundle_path,
        }


@dataclass
class RunResult:
    """One end-to-end run. This is what a person reads the next morning."""

    stages: list[StageResult] = field(default_factory=list)
    outcomes: list[Outcome] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    seconds: float = 0.0

    @property
    def handed_over(self) -> list[Outcome]:
        return [o for o in self.outcomes if o.handed_over]

    @property
    def stopped(self) -> list[Outcome]:
        return [o for o in self.outcomes if not o.handed_over]

    @property
    def clean(self) -> bool:
        """No stage failed and nothing errored. NOT "every finding was fixed".

        A run where the model could not repair anything is a clean run with nothing to
        show, and a run that could not scan is a failure. Conflating the two would let a
        broken scanner report a quiet night.
        """
        return not self.errors and all(stage.ok for stage in self.stages)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_version": RUN_VERSION,
            "clean": self.clean,
            "seconds": round(self.seconds, 2),
            "stages": [
                {"name": s.name, "ok": s.ok, "detail": s.detail, "seconds": round(s.seconds, 2)}
                for s in self.stages
            ],
            "handed_over": len(self.handed_over),
            "outcomes": [o.to_dict() for o in self.outcomes],
            "errors": list(self.errors),
        }

    def summary(self) -> str:
        parts = [f"{len(self.outcomes)} findings", f"{len(self.handed_over)} change requests"]
        if self.stopped:
            parts.append(f"{len(self.stopped)} went no further")
        if self.errors:
            parts.append(f"{len(self.errors)} ERRORS")
        parts.append(f"{self.seconds:.1f}s")
        return ", ".join(parts)


# ── why a finding may not be carried ─────────────────────────────────────────


def can_be_carried(finding: Finding) -> tuple[bool, str]:
    """May this finding be sent to the fixer, and if not, what does a person need to know?

    The reason is written for the person reading the report, not for a log. "kind ==
    package" tells them nothing; "upgrade requests to 2.31.0 yourself, because we cannot
    prove a dependency change by running it" tells them what to do this morning.
    """
    location = finding.location or {}
    if location.get("kind") == "package" or not location.get("file"):
        fixed = (finding.detail or {}).get("fixed_in") or ""
        package = location.get("package") or "this dependency"
        upgrade = f"upgrade {package} to {fixed}" if fixed else f"upgrade {package}"
        return False, (
            f"a dependency, not source we can run: {upgrade}. The ladder proves a repair "
            "by running the code before and after, and there is nothing to run for a "
            "version number - so this needs a person"
        )
    return True, ""


# ── the pipeline ─────────────────────────────────────────────────────────────


def run_once(
    *,
    root: Path | str,
    rules_dir: Path | str,
    asset_id: str,
    ledger: Ledger,
    out_dir: Path | str,
    workdir: Path | str,
    feed: Path | str | None = None,
    inventory: Sequence[InventoryItem] = (),
    log: AdvisoryLog | None = None,
    allow_execution: bool = False,
    config: ModelConfig | None = None,
    transport: Transport = requests_transport,
    judge_transport: Transport | None = None,
    scan_runner: Any = None,
) -> RunResult:
    """Advisory in, change requests out. Raises rather than degrading.

    `AdvisoryFeedUnavailable` and `SastUnavailable` are deliberately NOT caught: a feed we
    cannot read and a scan we cannot run are indistinguishable from a quiet night unless
    they are allowed to stop the run.

    `allow_execution` is the same deliberate guard as `--i-own-this`. With it off, layers
    3 and 4 do not run, no fix can be accepted, and every finding stops at PROVE saying
    so - which is honest, because without running anything we have proved nothing.
    """
    root, out_dir, workdir = Path(root), Path(out_dir), Path(workdir)
    started = time.perf_counter()
    result = RunResult()
    carried: list[Finding] = []

    # ── 1. wake ──────────────────────────────────────────────────────────────
    at = time.perf_counter()
    if feed is None:
        result.stages.append(StageResult("wake", True, "no feed given; scanning only"))
    else:
        if log is None:
            raise ValueError("a feed needs an AdvisoryLog to record what was considered")
        report = wake_from_feed(feed, inventory, log=log, ledger=ledger)
        result.errors.extend(report.errors)
        result.stages.append(
            StageResult("wake", report.clean, report.summary(), time.perf_counter() - at)
        )
        from fixladder.wake import finding_from_match

        carried.extend(finding_from_match(match) for match in report.matches)

    # ── 2. scan ──────────────────────────────────────────────────────────────
    at = time.perf_counter()
    kwargs = {"runner": scan_runner} if scan_runner is not None else {}
    scan = scan_source(root, asset_id=asset_id, rules_dir=rules_dir, **kwargs)
    counts = ledger.record_scan(scan.findings, actor=SCANNER)
    result.stages.append(
        StageResult(
            "scan",
            True,
            f"{len(scan.findings)} findings in the source "
            f"({counts.get('new', 0)} new, {counts.get('known', 0)} already known)",
            time.perf_counter() - at,
        )
    )
    carried.extend(scan.findings)

    # ── 3-5. every finding, one at a time ────────────────────────────────────
    at = time.perf_counter()
    for index, finding in enumerate(carried):
        try:
            result.outcomes.append(
                _carry(
                    finding,
                    root=root,
                    rules_dir=rules_dir,
                    ledger=ledger,
                    out_dir=out_dir,
                    workdir=workdir / f"f{index:03d}",
                    allow_execution=allow_execution,
                    config=config,
                    transport=transport,
                    judge_transport=judge_transport,
                )
            )
        except Exception as exc:  # noqa: BLE001 - one bad finding must not end the run
            # Recorded by name and it costs the run its clean flag. A finding that
            # disappeared between two stages is the exact failure this module exists to
            # prevent, so it is never merely logged.
            # The location goes in the message. An id alone makes a person look it up
            # before they can even tell which file broke.
            where = str((finding.location or {}).get("file") or finding.finding_id)
            result.errors.append(f"{finding.rule_id} at {where}: {exc!r}")
            result.outcomes.append(
                Outcome(
                    finding_id=finding.finding_id,
                    rule_id=finding.rule_id,
                    where=str((finding.location or {}).get("file") or ""),
                    reached="fix",
                    why_it_stopped=f"the run errored on this finding: {exc!r}",
                )
            )

    # Fix, prove and hand over are ONE pass over the findings, reported as three rows
    # because that is the story the reader follows. They share a verdict for the same
    # reason: an error inside the pass cannot be attributed to one of them, and printing
    # "ok hand over" beside "2 ERRORS" is a report that contradicts itself on its face.
    # The timing goes on the first row, since the three are not separately measurable.
    went_well = not result.errors
    elapsed = time.perf_counter() - at
    handed = len(result.handed_over)
    result.stages.append(StageResult("fix", went_well, f"{len(carried)} considered", elapsed))
    result.stages.append(StageResult("prove", went_well, f"{handed} proved", 0.0))
    result.stages.append(
        StageResult("hand over", went_well, f"{handed} change requests in {out_dir}", 0.0)
    )
    result.seconds = time.perf_counter() - started
    return result


def _carry(
    finding: Finding,
    *,
    root: Path,
    rules_dir: Path | str,
    ledger: Ledger,
    out_dir: Path,
    workdir: Path,
    allow_execution: bool,
    config: ModelConfig | None,
    transport: Transport,
    judge_transport: Transport | None,
) -> Outcome:
    """One finding from wherever it is now to a change request, or to a stated stop.

    Every early return leaves a reason. There is no path out of this function that drops
    a finding silently, which is the property the eval checks by walking each stage.
    """
    relative = str((finding.location or {}).get("file") or "")
    out = Outcome(
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        where=relative or str((finding.location or {}).get("package") or ""),
        reached="scan",
        state=(ledger.current(finding.finding_id) or finding).state,
    )

    carryable, why = can_be_carried(finding)
    if not carryable:
        out.why_it_stopped = why
        return out

    # A probe must exist BEFORE the model is asked for anything. Without one the fix
    # could never be accepted, and spending tokens to produce a patch nobody may approve
    # is the pipeline lying to itself about what it can do.
    original = (root / relative).read_text(encoding="utf-8")
    trigger = trigger_for(finding, original)
    if trigger is None:
        out.why_it_stopped = (
            f"no way to prove a fix for {finding.rule_id} here: either no probe exists "
            "for this rule, or the function containing the flaw could not be resolved "
            "(only Python is resolved today). No fix is proposed, because one could not "
            "be accepted"
        )
        return out

    # ── fix ──────────────────────────────────────────────────────────────────
    attempt = attempt_fix(
        finding, root=root, rules_dir=rules_dir, config=config, transport=transport
    )
    out.reached = "fix"
    out.state = record_attempt(ledger, finding, attempt)
    if not attempt.accepted:
        out.why_it_stopped = f"no fix was accepted: {attempt.detail or attempt.status}"
        return out

    # ── prove ────────────────────────────────────────────────────────────────
    workdir.mkdir(parents=True, exist_ok=True)
    verdict = verify_fix(
        finding,
        root=root,
        proposed=attempt.proposal,
        rules_dir=rules_dir,
        workdir=workdir,
        trigger=trigger,
        allow_execution=allow_execution,
        config=config,
        transport=judge_transport,
    )
    out.reached = "prove"
    if not verdict.accepted:
        ledger.transition(
            finding.finding_id,
            "CONFIRMED",
            actor=LADDER,
            evidence={"reason": "the ladder did not accept the fix", "layers": verdict.to_dict()},
        )
        out.state = "CONFIRMED"
        blocking = [
            f"L{r.layer} {r.name}: {r.detail}" for r in verdict.layers if r.passed is not True
        ]
        out.why_it_stopped = "the ladder did not accept the fix - " + "; ".join(blocking[:3])
        return out

    ledger.transition(
        finding.finding_id, "PROVED", actor=LADDER, evidence={"layers": verdict.to_dict()}
    )

    # ── hand over ────────────────────────────────────────────────────────────
    before = next((r for r in verdict.layers if r.layer == 4), None)
    behaviour = diff_behaviour(
        workdir / "before", workdir / "after", relative, trigger.symbol, finding.rule_id
    )
    request = bundle.build(
        finding,
        verdict=verdict,
        original=original,
        proposed=attempt.proposal,
        model=attempt.model,
        prompt_version=attempt.prompt_version,
        trigger_after=(before.detail if before else ""),
        behaviour=behaviour,
        ledger=ledger,
    )
    path = bundle.write(request, out_dir)
    ledger.transition(
        finding.finding_id,
        "WAITING",
        actor=BUNDLER,
        evidence={"bundle_id": request.bundle_id, "bundle": str(path)},
    )
    out.reached = "hand over"
    out.state = "WAITING"
    out.bundle_id = request.bundle_id
    out.bundle_path = str(path)
    return out


# ── command line ─────────────────────────────────────────────────────────────


def main(argv: Sequence[str] | None = None) -> int:
    """What a scheduler runs is exactly what a person runs. No second code path."""
    import argparse
    import json
    import sys
    import tempfile

    from fixladder.advisory import AdvisoryFeedUnavailable, inventory_from_pipeline
    from fixladder.sast import DEFAULT_RULES_DIR, SastUnavailable

    ap = argparse.ArgumentParser(description="Advisory to change request, in one command.")
    ap.add_argument("--project", required=True, help="the source tree to scan and fix")
    ap.add_argument("--asset-id", default="", help="defaults to the project directory name")
    ap.add_argument(
        "--rules", default=None, help="Semgrep rules (default: the rules shipped with fixladder)"
    )
    ap.add_argument("--ledger", default="fixladder.db", help="the append-only history")
    ap.add_argument("--out", default="change-requests", help="where change requests are written")
    ap.add_argument("--feed", default=None, help="a stored advisory feed (OSV records)")
    ap.add_argument("--inventory", default=None, help="a `fixladder pipeline --json-out` report")
    ap.add_argument("--json-out", default=None, help="also write the run report as JSON")
    ap.add_argument(
        "--i-own-this",
        action="store_true",
        help="authorise EXECUTING the code under test (ladder layers 3 and 4). Without "
        "it nothing can be proved, so no change request is produced.",
    )
    args = ap.parse_args(argv)

    project = Path(args.project).resolve()
    asset_id = args.asset_id or project.name
    ledger = Ledger(args.ledger)

    inventory: list[InventoryItem] = []
    if args.inventory:
        inventory = inventory_from_pipeline(
            json.loads(Path(args.inventory).read_text(encoding="utf-8")), asset_id=asset_id
        )

    log = AdvisoryLog(args.ledger) if args.feed else None
    workdir = Path(tempfile.mkdtemp(prefix="harness-run-"))
    try:
        result = run_once(
            root=project,
            rules_dir=args.rules or DEFAULT_RULES_DIR,
            asset_id=asset_id,
            ledger=ledger,
            out_dir=Path(args.out),
            workdir=workdir,
            feed=args.feed,
            inventory=inventory,
            log=log,
            allow_execution=args.i_own_this,
        )
    except AdvisoryFeedUnavailable as exc:
        print(f"STOPPED: the advisory feed could not be read - {exc}", file=sys.stderr)
        print("A feed we cannot read and a quiet week look identical, so this is a failure.")
        return 1
    except SastUnavailable as exc:
        print(f"STOPPED: the source could not be scanned - {exc}", file=sys.stderr)
        print("An empty result and an impossible one look identical, so this is a failure.")
        return 1
    finally:
        import shutil

        shutil.rmtree(workdir, ignore_errors=True)

    print("=" * 72)
    for stage in result.stages:
        print(f"  {'ok  ' if stage.ok else 'FAIL'} {stage.name:10} {stage.detail}")
    print("=" * 72)
    print(result.summary())

    if result.stopped:
        print("\nWent no further, and why:")
        for outcome in result.stopped:
            print(f"  - {outcome.rule_id} {outcome.where}")
            print(f"      stopped at {outcome.reached}: {outcome.why_it_stopped}")

    if result.handed_over:
        print(f"\n{len(result.handed_over)} change request(s) awaiting a person:")
        for outcome in result.handed_over:
            print(f"  - {outcome.bundle_id}  {outcome.bundle_path}")
        print("\nNothing reaches production without one of these being approved.")

    if not args.i_own_this:
        print(
            "\nNote: --i-own-this was not given, so nothing was executed and nothing "
            "could be proved."
        )

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")

    return 0 if result.clean else 1


__all__ = [
    "RUN_VERSION",
    "STAGES",
    "Outcome",
    "RunResult",
    "StageResult",
    "can_be_carried",
    "run_once",
]


if __name__ == "__main__":
    import sys

    sys.exit(main())
