#!/usr/bin/env python3
"""Eval E2 - can a finding's whole life be rebuilt from what we stored?

Phase 2's gate, from IMPLEMENTATION-PLAN.md 6b.
Pass mark: exact match on replay, and the exposure window computable from events alone.

    python scripts/eval_phase2.py

Exit 0 = pass. Exit 1 = fail, and the output says which check and why.

Runs against a real on-disk database in a temp directory, closed and reopened between
writes and reads. An in-memory ledger would pass every check here while proving nothing
about whether history actually survives a restart - which is the entire point.
"""

from __future__ import annotations

import pathlib
import shutil
import sys
import tempfile
from datetime import UTC, datetime, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fixladder.finding import Finding, Provenance  # noqa: E402
from fixladder.ledger import (  # noqa: E402
    LEGAL_TRANSITIONS,
    Actor,
    IllegalTransition,
    Ledger,
    LedgerError,
)

Result = tuple[bool, str]

RULE = Actor(kind="rule", name="security_pipeline.build_actions", version="1")
MODEL = Actor(kind="model", name="qwen3.6-27b", version="2026-08")
HUMAN = Actor(kind="human", name="utkarsh")

FULL_WALK = [
    ("CONFIRMED", MODEL),
    ("FIX_PROPOSED", MODEL),
    ("PROVED", RULE),
    ("WAITING", RULE),
    ("DONE", HUMAN),
]


class Clock:
    def __init__(self, start: datetime) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw: float) -> None:
        self.now = self.now + timedelta(**kw)


def sample(pkg: str = "requests") -> Finding:
    return Finding(
        source="osv",
        rule_id=f"dependency/PyPI/{pkg}",
        asset_id="sample-app",
        location={
            "kind": "package",
            "manifest": "requirements.txt",
            "package": pkg,
            "version": "2.25.0",
        },
        provenance=Provenance(scanner="eval", scanner_version="1", epss_snapshot="2026-08-01"),
        severity="high",
        epss=0.42,
    )


# ── 1. every state, and replay matches ───────────────────────────────────────


def check_full_lifecycle(db: pathlib.Path) -> Result:
    clock = Clock(datetime(2026, 4, 1, 9, 0, tzinfo=UTC))
    f = sample()
    with Ledger(db, clock=clock) as lg:
        lg.record_found(f, actor=RULE)
        for state, actor in FULL_WALK:
            clock.advance(hours=1)
            lg.transition(f.finding_id, state, actor=actor)

    # Reopened process-side: everything below reads from disk, not from memory.
    with Ledger(db) as lg:
        states = [e.to_state for e in lg.history(f.finding_id)]
        expected = ["FOUND", *[s for s, _ in FULL_WALK]]
        if states != expected:
            return False, f"history is {states}, expected {expected}"

        replayed = lg.replay(f.finding_id)
        projected = lg.current(f.finding_id)
        if replayed is None or projected is None:
            return False, "finding vanished after reopening the database"
        if replayed.to_dict() != projected.to_dict():
            return False, "replay disagrees with the projection"

    reached = set(states)
    unreached = sorted(set(LEGAL_TRANSITIONS) - reached)
    return True, (
        f"{len(states)} states walked and replayed exactly; "
        f"not exercised here: {unreached or 'none'}"
    )


# ── 2. the exposure window ───────────────────────────────────────────────────


def check_exposure_window(db: pathlib.Path) -> Result:
    clock = Clock(datetime(2026, 5, 1, 9, 0, tzinfo=UTC))
    quick, slow, open_one = sample("quick"), sample("slow"), sample("still-open")

    with Ledger(db, clock=clock) as lg:
        for f, gap in ((quick, 1), (slow, 24)):
            lg.record_found(f, actor=RULE)
            for state, actor in FULL_WALK:
                clock.advance(hours=gap)
                lg.transition(f.finding_id, state, actor=actor)
        lg.record_found(open_one, actor=RULE)
        lg.transition(open_one.finding_id, "CONFIRMED", actor=MODEL)

    with Ledger(db) as lg:
        w_quick = lg.exposure_window(quick.finding_id)
        w_slow = lg.exposure_window(slow.finding_id)
        w_open = lg.exposure_window(open_one.finding_id)

    if w_quick != timedelta(hours=5):
        return False, f"quick window is {w_quick}, expected 5h"
    if w_slow != timedelta(hours=120):
        return False, f"slow window is {w_slow}, expected 120h"
    if w_open is not None:
        return False, f"an open finding reported a window of {w_open} - it must be None"
    return True, f"quick {w_quick}, slow {w_slow}, open finding correctly None"


# ── 3. the auditor's question ────────────────────────────────────────────────


def check_state_at(db: pathlib.Path) -> Result:
    """ "What did you know on 12 April?" answered from stored data."""
    clock = Clock(datetime(2026, 4, 10, 9, 0, tzinfo=UTC))
    f = sample()
    with Ledger(db, clock=clock) as lg:
        lg.record_found(f, actor=RULE)
        clock.advance(days=3)
        lg.transition(f.finding_id, "CONFIRMED", actor=MODEL)
        clock.advance(days=10)
        lg.transition(f.finding_id, "FIX_PROPOSED", actor=MODEL)

    with Ledger(db) as lg:
        wanted = {
            "2026-04-05": None,
            "2026-04-12": "FOUND",
            "2026-04-20": "CONFIRMED",
            "2026-06-01": "FIX_PROPOSED",
        }
        for day, expect in wanted.items():
            got = lg.state_at(f.finding_id, datetime.fromisoformat(day).replace(tzinfo=UTC))
            if got != expect:
                return False, f"on {day} the ledger says {got!r}, expected {expect!r}"
    return True, "four dates answered correctly from events, after a reopen"


# ── 4. the projection is disposable ──────────────────────────────────────────


def check_projection_is_derived(db: pathlib.Path) -> Result:
    """Canonical vs derived, from docs/HARNESS-PRACTICES.md 11.

    Destroy the derived table completely. The events must rebuild it exactly.
    """
    findings = [sample(p) for p in ("alpha", "beta", "gamma")]
    with Ledger(db) as lg:
        lg.record_found(findings[0], actor=RULE)
        for state, actor in FULL_WALK:
            lg.transition(findings[0].finding_id, state, actor=actor)
        lg.record_found(findings[1], actor=RULE)
        lg.transition(findings[1].finding_id, "DISMISSED", actor=MODEL)
        lg.record_found(findings[2], actor=RULE)

        before = {f.finding_id: lg.current(f.finding_id).to_dict() for f in findings}
        if lg.verify_integrity():
            return False, "a freshly written ledger already fails its integrity check"

        lg._db.execute("DELETE FROM findings")
        lg._db.commit()
        problems = lg.verify_integrity()
        if not problems:
            return False, "integrity check did not notice a wiped projection"

        rebuilt = lg.rebuild_projection()
        after = {f.finding_id: lg.current(f.finding_id).to_dict() for f in findings}
        if after != before:
            return False, "rebuilt projection differs from the original"
        if lg.verify_integrity():
            return False, "integrity still fails after a rebuild"
    return True, f"projection wiped, {rebuilt} findings rebuilt from events, byte-identical"


# ── 5. the rules the ledger enforces ─────────────────────────────────────────


def check_enforced_rules(db: pathlib.Path) -> Result:
    """The two project rules that live here as refused writes, not as sentences."""
    f = sample()
    with Ledger(db) as lg:
        try:
            lg.record_found(f, actor=MODEL)
            return False, "a model was allowed to create a finding"
        except LedgerError:
            pass

        lg.record_found(f, actor=RULE)
        for state, _ in FULL_WALK[:-1]:
            lg.transition(f.finding_id, state, actor=RULE)

        for actor in (RULE, MODEL):
            try:
                lg.transition(f.finding_id, "DONE", actor=actor)
                return False, f"a {actor.kind} was allowed to approve a fix"
            except LedgerError:
                pass

        try:
            lg.transition(f.finding_id, "FOUND", actor=HUMAN)
            return False, "an illegal state transition was allowed"
        except IllegalTransition:
            pass

        lg.transition(f.finding_id, "DONE", actor=HUMAN)
        if lg.current(f.finding_id).state != "DONE":
            return False, "a human approval did not take effect"
    return True, "model cannot create, non-human cannot approve, illegal moves refused"


# ── 6. regression detection ──────────────────────────────────────────────────


def check_regression_detection(db: pathlib.Path) -> Result:
    """CAME_BACK is how a fix quietly undone by a later merge gets noticed."""
    fixed, live = sample("fixed"), sample("live")
    with Ledger(db) as lg:
        lg.record_found(fixed, actor=RULE)
        for state, actor in FULL_WALK:
            lg.transition(fixed.finding_id, state, actor=actor)
        lg.record_found(live, actor=RULE)

        before = len(lg.history(live.finding_id))
        counts = lg.record_scan([fixed, live, sample("new")], actor=RULE)

        if counts != {"new": 1, "known": 1, "regressed": 1}:
            return False, f"scan counts are {counts}"
        if lg.current(fixed.finding_id).state != "CAME_BACK":
            return False, "a re-detected fixed finding was not marked CAME_BACK"
        if len(lg.history(live.finding_id)) != before:
            return False, "re-detecting a known finding added a noise event"
    return True, "regression caught, known findings add no noise, new ones counted"


CHECKS = [
    ("a finding walks every state and replays exactly", check_full_lifecycle),
    ("the exposure window is computable from events", check_exposure_window),
    ("the ledger answers 'what did you know on X'", check_state_at),
    ("the projection is derived and disposable", check_projection_is_derived),
    ("the ledger enforces who may do what", check_enforced_rules),
    ("regressions are detected, re-detection is quiet", check_regression_detection),
]


def main() -> int:
    print("=" * 72)
    print("EVAL E2 - can a finding's whole life be rebuilt from what we stored?")
    print("=" * 72)
    print(
        "(each check uses a real on-disk database, closed and reopened between writing and reading)"
    )

    workdir = pathlib.Path(tempfile.mkdtemp(prefix="e2-"))
    results = []
    try:
        for i, (name, fn) in enumerate(CHECKS, 1):
            print(f"\n[{i}/{len(CHECKS)}] {name} ... ", end="", flush=True)
            db = workdir / f"check{i}.db"
            try:
                ok, detail = fn(db)
            except Exception as exc:
                ok, detail = False, f"check itself errored: {exc!r}"
            print("PASS" if ok else "FAIL")
            print(f"      {detail}")
            results.append((name, ok))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    passed = sum(1 for _, ok in results if ok)
    print("\n" + "=" * 72)
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nE2: {passed}/{len(results)}  pass mark {len(results)}/{len(results)}")
    print("=" * 72)

    if passed < len(results):
        print("\nPhase 2 is NOT done. Fix the failures above and re-run.")
        return 1
    print("\nPhase 2 gate PASSED. Phase 3 (host and container config checks) may start.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
