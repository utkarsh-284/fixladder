"""Behaviour contracts for the ledger.

Phase 2's promise is that history is sufficient on its own: the projection is a cache,
the events are the truth, and the exposure window is computable from stored data alone.

These tests also guard the two project rules the ledger enforces structurally - only a
rule may create a finding, and only a human may approve one.
"""

from datetime import UTC, datetime, timedelta

import pytest

from fixladder.finding import Finding, Provenance
from fixladder.ledger import Actor, IllegalTransition, Ledger, LedgerError

RULE = Actor(kind="rule", name="security_pipeline.build_actions", version="1")
MODEL = Actor(kind="model", name="qwen3.6-27b", version="2026-08")
HUMAN = Actor(kind="human", name="utkarsh")

PROV = Provenance(scanner="test", scanner_version="1")


def finding(pkg="requests", asset="a1", version="2.0.0"):
    return Finding(
        source="osv",
        rule_id=f"dependency/PyPI/{pkg}",
        asset_id=asset,
        location={
            "kind": "package",
            "manifest": "requirements.txt",
            "package": pkg,
            "version": version,
        },
        provenance=PROV,
    )


class FakeClock:
    """A clock we control, so elapsed time is asserted rather than slept for."""

    def __init__(self, start: datetime | None = None):
        self.now = start or datetime(2026, 4, 1, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kw) -> None:
        self.now = self.now + timedelta(**kw)


@pytest.fixture
def ledger():
    with Ledger(":memory:") as lg:
        yield lg


def walk_to_done(lg, f, clock=None):
    """Drive a finding through every state to DONE."""
    lg.record_found(f, actor=RULE)
    for state, actor in [
        ("CONFIRMED", MODEL),
        ("FIX_PROPOSED", MODEL),
        ("PROVED", RULE),
        ("WAITING", RULE),
        ("DONE", HUMAN),
    ]:
        if clock:
            clock.advance(hours=1)
        lg.transition(f.finding_id, state, actor=actor)


# ── the core promise: history is sufficient ──────────────────────────────────


def test_a_finding_can_be_replayed_through_every_state(ledger):
    """Phase 2's definition of done, asserted directly."""
    f = finding()
    walk_to_done(ledger, f)

    states = [e.to_state for e in ledger.history(f.finding_id)]
    assert states == ["FOUND", "CONFIRMED", "FIX_PROPOSED", "PROVED", "WAITING", "DONE"]

    replayed = ledger.replay(f.finding_id)
    assert replayed is not None
    assert replayed.state == "DONE"
    assert replayed.finding_id == f.finding_id


def test_replay_matches_the_projection(ledger):
    """The two views must agree, or one of them is lying."""
    f = finding()
    walk_to_done(ledger, f)
    assert ledger.replay(f.finding_id).to_dict() == ledger.current(f.finding_id).to_dict()


def test_the_projection_is_disposable(ledger):
    """Delete the derived table entirely; the events rebuild it exactly."""
    f1, f2 = finding("requests"), finding("urllib3")
    walk_to_done(ledger, f1)
    ledger.record_found(f2, actor=RULE)
    ledger.transition(f2.finding_id, "DISMISSED", actor=MODEL)

    before = {x.finding_id: x.to_dict() for x in ledger.open_findings()}
    before_all = {fid: ledger.current(fid).to_dict() for fid in (f1.finding_id, f2.finding_id)}

    assert ledger.rebuild_projection() == 2
    after_all = {fid: ledger.current(fid).to_dict() for fid in (f1.finding_id, f2.finding_id)}
    assert after_all == before_all
    assert {x.finding_id: x.to_dict() for x in ledger.open_findings()} == before


def test_integrity_check_passes_on_a_healthy_ledger(ledger):
    f = finding()
    walk_to_done(ledger, f)
    assert ledger.verify_integrity() == []


def test_integrity_check_notices_a_corrupted_projection(ledger):
    """Damage the derived table and the check must catch it, not shrug."""
    f = finding()
    walk_to_done(ledger, f)
    ledger._db.execute("DELETE FROM findings")
    ledger._db.commit()
    problems = ledger.verify_integrity()
    assert problems and "missing from the projection" in problems[0]
    ledger.rebuild_projection()
    assert ledger.verify_integrity() == []


def test_events_are_append_only_in_practice(ledger):
    """Moving through states adds rows; it never rewrites them."""
    f = finding()
    ledger.record_found(f, actor=RULE)
    first = ledger.history(f.finding_id)
    ledger.transition(f.finding_id, "CONFIRMED", actor=MODEL)
    after = ledger.history(f.finding_id)

    assert len(after) == len(first) + 1
    assert after[0].to_dict() == first[0].to_dict(), "the earlier event must be untouched"


def test_event_order_is_total_even_at_the_same_instant(ledger):
    """A frozen clock must not make replay ambiguous."""
    clock = FakeClock()
    lg = Ledger(":memory:", clock=clock)
    f = finding()
    walk_to_done(lg, f)  # clock never advances
    seqs = [e.seq for e in lg.history(f.finding_id)]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    assert lg.replay(f.finding_id).state == "DONE"


# ── the auditor's question ───────────────────────────────────────────────────


def test_state_at_answers_what_we_knew_on_a_given_day(ledger):
    clock = FakeClock(datetime(2026, 4, 10, 9, 0, tzinfo=UTC))
    lg = Ledger(":memory:", clock=clock)
    f = finding()

    lg.record_found(f, actor=RULE)
    clock.advance(days=2)
    lg.transition(f.finding_id, "CONFIRMED", actor=MODEL)
    clock.advance(days=5)
    lg.transition(f.finding_id, "FIX_PROPOSED", actor=MODEL)

    assert lg.state_at(f.finding_id, datetime(2026, 4, 9, tzinfo=UTC)) is None
    assert lg.state_at(f.finding_id, datetime(2026, 4, 11, tzinfo=UTC)) == "FOUND"
    assert lg.state_at(f.finding_id, datetime(2026, 4, 13, tzinfo=UTC)) == "CONFIRMED"
    assert lg.state_at(f.finding_id, datetime(2026, 5, 1, tzinfo=UTC)) == "FIX_PROPOSED"


# ── the exposure window ──────────────────────────────────────────────────────


def test_exposure_window_measures_found_to_done(ledger):
    """The headline number, computed from events alone."""
    clock = FakeClock()
    lg = Ledger(":memory:", clock=clock)
    f = finding()
    walk_to_done(lg, f, clock=clock)  # five one-hour steps
    assert lg.exposure_window(f.finding_id) == timedelta(hours=5)


def test_an_open_finding_has_no_window(ledger):
    """None, not zero and not 'so far'. Both of those would mislead."""
    f = finding()
    ledger.record_found(f, actor=RULE)
    ledger.transition(f.finding_id, "CONFIRMED", actor=MODEL)
    assert ledger.exposure_window(f.finding_id) is None


def test_a_dismissed_finding_has_no_window(ledger):
    f = finding()
    ledger.record_found(f, actor=RULE)
    ledger.transition(f.finding_id, "DISMISSED", actor=MODEL)
    assert ledger.exposure_window(f.finding_id) is None


def test_window_uses_the_first_closure_not_a_later_one(ledger):
    """A recurrence must not be blended into the original window.

    Mixing them would report one long story as a single number and flatter us.
    """
    clock = FakeClock()
    lg = Ledger(":memory:", clock=clock)
    f = finding()
    walk_to_done(lg, f, clock=clock)  # five one-hour steps
    first = lg.exposure_window(f.finding_id)
    assert first == timedelta(hours=5)

    # It comes back a month later and is fixed a second time. The window must NOT
    # stretch to cover the recurrence - that would report one long story as one number.
    clock.advance(days=30)
    lg.record_found(f, actor=RULE)  # re-detected -> CAME_BACK
    for state, actor in [
        ("CONFIRMED", MODEL),
        ("FIX_PROPOSED", MODEL),
        ("PROVED", RULE),
        ("WAITING", RULE),
        ("DONE", HUMAN),
    ]:
        clock.advance(hours=1)
        lg.transition(f.finding_id, state, actor=actor)

    assert [e.to_state for e in lg.history(f.finding_id)].count("DONE") == 2
    assert lg.exposure_window(f.finding_id) == first, "must measure the FIRST closure"


# ── the rules the ledger enforces structurally ───────────────────────────────


def test_a_model_may_not_create_a_finding(ledger):
    """AGENTS.md's central rule, as a refused write rather than a sentence."""
    with pytest.raises(LedgerError, match="only a rule may create"):
        ledger.record_found(finding(), actor=MODEL)


def test_a_human_may_not_create_a_finding_either(ledger):
    """Detection is deterministic. Not even a person hand-adds one."""
    with pytest.raises(LedgerError, match="only a rule may create"):
        ledger.record_found(finding(), actor=HUMAN)


@pytest.mark.parametrize("actor", [RULE, MODEL])
def test_only_a_human_may_approve(ledger, actor):
    """ "Never auto-merge a fix", made structural."""
    f = finding()
    ledger.record_found(f, actor=RULE)
    for s in ("CONFIRMED", "FIX_PROPOSED", "PROVED", "WAITING"):
        ledger.transition(f.finding_id, s, actor=RULE)
    with pytest.raises(LedgerError, match="only a human"):
        ledger.transition(f.finding_id, "DONE", actor=actor)


def test_a_human_can_approve(ledger):
    f = finding()
    walk_to_done(ledger, f)
    assert ledger.current(f.finding_id).state == "DONE"


def test_a_model_may_dismiss(ledger):
    """Dismissing is the one verdict a model is allowed to reach on its own."""
    f = finding()
    ledger.record_found(f, actor=RULE)
    ledger.transition(
        f.finding_id,
        "DISMISSED",
        actor=MODEL,
        evidence={"reason": "vulnerable path is never called"},
    )
    assert ledger.current(f.finding_id).state == "DISMISSED"


def test_every_event_records_who_and_their_version(ledger):
    """A verdict we cannot attribute to a version is not auditable."""
    f = finding()
    ledger.record_found(f, actor=RULE)
    ledger.transition(f.finding_id, "CONFIRMED", actor=MODEL)
    events = ledger.history(f.finding_id)
    assert events[0].actor.kind == "rule"
    assert events[1].actor.kind == "model"
    assert events[1].actor.version == "2026-08"


def test_evidence_is_stored_with_the_transition(ledger):
    f = finding()
    ledger.record_found(f, actor=RULE)
    ledger.transition(
        f.finding_id,
        "CONFIRMED",
        actor=MODEL,
        evidence={"confidence": 0.9, "reason": "reachable from a route"},
    )
    assert ledger.history(f.finding_id)[-1].evidence["confidence"] == 0.9


# ── the state machine ────────────────────────────────────────────────────────


@pytest.mark.parametrize("bad_target", ["DONE", "PROVED", "WAITING", "FIX_PROPOSED"])
def test_illegal_transitions_are_refused(ledger, bad_target):
    """A finding cannot skip the middle of its own lifecycle."""
    f = finding()
    ledger.record_found(f, actor=RULE)
    with pytest.raises(IllegalTransition):
        ledger.transition(f.finding_id, bad_target, actor=HUMAN)


def test_a_failed_fix_returns_to_confirmed_not_to_a_dead_end(ledger):
    """The weakness still needs fixing; only this attempt failed."""
    f = finding()
    ledger.record_found(f, actor=RULE)
    ledger.transition(f.finding_id, "CONFIRMED", actor=MODEL)
    ledger.transition(f.finding_id, "FIX_PROPOSED", actor=MODEL)
    ledger.transition(
        f.finding_id,
        "CONFIRMED",
        actor=RULE,
        evidence={"reason": "failed layer 4: trigger still fires"},
    )
    assert ledger.current(f.finding_id).state == "CONFIRMED"


def test_a_human_rejecting_a_change_request_reopens_it(ledger):
    f = finding()
    ledger.record_found(f, actor=RULE)
    for s in ("CONFIRMED", "FIX_PROPOSED", "PROVED", "WAITING"):
        ledger.transition(f.finding_id, s, actor=RULE)
    ledger.transition(f.finding_id, "CONFIRMED", actor=HUMAN, evidence={"reason": "wrong fix"})
    assert ledger.current(f.finding_id).state == "CONFIRMED"


def test_a_dismissal_can_be_overturned(ledger):
    f = finding()
    ledger.record_found(f, actor=RULE)
    ledger.transition(f.finding_id, "DISMISSED", actor=MODEL)
    ledger.transition(
        f.finding_id, "CONFIRMED", actor=HUMAN, evidence={"reason": "the model was wrong"}
    )
    assert ledger.current(f.finding_id).state == "CONFIRMED"


def test_transitioning_an_unknown_finding_is_refused(ledger):
    with pytest.raises(LedgerError, match="unknown finding"):
        ledger.transition("0000000000000000", "CONFIRMED", actor=MODEL)


def test_an_unknown_state_is_refused(ledger):
    f = finding()
    ledger.record_found(f, actor=RULE)
    with pytest.raises(LedgerError, match="not one of"):
        ledger.transition(f.finding_id, "PROBABLY_FINE", actor=MODEL)


# ── re-detection and regression ──────────────────────────────────────────────


def test_re_detecting_a_known_finding_adds_no_event(ledger):
    """A weekly scan must not fill the history with noise."""
    f = finding()
    ledger.record_found(f, actor=RULE)
    ledger.transition(f.finding_id, "CONFIRMED", actor=MODEL)
    before = len(ledger.history(f.finding_id))
    ledger.record_found(f, actor=RULE)
    ledger.record_found(f, actor=RULE)
    assert len(ledger.history(f.finding_id)) == before


def test_re_detecting_a_fixed_finding_is_a_regression(ledger):
    """CAME_BACK is how we notice a fix quietly undone by a later merge."""
    f = finding()
    walk_to_done(ledger, f)
    ledger.record_found(f, actor=RULE)
    assert ledger.current(f.finding_id).state == "CAME_BACK"
    assert [e.to_state for e in ledger.history(f.finding_id)][-1] == "CAME_BACK"


def test_record_scan_counts_new_known_and_regressed(ledger):
    old, fixed = finding("requests"), finding("urllib3")
    ledger.record_found(old, actor=RULE)
    walk_to_done(ledger, fixed)

    counts = ledger.record_scan([old, fixed, finding("lxml")], actor=RULE)
    assert counts == {"new": 1, "known": 1, "regressed": 1}


# ── queries ──────────────────────────────────────────────────────────────────


def test_open_findings_excludes_dismissed_and_done(ledger):
    live, dismissed, done = finding("a"), finding("b"), finding("c")
    ledger.record_found(live, actor=RULE)
    ledger.record_found(dismissed, actor=RULE)
    ledger.transition(dismissed.finding_id, "DISMISSED", actor=MODEL)
    walk_to_done(ledger, done)

    ids = {x.finding_id for x in ledger.open_findings()}
    assert ids == {live.finding_id}


def test_by_state_filters_correctly(ledger):
    a, b = finding("a"), finding("b")
    ledger.record_found(a, actor=RULE)
    ledger.record_found(b, actor=RULE)
    ledger.transition(b.finding_id, "CONFIRMED", actor=MODEL)
    assert [x.finding_id for x in ledger.by_state("FOUND")] == [a.finding_id]
    assert [x.finding_id for x in ledger.by_state("CONFIRMED")] == [b.finding_id]


def test_unknown_finding_reads_as_none(ledger):
    assert ledger.current("0000000000000000") is None
    assert ledger.replay("0000000000000000") is None
    assert ledger.history("0000000000000000") == []


# ── persistence ──────────────────────────────────────────────────────────────


def test_history_survives_reopening_the_database(tmp_path):
    """The whole point: a finding recorded last week is the same finding today."""
    db = tmp_path / "ledger.db"
    f = finding()
    with Ledger(db) as lg:
        walk_to_done(lg, f)
        expected = lg.replay(f.finding_id).to_dict()

    with Ledger(db) as reopened:
        assert reopened.current(f.finding_id).state == "DONE"
        assert reopened.replay(f.finding_id).to_dict() == expected
        assert len(reopened.history(f.finding_id)) == 6
        assert reopened.verify_integrity() == []


def test_a_bad_actor_kind_is_refused():
    with pytest.raises(LedgerError, match="actor kind"):
        Actor(kind="daemon", name="x")


def test_an_actor_needs_a_name():
    with pytest.raises(LedgerError, match="name"):
        Actor(kind="rule", name="")
