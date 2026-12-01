"""The ledger — a finding's life story, not a snapshot.

Phase 2 of IMPLEMENTATION-PLAN.md. A findings list records what is true now. This
records how we got here, because two numbers we need cannot be computed from a snapshot:

- `FOUND -> DONE` elapsed time IS the exposure window, the figure that proves the product
  against a 55-day industry average.
- `CAME_BACK` catches fixes quietly undone by a later merge. Without history, we never
  find out.

## Two tables, and only one of them is the truth

`finding_events` is **append-only and canonical**. Nothing updates or deletes a row.
`findings` is a **derived projection** - a cache of "where is each finding now" that
exists so common queries are fast. It can be thrown away and rebuilt from events at any
time (`rebuild_projection`), and `verify_integrity` proves the two still agree.

That split is the storage lesson from docs/HARNESS-PRACTICES.md 11: keep canonical data
apart from anything derived from it, so damage to the derived side is an inconvenience
rather than a loss.

## Why SQLite, when the plan said Postgres

IMPLEMENTATION-PLAN.md Phase 2 names Supabase/Postgres. This uses SQLite instead:

- Phase 2 has to work now, on a laptop, with no external service to stand up.
- Hermes - the production harness whose memory design we studied - uses SQLite for the
  same job at far larger scale.
- The SQL here is deliberately plain. Porting to Postgres is a schema translation, not a
  rewrite, and there is no abstraction layer in between because an interface with one
  implementation is speculative infrastructure.

Revisit when a deployment actually needs a shared database.

## What the ledger enforces, rather than requests

Two of the project's central rules are checked here, in code, at the boundary:

- **Only a rule may create a finding.** A model cannot call `record_found`. This is
  AGENTS.md's "the model may never add a finding", made structural.
- **Only a human may move a finding to DONE.** This is "never auto-merge a fix", made
  structural. No prompt can talk its way past it.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from fixladder.finding import STATES, Finding, InvalidFinding, Provenance, State

# ── who did it ───────────────────────────────────────────────────────────────

ActorKind = Literal["rule", "model", "human"]
ACTOR_KINDS: tuple[str, ...] = ("rule", "model", "human")


@dataclass(frozen=True)
class Actor:
    """Who or what caused a transition.

    `version` is not decoration. For a model it is the exact model version; for a rule,
    the ruleset hash. A verdict we cannot attribute to a version is not auditable.
    """

    kind: ActorKind
    name: str
    version: str = ""

    def __post_init__(self) -> None:
        if self.kind not in ACTOR_KINDS:
            raise LedgerError(f"actor kind {self.kind!r} is not one of {list(ACTOR_KINDS)}")
        if not self.name:
            raise LedgerError("an actor must have a name")

    def to_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "name": self.name, "version": self.version}


# ── the state machine ────────────────────────────────────────────────────────

# Which states may follow which. An unlisted move is refused, so the lifecycle cannot
# drift into a shape nobody designed.
LEGAL_TRANSITIONS: dict[str, frozenset[str]] = {
    "FOUND": frozenset({"DISMISSED", "CONFIRMED"}),
    # A dismissal can be overturned - a human disagreeing with a model, most often.
    "DISMISSED": frozenset({"CONFIRMED"}),
    "CONFIRMED": frozenset({"FIX_PROPOSED", "DISMISSED"}),
    # A fix that fails the checking ladder returns the finding to CONFIRMED, not to a
    # dead end: it still needs fixing, this attempt just did not work.
    "FIX_PROPOSED": frozenset({"PROVED", "CONFIRMED"}),
    "PROVED": frozenset({"WAITING"}),
    # A human rejecting a change request sends it back to CONFIRMED for another attempt.
    "WAITING": frozenset({"DONE", "CONFIRMED"}),
    "DONE": frozenset({"CAME_BACK"}),
    "CAME_BACK": frozenset({"CONFIRMED"}),
}

# Transitions only one kind of actor may perform. Machinery, not instruction.
ACTOR_REQUIRED_FOR: dict[str, ActorKind] = {
    # "A human approves every change to anything live." No prompt gets past this.
    "DONE": "human",
}


class LedgerError(RuntimeError):
    """A refused write. Never a silent no-op."""


class IllegalTransition(LedgerError):
    """A state move the lifecycle does not allow."""


# ── an event ─────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Event:
    """One append-only fact. Together these are the whole truth about a finding."""

    seq: int
    finding_id: str
    at: datetime
    from_state: str | None
    to_state: str
    actor: Actor
    evidence: dict[str, Any]
    snapshot: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "finding_id": self.finding_id,
            "at": self.at.isoformat(),
            "from_state": self.from_state,
            "to_state": self.to_state,
            "actor": self.actor.to_dict(),
            "evidence": self.evidence,
        }


_SCHEMA = """
CREATE TABLE IF NOT EXISTS finding_events (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id    TEXT    NOT NULL,
    at            TEXT    NOT NULL,
    from_state    TEXT,
    to_state      TEXT    NOT NULL,
    actor_kind    TEXT    NOT NULL,
    actor_name    TEXT    NOT NULL,
    actor_version TEXT    NOT NULL DEFAULT '',
    evidence      TEXT    NOT NULL DEFAULT '{}',
    snapshot      TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_finding ON finding_events(finding_id, seq);

-- Derived projection. Rebuildable from finding_events at any time; never the truth.
CREATE TABLE IF NOT EXISTS findings (
    finding_id  TEXT PRIMARY KEY,
    asset_id    TEXT NOT NULL,
    source      TEXT NOT NULL,
    rule_id     TEXT NOT NULL,
    state       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    kev         INTEGER NOT NULL DEFAULT 0,
    first_seen  TEXT NOT NULL,
    last_change TEXT NOT NULL,
    document    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_state ON findings(state);
CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id);
"""


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Ledger:
    """Append-only history of every finding, with a derived current-state projection."""

    def __init__(
        self,
        path: str | Path = ":memory:",
        *,
        clock: Callable[[], datetime] = _utcnow,
    ) -> None:
        self.path = str(path)
        self._clock = clock
        self._db = sqlite3.connect(self.path)
        self._db.row_factory = sqlite3.Row
        # WAL keeps readers unblocked by a writer. Harmless in memory.
        if self.path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Ledger:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ── writing ──────────────────────────────────────────────────────────────

    def record_found(self, finding: Finding, *, actor: Actor) -> Event:
        """Enter a newly detected finding. Idempotent: re-detecting is not a new event.

        Only a rule may do this. AGENTS.md: "the model may never add a finding" - which is
        worth nothing as a sentence and everything as a refused write.
        """
        if actor.kind != "rule":
            raise LedgerError(
                f"only a rule may create a finding; {actor.kind!r} ({actor.name}) may not. "
                "Detection is deterministic - see AGENTS.md."
            )
        if finding.state != "FOUND":
            raise LedgerError(
                f"a new finding must enter as FOUND, not {finding.state!r}; "
                "use transition() to move it afterwards"
            )

        existing = self.current(finding.finding_id)
        if existing is not None:
            # Re-detection of something already known. If it had been fixed, that is a
            # regression and the lifecycle has a state for it.
            if existing.state == "DONE":
                return self.transition(
                    finding.finding_id,
                    "CAME_BACK",
                    actor=actor,
                    evidence={"reason": "re-detected after being marked done"},
                )
            return self._last_event(finding.finding_id)

        return self._append(finding, None, "FOUND", actor, {})

    def transition(
        self,
        finding_id: str,
        to_state: State,
        *,
        actor: Actor,
        evidence: dict[str, Any] | None = None,
        changes: dict[str, Any] | None = None,
    ) -> Event:
        """Move a finding to a new state, recording who and why.

        `changes` may carry non-identity field updates (severity, reachable, trigger)
        alongside the move, so the snapshot stays faithful.
        """
        if to_state not in STATES:
            raise LedgerError(f"state {to_state!r} is not one of {list(STATES)}")

        current = self.current(finding_id)
        if current is None:
            raise LedgerError(f"unknown finding {finding_id!r} - nothing to transition")

        allowed = LEGAL_TRANSITIONS.get(current.state, frozenset())
        if to_state not in allowed:
            raise IllegalTransition(
                f"{current.state} -> {to_state} is not a legal move "
                f"(allowed: {sorted(allowed) or 'none'})"
            )

        required = ACTOR_REQUIRED_FOR.get(to_state)
        if required and actor.kind != required:
            raise LedgerError(
                f"only a {required} may move a finding to {to_state}; "
                f"{actor.kind!r} ({actor.name}) may not"
            )

        updated = current.evolve(state=to_state, **(changes or {}))
        return self._append(updated, current.state, to_state, actor, evidence or {})

    def _append(
        self,
        finding: Finding,
        from_state: str | None,
        to_state: str,
        actor: Actor,
        evidence: dict[str, Any],
    ) -> Event:
        at = self._clock()
        doc = finding.to_dict()
        cur = self._db.execute(
            "INSERT INTO finding_events "
            "(finding_id, at, from_state, to_state, actor_kind, actor_name, "
            " actor_version, evidence, snapshot) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (
                finding.finding_id,
                at.isoformat(),
                from_state,
                to_state,
                actor.kind,
                actor.name,
                actor.version,
                json.dumps(evidence, sort_keys=True),
                json.dumps(doc, sort_keys=True),
            ),
        )
        self._upsert_projection(finding, at)
        self._db.commit()
        return Event(
            seq=int(cur.lastrowid or 0),
            finding_id=finding.finding_id,
            at=at,
            from_state=from_state,
            to_state=to_state,
            actor=actor,
            evidence=evidence,
            snapshot=doc,
        )

    def _upsert_projection(self, finding: Finding, at: datetime) -> None:
        self._db.execute(
            "INSERT INTO findings "
            "(finding_id, asset_id, source, rule_id, state, severity, kev, "
            " first_seen, last_change, document) "
            "VALUES (?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(finding_id) DO UPDATE SET "
            "  state=excluded.state, severity=excluded.severity, kev=excluded.kev, "
            "  last_change=excluded.last_change, document=excluded.document",
            (
                finding.finding_id,
                finding.asset_id,
                finding.source,
                finding.rule_id,
                finding.state,
                finding.severity,
                int(finding.kev),
                at.isoformat(),
                at.isoformat(),
                json.dumps(finding.to_dict(), sort_keys=True),
            ),
        )

    # ── reading ──────────────────────────────────────────────────────────────

    def current(self, finding_id: str) -> Finding | None:
        """Where this finding is now, from the fast projection."""
        row = self._db.execute(
            "SELECT document FROM findings WHERE finding_id=?", (finding_id,)
        ).fetchone()
        return Finding.from_dict(json.loads(row["document"])) if row else None

    def _last_event(self, finding_id: str) -> Event:
        """The most recent event for a finding. Only called where one is known to exist."""
        row = self._db.execute(
            "SELECT * FROM finding_events WHERE finding_id=? ORDER BY seq DESC LIMIT 1",
            (finding_id,),
        ).fetchone()
        if row is None:
            raise LedgerError(f"no events for {finding_id!r}")
        return self._row_to_event(row)

    def history(self, finding_id: str) -> list[Event]:
        """Every event for one finding, in the order they happened."""
        rows = self._db.execute(
            "SELECT * FROM finding_events WHERE finding_id=? ORDER BY seq", (finding_id,)
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def replay(self, finding_id: str) -> Finding | None:
        """Rebuild a finding from its EVENTS ALONE, ignoring the projection.

        This is what makes the projection disposable, and it is Phase 2's whole promise:
        the history is sufficient on its own.
        """
        events = self.history(finding_id)
        if not events:
            return None
        return Finding.from_dict(events[-1].snapshot)

    def state_at(self, finding_id: str, when: datetime) -> str | None:
        """What we knew about this finding at a given moment.

        The auditor's question - "what did you know on 12 April" - answered from stored
        data rather than from memory.
        """
        row = self._db.execute(
            "SELECT to_state FROM finding_events "
            "WHERE finding_id=? AND at<=? ORDER BY seq DESC LIMIT 1",
            (finding_id, when.isoformat()),
        ).fetchone()
        return row["to_state"] if row else None

    def exposure_window(self, finding_id: str) -> timedelta | None:
        """First FOUND to first DONE - the number that proves the product.

        Deliberately the FIRST of each. A finding that came back and was fixed again has
        a second window, but reporting the total would flatter us by mixing one long
        story into one number. Recurrence is measured separately, as a regression rate.

        None means not yet closed, which is honest: an open finding has no window, and
        counting it as zero or as "so far" would both mislead.
        """
        rows = self._db.execute(
            "SELECT at, to_state FROM finding_events WHERE finding_id=? ORDER BY seq",
            (finding_id,),
        ).fetchall()
        found = next((r["at"] for r in rows if r["to_state"] == "FOUND"), None)
        done = next((r["at"] for r in rows if r["to_state"] == "DONE"), None)
        if found is None or done is None:
            return None
        return datetime.fromisoformat(done) - datetime.fromisoformat(found)

    def by_state(self, state: State) -> list[Finding]:
        rows = self._db.execute(
            "SELECT document FROM findings WHERE state=? ORDER BY finding_id", (state,)
        ).fetchall()
        return [Finding.from_dict(json.loads(r["document"])) for r in rows]

    def open_findings(self) -> list[Finding]:
        """Everything still needing work - not dismissed, not done."""
        rows = self._db.execute(
            "SELECT document FROM findings WHERE state NOT IN ('DISMISSED','DONE') "
            "ORDER BY finding_id"
        ).fetchall()
        return [Finding.from_dict(json.loads(r["document"])) for r in rows]

    def all_events(self) -> list[Event]:
        rows = self._db.execute("SELECT * FROM finding_events ORDER BY seq").fetchall()
        return [self._row_to_event(r) for r in rows]

    def _row_to_event(self, row: sqlite3.Row) -> Event:
        return Event(
            seq=row["seq"],
            finding_id=row["finding_id"],
            at=datetime.fromisoformat(row["at"]),
            from_state=row["from_state"],
            to_state=row["to_state"],
            actor=Actor(
                kind=row["actor_kind"],
                name=row["actor_name"],
                version=row["actor_version"],
            ),
            evidence=json.loads(row["evidence"]),
            snapshot=json.loads(row["snapshot"]),
        )

    # ── the derived side ─────────────────────────────────────────────────────

    def rebuild_projection(self) -> int:
        """Throw the projection away and rebuild it from events.

        Proof that the derived table is disposable. If this ever produces something
        different from what was there, the events won and the projection was wrong.
        """
        self._db.execute("DELETE FROM findings")
        rows = self._db.execute(
            "SELECT finding_id, MAX(seq) AS seq FROM finding_events GROUP BY finding_id"
        ).fetchall()
        rebuilt = 0
        for row in rows:
            ev = self._db.execute(
                "SELECT * FROM finding_events WHERE seq=?", (row["seq"],)
            ).fetchone()
            first = self._db.execute(
                "SELECT at FROM finding_events WHERE finding_id=? ORDER BY seq LIMIT 1",
                (row["finding_id"],),
            ).fetchone()
            finding = Finding.from_dict(json.loads(ev["snapshot"]))
            self._upsert_projection(finding, datetime.fromisoformat(ev["at"]))
            self._db.execute(
                "UPDATE findings SET first_seen=? WHERE finding_id=?",
                (first["at"], row["finding_id"]),
            )
            rebuilt += 1
        self._db.commit()
        return rebuilt

    def verify_integrity(self) -> list[str]:
        """Does the projection still agree with the events? Returns the disagreements.

        An empty list means the derived table is trustworthy. A non-empty one means
        believe the events - they are canonical - and rebuild.
        """
        problems: list[str] = []
        ids = [
            r["finding_id"]
            for r in self._db.execute("SELECT DISTINCT finding_id FROM finding_events").fetchall()
        ]
        for fid in ids:
            replayed = self.replay(fid)
            projected = self.current(fid)
            if projected is None:
                problems.append(f"{fid}: has events but is missing from the projection")
            elif replayed is not None and replayed.to_dict() != projected.to_dict():
                problems.append(f"{fid}: projection disagrees with replayed events")

        orphans = self._db.execute(
            "SELECT finding_id FROM findings WHERE finding_id NOT IN "
            "(SELECT DISTINCT finding_id FROM finding_events)"
        ).fetchall()
        problems.extend(f"{r['finding_id']}: in the projection with no events" for r in orphans)
        return problems

    # ── bulk entry ───────────────────────────────────────────────────────────

    def record_scan(self, findings: Iterable[Finding], *, actor: Actor) -> dict[str, int]:
        """Enter a whole scan. Returns counts of what was new, known, and regressed."""
        counts = {"new": 0, "known": 0, "regressed": 0}
        for finding in findings:
            before = self.current(finding.finding_id)
            if before is None:
                counts["new"] += 1
            elif before.state == "DONE":
                counts["regressed"] += 1
            else:
                counts["known"] += 1
            self.record_found(finding, actor=actor)
        return counts


__all__ = [
    "ACTOR_KINDS",
    "LEGAL_TRANSITIONS",
    "Actor",
    "Event",
    "IllegalTransition",
    "Ledger",
    "LedgerError",
    "InvalidFinding",
    "Provenance",
]
