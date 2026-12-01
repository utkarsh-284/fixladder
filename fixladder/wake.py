"""Waking on an advisory, unattended. The loop that makes this thing proactive.

Phase 8 of IMPLEMENTATION-PLAN.md, which calls it "the phase that makes us proactive, and
it is the product". Everything before this waits to be run. This does not.

    advisories --> match against inventory --> no match: log one line, stop
                                          \\-> match: a finding in the ledger

## The first gate, and why it is the one that matters

    A feed we could not read is NOT a feed with no news.

`fixladder/advisory.py` raises `AdvisoryFeedUnavailable` rather than returning an empty
list, and this module lets it through rather than catching it. An unattended run that
swallows a dead feed reports "nothing to do" every night, forever, and looks healthy the
whole time. That is the single worst failure this design can have, because it is silent
and it is the answer everybody wants.

## Every advisory is logged, matched or not

The plan says "no match => log one line and stop. Cost: near zero". The log is not
bookkeeping: it is what makes an unattended run auditable and repeatable. Six months from
now the question "did we look at CVE-xxxx, and what did we decide?" has an answer, and
that answer is a row rather than a memory.

It also makes the loop idempotent. Advisories arrive repeatedly from overlapping feeds,
and re-running must not create a second finding for the same thing.

## Nothing here decides anything a rule could not

Matching is version arithmetic and string comparison. The model's turn comes later and
only to DISMISS. The ledger enforces that structurally: `record_found` refuses any actor
that is not a rule, so this module could not create a finding as a model even if a future
edit tried to.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fixladder.advisory import (
    ADVISORY_VERSION,
    Advisory,
    AdvisoryFeedUnavailable,
    InventoryItem,
    Match,
    match_advisory,
)
from fixladder.finding import Finding, Provenance
from fixladder.ledger import Actor, Ledger

WAKE_VERSION = "1"

# The actor every finding this module creates is attributed to. A rule, because matching
# is arithmetic. The ledger refuses anything else here, by design.
MATCHER = Actor(kind="rule", name="fixladder.advisory", version=ADVISORY_VERSION)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS advisory_log (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    advisory_id TEXT    NOT NULL,
    seen_at     TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    decision    TEXT    NOT NULL,
    matches     INTEGER NOT NULL DEFAULT 0,
    note        TEXT    NOT NULL DEFAULT '',
    document    TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_advisory_log_id ON advisory_log(advisory_id);
"""


@dataclass
class WakeReport:
    """What one unattended run did. This is what a human reads the next morning."""

    considered: int = 0
    skipped: int = 0
    no_match: int = 0
    matched: int = 0
    findings_new: int = 0
    findings_known: int = 0
    uncertain: int = 0
    seconds: float = 0.0
    matches: list[Match] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "wake_version": WAKE_VERSION,
            "considered": self.considered,
            "already_seen": self.skipped,
            "no_match": self.no_match,
            "matched": self.matched,
            "findings_new": self.findings_new,
            "findings_known": self.findings_known,
            "uncertain_matches": self.uncertain,
            "seconds": round(self.seconds, 2),
            "errors": list(self.errors),
            "matches": [m.to_dict() for m in self.matches],
        }

    def summary(self) -> str:
        parts = [
            f"{self.considered} advisories",
            f"{self.skipped} already known (an alias of one we have)",
            f"{self.no_match} did not touch us",
            f"{self.matched} matched",
            f"{self.findings_new} new findings",
        ]
        if self.uncertain:
            parts.append(f"{self.uncertain} could not be narrowed by version")
        if self.errors:
            parts.append(f"{len(self.errors)} ERRORS")
        return ", ".join(parts)


class AdvisoryLog:
    """Append-only record of every advisory we have looked at, and what we decided.

    Separate from the findings ledger on purpose. The ledger is about weaknesses in our
    estate; this is about the feed we watch. An advisory that touched nothing produces no
    finding and still has to leave a trace, or "we checked" is unprovable.
    """

    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        self._db = sqlite3.connect(self.path)
        self._db.row_factory = sqlite3.Row
        if self.path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> AdvisoryLog:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def seen(self, advisory: Advisory) -> bool:
        """Have we looked at this one before, under ANY of its identifiers?

        Advisories carry aliases (GHSA, CVE, PYSEC for one flaw) and different feeds lead
        with different ones. Matching on the primary id alone would process the same
        advisory once per feed.
        """
        ids = list(advisory.all_ids())
        placeholders = ",".join("?" for _ in ids)
        row = self._db.execute(
            f"SELECT 1 FROM advisory_log WHERE advisory_id IN ({placeholders}) LIMIT 1", ids
        ).fetchone()
        return row is not None

    def record(
        self, advisory: Advisory, decision: str, *, matches: int = 0, note: str = ""
    ) -> None:
        """One row per advisory considered. Written for BOTH outcomes."""
        now = datetime.now(UTC).isoformat()
        rows = [
            (
                identifier,
                now,
                advisory.source,
                decision,
                matches,
                note,
                json.dumps(advisory.to_dict()),
            )
            for identifier in advisory.all_ids()
        ]
        self._db.executemany(
            "INSERT INTO advisory_log "
            "(advisory_id, seen_at, source, decision, matches, note, document) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        self._db.commit()

    def history(self, advisory_id: str) -> list[dict[str, Any]]:
        rows = self._db.execute(
            "SELECT * FROM advisory_log WHERE advisory_id = ? ORDER BY seq", (advisory_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def count(self) -> int:
        """Distinct advisories, not rows - one advisory writes a row per alias."""
        row = self._db.execute("SELECT COUNT(DISTINCT document) AS n FROM advisory_log").fetchone()
        return int(row["n"]) if row else 0


# ── turning a match into a finding ───────────────────────────────────────────


def finding_from_match(match: Match) -> Finding:
    """One match becomes one Finding, in the schema everything else already speaks.

    `reachable` stays None. We have established that a vulnerable version is installed,
    which is not the same as establishing that an attacker can get to it - and Phase 1's
    rule is that None means NOT COMPUTED, never "probably fine".
    """
    advisory = match.advisory
    return Finding(
        source="osv",
        # The CANONICAL id, not the record id: OSV hands back the same flaw as GHSA-...
        # and PYSEC-... with one shared CVE, and keying on the record would create two
        # findings for one vulnerability. See Advisory.canonical_id.
        rule_id=f"osv/{advisory.canonical_id()}",
        asset_id=match.item.asset_id,
        location={
            "kind": "package",
            "manifest": match.item.manifest,
            "package": match.item.name,
            "version": match.item.version,
        },
        provenance=Provenance(
            scanner="fixladder.advisory",
            scanner_version=ADVISORY_VERSION,
        ),
        severity=advisory.severity,
        reachable=None,
        trigger={
            "kind": "advisory",
            "advisory_id": advisory.canonical_id(),
            "reported_as": advisory.advisory_id,
            "source": advisory.source,
            "published": advisory.published,
        },
        detail={
            "why": advisory.summary or f"{advisory.advisory_id} affects this package",
            "aliases": list(advisory.aliases),
            "fixed_in": match.fixed_in or "",
            "match_reason": match.reason,
            # False means the package matched but the version could not be compared.
            # Carried into the report so nobody reads an unnarrowed hit as a proven one.
            "version_confirmed": match.certain,
            "ecosystem": match.item.ecosystem,
            "dev_only": match.item.dev_only,
        },
    )


# ── the loop ─────────────────────────────────────────────────────────────────


def wake(
    advisories: Iterable[Advisory],
    inventory: Sequence[InventoryItem],
    *,
    log: AdvisoryLog,
    ledger: Ledger | None = None,
    replay: bool = False,
) -> WakeReport:
    """Consider each advisory, match it, record what happened. Runs unattended.

    `replay=True` re-processes advisories already in the log, which is what the Phase 8
    eval needs and what a human needs after fixing a matching bug. It never suppresses the
    log row; a replay is another row, so the history stays honest.

    Raises nothing for a normal miss. An advisory that errors is recorded in the report
    and the run CONTINUES - one malformed record from a feed must not stop the night's
    work - but it lands in `errors`, and `report.clean` goes false so a caller can fail
    the run overall.
    """
    started = time.perf_counter()
    report = WakeReport()

    for advisory in advisories:
        report.considered += 1
        try:
            if not replay and log.seen(advisory):
                report.skipped += 1
                continue

            matches = match_advisory(advisory, inventory)
            if not matches:
                report.no_match += 1
                log.record(advisory, "no-match", note="does not touch our inventory")
                continue

            report.matched += 1
            report.matches.extend(matches)
            report.uncertain += sum(1 for m in matches if not m.certain)

            if ledger is not None:
                for match in matches:
                    finding = finding_from_match(match)
                    before = ledger.current(finding.finding_id)
                    ledger.record_found(finding, actor=MATCHER)
                    if before is None:
                        report.findings_new += 1
                    else:
                        report.findings_known += 1

            log.record(
                advisory,
                "match",
                matches=len(matches),
                note="; ".join(f"{m.item.name} {m.item.version}" for m in matches[:5]),
            )
        except Exception as exc:  # noqa: BLE001 - one bad record must not end the run
            report.errors.append(f"{advisory.advisory_id}: {exc!r}")

    report.seconds = time.perf_counter() - started
    return report


def wake_from_feed(
    feed: Path | str,
    inventory: Sequence[InventoryItem],
    *,
    log: AdvisoryLog,
    ledger: Ledger | None = None,
    replay: bool = False,
) -> WakeReport:
    """Read a stored feed and run. `AdvisoryFeedUnavailable` is deliberately NOT caught."""
    from fixladder.advisory import load_advisories

    return wake(load_advisories(feed), inventory, log=log, ledger=ledger, replay=replay)


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point, so a scheduler can run exactly what a human runs."""
    import argparse
    import sys

    from fixladder.advisory import inventory_from_pipeline

    ap = argparse.ArgumentParser(description="Wake on an advisory feed and match it.")
    ap.add_argument("--feed", required=True, help="stored OSV advisories (json or jsonl)")
    ap.add_argument("--inventory", required=True, help="a `fixladder pipeline --json-out` report")
    ap.add_argument("--asset-id", default="localhost")
    ap.add_argument("--log", default="advisory-log.db")
    ap.add_argument("--ledger", default=None, help="findings ledger; omit to match only")
    ap.add_argument("--replay", action="store_true", help="re-process advisories already seen")
    args = ap.parse_args(list(argv) if argv is not None else None)

    try:
        inventory = inventory_from_pipeline(
            json.loads(Path(args.inventory).read_text(encoding="utf-8")), asset_id=args.asset_id
        )
    except (OSError, json.JSONDecodeError) as exc:
        print(f"could not read the inventory: {exc}", file=sys.stderr)
        return 2

    ledger = Ledger(args.ledger) if args.ledger else None
    try:
        with AdvisoryLog(args.log) as log:
            report = wake_from_feed(
                args.feed, inventory, log=log, ledger=ledger, replay=args.replay
            )
    except AdvisoryFeedUnavailable as exc:
        # Loud on purpose. A feed we could not read is not a quiet night.
        print(f"FEED UNAVAILABLE (this is not 'no new advisories'): {exc}", file=sys.stderr)
        return 2
    finally:
        if ledger is not None:
            ledger.close()

    print(report.summary())
    for match in report.matches:
        flag = "" if match.certain else "  [version not confirmed]"
        print(
            f"  {match.advisory.advisory_id}  {match.item.name} {match.item.version}"
            f" -> fix {match.fixed_in or 'none published'}{flag}"
        )
    for error in report.errors:
        print(f"  ERROR {error}", file=sys.stderr)
    return 0 if report.clean else 1


__all__ = [
    "MATCHER",
    "WAKE_VERSION",
    "AdvisoryLog",
    "WakeReport",
    "finding_from_match",
    "wake",
    "wake_from_feed",
]


if __name__ == "__main__":
    import sys

    sys.exit(main())
