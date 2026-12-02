#!/usr/bin/env python3
"""Eval E8 - does it work unattended?

Phase 8's gate, from IMPLEMENTATION-PLAN.md §6b:

    Replay a stored advisory against a frozen asset snapshot.
    Pass mark: correct match, no human, < 1 hour.

    python scripts/eval_phase8.py
    python scripts/eval_phase8.py --live   # also fetch from the real OSV API

Exit 0 = pass. Exit 1 = fail, and the output says which check and why.

## Which data is real, and which we chose

The advisories are real OSV records, stored verbatim in `tests/fixtures/`. We did not write
them, and that side is the point: the thing being measured is whether we can read what the
world actually publishes, so inventing it would defeat the eval.

The snapshot is `tests/fixtures/pipeline_sample.json`: the scanner's real output for
`examples/vulnerable-app`. The scan is real, but the project is one we made up, and its
package list was chosen knowing this eval needs `python-multipart` 0.0.9 in it. Until
December 2026 the snapshot came from a real project; it was replaced so that nothing in the
repository comes from one. What it lost is independence on the inventory side, so the claim
here is about reading real advisories, not about meeting an unplanned project.

## What "unattended" has to mean

Not just "it ran". Four properties, each checked:

  - it reaches a verdict on every advisory without being asked anything;
  - running it twice creates nothing new, because feeds overlap and re-send;
  - an advisory that touches nothing costs a log line, not a scan;
  - a feed it could not read stops the run LOUDLY instead of reporting a quiet night.

The last one is the only failure that is genuinely dangerous, because a broken feed and a
calm week produce the same reassuring silence.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fixladder.advisory import (  # noqa: E402
    AdvisoryFeedUnavailable,
    inventory_from_pipeline,
    load_advisories,
    match_advisory,
    parse_osv,
)
from fixladder.ledger import Ledger  # noqa: E402
from fixladder.wake import AdvisoryLog, wake, wake_from_feed  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
SNAPSHOT = REPO / "tests" / "fixtures" / "pipeline_sample.json"
FIXTURES = REPO / "tests" / "fixtures"
FEED = FIXTURES / "osv-python-multipart.json"

Result = tuple[bool, str]

# What the stored feed is known to contain. Ground truth, written down, so a silent
# change upstream or a broken parser fails loudly instead of measuring nothing.
EXPECTED_PACKAGE = "python-multipart"
EXPECTED_VERSION = "0.0.9"
EXPECTED_FLAWS = 8  # distinct CVEs; OSV returns each one twice (GHSA + PYSEC)
EXPECTED_RECORDS = 16


def check_inputs_are_real(state: dict) -> Result:
    """The advisories must be upstream data we did not write; the snapshot a real scan."""
    if not SNAPSHOT.is_file():
        return False, f"the frozen snapshot is missing at {SNAPSHOT}"
    if not FEED.is_file():
        return False, f"the stored advisory feed is missing at {FEED}"

    doc = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    inventory = inventory_from_pipeline(doc, asset_id="sample-app")
    advisories = load_advisories(FEED)
    state["inventory"] = inventory
    state["advisories"] = advisories

    if len(advisories) != EXPECTED_RECORDS:
        return False, f"the feed has {len(advisories)} records, expected {EXPECTED_RECORDS}"
    ecosystems = {i.ecosystem for i in inventory}
    return True, (
        f"{len(inventory)} packages across {sorted(ecosystems)} from a real scan of the demo app, "
        f"{len(advisories)} real OSV records"
    )


def check_the_match_is_correct(state: dict) -> Result:
    """The plan's words: a CORRECT match. Not just any match."""
    inventory = state["inventory"]
    hits = []
    for advisory in state["advisories"]:
        hits.extend(match_advisory(advisory, inventory))
    if not hits:
        return False, "no advisory matched the snapshot at all"

    wrong = [h for h in hits if h.item.name != EXPECTED_PACKAGE]
    if wrong:
        return False, f"matched packages we did not expect: {sorted({h.item.name for h in wrong})}"
    versions = {h.item.version for h in hits}
    if versions != {EXPECTED_VERSION}:
        return False, f"matched versions {versions}, expected {{{EXPECTED_VERSION!r}}}"
    unconfirmed = [h for h in hits if not h.certain]
    return True, (
        f"{len(hits)} matches, all {EXPECTED_PACKAGE} {EXPECTED_VERSION}, "
        f"{len(hits) - len(unconfirmed)} confirmed by version arithmetic"
    )


def check_one_flaw_is_one_finding(state: dict) -> Result:
    """OSV returns each flaw twice. A client must not see it twice."""
    with AdvisoryLog() as log, Ledger() as ledger:
        wake(state["advisories"], state["inventory"], log=log, ledger=ledger)
        findings = ledger.open_findings()
    ids = {f.rule_id for f in findings}
    if len(findings) != EXPECTED_FLAWS:
        return False, (
            f"{len(findings)} findings for {EXPECTED_FLAWS} real flaws "
            f"({EXPECTED_RECORDS} records). Ids: {sorted(ids)[:4]}"
        )
    not_cve = [i for i in ids if not i.startswith("osv/CVE-")]
    if not_cve:
        return False, f"findings keyed on a record id rather than the CVE: {not_cve}"
    return True, f"{EXPECTED_RECORDS} records collapsed to {len(findings)} findings, keyed by CVE"


def check_it_finishes_unattended(state: dict) -> Result:
    """No prompts, no input, and a verdict on every advisory."""
    started = time.perf_counter()
    with (
        AdvisoryLog(state["work"] / "log.db") as log,
        Ledger(state["work"] / "ledger.db") as ledger,
    ):
        report = wake_from_feed(FEED, state["inventory"], log=log, ledger=ledger)
    elapsed = time.perf_counter() - started
    state["first_run"] = report

    if report.considered != EXPECTED_RECORDS:
        return False, f"considered {report.considered} of {EXPECTED_RECORDS}"
    if not report.clean:
        return False, f"the run reported errors: {report.errors[:2]}"
    if elapsed > 3600:
        return False, f"took {elapsed / 60:.0f} minutes, over the one-hour bar"
    return True, f"{report.summary()}, in {elapsed:.1f}s (bar: under an hour)"


def check_running_twice_changes_nothing(state: dict) -> Result:
    """Feeds overlap and re-send. Unattended means idempotent or it means noise."""
    with (
        AdvisoryLog(state["work"] / "log.db") as log,
        Ledger(state["work"] / "ledger.db") as ledger,
    ):
        before = len(ledger.open_findings())
        report = wake_from_feed(FEED, state["inventory"], log=log, ledger=ledger)
        after = len(ledger.open_findings())
    if after != before:
        return False, f"a second run changed the findings from {before} to {after}"
    if report.findings_new:
        return False, f"a second run created {report.findings_new} findings"
    return True, f"second run: {report.skipped} already known, 0 new, {after} findings unchanged"


def check_a_miss_costs_a_log_line(state: dict) -> Result:
    """ "no match => log one line and stop. Cost: near zero"."""
    advisory = parse_osv(
        {
            "id": "GHSA-nothing-to-do-with-us",
            "affected": [
                {
                    "package": {"name": "a-package-we-do-not-ship", "ecosystem": "PyPI"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                }
            ],
        }
    )
    with AdvisoryLog() as log, Ledger() as ledger:
        report = wake([advisory], state["inventory"], log=log, ledger=ledger)
        rows = log.history("GHSA-nothing-to-do-with-us")
        findings = len(ledger.open_findings())
    if report.no_match != 1 or findings:
        return False, f"a miss produced {findings} findings and {report.matched} matches"
    if len(rows) != 1 or rows[0]["decision"] != "no-match":
        return False, f"a miss left {len(rows)} log rows: {rows}"
    return True, "one row, no finding, no work"


def check_a_dead_feed_stops_the_run(state: dict) -> Result:
    """The dangerous failure: a broken feed and a calm week look identical."""
    with AdvisoryLog() as log:
        try:
            wake_from_feed(state["work"] / "not-a-feed.json", state["inventory"], log=log)
        except AdvisoryFeedUnavailable as exc:
            return True, f"halted loudly: {str(exc)[:70]}"
    return False, "a missing feed was treated as 'no new advisories'"


def check_an_upgraded_snapshot_stops_matching(state: dict) -> Result:
    """The other direction: once we upgrade, the advisory must stop firing.

    Without this the eval only proves we can say yes, and a matcher that always says yes
    passes every other check here.
    """
    from dataclasses import replace

    upgraded = [
        replace(i, version="0.0.31") if i.name == EXPECTED_PACKAGE else i
        for i in state["inventory"]
    ]
    hits = []
    for advisory in state["advisories"]:
        hits.extend(
            m for m in match_advisory(advisory, upgraded) if m.item.name == EXPECTED_PACKAGE
        )
    if hits:
        return False, f"{len(hits)} advisories still matched after upgrading to 0.0.31"
    return True, f"upgrading {EXPECTED_PACKAGE} to 0.0.31 silences all {EXPECTED_RECORDS} records"


def check_live_feed(state: dict) -> Result:
    """Optional: the real API, to prove our parser handles what upstream really sends."""
    if not state["live"]:
        return True, "skipped (pass --live to query the real OSV API)"
    import requests

    try:
        response = requests.post(
            "https://api.osv.dev/v1/query",
            json={
                "package": {"name": EXPECTED_PACKAGE, "ecosystem": "PyPI"},
                "version": EXPECTED_VERSION,
            },
            timeout=30,
        )
        response.raise_for_status()
        payload = response.json()
    except Exception as exc:  # noqa: BLE001 - any network failure is one outcome here
        return False, f"could not reach OSV: {exc!r}"

    advisories = [parse_osv(v) for v in payload.get("vulns") or []]
    if not advisories:
        return False, "the live API returned no advisories for a package we know is vulnerable"
    hits = [m for a in advisories for m in match_advisory(a, state["inventory"])]
    return True, (
        f"live OSV returned {len(advisories)} records, "
        f"{len({a.canonical_id() for a in advisories})} distinct flaws, {len(hits)} matches"
    )


CHECKS = [
    ("real advisories, and a real scan of the demo app", check_inputs_are_real),
    ("the match is correct, not merely present", check_the_match_is_correct),
    ("one flaw produces one finding", check_one_flaw_is_one_finding),
    ("it finishes unattended, under the hour", check_it_finishes_unattended),
    ("running it twice changes nothing", check_running_twice_changes_nothing),
    ("an advisory that misses costs one log line", check_a_miss_costs_a_log_line),
    ("a feed it cannot read stops the run", check_a_dead_feed_stops_the_run),
    ("upgrading the package silences the advisory", check_an_upgraded_snapshot_stops_matching),
    ("the live OSV API, if asked", check_live_feed),
]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Phase 8 gate: does it work unattended?")
    ap.add_argument("--live", action="store_true", help="also query the real OSV API")
    args = ap.parse_args(argv)

    print("=" * 72)
    print("EVAL E8 - does it work unattended?")
    print("=" * 72)
    print("(REAL OSV records we did not write; a real scan of the demo app we did)")

    work = pathlib.Path(tempfile.mkdtemp(prefix="e8-"))
    state: dict = {"work": work, "live": args.live}
    results = []
    try:
        for i, (name, fn) in enumerate(CHECKS, 1):
            print(f"\n[{i}/{len(CHECKS)}] {name} ... ", end="", flush=True)
            try:
                ok, detail = fn(state)
            except AdvisoryFeedUnavailable as exc:
                ok, detail = False, f"feed unavailable: {exc}"
            except Exception as exc:  # noqa: BLE001
                ok, detail = False, f"check itself errored: {exc!r}"
            print("PASS" if ok else "FAIL")
            print(f"      {detail}")
            results.append((name, ok))
            if i == 1 and not ok:
                print("\n      Stopping: without the inputs nothing below measures anything.")
                break
    finally:
        shutil.rmtree(work, ignore_errors=True)

    passed = sum(1 for _, ok in results if ok)
    print("\n" + "=" * 72)
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nE8: {passed}/{len(CHECKS)}  pass mark {len(CHECKS)}/{len(CHECKS)}")
    print("   (plan bar: correct match, no human, under an hour)")
    print("=" * 72)

    print("\nWhat this does NOT prove:")
    print("  - that we would catch an advisory for an ecosystem we cannot order. npm and")
    print("    the rest match by name and are flagged 'version not confirmed', which is")
    print("    honest but noisier than a real comparator would be.")
    print("  - that a matched advisory gets FIXED. This phase wakes up and finds; the")
    print("    fixing is Phase 5's agent and the Phase 7 ladder, wired in after this.")
    print("  - that the feed is complete. We match what we are given. A vulnerability with")
    print("    no published advisory is invisible to every tool of this kind, including this one.")

    if passed < len(CHECKS):
        print("\nPhase 8 is NOT done. Fix the failures above and re-run.")
        return 1
    print("\nPhase 8 gate PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
