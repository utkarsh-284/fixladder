"""Behaviour contracts for advisory matching and the unattended wake loop.

Phase 8. Nothing here needs a network, Semgrep or a model - matching is arithmetic and
string comparison, which is the whole point of doing it deterministically.

The contracts that carry this phase:

  1. **A version we cannot compare is not a version we are safe from.** Unknown reads as
     a match flagged `certain=False`, never as "not affected".
  2. **A feed we could not read is not a feed with no news.** It raises; the loop lets it
     through rather than reporting a quiet night.
  3. **One flaw is one finding**, even when OSV hands it to us twice under two names.
  4. Every advisory leaves a row, matched or not, or "we checked" is unprovable.
"""

import json
from pathlib import Path

import pytest

from fixladder.advisory import (
    AdvisoryFeedUnavailable,
    AffectedPackage,
    InventoryItem,
    inventory_from_pipeline,
    is_affected,
    load_advisories,
    match_advisory,
    normalise_package,
    parse_osv,
    version_in_range,
)
from fixladder.ledger import Ledger, LedgerError
from fixladder.wake import MATCHER, AdvisoryLog, finding_from_match, wake, wake_from_feed


def osv(
    advisory_id="GHSA-test-0001",
    name="python-multipart",
    ecosystem="PyPI",
    events=None,
    versions=None,
    aliases=None,
    severity="HIGH",
):
    """One OSV record, in the shape the real API returns."""
    affected = {"package": {"name": name, "ecosystem": ecosystem}}
    if events is not None:
        affected["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
    if versions is not None:
        affected["versions"] = versions
    return {
        "id": advisory_id,
        "aliases": aliases or [],
        "summary": "A deliberately planted advisory",
        "published": "2026-01-01T00:00:00Z",
        "database_specific": {"severity": severity},
        "affected": [affected],
    }


def item(name="python-multipart", version="0.0.9", ecosystem="PyPI", asset_id="a1"):
    return InventoryItem(
        ecosystem=ecosystem, name=name, version=version, asset_id=asset_id, manifest="req.txt"
    )


# ── the rule that shapes the module ──────────────────────────────────────────


def test_a_version_we_cannot_compare_is_not_one_we_are_safe_from():
    """npm ordering is a grammar we do not implement. Unknown must not read as safe."""
    advisory = parse_osv(
        osv(name="@babel/core", ecosystem="npm", events=[{"introduced": "0"}, {"fixed": "7.29.6"}])
    )
    matches = match_advisory(
        advisory, [item(name="@babel/core", version="7.29.0", ecosystem="npm")]
    )
    assert len(matches) == 1
    assert matches[0].certain is False
    assert "cannot order versions" in matches[0].reason


def test_an_unparseable_version_is_not_ruled_out():
    advisory = parse_osv(osv(events=[{"introduced": "0"}, {"fixed": "0.0.18"}]))
    matches = match_advisory(advisory, [item(version="not-a-version")])
    assert len(matches) == 1
    assert matches[0].certain is False


def test_an_advisory_with_no_version_information_still_matches():
    """Naming our package and nothing else is a reason to look, not a reason to relax."""
    advisory = parse_osv(osv())
    matches = match_advisory(advisory, [item()])
    assert len(matches) == 1
    assert matches[0].certain is False
    assert "no version information" in matches[0].reason


# ── version ranges ───────────────────────────────────────────────────────────


def test_a_version_below_the_fix_is_affected():
    advisory = parse_osv(osv(events=[{"introduced": "0"}, {"fixed": "0.0.18"}]))
    matches = match_advisory(advisory, [item(version="0.0.9")])
    assert len(matches) == 1
    assert matches[0].certain is True
    assert matches[0].fixed_in == "0.0.18"


def test_the_fixed_version_itself_is_not_affected():
    """`fixed` is exclusive. Off by one here means telling a client to upgrade twice."""
    advisory = parse_osv(osv(events=[{"introduced": "0"}, {"fixed": "0.0.18"}]))
    assert match_advisory(advisory, [item(version="0.0.18")]) == []


def test_a_version_above_the_fix_is_not_affected():
    advisory = parse_osv(osv(events=[{"introduced": "0"}, {"fixed": "0.0.18"}]))
    assert match_advisory(advisory, [item(version="0.0.31")]) == []


def test_a_version_below_introduced_is_not_affected():
    advisory = parse_osv(osv(events=[{"introduced": "2.0"}, {"fixed": "2.5"}]))
    assert match_advisory(advisory, [item(version="1.9")]) == []
    assert len(match_advisory(advisory, [item(version="2.1")])) == 1


def test_last_affected_is_inclusive_where_fixed_is_not():
    assert version_in_range("2.5", "0", None, "2.5", "PyPI") is True
    assert version_in_range("2.5", "0", "2.5", None, "PyPI") is False


def test_a_range_with_no_upper_bound_still_affects_everything_after_it():
    """No fix published yet. Everything from `introduced` on is affected."""
    advisory = parse_osv(osv(events=[{"introduced": "1.0"}]))
    assert len(match_advisory(advisory, [item(version="99.0")])) == 1
    assert advisory.affected[0].ranges == (("1.0", None, None),)


def test_multiple_windows_in_one_range_are_kept_apart():
    """Introduced/fixed/introduced/fixed is two windows, not one big one."""
    advisory = parse_osv(
        osv(
            events=[
                {"introduced": "1.0"},
                {"fixed": "1.5"},
                {"introduced": "2.0"},
                {"fixed": "2.5"},
            ]
        )
    )
    assert len(advisory.affected[0].ranges) == 2
    assert len(match_advisory(advisory, [item(version="1.2")])) == 1
    assert match_advisory(advisory, [item(version="1.7")]) == []
    assert len(match_advisory(advisory, [item(version="2.2")])) == 1


def test_an_explicit_version_list_beats_range_arithmetic():
    advisory = parse_osv(osv(versions=["0.0.9", "0.0.10"]))
    matches = match_advisory(advisory, [item(version="0.0.9")])
    assert matches[0].certain is True
    assert "version list" in matches[0].reason


def test_a_version_absent_from_an_explicit_list_is_not_affected():
    advisory = parse_osv(osv(versions=["0.0.1", "0.0.2"]))
    assert match_advisory(advisory, [item(version="0.0.9")]) == []


# ── names ────────────────────────────────────────────────────────────────────


def test_pypi_names_are_normalised_the_way_pypi_does_it():
    """PEP 503: runs of -, _ and . are one separator, and case does not matter."""
    for spelling in (
        "Python-Multipart",
        "python_multipart",
        "PYTHON.MULTIPART",
        "python__multipart",
    ):
        assert normalise_package(spelling, "PyPI") == "python-multipart"


def test_a_differently_spelled_package_still_matches():
    """Getting this wrong silently misses advisories for real dependencies."""
    advisory = parse_osv(
        osv(name="Python_Multipart", events=[{"introduced": "0"}, {"fixed": "1.0"}])
    )
    assert len(match_advisory(advisory, [item(name="python-multipart", version="0.0.9")])) == 1


def test_a_different_ecosystem_is_a_different_package():
    """Same name, different registry, different thing."""
    advisory = parse_osv(osv(name="jwt", ecosystem="npm", events=[{"introduced": "0"}]))
    assert match_advisory(advisory, [item(name="jwt", version="1.0", ecosystem="PyPI")]) == []


# ── one flaw, one finding ────────────────────────────────────────────────────


def test_the_same_flaw_under_two_names_gets_one_canonical_id():
    """OSV really does return the same vulnerability twice.

    Measured on a real query for one package: 16 records, 8 actual flaws, every one
    present as both GHSA-... and PYSEC-... with a shared CVE. Keying a finding on the
    record id would show a client one vulnerability twice and double-count the exposure
    window.
    """
    ghsa = parse_osv(osv("GHSA-59g5-xgcq-4qw3", aliases=["CVE-2024-53981", "PYSEC-2026-1851"]))
    pysec = parse_osv(osv("PYSEC-2026-1851", aliases=["CVE-2024-53981"]))
    assert ghsa.canonical_id() == pysec.canonical_id() == "CVE-2024-53981"


def test_an_advisory_with_no_cve_keeps_its_own_id():
    assert parse_osv(osv("GHSA-only", aliases=[])).canonical_id() == "GHSA-only"


def test_the_canonical_id_is_stable_when_several_cves_are_listed():
    a = parse_osv(osv("GHSA-x", aliases=["CVE-2026-2", "CVE-2026-1"]))
    b = parse_osv(osv("PYSEC-y", aliases=["CVE-2026-1", "CVE-2026-2"]))
    assert a.canonical_id() == b.canonical_id()


def test_two_records_of_one_flaw_produce_one_finding():
    ghsa = parse_osv(osv("GHSA-a", aliases=["CVE-2026-9"], versions=["0.0.9"]))
    pysec = parse_osv(osv("PYSEC-b", aliases=["CVE-2026-9"], versions=["0.0.9"]))
    one = finding_from_match(match_advisory(ghsa, [item()])[0])
    two = finding_from_match(match_advisory(pysec, [item()])[0])
    assert one.finding_id == two.finding_id


# ── findings ─────────────────────────────────────────────────────────────────


def test_a_match_becomes_a_finding_with_reachability_uncomputed():
    """A vulnerable version being installed is not proof an attacker can reach it."""
    advisory = parse_osv(osv(events=[{"introduced": "0"}, {"fixed": "0.0.18"}]))
    finding = finding_from_match(match_advisory(advisory, [item()])[0])
    assert finding.source == "osv"
    assert finding.reachable is None
    assert finding.location["kind"] == "package"
    assert finding.detail["fixed_in"] == "0.0.18"
    assert finding.detail["version_confirmed"] is True


def test_an_unconfirmed_version_is_flagged_on_the_finding():
    advisory = parse_osv(osv(name="x", ecosystem="npm", events=[{"introduced": "0"}]))
    finding = finding_from_match(match_advisory(advisory, [item(name="x", ecosystem="npm")])[0])
    assert finding.detail["version_confirmed"] is False


def test_a_finding_records_which_record_it_came_from():
    """The canonical id identifies the flaw; the record id is how to look it up again."""
    advisory = parse_osv(osv("GHSA-abc", aliases=["CVE-2026-1"], versions=["0.0.9"]))
    finding = finding_from_match(match_advisory(advisory, [item()])[0])
    assert finding.rule_id == "osv/CVE-2026-1"
    assert finding.trigger["reported_as"] == "GHSA-abc"


def test_the_matcher_is_a_rule_and_the_ledger_agrees():
    """Matching is arithmetic. The ledger refuses a finding from anything but a rule."""
    assert MATCHER.kind == "rule"


# ── the feed fails closed ────────────────────────────────────────────────────


def test_a_missing_feed_raises_rather_than_reporting_a_quiet_night(tmp_path):
    """And says WHICH feed, because this fires at 3am with nobody watching.

    The assertion on the message is not decoration. Deleting the existence check still
    raises - the read fails a line later - so "does it raise" passed either way and a
    mutation survived. What the check actually buys is an operator-facing message naming
    the path, instead of a bare errno from a file read.
    """
    missing = tmp_path / "nothing-here.json"
    with pytest.raises(AdvisoryFeedUnavailable) as exc:
        load_advisories(missing)
    assert "no advisory feed at" in str(exc.value)
    assert "nothing-here.json" in str(exc.value)


def test_an_unreadable_feed_raises(tmp_path):
    bad = tmp_path / "feed.json"
    bad.write_text("{ not json at all", encoding="utf-8")
    with pytest.raises(AdvisoryFeedUnavailable):
        load_advisories(bad)


def test_an_empty_feed_file_raises(tmp_path):
    empty = tmp_path / "feed.jsonl"
    empty.write_text("\n\n", encoding="utf-8")
    with pytest.raises(AdvisoryFeedUnavailable):
        load_advisories(empty)


def test_the_wake_loop_does_not_swallow_a_dead_feed(tmp_path):
    """The worst failure this design can have is a nightly run that reports 'nothing'."""
    with AdvisoryLog() as log, pytest.raises(AdvisoryFeedUnavailable):
        wake_from_feed(tmp_path / "gone.json", [], log=log)


def test_a_feed_can_be_a_list_a_single_record_or_json_lines(tmp_path):
    one, many, lines = tmp_path / "1.json", tmp_path / "n.json", tmp_path / "l.jsonl"
    one.write_text(json.dumps(osv("A")), encoding="utf-8")
    many.write_text(json.dumps([osv("B"), osv("C")]), encoding="utf-8")
    lines.write_text("\n".join(json.dumps(osv(i)) for i in ("D", "E")), encoding="utf-8")
    assert len(load_advisories(one)) == 1
    assert len(load_advisories(many)) == 2
    assert len(load_advisories(lines)) == 2


def test_an_osv_query_response_is_understood(tmp_path):
    """The API wraps results in {"vulns": [...]}, which is what a live fetch returns."""
    feed = tmp_path / "q.json"
    feed.write_text(json.dumps({"vulns": [osv("A"), osv("B")]}), encoding="utf-8")
    assert len(load_advisories(feed)) == 2


# ── the loop ─────────────────────────────────────────────────────────────────


def test_an_advisory_that_touches_nothing_is_logged_and_costs_nothing():
    advisory = parse_osv(osv(name="something-we-do-not-ship", events=[{"introduced": "0"}]))
    with AdvisoryLog() as log:
        report = wake([advisory], [item()], log=log)
        assert report.no_match == 1
        assert report.matched == 0
        assert log.history(advisory.advisory_id)[0]["decision"] == "no-match"


def test_a_second_run_creates_nothing_new():
    """Feeds overlap and re-send. An unattended loop must be idempotent."""
    advisory = parse_osv(osv(versions=["0.0.9"]))
    with AdvisoryLog() as log, Ledger() as ledger:
        first = wake([advisory], [item()], log=log, ledger=ledger)
        second = wake([advisory], [item()], log=log, ledger=ledger)
        assert first.findings_new == 1
        assert second.findings_new == 0
        assert second.skipped == 1
        assert len(ledger.open_findings()) == 1


def test_replay_reprocesses_without_duplicating_the_finding():
    advisory = parse_osv(osv(versions=["0.0.9"]))
    with AdvisoryLog() as log, Ledger() as ledger:
        wake([advisory], [item()], log=log, ledger=ledger)
        again = wake([advisory], [item()], log=log, ledger=ledger, replay=True)
        assert again.matched == 1
        assert again.findings_new == 0
        assert len(ledger.open_findings()) == 1


def test_an_alias_of_an_advisory_we_have_seen_is_not_reprocessed():
    ghsa = parse_osv(osv("GHSA-a", aliases=["CVE-2026-9"], versions=["0.0.9"]))
    pysec = parse_osv(osv("PYSEC-b", aliases=["CVE-2026-9"], versions=["0.0.9"]))
    with AdvisoryLog() as log:
        wake([ghsa], [item()], log=log)
        assert wake([pysec], [item()], log=log).skipped == 1


def test_one_bad_record_does_not_end_the_night():
    """A feed will eventually hand us something odd. The rest of the work still matters."""

    class Exploding:
        """A record that blows up when the matcher reaches into it.

        An earlier version of this test used a package name of None, which normalises to
        an empty string and simply does not match - so it exercised the happy path and
        asserted nothing. Feeds fail in ways that raise, not in ways that tidy themselves.
        """

        advisory_id = "BOOM"
        source = "test"

        def all_ids(self):
            return ("BOOM",)

        def to_dict(self):
            return {"advisory_id": "BOOM"}

        @property
        def affected(self):
            raise ValueError("this record is malformed")

    broken = Exploding()
    good = parse_osv(osv("GOOD", versions=["0.0.9"]))
    with AdvisoryLog() as log:
        report = wake([broken, good], [item()], log=log)
    assert report.matched == 1, "the good advisory was still processed"
    assert report.errors, "the bad one was recorded as an error"
    assert report.clean is False


def test_every_advisory_considered_leaves_a_row():
    """ "Did we look at CVE-xxxx?" must have an answer that is a row, not a memory."""
    hit = parse_osv(osv("HIT", versions=["0.0.9"]))
    miss = parse_osv(osv("MISS", name="not-ours", events=[{"introduced": "0"}]))
    with AdvisoryLog() as log:
        wake([hit, miss], [item()], log=log)
        assert log.history("HIT")[0]["decision"] == "match"
        assert log.history("MISS")[0]["decision"] == "no-match"


def test_the_report_counts_what_could_not_be_narrowed():
    npm = parse_osv(osv(name="x", ecosystem="npm", events=[{"introduced": "0"}]))
    with AdvisoryLog() as log:
        report = wake([npm], [item(name="x", ecosystem="npm")], log=log)
    assert report.uncertain == 1
    assert "could not be narrowed" in report.summary()


def test_a_model_cannot_be_the_actor_that_records_a_match():
    """Belt and braces on the rule that overrides everything."""
    from fixladder.ledger import Actor

    advisory = parse_osv(osv(versions=["0.0.9"]))
    finding = finding_from_match(match_advisory(advisory, [item()])[0])
    with Ledger() as ledger, pytest.raises(LedgerError):
        ledger.record_found(finding, actor=Actor(kind="model", name="some-model"))


# ── inventory ────────────────────────────────────────────────────────────────


def test_an_inventory_is_built_from_a_real_pipeline_run():
    """The pipeline writes one row per package-advisory pair; we want distinct packages."""
    doc = {
        "deps": {
            "findings": [
                {"package": "flask", "version": "1.0", "ecosystem": "PyPI", "advisory": "A"},
                {"package": "flask", "version": "1.0", "ecosystem": "PyPI", "advisory": "B"},
                {"package": "requests", "version": "2.0", "ecosystem": "PyPI"},
            ]
        }
    }
    inventory = inventory_from_pipeline(doc, asset_id="x")
    assert len(inventory) == 2
    assert {i.name for i in inventory} == {"flask", "requests"}


def test_a_plain_list_of_packages_is_accepted_too():
    doc = {"deps": [{"package": "flask", "version": "1.0", "ecosystem": "PyPI"}]}
    assert len(inventory_from_pipeline(doc, asset_id="x")) == 1


def test_rows_without_a_package_or_version_are_skipped_not_guessed():
    doc = {"deps": {"findings": [{"package": "flask"}, {"version": "1.0"}, "junk"]}}
    assert inventory_from_pipeline(doc, asset_id="x") == []


# ── the real thing ───────────────────────────────────────────────────────────

REPO = Path(__file__).resolve().parent.parent
REAL_SNAPSHOT = REPO / "tests" / "fixtures" / "pipeline_sample.json"

needs_snapshot = pytest.mark.skipif(
    not REAL_SNAPSHOT.is_file(), reason="the frozen snapshot is not present"
)


@needs_snapshot
def test_the_real_frozen_snapshot_parses_into_an_inventory():
    """data/ is real measurement evidence, and this is the shape a client hands us."""
    doc = json.loads(REAL_SNAPSHOT.read_text(encoding="utf-8"))
    inventory = inventory_from_pipeline(doc, asset_id="sample-app")
    assert len(inventory) > 10
    assert {i.ecosystem for i in inventory} >= {"PyPI", "npm"}
    assert all(i.name and i.version for i in inventory)


@needs_snapshot
def test_a_real_advisory_matches_the_real_snapshot():
    """The end-to-end claim of this phase, on data neither side was written for."""
    doc = json.loads(REAL_SNAPSHOT.read_text(encoding="utf-8"))
    inventory = inventory_from_pipeline(doc, asset_id="sample-app")
    advisory = parse_osv(
        osv(
            "GHSA-59g5-xgcq-4qw3",
            aliases=["CVE-2024-53981"],
            events=[{"introduced": "0"}, {"fixed": "0.0.18"}],
        )
    )
    matches = match_advisory(advisory, inventory)
    assert matches, "the advisory should touch python-multipart 0.0.9 in the snapshot"
    assert matches[0].certain is True
    assert matches[0].fixed_in == "0.0.18"


def test_is_affected_returns_three_values_and_never_two():
    """The signature is the contract: False, True and None are all real answers."""
    affected = AffectedPackage(ecosystem="PyPI", name="x", ranges=(("0", "2.0", None),))
    assert is_affected(item(name="x", version="1.0"), affected)[0] is True
    assert is_affected(item(name="x", version="3.0"), affected)[0] is False
    unknown = AffectedPackage(ecosystem="npm", name="x", ranges=(("0", "2.0", None),))
    assert is_affected(item(name="x", version="1.0", ecosystem="npm"), unknown)[0] is None
