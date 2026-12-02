"""Behaviour contracts for the scanner adapters.

The point of Phase 1 is that different scanners produce one shape. These tests assert
that, and that translation never invents information the scanner did not provide.

Also covers the OSV short-response guard, which was a real latent bug: zip() against a
truncated response silently under-reported vulnerabilities.
"""

import json
import pathlib

import pytest

from fixladder import security_pipeline as sp
from fixladder.adapters import (
    findings_from_pipeline,
    from_dependency_action,
    from_missing_header,
    from_secret_hit,
)
from fixladder.finding import Finding

REPO = pathlib.Path(__file__).resolve().parent.parent
REAL_PIPELINE = REPO / "tests" / "fixtures" / "pipeline_sample.json"

ACTION = {
    "package": "requests",
    "version": "2.25.0",
    "ecosystem": "PyPI",
    "dev_only": False,
    "advisories": 2,
    "cves": ["CVE-2023-0001", "CVE-2023-0002"],
    "n_cves": 2,
    "upgrade_to": "2.31.0",
    "max_epss": 0.42,
    "in_kev": [],
    "context": "attacker-controlled input",
    "rank": 1,
    "why": "processes input supplied by anonymous users",
    "amplifiers": [],
}


# ── one shape from every source ──────────────────────────────────────────────


def test_three_different_scanners_produce_the_same_shape():
    """Phase 1's whole purpose, asserted directly."""
    findings = [
        from_dependency_action(ACTION, asset_id="a1", manifest="requirements.txt"),
        from_secret_hit(
            {"file": "app/cfg.py", "line": 12, "type": "AWS access key"}, asset_id="a1"
        ),
        from_missing_header(
            {"header": "content-security-policy", "label": "CSP", "why": "limits XSS impact"},
            asset_id="a1",
            url="https://example.com",
        ),
    ]
    assert len({f.source for f in findings}) == 3, "sources should differ"

    keys = [set(f.to_dict()) for f in findings]
    assert keys[0] == keys[1] == keys[2], "all sources must emit identical keys"

    for f in findings:
        assert f.finding_id and len(f.finding_id) == 16
        assert f.provenance.scanner
        assert f.state == "FOUND"


def test_every_source_produces_a_valid_finding():
    for f in (
        from_dependency_action(ACTION, asset_id="a1"),
        from_secret_hit({"file": "x.py", "line": 1, "type": "Slack token"}, asset_id="a1"),
        from_missing_header({"header": "x-frame-options"}, asset_id="a1", url="https://x"),
    ):
        f.validate()  # raises if invalid


# ── dependency adapter ───────────────────────────────────────────────────────


def test_dependency_finding_carries_the_engine_verdict_intact():
    """The backtested judgement must survive translation, not be replaced by it."""
    f = from_dependency_action(ACTION, asset_id="a1", manifest="requirements.txt")
    assert f.detail["rank"] == 1
    assert f.detail["why"] == ACTION["why"]
    assert f.detail["upgrade_to"] == "2.31.0"
    assert f.detail["cves"] == ACTION["cves"]
    assert f.epss == pytest.approx(0.42)


def test_kev_flag_is_set_from_the_engine_not_guessed():
    assert from_dependency_action(ACTION, asset_id="a1").kev is False
    hot = {**ACTION, "in_kev": ["CVE-2023-0001"], "rank": 0}
    f = from_dependency_action(hot, asset_id="a1")
    assert f.kev is True
    assert f.severity == "critical"


def test_rank_maps_monotonically_onto_severity():
    """A better rank never yields a worse severity label."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
    labels = [
        from_dependency_action({**ACTION, "rank": r}, asset_id="a1").severity
        for r in (0, 1, 2, 3, 4)
    ]
    scores = [order[s] for s in labels]
    assert scores == sorted(scores)


def test_dependency_reachability_is_never_asserted():
    """A manifest match does not prove the vulnerable code path is called."""
    assert from_dependency_action(ACTION, asset_id="a1").reachable is None


def test_manifest_is_part_of_identity():
    a = from_dependency_action(ACTION, asset_id="a1", manifest="requirements.txt")
    b = from_dependency_action(ACTION, asset_id="a1", manifest="sub/requirements.txt")
    assert a.finding_id != b.finding_id


def test_epss_snapshot_is_recorded_when_supplied():
    """Which snapshot scored a finding is part of being able to replay it."""
    f = from_dependency_action(ACTION, asset_id="a1", epss_snapshot="2026-08-01")
    assert f.provenance.epss_snapshot == "2026-08-01"


# ── secrets adapter ──────────────────────────────────────────────────────────


def test_secret_finding_never_carries_the_secret_value():
    """The scanner reports type and location only. That must survive translation."""
    hit = {"file": "app/cfg.py", "line": 12, "type": "AWS access key"}
    f = from_secret_hit(hit, asset_id="a1")
    blob = f.to_json()
    assert "AKIA" not in blob
    assert f.detail == {"secret_type": "AWS access key"}
    assert f.location == {"kind": "file", "file": "app/cfg.py", "line": 12}


def test_two_secrets_in_one_file_at_different_lines_are_distinct():
    a = from_secret_hit({"file": "c.py", "line": 3, "type": "Slack token"}, asset_id="a1")
    b = from_secret_hit({"file": "c.py", "line": 9, "type": "Slack token"}, asset_id="a1")
    assert a.finding_id != b.finding_id


# ── live adapter ─────────────────────────────────────────────────────────────


def test_missing_header_is_reachable_and_low():
    """Observed on the live site, so reachable. Not a vulnerability, so low."""
    f = from_missing_header(
        {"header": "content-security-policy"}, asset_id="a1", url="https://example.com"
    )
    assert f.reachable is True
    assert f.severity == "low"


# ── whole-pipeline translation, on real output ───────────────────────────────


@pytest.mark.skipif(not REAL_PIPELINE.exists(), reason="no recorded pipeline output")
def test_real_pipeline_output_translates_completely():
    """Run against the scanner's recorded output for the demo app, not a hand-typed document."""
    doc = json.loads(REAL_PIPELINE.read_text(encoding="utf-8"))
    findings = findings_from_pipeline(doc, asset_id="sample-app")

    assert len(findings) >= len(doc["actions"]), "every action must become a finding"
    for f in findings:
        f.validate()

    ids = [f.finding_id for f in findings]
    assert len(ids) == len(set(ids)), "finding ids must be unique within one scan"


@pytest.mark.skipif(not REAL_PIPELINE.exists(), reason="no recorded pipeline output")
def test_translating_the_same_scan_twice_gives_identical_ids():
    """Phase 1's eval, as a test. Same input, same identities."""
    doc = json.loads(REAL_PIPELINE.read_text(encoding="utf-8"))
    first = [f.finding_id for f in findings_from_pipeline(doc, asset_id="sample-app")]
    second = [f.finding_id for f in findings_from_pipeline(doc, asset_id="sample-app")]
    assert first == second


def test_partial_pipeline_output_yields_fewer_findings_not_an_error():
    """A run without live checks or secrets must translate, not raise."""
    doc = {"actions": [ACTION], "deps": {"sources": [{"file": "r.txt", "packages": 5}]}}
    findings = findings_from_pipeline(doc, asset_id="a1")
    assert len(findings) == 1
    assert findings[0].source == "osv"


def test_empty_pipeline_output_yields_nothing():
    assert findings_from_pipeline({}, asset_id="a1") == []


def test_primary_manifest_prefers_the_largest_and_is_stable():
    """manifest is identity-bearing, so the choice must not flip between runs."""
    doc = {
        "actions": [ACTION],
        "deps": {
            "sources": [
                {"file": "b/requirements.txt", "packages": 2},
                {"file": "a/requirements.txt", "packages": 40},
            ]
        },
    }
    once = findings_from_pipeline(doc, asset_id="a1")[0]
    doc["deps"]["sources"].reverse()
    twice = findings_from_pipeline(doc, asset_id="a1")[0]
    assert once.location["manifest"] == "a/requirements.txt"
    assert once.finding_id == twice.finding_id


# ── the OSV short-response guard (was a real silent-truncation bug) ──────────


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


def test_short_osv_response_is_recorded_as_incomplete(monkeypatch):
    """A response with fewer results than queries must not pass silently.

    zip() would truncate and report "no vulnerabilities" for packages OSV never answered
    about - the worst failure direction for a scanner.
    """
    packages = [(f"pkg{i}", "1.0.0", "PyPI") for i in range(5)]
    monkeypatch.setattr(sp, "requests", _stub_requests({"results": [{}, {}]}))
    monkeypatch.setattr(sp.time, "sleep", lambda *_: None)

    incomplete = []
    sp.osv_scan(packages, verbose=False, incomplete=incomplete)
    assert incomplete, "a short OSV response must be recorded"
    assert incomplete[0] == {"queries": 5, "results": 2}


def test_complete_osv_response_records_nothing(monkeypatch):
    packages = [(f"pkg{i}", "1.0.0", "PyPI") for i in range(3)]
    monkeypatch.setattr(sp, "requests", _stub_requests({"results": [{}, {}, {}]}))
    monkeypatch.setattr(sp.time, "sleep", lambda *_: None)

    incomplete = []
    sp.osv_scan(packages, verbose=False, incomplete=incomplete)
    assert incomplete == []


def _stub_requests(payload):
    class _Stub:
        @staticmethod
        def post(*_a, **_k):
            return _FakeResponse(payload)

        @staticmethod
        def get(*_a, **_k):
            return _FakeResponse({})

    return _Stub


def test_finding_is_hashable_and_usable_as_a_key():
    """The ledger will key on findings, so they must behave as values."""
    f = from_dependency_action(ACTION, asset_id="a1")
    assert isinstance(f, Finding)
    assert {f.finding_id: f}[f.finding_id] is f
