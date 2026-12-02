"""scan.sarif against the official SARIF 2.1.0 schema.

The schema is OASIS's own file, stored verbatim in tests/fixtures (see the README there for
its source and licence). jsonschema is a dev dependency and is imported plainly, not skipped
when missing: a validation test that quietly skips is a validation that never happened.

Passing this proves the file is well-formed SARIF. It does not prove GitHub shows the alerts;
that needs a public repository and waits for the pre-publish checklist (T12).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest

from fixladder.finding import Finding, Provenance
from fixladder.sarif import to_sarif

SCHEMA_PATH = Path(__file__).resolve().parent / "fixtures" / "sarif-schema-2.1.0.json"
SCHEMA = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
VALIDATOR = jsonschema.Draft4Validator(SCHEMA)


def errors(log: dict) -> list[str]:
    return [f"{'/'.join(map(str, e.path))}: {e.message}" for e in VALIDATOR.iter_errors(log)]


def one_of_each(root: Path) -> tuple[list[Finding], list[dict]]:
    """A dependency, a source flaw and a secret: every kind SARIF carries."""
    (root / "requirements.txt").write_text("pillow==6.2.0\n", encoding="utf-8")
    prov = Provenance(scanner="t", scanner_version="1")
    findings = [
        Finding(
            source="osv",
            rule_id="dependency/PyPI/pillow",
            asset_id="a",
            location={
                "kind": "package",
                "manifest": "requirements.txt",
                "package": "pillow",
                "version": "6.2.0",
            },
            provenance=prov,
            severity="critical",
            epss=0.5,
            kev=True,
            detail={
                "ecosystem": "PyPI",
                "cves": ["CVE-2023-4863"],
                "in_kev": ["CVE-2023-4863"],
                "upgrade_to": "13.0.0",
                "rank": 0,
                "why": "exploited",
            },
        ),
        Finding(
            source="semgrep",
            rule_id="semgrep/sqli-dynamic-query",
            asset_id="a",
            location={"kind": "file", "file": "app/db.py", "line": 12},
            provenance=prov,
            severity="high",
            detail={"why": "SQL built from a string."},
        ),
        Finding(
            source="secrets",
            rule_id="secret/AWS access key",
            asset_id="a",
            location={"kind": "file", "file": "app/settings.py", "line": 9},
            provenance=prov,
            severity="high",
            detail={"secret_type": "AWS access key"},
        ),
    ]
    return findings, [{"file": "requirements.txt", "packages": 1}]


def test_the_schema_file_is_the_official_one() -> None:
    assert SCHEMA["id"].endswith("/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json")
    assert "SARIF" in SCHEMA["title"]


def test_a_log_with_every_kind_of_finding_is_valid_sarif(tmp_path: Path) -> None:
    findings, sources = one_of_each(tmp_path)
    log, left_out = to_sarif(findings, root=tmp_path, sources=sources, tool_version="0.1.0")
    assert left_out == 0
    assert len(log["runs"][0]["results"]) == 3
    assert errors(log) == []


def test_an_empty_scan_is_still_valid_sarif(tmp_path: Path) -> None:
    """A clean project must upload cleanly too, not fail on an empty results list."""
    log, _ = to_sarif([], root=tmp_path)
    assert log["runs"][0]["results"] == []
    assert errors(log) == []


@pytest.mark.parametrize(
    "break_it",
    [
        lambda log: log["runs"][0]["results"][0].__setitem__("level", "fatal"),
        lambda log: log["runs"][0]["results"][0].pop("message"),
        lambda log: log["runs"][0]["tool"]["driver"].pop("name"),
        lambda log: log.__setitem__("version", "2.0.0"),
    ],
    ids=["unknown level", "no message", "tool has no name", "wrong version"],
)
def test_the_validator_rejects_a_broken_log(tmp_path: Path, break_it) -> None:
    """Proof the schema check can fail. A validator that passes everything proves nothing."""
    findings, sources = one_of_each(tmp_path)
    log, _ = to_sarif(findings, root=tmp_path, sources=sources)
    broken = copy.deepcopy(log)
    break_it(broken)
    assert errors(broken), "the schema accepted a log it should have rejected"
