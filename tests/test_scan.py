"""`fixladder scan`: every stage, the exit codes of decision D3, and the three output files.

Offline throughout. Every stage is injected, the same way Semgrep is injected in
test_sast.py, and the risk-data cache is filled by `riskdata.fetch` with a fake download.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest

from fixladder import riskdata, scan
from fixladder.finding import Finding, Provenance
from fixladder.riskdata import EPSS_URL, KEV_URL, RiskDataMissing
from fixladder.sast import SastResult, SastUnavailable
from fixladder.scan import EXIT_COULD_NOT_RUN, EXIT_FINDINGS, EXIT_OK

EPSS = gzip.compress(
    b"#model_version:v1,score_date:2026-12-01T00:00:00Z\n"
    b"cve,epss,percentile\n"
    b"CVE-2023-0001,0.91,1.0\n"
    b"CVE-2023-0002,0.01,0.1\n"
)
KEV = json.dumps({"vulnerabilities": [{"cveID": "CVE-2023-0001"}]}).encode()


@pytest.fixture
def cache(tmp_path: Path) -> Path:
    folder = tmp_path / "cache"
    riskdata.fetch(folder, download=lambda url: {EPSS_URL: EPSS, KEV_URL: KEV}[url])
    return folder


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "requirements.txt").write_text("# pins\nclick==8.1.7\nexploited==1.0\n")
    (root / "package-lock.json").write_text(
        '{\n  "packages": {\n    "node_modules/leftpad": {}\n  }\n}\n'
    )
    return root


def advisory(package: str, version: str, cve: str, ecosystem: str = "PyPI") -> dict:
    return {
        "package": package,
        "version": version,
        "ecosystem": ecosystem,
        "advisory": f"GHSA-{cve}",
        "cves": [cve],
        "summary": "x",
        "fixed_in": ["9.0"],
        "dev_only": False,
    }


def deps_ok(_root: Path) -> dict:
    return {
        "sources": [
            {"file": "requirements.txt", "packages": 2},
            {"file": "package-lock.json", "packages": 1},
        ],
        "package_count": 3,
        "findings": [
            advisory("exploited", "1.0", "CVE-2023-0001"),
            advisory("leftpad", "1.0", "CVE-2023-0002", ecosystem="npm"),
        ],
        "incomplete_batches": [],
    }


def secrets_ok(_root: Path) -> dict:
    return {
        "git_repo": False,
        "secret_hits": [{"file": "conf.py", "line": 4, "type": "AWS access key"}],
        "files_scanned": 3,
        "notes": [],
    }


def source_finding(severity: str = "medium") -> Finding:
    return Finding(
        source="semgrep",
        rule_id="semgrep/weak-hash",
        asset_id="proj",
        location={"kind": "file", "file": "app/util.py", "line": 7},
        provenance=Provenance(scanner="fixladder.sast", scanner_version="1", ruleset_hash="h"),
        severity=severity,
        detail={"why": "MD5 is broken."},
    )


def source_ok(_root: Path, **_kw) -> SastResult:
    return SastResult(
        [source_finding()],
        scanned=["app/util.py"],
        incomplete=[],
        rules_hash="h",
        semgrep_version="1",
    )


def source_down(_root: Path, **_kw) -> SastResult:
    raise SastUnavailable("semgrep is not on PATH")


def never(*_a, **_kw):
    raise AssertionError("this stage must not run")


def run(project: Path, cache: Path, **overrides):
    stages = {"dependencies": deps_ok, "secrets": secrets_ok, "source": source_ok, "live": never}
    stages.update(overrides)
    return scan.run_scan(project, cache_dir=cache, **stages)


# ── exit codes (D3) ──────────────────────────────────────────────────────────


def test_everything_ran_exits_0_whatever_was_found(project: Path, cache: Path) -> None:
    result = run(project, cache)
    assert result.complete
    assert result.findings, "the fixture plants findings; exit 0 must not mean 'none found'"
    assert scan.exit_code(result, fail_on=None) == EXIT_OK


def test_fail_on_exits_1_only_at_or_above_the_threshold(project: Path, cache: Path) -> None:
    result = run(project, cache)
    severities = {f.severity for f in result.findings}
    assert "critical" in severities  # the KEV-listed package
    assert scan.exit_code(result, fail_on="critical") == EXIT_FINDINGS
    clean = run(project, cache, dependencies=lambda _r: {**deps_ok(_r), "findings": []})
    assert not clean.at_or_above("critical")
    assert scan.exit_code(clean, fail_on="critical") == EXIT_OK
    assert scan.exit_code(clean, fail_on="medium") == EXIT_FINDINGS


def test_a_stage_that_could_not_run_exits_2_and_beats_fail_on(project: Path, cache: Path) -> None:
    result = run(project, cache, source=source_down)
    assert not result.complete
    assert [s.status for s in result.stages if s.name == "source"] == ["failed"]
    assert scan.exit_code(result, fail_on=None) == EXIT_COULD_NOT_RUN
    assert scan.exit_code(result, fail_on="low") == EXIT_COULD_NOT_RUN


def test_a_dependency_failure_fails_ranking_too(project: Path, cache: Path) -> None:
    def offline(_root: Path) -> dict:
        raise ConnectionError("OSV unreachable")

    result = run(project, cache, dependencies=offline)
    status = {s.name: s.status for s in result.stages}
    assert status["dependencies"] == "failed"
    assert status["ranking"] == "failed"
    assert scan.exit_code(result, fail_on=None) == EXIT_COULD_NOT_RUN


def test_a_short_osv_response_is_incomplete_not_clean(project: Path, cache: Path) -> None:
    result = run(
        project, cache, dependencies=lambda r: {**deps_ok(r), "incomplete_batches": [{"n": 1}]}
    )
    assert {s.name: s.status for s in result.stages}["dependencies"] == "incomplete"
    assert scan.exit_code(result, fail_on=None) == EXIT_COULD_NOT_RUN


def test_semgrep_parse_gaps_are_reported_but_do_not_exit_2(project: Path, cache: Path) -> None:
    def partial(_root: Path, **_kw) -> SastResult:
        return SastResult(
            [],
            scanned=["a.py"],
            incomplete=[{"path": "bad.js"}],
            rules_hash="h",
            semgrep_version="1",
        )

    result = run(project, cache, source=partial)
    assert result.complete
    assert "bad.js" in scan.render_report(result)


def test_missing_risk_data_stops_before_any_stage(project: Path, tmp_path: Path) -> None:
    with pytest.raises(RiskDataMissing):
        scan.run_scan(
            project,
            cache_dir=tmp_path / "empty",
            dependencies=never,
            secrets=never,
            source=never,
            live=never,
        )


def test_main_exits_2_without_risk_data(project: Path, tmp_path: Path) -> None:
    code = scan.main([str(project), "--cache-dir", str(tmp_path / "empty")])
    assert code == EXIT_COULD_NOT_RUN


def test_main_exits_2_in_one_line_when_the_report_cannot_be_written(
    project: Path,
    cache: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A result nobody can read is not a result: exit 2 and say why, not a traceback."""
    offline = run(project, cache)  # computed before run_scan is replaced
    monkeypatch.setattr(scan, "run_scan", lambda root, **_kw: offline)
    blocked = tmp_path / "a-file-not-a-folder"
    blocked.write_text("x", encoding="utf-8")
    code = scan.main([str(project), "--out-dir", str(blocked)])
    assert code == EXIT_COULD_NOT_RUN
    assert "CANNOT WRITE THE REPORT" in capsys.readouterr().err


# ── live checks stay opt-in ──────────────────────────────────────────────────


def test_url_without_i_own_this_never_touches_the_site(project: Path, cache: Path) -> None:
    result = run(project, cache, url="https://app.example.com")
    live = [s for s in result.stages if s.name == "live"][0]
    assert live.status == "skipped" and "--i-own-this" in live.detail
    assert result.complete, "a check that was not authorised is skipped, not failed"


# ── the outputs ──────────────────────────────────────────────────────────────


def test_an_incomplete_report_says_so_at_the_top(project: Path, cache: Path) -> None:
    text = scan.render_report(run(project, cache, source=source_down))
    assert "**INCOMPLETE.**" in text.split("## What ran")[0]
    assert "| source | FAILED |" in text


def test_three_files_and_no_local_path_in_them(project: Path, cache: Path, tmp_path: Path) -> None:
    result = run(project, cache)
    written = scan.write_outputs(result, tmp_path / "out")
    assert sorted(p.name for p in written) == ["report.md", "scan.json", "scan.sarif"]
    for path in written:
        text = path.read_text(encoding="utf-8")
        assert str(tmp_path) not in text
        assert tmp_path.as_posix() not in text


def test_scan_json_keeps_the_pipeline_shape_for_run_inventory(
    project: Path, cache: Path, tmp_path: Path
) -> None:
    from fixladder.advisory import inventory_from_pipeline

    scan.write_outputs(run(project, cache), tmp_path / "out")
    doc = json.loads((tmp_path / "out" / "scan.json").read_text(encoding="utf-8"))
    names = {i.name for i in inventory_from_pipeline(doc, asset_id="proj")}
    assert names == {"exploited", "leftpad"}


def test_sarif_points_each_finding_at_a_file_and_line(
    project: Path, cache: Path, tmp_path: Path
) -> None:
    result = run(project, cache)
    scan.write_outputs(result, tmp_path / "out")
    log = json.loads((tmp_path / "out" / "scan.sarif").read_text(encoding="utf-8"))
    assert log["version"] == "2.1.0"
    results = log["runs"][0]["results"]
    where = {
        r["ruleId"]: (
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            r["locations"][0]["physicalLocation"]["region"]["startLine"],
            r["level"],
        )
        for r in results
    }
    assert where["dependency/PyPI/exploited"] == ("requirements.txt", 3, "error")
    assert where["dependency/npm/leftpad"] == ("package-lock.json", 3, "note")
    assert where["semgrep/weak-hash"] == ("app/util.py", 7, "warning")
    assert where["secret/AWS access key"] == ("conf.py", 4, "error")
    ids = {f.finding_id for f in result.findings}
    assert {r["partialFingerprints"]["fixladderFindingId/v1"] for r in results} == ids


def test_sarif_leaves_out_findings_with_no_file_and_says_how_many() -> None:
    from fixladder.sarif import to_sarif

    live = Finding(
        source="live",
        rule_id="live/missing-header/content-security-policy",
        asset_id="proj",
        location={
            "kind": "endpoint",
            "url": "https://app.example.com",
            "item": "content-security-policy",
        },
        provenance=Provenance(scanner="t", scanner_version="1"),
        severity="medium",
    )
    log, left_out = to_sarif([live, source_finding()], root=Path("."))
    assert left_out == 1
    assert [r["ruleId"] for r in log["runs"][0]["results"]] == ["semgrep/weak-hash"]


def test_sarif_uri_prefix_places_a_subfolder_inside_the_repository() -> None:
    from fixladder.sarif import to_sarif

    log, _ = to_sarif([source_finding()], root=Path("."), uri_prefix="examples/app")
    loc = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "examples/app/app/util.py"
