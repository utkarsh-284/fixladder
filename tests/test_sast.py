"""Behaviour contracts for the Semgrep wrapper.

Most of these replay a RECORDED Semgrep response through an injected runner, so the
suite is fast and runs on a machine with no Semgrep installed. Two tests at the end
drive the real binary, and skip cleanly when it is absent.

The contract that matters most here is the one about failure:

    A scanner that cannot run must never report "clean".

An empty list and an impossible scan look identical to a caller that does not
distinguish them, and for a security tool that confusion is the expensive direction.
"""

import json
import subprocess
from pathlib import Path

import pytest

from fixladder.sast import (
    SEVERITY_MAP,
    SastUnavailable,
    normalise_check_id,
    rules_fingerprint,
    scan_source,
    semgrep_executable,
)

REPO = Path(__file__).resolve().parent.parent
RULES = REPO / "fixladder" / "rules"

HAS_SEMGREP = semgrep_executable() is not None
needs_semgrep = pytest.mark.skipif(not HAS_SEMGREP, reason="semgrep not installed")


def match(
    check_id="rules.sqli-dynamic-query",
    path="app/db.py",
    line=12,
    severity="ERROR",
    message="SQL query built from a dynamic string",
    lines="cur.execute('SELECT ' + name)",
):
    """One Semgrep match, in the shape the real tool emits."""
    return {
        "check_id": check_id,
        "path": path,
        "start": {"line": line, "col": 5},
        "end": {"line": line, "col": 40},
        "extra": {
            "severity": severity,
            "message": message,
            "lines": lines,
            "metadata": {"cwe": "CWE-89: SQL Injection", "category": "security"},
        },
    }


def report(results=None, errors=None, scanned=None, version="1.177.0"):
    return {
        "version": version,
        "results": results if results is not None else [],
        "errors": errors or [],
        "paths": {"scanned": scanned if scanned is not None else ["app/db.py"]},
    }


def runner_for(payload, *, returncode=0, stderr=""):
    """An injected runner that replays a fixed Semgrep response."""

    def run(cmd, cwd):
        text = payload if isinstance(payload, str) else json.dumps(payload)
        return subprocess.CompletedProcess(list(cmd), returncode, text, stderr)

    return run


def scan(payload, tmp_path, **kw):
    return scan_source(
        tmp_path,
        asset_id="a1",
        rules_dir=RULES,
        runner=runner_for(payload, **kw),
        semgrep="semgrep",
    )


# ── the failure contract ─────────────────────────────────────────────────────


def test_a_missing_semgrep_raises_rather_than_reporting_clean(tmp_path, monkeypatch):
    """The whole point of the module. An empty result would be a dangerous lie.

    Semgrep must be made to LOOK absent. Passing semgrep=None only falls through to the
    real lookup, which succeeds on a machine that has it installed - so the first
    version of this test passed for the wrong reason on a bare machine and failed here.
    """
    import fixladder.sast as sast

    monkeypatch.setattr(sast, "semgrep_executable", lambda: None)
    with pytest.raises(SastUnavailable, match="not on PATH"):
        scan_source(
            tmp_path, asset_id="a1", rules_dir=RULES, semgrep=None, runner=runner_for(report())
        )


def test_a_nonzero_exit_raises(tmp_path):
    """Semgrep exits 7 on an invalid config. That is a failed scan, not a clean one."""
    with pytest.raises(SastUnavailable, match="exited 7"):
        scan(report(), tmp_path, returncode=7, stderr="invalid configuration file found")


def test_unparseable_output_raises(tmp_path):
    with pytest.raises(SastUnavailable, match="cannot parse"):
        scan("this is not json", tmp_path)


def test_output_with_no_results_field_raises(tmp_path):
    """A response we do not recognise must not be read as zero findings."""
    with pytest.raises(SastUnavailable, match="no results field"):
        scan({"version": "1.177.0"}, tmp_path)


def test_a_timeout_raises(tmp_path):
    def slow(cmd, cwd):
        raise subprocess.TimeoutExpired(cmd, 600)

    with pytest.raises(SastUnavailable, match="timed out"):
        scan_source(tmp_path, asset_id="a1", rules_dir=RULES, runner=slow, semgrep="semgrep")


def test_a_missing_rules_directory_raises(tmp_path):
    with pytest.raises(SastUnavailable, match="no rules directory"):
        scan_source(tmp_path, asset_id="a1", rules_dir=tmp_path / "nope", semgrep="semgrep")


def test_an_empty_rules_directory_raises(tmp_path):
    """Zero rules would find zero problems, which is indistinguishable from clean."""
    empty = tmp_path / "rules"
    empty.mkdir()
    with pytest.raises(SastUnavailable, match="no rule files"):
        scan_source(tmp_path, asset_id="a1", rules_dir=empty, semgrep="semgrep")


def test_a_genuinely_clean_scan_returns_empty_and_does_not_raise(tmp_path):
    """The other half of the contract: clean must still be expressible."""
    result = scan(report(results=[]), tmp_path)
    assert result.findings == []
    assert result.complete is True


# ── rule identity, which the ledger depends on ───────────────────────────────


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("C.Users.dev.Documents.repo.rules.sqli-dynamic-query", "sqli-dynamic-query"),
        ("home.ci.work.rules.xss-innerhtml", "xss-innerhtml"),
        ("rules.weak-hash", "weak-hash"),
        ("weak-hash", "weak-hash"),
    ],
)
def test_check_ids_are_stripped_of_the_config_path(raw, expected):
    """Semgrep namespaces rule ids by the absolute config path.

    rule_id is identity-bearing for finding_id, so leaving the path in would give the
    SAME flaw a different id on every machine - and the ledger would see a stream of
    new findings instead of one that persists.
    """
    assert normalise_check_id(raw) == expected


def test_the_same_flaw_gets_the_same_id_from_two_different_checkouts(tmp_path):
    """The cross-machine version of E1's cross-process check."""
    a = scan(
        report(results=[match(check_id="C.Users.alice.repo.rules.sqli-dynamic-query")]), tmp_path
    )
    b = scan(report(results=[match(check_id="home.bob.src.rules.sqli-dynamic-query")]), tmp_path)
    assert a.findings[0].finding_id == b.findings[0].finding_id
    assert a.findings[0].rule_id == "semgrep/sqli-dynamic-query"


def test_different_rules_at_the_same_place_are_different_findings(tmp_path):
    result = scan(
        report(
            results=[
                match(check_id="rules.sqli-dynamic-query", line=12),
                match(check_id="rules.weak-hash", line=12),
            ]
        ),
        tmp_path,
    )
    assert len({f.finding_id for f in result.findings}) == 2


def test_the_same_rule_on_different_lines_is_a_different_finding(tmp_path):
    result = scan(report(results=[match(line=12), match(line=40)]), tmp_path)
    assert len({f.finding_id for f in result.findings}) == 2


# ── translation ──────────────────────────────────────────────────────────────


def test_a_match_becomes_a_valid_finding(tmp_path):
    f = scan(report(results=[match()]), tmp_path).findings[0]
    f.validate()
    assert f.source == "semgrep"
    assert f.rule_id == "semgrep/sqli-dynamic-query"
    assert f.location == {"kind": "file", "file": "app/db.py", "line": 12}
    assert f.detail["cwe"] == "CWE-89: SQL Injection"
    assert f.detail["why"].startswith("SQL query built")


@pytest.mark.parametrize("semgrep_sev,ours", sorted(SEVERITY_MAP.items()))
def test_severity_is_mapped_onto_our_vocabulary(tmp_path, semgrep_sev, ours):
    f = scan(report(results=[match(severity=semgrep_sev)]), tmp_path).findings[0]
    assert f.severity == ours


def test_an_unknown_severity_becomes_unknown_not_a_guess(tmp_path):
    f = scan(report(results=[match(severity="CATASTROPHIC")]), tmp_path).findings[0]
    assert f.severity == "unknown"


def test_a_match_never_claims_reachability(tmp_path):
    """A pattern match proves the code exists, never that an attacker can reach it."""
    assert scan(report(results=[match()]), tmp_path).findings[0].reachable is None


def test_the_matched_source_text_is_not_carried_into_the_finding(tmp_path):
    """extra.lines is the matched source, and is often where a hardcoded secret lives.

    Same discipline as stage_secrets and hostconfig: report the location, never the
    contents.
    """
    f = scan(
        report(results=[match(lines='conn = connect("postgres://admin:Hunter2@db")')]),
        tmp_path,
    ).findings[0]
    assert "Hunter2" not in f.to_json()


def test_provenance_records_the_ruleset_hash(tmp_path):
    """A verdict must be traceable to the exact rules that produced it."""
    f = scan(report(results=[match()]), tmp_path).findings[0]
    assert f.provenance.ruleset_hash == rules_fingerprint(RULES)
    assert f.provenance.scanner == "fixladder.sast"


def test_findings_come_back_sorted_by_id(tmp_path):
    result = scan(report(results=[match(line=n) for n in (50, 10, 30)]), tmp_path)
    ids = [f.finding_id for f in result.findings]
    assert ids == sorted(ids)


# ── incompleteness is reported, not hidden ───────────────────────────────────


def test_semgrep_errors_are_surfaced_as_incomplete(tmp_path):
    """A file Semgrep could not parse is a gap, and a caller must be able to see it."""
    result = scan(
        report(
            results=[match()],
            errors=[{"code": 3, "level": "warn", "message": "could not parse app/weird.py"}],
        ),
        tmp_path,
    )
    assert result.complete is False
    assert len(result.incomplete) == 1
    assert len(result.findings) == 1, "findings we did get must still be reported"


def test_a_clean_complete_scan_reports_complete(tmp_path):
    assert scan(report(results=[], errors=[]), tmp_path).complete is True


def test_scanned_paths_are_recorded(tmp_path):
    result = scan(report(scanned=["a.py", "b.js"]), tmp_path)
    assert result.scanned == ["a.py", "b.js"]


# ── diff scoping ─────────────────────────────────────────────────────────────


def test_paths_are_passed_through_to_semgrep(tmp_path):
    """Diff-scoping is the biggest cost lever in the plan, so it must actually apply."""
    seen = {}

    def spy(cmd, cwd):
        seen["cmd"] = list(cmd)
        return subprocess.CompletedProcess(list(cmd), 0, json.dumps(report()), "")

    scan_source(
        tmp_path,
        asset_id="a1",
        rules_dir=RULES,
        runner=spy,
        semgrep="semgrep",
        paths=["app/db.py", "app/web.js"],
    )
    assert seen["cmd"][-2:] == ["app/db.py", "app/web.js"]


def test_no_paths_scans_everything(tmp_path):
    seen = {}

    def spy(cmd, cwd):
        seen["cmd"] = list(cmd)
        return subprocess.CompletedProcess(list(cmd), 0, json.dumps(report()), "")

    scan_source(tmp_path, asset_id="a1", rules_dir=RULES, runner=spy, semgrep="semgrep")
    assert seen["cmd"][-1] == "."


def test_metrics_are_switched_off(tmp_path):
    """Client source must never be reported to a third party, even as telemetry."""
    seen = {}

    def spy(cmd, cwd):
        seen["cmd"] = list(cmd)
        return subprocess.CompletedProcess(list(cmd), 0, json.dumps(report()), "")

    scan_source(tmp_path, asset_id="a1", rules_dir=RULES, runner=spy, semgrep="semgrep")
    assert "--metrics=off" in seen["cmd"]


# ── the ruleset fingerprint ──────────────────────────────────────────────────


def test_the_fingerprint_is_stable_for_unchanged_rules():
    assert rules_fingerprint(RULES) == rules_fingerprint(RULES)


def test_the_fingerprint_changes_when_a_rule_changes(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "a.yaml").write_text("rules: []\n", encoding="utf-8")
    before = rules_fingerprint(d)
    (d / "a.yaml").write_text("rules: []\n# a change\n", encoding="utf-8")
    assert rules_fingerprint(d) != before


def test_our_shipped_rules_have_no_dot_in_their_ids():
    """normalise_check_id keeps only the final dotted segment.

    A rule id containing a dot would therefore be silently truncated, so this
    constraint is load-bearing rather than cosmetic.
    """
    import re

    for path in sorted(RULES.rglob("*.y*ml")):
        for rule_id in re.findall(r"^\s*-\s*id:\s*(\S+)", path.read_text(encoding="utf-8"), re.M):
            assert "." not in rule_id, f"{path.name}: rule id {rule_id!r} contains a dot"


# ── against the real binary ──────────────────────────────────────────────────


@needs_semgrep
def test_real_semgrep_finds_a_planted_sql_injection(tmp_path):
    """Phase 4's definition of done, run against the real tool."""
    (tmp_path / "app.py").write_text(
        "def get(cur, name):\n"
        '    cur.execute("SELECT * FROM users WHERE name = \'" + name + "\'")\n',
        encoding="utf-8",
    )
    result = scan_source(tmp_path, asset_id="a1", rules_dir=RULES)
    assert any(f.rule_id == "semgrep/sqli-dynamic-query" for f in result.findings)
    assert result.complete


@needs_semgrep
def test_real_semgrep_stays_quiet_on_a_parameterised_query(tmp_path):
    """The false-alarm half. A safe query must not be reported."""
    (tmp_path / "app.py").write_text(
        'def get(cur, name):\n    cur.execute("SELECT * FROM users WHERE name = ?", (name,))\n',
        encoding="utf-8",
    )
    assert scan_source(tmp_path, asset_id="a1", rules_dir=RULES).findings == []


# The JavaScript string-building rules, line by line. The first versions only matched
# "..." + x with the variable LAST, so a literal after it ("... '" + t + "'") slipped
# through. Each line is one function, so a finding's line number names the case.
JS_BUILT_STRINGS = [
    ("sqli-dynamic-query-js", 'function a(db, t) { return db.query("SELECT 1 WHERE a = " + t); }'),
    (
        "sqli-dynamic-query-js",
        'function b(db, t) { return db.query("SELECT 1 WHERE a = \'" + t + "\'"); }',
    ),
    (
        "sqli-dynamic-query-js",
        "function c(db, t) { return db.execute(`SELECT 1 WHERE a = ${t}`); }",
    ),
    ("child-process-shell-injection", 'function d(cp, f) { return cp.exec("convert " + f); }'),
    (
        "child-process-shell-injection",
        'function e(cp, f) { return cp.exec("convert " + f + " out.png"); }',
    ),
    (
        "child-process-shell-injection",
        "function g(cp, f) { return cp.execSync(`convert ${f} x`); }",
    ),
    (None, 'function h(db, t) { return db.query("SELECT 1 WHERE a = ?", [t]); }'),
    (None, 'function i(db) { return db.query("SELECT 1 " + "FROM t"); }'),
    (None, "function j(db) { return db.query(`SELECT 1`); }"),
    (None, 'function k(cp) { return cp.exec("ls -l"); }'),
    (None, 'function m(cp, f) { return cp.execFile("convert", [f, "out.png"]); }'),
]


@needs_semgrep
def test_real_semgrep_js_string_building_wherever_the_variable_sits(tmp_path):
    """Fires on every built string, whatever follows the variable; quiet on the rest."""
    (tmp_path / "app.js").write_text(
        "\n".join(src for _, src in JS_BUILT_STRINGS) + "\n", encoding="utf-8"
    )
    result = scan_source(tmp_path, asset_id="a1", rules_dir=RULES)
    found = {(f.location["line"], f.rule_id) for f in result.findings}
    expected = {
        (line, f"semgrep/{rule}")
        for line, (rule, _) in enumerate(JS_BUILT_STRINGS, start=1)
        if rule is not None
    }
    assert found == expected
    assert result.complete
