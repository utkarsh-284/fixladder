"""Behaviour contracts for the end-to-end runner.

Phase 10. The modules underneath are each proven in their own file; what is tested here is
the SEAMS, because composing fail-closed parts is where fail-closed quietly stops being
true. It does not usually stop on purpose - it stops because somebody wraps a stage in
`try/except` so the pipeline "keeps going", and from that moment a dead advisory feed is
indistinguishable from a quiet week.

The contracts that carry this phase:

  1. **An infrastructure failure ends the RUN.** `SastUnavailable` and
     `AdvisoryFeedUnavailable` reach the caller untouched. `fixladder/sast.py` raises
     instead of returning `[]` for exactly this reason, and that guarantee is worth
     nothing if the runner catches it.
  2. **A per-finding failure ends that FINDING, and is never free.** One malformed record
     must not end the night's work - but it is named in the report and it costs the run
     its clean flag, or a scheduler never notices.
  3. **Nothing vanishes.** Every finding that goes in comes out with an outcome and, if it
     stopped, a reason in words. A finding that disappears between two stages leaves a run
     that looks clean while the flaw is still there.
  4. **"Nothing to fix" is not a failure, and "could not look" is.** Conflating them in
     either direction is the bug.

The full pipeline with a real scanner is exercised by `scripts/eval_phase10.py`; these are
the fast contracts that do not need Semgrep.
"""

import json
import subprocess

import pytest

from fixladder.advisory import (
    Advisory,
    AdvisoryFeedUnavailable,
    AffectedPackage,
    InventoryItem,
    match_advisory,
)
from fixladder.finding import Finding, Provenance
from fixladder.ledger import Ledger
from fixladder.run import Outcome, RunResult, StageResult, can_be_carried, run_once
from fixladder.sast import DEFAULT_RULES_DIR, SastUnavailable, semgrep_executable
from fixladder.wake import AdvisoryLog, finding_from_match

VULNERABLE = """\
def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
"""


def project(tmp_path):
    root = tmp_path / "src" / "app"
    root.mkdir(parents=True, exist_ok=True)
    (root / "users.py").write_text(VULNERABLE, encoding="utf-8")
    return tmp_path / "src"


def source_finding(**kw):
    return Finding(
        source="semgrep",
        rule_id=kw.pop("rule_id", "semgrep/sqli-dynamic-query"),
        asset_id="t",
        location=kw.pop("location", {"kind": "file", "file": "app/users.py", "line": 2}),
        provenance=Provenance(scanner="fixladder.sast", scanner_version="1", ruleset_hash="abc"),
        severity="high",
        **kw,
    )


def package_finding(fixed="2.31.0"):
    advisory = Advisory(
        advisory_id="GHSA-x",
        source="osv",
        summary="a flaw",
        severity="high",
        affected=(
            AffectedPackage(ecosystem="PyPI", name="requests", ranges=(("0", fixed, None),)),
        ),
    )
    item = InventoryItem(
        ecosystem="PyPI", name="requests", version="2.30.0", asset_id="t", manifest="req.txt"
    )
    return finding_from_match(match_advisory(advisory, [item])[0])


def scanner_raising(cmd, cwd):
    raise SastUnavailable("semgrep is not installed")


def scan_reporting(*paths):
    """A canned Semgrep response naming one finding per path, in the real tool's shape."""

    def run(cmd, cwd):
        payload = {
            "version": "1.177.0",
            "results": [
                {
                    "check_id": "rules.sqli-dynamic-query",
                    "path": path,
                    "start": {"line": 2, "col": 5},
                    "end": {"line": 2, "col": 40},
                    "extra": {
                        "severity": "ERROR",
                        "message": "SQL query built from a dynamic string",
                        "lines": "cur.execute('SELECT ' + name)",
                        "metadata": {"category": "security"},
                    },
                }
                for path in paths
            ],
            "errors": [],
            "paths": {"scanned": list(paths)},
        }
        return subprocess.CompletedProcess(list(cmd), 0, json.dumps(payload), "")

    return run


def canned_model(url, headers, body, timeout_s):
    """A model that always answers. Nothing in this file may touch the network - a
    contract test that reaches a real server measures the server."""
    return 200, json.dumps(
        {
            "model": "canned-v1",
            "choices": [
                {
                    "message": {"role": "assistant", "content": "```python\nx = 1\n```"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        }
    )


def go(tmp_path, **kwargs):
    """One run, with defaults a test can override.

    `root` is built only when it was not supplied. Both a dict literal and
    `setdefault("root", project(tmp_path))` evaluate the default eagerly, which recreated
    the project tree a test had deliberately damaged - so the test passed against a file
    it believed it had deleted.
    """
    if "root" not in kwargs:
        kwargs["root"] = project(tmp_path)
    kwargs.setdefault("rules_dir", DEFAULT_RULES_DIR)
    kwargs.setdefault("asset_id", "t")
    kwargs.setdefault("ledger", Ledger(tmp_path / "fixladder.db"))
    kwargs.setdefault("out_dir", tmp_path / "out")
    kwargs.setdefault("workdir", tmp_path / "work")
    kwargs.setdefault("scan_runner", scanner_raising)
    kwargs.setdefault("transport", canned_model)
    return run_once(**kwargs)


# ── an infrastructure failure ends the run ───────────────────────────────────


def test_a_scan_that_cannot_run_stops_the_run(tmp_path):
    """The single most important line in this file. sast.py raises rather than returning
    [] because an empty result and an impossible one look identical; the runner must not
    undo that by catching it."""
    with pytest.raises(SastUnavailable):
        go(tmp_path)


def test_an_unreadable_feed_stops_the_run(tmp_path):
    """A feed we cannot read and a quiet week look identical. Only the exception
    distinguishes them, and `wake` deliberately does not catch it either."""
    with pytest.raises(AdvisoryFeedUnavailable):
        go(
            tmp_path,
            feed=tmp_path / "no-such-feed.json",
            log=AdvisoryLog(tmp_path / "fixladder.db"),
        )


def test_a_feed_without_a_log_is_refused_rather_than_skipped(tmp_path):
    """Every advisory leaves a row, matched or not - that is what makes "did we look at
    this one?" answerable later. Running a feed with nowhere to record it would answer
    that question with silence, so it is refused up front."""
    with pytest.raises(ValueError, match="AdvisoryLog"):
        go(tmp_path, feed=tmp_path / "feed.json", log=None)


def test_the_feed_is_read_before_anything_is_caught(tmp_path):
    """Ordering matters: the feed failure must surface even though the scanner is also
    broken. If the scan ran first, a dead feed would be masked by a scan failure and
    whoever fixed the scanner would then be surprised."""
    with pytest.raises(AdvisoryFeedUnavailable):
        go(
            tmp_path,
            feed=tmp_path / "missing.json",
            log=AdvisoryLog(tmp_path / "fixladder.db"),
            scan_runner=scanner_raising,
        )


# ── a per-finding failure ends that finding only ─────────────────────────────


def test_a_finding_that_errors_is_named_and_still_produces_an_outcome(tmp_path):
    """One bad finding must not end the night's work. It must also never be free: it is
    recorded by name, it gets an outcome with a reason, and the run is not clean.

    The failure is staged by reporting a finding in a file that is not on disk, which is
    what a stale scan result looks like. The run has to survive it and say so.
    """
    root = project(tmp_path)
    (root / "app" / "users.py").unlink()

    result = go(tmp_path, root=root, scan_runner=scan_reporting("app/users.py"))

    assert result.outcomes, "the finding vanished instead of being reported"
    assert result.errors, "a finding blew up and the run recorded nothing"
    assert not result.clean, "a run that errored on a finding reported itself clean"
    # Named by WHERE, not only by id: a person reading this at breakfast should not have
    # to look up a hash to find out which file broke.
    assert "app/users.py" in result.errors[0], result.errors
    assert result.outcomes[0].where == "app/users.py"
    assert result.outcomes[0].why_it_stopped, "the finding stopped with no reason given"


def test_one_finding_erroring_does_not_stop_the_others(tmp_path):
    """The other half of the same rule. If a per-finding failure ended the run, a single
    malformed record would end the night - which is the mistake `wake` already avoids."""
    root = project(tmp_path)
    (root / "app" / "gone.py").write_text("x = 1\n", encoding="utf-8")
    (root / "app" / "gone.py").unlink()

    result = go(tmp_path, root=root, scan_runner=scan_reporting("app/gone.py", "app/users.py"))

    assert len(result.outcomes) == 2, "the run stopped at the first bad finding"
    assert all(o.why_it_stopped for o in result.stopped)


def test_an_error_on_one_finding_costs_the_whole_run_its_clean_flag():
    """If a recorded error left the run clean, a scheduler would never notice it."""
    result = RunResult(stages=[StageResult("scan", True, "fine")])
    assert result.clean

    result.errors.append("something went wrong on one finding")
    assert not result.clean


def test_a_failed_stage_makes_the_run_unclean():
    assert not RunResult(stages=[StageResult("wake", False, "the feed had errors")]).clean


def test_finding_nothing_to_fix_is_a_clean_run():
    """ "The model repaired nothing" and "the scanner could not run" must not look the
    same. One is a quiet night; the other is a broken pipeline reporting a quiet night."""
    result = RunResult(
        stages=[StageResult("scan", True, "1 finding")],
        outcomes=[Outcome("f1", "r", "app/x.py", "fix", why_it_stopped="no fix was accepted")],
    )

    assert result.clean
    assert result.handed_over == []
    assert len(result.stopped) == 1


# ── nothing vanishes ─────────────────────────────────────────────────────────


def test_an_outcome_needs_both_a_bundle_and_no_reason_to_count_as_handed_over():
    """Either alone is a bug. A bundle plus a stop reason means something wrote a change
    request for a fix that did not make it, and a clean stop with no bundle is a finding
    that silently went nowhere."""
    assert Outcome("f", "r", "w", "hand over", bundle_id="CR-1").handed_over
    assert not Outcome("f", "r", "w", "hand over", bundle_id="CR-1", why_it_stopped="x").handed_over
    assert not Outcome("f", "r", "w", "prove").handed_over


def test_the_summary_says_how_many_went_no_further():
    """The report a person reads at breakfast. A run that fixed nothing must say so in
    the first line rather than in a list they have to count."""
    result = RunResult(
        outcomes=[
            Outcome("a", "r", "w", "hand over", bundle_id="CR-1"),
            Outcome("b", "r", "w", "fix", why_it_stopped="no fix accepted"),
        ]
    )

    summary = result.summary()
    assert "1 change requests" in summary
    assert "1 went no further" in summary


def test_the_report_serialises_with_every_outcome():
    result = RunResult(
        stages=[StageResult("scan", True, "ok", 1.0)],
        outcomes=[Outcome("a", "semgrep/x", "app/y.py", "fix", why_it_stopped="no fix")],
    )

    raw = result.to_dict()

    assert raw["handed_over"] == 0
    assert raw["outcomes"][0]["why_it_stopped"] == "no fix"
    assert raw["clean"] is True
    json.dumps(raw)  # it goes in a file a scheduler reads; it has to serialise


# ── what cannot be carried, and why ──────────────────────────────────────────


def test_a_dependency_finding_is_refused_with_the_upgrade_to_make():
    """We cannot prove a version bump by running it, and we do not pretend to. What the
    report must not do is drop it - the upgrade still needs doing, by a person."""
    carryable, why = can_be_carried(package_finding())

    assert not carryable
    assert "requests" in why and "2.31.0" in why
    assert "a person" in why


def test_a_dependency_with_no_known_fix_still_names_the_package():
    carryable, why = can_be_carried(package_finding(fixed=""))

    assert not carryable
    assert "requests" in why


def test_a_finding_with_no_file_is_refused_rather_than_sent_to_the_fixer():
    """The ladder raises on a finding with no file location. Reaching it would turn a
    known limitation into a crash halfway through a run."""
    carryable, why = can_be_carried(source_finding(location={"kind": "file"}))

    assert not carryable
    assert why


def test_a_source_finding_is_carried():
    carryable, why = can_be_carried(source_finding())

    assert carryable
    assert why == ""


# ── the three gates a finding must pass, each tested by driving it through ───
#
# These need Semgrep, because they run the real fixcheck and the real ladder. That is the
# point: the contracts below are about what the runner does with a real verdict, and a
# stubbed verdict would only test the stub. Without these, the runner's core safety
# branches were covered by the eval alone - and a mutation check runs pytest, not evals.

HAS_SEMGREP = semgrep_executable() is not None
needs_semgrep = pytest.mark.skipif(not HAS_SEMGREP, reason="semgrep not installed")

GOOD_FIX = """\
def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
"""

# Builds, imports, and silences the rule by removing the code path instead of repairing
# it. Only layer 4 catches this, which is what makes it the right trap here.
GUTTED = """\
def find_user(cur, name):
    return None
"""

MODULE_LEVEL = 'import hashlib\n\ndigest = hashlib.md5(b"x").hexdigest()\n'


def spy_model(code):
    """A canned model that counts how many times it was asked."""
    calls = []

    def send(url, headers, body, timeout_s):
        calls.append(body)
        return 200, json.dumps(
            {
                "model": "canned-v1",
                "choices": [
                    {
                        "message": {"role": "assistant", "content": f"```python\n{code}```"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1},
            }
        )

    return send, calls


@needs_semgrep
def test_a_finding_we_cannot_prove_never_reaches_the_model(tmp_path):
    """No probe, or no resolvable function, means no fix could ever be ACCEPTED. Asking
    the model anyway spends a call to produce a patch nobody may approve, and leaves a
    proposal lying around that looks like progress."""
    root = tmp_path / "src"
    (root / "app").mkdir(parents=True)
    (root / "app" / "users.py").write_text(MODULE_LEVEL, encoding="utf-8")
    transport, calls = spy_model(GOOD_FIX)

    result = go(
        tmp_path,
        root=root,
        scan_runner=scan_reporting("app/users.py"),
        transport=transport,
        allow_execution=True,
    )

    assert calls == [], "the model was asked for a fix that could never be accepted"
    assert not result.handed_over
    assert "could not be resolved" in result.stopped[0].why_it_stopped
    assert result.stopped[0].reached == "scan"


@needs_semgrep
def test_a_patch_the_checks_reject_is_reported_and_goes_no_further(tmp_path):
    """fixcheck said no. The finding stops at FIX, with the reason it gave, and the
    ladder is never asked - there is nothing to prove."""
    transport, _calls = spy_model("this is prose, not a patch\n")
    ledger = Ledger(tmp_path / "fixladder.db")

    result = go(
        tmp_path,
        ledger=ledger,
        scan_runner=scan_reporting("app/users.py"),
        transport=transport,
        allow_execution=True,
    )

    assert not result.handed_over
    assert result.stopped[0].reached == "fix"
    assert "no fix was accepted" in result.stopped[0].why_it_stopped
    assert not list((tmp_path / "out").glob("*.md")), "a change request was written anyway"


@needs_semgrep
def test_a_gutted_function_is_refused_before_the_ladder_is_even_asked(tmp_path):
    """`fixcheck` refuses a patch that deletes or empties a function, so this trap never
    reaches the ladder at all.

    Worth its own test because the obvious version of it is wrong: a check called "a fix
    the ladder rejects" that is satisfied by fixcheck rejecting first passes for a reason
    it does not name, and would go on passing if the ladder were removed entirely.
    """
    transport, _calls = spy_model(GUTTED)
    ledger = Ledger(tmp_path / "fixladder.db")

    result = go(
        tmp_path,
        ledger=ledger,
        scan_runner=scan_reporting("app/users.py"),
        transport=transport,
        allow_execution=True,
    )

    assert not result.handed_over, "a gutted function was handed over as a proven fix"
    assert not list((tmp_path / "out").glob("*.md"))
    assert result.stopped[0].reached == "fix", "this is fixcheck's refusal, not the ladder's"
    assert "no fix was accepted" in result.stopped[0].why_it_stopped


@needs_semgrep
def test_a_fix_the_ladder_does_not_accept_goes_back_to_confirmed(tmp_path):
    """The ladder's own refusal, reached by withholding authorisation to execute: the
    patch is a real repair and `fixcheck` accepts it, but layers 3 and 4 never ran, so
    nothing was proved and nothing may be handed over.

    The finding returns to CONFIRMED rather than to a dead end - it still needs fixing;
    this attempt just could not be proved.
    """
    transport, _calls = spy_model(GOOD_FIX)
    ledger = Ledger(tmp_path / "fixladder.db")

    result = go(
        tmp_path,
        ledger=ledger,
        scan_runner=scan_reporting("app/users.py"),
        transport=transport,
        allow_execution=False,
    )

    assert not result.handed_over
    assert not list((tmp_path / "out").glob("*.md"))
    assert result.stopped[0].reached == "prove"
    assert "the ladder did not accept" in result.stopped[0].why_it_stopped
    assert [f.state for f in ledger.open_findings()] == ["CONFIRMED"]


@needs_semgrep
def test_a_good_fix_reaches_a_person_and_nothing_else_does(tmp_path):
    """The happy path, here so the three rejections above cannot pass by rejecting
    everything. A gate that never opens is not a gate."""
    transport, _calls = spy_model(GOOD_FIX)
    ledger = Ledger(tmp_path / "fixladder.db")

    result = go(
        tmp_path,
        ledger=ledger,
        scan_runner=scan_reporting("app/users.py"),
        transport=transport,
        allow_execution=True,
    )

    assert len(result.handed_over) == 1, [o.why_it_stopped for o in result.stopped]
    out = result.handed_over[0]
    assert out.reached == "hand over"
    assert out.state == "WAITING"
    assert (tmp_path / "out" / f"{out.bundle_id}.md").is_file()
    assert [f.state for f in ledger.by_state("WAITING")][:1] == ["WAITING"]


def test_the_report_does_not_contradict_itself_when_a_finding_errors(tmp_path):
    """Fix, prove and hand over are one pass reported as three rows. If they always said
    "ok", a run listing two errors would print three green lines above them - a document
    where every row is defensible and the whole is misleading, which is the same fault
    the bundle's "a gap is printed, never dropped" rule exists to prevent."""
    root = project(tmp_path)
    (root / "app" / "users.py").unlink()

    result = go(tmp_path, root=root, scan_runner=scan_reporting("app/users.py"))

    assert result.errors
    loop_rows = [s for s in result.stages if s.name in ("fix", "prove", "hand over")]
    assert loop_rows and not any(s.ok for s in loop_rows), [s.name for s in loop_rows if s.ok]


def test_a_clean_pass_reports_every_row_as_ok(tmp_path):
    """The other direction, so the row above cannot pass by always saying "failed"."""
    result = go(tmp_path, scan_runner=scan_reporting())  # nothing found, nothing errored

    assert result.clean
    assert all(s.ok for s in result.stages)
