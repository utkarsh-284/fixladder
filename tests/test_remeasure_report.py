"""The re-measurement report must not contradict its own data.

`scripts/remeasure_single_agent.py` writes `evals/phase5-ladder-verified.md`, which is
the artefact the plan and AGENTS.md quote when they cite the single agent's rate. Nothing
tested it, and two claims in it drifted away from the run it described:

  - a hard-coded bullet said "four JavaScript findings cannot reach layer 4 at all" for
    days after `fixladder/jsprobe.js` had made all twenty provable - contradicting the
    Provable column printed directly above it in the same document;
  - the headline quoted ONE run's rate (95%) while the console and the JSON beside it
    reported the three-run mean (93% / 92%).

Both were true of some earlier run and false of the one on the page. That is the failure
this project keeps finding in its own tests, one level up: **an artefact whose prose is
weaker evidence than the table it sits next to.**

So these tests assert the report against the data it was rendered from, rather than
against any fixed wording. A number that changes is expected; a sentence that disagrees
with the run is not.
"""

from __future__ import annotations

import copy
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "scripts"))

from remeasure_single_agent import render  # noqa: E402


def case(path: str, *, provable: bool = True, accepted: bool = True) -> dict:
    return {
        "path": path,
        "rule_id": "semgrep/sqli-dynamic-query",
        "status": "fixed" if accepted else "rejected",
        "fixcheck_accepted": accepted,
        "ladder_accepted": accepted,
        "died_at_layer": None if accepted else 2,
        "provable_at_layer4": provable,
        "reason": "",
        "tokens": 100,
        "seconds": 1.0,
        "layers": [],
    }


def data(**over) -> dict:
    """Three runs, every finding provable - the shape the current corpus produces."""
    base = {
        "measured_at": "2026-09-23T17:17:56+00:00",
        "agent": "single",
        "prompt_version": "phase5-single-v1",
        "model_requested": "gpt-oss:20b-cloud",
        "max_tokens": 4096,
        "findings": 4,
        "baseline_fixcheck_rate": 0.95,
        "fixcheck_rate": 1.0,
        "ladder_rate": 1.0,
        "provable_findings": 4,
        "ladder_rate_on_provable": 1.0,
        "model_unreachable": 0,
        "died_at": {"accepted": 4},
        "cases": [case(f"app/a{i}.py") for i in range(4)],
        "run_count": 3,
        "mean_fixcheck_rate": 0.9333,
        "spread_fixcheck_rate": 0.05,
        "mean_ladder_rate": 0.9167,
        "spread_ladder_rate": 0.05,
        "stable": {f"app/a{i}.py": "YYY" for i in range(4)},
    }
    base.update(over)
    return base


# ── the headline must be the mean, not one run ───────────────────────────────


def test_the_headline_is_the_mean_across_runs_not_a_single_run():
    """One pass is one draw. Publishing whichever came first reports sampling noise."""
    report = render(data())
    assert "93%" in report, "the 3-run mean fixcheck rate is missing"
    assert "92%" in report, "the 3-run mean ladder rate is missing"
    assert "mean of 3 runs" in report


def test_a_single_run_says_it_carries_no_spread():
    """A lone run has no noise floor, and the report must not imply one."""
    one = data(run_count=1)
    for key in list(one):
        if key.startswith(("mean_", "spread_")):
            one.pop(key)
    report = render(one)
    assert "single run" in report
    assert "no spread" in report
    assert "mean of" not in report


def test_the_gap_is_computed_from_the_same_rates_it_prints():
    """A gap row that does not equal the difference above it is worse than no gap row."""
    report = render(data(mean_fixcheck_rate=0.90, mean_ladder_rate=0.70))
    assert "**90%**" in report
    assert "**70%**" in report
    assert "| **Gap** | **20%** |" in report


# ── probe coverage must be derived, never asserted ───────────────────────────


def test_no_unprovable_findings_means_no_probe_coverage_claim():
    """The bug this file exists for: prose that outlived the gap it described."""
    report = render(data())
    assert "cannot reach layer 4" not in report
    assert "All 4 findings can be proven at layer 4" in report


def test_unprovable_findings_are_named_not_counted_in_prose():
    report = render(
        data(
            cases=[case("app/a.py"), case("web/b.js", provable=False)],
            findings=2,
            provable_findings=1,
            ladder_rate_on_provable=1.0,
            stable={"app/a.py": "YYY", "web/b.js": "YYY"},
        )
    )
    assert "1 of 2 findings cannot reach layer 4" in report
    assert "`web/b.js`" in report
    assert "All 2 findings can be proven" not in report


def test_no_language_is_named_unless_that_run_could_not_prove_it():
    """The original bug named JavaScript in a fixed string, so it outlived the gap.

    Asserted against the OUTPUT rather than the source: a comment may still explain the
    history, and grepping the file would fail on its own explanation. What must not
    happen is a rendered report naming a language the run did not have trouble with.
    """
    clean = render(data())
    assert "JavaScript" not in clean
    assert ".js" not in clean

    with_js = render(
        data(
            cases=[case("app/a.py"), case("web/b.js", provable=False)],
            findings=2,
            provable_findings=1,
            stable={"app/a.py": "YYY", "web/b.js": "YYY"},
        )
    )
    assert "`web/b.js`" in with_js, "an unprovable file must be named, from the data"


# ── the prose must agree with the table ──────────────────────────────────────


@pytest.mark.parametrize("unprovable", [0, 1, 2])
def test_the_prose_never_contradicts_the_provable_column(unprovable: int):
    """Whatever the run, the sentence and the table must say the same thing."""
    cases = [case(f"app/a{i}.py", provable=i >= unprovable) for i in range(3)]
    report = render(
        data(
            cases=cases,
            findings=3,
            provable_findings=3 - unprovable,
            stable={c["path"]: "YYY" for c in cases},
        )
    )
    table_says_all_provable = "| no |" not in report.split("## What this number is not")[0]
    prose_says_all_provable = "can be proven at layer 4" in report
    assert table_says_all_provable == prose_says_all_provable


def test_instability_is_reported_when_runs_disagree():
    """13 stable, 2 flipping and 1 never accepted is more use than one aggregate."""
    marks = {"app/a0.py": "YYY", "app/a1.py": "Y.Y", "app/a2.py": "...", "app/a3.py": "YYY"}
    report = render(data(stable=marks))
    assert "1 finding never accepted" in report
    assert "1 finding that flipped" in report
    assert "`app/a1.py`" in report


def test_a_clean_three_run_pass_says_so_without_naming_anything():
    report = render(data())
    assert "0 findings never accepted" in report
    assert "0 findings that flipped" in report
    assert "Flipped:" not in report


# ── the honest-limits section survives ───────────────────────────────────────


def test_the_report_still_says_what_it_does_not_prove():
    """Every eval artefact in this project carries its own limits. This one included."""
    report = render(data())
    assert "## What this number is not" in report
    assert "Not a verdict on the model" in report
    assert "Layer 3 proved nothing here" in report


def test_two_renders_of_one_run_are_identical():
    """An audit record that drifts cannot be diffed - the Phase 9 lesson, applied here."""
    d = data()
    assert render(d) == render(copy.deepcopy(d))
