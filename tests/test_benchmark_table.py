"""From whole runs to a table row, and from rows to markdown.

`summarise_runs` gives each run ONE number per column and shows how those numbers vary. The
rule from benchmark.py still holds: a missing measurement is None and is never zero.
"""

from fixladder.agent_single import FixAttempt, RunReport
from fixladder.benchmark import render_table, summarise_runs


def attempt(*, accepted, completion=100, first_answer_s=1.0, seconds=2.0):
    return FixAttempt(
        finding_id="f",
        rule_id="r",
        path="p",
        status="fixed" if accepted else "rejected",
        accepted=accepted,
        completion_tokens=completion,
        first_answer_s=first_answer_s,
        seconds=seconds,
    )


def report(*attempts):
    return RunReport(attempts=list(attempts), model="served-v1")


RUN_A = report(  # 2 of 2 fixed, 200 tokens, answer at 1.0s, 4s total
    attempt(accepted=True, completion=100, first_answer_s=1.0, seconds=2.0),
    attempt(accepted=True, completion=100, first_answer_s=1.0, seconds=2.0),
)
RUN_B = report(  # 1 of 2 fixed, 400 tokens, answers at 2.0s and 4.0s, 6s total
    attempt(accepted=True, completion=100, first_answer_s=2.0, seconds=3.0),
    attempt(accepted=False, completion=300, first_answer_s=4.0, seconds=3.0),
)


def test_each_run_contributes_one_number_per_column():
    row = summarise_runs("m", [RUN_A, RUN_B])
    assert row.model == "m"
    assert row.runs == 2
    assert row.fix_rate.mean == 0.75  # (1.0 + 0.5) / 2
    assert row.fix_rate.minimum == 0.5
    assert row.fix_rate.maximum == 1.0
    assert row.tokens_per_fix.mean == 250.0  # run A: 200/2 = 100, run B: 400/1 = 400
    assert row.first_answer_s.mean == 2.0  # run A: 1.0, run B: (2.0 + 4.0) / 2 = 3.0
    assert row.seconds.mean == 5.0  # 4 and 6


def test_a_run_that_fixed_nothing_has_no_cost_per_fix_and_is_counted_as_missing():
    nothing_fixed = report(attempt(accepted=False), attempt(accepted=False))
    row = summarise_runs("m", [RUN_A, nothing_fixed])
    assert row.tokens_per_fix.n == 1
    assert row.tokens_per_fix.missing == 1
    assert row.tokens_per_fix.mean == 100.0
    assert row.fix_rate.n == 2  # the fix rate itself is 0%, which is a real number


def test_a_run_where_nothing_ever_answered_has_no_answer_time_not_zero():
    silent = report(
        attempt(accepted=False, first_answer_s=None), attempt(accepted=False, first_answer_s=None)
    )
    row = summarise_runs("m", [RUN_A, silent])
    assert row.first_answer_s.n == 1
    assert row.first_answer_s.missing == 1
    assert row.first_answer_s.mean == 1.0


def test_the_table_shows_mean_and_the_range_across_runs():
    table = render_table([summarise_runs("model-x", [RUN_A, RUN_B])])
    lines = table.splitlines()
    assert lines[0].startswith("| Model |")
    assert "`model-x`" in lines[2]
    assert "75% (50%-100%)" in lines[2]
    assert "250 (100-400)" in lines[2]


def test_a_cell_with_no_data_is_a_dash_not_a_zero():
    nothing_fixed = report(attempt(accepted=False))
    row_line = render_table([summarise_runs("m", [nothing_fixed])]).splitlines()[2]
    cells = [c.strip() for c in row_line.strip("|").split("|")]
    assert cells[3] == "-"  # tokens per proven fix


def test_a_column_built_from_fewer_runs_says_so():
    nothing_fixed = report(attempt(accepted=False))
    row_line = render_table([summarise_runs("m", [RUN_A, nothing_fixed])]).splitlines()[2]
    assert "[1 of 2 runs]" in row_line
