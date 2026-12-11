"""Behaviour contract for the benchmark arithmetic.

These are the specification for `summarise` and `tokens_per_proven_fix`. The rule that
matters most: a missing value is None and is never counted as zero.
"""

from fixladder.agent_single import FixAttempt
from fixladder.benchmark import Summary, summarise, tokens_per_proven_fix


def attempt(*, accepted, prompt=0, completion=0):
    return FixAttempt(
        finding_id="f",
        rule_id="r",
        path="p",
        status="fixed" if accepted else "rejected",
        accepted=accepted,
        prompt_tokens=prompt,
        completion_tokens=completion,
    )


# ── summarise ────────────────────────────────────────────────────────────────


def test_summary_of_plain_numbers():
    result = summarise([2.0, 4.0, 6.0])
    assert result == Summary(n=3, missing=0, mean=4.0, minimum=2.0, maximum=6.0)


def test_a_missing_value_is_left_out_and_counted():
    result = summarise([1.0, None, 3.0])
    assert result.n == 2
    assert result.missing == 1
    assert result.mean == 2.0
    assert result.minimum == 1.0
    assert result.maximum == 3.0


def test_zero_is_a_real_measurement_not_a_missing_one():
    """The trap: `if value` treats 0.0 as missing, `if value is not None` does not."""
    result = summarise([0.0, 4.0])
    assert result.n == 2
    assert result.missing == 0
    assert result.mean == 2.0
    assert result.minimum == 0.0


def test_all_missing_means_nothing_to_report_not_zero():
    result = summarise([None, None])
    assert result.n == 0
    assert result.missing == 2
    assert result.mean is None
    assert result.minimum is None
    assert result.maximum is None


def test_no_values_at_all_means_nothing_to_report():
    result = summarise([])
    assert result == Summary(n=0, missing=0, mean=None, minimum=None, maximum=None)


def test_one_value_is_its_own_mean_minimum_and_maximum():
    result = summarise([7.5])
    assert result.n == 1
    assert result.mean == result.minimum == result.maximum == 7.5


def test_whole_numbers_work_too():
    assert summarise([100, 200, 300]).mean == 200


# ── tokens per proven fix ────────────────────────────────────────────────────


def test_tokens_are_totalled_over_all_attempts_and_divided_by_the_fixes():
    attempts = [
        attempt(accepted=True, prompt=40, completion=60),  # 100
        attempt(accepted=False, prompt=50, completion=150),  # 200, a failure still costs
        attempt(accepted=True, prompt=100, completion=200),  # 300
    ]
    assert tokens_per_proven_fix(attempts) == 300.0  # 600 tokens / 2 fixes


def test_the_tokens_of_failed_attempts_are_part_of_the_cost():
    cheap = [attempt(accepted=True, completion=100)]
    wasteful = [attempt(accepted=True, completion=100), attempt(accepted=False, completion=900)]
    assert tokens_per_proven_fix(cheap) == 100.0
    assert tokens_per_proven_fix(wasteful) == 1000.0


def test_no_accepted_fix_means_no_cost_per_fix_not_zero_and_not_infinity():
    attempts = [attempt(accepted=False, completion=500), attempt(accepted=False, completion=500)]
    assert tokens_per_proven_fix(attempts) is None


def test_no_attempts_at_all_means_no_cost_per_fix():
    assert tokens_per_proven_fix([]) is None
