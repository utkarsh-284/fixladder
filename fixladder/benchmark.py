"""The arithmetic behind the model benchmark. Pure functions, no model and no network.

The benchmark script (scripts/benchmark_models.py) does the slow part: it asks models to fix
flaws and writes down what happened. This module does the part that must be exactly right:
turning those records into the numbers in the table.

Two rules run through all of it, both from AGENTS.md:

  * A missing measurement is `None`, never zero. A run that produced no answer time did not
    answer instantly. Averaging a zero in would flatter the model.
  * "Not computed" is reported as not computed. A model that fixed nothing has no cost per
    fix; it is not infinitely expensive and it is not free.

Both functions below are written by the owner, as a learning exercise. They are pinned by
tests/test_benchmark.py.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from fixladder.agent_single import FixAttempt


@dataclass(frozen=True)
class Summary:
    """The spread of one measurement across runs.

    `n` is how many values counted. `missing` is how many were None and were left out. The
    table shows both, so a mean over 1 run does not look like a mean over 3.
    """

    n: int
    missing: int
    mean: float | None
    minimum: float | None
    maximum: float | None


def summarise(values: Sequence[float | None]) -> Summary:
    """Mean, minimum, maximum and counts for a list of measurements.

    Plan:
      1. Split the values into the ones that are present and the ones that are None.
         Careful: 0.0 is a real measurement. Only None is missing.
      2. If nothing is present (an empty list, or all None), return a Summary with n=0,
         `missing` set, and mean, minimum and maximum all None.
      3. Otherwise compute the mean, minimum and maximum of the present values.
    """
    present = [v for v in values if v is not None]
    missing = len(values) - len(present)

    if not present:
        return Summary(n=0, missing=missing, mean=None, minimum=None, maximum=None)

    return Summary(
        n=len(present),
        missing=missing,
        mean=sum(present) / len(present),
        minimum=min(present),
        maximum=max(present),
    )


def tokens_per_proven_fix(attempts: Sequence[FixAttempt]) -> float | None:
    """Total tokens spent, divided by the number of fixes that were accepted.

    The cost of the attempts that FAILED is part of the cost of the ones that worked, so
    their tokens are in the total. Use `attempt.total_tokens` (prompt plus completion).

    Plan:
      1. Count the accepted attempts (`attempt.accepted`).
      2. If there are none, return None: there is no cost per fix to report.
      3. Otherwise total the tokens of ALL attempts and divide by the accepted count.
    """
    accepted = [a for a in attempts if a.accepted]
    if not accepted:
        return None
    total = sum(a.total_tokens for a in attempts)
    return total / len(accepted)
