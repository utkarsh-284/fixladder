# Phase 5 baseline - the deliberately bad single agent

Produced by `python scripts/eval_phase5.py`. Do not edit by hand: re-run it.

**This number exists to be beaten.** Phase 6 runs the same findings through five
specialised workers with the same model and the same tools. If it does not beat
what is written here, the five-worker design is decoration and we should say so.

## Conditions

| Setting | Value |
|---|---|
| Measured at | 2026-09-18T14:48:35+00:00 |
| Model requested | `gpt-oss:20b-cloud` |
| Model the server reported | `gpt-oss:20b` |
| Parameters | 20.0 B (bar for a baseline: 14B) |
| Endpoint | `http://localhost:11434/v1` |
| Temperature / seed | 0.0 / 7 |
| Reply budget | 4096 tokens |
| Prompt version | `phase5-single-v1` |
| Findings | 20, one per file, from a real Semgrep scan |

## Result

| Run | Fixed | Fix rate | Tokens | Seconds |
|---|---|---|---|---|
| 1 | 19/20 | 95% | 14335 | 97 |
| 2 | 19/20 | 95% | 14576 | 98 |

**Mean fix rate: 95%.**
The two runs agreed on 100% of the fixes they accepted, with a 0% spread in the rate itself. Phase 6 has to beat this by more than that spread to have beaten anything.

## Where the attempts went

Run 1: fixed 19, rejected 1
Run 2: fixed 19, rejected 1

## What this number does not mean

- **Accepted is not correct.** A fix is accepted when the rule stops firing, the
  file still parses, no new rule fires, and nothing was deleted or emptied. That is
  layers 1-2 of the ladder in `IMPLEMENTATION-PLAN.md` 4.3. Nobody ran the tests and
  nobody re-ran the attack. Phase 7 builds that, and it will pull this number down.
- **The corpus is ours and it is small.** Twenty short files with one planted flaw
  each. Real code is longer, messier, and has fewer obvious answers.
- **The model is part of the measurement.** Change the model and this number changes.
  Phase 6 must use the same one or the comparison is worthless.
