# Model benchmark: the same 20 flaws, several models

Produced by `python scripts/benchmark_models.py`. Do not edit by hand: re-run it.

## Conditions

| Setting | Value |
|---|---|
| Measured at | 2026-12-11T13:20:18+00:00 |
| Findings | 20, one per file, from a real Semgrep scan |
| Runs per model | 3 |
| Endpoint | http://localhost:11434/v1 |
| Temperature / seed | 0.0 / 7 |
| Reply budget | 4096 tokens |
| Prompt version | phase5-single-v1 |
| Judge | fixcheck (layers 1-2), no model |

## Result

Each cell is the mean over runs, then (lowest-highest run).

| Model | Runs | Fix rate | Tokens per proven fix | Seconds to first answer | Model seconds per run |
|---|---|---|---|---|---|
| `gpt-oss:20b` | 3 | 93% (90%-95%) | 862 (762-1,020) | 1.79 (1.63-2.03) | 70 (55-87) |
| `deepseek-v4.1-flash` | 3 | 95% (90%-100%) | 1,027 (851-1,240) | 1.43 (1.31-1.55) | 49 (39-61) |
| `glm-5.3` | 3 | 92% (90%-95%) | 903 (815-961) | 2.23 (1.81-2.82) | 63 (52-69) |

## What this does not mean

- **Accepted is not proven.** A fix is accepted when the rule stops firing, the file still parses, nothing new fires and nothing was deleted (`fixcheck`, ladder layers 1-2). Nobody ran the tests or re-ran the attack. Layers 3-4 need the container sandbox.
- **Tokens differ by tokenizer.** Counts are as each server reported them. The same text can be a different number of tokens in a different model family.
- **Small samples.** A handful of runs shows a range, not a distribution.
- **The corpus is ours.** Twenty short files with one planted flaw each.
- **Cloud speed varies.** These models run on shared servers, so seconds move with load as well as with the model.
- **Model seconds** counts only time spent waiting on the model, not the Semgrep checks.
- **A dash means not measured**, never zero.
