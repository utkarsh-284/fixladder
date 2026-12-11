"""Compare models on the same 20 flaws: how many fixes pass, at what cost, how fast.

    python scripts/benchmark_models.py --models gpt-oss:20b-cloud glm-5.3:cloud --runs 3
    python scripts/benchmark_models.py --limit 3 --runs 1      # a quick try, writes no files

It reuses the Phase 5 corpus and the single agent unchanged. The model proposes; `fixcheck`
decides whether a fix is accepted. Nothing here lets a model grade itself.

What the table means, and does not mean (it is printed with the table too):

  * "Accepted" is `fixcheck` layers 1-2: the rule stopped firing, the file still parses,
    nothing new fired, nothing was deleted. It is NOT ladder-proven. Layers 3-4 run the code
    under test, which is only safe inside the container sandbox (v0.2, step 4).
  * Tokens are counted by each server and tokenizers differ across model families.
  * A missing measurement is shown as a dash. A model that fixed nothing has no cost per fix.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import sys
import tempfile
import time
from datetime import UTC, datetime

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

import eval_phase5 as e5  # noqa: E402

from fixladder import agent_single  # noqa: E402
from fixladder.benchmark import ModelRow, render_table, summarise_runs  # noqa: E402
from fixladder.model import ModelConfig, ModelReply, complete_stream  # noqa: E402
from fixladder.sast import SastUnavailable, semgrep_executable  # noqa: E402

DEFAULT_MODELS = ["gpt-oss:20b-cloud", "deepseek-v4.1-flash:cloud", "glm-5.3:cloud"]
DEFAULT_OUT = REPO / "evals" / "model-benchmark.md"
# The Phase 5 baseline used a 4096-token reply budget. Thinking models spend part of it
# reasoning, so a smaller budget would measure the budget and not the model.
MAX_TOKENS = 4096


def streaming_call(messages, *, config, transport) -> ModelReply:
    """How the benchmark asks: streamed, so each attempt records time to first answer.

    `transport` is the plain-call transport the agent passes along; it is not used here.
    """
    return complete_stream(messages, config=config)


def measure(model: str, findings, project, runs: int) -> tuple[list, list[str]]:
    """`runs` full passes over `findings`. Returns (reports that measured something, notes)."""
    config = ModelConfig(model=model, max_tokens=MAX_TOKENS)
    reports, notes = [], []
    for run_no in range(1, runs + 1):
        started = time.perf_counter()
        report = agent_single.run(
            findings,
            root=project,
            rules_dir=e5.RULES,
            config=config,
            call=streaming_call,
        )
        wall = time.perf_counter() - started
        if all(a.status == "model_unavailable" for a in report.attempts):
            notes.append(f"{model} run {run_no}: the model was unreachable, so it was not counted")
            print(f"    run {run_no}: UNREACHABLE, not counted")
            continue
        reports.append(report)
        print(
            f"    run {run_no}: {len(report.accepted)}/{len(report.attempts)} accepted, "
            f"{report.total_tokens} tokens, {wall:.0f}s  {report.counts()}"
        )
    return reports, notes


def render_report(rows: list[ModelRow], conditions: dict, notes: list[str], n_findings: int) -> str:
    lines = [
        f"# Model benchmark: the same {n_findings} flaws, several models",
        "",
        "Produced by `python scripts/benchmark_models.py`. Do not edit by hand: re-run it.",
        "",
        "## Conditions",
        "",
        "| Setting | Value |",
        "|---|---|",
    ]
    lines += [f"| {key} | {value} |" for key, value in conditions.items()]
    lines += [
        "",
        "## Result",
        "",
        "Each cell is the mean over runs, then (lowest-highest run).",
        "",
    ]
    lines.append(render_table(rows))
    if notes:
        lines += ["", "## Notes", ""] + [f"- {n}" for n in notes]
    lines += [
        "",
        "## What this does not mean",
        "",
        "- **Accepted is not proven.** A fix is accepted when the rule stops firing, the file "
        "still parses, nothing new fires and nothing was deleted (`fixcheck`, ladder layers "
        "1-2). Nobody ran the tests or re-ran the attack. Layers 3-4 need the container "
        "sandbox.",
        "- **Tokens differ by tokenizer.** Counts are as each server reported them. The same "
        "text can be a different number of tokens in a different model family.",
        "- **Small samples.** A handful of runs shows a range, not a distribution.",
        "- **The corpus is ours.** Twenty short files with one planted flaw each.",
        "- **Cloud speed varies.** These models run on shared servers, so seconds move with "
        "load as well as with the model.",
        "- **Model seconds** counts only time spent waiting on the model, not the Semgrep checks.",
        "- **A dash means not measured**, never zero.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Benchmark models on the Phase 5 corpus.")
    ap.add_argument("--models", nargs="+", default=DEFAULT_MODELS)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--limit", type=int, default=20, help="how many findings (default 20)")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument(
        "--write",
        action="store_true",
        help="write the report files. Without it, the table is only printed.",
    )
    args = ap.parse_args(argv)

    if semgrep_executable() is None:
        print("semgrep is not on PATH; nothing can judge a fix. Stopping.")
        return 2

    work = pathlib.Path(tempfile.mkdtemp(prefix="bench-"))
    try:
        project = e5.build_corpus(work)
        findings = e5.corpus_findings(project, args.limit)
        print(f"{len(findings)} findings, {args.runs} run(s) per model, {len(args.models)} models")

        rows, notes, raw = [], [], {}
        for model in args.models:
            print(f"\n{model}")
            reports, model_notes = measure(model, findings, project, args.runs)
            notes += model_notes
            if reports:
                served = reports[0].model or model
                rows.append(summarise_runs(served, reports))
                # Every attempt of every run, so anyone can see WHICH findings failed.
                raw[served] = [report.to_dict() for report in reports]
    except SastUnavailable as exc:
        print(f"scan unavailable: {exc}")
        return 2
    finally:
        shutil.rmtree(work, ignore_errors=True)

    if not rows:
        print("\nNothing was measured.")
        return 1

    conditions = {
        "Measured at": datetime.now(UTC).isoformat(timespec="seconds"),
        "Findings": f"{len(findings)}, one per file, from a real Semgrep scan",
        "Runs per model": args.runs,
        "Endpoint": ModelConfig().base_url,
        "Temperature / seed": "0.0 / 7",
        "Reply budget": f"{MAX_TOKENS} tokens",
        "Prompt version": agent_single.PROMPT_VERSION,
        "Judge": "fixcheck (layers 1-2), no model",
    }
    report_text = render_report(rows, conditions, notes, len(findings))
    print("\n" + report_text)

    if args.write:
        out = pathlib.Path(args.out)
        out.write_text(report_text, encoding="utf-8")
        out.with_suffix(".json").write_text(
            json.dumps(
                {
                    "conditions": conditions,
                    "rows": [row.__dict__ for row in rows],
                    "runs": raw,
                },
                default=lambda o: o.__dict__,
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"written: {out} and {out.with_suffix('.json')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
