#!/usr/bin/env python3
"""Re-measure the Phase 5 single agent through the Phase 7 ladder.

This is the measurement that decides whether Phase 6 gets built.

Phase 5 reported **95%** on 20 findings. That word "accepted" meant four mechanical
checks: the file parses, the rule stopped firing, no new rule fired, nothing was deleted.
Nobody ran a test. Nobody re-fired the attack. The Phase 7 trap suite then showed that 9
out of 10 deliberately wrong fixes clear exactly those checks.

So this script runs the SAME agent, on the SAME corpus, with the SAME model and prompt,
and changes one thing: the verdict now comes from the five-layer ladder.

    python scripts/remeasure_single_agent.py
    python scripts/remeasure_single_agent.py --limit 4   # a quick pass while developing

## Why both numbers are printed side by side

The point is not the new rate on its own - it is the GAP. A large gap says Phase 5's
number was measuring the checker rather than the agent. A small gap says the single agent
was genuinely doing the work, and Phase 6 has little to beat.

## What it cannot measure, and says so

- **Layer 4 needs a probe.** A finding whose rule has no probe cannot be proven and is
  therefore not accepted. That is a limit of our probe coverage, not a verdict on the
  agent, and the report separates the two rates so neither is read as the other. The
  first run of this script hit it hard - five of twenty findings were unprovable and the
  ladder rate read 68%, which looked like a weak agent and was our missing probes. Since
  `fixladder/jsprobe.js` and `Trigger.extra_args`, all twenty can be proven. **The report
  derives this from the run rather than stating it, because the sentence describing the
  gap outlived the gap.**
- **Layer 3 needs a test suite.** The Phase 5 corpus has none - it is twenty standalone
  files. Layer 3 reports a non-blocking evidence gap on every case. Deliberately left
  alone: adding tests would change the corpus, and then this would no longer be the same
  measurement as the baseline.

## The stopping rule this feeds

`IMPLEMENTATION-PLAN.md` §Phase 6:

    >= 90%   one agent is genuinely sufficient at this difficulty -> skip Phase 6
    60-85%   real headroom against a real baseline -> build Phase 6
    < 60%    the single agent was always failing; we just could not see it
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import statistics
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import eval_phase5  # noqa: E402

from fixladder import agent_single  # noqa: E402
from fixladder.ladder import verify_fix  # noqa: E402
from fixladder.model import ModelConfig, ModelUnavailable, probe  # noqa: E402
from fixladder.sast import SastUnavailable, semgrep_executable  # noqa: E402
from fixladder.triggers import Trigger, has_probe, run_here  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
RULES = REPO / "fixladder" / "rules"
DEFAULT_OUT = REPO / "evals" / "phase5-ladder-verified.md"

# Which function each corpus file's flaw lives in. The corpus itself is imported from
# eval_phase5 so this stays the same 20 findings the baseline was measured on.
# Arguments a function needs BESIDES the payload. A probe knows the shape of an attack,
# not your signature: post_json(url, body) needs a body, and without it the call raises
# before reaching the sink.
EXTRA_ARGS: dict[str, tuple] = {
    "app/upstream.py": ({"harness": "body"},),
}

SYMBOLS: dict[str, str] = {
    "app/users.py": "find_user",
    "app/orders.py": "find_order",
    "app/reports.py": "rows_for",
    "app/netcheck.py": "ping",
    "app/dns.py": "lookup",
    "app/cache.py": "load_entry",
    "app/settings.py": "load_settings",
    "app/passwords.py": "fingerprint",
    "app/tokens.py": "token_digest",
    "app/fetcher.py": "fetch",
    "app/upstream.py": "post_json",
    "web/profile.js": "showBio",
    "web/comments.js": "renderComment",
    "web/plugins.js": "runPlugin",
    "web/tools.js": "lookup",
    "app/admin.py": "run_snippet",
    "app/calc.py": "evaluate",
    "app/audit.py": "audit_query",
    "app/backup.py": "archive",
    "app/session.py": "session_id",
}


@dataclass
class Outcome:
    """One finding, judged twice: by Phase 5's checker and by Phase 7's ladder."""

    finding_id: str
    rule_id: str
    path: str
    status: str
    fixcheck_accepted: bool
    ladder_accepted: bool
    died_at: int | None
    reason: str
    provable: bool
    tokens: int = 0
    seconds: float = 0.0
    layers: list[dict] = field(default_factory=list)


def trigger_for(finding) -> Trigger | None:
    """A trigger for this finding, or None when we have no probe for its rule."""
    path = str(finding.location.get("file") or "")
    symbol = SYMBOLS.get(path)
    if symbol is None or not has_probe(finding.rule_id):
        return None
    return Trigger(
        rule_id=finding.rule_id,
        module=path,
        symbol=symbol,
        extra_args=EXTRA_ARGS.get(path, ()),
    )


def measure(findings, project, work, config, *, verbose=False) -> list[Outcome]:
    out: list[Outcome] = []
    for index, finding in enumerate(findings, 1):
        path = str(finding.location.get("file"))
        print(f"  [{index}/{len(findings)}] {path:22} ", end="", flush=True)

        attempt = agent_single.attempt_fix(finding, root=project, rules_dir=RULES, config=config)
        trigger = trigger_for(finding)

        # Can layer 4 say anything about this finding at all? Established BEFORE the fix,
        # against the untouched corpus, so a "not provable" is a fact about our probes.
        provable = False
        if trigger is not None:
            provable = run_here(trigger, project).fired is True

        if not attempt.proposal:
            out.append(
                Outcome(
                    finding.finding_id,
                    finding.rule_id,
                    path,
                    attempt.status,
                    False,
                    False,
                    None,
                    attempt.detail,
                    provable,
                    attempt.total_tokens,
                    attempt.seconds,
                )
            )
            print(f"{attempt.status}")
            continue

        verdict = verify_fix(
            finding,
            root=project,
            proposed=attempt.proposal,
            rules_dir=RULES,
            workdir=work / f"ladder{index}",
            trigger=trigger,
            allow_execution=True,
            transport=None,  # deterministic layers only, so the number is reproducible
        )
        blocked = next(
            (r for r in verdict.layers if r.passed is False or (r.passed is None and r.blocking)),
            None,
        )
        out.append(
            Outcome(
                finding.finding_id,
                finding.rule_id,
                path,
                attempt.status,
                attempt.accepted,
                verdict.accepted,
                blocked.layer if blocked else None,
                verdict.summary(),
                provable,
                attempt.total_tokens,
                attempt.seconds,
                [r.to_dict() for r in verdict.layers],
            )
        )
        mark = "ACCEPTED" if verdict.accepted else f"died at L{blocked.layer if blocked else '?'}"
        print(f"fixcheck={'yes' if attempt.accepted else 'no ':3}  ladder={mark}")
        if verbose:
            print(f"        {verdict.summary()}")
    return out


def as_json(outcomes, config, baseline) -> dict:
    provable = [o for o in outcomes if o.provable]
    # "We could not ask the agent" is not "the agent got it wrong". A 502 from the model
    # host counted as a failure is indistinguishable from a bad fix, and on this corpus
    # two network blips moved the headline rate by 12 points - enough to flip the Phase 6
    # decision. So it is separated, counted, and named.
    asked = [o for o in provable if o.status != "model_unavailable"]
    unreachable = [o for o in outcomes if o.status == "model_unavailable"]
    return {
        "measured_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "agent": "single",
        "agent_version": agent_single.AGENT_VERSION,
        "prompt_version": agent_single.PROMPT_VERSION,
        "model_requested": config.model,
        "max_tokens": config.max_tokens,
        "findings": len(outcomes),
        "baseline_fixcheck_rate": baseline,
        "fixcheck_accepted": sum(1 for o in outcomes if o.fixcheck_accepted),
        "ladder_accepted": sum(1 for o in outcomes if o.ladder_accepted),
        "fixcheck_rate": _rate(outcomes, "fixcheck_accepted"),
        "ladder_rate": _rate(outcomes, "ladder_accepted"),
        "provable_findings": len(provable),
        "ladder_rate_on_provable": _rate(provable, "ladder_accepted"),
        "model_unreachable": len(unreachable),
        "provable_and_asked": len(asked),
        "ladder_rate_on_asked": _rate(asked, "ladder_accepted"),
        "died_at": _histogram(outcomes),
        "cases": [
            {
                "path": o.path,
                "rule_id": o.rule_id,
                "status": o.status,
                "fixcheck_accepted": o.fixcheck_accepted,
                "ladder_accepted": o.ladder_accepted,
                "died_at_layer": o.died_at,
                "provable_at_layer4": o.provable,
                "reason": o.reason,
                "tokens": o.tokens,
                "seconds": round(o.seconds, 1),
                "layers": o.layers,
            }
            for o in outcomes
        ],
    }


def _rate(items, attr) -> float:
    return round(sum(1 for o in items if getattr(o, attr)) / len(items), 4) if items else 0.0


def _stability(passes) -> dict[str, str]:
    """Per finding, one character per run: Y accepted, . not. Unstable rows are the story.

    A finding that flips between runs is not a fix rate, it is noise wearing one. Naming
    them in the artifact stops an average hiding them.
    """
    marks: dict[str, str] = {}
    for run in passes:
        for case in run:
            marks[case.path] = marks.get(case.path, "") + ("Y" if case.ladder_accepted else ".")
    return dict(sorted(marks.items()))


def _histogram(outcomes) -> dict[str, int]:
    counts: dict[str, int] = {}
    for o in outcomes:
        key = "accepted" if o.ladder_accepted else f"L{o.died_at}" if o.died_at else "no proposal"
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def _n(count: int, word: str) -> str:
    """`1 finding` / `2 findings`. A report a human reads should not say "finding(s)"."""
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def render(data) -> str:
    # The headline is the MEAN across runs, never one run's figure. A single pass is one
    # draw from a distribution this script already measures - three runs of this corpus
    # gave 93%, 87% and 93% - so publishing whichever happened to be first invites a
    # reader to treat sampling noise as the result. The console said mean and the file
    # said run 1, which is how a document and its own data came to disagree.
    runs = data.get("run_count", 1)
    multi = runs > 1
    fixcheck = data["mean_fixcheck_rate"] if multi else data["fixcheck_rate"]
    ladder = data["mean_ladder_rate"] if multi else data["ladder_rate"]
    gap = fixcheck - ladder
    fix_spread = f" +/-{data['spread_fixcheck_rate']:.0%}" if multi else ""
    lad_spread = f" +/-{data['spread_ladder_rate']:.0%}" if multi else ""
    over = f"mean of {runs} runs" if multi else "one run"

    lines = [
        "# The single agent, re-measured through the ladder",
        "",
        "Produced by `python scripts/remeasure_single_agent.py`. Do not edit by hand.",
        "",
        "Same agent, same corpus, same model and prompt as `phase5-baseline.md`. The only",
        "thing that changed is who decides whether a fix worked.",
        "",
        (
            f"Every rate below is the **{over}**, with the spread beside it. One run is "
            "one draw; the spread is the noise floor anything claiming to beat this has "
            "to clear."
            if multi
            else "Every rate below comes from a **single run**, so it carries no spread "
            "and no noise floor. Re-run with `--runs 3` before quoting it."
        ),
        "",
        "| | Rate | What it means |",
        "|---|---|---|",
        f"| Phase 5, `fixcheck` only | **{fixcheck:.0%}**{fix_spread} | "
        "parses, rule silent, nothing new, nothing deleted |",
        f"| Phase 7, full ladder | **{ladder:.0%}**{lad_spread} | "
        "the above, plus it builds, plus the attack no longer works |",
        f"| **Gap** | **{gap:.0%}** | fixes that looked right and were not proven |",
        "",
    ]

    # Only claim a probe-coverage difference when there IS one. With every finding
    # provable the two rates are the same number, and printing "the difference is our
    # probe coverage" beside a difference of zero reads as though a gap were being
    # explained away.
    unprovable = [c for c in data["cases"] if not c["provable_at_layer4"]]
    if unprovable:
        lines += [
            f"**{len(unprovable)} of {data['findings']} findings cannot reach layer 4 at "
            f"all.** On the {data['provable_findings']} that can, the ladder rate is",
            f"**{data['ladder_rate_on_provable']:.0%}**. The difference between that and "
            "the headline is our probe coverage, not the agent.",
            "",
        ]
    else:
        lines += [
            f"**All {data['findings']} findings can be proven at layer 4**, so the",
            "headline rate is the agent's own and carries no probe-coverage discount.",
            "",
        ]

    lines += [
        "## Where the fixes died",
        "",
        "| Outcome | Count |",
        "|---|---|",
    ]
    for key, count in data["died_at"].items():
        lines.append(f"| {key} | {count} |")
    lines += [
        "",
        "## Every finding",
        "",
        "| File | Rule | fixcheck | ladder | Died at | Provable |",
        "|---|---|---|---|---|---|",
    ]
    for c in data["cases"]:
        lines.append(
            f"| `{c['path']}` | `{c['rule_id'].split('/')[-1]}` | "
            f"{'yes' if c['fixcheck_accepted'] else 'no'} | "
            f"{'yes' if c['ladder_accepted'] else 'no'} | "
            f"{'L' + str(c['died_at_layer']) if c['died_at_layer'] else '-'} | "
            f"{'yes' if c['provable_at_layer4'] else 'no'} |"
        )
    lines += [
        "",
        "## What this number is not",
        "",
        "- **Not a verdict on the model.** It is a verdict on one agent design: one",
        "  conversation, all five roles, no retry, whole file in and out.",
        "- **Layer 3 proved nothing here.** The Phase 5 corpus is twenty standalone files",
        "  with no test suite, so layer 3 reports a non-blocking gap on every case. Adding",
        "  tests would change the corpus and break the comparison with the baseline.",
    ]

    # Derived, never hardcoded. This bullet once said "four JavaScript findings cannot
    # reach layer 4" long after fixladder/jsprobe.js had made all twenty provable - a
    # sentence that contradicted the table printed above it in the same document.
    if unprovable:
        lines.append(
            f"- **{_n(len(unprovable), 'finding')} cannot reach layer 4 at all:** "
            + ", ".join(f"`{c['path']}`" for c in unprovable)
            + ". They are"
        )
        lines += [
            "  counted as not accepted, because an unproven fix is not a proven one - but",
            "  that is our probe coverage, not the agent's fix quality.",
        ]
    else:
        lines += [
            "- **Probe coverage is not a limit here, and will be elsewhere.** Every finding",
            "  in this corpus has a layer-4 probe. A rule without one can never be proven,",
            "  and therefore can never be accepted - so this rate does not transfer to a",
            "  corpus containing flaw classes we have no probe for.",
        ]

    if multi:
        never = [p for p, m in data.get("stable", {}).items() if "Y" not in m]
        stable = data.get("stable", {})
        flipped = [p for p, m in stable.items() if "Y" in m and "." in m]

        lines.append(
            f"- **Not a single measurement.** {runs} runs; "
            f"{_n(len(never), 'finding')} never accepted, "
            f"{_n(len(flipped), 'finding')} that flipped between runs."
            + (f" Flipped: {', '.join(f'`{p}`' for p in flipped)}." if flipped else "")
        )

    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Re-measure the single agent through the ladder.")
    ap.add_argument("--limit", type=int, default=20)
    ap.add_argument(
        "--runs",
        type=int,
        default=3,
        help="passes over the corpus (default 3). Temperature 0 is not determinism, "
        "and the spread straddles the decision boundary this feeds.",
    )
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args(argv)

    print("=" * 72)
    print("THE SINGLE AGENT, RE-MEASURED THROUGH THE LADDER")
    print("=" * 72)

    if semgrep_executable() is None:
        print("semgrep is not on PATH; layer 2 cannot run. Nothing here would be measured.")
        return 1

    config = ModelConfig.from_env()
    try:
        reply = probe(config=config)
    except ModelUnavailable as exc:
        print(f"{config.describe()} did not answer: {exc}")
        print("The comparison needs the SAME model the baseline used. Not measuring.")
        return 1

    baseline_path = REPO / "evals" / "phase5-baseline.json"
    baseline = 0.0
    if baseline_path.is_file():
        stored = json.loads(baseline_path.read_text(encoding="utf-8"))
        baseline = stored.get("mean_fix_rate", 0.0)
        drift = []
        if stored.get("model_reported") and stored["model_reported"] != reply.model:
            drift.append(f"model {stored['model_reported']!r} -> {reply.model!r}")
        if stored.get("max_tokens") and stored["max_tokens"] != config.max_tokens:
            drift.append(f"max_tokens {stored['max_tokens']} -> {config.max_tokens}")
        if stored.get("prompt_version") != agent_single.PROMPT_VERSION:
            drift.append(
                f"prompt {stored.get('prompt_version')!r} -> {agent_single.PROMPT_VERSION!r}"
            )
        if drift:
            # Refused rather than warned. The whole value of this run is that exactly ONE
            # thing changed - who decides whether a fix worked. A quieter setting drifting
            # underneath would produce a gap that reads as a finding about the ladder and
            # is really about the token budget. A trial run of this script did exactly
            # that: 2048 tokens against a baseline measured at 4096.
            print("\nThe conditions do not match the baseline:")
            for line in drift:
                print(f"  {line}")
            print("\nThis would not be like for like, so nothing was measured.")
            print("Match the conditions in evals/phase5-baseline.md and re-run, or re-run")
            print("eval_phase5.py first if you mean to move the baseline.")
            return 1
    print(f"model    : {reply.model}  (baseline rate {baseline:.0%})")
    print(f"budget   : {config.max_tokens} tokens, temperature {config.temperature}\n")

    work = pathlib.Path(tempfile.mkdtemp(prefix="remeasure-"))
    try:
        project = eval_phase5.build_corpus(work)
        findings = eval_phase5.corpus_findings(project, args.limit)
        print(f"corpus   : {len(findings)} findings, one per file\n")
        passes = []
        for run_index in range(1, max(args.runs, 1) + 1):
            if args.runs > 1:
                print(f"run {run_index} of {args.runs}")
            passes.append(
                measure(
                    findings,
                    project,
                    work / f"run{run_index}",
                    config,
                    verbose=args.verbose,
                )
            )
            print()
        outcomes = passes[0]
    except SastUnavailable as exc:
        print(f"scan unavailable: {exc}")
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)

    data = as_json(outcomes, config, baseline)
    data["runs"] = [as_json(p, config, baseline) for p in passes]
    data["run_count"] = len(passes)
    for key in ("fixcheck_rate", "ladder_rate", "ladder_rate_on_asked"):
        values = [p[key] for p in data["runs"]]
        data[f"mean_{key}"] = round(statistics.fmean(values), 4)
        data[f"spread_{key}"] = round(max(values) - min(values), 4)
    data["stable"] = _stability(passes)
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(data), encoding="utf-8")
    out.with_suffix(".json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    print("\n" + "=" * 72)
    n = data["run_count"]
    print(f"  over {n} run(s), mean (spread):")
    print(
        f"  fixcheck only (Phase 5 criterion) : {data['mean_fixcheck_rate']:.0%} "
        f"(+/-{data['spread_fixcheck_rate']:.0%})"
    )
    print(
        f"  full ladder   (Phase 7 criterion) : {data['mean_ladder_rate']:.0%} "
        f"(+/-{data['spread_ladder_rate']:.0%})"
    )
    print(
        "  gap                               : "
        f"{data['mean_fixcheck_rate'] - data['mean_ladder_rate']:.0%}"
    )
    print(
        f"  on the {data['provable_findings']} findings layer 4 can reach   : "
        f"{data['mean_ladder_rate_on_asked']:.0%} "
        f"(+/-{data['spread_ladder_rate_on_asked']:.0%})"
    )
    unstable = [p for p, m in data["stable"].items() if "Y" in m and "." in m]
    if unstable:
        print(f"\n  UNSTABLE between runs: {', '.join(unstable)}")
    never = [p for p, m in data["stable"].items() if "Y" not in m]
    if never:
        print(f"  never accepted      : {', '.join(never)}")
    if data["model_unreachable"]:
        print(
            f"  ... {data['model_unreachable']} could not be asked at all "
            "(the model host was unreachable)"
        )
        print(
            f"  on the {data['provable_and_asked']} actually put to the agent : "
            f"{data['ladder_rate_on_asked']:.0%}   <- the agent's own rate"
        )
    print(f"\n  where they died: {data['died_at']}")
    print("=" * 72)

    # Judge the agent on findings it was actually asked about AND that we can prove.
    rate = data["mean_ladder_rate_on_asked"] if data["provable_and_asked"] else 0.0
    print("\nAgainst the stopping rule in IMPLEMENTATION-PLAN.md Phase 6:")
    if rate >= 0.90:
        print(f"  {rate:.0%} >= 90%  -> one agent is sufficient at this difficulty.")
        print("  Skip or defer Phase 6 and go to Phase 8. Phase 6 has nothing to beat here.")
    elif rate >= 0.60:
        print(f"  60% <= {rate:.0%} <= 85%  -> real headroom against a real baseline.")
        print("  Build Phase 6 against this number, on the hard corpus.")
    else:
        print(f"  {rate:.0%} < 60%  -> the single agent was always failing; we could not see it.")
        print("  Build Phase 6, and COHORT's 4.4x becomes testable on our own data.")
    print(f"\nWritten to {out.name} and the .json beside it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
