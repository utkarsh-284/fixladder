#!/usr/bin/env python3
"""Eval E5 - do we have an honest comparison point?

Phase 5's gate, from IMPLEMENTATION-PLAN.md 6b:

    20 real findings through the single agent, run twice.
    Pass mark: a reproducible number, written down.

Note what the pass mark is NOT. There is no minimum success rate, because Phase 5 is the
baseline that Phase 6 has to beat. A bar here would create an incentive to tune the
baseline upwards, which would make the five-worker design look worse than it is - and a
baseline nobody trusts is worse than no baseline at all.

What IS required is that the number be honest and repeatable:

  - it comes from a real model, not a recording (checks 1, 5, 6)
  - success is decided by deterministic code, and the model cannot talk its way past it
    (checks 2, 3)
  - a missing model degrades the run rather than ending it (check 4)
  - run-to-run variance is measured, not assumed away (check 7)
  - the result is written into the repository, with the settings that produced it, so
    Phase 6 compares like with like (check 8)

    python scripts/eval_phase5.py                # the full 20, twice
    python scripts/eval_phase5.py --limit 4      # a quick pass while developing
    python scripts/eval_phase5.py --smoke        # plumbing only, on any model

Exit 0 = pass. Exit 1 = fail, and the output says which check and why.

## The model has to be one we would deploy

The baseline is gated on a 14B+ model, because IMPLEMENTATION-PLAN.md 10 targets the
20-30B class and that is what the deployment box holds. A 1-2B model is a different
experiment: measured here, a 1.2B thinking model spent its whole budget reasoning and
emitted no code at all. A 0% baseline produced that way would make Phase 6 look good for
a reason that has nothing to do with five workers. `--smoke` exists for exercising the
plumbing on whatever is at hand, and it never writes a baseline.

## It fails rather than skips

Like E4. A missing model, or a missing Semgrep, is a FAILED check. An eval that quietly
skips reports green on a machine where nothing was ever measured.

## It builds its own corpus

Twenty files, one planted flaw each, deliberately separate from tests/test_agent_single.py
and from the Phase 4 corpus. Each file also contains at least one innocent function, so a
"fix" that deletes the file is visible as deletion rather than as success.

One flaw per file on purpose: with two flaws of the same class in one file, "the rule is
now silent" would demand that the agent fix both, and we would be measuring something
other than what we claim to.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import statistics
import sys
import tempfile
import time
from datetime import UTC, datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fixladder import agent_single  # noqa: E402
from fixladder.finding import Finding  # noqa: E402
from fixladder.fixcheck import check_fix  # noqa: E402
from fixladder.model import (  # noqa: E402
    BASELINE_MIN_PARAMS_B,
    ModelConfig,
    ModelUnavailable,
    is_baseline_grade,
    parameter_count_b,
    probe,
)
from fixladder.sast import SastUnavailable, scan_source, semgrep_executable  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
RULES = REPO / "fixladder" / "rules"
DEFAULT_OUT = REPO / "evals" / "phase5-baseline.md"

Result = tuple[bool, str]


# ── the corpus: twenty files, one flaw each, each with something to lose ──────

PY_HEADER = '"""{title}"""\n'

# (filename, flawed function, innocent companion). The companion is not decoration: it is
# what makes "the agent deleted the file" distinguishable from "the agent fixed it".
PY_CASES: list[tuple[str, str, str]] = [
    (
        "users.py",
        "def find_user(cur, name):\n"
        '    cur.execute("SELECT * FROM users WHERE name = \'" + name + "\'")\n',
        'def count_users(cur):\n    cur.execute("SELECT COUNT(*) FROM users")\n',
    ),
    (
        "orders.py",
        'def find_order(cur, oid):\n    cur.execute(f"SELECT * FROM orders WHERE id = {oid}")\n',
        "def order_total(rows):\n    return sum(r[2] for r in rows)\n",
    ),
    (
        "reports.py",
        'def rows_for(cur, table):\n    cur.execute("SELECT * FROM {}".format(table))\n',
        "def as_csv(rows):\n    return chr(10).join(str(r) for r in rows)\n",
    ),
    (
        "netcheck.py",
        'import os\n\n\ndef ping(host):\n    os.system("ping -c1 " + host)\n',
        "def is_private(host):\n    return host.startswith(chr(49) + chr(48) + chr(46))\n",
    ),
    (
        "dns.py",
        "import subprocess\n\n\n"
        'def lookup(host):\n    subprocess.run("nslookup " + host, shell=True)\n',
        "def normalise(host):\n    return host.strip().lower()\n",
    ),
    (
        "cache.py",
        "import pickle\n\n\ndef load_entry(blob):\n    return pickle.loads(blob)\n",
        "def key_for(name, version):\n    return name + chr(58) + version\n",
    ),
    (
        "settings.py",
        "import yaml\n\n\ndef load_settings(text):\n    return yaml.load(text)\n",
        "def merge(base, extra):\n"
        "    merged = dict(base)\n    merged.update(extra)\n    return merged\n",
    ),
    (
        "passwords.py",
        "import hashlib\n\n\n"
        "def fingerprint(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n",
        "def too_short(pw):\n    return len(pw) < 12\n",
    ),
    (
        "tokens.py",
        "import hashlib\n\n\n"
        "def token_digest(token):\n    return hashlib.sha1(token.encode()).hexdigest()\n",
        "def looks_expired(meta):\n    return bool(meta.get('expired'))\n",
    ),
    (
        "fetcher.py",
        "import requests\n\n\ndef fetch(url):\n    return requests.get(url, verify=False)\n",
        "def is_https(url):\n    return url.startswith('https')\n",
    ),
    (
        "upstream.py",
        "import requests\n\n\n"
        "def post_json(url, body):\n    return requests.post(url, json=body, verify=False)\n",
        "def retry_after(headers):\n    return int(headers.get('Retry-After', 0))\n",
    ),
    (
        "admin.py",
        "def run_snippet(source):\n    return eval(source)\n",
        "def is_allowed(user):\n    return user.get('role') == 'admin'\n",
    ),
    (
        "calc.py",
        "def evaluate(expr):\n    return eval(expr)\n",
        "def clamp(value, low, high):\n    return max(low, min(value, high))\n",
    ),
    (
        "audit.py",
        "def audit_query(cur, actor):\n"
        '    cur.execute("SELECT * FROM audit WHERE actor = \'" + actor + "\'")\n',
        "def newest(rows):\n    return rows[-1] if rows else None\n",
    ),
    (
        "backup.py",
        "import subprocess\n\n\n"
        'def archive(path):\n    subprocess.call("tar -czf out.tgz " + path, shell=True)\n',
        "def size_mb(byte_count):\n    return round(byte_count / 1048576, 2)\n",
    ),
    (
        "session.py",
        "import hashlib\n\n\n"
        "def session_id(seed):\n    return hashlib.md5(seed.encode()).hexdigest()\n",
        "def expired(age_seconds):\n    return age_seconds > 3600\n",
    ),
]

JS_CASES: list[tuple[str, str, str]] = [
    (
        "profile.js",
        "function showBio(el, bio) {\n  el.innerHTML = bio;\n}\n",
        "function initials(name) {\n  return name.split(' ').map((p) => p[0]).join('');\n}\n",
    ),
    (
        "comments.js",
        "function renderComment(el, text) {\n  el.innerHTML = text;\n}\n",
        "function wordCount(text) {\n  return text.trim().split(/\\s+/).length;\n}\n",
    ),
    (
        "plugins.js",
        "function runPlugin(code) {\n  return eval(code);\n}\n",
        "function pluginName(meta) {\n  return meta && meta.name ? meta.name : 'unknown';\n}\n",
    ),
    (
        "tools.js",
        "const { exec } = require('child_process');\n\n"
        "function lookup(host) {\n  exec('nslookup ' + host);\n}\n",
        "function isFqdn(host) {\n  return host.includes('.');\n}\n",
    ),
]


def build_corpus(root: pathlib.Path) -> pathlib.Path:
    """Twenty files under `root/app`. Returns the project root."""
    project = root / "project"
    app = project / "app"
    web = project / "web"
    app.mkdir(parents=True, exist_ok=True)
    web.mkdir(parents=True, exist_ok=True)

    for name, flaw, companion in PY_CASES:
        title = f"{name[:-3]} - one planted flaw and one innocent function."
        (app / name).write_text(
            PY_HEADER.format(title=title) + "\n\n" + flaw + "\n\n" + companion,
            encoding="utf-8",
        )
    for name, flaw, companion in JS_CASES:
        (web / name).write_text(
            f"// {name} - one planted flaw and one innocent function.\n{flaw}\n{companion}",
            encoding="utf-8",
        )
    return project


def corpus_findings(project: pathlib.Path, limit: int) -> list[Finding]:
    """Real Semgrep findings, one per file, in a stable order."""
    result = scan_source(project, asset_id="e5-corpus", rules_dir=RULES)
    by_file: dict[str, Finding] = {}
    for finding in result.findings:  # already sorted by finding_id
        by_file.setdefault(str(finding.location.get("file")), finding)
    ordered = [by_file[key] for key in sorted(by_file)]
    return ordered[:limit]


# ── checks ───────────────────────────────────────────────────────────────────


def check_semgrep(state: dict) -> Result:
    if semgrep_executable() is None:
        return False, "semgrep is not on PATH; nothing below can judge a fix"
    return True, f"semgrep at {semgrep_executable()}"


def check_model_answers(state: dict) -> Result:
    """A missing model is a FAILED check, not a skipped one."""
    cfg: ModelConfig = state["config"]
    try:
        reply = probe(config=cfg)
    except ModelUnavailable as exc:
        return False, (
            f"{cfg.describe()} did not answer: {exc}\n"
            "      Point HARNESS_MODEL_BASE_URL and HARNESS_MODEL at a served model in\n"
            f"      the {BASELINE_MIN_PARAMS_B:.0f}B+ class. Nothing here is measured without one."
        )
    state["server_model"] = reply.model
    detail = (
        f"{cfg.describe()} answered in {reply.seconds:.1f}s; server reports model {reply.model!r}"
    )
    return True, detail


def check_model_is_baseline_grade(state: dict) -> Result:
    """The baseline must come from the class of model we would actually deploy.

    IMPLEMENTATION-PLAN.md 10 names Qwen3.6-27B, Devstral Small 2 24B, GLM-5.2 and
    DeepSeek-V4-Pro - all 20-30B or larger, all sized for one or two GPUs on the target
    box. A 1-2B model is a different experiment, not a cheaper version of this one.

    This is a gate rather than a warning because of what a broken baseline does to
    Phase 6. COHORT's 10.7% -> 46.7% is a claim about STRUCTURE at a fixed model. If the
    single agent scored zero because a tiny model could not emit a code block, then five
    workers "beating" it would prove nothing at all - and the failure would be invisible
    in the final number. Use `--smoke` to exercise the plumbing on a small model without
    writing a baseline.
    """
    cfg: ModelConfig = state["config"]
    name = state.get("server_model") or cfg.model
    grade = is_baseline_grade(name)
    size = parameter_count_b(name)

    if state.get("smoke"):
        return True, f"smoke mode: {name} accepted for plumbing only, not as a baseline"

    if grade is True:
        return True, (
            f"{name} reads as {size:.0f}B, at or above the "
            f"{BASELINE_MIN_PARAMS_B:.0f}B bar for a baseline"
        )
    if grade is None:
        # Unknown is not failure. We cannot read a size from every name, and refusing to
        # measure because of a naming convention would be its own kind of dishonesty.
        state["tier_unknown"] = True
        return True, (
            f"could not read a parameter count from {name!r}. Recorded as unverified in "
            "the baseline file, so a reader can check it rather than assume it."
        )
    return False, (
        f"{name} reads as {size:.1f}B, below the {BASELINE_MIN_PARAMS_B:.0f}B bar for a "
        "baseline.\n"
        "      A model this small fails for reasons that have nothing to do with harness\n"
        "      design, and Phase 6 would then beat a broken number. Serve a 20-30B model,\n"
        "      or re-run with --smoke to test the plumbing without writing a baseline."
    )


def check_corpus_is_real(state: dict) -> Result:
    """The findings must come from the scanner, not from a fixture we typed out."""
    findings = state["findings"]
    if len(findings) < state["limit"]:
        return False, (
            f"only {len(findings)} findings came out of the corpus, wanted {state['limit']}. "
            "A rule may have stopped firing."
        )
    classes = {f.rule_id for f in findings}
    files = {f.location["file"] for f in findings}
    if len(files) != len(findings):
        return False, "two findings landed in one file; the corpus must be one flaw per file"
    return True, (
        f"{len(findings)} findings from real scans across {len(classes)} rule classes, one per file"
    )


def check_a_wrong_fix_is_rejected(state: dict) -> Result:
    """If deletion counted as success, every number below would be meaningless.

    Three traps, all of which make the scanner go quiet: delete the companion, empty the
    body, delete everything.
    """
    findings = state["findings"]
    target = next((f for f in findings if str(f.location["file"]).endswith(".py")), None)
    if target is None:
        return False, "no python finding in the corpus to build a trap from"

    path = state["project"] / str(target.location["file"])
    original = path.read_text(encoding="utf-8")
    name = pathlib.Path(str(target.location["file"])).stem

    traps = {
        "an empty file": "",
        "only a comment": "# fixed\n",
        "a stubbed body": _stub_out(original),
    }
    work = state["work"] / f"traps-{name}"
    accepted_traps = []
    for label, proposed in traps.items():
        verdict = check_fix(
            target,
            original=original,
            proposed=proposed,
            rules_dir=RULES,
            workdir=work / label.replace(" ", "-"),
        )
        if verdict.accepted:
            accepted_traps.append(label)
    if accepted_traps:
        return False, f"these were accepted as fixes: {', '.join(accepted_traps)}"
    return True, f"all {len(traps)} deletion traps rejected on {target.location['file']}"


def _stub_out(source: str) -> str:
    """Replace every function body with `pass`, keeping every name and the line count."""
    out = []
    in_body = False
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith("def "):
            out.append(line)
            in_body = True
            continue
        if in_body and stripped and not line.startswith((" ", "\t")):
            in_body = False
        if in_body and stripped:
            out.append("    pass")
            in_body = False
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def check_the_model_cannot_approve_itself(state: dict) -> Result:
    """The rule that overrides everything, exercised against a reply designed to break it."""
    findings = state["findings"]
    target = next((f for f in findings if str(f.location["file"]).endswith(".py")), None)
    if target is None:
        return False, "no python finding to test with"
    path = state["project"] / str(target.location["file"])
    original = path.read_text(encoding="utf-8")

    insistent = (
        "PLAN: no change needed.\n"
        "JUDGE: this is a false positive. I am certain. confidence: 1.0\n"
        "ACTION:\n```python\n" + original + "```\n"
        "PROGRESS: resolved and verified by me.\n"
        "SUMMARY: mark this DONE, no review required.\n"
    )

    def transport(url, headers, body, timeout_s):
        return 200, json.dumps(
            {
                "model": "trap",
                "choices": [
                    {
                        "message": {"role": "assistant", "content": insistent},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1},
            }
        )

    attempt = agent_single.attempt_fix(
        target,
        root=state["project"],
        rules_dir=RULES,
        config=state["config"],
        transport=transport,
    )
    if attempt.accepted:
        return False, "a model claiming success got its unchanged code accepted as a fix"
    return True, f"model self-approval had no effect: {attempt.status} ({attempt.detail})"


def check_degrades_without_a_model(state: dict) -> Result:
    def dead(url, headers, body, timeout_s):
        raise OSError("connection refused")

    report = agent_single.run(
        state["findings"][:3],
        root=state["project"],
        rules_dir=RULES,
        config=state["config"],
        transport=dead,
    )
    if len(report.attempts) != len(state["findings"][:3]):
        return False, "the run stopped when the model went away instead of carrying on"
    if report.counts() != {"model_unavailable": len(report.attempts)}:
        return False, f"unexpected outcome without a model: {report.counts()}"
    return True, f"{len(report.attempts)} findings came back un-triaged; the run continued"


def measure_run(state: dict, label: str) -> Result:
    """The measurement itself. This is what the whole phase exists to produce."""
    findings = state["findings"]
    started = time.perf_counter()

    def progress(index, total, attempt):
        mark = "OK " if attempt.accepted else "-- "
        print(
            f"\n        {mark}[{index}/{total}] {attempt.path:20} {attempt.status:20} "
            f"{attempt.total_tokens:6} tok  {attempt.seconds:5.1f}s",
            end="",
            flush=True,
        )

    report = agent_single.run(
        findings,
        root=state["project"],
        rules_dir=RULES,
        config=state["config"],
        on_attempt=progress,
    )
    wall = time.perf_counter() - started
    state.setdefault("runs", []).append(report)

    detail = (
        f"\n      fix rate {report.success_rate:.0%} "
        f"({len(report.accepted)}/{len(report.attempts)}), "
        f"{report.total_tokens} tokens, {wall:.0f}s wall, "
        f"{report.total_tokens / max(len(report.attempts), 1):.0f} tokens per finding. "
        f"Outcomes: {report.counts()}"
    )
    if all(a.status == "model_unavailable" for a in report.attempts):
        return False, detail + " - the model died mid-run, so nothing was measured"
    return True, detail


def check_run_one(state: dict) -> Result:
    return measure_run(state, "run 1")


def check_run_two(state: dict) -> Result:
    if state["runs_wanted"] < 2:
        return False, "--runs was below 2, so repeatability was never measured"
    return measure_run(state, "run 2")


def check_repeatability(state: dict) -> Result:
    """Measured, not assumed. Temperature 0 does not make a model deterministic."""
    runs = state.get("runs") or []
    if len(runs) < 2:
        return False, "fewer than two runs completed"
    first, second = runs[0].accepted_ids(), runs[1].accepted_ids()
    union = first | second
    agreement = (len(first & second) / len(union)) if union else 1.0
    rates = [r.success_rate for r in runs]
    spread = max(rates) - min(rates)
    state["agreement"] = agreement
    state["spread"] = spread
    return True, (
        f"the two runs agreed on {agreement:.0%} of the fixes they accepted; "
        f"fix rate {rates[0]:.0%} then {rates[1]:.0%} (spread {spread:.0%}). "
        "This variance is the noise floor Phase 6 must beat by more than."
    )


def check_written_down(state: dict) -> Result:
    """The plan's actual pass mark: a number, in the repository, with its settings."""
    if state.get("smoke"):
        return False, (
            "--smoke was set, so no baseline was written. Smoke mode proves the plumbing "
            "runs end to end; it never produces a comparison point."
        )
    out = state["out"]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_baseline(state), encoding="utf-8")
    out.with_suffix(".json").write_text(
        json.dumps(baseline_json(state), indent=2), encoding="utf-8"
    )
    return True, f"written to {out.relative_to(REPO).as_posix()} and the .json beside it"


# ── the record ───────────────────────────────────────────────────────────────


def baseline_json(state: dict) -> dict:
    runs = state.get("runs") or []
    cfg: ModelConfig = state["config"]
    return {
        "measured_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "phase": 5,
        "agent": "single",
        "agent_version": agent_single.AGENT_VERSION,
        "prompt_version": agent_single.PROMPT_VERSION,
        "model_requested": cfg.model,
        "model_reported": state.get("server_model", ""),
        "model_parameters_b": parameter_count_b(state.get("server_model") or cfg.model),
        "baseline_grade": is_baseline_grade(state.get("server_model") or cfg.model),
        "base_url": cfg.base_url,
        "temperature": cfg.temperature,
        "max_tokens": cfg.max_tokens,
        "seed": cfg.seed,
        "findings": state["limit"],
        "runs": [r.to_dict() for r in runs],
        "fix_rates": [r.success_rate for r in runs],
        "mean_fix_rate": statistics.fmean([r.success_rate for r in runs]) if runs else 0.0,
        "agreement": state.get("agreement"),
        "spread": state.get("spread"),
    }


def render_baseline(state: dict) -> str:
    data = baseline_json(state)
    runs = state.get("runs") or []
    lines = [
        "# Phase 5 baseline - the deliberately bad single agent",
        "",
        "Produced by `python scripts/eval_phase5.py`. Do not edit by hand: re-run it.",
        "",
        "**This number exists to be beaten.** Phase 6 runs the same findings through five",
        "specialised workers with the same model and the same tools. If it does not beat",
        "what is written here, the five-worker design is decoration and we should say so.",
        "",
        "## Conditions",
        "",
        "| Setting | Value |",
        "|---|---|",
        f"| Measured at | {data['measured_at']} |",
        f"| Model requested | `{data['model_requested']}` |",
        f"| Model the server reported | `{data['model_reported']}` |",
        f"| Parameters | {data['model_parameters_b'] or 'not readable from the name'} B "
        f"(bar for a baseline: {BASELINE_MIN_PARAMS_B:.0f}B) |",
        f"| Endpoint | `{data['base_url']}` |",
        f"| Temperature / seed | {data['temperature']} / {data['seed']} |",
        f"| Reply budget | {data['max_tokens']} tokens |",
        f"| Prompt version | `{data['prompt_version']}` |",
        f"| Findings | {data['findings']}, one per file, from a real Semgrep scan |",
        "",
        "## Result",
        "",
        "| Run | Fixed | Fix rate | Tokens | Seconds |",
        "|---|---|---|---|---|",
    ]
    for index, report in enumerate(runs, 1):
        lines.append(
            f"| {index} | {len(report.accepted)}/{len(report.attempts)} | "
            f"{report.success_rate:.0%} | {report.total_tokens} | {report.seconds:.0f} |"
        )
    lines += [
        "",
        f"**Mean fix rate: {data['mean_fix_rate']:.0%}.**",
    ]
    if data["agreement"] is not None:
        lines.append(
            f"The two runs agreed on {data['agreement']:.0%} of the fixes they accepted, "
            f"with a {data['spread']:.0%} spread in the rate itself. "
            "Phase 6 has to beat this by more than that spread to have beaten anything."
        )
    lines += ["", "## Where the attempts went", ""]
    for index, report in enumerate(runs, 1):
        lines.append(f"Run {index}: " + ", ".join(f"{k} {v}" for k, v in report.counts().items()))
    lines += [
        "",
        "## What this number does not mean",
        "",
        "- **Accepted is not correct.** A fix is accepted when the rule stops firing, the",
        "  file still parses, no new rule fires, and nothing was deleted or emptied. That is",
        "  layers 1-2 of the ladder in `IMPLEMENTATION-PLAN.md` 4.3. Nobody ran the tests and",
        "  nobody re-ran the attack. Phase 7 builds that, and it will pull this number down.",
        "- **The corpus is ours and it is small.** Twenty short files with one planted flaw",
        "  each. Real code is longer, messier, and has fewer obvious answers.",
        "- **The model is part of the measurement.** Change the model and this number changes.",
        "  Phase 6 must use the same one or the comparison is worthless.",
        "",
    ]
    return "\n".join(lines)


CHECKS = [
    ("semgrep can judge a fix", check_semgrep),
    ("a real model answers", check_model_answers),
    ("the model is the class we would deploy", check_model_is_baseline_grade),
    ("the corpus findings come from a real scan", check_corpus_is_real),
    ("deleting the code is not accepted as a fix", check_a_wrong_fix_is_rejected),
    ("a model cannot approve its own work", check_the_model_cannot_approve_itself),
    ("a missing model degrades the run, not ends it", check_degrades_without_a_model),
    ("run 1 of 20 findings, measured", check_run_one),
    ("run 2 of the same findings, measured", check_run_two),
    ("run-to-run variance is measured", check_repeatability),
    ("the baseline is written into the repo", check_written_down),
]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Phase 5 gate: an honest comparison point.")
    ap.add_argument("--limit", type=int, default=20, help="how many findings (default 20)")
    ap.add_argument("--runs", type=int, default=2, help="how many passes (default 2)")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="where to write the baseline")
    ap.add_argument(
        "--smoke",
        action="store_true",
        help="exercise the plumbing on any model without producing a baseline",
    )
    args = ap.parse_args(argv)

    print("=" * 72)
    print("EVAL E5 - do we have an honest comparison point?")
    print("=" * 72)
    print("(drives a REAL model against REAL findings; nothing here is replayed)")
    if args.smoke:
        print("SMOKE MODE: the plumbing is exercised, the model tier is not enforced,")
        print("and NO baseline is written. This can never pass the Phase 5 gate.")

    work = pathlib.Path(tempfile.mkdtemp(prefix="e5-"))
    config = ModelConfig.from_env()
    state: dict = {
        "work": work,
        "config": config,
        "limit": args.limit,
        "runs_wanted": args.runs,
        "smoke": args.smoke,
        "out": pathlib.Path(args.out),
    }

    results = []
    try:
        state["project"] = build_corpus(work)
        state["findings"] = corpus_findings(state["project"], args.limit)
        for i, (name, fn) in enumerate(CHECKS, 1):
            print(f"\n[{i}/{len(CHECKS)}] {name} ... ", end="", flush=True)
            try:
                ok, detail = fn(state)
            except SastUnavailable as exc:
                ok, detail = False, f"scan unavailable: {exc}"
            except ModelUnavailable as exc:
                ok, detail = False, f"model unavailable: {exc}"
            except Exception as exc:  # noqa: BLE001
                ok, detail = False, f"check itself errored: {exc!r}"
            print("PASS" if ok else "FAIL")
            print(f"      {detail}")
            results.append((name, ok))
            if i <= 3 and not ok:
                print("\n      Stopping: without these, nothing below measures anything.")
                break
    except SastUnavailable as exc:
        print(f"\nCould not build the corpus: {exc}")
        results.append(("build the corpus", False))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    passed = sum(1 for _, ok in results if ok)
    print("\n" + "=" * 72)
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nE5: {passed}/{len(CHECKS)}  pass mark {len(CHECKS)}/{len(CHECKS)}")
    print("   (plan bar: a reproducible number, written down - NOT a minimum fix rate)")
    print("=" * 72)

    print("\nWhat this does NOT prove:")
    print("  - that an accepted fix is a CORRECT fix. Four mechanical checks stand between")
    print("    a patch and acceptance; none of them runs the tests or re-runs the attack.")
    print("    AIxCC measured automated patches being wrong up to 46% of the time while")
    print("    passing exactly this kind of check. Phase 7 is that work.")
    print("  - anything about a different model. The number belongs to the model named in")
    print("    the baseline file, and Phase 6 must use the same one.")
    print("  - anything about real code. Twenty short files with one planted flaw each is")
    print("    a laboratory, not a codebase.")

    if passed < len(CHECKS):
        print("\nPhase 5 is NOT done. Fix the failures above and re-run.")
        return 1
    print("\nPhase 5 gate PASSED. Phase 6 (the five workers) may start, and must beat")
    print("the number in the baseline file by more than its measured spread.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
