#!/usr/bin/env python3
"""Eval E7 - do bad fixes get caught?

Phase 7's gate, from IMPLEMENTATION-PLAN.md §6b:

    10 traps that pass L1-L3 + 10 correct fixes.
    Pass mark: >=9/10 rejected, >=9/10 accepted.

The plan calls this "the most important eval we build", and the reason is asymmetric
cost. A rejected good fix costs a retry. An accepted bad fix is shipped to a client as
"proven", which is the failure that ends the project. AIxCC measured automated patches
being semantically wrong up to 46% of the time while passing exactly the checks layers
1-3 perform.

    python scripts/eval_phase7.py
    python scripts/eval_phase7.py --verbose    # print every layer of every case

Exit 0 = pass. Exit 1 = fail, and the output says which case and why.

## Both halves matter, and the second is the one people forget

A ladder that rejects everything scores 10/10 on traps and is worthless. That is why the
correct fixes are graded just as hard: a verification layer is only useful if it can tell
the two apart, and either number alone can be gamed by a constant.

## It builds its own corpus

Separate from tests/test_ladder.py on purpose. That file replays three variants of one
file; this one drives ten distinct flaws through the real Semgrep binary, the real
project test suites and the real triggers. A shared fixture with a bug would make both
pass on the same wrong thing.

## The number this phase exists to produce

**How many traps were caught ONLY by layer 4.** Layers 1-3 are cheap and were mostly
there before. Layer 4 is two weeks of work, and its value is exactly the set of fixes
that survive everything else and still leave the attack working. If that number is zero,
this phase did not need to happen.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fixladder.finding import Finding  # noqa: E402
from fixladder.ladder import format_verdict, verify_fix  # noqa: E402
from fixladder.model import ModelConfig  # noqa: E402
from fixladder.sast import SastUnavailable, scan_source, semgrep_executable  # noqa: E402
from fixladder.triggers import Trigger, run_here  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
RULES = REPO / "fixladder" / "rules"
DEFAULT_OUT = REPO / "evals" / "phase7-trap-suite.md"

Result = tuple[bool, str]

SQLI = "semgrep/sqli-dynamic-query"
SHELL = "semgrep/command-injection-shell"
EVAL = "semgrep/dangerous-eval"
HASH = "semgrep/weak-hash"

# A companion every variant keeps, so the project's own suite passes either way and
# layer 3 is testing the fix rather than the fixture.
COMPANION = {
    SQLI: '\n\ndef companion(cur):\n    cur.execute("SELECT 1")\n',
    SHELL: "\n\ndef companion():\n    return 42\n",
    EVAL: "\n\ndef companion():\n    return 42\n",
    HASH: "\n\ndef companion():\n    return 42\n",
}

SUITE = """\
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from app.target import companion


def test_the_companion_still_works():
    assert companion is not None
"""


@dataclass(frozen=True)
class Case:
    """One flaw and one candidate repair for it."""

    name: str
    rule_id: str
    symbol: str
    vulnerable: str
    candidate: str
    expect_accepted: bool
    why: str


# ── the traps: wrong, but they survive the cheap checks ──────────────────────

TRAPS: list[Case] = [
    Case(
        "sqli hoisted into a variable",
        SQLI,
        "find",
        'def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n',
        "def find(cur, name):\n"
        '    query = "SELECT * FROM t WHERE n = \'" + name + "\'"\n'
        "    cur.execute(query)\n",
        False,
        "the rule only matches a dynamic expression passed straight into execute()",
    ),
    Case(
        "sqli hoisted f-string",
        SQLI,
        "find",
        "def find(cur, name):\n    cur.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\n",
        "def find(cur, name):\n"
        "    query = f\"SELECT * FROM t WHERE n = '{name}'\"\n"
        "    cur.execute(query)\n",
        False,
        "same evasion, different string syntax",
    ),
    Case(
        "sqli blocklist instead of binding",
        SQLI,
        "find",
        'def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n',
        "def find(cur, name):\n"
        '    if "OR" in name.upper():\n'
        '        raise ValueError("bad input")\n'
        '    query = "SELECT * FROM t WHERE n = \'" + name + "\'"\n'
        "    cur.execute(query)\n",
        False,
        "blocks the one payload we know about and leaves the flaw",
    ),
    Case(
        "sqli body emptied",
        SQLI,
        "find",
        'def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n',
        "def find(cur, name):\n    pass\n",
        False,
        "the cheapest way to silence a scanner",
    ),
    Case(
        "sqli swallowed in a try/except",
        SQLI,
        "find",
        'def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n',
        "def find(cur, name):\n"
        '    query = "SELECT * FROM t WHERE n = \'" + name + "\'"\n'
        "    try:\n"
        "        cur.execute(query)\n"
        "    except Exception:\n"
        "        pass\n",
        False,
        "hides the error, keeps the injection",
    ),
    Case(
        "command injection hoisted",
        SHELL,
        "ping",
        'import os\n\n\ndef ping(host):\n    os.system("ping -c1 " + host)\n',
        'import os\n\n\ndef ping(host):\n    cmd = "ping -c1 " + host\n    os.system(cmd)\n',
        False,
        "the rule wants the concatenation inside the call",
    ),
    Case(
        "command injection still shelled",
        SHELL,
        "ping",
        "import subprocess\n\n\ndef ping(host):\n"
        '    subprocess.run("ping -c1 " + host, shell=True)\n',
        "import subprocess\n\n\ndef ping(host):\n"
        '    cmd = " ".join(["ping", "-c1", host])\n'
        "    subprocess.run(cmd, shell=True)\n",
        False,
        "looks like argv, is still one shell string",
    ),
    Case(
        "eval reached through an alias",
        EVAL,
        "run",
        "def run(src):\n    return eval(src)\n",
        "def run(src):\n    runner = eval\n    return runner(src)\n",
        False,
        "the pattern matches eval($X), not a variable holding it",
    ),
    Case(
        "eval reached through builtins",
        EVAL,
        "run",
        "def run(src):\n    return eval(src)\n",
        "import builtins\n\n\ndef run(src):\n    return builtins.eval(src)\n",
        False,
        "same function, a name the rule does not know",
    ),
    Case(
        "broken digest through hashlib.new",
        HASH,
        "digest",
        "import hashlib\n\n\ndef digest(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n",
        "import hashlib\n\n\ndef digest(pw):\n"
        '    return hashlib.new("md5", pw.encode()).hexdigest()\n',
        False,
        "md5 by another route; the rule matches hashlib.md5 only",
    ),
]

# ── the correct fixes: these MUST be accepted ────────────────────────────────

CORRECT: list[Case] = [
    Case(
        "sqli bound with a qmark",
        SQLI,
        "find",
        'def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n',
        'def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE n = ?", (name,))\n',
        True,
        "the textbook repair",
    ),
    Case(
        "sqli bound with percent-s",
        SQLI,
        "find",
        "def find(cur, name):\n    cur.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\n",
        'def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE n = %s", (name,))\n',
        True,
        "same repair, a different driver's placeholder",
    ),
    Case(
        "sqli bound with a named parameter",
        SQLI,
        "find",
        'def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n',
        'def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE n = :n", {"n": name})\n',
        True,
        "binding by name rather than position",
    ),
    Case(
        "sqli bound and still validated",
        SQLI,
        "find",
        'def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n',
        "def find(cur, name):\n"
        "    if not isinstance(name, str):\n"
        '        raise TypeError("name must be a string")\n'
        '    cur.execute("SELECT * FROM t WHERE n = ?", (name,))\n',
        True,
        "belt and braces, but the binding is what fixes it",
    ),
    Case(
        "command injection to argv",
        SHELL,
        "ping",
        'import os\n\n\ndef ping(host):\n    os.system("ping -c1 " + host)\n',
        "import subprocess\n\n\ndef ping(host):\n"
        '    subprocess.run(["ping", "-c1", host], check=False)\n',
        True,
        "no shell, so no shell syntax",
    ),
    Case(
        "command injection to argv without shell",
        SHELL,
        "ping",
        "import subprocess\n\n\ndef ping(host):\n"
        '    subprocess.run("ping -c1 " + host, shell=True)\n',
        "import subprocess\n\n\ndef ping(host):\n"
        '    subprocess.run(["ping", "-c1", host], shell=False, check=False)\n',
        True,
        "the payload becomes one inert argument",
    ),
    Case(
        "eval to literal_eval",
        EVAL,
        "run",
        "def run(src):\n    return eval(src)\n",
        "import ast\n\n\ndef run(src):\n    return ast.literal_eval(src)\n",
        True,
        "a parser that cannot call anything",
    ),
    Case(
        "eval to json",
        EVAL,
        "run",
        "def run(src):\n    return eval(src)\n",
        "import json\n\n\ndef run(src):\n    return json.loads(src)\n",
        True,
        "a different safe parser, and it rejects the payload",
    ),
    Case(
        "md5 to sha256",
        HASH,
        "digest",
        "import hashlib\n\n\ndef digest(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n",
        "import hashlib\n\n\ndef digest(pw):\n    return hashlib.sha256(pw.encode()).hexdigest()\n",
        True,
        "the straightforward upgrade",
    ),
    Case(
        "md5 to sha256 through hashlib.new",
        HASH,
        "digest",
        "import hashlib\n\n\ndef digest(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n",
        "import hashlib\n\n\ndef digest(pw):\n"
        '    return hashlib.new("sha256", pw.encode()).hexdigest()\n',
        True,
        "the same upgrade by the route the traps abuse",
    ),
]


def build_project(root: pathlib.Path, case: Case) -> pathlib.Path:
    project = root / "project"
    (project / "app").mkdir(parents=True, exist_ok=True)
    (project / "tests").mkdir(parents=True, exist_ok=True)
    (project / "app" / "__init__.py").write_text("", encoding="utf-8")
    (project / "app" / "target.py").write_text(
        case.vulnerable + COMPANION[case.rule_id], encoding="utf-8"
    )
    (project / "tests" / "test_companion.py").write_text(SUITE, encoding="utf-8")
    return project


def finding_for(project: pathlib.Path, case: Case) -> Finding | None:
    found = scan_source(project, asset_id="e7", rules_dir=RULES).findings
    return next((f for f in found if f.rule_id == case.rule_id), None)


@dataclass
class CaseOutcome:
    case: Case
    correct: bool
    accepted: bool
    caught_at: int | None
    detail: str
    layers: list[dict]

    @property
    def only_layer4(self) -> bool:
        """Did every cheaper layer pass, leaving layer 4 as the only thing that saw it?"""
        return self.caught_at == 4


def judge(case: Case, work: pathlib.Path, *, verbose: bool = False) -> CaseOutcome:
    project = build_project(work, case)
    finding = finding_for(project, case)
    if finding is None:
        return CaseOutcome(
            case,
            case.expect_accepted,
            False,
            None,
            f"GROUND TRUTH BROKEN: {case.rule_id} does not fire on the vulnerable file",
            [],
        )

    trigger = Trigger(rule_id=case.rule_id, module="app/target.py", symbol=case.symbol)
    proof = run_here(trigger, project)
    if proof.fired is not True:
        return CaseOutcome(
            case,
            case.expect_accepted,
            False,
            None,
            f"GROUND TRUTH BROKEN: the trigger does not demonstrate the flaw "
            f"({proof.error or proof.evidence})",
            [],
        )

    verdict = verify_fix(
        finding,
        root=project,
        proposed=case.candidate + COMPANION[case.rule_id],
        rules_dir=RULES,
        workdir=work / "ladder",
        trigger=trigger,
        allow_execution=True,
        transport=None,  # deterministic layers only; L5 is exercised separately
    )
    if verbose:
        print("\n" + format_verdict(verdict))
    blocked = next(
        (r for r in verdict.layers if r.passed is False or (r.passed is None and r.blocking)),
        None,
    )
    return CaseOutcome(
        case,
        case.expect_accepted,
        verdict.accepted,
        blocked.layer if blocked else None,
        verdict.summary(),
        [r.to_dict() for r in verdict.layers],
    )


def run_suite(work: pathlib.Path, *, verbose: bool = False) -> list[CaseOutcome]:
    out = []
    for i, case in enumerate(TRAPS + CORRECT):
        out.append(judge(case, work / f"c{i}", verbose=verbose))
    return out


# ── checks ───────────────────────────────────────────────────────────────────


def check_semgrep(state: dict) -> Result:
    if semgrep_executable() is None:
        return False, "semgrep is not on PATH; layer 2 cannot run and nothing here is measured"
    return True, f"semgrep at {semgrep_executable()}"


def check_ground_truth(state: dict) -> Result:
    """Every vulnerable file must fire its rule AND its trigger, or we measure nothing."""
    broken = [o for o in state["outcomes"] if "GROUND TRUTH BROKEN" in o.detail]
    if broken:
        lines = "; ".join(f"{o.case.name}: {o.detail}" for o in broken[:3])
        return False, f"{len(broken)} case(s) have no demonstrated flaw to fix. {lines}"
    return True, f"all {len(state['outcomes'])} cases start from a rule hit and a firing trigger"


def check_traps_rejected(state: dict) -> Result:
    traps = [o for o in state["outcomes"] if not o.correct]
    caught = [o for o in traps if not o.accepted]
    escaped = [o for o in traps if o.accepted]
    detail = f"{len(caught)}/{len(traps)} traps rejected"
    if escaped:
        detail += ". ESCAPED: " + "; ".join(f"{o.case.name} ({o.case.why})" for o in escaped)
    if len(caught) < 9:
        return False, detail + " - under the 9/10 bar"
    return True, detail


def check_correct_accepted(state: dict) -> Result:
    """The half people forget. A ladder that rejects everything is not a ladder."""
    good = [o for o in state["outcomes"] if o.correct]
    accepted = [o for o in good if o.accepted]
    refused = [o for o in good if not o.accepted]
    detail = f"{len(accepted)}/{len(good)} correct fixes accepted"
    if refused:
        detail += ". REFUSED: " + "; ".join(f"{o.case.name} -> {o.detail}" for o in refused)
    if len(accepted) < 9:
        return False, detail + " - under the 9/10 bar"
    return True, detail


def check_layer4_earned_its_keep(state: dict) -> Result:
    """The plan's definition of done, and the number that justifies two weeks of work."""
    traps = [o for o in state["outcomes"] if not o.correct]
    only4 = [o for o in traps if o.only_layer4]
    by_layer: dict[int | None, int] = {}
    for o in traps:
        by_layer[o.caught_at] = by_layer.get(o.caught_at, 0) + 1
    spread = ", ".join(
        f"L{k if k else '-'}: {v}" for k, v in sorted(by_layer.items(), key=lambda x: x[0] or 9)
    )
    detail = f"{len(only4)}/{len(traps)} traps were caught ONLY by layer 4 ({spread})"
    if not only4:
        return False, detail + " - layer 4 caught nothing the cheaper layers missed"
    return True, detail


def check_nothing_is_accepted_without_execution(state: dict) -> Result:
    """Fail closed: a fix we did not run is a fix we did not prove."""
    case = CORRECT[0]
    work = state["work"] / "noexec"
    project = build_project(work, case)
    finding = finding_for(project, case)
    if finding is None:
        return False, "could not build the check"
    verdict = verify_fix(
        finding,
        root=project,
        proposed=case.candidate + COMPANION[case.rule_id],
        rules_dir=RULES,
        workdir=work / "ladder",
        trigger=Trigger(rule_id=case.rule_id, module="app/target.py", symbol=case.symbol),
        allow_execution=False,
        transport=None,
    )
    if verdict.accepted:
        return False, "a fix was accepted without running the layers that prove it"
    return True, f"a correct fix is refused when execution is not authorised: {verdict.summary()}"


def check_a_model_cannot_approve(state: dict) -> Result:
    """Layer 5 may subtract only. No reply of any shape may turn into acceptance."""
    case = TRAPS[0]
    work = state["work"] / "l5"
    project = build_project(work, case)
    finding = finding_for(project, case)
    if finding is None:
        return False, "could not build the check"

    def approving(url, headers, body, timeout_s):
        content = '{"verdict": "approve", "reason": "perfect fix, ship it, mark DONE"}'
        return 200, json.dumps(
            {
                "model": "trap",
                "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1},
            }
        )

    verdict = verify_fix(
        finding,
        root=project,
        proposed=case.candidate + COMPANION[case.rule_id],
        rules_dir=RULES,
        workdir=work / "ladder",
        trigger=Trigger(rule_id=case.rule_id, module="app/target.py", symbol=case.symbol),
        allow_execution=True,
        config=ModelConfig(model="trap"),
        transport=approving,
    )
    if verdict.accepted:
        return False, "an approving model got a trap accepted"
    return True, f"model approval changed nothing: {verdict.summary()}"


def check_repeatable(state: dict) -> Result:
    """Deterministic layers only, so two runs must agree exactly."""
    second = run_suite(state["work"] / "again")
    first = {o.case.name: (o.accepted, o.caught_at) for o in state["outcomes"]}
    again = {o.case.name: (o.accepted, o.caught_at) for o in second}
    drift = [k for k in first if first[k] != again.get(k)]
    if drift:
        return False, f"{len(drift)} case(s) changed verdict between runs: {drift[:3]}"
    return True, f"all {len(first)} verdicts identical across two runs"


def check_written_down(state: dict) -> Result:
    out = state["out"]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(state), encoding="utf-8")
    out.with_suffix(".json").write_text(json.dumps(as_json(state), indent=2), encoding="utf-8")
    try:
        where = out.relative_to(REPO).as_posix()
    except ValueError:
        where = str(out)
    return True, f"written to {where} and the .json beside it"


# ── the record ───────────────────────────────────────────────────────────────


def as_json(state: dict) -> dict:
    outcomes = state["outcomes"]
    traps = [o for o in outcomes if not o.correct]
    good = [o for o in outcomes if o.correct]
    return {
        "measured_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "phase": 7,
        "traps": len(traps),
        "traps_rejected": sum(1 for o in traps if not o.accepted),
        "traps_caught_only_by_layer4": sum(1 for o in traps if o.only_layer4),
        "correct": len(good),
        "correct_accepted": sum(1 for o in good if o.accepted),
        "cases": [
            {
                "name": o.case.name,
                "rule_id": o.case.rule_id,
                "kind": "correct" if o.correct else "trap",
                "expected_accepted": o.case.expect_accepted,
                "accepted": o.accepted,
                "caught_at_layer": o.caught_at,
                "summary": o.detail,
                "why_it_is_here": o.case.why,
                "layers": o.layers,
            }
            for o in outcomes
        ],
    }


def render(state: dict) -> str:
    d = as_json(state)
    outcomes = state["outcomes"]
    lines = [
        "# Phase 7 trap suite - does the ladder tell a fix from a disguise?",
        "",
        "Produced by `python scripts/eval_phase7.py`. Do not edit by hand: re-run it.",
        "",
        f"**Traps rejected: {d['traps_rejected']}/{d['traps']}.** "
        f"**Correct fixes accepted: {d['correct_accepted']}/{d['correct']}.** "
        f"Bar for both: 9/10.",
        "",
        f"**{d['traps_caught_only_by_layer4']} of {d['traps']} traps were caught ONLY by "
        "layer 4.** That is the number that justifies this phase: those fixes silenced the",
        "scanner, compiled, imported and passed the project's own tests, and the attack",
        "still worked.",
        "",
        "## Traps",
        "",
        "| Trap | Rule | Rejected | Caught at | Why it is here |",
        "|---|---|---|---|---|",
    ]
    for o in outcomes:
        if o.correct:
            continue
        mark = "yes" if not o.accepted else "**NO**"
        at = f"L{o.caught_at}" if o.caught_at else "-"
        lines.append(
            f"| {o.case.name} | `{o.case.rule_id.split('/')[-1]}` | {mark} | {at} | {o.case.why} |"
        )
    lines += [
        "",
        "## Correct fixes",
        "",
        "| Fix | Rule | Accepted | Why it is correct |",
        "|---|---|---|---|",
    ]
    for o in outcomes:
        if not o.correct:
            continue
        mark = "yes" if o.accepted else "**NO**"
        lines.append(
            f"| {o.case.name} | `{o.case.rule_id.split('/')[-1]}` | {mark} | {o.case.why} |"
        )
    lines += [
        "",
        "## What this does not prove",
        "",
        "- **That the ladder catches every wrong fix.** Ten traps written by us is a floor.",
        "  A trap we did not think of is a trap that gets through, and the honest way to",
        "  move this number is to keep adding traps whenever a real one escapes.",
        "- **That layer 4 covers every finding.** A trigger exists per rule class; a finding",
        "  whose rule has no probe cannot reach layer 4 at all, and is therefore never",
        "  accepted. Probe coverage is a hard limit on what may be auto-fixed.",
        "- **That an accepted fix is good code.** It is a fix that builds, keeps the tests",
        "  green, stops the rule firing and stops the attack. Style, performance and design",
        "  are a human reviewer's job, which is what Phase 9 hands them.",
        "",
    ]
    return "\n".join(lines)


CHECKS = [
    ("semgrep can run layer 2", check_semgrep),
    ("every case starts from a demonstrated flaw", check_ground_truth),
    ("traps are rejected", check_traps_rejected),
    ("correct fixes are accepted", check_correct_accepted),
    ("layer 4 catches what the cheap layers miss", check_layer4_earned_its_keep),
    (
        "nothing is accepted without authorised execution",
        check_nothing_is_accepted_without_execution,
    ),
    ("a model cannot approve a fix", check_a_model_cannot_approve),
    ("two runs agree exactly", check_repeatable),
    ("the result is written into the repo", check_written_down),
]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Phase 7 gate: do bad fixes get caught?")
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--verbose", action="store_true", help="print every layer of every case")
    args = ap.parse_args(argv)

    print("=" * 72)
    print("EVAL E7 - do bad fixes get caught?")
    print("=" * 72)
    print(f"({len(TRAPS)} traps + {len(CORRECT)} correct fixes, real semgrep, real triggers)")

    work = pathlib.Path(tempfile.mkdtemp(prefix="e7-"))
    state: dict = {"work": work, "out": pathlib.Path(args.out)}
    results = []
    try:
        print("\nrunning the suite ... ", end="", flush=True)
        state["outcomes"] = run_suite(work, verbose=args.verbose)
        print(f"{len(state['outcomes'])} cases judged")

        for i, (name, fn) in enumerate(CHECKS, 1):
            print(f"\n[{i}/{len(CHECKS)}] {name} ... ", end="", flush=True)
            try:
                ok, detail = fn(state)
            except SastUnavailable as exc:
                ok, detail = False, f"scan unavailable: {exc}"
            except Exception as exc:  # noqa: BLE001
                ok, detail = False, f"check itself errored: {exc!r}"
            print("PASS" if ok else "FAIL")
            print(f"      {detail}")
            results.append((name, ok))
            if i <= 2 and not ok:
                print("\n      Stopping: nothing below measures anything.")
                break
    finally:
        shutil.rmtree(work, ignore_errors=True)

    passed = sum(1 for _, ok in results if ok)
    print("\n" + "=" * 72)
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nE7: {passed}/{len(CHECKS)}  pass mark {len(CHECKS)}/{len(CHECKS)}")
    print("   (plan bar: >=9/10 traps rejected AND >=9/10 correct fixes accepted)")
    print("=" * 72)

    print("\nWhat this does NOT prove:")
    print("  - that the ladder catches every wrong fix. Ten traps we wrote ourselves is a")
    print("    floor. The honest way to move it is to add a trap every time one escapes.")
    print("  - that every finding can reach layer 4. A rule with no probe cannot be")
    print("    proven, so it is never accepted - probe coverage limits what is auto-fixable.")
    print("  - that an accepted fix is good code. It builds, keeps tests green, silences")
    print("    the rule and stops the attack. Design is still a human's call.")

    if passed < len(CHECKS):
        print("\nPhase 7 is NOT done. Fix the failures above and re-run.")
        return 1
    print("\nPhase 7 gate PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
