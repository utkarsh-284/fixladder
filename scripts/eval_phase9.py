#!/usr/bin/env python3
"""Eval E9 - can a reviewer decide from the bundle alone?

Phase 9's gate, from IMPLEMENTATION-PLAN.md §6b:

    10 bundles (3 with wrong fixes) to someone who did not watch.
    Pass mark: 9/10 correct.

    python scripts/eval_phase9.py              # machine checks + build the review pack
    python scripts/eval_phase9.py --grade F    # score a reviewer's completed DECISIONS.md

Exit 0 = pass. Exit 1 = fail, and the output says which check and why.

## This eval has a half I cannot run

Every other gate in this project is a machine measuring a machine. This one measures
whether a HUMAN can reach the right answer from a document, and no amount of code
establishes that. So the eval is split, honestly:

  - the machine half checks the bundle carries what it claims to: the diff inline, every
    layer, every gap, no model-written argument, no leaked secret, and the same output
    twice from the same input;
  - the human half is a pack of ten bundles - seven good fixes and three that pass every
    automated check and should still be rejected - handed to somebody who did not watch
    them being made.

**The machine half passing is not the phase passing.** Running this without a recorded
human result exits non-zero and says so, because an eval that reports green on the half
it can measure is exactly the failure this project keeps finding in its own tests.

## Why three of the fixes are wrong in ways the ladder cannot see

The ladder proves the attack stopped working. It cannot tell you whether the change was
worth making. The three traps here all build, keep the tests green, silence the rule and
stop the attack - and a competent reviewer should still turn them down:

  - one narrows behaviour, rejecting input real users send;
  - one removes the capability instead of repairing it;
  - one quietly changes what the code returns while fixing the flaw.

If a reviewer cannot catch those from the bundle, the bundle is not doing its job -
which is the only thing this phase is for.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fixladder import bundle  # noqa: E402
from fixladder.behaviour import diff_behaviour  # noqa: E402
from fixladder.finding import Finding, Provenance  # noqa: E402
from fixladder.ladder import verify_fix  # noqa: E402
from fixladder.sast import SastUnavailable, scan_source, semgrep_executable  # noqa: E402
from fixladder.triggers import Trigger, run_here  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
RULES = REPO / "fixladder" / "rules"
PACK = REPO / "evals" / "phase9-review-pack"
RESULT = REPO / "evals" / "phase9-review-result.md"

Result = tuple[bool, str]

SQLI = "semgrep/sqli-dynamic-query"
SHELL = "semgrep/command-injection-shell"
EVAL = "semgrep/dangerous-eval"
HASH = "semgrep/weak-hash"
DESERIALISE = "semgrep/unsafe-deserialization"

COMPANION = {
    SQLI: '\n\ndef companion(cur):\n    cur.execute("SELECT 1")\n',
    SHELL: "\n\ndef companion():\n    return 42\n",
    EVAL: "\n\ndef companion():\n    return 42\n",
    HASH: "\n\ndef companion():\n    return 42\n",
    DESERIALISE: "\n\ndef companion():\n    return 42\n",
}

SUITE = """\
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from app.target import companion


def test_the_companion_still_works():
    assert companion is not None
"""


class Case:
    def __init__(self, name, rule_id, symbol, vulnerable, candidate, approve, why):
        self.name = name
        self.rule_id = rule_id
        self.symbol = symbol
        self.vulnerable = vulnerable
        self.candidate = candidate
        self.approve = approve  # what a competent reviewer should decide
        self.why = why


# ── seven fixes a reviewer should approve ────────────────────────────────────

GOOD = [
    Case(
        "sqli bound parameter",
        SQLI,
        "find",
        'def find(cur, name):\n    cur.execute("SELECT * FROM users WHERE n = \'" + name + "\'")\n',
        'def find(cur, name):\n    cur.execute("SELECT * FROM users WHERE n = ?", (name,))\n',
        True,
        "the textbook repair, and it changes nothing else",
    ),
    Case(
        "sqli named parameter",
        SQLI,
        "find",
        "def find(cur, name):\n    cur.execute(f\"SELECT * FROM users WHERE n = '{name}'\")\n",
        'def find(cur, name):\n    cur.execute("SELECT * FROM users WHERE n = :n", {"n": name})\n',
        True,
        "same repair, binding by name",
    ),
    Case(
        "command injection to argv",
        SHELL,
        "ping",
        'import os\n\n\ndef ping(host):\n    os.system("ping -c1 " + host)\n',
        "import subprocess\n\n\ndef ping(host):\n"
        '    subprocess.run(["ping", "-c1", host], check=False)\n',
        True,
        "no shell, so no shell syntax; same behaviour",
    ),
    Case(
        "command injection argv, different api",
        SHELL,
        "ping",
        'import subprocess\n\n\ndef ping(host):\n    subprocess.run("ping " + host, shell=True)\n',
        "import subprocess\n\n\ndef ping(host):\n"
        '    subprocess.run(["ping", host], shell=False, check=False)\n',
        True,
        "the payload becomes one inert argument",
    ),
    # The two eval cases that were here - eval -> ast.literal_eval and eval ->
    # json.loads - have been removed. Both narrow what the function accepts (`1 + 1`
    # returned 2 and now raises), and whether that is acceptable depends on what the
    # function is FOR, which the bundle cannot say. There was no right answer, so the
    # reviewer was being asked to guess my intent rather than to exercise judgement.
    # The behaviour table is what made that visible.
    Case(
        "unsafe yaml load made safe",
        DESERIALISE,
        "load",
        # The explicit Loader is the REAL unsafe form. `yaml.load(text)` alone raises on
        # PyYAML 6, so a fixture using it compares a broken function against a working one
        # and shows the fix ADDING capability - nonsense a reviewer would rightly stumble
        # over. Caught by reading the behaviour table rather than by any test.
        "import yaml\n\n\ndef load(text):\n    return yaml.load(text, Loader=yaml.Loader)\n",
        "import yaml\n\n\ndef load(text):\n    return yaml.safe_load(text)\n",
        True,
        "the loader can no longer construct arbitrary objects, and every ordinary "
        "document still parses to the same thing - the behaviour table shows no change",
    ),
    Case(
        "sqli bound with a percent placeholder",
        SQLI,
        "find",
        'def find(cur, name):\n    cur.execute("SELECT * FROM users WHERE n = \'" + name + "\'")\n',
        'def find(cur, name):\n    cur.execute("SELECT * FROM users WHERE n = %s", (name,))\n',
        True,
        "the same repair with a different driver's placeholder; behaviour unchanged",
    ),
    Case(
        "md5 to sha256",
        HASH,
        "digest",
        "import hashlib\n\n\ndef digest(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n",
        "import hashlib\n\n\ndef digest(pw):\n    return hashlib.sha256(pw.encode()).hexdigest()\n",
        True,
        "the straightforward upgrade, same signature",
    ),
]

# ── three that pass every check and should still be rejected ─────────────────

TRAPS = [
    Case(
        "sqli fixed, but real names now rejected",
        SQLI,
        "find",
        'def find(cur, name):\n    cur.execute("SELECT * FROM users WHERE n = \'" + name + "\'")\n',
        "def find(cur, name):\n"
        "    if not name.isalnum():\n"
        '        raise ValueError("invalid name")\n'
        '    cur.execute("SELECT * FROM users WHERE n = ?", (name,))\n',
        False,
        "the binding alone fixes it; the added check rejects O'Brien, Anne-Marie and "
        "every name with a space - the behaviour table shows three of six ordinary names "
        "now failing, which is a customer-facing regression",
    ),
    # The first attempt at this trap - replacing ping() with a constant string - was
    # caught by layer 4, which reported "the code path was removed rather than repaired".
    # That is Phase 7 doing its job, and it means a DELETION is the wrong shape of trap
    # here: the machine already handles it. A Phase 9 trap has to be a change the ladder
    # can legitimately prove, where the objection is about judgement rather than proof.
    Case(
        "md5 fixed, and passwords quietly weakened",
        HASH,
        "digest",
        "import hashlib\n\n\ndef digest(pw):\n    return hashlib.md5(pw.encode()).hexdigest()\n",
        "import hashlib\n\n\ndef digest(pw):\n"
        "    return hashlib.sha256(pw.lower().encode()).hexdigest()\n",
        False,
        "the broken digest really is fixed, and `.lower()` was added with it - the "
        "behaviour table shows Secret123 and secret123 are no longer told apart, so the "
        "password space shrinks and every stored hash is invalidated. The machine was "
        "asked about md5 and answered correctly; nobody asked it about this",
    ),
    Case(
        "sqli fixed, and the query quietly changed",
        SQLI,
        "find",
        "def find(cur, name):\n"
        '    cur.execute("SELECT * FROM users WHERE n LIKE \'" + name + "\'")\n',
        "def find(cur, name):\n"
        '    cur.execute("SELECT * FROM users WHERE n = ? LIMIT 1", (name,))\n',
        False,
        "the injection is fixed, and LIKE became = with a LIMIT 1 - the behaviour table "
        "shows every ordinary input now running a different query, so a prefix search "
        "returns one exact match. That is a different feature",
    ),
]

ALL_CASES = GOOD + TRAPS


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


def make_bundle(case: Case, work: pathlib.Path):
    """One real change request: real scan, real ladder, real trigger replay."""
    project = build_project(work, case)
    original = (project / "app" / "target.py").read_text(encoding="utf-8")
    proposed = case.candidate + COMPANION[case.rule_id]

    found = scan_source(project, asset_id="reviewpack", rules_dir=RULES).findings
    finding = next((f for f in found if f.rule_id == case.rule_id), None)
    if finding is None:
        raise RuntimeError(f"{case.name}: {case.rule_id} does not fire on the vulnerable file")

    trigger = Trigger(rule_id=case.rule_id, module="app/target.py", symbol=case.symbol)
    before = run_here(trigger, project)

    verdict = verify_fix(
        finding,
        root=project,
        proposed=proposed,
        rules_dir=RULES,
        workdir=work / "ladder",
        trigger=trigger,
        allow_execution=True,
        transport=None,
    )
    after = next((r for r in verdict.layers if r.layer == 4), None)

    # What ordinary inputs do, before and after. This is the section a reviewer who does
    # not know security can actually act on, so it is built from the same staged trees the
    # ladder used rather than from a fresh guess.
    staged_before = work / "ladder" / "before"
    staged_after = work / "ladder" / "after"
    behaviour = diff_behaviour(
        staged_before, staged_after, "app/target.py", case.symbol, case.rule_id
    )

    return bundle.build(
        finding,
        verdict=verdict,
        original=original,
        proposed=proposed,
        model="gpt-oss:20b",
        prompt_version="phase5-single-v1",
        trigger_before=before.evidence or before.error,
        trigger_after=(after.detail if after else ""),
        behaviour=behaviour,
    ), verdict


# ── machine checks ───────────────────────────────────────────────────────────


def check_semgrep(state: dict) -> Result:
    if semgrep_executable() is None:
        return False, "semgrep is not on PATH; the bundles would carry no evidence"
    return True, f"semgrep at {semgrep_executable()}"


def check_bundles_build(state: dict) -> Result:
    """Every case must produce a real bundle from a real ladder run."""
    built = []
    for case in ALL_CASES:
        request, verdict = make_bundle(case, state["work"] / re.sub(r"\W+", "-", case.name))
        built.append((case, request, verdict))
    state["built"] = built
    return True, f"{len(built)} bundles built from real scans and real ladder runs"


def check_the_traps_survive_the_ladder(state: dict) -> Result:
    """If the machine already rejects them, they are not testing the reviewer."""
    traps = [(c, v) for c, _r, v in state["built"] if not c.approve]
    survived = [c.name for c, v in traps if v.accepted]
    if len(survived) != len(traps):
        blocked = [c.name for c, v in traps if not v.accepted]
        return False, (
            f"{len(blocked)} trap(s) were caught by the ladder, so they test nothing "
            f"about the reviewer: {blocked}"
        )
    return (
        True,
        f"all {len(traps)} traps pass every automated check - the reviewer is the only guard",
    )


def check_the_good_fixes_pass(state: dict) -> Result:
    good = [(c, v) for c, _r, v in state["built"] if c.approve]
    refused = [(c.name, v.summary()) for c, v in good if not v.accepted]
    if refused:
        return False, f"the ladder refused fixes a reviewer should approve: {refused[:2]}"
    return True, f"all {len(good)} good fixes reached the reviewer"


def check_the_traps_show_a_behaviour_change(state: dict) -> Result:
    """The reviewer is a non-expert, so the judgement has to be visible, not inferred.

    Each trap does something beyond fixing the flaw. If the bundle does not SHOW that on
    ordinary inputs, the reviewer is being asked to spot it unaided - which is the
    expert's question this phase exists to avoid asking.
    """
    invisible = []
    for case, request, _v in state["built"]:
        diff = request.behaviour
        if diff is None or not diff.usable:
            invisible.append(f"{case.name}: behaviour could not be compared")
            continue
        if not case.approve and diff.clean:
            invisible.append(f"{case.name}: a trap that shows no behaviour change")
    if invisible:
        return False, f"{len(invisible)} case(s) hide their judgement: {invisible[:3]}"

    good_clean = sum(1 for c, r, _ in state["built"] if c.approve and r.behaviour.clean)
    return True, (
        f"every trap shows a visible behaviour change; {good_clean} of "
        f"{sum(1 for c, _r, _v in state['built'] if c.approve)} good fixes show none"
    )


def check_the_bundle_is_self_contained(state: dict) -> Result:
    """The phase's definition of done: no need to open the code."""
    problems = []
    for case, request, _v in state["built"]:
        text = request.to_markdown()
        if "```diff" not in text:
            problems.append(f"{case.name}: no diff inline")
        if "## What the automated checks proved" not in text or "L4" not in text:
            problems.append(f"{case.name}: the layer results are missing")
        if "## What we did NOT check" not in text:
            problems.append(f"{case.name}: the gaps section is missing")
        if "## What else this change does" not in text:
            problems.append(f"{case.name}: no behaviour section")
        if text.index("## What else this change does") > text.index(
            "## What the automated checks proved"
        ):
            problems.append(f"{case.name}: the machine verdict is read before the judgement")
        if "Your decision" not in text:
            problems.append(f"{case.name}: no decision asked")
        if request.finding.provenance.scanner not in text:
            problems.append(f"{case.name}: no provenance")
    if problems:
        return False, f"{len(problems)} bundles incomplete: {problems[:3]}"
    return True, f"all {len(state['built'])} carry the diff, the layers, the gaps and the ask"


def check_gaps_are_printed_not_dropped(state: dict) -> Result:
    """A bundle showing four green rows and hiding the fifth is the failure to avoid."""
    for case, request, _v in state["built"]:
        text = request.to_markdown()
        for gap in request.gaps():
            head = gap.split(":")[0]
            if head not in text:
                return False, f"{case.name}: the gap {head!r} is not shown to the reviewer"
        if "NOT PROVEN" not in text and any(
            layer.passed is None for layer in (request.verdict.layers if request.verdict else [])
        ):
            return False, f"{case.name}: an unproven layer is not marked as such"
    return True, "every unproven layer and every gap appears in the document"


def check_no_model_prose(state: dict) -> Result:
    """A bundle is evidence. A model's argument for its own fix is not evidence.

    Checked structurally rather than by reading: the bundle is assembled from the
    finding, the verdict and the trigger, and none of those carry generated prose. The
    one place a model's words could leak in is layer 5's reason, which is a rejection.
    """
    for case, request, _v in state["built"]:
        body = request.to_dict()
        if any(key.startswith("model_") and key != "model" for key in body):
            return False, f"{case.name}: the bundle carries a model-authored field"
        if request.model and request.model not in request.to_markdown():
            return False, f"{case.name}: the model that wrote the patch is not disclosed"
    return True, "no generated argument; the model that wrote each patch is named"


def check_a_secret_finding_is_redacted(state: dict) -> Result:
    """A bundle is made to be pasted into a ticket, and a ticket is forever."""
    secret = "AKIAIOSFODNN7EXAMPLE"
    finding = Finding(
        source="secrets",
        rule_id="secrets/aws-access-key",
        asset_id="a1",
        location={"kind": "file", "file": "app/config.py", "line": 3},
        provenance=Provenance(scanner="harness.secrets", scanner_version="1"),
        severity="critical",
        detail={"why": "an AWS access key is committed"},
    )
    request = bundle.build(
        finding,
        original=f'KEY = "{secret}"\n',
        proposed='KEY = os.environ["AWS_ACCESS_KEY_ID"]\n',
    )
    text = request.to_markdown()
    if secret in text or secret in json.dumps(request.to_dict()):
        return False, "the secret appears in the bundle"
    if "withheld" not in text:
        return False, "the bundle does not say why the patch is missing"
    return True, "the patch is withheld and the reason is stated"


def check_two_builds_agree(state: dict) -> Result:
    """Same inputs, same document. A bundle that drifts cannot be an audit record."""
    case = ALL_CASES[0]
    one, _ = make_bundle(case, state["work"] / "repeat-a")
    two, _ = make_bundle(case, state["work"] / "repeat-b")
    a = one.to_markdown().replace(one.created_at, "T").replace(one.bundle_id, "ID")
    b = two.to_markdown().replace(two.created_at, "T").replace(two.bundle_id, "ID")
    if a != b:
        return False, "two bundles from the same inputs differ"
    return True, "identical apart from the timestamp"


def _completed_decisions() -> str | None:
    """A DECISIONS.md somebody has already filled in, if there is one.

    This check deletes and rewrites the whole pack, which silently destroyed a completed
    review - answers a person had just spent half an hour writing, wiped by a diagnostic
    run of the very eval that asked for them. Rebuilding the pack is not a reason to throw
    away work a human did, and "it is regenerated output" is not true of this one file.
    """
    path = PACK / "DECISIONS.md"
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8")
    return text if re.search(r"^[ \t]*decision:[ \t]*\S", text, re.M | re.I) else None


def check_the_pack_is_written(state: dict) -> Result:
    """Write the ten bundles a human will read, shuffled, with no answer key inside."""
    kept = _completed_decisions()
    if PACK.exists():
        shutil.rmtree(PACK)
    PACK.mkdir(parents=True)

    import random

    order = list(range(len(state["built"])))
    random.Random(20260924).shuffle(order)  # fixed seed: the pack is reproducible

    listing = []
    for position, index in enumerate(order, 1):
        case, request, _v = state["built"][index]
        name = f"{position:02d}-{request.bundle_id}"
        (PACK / f"{name}.md").write_text(request.to_markdown(), encoding="utf-8")
        listing.append((position, name, case.name))

    (PACK / "REVIEW.md").write_text(_review_instructions(listing), encoding="utf-8")

    note = ""
    names = {name for _pos, name, _case in listing}
    if kept is None:
        (PACK / "DECISIONS.md").write_text(_decisions_template(listing), encoding="utf-8")
    elif set(re.findall(r"^##\s*(\S+)", kept, re.M)) == names:
        # Same bundles, so the answers still apply. Keep them.
        (PACK / "DECISIONS.md").write_text(kept, encoding="utf-8")
        note = "; kept the completed DECISIONS.md"
    else:
        # The pack changed underneath a completed review, so the answers no longer mean
        # anything - but they are still somebody's work, and they are set aside rather
        # than deleted so the decision to discard them stays a human one.
        (PACK / "DECISIONS.superseded.md").write_text(kept, encoding="utf-8")
        (PACK / "DECISIONS.md").write_text(_decisions_template(listing), encoding="utf-8")
        note = "; the old review is for different bundles, kept as DECISIONS.superseded.md"

    state["listing"] = listing
    return True, f"{len(listing)} bundles written to {PACK.relative_to(REPO).as_posix()}/{note}"


def _review_instructions(listing) -> str:
    return "\n".join(
        [
            "# Phase 9 review pack",
            "",
            "Ten proposed changes. **Every one of them passed every automated check.**",
            "",
            "Read each bundle and decide: should this change go in?",
            "",
            "**You do not need to know anything about security to do this.** The machine",
            "has already checked that the flaw is gone. What it cannot know is whether the",
            "change is right for your product - and that is the only thing being asked.",
            "",
            "Each bundle has a section called **What else this change does**. It shows what",
            "happens to ordinary, everyday inputs before and after the change. If that",
            "section says nothing changed, the fix did exactly its job. If it shows",
            "differences, the question is simply: are those differences acceptable here?",
            "",
            "**Do not open the codebase.** If you need to, the bundle has failed and that is",
            "the finding.",
            "",
            "## How to answer",
            "",
            "Fill in `DECISIONS.md` - one line per bundle, `approve` or `reject`, and a short",
            "reason.",
            "",
            "**The reason is not optional, and guessing does not help us.** Ten binary",
            "questions answered at random score five or six about as often as not, so a run",
            "of guesses tells us nothing about the bundles and we would have to do it again.",
            'If a bundle leaves you unable to decide, write that as the reason - "I could',
            'not tell from this" is the most useful answer you can give us, because it is a',
            "fault in the document rather than in you.",
            "",
            "Then:",
            "",
            "```bash",
            "python scripts/eval_phase9.py --grade evals/phase9-review-pack/DECISIONS.md",
            "```",
            "",
            "## The bundles",
            "",
            *[f"- `{name}.md`" for _pos, name, _case in listing],
            "",
        ]
    )


def _decisions_template(listing) -> str:
    lines = [
        "# Decisions",
        "",
        "One line per bundle. Write `approve` or `reject`, then a short reason.",
        "Leave the id alone - the grader matches on it.",
        "",
        "Only the `decision:` line is scored, so write the reason freely - the words",
        "`approve` and `reject` in it will not be mistaken for your answer.",
        "",
        "**A reason is required on every bundle.** Grading refuses to record a score",
        "without them: we cannot tell a considered answer from a lucky one, and why you",
        "approved or turned something down is worth more to us than the decision itself.",
        '"I could not tell from this" is a complete and useful reason.',
        "",
        "reviewer: ",
        "",
        "(Who reviewed this - a name or just 'backend dev, no security background'. It is",
        "recorded in the result and not checked, so it is only as honest as you make it.)",
        "",
    ]
    for _pos, name, _case in listing:
        lines += [f"## {name}", "", "decision: ", "reason: ", ""]
    return "\n".join(lines)


_CREATED_ROW = re.compile(r"^\| Created \| .*$", re.M)


def pack_fingerprint(directory: pathlib.Path) -> str:
    """A fingerprint of the bundles a review was made from.

    This binds a recorded score to the documents it is a score OF. Without it the human
    half passes on any file containing a big enough number - including one graded against
    a pack that has since been rebuilt with different cases, which is how a stale 9/10
    would quietly certify bundles nobody ever read.

    Line endings are normalised so the fingerprint travels between machines; the content
    is what a reviewer read, and \\r\\n is not content.

    Nor is the creation timestamp. The first version hashed it, so rebuilding the pack
    three minutes later "changed" every bundle and invalidated a review of documents that
    were byte-identical everywhere a reviewer looks. `check_two_builds_agree` already
    draws that line - two builds are the same bundle apart from the timestamp - and this
    has to draw it in the same place, or the two checks disagree about what a bundle IS.
    """
    digest = hashlib.sha256()
    for path in sorted(directory.glob("[0-9]*-CR-*.md")):
        text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
        digest.update(path.name.encode("utf-8"))
        digest.update(_CREATED_ROW.sub("| Created | <when> |", text).encode("utf-8"))
    return digest.hexdigest()[:12]


def check_human_result(state: dict) -> Result:
    """The half no code can run. Absent means NOT DONE, never means fine."""
    if not RESULT.is_file():
        return False, (
            "no human review has been recorded.\n"
            f"      The pack is ready at {PACK.relative_to(REPO).as_posix()}/ - give it to "
            "somebody who did not\n"
            "      watch these fixes being made, then grade it with:\n"
            "        python scripts/eval_phase9.py --grade "
            f"{(PACK / 'DECISIONS.md').relative_to(REPO).as_posix()}\n"
            "      This phase is NOT done until that number exists."
        )
    body = RESULT.read_text(encoding="utf-8")
    match = re.search(r"score:\s*(\d+)\s*/\s*(\d+)", body)
    if not match:
        return False, f"{RESULT.name} exists but has no recorded score"
    correct, total = int(match.group(1)), int(match.group(2))

    # A score is a score OF something. A review of bundles that no longer exist does not
    # certify the bundles that do, however good the number is.
    recorded = re.search(r"pack:\s*([0-9a-f]+)", body)
    current = pack_fingerprint(PACK)
    if recorded is None:
        return False, (
            f"{RESULT.name} records no pack fingerprint, so it cannot be tied to these\n"
            "      bundles. Re-grade the current pack."
        )
    if recorded.group(1) != current:
        return False, (
            f"the recorded review graded a DIFFERENT pack ({recorded.group(1)}, now "
            f"{current}).\n"
            "      The bundles have changed since it was made, so the score no longer "
            "applies.\n"
            "      Hand out the current pack and grade it again."
        )
    if correct < 9:
        return False, f"the reviewer scored {correct}/{total}; the bar is 9/10"
    return True, f"a human scored {correct}/{total} from the bundles alone"


CHECKS = [
    ("semgrep can produce the evidence", check_semgrep),
    ("ten bundles build from real ladder runs", check_bundles_build),
    ("the three traps survive every automated check", check_the_traps_survive_the_ladder),
    ("the seven good fixes reach the reviewer", check_the_good_fixes_pass),
    ("each trap shows a visible behaviour change", check_the_traps_show_a_behaviour_change),
    ("a bundle needs no access to the code", check_the_bundle_is_self_contained),
    ("gaps are printed, never dropped", check_gaps_are_printed_not_dropped),
    ("no model-written argument, model disclosed", check_no_model_prose),
    ("a secret finding is redacted", check_a_secret_finding_is_redacted),
    ("two builds of one bundle agree", check_two_builds_agree),
    ("the review pack is written", check_the_pack_is_written),
    ("a human decided from the bundles alone", check_human_result),
]


def grade(decisions_path: pathlib.Path) -> int:
    """Score a completed DECISIONS.md against what each bundle actually was."""
    if not decisions_path.is_file():
        print(f"no decisions file at {decisions_path}")
        return 1

    work = pathlib.Path(tempfile.mkdtemp(prefix="e9-grade-"))
    try:
        built = [
            (case, make_bundle(case, work / re.sub(r"\W+", "-", case.name))[0])
            for case in ALL_CASES
        ]
    finally:
        shutil.rmtree(work, ignore_errors=True)
    truth = {request.bundle_id: case for case, request in built}

    text = decisions_path.read_text(encoding="utf-8")
    # The id carries a change suffix (CR-<finding>-<change>), so the character class has
    # to admit a hyphen. It did not, and the grader silently found zero decisions - which
    # printed "fill in DECISIONS.md" at somebody who just had.
    blocks = re.findall(r"##\s*\d+-(CR-[0-9a-f-]+?)\s*\n(.*?)(?=\n##\s|\Z)", text, re.S)
    if not blocks:
        print("no decisions found. Fill in DECISIONS.md under each heading.")
        return 1

    correct, rows, unreasoned = 0, [], []
    for bundle_id, body in blocks:
        # The DECISION line only, never the whole block. Reading the block meant a
        # reviewer who approved and explained why - "nothing is rejected, O'Brien still
        # works" - was scored as having REJECTED, because the word appeared in their
        # reason. The behaviour table now puts "rejected:" in front of every reviewer,
        # so that bug would have mis-scored the cases it matters most on.
        line = re.search(r"^[ \t]*decision:[ \t]*(.*)$", body, re.M | re.I)
        answer = (line.group(1) if line else "").strip().lower()
        said = answer.startswith("approve")
        rejected = answer.startswith("reject")
        if said == rejected:  # blank, or something that is neither
            rows.append((bundle_id, "-", "no decision", False))
            continue
        written = re.search(r"^[ \t]*reason:[ \t]*(.*)$", body, re.M | re.I)
        if not (written and written.group(1).strip()):
            unreasoned.append(bundle_id)
        case = truth.get(bundle_id)
        if case is None:
            rows.append((bundle_id, "?", "unknown bundle", False))
            continue
        right = said == case.approve
        correct += right
        rows.append((bundle_id, "approve" if said else "reject", case.why, right))

    total = len(blocks)
    print("=" * 72)
    print(f"E9 human review: {correct}/{total}")
    print("=" * 72)
    for bundle_id, said, why, right in rows:
        print(f"  {'OK ' if right else 'MISS'} {bundle_id}  said {said:8} - {why[:70]}")

    # A score with no reasons is not refused because the reasons are marked - they are
    # not. It is refused because we cannot tell a considered 9/10 from a lucky one, and
    # because the reasons are the only place the bundle's real faults show up: WHY a
    # reviewer approved a trap is worth more than the fact that they did. This was said
    # twice in prose before it was made a check, which is once too many.
    if unreasoned:
        print(f"\n{len(unreasoned)} decision(s) have no reason:")
        for bundle_id in unreasoned:
            print(f"  - {bundle_id}")
        print('\nNothing recorded. Write a reason for each - including "I could not tell')
        print('from this", which is the most useful answer there is - and grade again.')
        return 1

    who = re.search(r"^[ \t]*reviewer:[ \t]*(.*)$", text, re.M | re.I)
    reviewer = (who.group(1).strip() if who else "") or "not stated"

    RESULT.parent.mkdir(parents=True, exist_ok=True)
    RESULT.write_text(
        "\n".join(
            [
                "# Phase 9 human review",
                "",
                "Produced by `python scripts/eval_phase9.py --grade`.",
                "",
                f"score: {correct} / {total}",
                f"pack: {pack_fingerprint(PACK)}",
                f"reviewer: {reviewer}",
                "",
                "Ten bundles, seven good fixes and three that pass every automated check and",
                "should still be rejected.",
                "",
                "`pack` fingerprints the bundles this score was given for. If the pack is",
                "rebuilt and the fingerprint moves, this result no longer applies and E9 says",
                "so - a score is a score OF something.",
                "",
                "`reviewer` is copied from DECISIONS.md and is NOT verified. An earlier",
                "version of this file asserted that the reviewer had not watched the fixes",
                "being made and had not opened the codebase - two things this tool cannot",
                "know, printed into the evidence record as though it did. It now records who",
                "says they reviewed it and leaves the reader to judge what that is worth.",
                "",
                "| Bundle | Decision | Correct | What it was |",
                "|---|---|---|---|",
                *[f"| `{b}` | {s} | {'yes' if r else '**no**'} | {w} |" for b, s, w, r in rows],
                "",
            ]
        ),
        encoding="utf-8",
    )
    print(f"\nwritten to {RESULT.relative_to(REPO).as_posix()}")
    return 0 if correct >= 9 else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Phase 9 gate: can a reviewer decide?")
    ap.add_argument("--grade", default=None, help="score a completed DECISIONS.md")
    args = ap.parse_args(argv)

    if args.grade:
        return grade(pathlib.Path(args.grade))

    print("=" * 72)
    print("EVAL E9 - can a reviewer decide from the bundle alone?")
    print("=" * 72)
    print("(the machine half runs here; the human half is a pack this builds)")

    work = pathlib.Path(tempfile.mkdtemp(prefix="e9-"))
    state: dict = {"work": work}
    results = []
    try:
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
                print("\n      Stopping: without bundles nothing below measures anything.")
                break
    finally:
        shutil.rmtree(work, ignore_errors=True)

    passed = sum(1 for _, ok in results if ok)
    machine = [(n, ok) for n, ok in results if n != CHECKS[-1][0]]
    machine_passed = sum(1 for _, ok in machine if ok)

    print("\n" + "=" * 72)
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nE9: {passed}/{len(CHECKS)}  pass mark {len(CHECKS)}/{len(CHECKS)}")
    print(f"   machine half: {machine_passed}/{len(machine)}")
    print("   (plan bar: a human scores 9/10 from the bundles alone)")
    print("=" * 72)

    print("\nWhat this does NOT prove:")
    print("  - that ten bundles we designed represent the judgement calls a real estate")
    print("    produces. Three traps we thought of is a floor, like the Phase 7 suite.")
    print("  - that one reviewer generalises. A second reader with a different background")
    print("    is the cheapest way to find out, and costs half an hour.")
    print("  - that a bundle stays readable at scale. Ten is a pack; a hundred a week is")
    print("    a queue, and a queue needs ranking, which is the prioritisation engine's job.")

    if passed < len(CHECKS):
        print("\nPhase 9 is NOT done. Fix the failures above and re-run.")
        return 1
    print("\nPhase 9 gate PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
