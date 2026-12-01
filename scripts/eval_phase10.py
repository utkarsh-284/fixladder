#!/usr/bin/env python3
"""Eval E10 - does the whole thing run end to end, and stop when any stage fails?

Phase 10's gate, from IMPLEMENTATION-PLAN.md:

    Nine phases were built and nothing ran them as one path. The end-to-end runner needs
    its own eval, because composing the stages is exactly where the safety properties
    stop holding. The eval has to assert that a failure at ANY stage stops the run.

    python scripts/eval_phase10.py

Exit 0 = pass. Exit 1 = fail, and the output says which check and why.

## What this eval is actually for

Every other gate here measures a module. This one measures the SEAMS, because that is
where fail-closed quietly becomes fail-open and it almost never happens on purpose. It
happens because somebody wraps a stage in `try/except` so the pipeline "keeps going", and
from that moment a dead advisory feed is indistinguishable from a quiet week.

So most of these checks are deliberately destructive: break one stage, run the pipeline,
and assert the run STOPPED rather than carried on with a smaller answer. A check that only
exercised the happy path would pass on a pipeline that swallows everything.

## The two kinds of failure, kept apart

An INFRASTRUCTURE failure ends the run: the feed is unreadable, the scanner cannot run. A
per-FINDING failure ends that finding, is reported by name, and costs the run its clean
flag. Conflating them in either direction is a bug:

  - if a per-finding failure stopped the run, one malformed advisory would end the night;
  - if an infrastructure failure did not, a broken scanner would report "nothing found".

Both directions are checked.

## The model is stubbed on purpose

Phase 5 measures whether a model can fix things, on a corpus, twice, and wrote the number
down. This eval measures whether the STAGES are wired correctly, so the model is a canned
reply: one that returns a known-good patch, one that returns a patch the ladder must
reject, and one that is simply dead. Using a real model here would make a wiring test fail
intermittently for reasons that have nothing to do with wiring.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from fixladder.advisory import AdvisoryFeedUnavailable  # noqa: E402
from fixladder.ledger import Actor, Ledger  # noqa: E402
from fixladder.run import can_be_carried, run_once  # noqa: E402
from fixladder.sast import SastUnavailable, semgrep_executable  # noqa: E402
from fixladder.wake import AdvisoryLog, finding_from_match  # noqa: E402

Result = tuple[bool, str]

RULES = REPO / "fixladder" / "rules"

# A tiny project with one real flaw, in a function a probe can attack.
VULNERABLE = '''\
"""User lookup."""


def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cur.fetchone()
'''

GOOD_FIX = '''\
"""User lookup."""


def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchone()
'''

# Builds, imports, silences the rule - and removes the code path instead of repairing it.
# Layer 4 is the only thing that catches this, which is why it is the trap used here.
GUTTED = '''\
"""User lookup."""


def find_user(cur, name):
    return None
'''


def project(root: pathlib.Path, source: str = VULNERABLE) -> pathlib.Path:
    (root / "app").mkdir(parents=True, exist_ok=True)
    (root / "app" / "users.py").write_text(source, encoding="utf-8")
    return root


def model_replying(code: str):
    """A canned model. The runner must never be able to tell it apart from a real one."""

    def send(url, headers, body, timeout_s):
        return 200, json.dumps(
            {
                "model": "canned-v1",
                "choices": [
                    {
                        "message": {"role": "assistant", "content": f"```python\n{code}```"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 20},
            }
        )

    return send


def dead_model(url, headers, body, timeout_s):
    raise OSError("connection refused")


def scanner_that_cannot_run(cmd, timeout_s):
    raise SastUnavailable("semgrep is not installed")


def fresh_ledger(work: pathlib.Path) -> Ledger:
    """A ledger in a directory that exists. SQLite will not create the parent for you."""
    work.mkdir(parents=True, exist_ok=True)
    return Ledger(work / "fixladder.db")


def pipeline(work: pathlib.Path, **kwargs):
    """One run, with everything pointed at a throwaway directory."""
    work.mkdir(parents=True, exist_ok=True)
    root = project(work / "src")
    defaults = dict(
        root=root,
        rules_dir=RULES,
        asset_id="e10",
        ledger=fresh_ledger(work),
        out_dir=work / "out",
        workdir=work / "work",
        allow_execution=True,
        transport=model_replying(GOOD_FIX),
    )
    defaults.update(kwargs)
    return run_once(**defaults)


# ── the happy path ───────────────────────────────────────────────────────────


def check_semgrep(state: dict) -> Result:
    found = semgrep_executable()
    if not found:
        return False, "semgrep is not on PATH; this eval scans real source"
    return True, f"semgrep at {found}"


def check_one_command_produces_a_change_request(state: dict) -> Result:
    """The whole point. Advisory to change request, no human in the middle of it."""
    work = state["work"] / "happy"
    ledger = fresh_ledger(work)
    result = pipeline(work, ledger=ledger)
    state["happy"] = (result, ledger, work)

    if not result.handed_over:
        stopped = "; ".join(o.why_it_stopped for o in result.stopped)
        return False, f"no change request was produced: {stopped}"
    out = result.handed_over[0]
    written = pathlib.Path(out.bundle_path)
    if not written.is_file():
        return False, f"{out.bundle_id} was reported but not written"
    if "```diff" not in written.read_text(encoding="utf-8"):
        return False, "the change request has no inline diff"
    return True, f"{len(result.handed_over)} change request written to {written.name}"


def check_the_ledger_tells_the_whole_story(state: dict) -> Result:
    """Every stage left a row, by the right actor. A pipeline nobody can replay afterwards
    is not auditable, however green its output was."""
    _result, ledger, _work = state["happy"]
    waiting = ledger.by_state("WAITING")
    if not waiting:
        return False, "nothing reached WAITING"

    events = ledger.history(waiting[0].finding_id)
    states = [e.to_state for e in events]
    expected = ["FOUND", "CONFIRMED", "FIX_PROPOSED", "PROVED", "WAITING"]
    if states != expected:
        return False, f"the lifecycle was {states}, expected {expected}"

    by_state = {e.to_state: e.actor for e in events}
    if by_state["FIX_PROPOSED"].kind != "model":
        return False, "the proposal is not attributed to the model that wrote it"
    if by_state["PROVED"].kind != "rule":
        return False, "PROVED was not attributed to deterministic code"
    return True, " -> ".join(states) + ", each with its actor"


def check_the_runner_cannot_reach_done(state: dict) -> Result:
    """ "A human approves every change to anything live", as machinery rather than prose."""
    _result, ledger, _work = state["happy"]
    finding = ledger.by_state("WAITING")[0]
    try:
        ledger.transition(
            finding.finding_id, "DONE", actor=Actor(kind="rule", name="fixladder.run", version="1")
        )
    except Exception as exc:  # noqa: BLE001 - the refusal is the pass
        return True, f"refused, as it must be: {type(exc).__name__}"
    return False, "the runner was able to mark a finding DONE without a human"


def check_the_exposure_window_opens_and_only_a_human_closes_it(state: dict) -> Result:
    """Plan item 2: FOUND -> DONE has never been measured, because nothing had ever been
    driven through the whole lifecycle. It can be now."""
    _result, ledger, _work = state["happy"]
    finding = ledger.by_state("WAITING")[0]

    if ledger.exposure_window(finding.finding_id) is not None:
        return False, "the window was closed while the change request still awaits a person"

    ledger.transition(
        finding.finding_id,
        "DONE",
        actor=Actor(kind="human", name="e10-reviewer", version="1"),
        evidence={"reason": "approved for the purposes of measuring the window"},
    )
    window = ledger.exposure_window(finding.finding_id)
    if window is None:
        return False, "the window did not close when a human approved"
    return True, f"opened at FOUND, closed by a human, {window.total_seconds():.1f}s"


# ── break one stage at a time ────────────────────────────────────────────────


def check_a_dead_feed_stops_the_run(state: dict) -> Result:
    """The one this module exists for. A feed we cannot read and a quiet week look
    identical, and only an exception tells them apart."""
    work = state["work"] / "deadfeed"
    work.mkdir(parents=True, exist_ok=True)
    try:
        pipeline(
            work,
            feed=work / "there-is-no-feed-here.json",
            log=AdvisoryLog(work / "fixladder.db"),
        )
    except AdvisoryFeedUnavailable:
        return True, "AdvisoryFeedUnavailable reached the caller, uncaught"
    except Exception as exc:  # noqa: BLE001
        return False, f"the run raised the wrong thing: {exc!r}"
    return False, "an unreadable feed did NOT stop the run"


def check_a_scanner_that_cannot_run_stops_the_run(state: dict) -> Result:
    """`sast.py` raises rather than returning [] for exactly this reason. The guarantee is
    worth nothing if the runner catches it."""
    work = state["work"] / "noscanner"
    work.mkdir(parents=True, exist_ok=True)
    try:
        pipeline(work, scan_runner=scanner_that_cannot_run)
    except SastUnavailable:
        return True, "SastUnavailable reached the caller, uncaught"
    except Exception as exc:  # noqa: BLE001
        return False, f"the run raised the wrong thing: {exc!r}"
    return False, "a scan that could not run did NOT stop the run"


def check_a_dead_model_does_not_stop_the_run(state: dict) -> Result:
    """The other direction, and just as important. Judgement fails OPEN: an unreachable
    model means no fix, not a broken pipeline - but it must produce no change request."""
    work = state["work"] / "deadmodel"
    result = pipeline(work, transport=dead_model)

    if result.handed_over:
        return False, "a change request was produced with no model reachable"
    if not result.stopped:
        return False, "the finding vanished instead of being reported"
    why = result.stopped[0].why_it_stopped
    if not why:
        return False, "the finding stopped with no reason given"
    return True, f"ran, produced nothing, and said why: {why[:60]}"


def check_a_gutted_function_is_refused_before_the_ladder(state: dict) -> Result:
    """`fixcheck` refuses a patch that empties a function, so this trap stops one stage
    earlier than you would expect.

    Named for what actually happens. The first version of this check was called "a fix
    the ladder rejects" and was satisfied by fixcheck refusing first - it passed for a
    reason it did not state, and would have gone on passing with the ladder removed.
    """
    work = state["work"] / "gutted"
    ledger = fresh_ledger(work)
    result = pipeline(work, ledger=ledger, transport=model_replying(GUTTED))

    if result.handed_over:
        return False, "a gutted function was handed to a reviewer as a proven fix"
    if list((work / "out").glob("*.md")):
        return False, "a change request was written for a rejected fix"
    if result.stopped[0].reached != "fix":
        return False, f"expected fixcheck to refuse it; it stopped at {result.stopped[0].reached}"
    return True, "refused by fixcheck at the fix stage, before the ladder was asked"


def check_the_ladders_own_refusal_goes_back_to_confirmed(state: dict) -> Result:
    """The ladder rejecting, as opposed to fixcheck rejecting. Reached by withholding
    authorisation to execute: the patch is a real repair and fixcheck accepts it, but
    layers 3 and 4 never ran, so nothing was proved and nothing may be handed over."""
    work = state["work"] / "unproved"
    ledger = fresh_ledger(work)
    result = pipeline(work, ledger=ledger, allow_execution=False)

    if result.handed_over:
        return False, "a fix nothing proved was handed to a reviewer"
    if result.stopped[0].reached != "prove":
        return False, f"it stopped at {result.stopped[0].reached}, not at the ladder"
    states = {f.state for f in ledger.open_findings()}
    if states != {"CONFIRMED"}:
        return False, f"an unproved fix left the finding at {states}, expected CONFIRMED"
    return True, "the ladder refused it, and the finding is back to CONFIRMED for another try"


def check_nothing_is_proved_without_authorisation(state: dict) -> Result:
    """`--i-own-this` is a real guard, not a formality. Without it layers 3 and 4 do not
    run, so nothing can be accepted - and the run must say so rather than quietly pass."""
    work = state["work"] / "unauthorised"
    result = pipeline(work, allow_execution=False)

    if result.handed_over:
        return False, "a fix was accepted without authorisation to execute anything"
    if not result.stopped or not result.stopped[0].why_it_stopped:
        return False, "the run produced nothing and did not say why"
    return True, "nothing executed, nothing accepted, and the report says so"


# ── nothing may vanish ───────────────────────────────────────────────────────


def check_every_finding_has_an_outcome(state: dict) -> Result:
    """A finding that disappears between two stages is the failure mode of a pipeline. It
    is also invisible - the run looks clean and the flaw is still there."""
    work = state["work"] / "accounted"
    ledger = fresh_ledger(work)
    result = pipeline(work, ledger=ledger, transport=dead_model)

    scanned = len(ledger.open_findings())
    if len(result.outcomes) != scanned:
        return False, f"{scanned} findings went in and {len(result.outcomes)} outcomes came out"
    silent = [o.finding_id for o in result.stopped if not o.why_it_stopped]
    if silent:
        return False, f"{len(silent)} finding(s) stopped with no reason: {silent[:3]}"
    return True, f"{scanned} findings, {scanned} outcomes, every stop explained"


def check_a_dependency_finding_is_reported_not_dropped(state: dict) -> Result:
    """We cannot prove a version bump by running it, so we do not pretend to. What we must
    not do is let the finding fall out of the report - the upgrade still needs doing."""
    from fixladder.advisory import Advisory, AffectedPackage, InventoryItem, match_advisory

    advisory = Advisory(
        advisory_id="GHSA-e10-test",
        aliases=("CVE-2026-0001",),
        summary="A flaw in requests",
        severity="high",
        source="osv",
        affected=(
            AffectedPackage(ecosystem="PyPI", name="requests", ranges=(("0", "2.31.0", None),)),
        ),
    )
    item = InventoryItem(
        name="requests", version="2.30.0", ecosystem="PyPI", asset_id="e10", manifest="req.txt"
    )
    matches = match_advisory(advisory, [item])
    if not matches:
        return False, "the fixture advisory did not match its own fixture inventory"

    carryable, why = can_be_carried(finding_from_match(matches[0]))
    if carryable:
        return False, "a dependency finding was sent to the source fixer"
    if "2.31.0" not in why:
        return False, f"the reason does not tell a person what to do: {why!r}"
    return True, f"reported with the upgrade to make: {why[:70]}"


def check_the_run_is_unclean_when_a_finding_errors(state: dict) -> Result:
    """One bad finding must not end the night's work - and must not be free either. If a
    per-finding error left the run clean, a scheduler would never notice."""
    work = state["work"] / "unclean"
    work.mkdir(parents=True, exist_ok=True)
    result = pipeline(work)
    if not result.clean:
        return False, "the control run was already unclean; this check proves nothing"

    result.errors.append("simulated: a finding errored")
    if result.clean:
        return False, "a run with a recorded error still reports itself clean"
    return True, "an error on one finding costs the whole run its clean flag"


CHECKS = [
    ("semgrep can scan the source", check_semgrep),
    ("one command produces a change request", check_one_command_produces_a_change_request),
    ("the ledger tells the whole story", check_the_ledger_tells_the_whole_story),
    ("the runner cannot reach DONE", check_the_runner_cannot_reach_done),
    (
        "the exposure window opens, and only a human closes it",
        check_the_exposure_window_opens_and_only_a_human_closes_it,
    ),
    ("a dead feed stops the run", check_a_dead_feed_stops_the_run),
    ("a scanner that cannot run stops the run", check_a_scanner_that_cannot_run_stops_the_run),
    ("a dead model does NOT stop the run", check_a_dead_model_does_not_stop_the_run),
    (
        "a gutted function is refused before the ladder",
        check_a_gutted_function_is_refused_before_the_ladder,
    ),
    (
        "the ladder's own refusal goes back to CONFIRMED",
        check_the_ladders_own_refusal_goes_back_to_confirmed,
    ),
    ("nothing is proved without authorisation", check_nothing_is_proved_without_authorisation),
    ("every finding has an outcome", check_every_finding_has_an_outcome),
    (
        "a dependency finding is reported, not dropped",
        check_a_dependency_finding_is_reported_not_dropped,
    ),
    (
        "a finding that errors costs the run its clean flag",
        check_the_run_is_unclean_when_a_finding_errors,
    ),
]


def main(argv: list[str] | None = None) -> int:
    print("=" * 72)
    print("EVAL E10 - does the whole thing run, and stop when a stage fails?")
    print("=" * 72)

    work = pathlib.Path(tempfile.mkdtemp(prefix="e10-"))
    state: dict = {"work": work}
    results = []
    try:
        for i, (name, fn) in enumerate(CHECKS, 1):
            print(f"\n[{i}/{len(CHECKS)}] {name} ... ", end="", flush=True)
            try:
                ok, detail = fn(state)
            except Exception as exc:  # noqa: BLE001
                ok, detail = False, f"the check itself errored: {exc!r}"
            print("PASS" if ok else "FAIL")
            print(f"      {detail}")
            results.append((name, ok))
            if i <= 2 and not ok:
                print("\n      Stopping: without a working run nothing below measures anything.")
                break
    finally:
        shutil.rmtree(work, ignore_errors=True)

    passed = sum(1 for _, ok in results if ok)
    print("\n" + "=" * 72)
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    print(f"\nE10: {passed}/{len(CHECKS)}  pass mark {len(CHECKS)}/{len(CHECKS)}")
    print("=" * 72)

    print("\nWhat this does NOT prove:")
    print("  - that the model can fix anything. It is stubbed here on purpose; Phase 5")
    print("    measured that separately and wrote the number down.")
    print("  - that a dependency advisory can be acted on automatically. It cannot: there")
    print("    is no probe for a version number, so those findings go to a person.")
    print("  - that this holds at scale. One project, one flaw, one run.")

    if passed < len(CHECKS):
        print("\nPhase 10 is NOT done. Fix the failures above and re-run.")
        return 1
    print("\nPhase 10 gate PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
