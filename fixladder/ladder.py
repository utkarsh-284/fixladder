"""The five-layer verification ladder. Where the product is won or lost.

Phase 7 of IMPLEMENTATION-PLAN.md §4.3.

    L1 builds · L2 warning gone · L3 tests pass · L4 trigger replay · L5 second opinion

Phase 5 shipped layers 1-2 inside `fixladder/fixcheck.py` and measured a 95% "accepted"
rate on the easy corpus. That word was doing more work than it could carry: four
mechanical checks, none of which ran a test or re-ran the attack. AIxCC measured
automated patches being semantically wrong up to **46%** of the time while passing
exactly those checks. This module is the other half, and it will pull that number down.

## The one rule that shapes this module

    Layers 1-4 fail CLOSED. Layer 5 fails OPEN.

An unproven fix and a proven one must never be indistinguishable. So if a deterministic
layer cannot run, the fix is **not accepted** - we do not have the evidence, and saying
otherwise is the same lie as a scanner reporting clean because it crashed.

Layer 5 is the exception because it is the only layer with a model in it. A model that
is unreachable costs us an opinion; a prover that is unreachable costs us the proof.
That asymmetry is AGENTS.md convention 2, applied one level up.

## Three-valued results, for the same reason as `Finding.reachable`

`LayerResult.passed` is True, False or **None**, where None means NO EVIDENCE - never
"probably fine". A layer that could not run reports None and blocks acceptance.

The single exception is layer 3 on a project with no test suite at all. We cannot punish
a repository for a gap we have no way to fill, so that case does not block - but it is
recorded in `evidence_gaps` and printed, so nobody reads the verdict as stronger than it
is. Every other None blocks.

## Layer 4 has no fallback, on purpose

If no trigger exists for a finding's rule, layer 4 returns None and the fix is not
accepted. That means **our probe coverage is a hard limit on what can be auto-fixed**,
which is the honest constraint: we can only auto-approve a repair to a flaw we can
demonstrate is gone. Widening `fixladder/triggers.py` is how that limit moves.

## Executing code is new here, and guarded

Layers 3 and 4 run the code under test - nothing before Phase 7 did. So:

- everything happens in a throwaway copy, in a subprocess, under a timeout;
- execution is opt-in via `allow_execution`, the same discipline as `--i-own-this`;
- with it off, layers 3 and 4 report None, and the fix is therefore not accepted.

The probes in `fixladder/triggers.py` never execute a payload for real - they replace the
dangerous sink and record what reached it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fixladder.finding import Finding
from fixladder.fixcheck import check_fix, syntax_ok
from fixladder.model import ModelConfig, ModelUnavailable, Transport, complete, requests_transport
from fixladder.triggers import Trigger, TriggerOutcome, has_probe, replay

LADDER_VERSION = "1"
JUDGE_PROMPT_VERSION = "phase7-secondopinion-v1"

DEFAULT_IMPORT_TIMEOUT_S = 60
DEFAULT_TEST_TIMEOUT_S = 600

# Never copied into the working tree: large, regenerable, or actively hostile to being
# duplicated. `data/` is in here because AGENTS.md says it is measurement evidence.
COPY_IGNORE = shutil.ignore_patterns(
    ".git",
    "__pycache__",
    "*.pyc",
    ".venv",
    "venv",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "data",
    ".mutlogs",
)


@dataclass(frozen=True)
class LayerResult:
    """One rung. `passed is None` means NO EVIDENCE, never "probably fine"."""

    layer: int
    name: str
    passed: bool | None
    detail: str = ""
    seconds: float = 0.0
    blocking: bool = True

    @property
    def proved_something(self) -> bool:
        return self.passed is True

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer": self.layer,
            "name": self.name,
            "passed": self.passed,
            "detail": self.detail,
            "seconds": round(self.seconds, 2),
            "blocking": self.blocking,
        }

    def line(self) -> str:
        mark = {True: "PASS", False: "FAIL", None: "----"}[self.passed]
        return f"L{self.layer} {mark}  {self.name}: {self.detail}"


@dataclass
class LadderVerdict:
    """What the ladder proved, and what it could not.

    `accepted` is computed, never supplied - the same discipline as `Finding.finding_id`
    and `FixVerdict.accepted`. Nothing may set it directly.
    """

    accepted: bool
    layers: list[LayerResult] = field(default_factory=list)
    evidence_gaps: list[str] = field(default_factory=list)
    stopped_at: int | None = None

    @property
    def proven_layers(self) -> list[int]:
        return [r.layer for r in self.layers if r.proved_something]

    def failed(self) -> LayerResult | None:
        return next((r for r in self.layers if r.passed is False), None)

    def summary(self) -> str:
        if self.accepted:
            proven = ", ".join(f"L{n}" for n in self.proven_layers)
            gaps = f"; gaps: {'; '.join(self.evidence_gaps)}" if self.evidence_gaps else ""
            return f"accepted on {proven}{gaps}"
        bad = self.failed()
        if bad is not None:
            return f"rejected at L{bad.layer} ({bad.name}): {bad.detail}"
        unproven = [r for r in self.layers if r.passed is None and r.blocking]
        if unproven:
            first = unproven[0]
            return f"not proven at L{first.layer} ({first.name}): {first.detail}"
        return "not accepted"

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "ladder_version": LADDER_VERSION,
            "layers": [r.to_dict() for r in self.layers],
            "proven_layers": self.proven_layers,
            "evidence_gaps": list(self.evidence_gaps),
            "stopped_at": self.stopped_at,
            "summary": self.summary(),
        }


# ── building the two trees ───────────────────────────────────────────────────


def stage_trees(root: Path, proposed: str, relative: str, workdir: Path) -> tuple[Path, Path]:
    """A pristine copy and a patched copy. The real tree is never touched.

    Both are needed: layer 4 must show the trigger firing on `before` and silent on
    `after`, and a trigger that fires on neither means we proved nothing.
    """
    before = workdir / "before"
    after = workdir / "after"
    shutil.copytree(root, before, ignore=COPY_IGNORE, dirs_exist_ok=True)
    shutil.copytree(before, after, ignore=COPY_IGNORE, dirs_exist_ok=True)

    target = after / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(proposed, encoding="utf-8")
    return before, after


# ── L1 builds ────────────────────────────────────────────────────────────────


def layer1_builds(
    tree: Path, relative: str, *, timeout_s: int = DEFAULT_IMPORT_TIMEOUT_S
) -> LayerResult:
    """Does the changed file still compile AND import?

    Compiling catches syntax. Importing catches the rest - a missing import the model
    forgot to add, a name used before definition, a module-level call that now raises.
    `fixcheck` only parses, which is why this is a real layer rather than a rename.
    """
    started = time.perf_counter()
    source_path = tree / relative
    if not source_path.is_file():
        return LayerResult(1, "builds", None, f"{relative} is not in the tree", 0.0)

    try:
        source = source_path.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        return LayerResult(1, "builds", None, f"could not read it: {exc!r}", 0.0)

    # Delegates the per-language syntax question to fixcheck, which knows that .py goes
    # to ast.parse and .js goes to `node --check`. An earlier version compiled everything
    # as Python, which rejected every JavaScript fix as a syntax error.
    parsed, checkable, detail = syntax_ok(relative, source)
    if not parsed:
        return LayerResult(1, "builds", False, detail, time.perf_counter() - started)
    if not checkable:
        # No build check exists for this file type, so we have NO EVIDENCE that it builds.
        # Blocking, like every other unprovable layer.
        return LayerResult(1, "builds", None, detail, time.perf_counter() - started)

    if source_path.suffix.lower() != ".py":
        return LayerResult(
            1,
            "builds",
            True,
            f"{detail}; no import check for this file type",
            time.perf_counter() - started,
        )

    script = (
        "import importlib.util,sys\n"
        "spec=importlib.util.spec_from_file_location('_built',sys.argv[1])\n"
        "m=importlib.util.module_from_spec(spec)\n"
        "sys.path.insert(0,sys.argv[2])\n"
        "spec.loader.exec_module(m)\n"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", script, str(source_path), str(tree)],
            cwd=str(tree),
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return LayerResult(1, "builds", False, f"import hung for {timeout_s}s", float(timeout_s))
    except OSError as exc:
        return LayerResult(1, "builds", None, f"could not start the import check: {exc!r}", 0.0)

    elapsed = time.perf_counter() - started
    if proc.returncode != 0:
        tail = (proc.stderr or "").strip().splitlines()
        return LayerResult(1, "builds", False, tail[-1] if tail else "import failed", elapsed)
    return LayerResult(1, "builds", True, "compiles and imports cleanly", elapsed)


# ── L2 warning gone ──────────────────────────────────────────────────────────


def layer2_warning_gone(
    finding: Finding, *, original: str, proposed: str, rules_dir: Path | str, workdir: Path
) -> tuple[LayerResult, Any]:
    """Delegates to `fixcheck`, which is Phase 5's layers 1-2 and already mutation-tested.

    Returns the FixVerdict too, because its anti-deletion findings are worth carrying
    into the report even when the rule did go quiet.
    """
    started = time.perf_counter()
    verdict = check_fix(
        finding,
        original=original,
        proposed=proposed,
        rules_dir=rules_dir,
        workdir=workdir,
        relative_path=str(finding.location.get("file")),
    )
    elapsed = time.perf_counter() - started
    if not verdict.checks.get("flaw_was_visible_before", False):
        return LayerResult(
            2,
            "warning gone",
            None,
            "the rule does not fire on the original, so nothing here can be measured",
            elapsed,
        ), verdict
    if verdict.accepted:
        ok = LayerResult(2, "warning gone", True, "rule silent, nothing deleted", elapsed)
        return ok, verdict
    return LayerResult(2, "warning gone", False, verdict.summary(), elapsed), verdict


# ── L3 tests pass ────────────────────────────────────────────────────────────


def has_test_suite(tree: Path) -> bool:
    if (tree / "tests").is_dir():
        return True
    return any(tree.glob("test_*.py")) or any(tree.glob("*_test.py"))


def layer3_tests_pass(tree: Path, *, timeout_s: int = DEFAULT_TEST_TIMEOUT_S) -> LayerResult:
    """Run the project's own suite inside the patched copy.

    A project with NO suite is the one non-blocking gap in this ladder: we cannot hold a
    repository to evidence it has no way of producing. It is recorded in `evidence_gaps`
    so the verdict is never read as stronger than it is.

    A suite that exists and fails, errors, or times out DOES block.
    """
    started = time.perf_counter()
    if not has_test_suite(tree):
        return LayerResult(
            3,
            "tests pass",
            None,
            "this project has no test suite; layer 3 proves nothing",
            0.0,
            blocking=False,
        )
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "--no-header", "-p", "no:cacheprovider"],
            cwd=str(tree),
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        hung = f"the suite hung for {timeout_s}s"
        return LayerResult(3, "tests pass", False, hung, float(timeout_s))
    except OSError as exc:
        return LayerResult(3, "tests pass", None, f"could not start pytest: {exc!r}", 0.0)

    elapsed = time.perf_counter() - started
    tail = (proc.stdout or proc.stderr or "").strip().splitlines()
    summary = tail[-1] if tail else "(no output)"
    if proc.returncode == 5:  # no tests collected
        none_found = "pytest collected no tests"
        return LayerResult(3, "tests pass", None, none_found, elapsed, blocking=False)
    if proc.returncode not in (0, 1):
        broke = f"pytest exited {proc.returncode}: {summary}"
        return LayerResult(3, "tests pass", None, broke, elapsed)
    if proc.returncode == 1:
        return LayerResult(3, "tests pass", False, f"the suite failed: {summary}", elapsed)
    return LayerResult(3, "tests pass", True, summary, elapsed)


# ── L4 trigger replay ────────────────────────────────────────────────────────


def layer4_trigger_replay(
    trigger: Trigger | None, before: Path, after: Path, *, timeout_s: int | None = None
) -> tuple[LayerResult, dict[str, TriggerOutcome]]:
    """The layer that no amount of deleting can satisfy.

    Requires BOTH halves:

        on `before` the trigger must FIRE      else we never had a demonstrated flaw
        on `after`  it must NOT fire           else the fix did not fix it

    `fired=None` on either side is "no evidence" and blocks. That is what catches a fix
    which deleted the code path: the flaw stops firing because there is nothing left to
    call, and the probe says so rather than reporting success.
    """
    started = time.perf_counter()
    outcomes: dict[str, TriggerOutcome] = {}
    if trigger is None:
        return LayerResult(
            4,
            "trigger replay",
            None,
            "no trigger stored for this finding; the fix cannot be proven",
            0.0,
        ), outcomes
    if not has_probe(trigger.probe_name()):
        return LayerResult(
            4,
            "trigger replay",
            None,
            f"no probe registered for {trigger.probe_name()!r}; see fixladder/triggers.py",
            0.0,
        ), outcomes

    kwargs = {"timeout_s": timeout_s} if timeout_s is not None else {}
    was = replay(trigger, before, **kwargs)
    outcomes["before"] = was
    if was.fired is not True:
        detail = was.error or was.evidence or "it did not fire"
        return LayerResult(
            4,
            "trigger replay",
            None,
            f"the trigger did not demonstrate the flaw on the ORIGINAL ({detail}); "
            "nothing can be proven against it",
            time.perf_counter() - started,
        ), outcomes

    now = replay(trigger, after, **kwargs)
    outcomes["after"] = now
    elapsed = time.perf_counter() - started
    if now.fired is True:
        return LayerResult(
            4, "trigger replay", False, f"the attack still works: {now.evidence}", elapsed
        ), outcomes
    if now.fired is None:
        return LayerResult(
            4,
            "trigger replay",
            None,
            f"could not re-run the attack after the fix ({now.error or 'no verdict'}) - "
            "most often the code path was removed rather than repaired",
            elapsed,
        ), outcomes
    return LayerResult(
        4, "trigger replay", True, f"the attack no longer works: {now.evidence}", elapsed
    ), outcomes


# ── L5 second opinion ────────────────────────────────────────────────────────

JUDGE_SYSTEM = """\
You are reviewing a security patch that has already passed automated checks.

Answer one question: does this change fix the ROOT CAUSE, or only hide the SYMPTOM?

Symptom-only patches include: narrowing an input filter instead of using a safe API,
catching and swallowing the error, renaming or moving the problem, special-casing the
one input in the report, or weakening a check so the warning stops.

Reply with ONE line of JSON and nothing else:
{"verdict": "reject", "reason": "<12 words or fewer>"}
{"verdict": "no_objection", "reason": "<12 words or fewer>"}

Use "reject" only when you can name the specific weakness that remains.
"""


def layer5_second_opinion(
    finding: Finding,
    *,
    original: str,
    proposed: str,
    config: ModelConfig | None = None,
    transport: Transport = requests_transport,
) -> LayerResult:
    """A model may REJECT here. It may never approve.

    Agreement is not recorded as evidence, and does not appear in `proven_layers`: a
    model agreeing with a patch it was shown is not a second opinion, it is an echo. The
    only outcome that changes anything is an explicit, parseable rejection.

    Unreachable, unparseable or ambiguous all mean "no objection". This is the one layer
    that fails OPEN - losing an opinion is a degradation, losing a proof is a lie.
    """
    started = time.perf_counter()
    user = (
        f"Finding: {finding.rule_id} at {finding.location.get('file')}:"
        f"{finding.location.get('line')}\n"
        f"Why it was reported: {(finding.detail or {}).get('why', '(none recorded)')}\n\n"
        f"BEFORE:\n{original}\n\nAFTER:\n{proposed}\n"
    )
    try:
        reply = complete(
            [{"role": "system", "content": JUDGE_SYSTEM}, {"role": "user", "content": user}],
            config=config,
            transport=transport,
        )
    except ModelUnavailable as exc:
        return LayerResult(
            5,
            "second opinion",
            None,
            f"no opinion available: {exc}",
            time.perf_counter() - started,
            blocking=False,
        )

    elapsed = time.perf_counter() - started
    verdict, reason = _parse_opinion(reply.text)
    if verdict == "reject":
        return LayerResult(5, "second opinion", False, f"rejected: {reason}", elapsed)
    if verdict == "no_objection":
        fine = f"no objection: {reason}"
        return LayerResult(5, "second opinion", None, fine, elapsed, blocking=False)
    return LayerResult(
        5,
        "second opinion",
        None,
        f"unparseable reply, treated as no objection: {reply.text.strip()[:80]!r}",
        elapsed,
        blocking=False,
    )


def _parse_opinion(text: str) -> tuple[str, str]:
    """Only an explicit, parseable rejection counts. Everything else is no objection.

    Deliberately strict in the safe direction: a garbled reply must not be able to
    reject a good fix by accident, and cannot approve anything at all.
    """
    for line in reversed((text or "").strip().splitlines()):
        line = line.strip().strip("`")
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        verdict = str(payload.get("verdict", "")).strip().lower()
        reason = " ".join(str(payload.get("reason", "")).split())[:120]
        if verdict in {"reject", "no_objection"}:
            return verdict, reason or "(no reason given)"
    return "", ""


# ── the ladder ───────────────────────────────────────────────────────────────


def verify_fix(
    finding: Finding,
    *,
    root: Path | str,
    proposed: str,
    rules_dir: Path | str,
    workdir: Path | str,
    trigger: Trigger | None = None,
    allow_execution: bool = False,
    config: ModelConfig | None = None,
    transport: Transport | None = None,
    test_timeout_s: int = DEFAULT_TEST_TIMEOUT_S,
) -> LadderVerdict:
    """Run the ladder. Stops at the first blocking failure.

    `allow_execution` must be set on purpose before layers 3 and 4 will run, the same
    guard as `--i-own-this`. With it off they report no evidence and the fix is not
    accepted - honest, because without running anything we have not proven a repair.

    `transport=None` means layer 5 is skipped entirely rather than attempted, which is
    how a caller says "deterministic layers only".
    """
    root = Path(root)
    workdir = Path(workdir)
    relative = str(finding.location.get("file") or "")
    if not relative:
        raise ValueError("the ladder needs a finding with a file location")

    original = (root / relative).read_text(encoding="utf-8")
    before, after = stage_trees(root, proposed, relative, workdir)

    layers: list[LayerResult] = []
    gaps: list[str] = []

    def record(result: LayerResult) -> bool:
        """Append, note any gap, and say whether the ladder may continue."""
        layers.append(result)
        if result.passed is None and not result.blocking:
            gaps.append(f"L{result.layer} {result.name}: {result.detail}")
        return not (result.passed is False or (result.passed is None and result.blocking))

    if not record(layer1_builds(after, relative)):
        return _finish(layers, gaps)

    l2, _fix_verdict = layer2_warning_gone(
        finding,
        original=original,
        proposed=proposed,
        rules_dir=rules_dir,
        workdir=workdir / "l2",
    )
    if not record(l2):
        return _finish(layers, gaps)

    if allow_execution:
        if not record(layer3_tests_pass(after, timeout_s=test_timeout_s)):
            return _finish(layers, gaps)
        l4, _outcomes = layer4_trigger_replay(trigger, before, after)
        if not record(l4):
            return _finish(layers, gaps)
    else:
        note = "execution was not authorised (allow_execution=False)"
        record(LayerResult(3, "tests pass", None, note, 0.0))
        record(LayerResult(4, "trigger replay", None, note, 0.0))
        return _finish(layers, gaps)

    if transport is not None:
        record(
            layer5_second_opinion(
                finding,
                original=original,
                proposed=proposed,
                config=config,
                transport=transport,
            )
        )
    return _finish(layers, gaps)


def _finish(layers: list[LayerResult], gaps: list[str]) -> LadderVerdict:
    """Acceptance is computed here and nowhere else."""
    blocked = [r for r in layers if r.passed is False or (r.passed is None and r.blocking)]
    accepted = not blocked
    stopped = layers[-1].layer if blocked else None
    return LadderVerdict(accepted=accepted, layers=layers, evidence_gaps=gaps, stopped_at=stopped)


def format_verdict(verdict: LadderVerdict) -> str:
    lines = [r.line() for r in verdict.layers]
    lines.append(("ACCEPTED  " if verdict.accepted else "REJECTED  ") + verdict.summary())
    return "\n".join(lines)


__all__ = [
    "JUDGE_PROMPT_VERSION",
    "LADDER_VERSION",
    "LadderVerdict",
    "LayerResult",
    "format_verdict",
    "has_test_suite",
    "layer1_builds",
    "layer2_warning_gone",
    "layer3_tests_pass",
    "layer4_trigger_replay",
    "layer5_second_opinion",
    "stage_trees",
    "verify_fix",
]
