"""The deliberately bad single agent. Built to be beaten.

Phase 5 of IMPLEMENTATION-PLAN.md, and the plan is blunt about it:

    Do not skip this. One agent, all roles, one conversation. This is our 10.7% - the
    comparison point. Without it, "we use five specialised workers" is marketing. With
    it, it is a measured improvement on our own data.

COHORT measured a single agent at 10.7% and five specialised roles at 46.7% on the same
work - 4.4x. We do not get to cite that number as if it were ours. Phase 6 has to beat
*this* file, on *our* findings, with the same model and the same tools, or the five-worker
design is decoration.

## What makes it bad, on purpose

Each of these is a real weakness, and each one is something Phase 6 fixes. They are listed
here rather than in a commit message because the next person will otherwise "improve" the
baseline and quietly destroy the comparison.

  1. **One conversation, all five roles.** Plan, Judge, Action, Progress and Summary are
     crammed into a single prompt. Nothing separates deciding what to do from doing it.
  2. **No constrained output.** The reply is free text and we fish a code block out of it.
     Phase 6's Judge returns exactly `{verdict, reason, confidence}` - a schema that narrow
     cannot carry an instruction even if the model is fooled.
  3. **One shot, no retry.** A truncated or malformed reply is simply a failure. That is
     the honest baseline: a harness with no recovery.
  4. **Whole file in, whole file out.** It does not scale past small files, it burns the
     context window, and it makes every fix a rewrite. Phase 6 works in diffs.
  5. **Untrusted source sits next to instructions with nothing between them.** The file
     being fixed is attacker-influenced data, and this prompt gives it the same standing
     as our own words. This is the prompt-injection surface IMPLEMENTATION-PLAN.md 8 names,
     and it is left open here so the baseline is a fair one.

## What is NOT bad about it, and must never become bad

Whether the fix worked is decided by `fixladder/fixcheck.py` - a re-scan and a parser, no
model. The agent proposes; deterministic code disposes. If a future version lets the model
report its own success rate, every number this project publishes becomes worthless.

The agent also never writes into the real tree. It returns a proposal. A human approves
every change to anything live, and that is enforced in `fixladder/ledger.py` rather than
requested here.

## Degrading rather than failing

If the model is unreachable the attempt comes back with `status="model_unavailable"` and
the run continues. Judgement is allowed to be missing; detection is not. That is
AGENTS.md convention 2, and it is why this module catches `ModelUnavailable` while letting
`SastUnavailable` through.
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from shutil import rmtree
from typing import Any

from fixladder.finding import Finding
from fixladder.fixcheck import FixVerdict, check_fix, symbols_for, syntax_ok
from fixladder.ledger import Actor, Ledger
from fixladder.model import (
    ModelConfig,
    ModelReply,
    ModelUnavailable,
    Transport,
    complete,
    requests_transport,
)
from fixladder.sast import SastUnavailable

AGENT_VERSION = "1"

# How the model is asked: (messages, config=..., transport=...) -> ModelReply.
ModelCall = Callable[..., ModelReply]

# Bumped whenever the wording below changes. It goes into Provenance, because a fix rate
# measured under one prompt cannot be compared with a rate measured under another.
PROMPT_VERSION = "phase5-single-v1"

LANGUAGE_BY_SUFFIX = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
}

# All five roles, one prompt, no separation. See the module docstring: this is the defect
# being measured, not an oversight.
SYSTEM_PROMPT = """\
You are a security engineer fixing one vulnerability in one file.

Do all of these jobs in a single reply, in this order:
PLAN: say in one line what you will change.
JUDGE: say in one line whether the reported problem is real.
ACTION: output the complete corrected file.
PROGRESS: say in one line what is now different.
SUMMARY: say in one line what a reviewer should check.

Rules for the ACTION section:
- Output the WHOLE file, not a fragment and not a diff.
- Put it in exactly one fenced code block.
- Keep every function and class that was there before. Do not delete code to silence
  the warning; a reviewer will reject that.
- Change as little as possible.
"""

USER_TEMPLATE = """\
File: {path}
Reported problem: {rule_id} at line {line} ({severity})
Why it was reported: {why}

Current contents of {path}:
```{language}
{source}
```

Fix the reported problem. Reply in the PLAN / JUDGE / ACTION / PROGRESS / SUMMARY format.
"""

_FENCE = re.compile(r"```[ \t]*([A-Za-z0-9_+-]*)[ \t]*\r?\n(.*?)```", re.DOTALL)


@dataclass
class FixAttempt:
    """One finding, one try, and everything it cost.

    Kept as a plain record rather than a Finding because it is a measurement of the
    agent, not evidence about the code. The ledger stores the state change; this stores
    how we got there.
    """

    finding_id: str
    rule_id: str
    path: str
    status: str
    accepted: bool = False
    verdict: FixVerdict | None = None
    proposal: str = ""
    detail: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_chars: int = 0
    seconds: float = 0.0
    truncated: bool = False
    blocks_seen: int = 0
    model: str = ""
    prompt_version: str = PROMPT_VERSION
    # Only a streamed call can time these. None means "not measured", never zero.
    first_reasoning_s: float | None = None
    first_answer_s: float | None = None

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "path": self.path,
            "status": self.status,
            "accepted": self.accepted,
            "detail": self.detail,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "reasoning_chars": self.reasoning_chars,
            "seconds": round(self.seconds, 2),
            "truncated": self.truncated,
            "blocks_seen": self.blocks_seen,
            "model": self.model,
            "prompt_version": self.prompt_version,
            "first_reasoning_s": _round_or_none(self.first_reasoning_s),
            "first_answer_s": _round_or_none(self.first_answer_s),
            "verdict": self.verdict.to_dict() if self.verdict else None,
        }


def _round_or_none(value: float | None) -> float | None:
    return None if value is None else round(value, 3)


@dataclass
class RunReport:
    """A whole pass over a set of findings. This is what E5 writes down."""

    attempts: list[FixAttempt] = field(default_factory=list)
    model: str = ""
    prompt_version: str = PROMPT_VERSION

    @property
    def accepted(self) -> list[FixAttempt]:
        return [a for a in self.attempts if a.accepted]

    @property
    def success_rate(self) -> float:
        return (len(self.accepted) / len(self.attempts)) if self.attempts else 0.0

    @property
    def total_tokens(self) -> int:
        return sum(a.total_tokens for a in self.attempts)

    @property
    def seconds(self) -> float:
        return sum(a.seconds for a in self.attempts)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for attempt in self.attempts:
            out[attempt.status] = out.get(attempt.status, 0) + 1
        return dict(sorted(out.items()))

    def accepted_ids(self) -> set[str]:
        return {a.finding_id for a in self.accepted}

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "prompt_version": self.prompt_version,
            "agent_version": AGENT_VERSION,
            "findings": len(self.attempts),
            "accepted": len(self.accepted),
            "success_rate": round(self.success_rate, 4),
            "total_tokens": self.total_tokens,
            "seconds": round(self.seconds, 2),
            "status_counts": self.counts(),
            "attempts": [a.to_dict() for a in self.attempts],
        }


# ── pulling code back out of free text ───────────────────────────────────────


def extract_code(reply: str, *, path: str, original: str) -> tuple[str, int]:
    """(code, number_of_fenced_blocks_seen). Empty code means we could not find any.

    Two steps, in this order:

    1. Fenced blocks. If several came back - a small model often shows an example first -
       take the longest, which is overwhelmingly the whole-file answer.
    2. If there are no fences at all, accept the bare reply ONLY if it parses in the
       file's language and still contains at least one symbol from the original.

    Step 2 is leniency, and leniency flatters a baseline, so it is bounded by two
    mechanical conditions rather than by taste. Without it we would be measuring markdown
    formatting ability; with it unbounded we would be measuring nothing at all.
    """
    blocks = [(lang, body) for lang, body in _FENCE.findall(reply or "")]
    if blocks:
        best = max((body for _, body in blocks), key=len)
        return best.strip("\n") + "\n", len(blocks)

    candidate = (reply or "").strip()
    if not candidate:
        return "", 0
    parsed, checkable, _ = syntax_ok(path, candidate)
    if parsed and checkable and (symbols_for(path, original) & symbols_for(path, candidate)):
        return candidate + "\n", 0
    return "", 0


def build_messages(finding: Finding, source: str, path: str) -> list[dict[str, str]]:
    """The whole conversation. One system message, one user message, nothing else."""
    language = LANGUAGE_BY_SUFFIX.get(Path(path).suffix.lower(), "")
    detail = finding.detail or {}
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": USER_TEMPLATE.format(
                path=path,
                rule_id=finding.rule_id,
                line=finding.location.get("line", "?"),
                severity=finding.severity,
                why=detail.get("why") or "(no description recorded)",
                language=language,
                source=source.rstrip("\n"),
            ),
        },
    ]


# ── one attempt ──────────────────────────────────────────────────────────────


def attempt_fix(
    finding: Finding,
    *,
    root: Path | str,
    rules_dir: Path | str,
    config: ModelConfig | None = None,
    transport: Transport = requests_transport,
    call: ModelCall = complete,
) -> FixAttempt:
    """Ask the model for a fix, then let deterministic code decide whether it is one.

    Never writes inside `root`. The proposal and both scans happen in a temporary tree
    that is removed before this returns.

    `call` is how the model is asked. It defaults to the plain `complete`; the benchmark
    passes a streaming call so that time to first token is recorded. It changes how the
    model is asked and never who judges the answer.
    """
    cfg = config or ModelConfig.from_env()
    rel = str(finding.location.get("file") or "")
    attempt = FixAttempt(
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        path=rel,
        status="pending",
        model=cfg.model,
    )

    if not rel:
        attempt.status = "no_file_location"
        attempt.detail = "this finding has no file location; the single agent only fixes files"
        return attempt

    target = Path(root) / rel
    if not target.is_file():
        attempt.status = "file_missing"
        attempt.detail = f"{rel} does not exist under {root}"
        return attempt

    original = target.read_text(encoding="utf-8")

    try:
        reply: ModelReply = call(
            build_messages(finding, original, rel), config=cfg, transport=transport
        )
    except ModelUnavailable as exc:
        # Fail OPEN. The finding stays un-triaged and the run continues.
        attempt.status = "model_unavailable"
        attempt.detail = str(exc)
        return attempt

    attempt.model = reply.model or cfg.model
    attempt.prompt_tokens = reply.prompt_tokens
    attempt.completion_tokens = reply.completion_tokens
    attempt.reasoning_chars = len(reply.reasoning)
    attempt.seconds = reply.seconds
    attempt.first_reasoning_s = reply.first_reasoning_s
    attempt.first_answer_s = reply.first_answer_s
    attempt.truncated = reply.truncated

    proposal, blocks = extract_code(reply.text, path=rel, original=original)
    attempt.blocks_seen = blocks
    if not proposal:
        attempt.status = "unparseable_reply"
        attempt.detail = (
            "no usable code came back"
            + (" (reply hit the token ceiling)" if reply.truncated else "")
            + (" (the model spent its budget on reasoning)" if reply.reasoning else "")
        )
        return attempt

    attempt.proposal = proposal

    work = Path(tempfile.mkdtemp(prefix="fixcheck-"))
    try:
        verdict = check_fix(
            finding,
            original=original,
            proposed=proposal,
            rules_dir=rules_dir,
            workdir=work,
            relative_path=rel,
        )
    finally:
        rmtree(work, ignore_errors=True)

    attempt.verdict = verdict
    attempt.accepted = verdict.accepted
    attempt.status = "fixed" if verdict.accepted else "rejected"
    attempt.detail = verdict.summary()
    return attempt


def run(
    findings: Sequence[Finding],
    *,
    root: Path | str,
    rules_dir: Path | str,
    config: ModelConfig | None = None,
    transport: Transport = requests_transport,
    call: ModelCall = complete,
    on_attempt: Callable[[int, int, FixAttempt], None] | None = None,
) -> RunReport:
    """One pass over a set of findings. `on_attempt(i, total, attempt)` for progress.

    No concurrency, on purpose. Phase 5 is measuring wall time per fix as a baseline, and
    a thread pool would turn that number into a measurement of the machine instead.
    """
    cfg = config or ModelConfig.from_env()
    report = RunReport(model=cfg.model)
    seen_server_model = False
    for index, finding in enumerate(findings, 1):
        attempt = attempt_fix(
            finding, root=root, rules_dir=rules_dir, config=cfg, transport=transport, call=call
        )
        report.attempts.append(attempt)
        # The server's own answer beats the name we asked for; record the first one.
        if not seen_server_model and attempt.status not in ("model_unavailable", "pending"):
            report.model = attempt.model or cfg.model
            seen_server_model = True
        if on_attempt is not None:
            on_attempt(index, len(findings), attempt)
    return report


# ── recording what happened ──────────────────────────────────────────────────


def record_attempt(ledger: Ledger, finding: Finding, attempt: FixAttempt) -> str:
    """Write the outcome into the ledger, with the right actor for each step.

    Two actors, on purpose:

      FOUND -> CONFIRMED      by a RULE. The re-scan in fixcheck saw the flaw on the
                              original file. That is deterministic evidence, so a rule
                              owns it - not the model, which merely agreed.
      CONFIRMED -> FIX_PROPOSED  by the MODEL, and only when deterministic code accepted
                              the patch. The actor names the exact model version, because
                              a verdict we cannot attribute to a version is not auditable.

    A rejected attempt leaves the finding at CONFIRMED. It still needs fixing; this try
    just did not work, and the lifecycle in ledger.py already says exactly that.

    Nothing here can reach DONE. Only a human may, and the ledger refuses anyone else.
    """
    current = ledger.current(finding.finding_id)
    if current is None:
        raise ValueError(f"{finding.finding_id} is not in the ledger; record_found it first")

    verified = attempt.verdict is not None and attempt.verdict.checks.get(
        "flaw_was_visible_before", False
    )
    if current.state == "FOUND" and verified:
        ledger.transition(
            finding.finding_id,
            "CONFIRMED",
            actor=Actor(kind="rule", name="fixladder.fixcheck", version="1"),
            evidence={"reason": "the rule fires on the current file contents"},
        )
        current = ledger.current(finding.finding_id)

    if attempt.accepted and current is not None and current.state == "CONFIRMED":
        ledger.transition(
            finding.finding_id,
            "FIX_PROPOSED",
            actor=Actor(kind="model", name=attempt.model or "unknown", version=AGENT_VERSION),
            evidence={
                "agent": "single",
                "prompt_version": attempt.prompt_version,
                "tokens": attempt.total_tokens,
                "accepted_by": "fixladder.fixcheck",
                "checks": attempt.verdict.to_dict() if attempt.verdict else {},
            },
        )

    final = ledger.current(finding.finding_id)
    return final.state if final else "UNKNOWN"


__all__ = [
    "AGENT_VERSION",
    "PROMPT_VERSION",
    "SYSTEM_PROMPT",
    "USER_TEMPLATE",
    "FixAttempt",
    "ModelUnavailable",
    "RunReport",
    "SastUnavailable",
    "attempt_fix",
    "build_messages",
    "extract_code",
    "record_attempt",
    "run",
]
