"""Change requests and evidence bundles. The only path to production runs through here.

Phase 9 of IMPLEMENTATION-PLAN.md, and stage 5 of the architecture in §4:

    HAND OVER - human
    Change request + evidence bundle + ledger entry
    A person approves. There is no other path to production

**Done when: a reviewer can approve or reject from the bundle without opening the code.**

That sentence is the whole specification, and it has a sharp consequence: anything the
reviewer needs must be IN the bundle. A path is not evidence. "See the ladder output" is
not evidence. The diff goes in, the attack goes in, every layer's verdict goes in, and so
does everything we did not check.

## Three rules this module obeys

**1. Nothing here is written by a model.** A bundle is evidence, and a model-written
argument for why a fix is good is a sales pitch with a machine's confidence. Every line
below is assembled from recorded facts - the ladder's verdicts, the trigger's evidence,
the ledger's history. Where a model DID contribute (the patch itself, the layer 5
opinion) the bundle says so and names the model version.

**2. A gap is printed, never omitted.** If layer 3 could not run, the bundle says layer 3
could not run. The temptation is to show four green rows and quietly drop the fifth,
which produces a document that is true in every particular and misleading as a whole.

**3. A bundle never carries a secret.** The diff for a leaked-credential finding would
contain the credential, and the bundle is the one artefact designed to be copied into a
ticket, an email and a chat. Those findings get a redacted change summary instead of the
patch, and the bundle says why.

## Who the reviewer is, and what that changes

**The people who will use this harness are the people who do not know security.** That is
why they would buy it. A bundle that asks "is this change proportionate?" is asking an
expert's question of a reader who is not one - and a reader who cannot answer a question
approves it.

So the document does not ask them to judge the security. It asks them about their own
product, which they know and we never will:

    "This change will now reject names like O'Brien and Anne-Marie. Is that all right?"

`fixladder/behaviour.py` produces that by running the old and the new code over ordinary,
non-attack inputs and reporting every place they disagree. What the harness can show is
WHAT changed. Whether the change is acceptable is a fact about their business, and the
honest division is that we ask and they answer.

Showing the difference turned out not to be enough on its own. The first reader who tried
it could see that three names were refused and still could not say whether that was
acceptable, because nothing in the document said what the flaw had been or what a correct
repair is supposed to look like - only the scanner's own sentence, which is written for
somebody who already knows. `fixladder/plainly.py` supplies that half: hand-written,
version-controlled, identical on every run, and never generated. Its `a_good_fix` line is
the one that makes the table legible, because it says what ought to be true of ordinary
inputs afterwards, which is exactly the thing the reader can then check for themselves.

## Why the machine's verdict is not the headline

An earlier version opened with "Ready for approval" and a table of PASS. That is the
machine telling the reader the answer before they have seen the question, and it makes
rubber-stamping the path of least resistance. The verdict is still in the document,
below the thing the reviewer is actually for.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from fixladder.finding import Finding
from fixladder.ladder import LadderVerdict, LayerResult
from fixladder.plainly import plain_for

BUNDLE_VERSION = "1"

# Findings whose evidence would itself be the secret. For these the patch is summarised,
# never inlined - a bundle is made to be pasted into a ticket, and a ticket is forever.
REDACTED_SOURCES = frozenset({"secrets"})

LAYER_MARK = {True: "PASS", False: "FAIL", None: "NOT PROVEN"}


def _what_moved(before: str, after: str) -> str:
    """One phrase saying what KIND of change this is.

    Derived from the shape of the two outcomes, never from reading the code. The kind is
    what a non-expert needs first: "used to work, now refused" is a decision they can make
    about their own users, where `rejected: ValueError: invalid name` is a thing to
    recognise rather than to judge.
    """
    was_refused, now_refused = before.startswith("rejected:"), after.startswith("rejected:")
    if now_refused and not was_refused:
        return "worked before, refused now"
    if was_refused and not now_refused:
        return "was refused before, accepted now"
    if before.startswith("did nothing") != after.startswith("did nothing"):
        return "the code stopped doing something it used to do"
    return "still works, but does something different"


def _both_now(shared: str) -> str:
    """What a collapsed pair now has in common, as a phrase about two things.

    Reusing the singular wording produced "both it gives back a 64-character value",
    which is the sort of sentence a reader stops to parse - and every second spent
    parsing the document is a second not spent judging the change.
    """
    if shared.startswith("rejected:"):
        return "both are refused"
    if shared.startswith("runs: "):
        return f"both run — `{_short(shared).removeprefix('runs: ')}`"
    if shared.startswith("requests "):
        return f"both request — `{_short(shared).removeprefix('requests ')}`"
    if shared.startswith("returned "):
        return f"both give back {_short(shared).removeprefix('returned ')}"
    if shared.startswith("did nothing"):
        return "neither does anything"
    if not shared:
        return "both do the same thing"
    return f"both ask the database — `{_short(shared)}`"


def _in_words(outcome: str) -> str:
    """One outcome, said rather than shown.

    The raw form is kept alongside, because a developer reading over the reviewer's
    shoulder needs the exact query and the exact error, and dropping it to make the page
    friendlier would trade a fact for a feeling.
    """
    flat = _short(outcome)
    if outcome.startswith("rejected:"):
        return f"the code refuses it and stops — `{flat.removeprefix('rejected: ')}`"
    if outcome.startswith("runs: "):
        return f"the computer is told to run — `{flat.removeprefix('runs: ')}`"
    if outcome.startswith("requests "):
        return f"a request goes out to — `{flat.removeprefix('requests ')}`"
    if outcome.startswith("returned "):
        return f"it gives back {flat.removeprefix('returned ')}"
    if outcome.startswith("did nothing"):
        return "nothing happens at all"
    return f"the database is asked — `{flat}`"


def _short(text: str) -> str:
    """One value on one line, short enough to read at a glance.

    It used to escape pipes as well, because this section was a Markdown table and a raw
    pipe inside a value split the row into extra columns. The section is now a list, and
    every value is inside backticks - where a backslash is NOT an escape but a character.
    Escaping here would print `a\\|b` at a reader whose input was `a|b`.
    """
    flat = " ".join(str(text).split())
    return flat if len(flat) <= 70 else flat[:67] + "..."


# Durations that vary between identical runs. A bundle is an audit record: two records of
# the same decision must be byte-identical, or diffing two change requests shows noise and
# re-rendering one looks like a change. How long the tests took is telemetry, not evidence
# about the fix - "1 passed" is the fact, "in 0.02s" is not.
#
# Found by this module's own determinism check, which failed intermittently: pytest
# reported 0.02s on one run and 0.03s on the next.
_DURATION = re.compile(r"\bin \d+\.\d+s\b")


def stable(detail: str) -> str:
    """A layer detail with run-to-run timing removed, so the document is reproducible."""
    return _DURATION.sub("in <duration>", detail or "")


def make_bundle_id(finding_id: str, proposed: str) -> str:
    """Identify the CHANGE, not just the finding it answers.

    The finding prefix keeps bundles for one weakness sorting together, which is what a
    human wants when several attempts exist. The suffix is the proposed content, because
    two competing fixes for the same finding are two different things to approve.

    An earlier version used the finding id alone and collapsed ten distinct bundles in
    the Phase 9 review pack onto four ids - the grader keys its answers on this, so the
    human review would have been scored against the wrong cases.
    """
    change = hashlib.sha256((proposed or "").encode("utf-8")).hexdigest()[:4]
    return f"CR-{finding_id[:8]}-{change}"


@dataclass
class ChangeRequest:
    """One proposed change, everything that proves it, and everything that does not.

    Built from recorded facts only. `to_markdown()` is what a human reads; `to_dict()` is
    what a machine stores. Neither invents anything the other does not have.
    """

    finding: Finding
    verdict: LadderVerdict | None = None
    original: str = ""
    proposed: str = ""
    path: str = ""
    model: str = ""
    prompt_version: str = ""
    trigger_before: str = ""
    trigger_after: str = ""
    behaviour: Any = None  # a BehaviourDiff, when ordinary inputs could be compared
    history: list[dict[str, Any]] = field(default_factory=list)
    created_at: str = ""
    bundle_id: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat(timespec="seconds")
        if not self.bundle_id:
            self.bundle_id = make_bundle_id(self.finding.finding_id, self.proposed)
        if not self.path:
            self.path = str(self.finding.location.get("file") or "")

    # ── what the reviewer is being asked ─────────────────────────────────────

    @property
    def redacted(self) -> bool:
        return self.finding.source in REDACTED_SOURCES

    @property
    def accepted(self) -> bool:
        """Did the ladder accept it? A bundle can exist for a REJECTED fix too."""
        return bool(self.verdict and self.verdict.accepted)

    def diff(self) -> str:
        """The change itself. Unified diff, inline, because a path is not evidence."""
        if self.redacted:
            return ""
        if not self.original and not self.proposed:
            return ""
        return "".join(
            difflib.unified_diff(
                self.original.splitlines(keepends=True),
                self.proposed.splitlines(keepends=True),
                fromfile=f"a/{self.path}",
                tofile=f"b/{self.path}",
                n=3,
            )
        )

    def change_summary(self) -> str:
        """A line-count summary, used when the diff itself cannot be shown."""
        before = self.original.splitlines()
        after = self.proposed.splitlines()
        added = sum(1 for line in difflib.ndiff(before, after) if line.startswith("+ "))
        removed = sum(1 for line in difflib.ndiff(before, after) if line.startswith("- "))
        return f"{added} line(s) added, {removed} removed, in {self.path}"

    def _plain_lines(self) -> list[str]:
        """What was wrong, for somebody who has never heard of it.

        This comes FIRST, before the identifiers and the severity, because a reader who
        does not know what the flaw is cannot use any of them. The rule id and the line
        number are for the record; they are not the explanation, and an earlier version of
        this document presented them as though they were.
        """
        copy = plain_for(self.finding.rule_id)
        if copy is None:
            return [
                "",
                "## What was wrong",
                "",
                f"**No plain-English explanation has been written for "
                f"`{self.finding.rule_id}` yet.** The scanner's own words are below, and "
                "they are written for somebody who already knows the subject. If you "
                "cannot tell from them what this change is for, say so and turn it down - "
                "that is a fault in this document, not in you.",
                "",
            ]
        return [
            "",
            "## What was wrong",
            "",
            f"**{copy.headline}**",
            "",
            copy.everyday,
            "",
            f"**If nothing is done:** {copy.if_ignored}",
            "",
            f"**What a proper fix looks like:** {copy.a_good_fix}",
            "",
        ]

    def _behaviour_lines(self) -> list[str]:
        """The section a non-expert can actually act on: what else this change does.

        Placed before the machine's verdict on purpose. A reader who has just been shown
        five green rows is no longer reading critically.
        """
        diff = self.behaviour
        if diff is None:
            return []

        lines = ["", "## What else this change does", ""]
        if not diff.usable:
            lines += [
                "**We could not check this.** Ordinary inputs were not run against the "
                "old and new code, so nothing below rules out a change in behaviour.",
                "",
                f"- {diff.error}",
            ]
            return lines

        if diff.clean:
            lines += [
                f"Nothing. All {diff.checked} ordinary inputs we tried behave exactly as "
                "they did before — same queries, same results, same errors.",
                "",
                "That is what a well-scoped security fix looks like: the attack stops "
                "working and nothing else moves.",
            ]
            return lines

        # Deliberately NOT "this change does more than fix the flaw". Sometimes the
        # difference IS the fix - a stronger password hash produces different values by
        # design - and a reader told otherwise would reject a good fix, which is the same
        # false alarm this section exists to prevent, pointed the other way.
        lines += [
            "**Ordinary inputs behave differently now.** We ran everyday inputs — not "
            "attacks — through the old and the new code. Here is where they disagree.",
            "",
            "Some of these differences are the repair itself, and some are the change "
            "doing something extra. **What a proper fix looks like**, above, says which "
            "to expect for this kind of flaw - read the two together.",
            "",
            "Only you can say whether what is left is acceptable, because that is a "
            "question about your product rather than about security.",
        ]

        if diff.changed:
            lines += ["", "### Inputs that behave differently now", ""]
            for value, before, after in diff.changed[:12]:
                lines += [
                    f"**`{_short(value)}` — {_what_moved(before, after)}**",
                    "",
                    f"- Before: {_in_words(before)}",
                    f"- Now: {_in_words(after)}",
                    "",
                ]
            if len(diff.changed) > 12:
                lines += [f"_...and {len(diff.changed) - 12} more._", ""]

        if diff.collapsed:
            lines += [
                "",
                "### Two different inputs now give the same answer",
                "",
                "Each pair below used to produce different results and now produces the "
                "same one. Whatever told them apart has been lost - which matters most "
                "when telling them apart was the point.",
                "",
            ]
            lines += [
                f"- `{_short(a)}` and `{_short(b)}` — {_both_now(shared)}"
                for a, b, shared in diff.collapsed[:8]
            ]

        return lines

    def gaps(self) -> list[str]:
        """Everything we did NOT establish. Printed in the bundle, never dropped.

        A reviewer approving on four green layers while the fifth quietly did not run is
        being misled by a document in which every individual statement is true.
        """
        out: list[str] = []
        if self.verdict is None:
            out.append("The verification ladder was not run at all for this change.")
            return out

        for layer in self.verdict.layers:
            if layer.passed is None:
                out.append(f"L{layer.layer} {layer.name}: {layer.detail}")

        covered = {layer.layer for layer in self.verdict.layers}
        for number, name in (
            (1, "builds"),
            (2, "warning gone"),
            (3, "tests pass"),
            (4, "trigger replay"),
            (5, "second opinion"),
        ):
            if number not in covered:
                out.append(f"L{number} {name}: never reached")

        if self.finding.reachable is None:
            out.append(
                "Reachability was not computed: we know the flaw is present, not that a "
                "user can get to it."
            )
        return out

    # ── rendering ────────────────────────────────────────────────────────────

    def to_markdown(self) -> str:
        finding = self.finding
        location = finding.location
        where = self.path or f"{location.get('package', '')} {location.get('version', '')}".strip()

        lines = [
            f"# {self.bundle_id}: {finding.rule_id}",
            "",
            # Neutral when the checks passed - the machine must not tell the reader the
            # answer before they have seen the question. LOUD when they failed, because
            # "the automated checks rejected this" is information they genuinely need and
            # would have no other way to get.
            (
                f"**Awaiting your decision** · {finding.severity} severity · `{where}`"
                if self.accepted
                else f"**NOT approved by the checks** · {finding.severity} severity · `{where}`"
            ),
            "",
            "**Should this change go in?**",
            "",
            "The automated checks are below, and they only answer one question: is the "
            "security flaw gone. They cannot tell you whether the change is a good idea "
            "for your product. That is what you are here for, and the next section is "
            "the evidence for it.",
            "",
            "You should not need to open the code.",
            "",
            *self._plain_lines(),
            "## The details, for the record",
            "",
            f"- **Finding**: `{finding.rule_id}` ({finding.source})",
            f"- **Where**: `{where}`"
            + (f" line {location['line']}" if location.get("line") else ""),
            f"- **Why it was reported**: {(finding.detail or {}).get('why') or '(not recorded)'}",
            f"- **Severity**: {finding.severity}",
        ]
        if finding.detail.get("fixed_in"):
            lines.append(f"- **Upstream fix**: {finding.detail['fixed_in']}")
        if finding.detail.get("aliases"):
            lines.append(f"- **Also known as**: {', '.join(finding.detail['aliases'][:6])}")
        lines.append(
            "- **Reachable?** "
            + {True: "yes", False: "no", None: "**not computed** - see gaps below"}[
                finding.reachable
            ]
        )

        lines += ["", "## The change", ""]
        if self.redacted:
            lines += [
                "**The patch is withheld from this bundle on purpose.**",
                "",
                f"This is a `{finding.source}` finding, so the diff would contain the "
                "credential itself, and a bundle is made to be pasted into tickets and "
                "chat. Review the change in the branch instead.",
                "",
                f"- {self.change_summary()}",
            ]
        elif self.diff():
            lines += ["```diff", self.diff().rstrip("\n"), "```"]
        else:
            lines.append("_No change was proposed._")

        lines += self._behaviour_lines()

        lines += ["", "## What the automated checks proved", ""]
        if self.verdict is None:
            lines.append("**Nothing. The verification ladder was not run.**")
        else:
            lines += ["| Layer | Result | Detail |", "|---|---|---|"]
            for layer in self.verdict.layers:
                detail = stable(layer.detail).replace("|", "\\|")[:160]
                lines.append(
                    f"| L{layer.layer} {layer.name} | **{LAYER_MARK[layer.passed]}** | {detail} |"
                )

        if self.trigger_before or self.trigger_after:
            lines += [
                "",
                "### The attack, before and after",
                "",
                "This is the specific thing an attacker could do, re-run against the patched code.",
                "",
                f"- **Before the fix**: {self.trigger_before or '(not recorded)'}",
                f"- **After the fix**: {self.trigger_after or '(not recorded)'}",
            ]

        gaps = self.gaps()
        lines += ["", "## What we did NOT check", ""]
        if gaps:
            lines += [f"- {gap}" for gap in gaps]
        else:
            lines.append("- Every layer of the ladder ran and reported a verdict.")
        lines += [
            "",
            "A machine proved the attack stops working. It cannot tell you whether this "
            "change is *proportionate* - whether the upgrade is too large for the risk, "
            "whether tightened behaviour breaks a caller, whether this belongs in this "
            "release. That judgement is why you are reading this.",
        ]

        lines += ["", "## Provenance", "", "| | |", "|---|---|"]
        prov = finding.provenance
        for label, value in (
            ("Bundle", f"{self.bundle_id} (format {BUNDLE_VERSION})"),
            ("Created", self.created_at),
            ("Finding id", finding.finding_id),
            ("Scanner", f"{prov.scanner} {prov.scanner_version}"),
            ("Ruleset", prov.ruleset_hash or "n/a"),
            ("Patch written by", self.model or "not recorded"),
            ("Prompt version", self.prompt_version or "n/a"),
        ):
            if value:
                lines.append(f"| {label} | `{value}` |")

        if self.history:
            lines += [
                "",
                "### How this finding got here",
                "",
                "| When | State | Actor |",
                "|---|---|---|",
            ]
            for event in self.history:
                actor = event.get("actor") or {}
                lines.append(
                    f"| {event.get('at', '')[:19]} | {event.get('to_state', '')} "
                    f"| {actor.get('kind', '')}: {actor.get('name', '')} |"
                )

        lines += [
            "",
            "## Your decision",
            "",
            "- [ ] **Approve** - merge this change",
            "- [ ] **Reject** - and say why, so the next attempt is better",
            "",
            "Nothing reaches production without a person ticking the first box. The ledger "
            "refuses a `DONE` from anything that is not a human, so this is enforced rather "
            "than requested.",
            "",
        ]
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "bundle_version": BUNDLE_VERSION,
            "created_at": self.created_at,
            "accepted_by_checks": self.accepted,
            "redacted": self.redacted,
            "finding": self.finding.to_dict(),
            "path": self.path,
            "diff": self.diff(),
            "change_summary": self.change_summary(),
            "verdict": self.verdict.to_dict() if self.verdict else None,
            "trigger_before": self.trigger_before,
            "trigger_after": self.trigger_after,
            "behaviour": self.behaviour.to_dict() if self.behaviour else None,
            "gaps": self.gaps(),
            "model": self.model,
            "prompt_version": self.prompt_version,
            "history": list(self.history),
        }


# ── building one ─────────────────────────────────────────────────────────────


def build(
    finding: Finding,
    *,
    verdict: LadderVerdict | None = None,
    original: str = "",
    proposed: str = "",
    model: str = "",
    prompt_version: str = "",
    trigger_before: str = "",
    trigger_after: str = "",
    behaviour: Any = None,
    ledger: Any = None,
) -> ChangeRequest:
    """Assemble a change request from recorded facts. Nothing here is generated prose.

    `ledger` is optional; when given, the finding's full history is pulled in so the
    bundle carries how it got here as well as what it is.
    """
    history: list[dict[str, Any]] = []
    if ledger is not None:
        try:
            history = [event.to_dict() for event in ledger.history(finding.finding_id)]
        except Exception:  # noqa: BLE001 - a missing history is a gap, not a failure
            history = []

    return ChangeRequest(
        finding=finding,
        verdict=verdict,
        original=original,
        proposed=proposed,
        model=model,
        prompt_version=prompt_version,
        trigger_before=trigger_before,
        trigger_after=trigger_after,
        behaviour=behaviour,
        history=history,
    )


def build_from_layers(finding: Finding, layers: list[LayerResult], **kwargs: Any) -> ChangeRequest:
    """Convenience for callers holding raw layer results rather than a LadderVerdict."""
    blocked = [r for r in layers if r.passed is False or (r.passed is None and r.blocking)]
    verdict = LadderVerdict(accepted=not blocked, layers=list(layers))
    return build(finding, verdict=verdict, **kwargs)


def write(request: ChangeRequest, directory: Any) -> Any:
    """Write the bundle as markdown and json, side by side, named by bundle id."""
    from pathlib import Path

    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    markdown = target / f"{request.bundle_id}.md"
    markdown.write_text(request.to_markdown(), encoding="utf-8")
    (target / f"{request.bundle_id}.json").write_text(
        json.dumps(request.to_dict(), indent=2), encoding="utf-8"
    )
    return markdown


__all__ = [
    "BUNDLE_VERSION",
    "LAYER_MARK",
    "REDACTED_SOURCES",
    "ChangeRequest",
    "build",
    "make_bundle_id",
    "stable",
    "build_from_layers",
    "write",
]
