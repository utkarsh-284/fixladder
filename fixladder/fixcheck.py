"""Does a proposed fix actually fix it? Deterministic code decides. Never the model.

Phase 5 of IMPLEMENTATION-PLAN.md. This module is the reason Phase 5 is allowed to have
a model in it at all.

## Where this sits in the rule that overrides everything

    The model may guess freely inside the loop. Nothing leaves the loop as a finding
    until deterministic code has proved it.

The single agent in `fixladder/agent_single.py` writes a patch. It does not get a vote on
whether the patch is good. This file votes, using a re-scan and a parser, and it contains
no model call and no import of one. If you are ever tempted to pass a confidence score in
here, that is the mistake this architecture exists to prevent.

## What it checks, and what it deliberately does not

Five checks, all cheap and all mechanical:

  1. it is actually a change            - an empty or identical "fix" is not a fix
  2. it still parses                    - a patch that breaks the file is worse than the flaw
  3. the flaw stopped firing            - the finding's own rule is silent on the new text
  4. nothing new started firing         - no rule appears that was quiet before
  5. it did not simply delete the code  - a function removed, emptied, or the file gutted

These are **layers 1 and 2 of the five-layer ladder in IMPLEMENTATION-PLAN.md 4.3**, and
no more. What is missing is the expensive half: that the behaviour still works, that the
tests still pass, and that the original attack no longer succeeds. Phase 7 builds those.

Check 5 exists because of a measured result rather than a hunch. The AIxCC study found
automated patches that were semantically wrong up to **46%** of the time while passing
exactly the kind of checks 1-4 are. The cheapest way to make a scanner stop complaining
is to delete the code it complains about, and a success criterion that cannot tell that
apart from a fix would flatter every number this project publishes. So a fix that removes
a function - or keeps its name and empties its body - is rejected, by name, with the
reason recorded.

Check 5 is a floor, not a solution. A patch can still be wrong in ways nothing here sees.
That is the honest limit of Phase 5, and the eval prints it.

## Why a re-scan and not a diff inspection

Because the scanner is the same authority that reported the finding in the first place.
If the rule that fired no longer fires on the new text, that is a fact about the same
tool, not a second opinion we have to reconcile. It also means every new rule we add to
`rules/` strengthens both detection and verification at once.
"""

from __future__ import annotations

import ast
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from fixladder.finding import Finding
from fixladder.sast import SastUnavailable, scan_source

CHECKER_VERSION = "1"

# Below this fraction of the original non-blank lines, we call the file gutted even if
# every named function survived. Chosen to be forgiving: a real fix usually changes a line
# or two, so losing more than a third of the file is a different kind of event.
GUTTED_LINE_RATIO = 0.65


@dataclass(frozen=True)
class FixVerdict:
    """Why a fix was accepted or refused, in terms a human can check.

    `accepted` is the only field the agent is allowed to act on, and it is computed here
    from the checks below - never supplied, exactly like `Finding.finding_id`.
    """

    accepted: bool
    checks: dict[str, bool]
    reasons: list[str] = field(default_factory=list)
    still_firing: list[str] = field(default_factory=list)
    new_rules: list[str] = field(default_factory=list)
    removed_symbols: list[str] = field(default_factory=list)
    lines_before: int = 0
    lines_after: int = 0
    syntax_checked: bool = True

    def to_dict(self) -> dict[str, object]:
        return {
            "accepted": self.accepted,
            "checks": dict(sorted(self.checks.items())),
            "reasons": list(self.reasons),
            "still_firing": list(self.still_firing),
            "new_rules": list(self.new_rules),
            "removed_symbols": list(self.removed_symbols),
            "lines_before": self.lines_before,
            "lines_after": self.lines_after,
            "syntax_checked": self.syntax_checked,
            "checker_version": CHECKER_VERSION,
        }

    def summary(self) -> str:
        if self.accepted:
            return "accepted"
        return "rejected: " + "; ".join(self.reasons)


# ── language-specific bits, kept small and honest about their limits ──────────


def _non_blank_lines(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.strip())


def python_symbols(text: str) -> set[str]:
    """Top-level and nested function and class names, via the real parser."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return set()
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    }


def _is_stub(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Does this function do nothing? `pass`, `...`, a bare docstring, `return None`."""
    body = list(node.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        if isinstance(body[0].value.value, str):  # a docstring, not behaviour
            body = body[1:]
    if not body:
        return True
    return all(
        isinstance(stmt, ast.Pass)
        or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant))
        or (isinstance(stmt, ast.Return) and (stmt.value is None or _is_none(stmt.value)))
        for stmt in body
    )


def _is_none(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def python_stubs(text: str) -> set[str]:
    """Names of functions whose body does nothing.

    Used only to compare before with after. A function that was already empty is
    uninteresting; a function that BECAME empty is the second AIxCC trap - the code path
    is gone, so the rule has nothing left to fire on and the scanner reports success.
    """
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return set()
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _is_stub(node)
    }


# Regex rather than a parser, because we are not shipping a JavaScript parser for this.
# It catches the declaration forms our corpus and most application code use, and it is
# used only to detect DELETION - a missed name makes us more permissive, never less
# accurate about a fix we accept.
_JS_SYMBOL = re.compile(
    r"(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:async\s*)?(?:function|\())"
)


def js_symbols(text: str) -> set[str]:
    return {name for match in _JS_SYMBOL.finditer(text) for name in match.groups() if name}


def _newly_stubbed(path: str, original: str, proposed: str) -> set[str]:
    """Functions that survived by name but lost their body. Python only, by design."""
    if Path(path).suffix.lower() != ".py":
        return set()
    survived = python_symbols(original) & python_symbols(proposed)
    return (python_stubs(proposed) - python_stubs(original)) & survived


def symbols_for(path: str, text: str) -> set[str]:
    suffix = Path(path).suffix.lower()
    if suffix == ".py":
        return python_symbols(text)
    if suffix in {".js", ".jsx", ".mjs", ".cjs"}:
        return js_symbols(text)
    return set()


def syntax_ok(path: str, text: str) -> tuple[bool, bool, str]:
    """(parsed_cleanly, we_were_able_to_check, detail).

    The middle value matters. A language we cannot parse here is reported as UNCHECKED,
    not as passing. Silently treating "could not check" as "fine" is the same mistake as
    a scanner returning an empty list when it failed to run.
    """
    suffix = Path(path).suffix.lower()
    if suffix == ".py":
        try:
            ast.parse(text)
        except SyntaxError as exc:
            return False, True, f"python syntax error at line {exc.lineno}: {exc.msg}"
        return True, True, "parses as python"
    if suffix in {".js", ".jsx", ".mjs", ".cjs"}:
        node = shutil.which("node")
        if node is None:
            return True, False, "node is not installed; javascript syntax was NOT checked"
        proc = subprocess.run(  # noqa: S603 - fixed binary, no shell
            [node, "--check", "-"], input=text, capture_output=True, text=True, timeout=60
        )
        if proc.returncode != 0:
            first = (proc.stderr or "").strip().splitlines()
            return False, True, f"node rejected it: {first[0] if first else 'syntax error'}"
        return True, True, "parses as javascript"
    return True, False, f"no syntax checker for {suffix or 'this file type'}"


# ── the verdict ──────────────────────────────────────────────────────────────


def check_fix(
    finding: Finding,
    *,
    original: str,
    proposed: str,
    rules_dir: Path | str,
    workdir: Path | str,
    relative_path: str | None = None,
) -> FixVerdict:
    """Judge one proposed replacement of one file.

    `workdir` must be an empty directory the caller owns. Both versions of the file are
    written under it and scanned there, so the real tree is never touched: a fix is a
    proposal until a human approves it, and this function must not be the thing that
    quietly applies one.

    Raises SastUnavailable if the scanner cannot run. We do not guess a verdict when the
    authority that produced the finding is unreachable - that is the fail-closed half of
    AGENTS.md convention 2, and the reason this raises while the model layer degrades.
    """
    rel = relative_path or str(finding.location.get("file") or "")
    if not rel:
        raise ValueError("the finding has no file location; fixcheck needs one")

    work = Path(workdir)
    before_dir = work / "before"
    after_dir = work / "after"
    for directory, text in ((before_dir, original), (after_dir, proposed)):
        target = directory / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    before = scan_source(before_dir, asset_id=finding.asset_id, rules_dir=rules_dir, paths=[rel])
    after = scan_source(after_dir, asset_id=finding.asset_id, rules_dir=rules_dir, paths=[rel])

    rules_before = {f.rule_id for f in before.findings}
    rules_after = {f.rule_id for f in after.findings}

    checks: dict[str, bool] = {}
    reasons: list[str] = []

    # 0. sanity: could we even measure this? If the rule does not fire on the ORIGINAL,
    # the flaw we are asked to fix is not visible to us and any verdict is meaningless.
    checks["flaw_was_visible_before"] = finding.rule_id in rules_before
    if not checks["flaw_was_visible_before"]:
        reasons.append(
            f"{finding.rule_id} does not fire on the original file, so nothing here "
            "can be measured (wrong file, wrong ruleset, or the flaw was already gone)"
        )

    # 1. it is actually a change
    checks["is_a_change"] = bool(proposed.strip()) and proposed.strip() != original.strip()
    if not proposed.strip():
        reasons.append("the proposed file is empty")
    elif proposed.strip() == original.strip():
        reasons.append("the proposal is identical to the original")

    # 2. it still parses
    parsed, was_checkable, syntax_detail = syntax_ok(rel, proposed)
    checks["still_parses"] = parsed
    if not parsed:
        reasons.append(syntax_detail)

    # 3. the flaw stopped firing
    checks["flaw_gone"] = finding.rule_id not in rules_after
    if not checks["flaw_gone"]:
        reasons.append(f"{finding.rule_id} still fires after the change")

    # 4. nothing new started firing
    appeared = sorted(rules_after - rules_before)
    checks["no_new_flaws"] = not appeared
    if appeared:
        reasons.append(f"the change introduced {', '.join(appeared)}")

    # 5. it did not simply delete the code
    gone = sorted(symbols_for(rel, original) - symbols_for(rel, proposed))
    lines_before = _non_blank_lines(original)
    lines_after = _non_blank_lines(proposed)
    shrank = lines_before > 0 and lines_after < lines_before * GUTTED_LINE_RATIO
    # A function that survived by name but lost its body. Python only: reading a body out
    # of JavaScript with a regex is guesswork, and a wrong rejection is its own damage.
    stubbed = sorted(_newly_stubbed(rel, original, proposed))
    checks["not_gutted"] = not gone and not shrank and not stubbed
    if gone:
        reasons.append(f"the change deleted {', '.join(gone)} rather than fixing it")
    elif stubbed:
        reasons.append(
            f"the change emptied the body of {', '.join(stubbed)} - the code path is gone, "
            "so the rule has nothing left to fire on"
        )
    elif shrank:
        reasons.append(
            f"the file shrank from {lines_before} to {lines_after} non-blank lines, "
            "which is deletion rather than repair"
        )

    return FixVerdict(
        accepted=all(checks.values()),
        checks=checks,
        reasons=reasons,
        still_firing=sorted(rules_after),
        new_rules=appeared,
        removed_symbols=gone,
        lines_before=lines_before,
        lines_after=lines_after,
        syntax_checked=was_checkable,
    )


__all__ = [
    "CHECKER_VERSION",
    "GUTTED_LINE_RATIO",
    "FixVerdict",
    "SastUnavailable",
    "check_fix",
    "js_symbols",
    "python_stubs",
    "python_symbols",
    "symbols_for",
    "syntax_ok",
]
