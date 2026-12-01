"""What else did this change do? Ordinary inputs, before and after, side by side.

Phase 9's second half, and it exists because of a product fact rather than a technical one:

    The people who will use this harness are the people who do NOT know security.
    That is why they would buy it.

A bundle that asks "is this change proportionate?" is asking an expert's question of a
reader who is not an expert. They cannot answer it, and a reader who cannot answer
rubber-stamps. This module turns that question into one anybody can answer, by asking it
about their own product instead of about security:

    "This change will now reject names like O'Brien and Anne-Marie. Is that all right?"

Nobody needs to understand SQL injection to answer that. They need to know their own
users, which they do and we never will.

## Attack payloads prove the flaw is gone. Ordinary inputs show what else moved

`fixladder/triggers.py` feeds a function the worst input it can think of and checks the
flaw stops firing. This feeds the same function *boring* input - the values a real user
sends on a Tuesday - and reports every place the old and new code disagree.

The two are the same machinery pointed in opposite directions, and they answer different
questions. Layer 4 asks "is it still exploitable?". This asks "does it still work?".

## Comparing behaviour, not implementation

The naive comparison is useless here: a correct SQL fix changes the query text by
construction, so "the SQL differs" fires on every good fix and tells the reviewer nothing.

So a sink observation is **normalised to its effect** before comparing. A parameterised
query has its bound values substituted back in; an argv list is joined the way a shell
would read it. After that:

  - `"... n = '" + name + "'"`  and  `"... n = ?", (name,)`   look IDENTICAL - and they
    are, which is exactly why one is a good fix;
  - `"... n LIKE ?"`  and  `"... n = ? LIMIT 1"`  look DIFFERENT - and they are, which is
    exactly what a reviewer needs to see.

Parameterisation becomes invisible. Changes of meaning stay visible.

## Two kinds of difference, because they mean different things

**Changed** - the same input produces a different outcome than it used to. Straightforward.

**No longer distinguishes** - two inputs that used to produce different results now
produce the same one. This is the quieter and more dangerous kind. Upgrading a password
hash from md5 to sha256 changes every digest, so "changed" fires on everything and says
nothing; but if the change also lowercases the input, `Secret123` and `secret123` collide
where they did not before, and that single row is the whole finding.

## Nothing dangerous runs, same as the probes

Every sink is replaced before the file loads. We record what arrived; we never execute it.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

BEHAVIOUR_VERSION = "1"
DEFAULT_TIMEOUT_S = 60

# Longer than this and a returned value is summarised rather than printed. Set below the
# length of an md5 hex (32) so that every digest is summarised the same way; see _run_one.
OPAQUE_VALUE_CHARS = 24

# Ordinary values a real user sends. Deliberately NOT attack payloads: the point is to
# show the reviewer what happens to their own traffic, not to the attacker's.
#
# The awkward ones are deliberate and each has caught something in the wild somewhere:
# apostrophes and hyphens in names, non-ASCII, spaces, case that matters.
BENIGN_INPUTS: dict[str, tuple[str, ...]] = {
    "query": ("bob", "O'Brien", "Anne-Marie", "Zoe Ball", "李雷", "user123"),
    "command": ("example.com", "192.168.1.10", "db-server.internal", "host1"),
    "evaluate": ("1 + 1", "[1, 2, 3]", '{"a": 1}', "'hello'", "42"),
    "digest": ("Secret123", "secret123", "CorrectHorse", "correcthorse", "pa55word"),
    "fetch": ("https://example.com/api", "https://example.com/other"),
    "load": ('{"a": 1}', "a: 1", "[]"),
}

# rule id -> which set of ordinary inputs, and how the function is called.
KINDS: dict[str, str] = {
    "semgrep/sqli-dynamic-query": "query",
    "semgrep/command-injection-shell": "command",
    "semgrep/dangerous-eval": "evaluate",
    "semgrep/weak-hash": "digest",
    "semgrep/requests-verify-disabled": "fetch",
    "semgrep/unsafe-deserialization": "load",
}

# Rules we can prove at layer 4 but cannot compare behaviour for, each with the reason a
# reviewer reads. This is stated rather than left as a gap on purpose: an unlisted rule
# produced "target.js did not load", which is an internal error wearing the clothes of a
# judgement. A known limit should say what it is.
#
# Listing the JavaScript rules here also corrects a claim that was simply false - they
# were in KINDS, but `_observe_here` imports a PYTHON module, so the comparison could
# never have run for them.
JS_LIMIT = "the behaviour comparison runs Python only, and this finding is JavaScript"

UNSUPPORTED: dict[str, str] = {
    "semgrep/sqli-dynamic-query-js": JS_LIMIT,
    "semgrep/child-process-shell-injection": JS_LIMIT,
    "semgrep/dangerous-eval-js": JS_LIMIT,
    "semgrep/xss-innerhtml": JS_LIMIT,
}


def kind_for(rule_id: str) -> str | None:
    return KINDS.get(rule_id)


@dataclass(frozen=True)
class Observation:
    """What the code did with one ordinary input."""

    value: str
    raised: str = ""
    returned: str = ""
    effect: str = ""  # the normalised thing that reached the sink

    def outcome(self) -> str:
        """One line a non-expert can read."""
        if self.raised:
            return f"rejected: {self.raised}"
        if self.effect:
            return self.effect
        if self.returned:
            return f"returned {self.returned}"
        return "did nothing"

    @classmethod
    def from_dict(cls, raw: dict[str, str]) -> Observation:
        """The round trip back from the subprocess.

        `outcome` is derived, not stored - reconstructing from it would let a stale
        rendering outlive the facts it came from.
        """
        return cls(
            value=raw["input"],
            raised=raw.get("raised", ""),
            returned=raw.get("returned", ""),
            effect=raw.get("effect", ""),
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "input": self.value,
            "raised": self.raised,
            "returned": self.returned,
            "effect": self.effect,
            "outcome": self.outcome(),
        }


@dataclass
class BehaviourDiff:
    """Where the old and new code disagree on ordinary input."""

    changed: list[tuple[str, str, str]] = field(default_factory=list)
    # (one input, the other, what they now BOTH do). The third element is what makes the
    # pair readable: "both are now refused" and "both now give back the same value" are
    # very different findings, and a bare pair of names says neither.
    collapsed: list[tuple[str, str, str]] = field(default_factory=list)
    checked: int = 0
    error: str = ""

    @property
    def clean(self) -> bool:
        """True when ordinary input behaves exactly as it did before."""
        return not self.changed and not self.collapsed and not self.error

    @property
    def usable(self) -> bool:
        return not self.error and self.checked > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "behaviour_version": BEHAVIOUR_VERSION,
            "checked": self.checked,
            "changed": [{"input": i, "before": b, "after": a} for i, b, a in self.changed],
            "collapsed": [
                {"inputs": [a, b], "both_now": shared} for a, b, shared in self.collapsed
            ],
            "clean": self.clean,
            "error": self.error,
        }

    def summary(self) -> str:
        if self.error:
            return f"could not compare behaviour: {self.error}"
        if self.clean:
            return f"all {self.checked} ordinary inputs behave exactly as before"
        parts = []
        if self.changed:
            parts.append(f"{len(self.changed)} of {self.checked} ordinary inputs changed")
        if self.collapsed:
            parts.append(f"{len(self.collapsed)} pair(s) are no longer told apart")
        return "; ".join(parts)


# ── comparison ───────────────────────────────────────────────────────────────


def compare(before: list[Observation], after: list[Observation]) -> BehaviourDiff:
    """Two sets of observations into a diff a reviewer can act on."""
    diff = BehaviourDiff(checked=min(len(before), len(after)))
    by_value = {o.value: o for o in after}

    for old in before:
        new = by_value.get(old.value)
        if new is None:
            continue
        if old.outcome() != new.outcome():
            diff.changed.append((old.value, old.outcome(), new.outcome()))

    # Distinctions lost: inputs the old code told apart that the new code does not.
    # This is what catches a change that alters every output uniformly - a hash upgrade
    # moves all of them, so "changed" is noise, but a collision is never noise.
    for i, first in enumerate(before):
        for second in before[i + 1 :]:
            if first.outcome() == second.outcome():
                continue
            new_first, new_second = by_value.get(first.value), by_value.get(second.value)
            if new_first is None or new_second is None:
                continue
            if new_first.outcome() == new_second.outcome():
                diff.collapsed.append((first.value, second.value, new_first.outcome()))
    return diff


# ── observing, out of process ────────────────────────────────────────────────


def observe(
    root: Path | str,
    module: str,
    symbol: str,
    kind: str,
    *,
    extra_args: tuple = (),
    timeout_s: int = DEFAULT_TIMEOUT_S,
) -> tuple[list[Observation], str]:
    """(observations, error). Runs in a subprocess, like the probes, for the same reasons."""
    if kind not in BENIGN_INPUTS:
        return [], f"no ordinary inputs defined for {kind!r}"

    cmd = [
        sys.executable,
        "-m",
        "fixladder.behaviour",
        "--root",
        str(Path(root).resolve()),
        "--module",
        module,
        "--symbol",
        symbol,
        "--kind",
        kind,
        "--extra",
        json.dumps(list(extra_args)),
    ]
    repo_root = Path(__file__).resolve().parent.parent
    try:
        proc = subprocess.run(
            cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=timeout_s
        )
    except subprocess.TimeoutExpired:
        return [], f"observing behaviour timed out after {timeout_s}s"
    except OSError as exc:
        return [], f"could not start the observer: {exc!r}"

    lines = (proc.stdout or "").strip().splitlines()
    if not lines:
        detail = (proc.stderr or "").strip().splitlines()
        return [], f"the observer said nothing: {detail[-1] if detail else '(silence)'}"
    try:
        payload = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        return [], f"the observer's output was not JSON: {exc}"
    if payload.get("error"):
        return [], str(payload["error"])
    return [Observation.from_dict(o) for o in payload.get("observations", [])], ""


def diff_behaviour(
    before_root: Path | str,
    after_root: Path | str,
    module: str,
    symbol: str,
    rule_id: str,
    *,
    extra_args: tuple = (),
) -> BehaviourDiff:
    """The whole question, for one finding: what else did this change do?"""
    if rule_id in UNSUPPORTED:
        return BehaviourDiff(error=UNSUPPORTED[rule_id])
    kind = kind_for(rule_id)
    if kind is None:
        return BehaviourDiff(error=f"no ordinary inputs defined for {rule_id}")

    before, err = observe(before_root, module, symbol, kind, extra_args=extra_args)
    if err:
        return BehaviourDiff(error=f"on the original: {err}")
    after, err = observe(after_root, module, symbol, kind, extra_args=extra_args)
    if err:
        return BehaviourDiff(error=f"on the change: {err}")
    return compare(before, after)


# ── the observer itself ──────────────────────────────────────────────────────


def _normalise_sql(sql: str, params: Any) -> str:
    """The query as it would actually run, with bound values put back in.

    This is what makes parameterisation invisible to the comparison. A fix whose whole
    content is "bind the value instead of concatenating it" produces the same effective
    query, and the reviewer is not shown a change that is not one.
    """
    text = str(sql)
    if params is None:
        return " ".join(text.split())
    values = list(params) if isinstance(params, (list, tuple)) else list(params.values())
    for value in values:
        for placeholder in ("?", "%s"):
            if placeholder in text:
                text = text.replace(placeholder, f"'{value}'", 1)
                break
        else:
            # Named placeholders: :name, %(name)s
            if isinstance(params, dict):
                for key, val in params.items():
                    text = text.replace(f":{key}", f"'{val}'").replace(f"%({key})s", f"'{val}'")
                break
    return " ".join(text.split())


def _observe_here(root: Path, module: str, symbol: str, kind: str, extra: tuple) -> dict:
    """Run the function over ordinary inputs in THIS process. Called by main()."""
    from fixladder.triggers import _import_from  # the same sandboxed loader

    try:
        loaded = _import_from(root, module)
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{module} did not load: {exc}"}
    if not hasattr(loaded, symbol):
        return {"error": f"{symbol} is gone from {module}"}
    fn = getattr(loaded, symbol)
    if not callable(fn):
        return {"error": f"{symbol} is not callable"}

    observations = []
    for value in BENIGN_INPUTS[kind]:
        observations.append(_run_one(fn, value, kind, extra))
    return {"observations": [o.to_dict() for o in observations]}


def _run_one(fn, value: str, kind: str, extra: tuple) -> Observation:
    """One ordinary input through the function, with every sink replaced."""
    import hashlib
    import os
    import subprocess as sp

    sink: list[str] = []

    class Cursor:
        def execute(self, sql, params=None):
            sink.append(_normalise_sql(sql, params))
            return self

        def executemany(self, sql, seq=None):
            return self.execute(sql, seq)

        def fetchone(self):
            return None

        def fetchall(self):
            return []

    def record_command(cmd, *a, **k):
        # An argv list is joined the way a shell would read it, so "no shell" fixes do
        # not register as behaviour changes when the command is unchanged.
        text = " ".join(str(c) for c in cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        sink.append(f"runs: {text}")
        return 0

    originals = {
        "system": os.system,
        "run": sp.run,
        "call": sp.call,
        "check_output": sp.check_output,
        "Popen": sp.Popen,
    }

    # The network is a sink like any other, and it was the one left unstubbed: observing
    # a requests.get finding fetched the real URL, twice per comparison. Nothing here is
    # allowed to leave the machine.
    #
    # Patching the attribute works for `import requests; requests.get(...)`, which is how
    # the scanners' own rules match. `from requests import get` binds at import time and
    # would slip past - recorded here because it is a real limit, not a hypothetical.
    web = None
    web_originals: dict[str, Any] = {}
    try:
        import requests as web

        web_originals = {n: getattr(web, n) for n in ("get", "post", "put", "delete", "request")}

        def record_request(url=None, *a, **k):
            bits = [f"{key}={value!r}" for key, value in sorted(k.items()) if key != "timeout"]
            sink.append(f"requests {url}" + (f" ({', '.join(bits)})" if bits else ""))
            return None

        for name in web_originals:
            setattr(web, name, record_request)
    except ImportError:
        pass
    os.system = record_command  # type: ignore[assignment]
    sp.run = record_command  # type: ignore[assignment]
    sp.call = record_command  # type: ignore[assignment]
    sp.check_output = record_command  # type: ignore[assignment]
    sp.Popen = record_command  # type: ignore[assignment]

    raised = returned = ""
    try:
        if kind == "query":
            result = fn(Cursor(), value, *extra)
        else:
            result = fn(value, *extra)
        if result is not None:
            text = str(result)
            # A digest is compared by identity, not content: the reviewer cares whether
            # two passwords still hash differently, not what the hex is.
            #
            # The threshold used to be 60, which elided a sha256 hex and left an md5 one
            # intact - so the table showed a 32-character "before" beside a 12-character
            # "after" and read as though the fix had made the hash SHORTER. Both sides
            # are now summarised the same way, and the length is stated because for a
            # non-expert that is the honest signal in it.
            returned = (
                text
                if len(text) <= OPAQUE_VALUE_CHARS
                else f"a {len(text)}-character value "
                f"(#{hashlib.sha256(text.encode()).hexdigest()[:8]})"
            )
    except Exception as exc:  # noqa: BLE001 - the target's behaviour is the measurement
        raised = f"{type(exc).__name__}"
        message = " ".join(str(exc).split())[:60]
        if message:
            raised = f"{raised}: {message}"
    finally:
        if web is not None:
            for name, original in web_originals.items():
                setattr(web, name, original)
        os.system = originals["system"]  # type: ignore[assignment]
        sp.run = originals["run"]  # type: ignore[assignment]
        sp.call = originals["call"]  # type: ignore[assignment]
        sp.check_output = originals["check_output"]  # type: ignore[assignment]
        sp.Popen = originals["Popen"]  # type: ignore[assignment]

    return Observation(
        value=value, raised=raised, returned=returned, effect=sink[0] if sink else ""
    )


def main(argv: list[str] | None = None) -> int:
    """Subprocess entry point. One JSON line, exit 0 whatever the observation says."""
    import argparse

    ap = argparse.ArgumentParser(description="Observe behaviour on ordinary inputs.")
    ap.add_argument("--root", required=True)
    ap.add_argument("--module", required=True)
    ap.add_argument("--symbol", required=True)
    ap.add_argument("--kind", required=True)
    ap.add_argument("--extra", default="[]")
    args = ap.parse_args(argv)

    print(
        json.dumps(
            _observe_here(
                Path(args.root),
                args.module,
                args.symbol,
                args.kind,
                tuple(json.loads(args.extra)),
            )
        )
    )
    return 0


__all__ = [
    "BEHAVIOUR_VERSION",
    "BENIGN_INPUTS",
    "KINDS",
    "UNSUPPORTED",
    "BehaviourDiff",
    "Observation",
    "compare",
    "diff_behaviour",
    "kind_for",
    "observe",
]


if __name__ == "__main__":
    sys.exit(main())
