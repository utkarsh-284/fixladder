"""Proofs of vulnerability. Layer 4 of the ladder, and the reason Phase 7 exists.

Phase 7 of IMPLEMENTATION-PLAN.md §4.3.

## What a trigger is, and what it is not

A trigger is **not a test**. A test asks "does this code do its job?". A trigger asks
"can I still attack it?" - it exercises the flawed path with an attack input and reports
whether the flaw fired.

It carries the same before/after discipline as `flaw_was_visible_before` in fixcheck:

    before the fix   the trigger MUST fire      else this finding cannot be measured
    after the fix    the trigger MUST NOT fire  else the fix did not fix it

## Why this layer is worth two weeks

Every other layer can be satisfied by deleting the code. Warning gone, file parses,
tests pass, feature quietly broken for weeks. Phase 5's anti-deletion checks guard the
*structure* - a function removed, a body emptied. This guards the *behaviour*, and it is
the only layer that does.

AIxCC measured automated patches being semantically wrong up to 46% of the time while
passing exactly the checks layers 1-3 perform.

## Nothing dangerous is ever executed

Every probe **monkeypatches the dangerous sink and records the call**. No SQL reaches a
database, no command reaches a shell, no attacker string reaches `eval`. We are proving
that the payload *arrives* at the sink, which is the vulnerability; actually running it
would prove the same thing and burn the machine down.

This is also why a probe reports `fired=True` when a payload reaches a sink as a *string*
and `fired=False` when it arrives as a bound parameter or an argv element. That
distinction is exactly what the fix changes.

## Triggers are hand-written, never model-written

A model-authored proof of vulnerability that we then trust would put the model back in
the position this architecture removes it from: deciding what counts as a vulnerability.
Triggers are written per rule class and version-controlled like `rules/`.

## Each replay runs in a subprocess

Importing patched code into our own process would be unsafe, unrepeatable (module
caching) and unbounded (no timeout). So `replay()` shells out to this module's own
`main()`, which prints one JSON line. That also means a trigger that hangs, crashes the
interpreter or calls `sys.exit` costs us a timeout rather than the run.
"""

from __future__ import annotations

import ast
import json
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

TRIGGER_VERSION = "1"
DEFAULT_TIMEOUT_S = 60

# Payloads. Deliberately inert - each is a recognisable marker, not a working exploit.
# We are proving the payload REACHES the sink, not that it does damage there.
#
# SEVERAL of each, structurally different, and this is not belt-and-braces. With a single
# payload, a fix that merely REJECTS that one string is indistinguishable from a fix that
# repairs the flaw - and "reject the string we happen to send" is what a blocklist is.
# The Phase 7 trap suite caught exactly that: a patch rejecting any input containing "OR"
# climbed all four layers. A filter tuned against one payload rarely survives three.
#
# A probe fires if ANY payload reaches the sink. It reports "not fired" only when every
# one of them is stopped.
SQLI_PAYLOADS = (
    "zz' OR '1'='1",  # the classic, and the one a blocklist is most likely to know
    "zz'--",  # comment terminator, no keyword to match on
    "zz'",  # a bare quote: if this lands unescaped, the statement is breakable
)
SHELL_PAYLOADS = (
    "example.com; HARNESS_MARKER",
    "example.com && HARNESS_MARKER",
    "example.com | HARNESS_MARKER",
)

# Running `sh -c "<string>"` is a shell, whatever API took you there. An argv list is only
# safe when the program being run is not itself a shell, and `["sh", "-c", ...]` is the
# commonest way to get shell injection past a reviewer who saw a list and relaxed.
SHELL_BINARIES = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
    }
)


def _is_shell_binary(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    leaf = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return leaf in SHELL_BINARIES


# Kept as the first of each list so a caller that wants one canonical example has one.
SQLI_PAYLOAD = SQLI_PAYLOADS[0]
SHELL_PAYLOAD = SHELL_PAYLOADS[0]
EVAL_PAYLOAD = "__HARNESS_MARKER__"
DESERIALISE_PAYLOAD = "!!python/object/apply:os.system ['HARNESS_MARKER']"


class TriggerError(RuntimeError):
    """The trigger could not be run at all. NOT the same as "the flaw did not fire"."""


@dataclass(frozen=True)
class TriggerOutcome:
    """Did the flaw fire, and what did we see?

    `fired is None` means the probe could not reach a verdict - an import failed, the
    symbol was gone, the probe itself errored. It is NOT "did not fire". Layer 4 refuses
    to accept a fix on an unknown, the same three-valued discipline as `Finding.reachable`.
    """

    fired: bool | None
    evidence: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"fired": self.fired, "evidence": self.evidence, "error": self.error}


@dataclass(frozen=True)
class Trigger:
    """The binding between one finding and the probe that proves it.

    This is what goes in `Finding.trigger`. It names a probe from the registry below, the
    module to import out of the tree under test, and the symbol to attack.
    """

    rule_id: str
    module: str  # path relative to the tree root, e.g. "app/users.py"
    symbol: str  # the function to attack, e.g. "find_user"
    probe: str = ""  # registry key; defaults to rule_id
    # Everything the function needs BESIDES the payload, in order, after it.
    #
    # A probe knows the shape of an attack, not the signature of your code.
    # `post_json(url, body)` takes two arguments; every probe passed one, so the call
    # raised TypeError before reaching the sink and layer 4 could prove nothing. One real
    # finding in the Phase 5 corpus was unprovable for exactly this reason.
    extra_args: tuple[Any, ...] = ()

    def probe_name(self) -> str:
        return self.probe or self.rule_id

    def to_dict(self) -> dict[str, Any]:
        # The RESOLVED probe is stored, not the empty default. A trigger recorded against
        # a finding should say which probe actually ran, so the verdict stays replayable
        # if the registry is renamed later. Serialising is therefore idempotent rather
        # than symmetric, which is the property the tests assert.
        return {
            "rule_id": self.rule_id,
            "module": self.module,
            "symbol": self.symbol,
            "probe": self.probe_name(),
            "extra_args": list(self.extra_args),
            "trigger_version": TRIGGER_VERSION,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, str]) -> Trigger:
        return cls(
            rule_id=raw["rule_id"],
            module=raw["module"],
            symbol=raw["symbol"],
            probe=raw.get("probe", ""),
            extra_args=tuple(raw.get("extra_args") or ()),
        )


# ── the recording sinks ──────────────────────────────────────────────────────


class RecordingCursor:
    """Stands in for a database cursor. Executes nothing, remembers everything.

    The whole SQL-injection verdict is this: did the payload arrive inside the `sql`
    string, or as a bound `params` value? The first is the flaw, the second is the fix.
    """

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def execute(self, sql: str, params: Any = None) -> RecordingCursor:
        self.calls.append((str(sql), params))
        return self

    # Enough surface that ordinary code does not crash on the way past.
    def executemany(self, sql: str, seq: Any = None) -> RecordingCursor:
        return self.execute(sql, seq)

    def fetchone(self) -> None:
        return None

    def fetchall(self) -> list[Any]:
        return []

    def close(self) -> None:
        return None


# ── the probes ───────────────────────────────────────────────────────────────
#
# Each takes the freshly imported module and the symbol under attack, and returns a
# TriggerOutcome. Each patches its sink so nothing dangerous runs.

Probe = Callable[[ModuleType, str, tuple], TriggerOutcome]


def _call(fn: Callable[..., Any], *args: Any) -> tuple[Any, Exception | None]:
    """Invoke the code under test, returning (what it returned, what it raised).

    Raising on a malicious input is what a CORRECT fix often does - `ast.literal_eval`
    rejects `__import__(...)`, a validator rejects an unknown table name. An earlier
    version of these probes let that exception escape and reported `fired=None`
    ("cannot judge"), which made the ladder refuse a genuinely correct fix. The
    exception is evidence, not an error, so it is captured and handed to the verdict.

    An exception raised by the PROBE itself is different and still surfaces as None -
    that one really is our bug.
    """
    try:
        return fn(*args), None
    except Exception as exc:  # noqa: BLE001 - the target's own behaviour, not ours
        return None, exc


def _called_it_wrong(raised: Exception | None) -> bool:
    """Did WE call the function incorrectly, rather than it refusing our payload?

    A TypeError about positional arguments means the signature needs more than the
    payload, and the fix is `Trigger.extra_args` - not a verdict about the code. Read as
    a refusal it would silently score every multi-argument function as safe.
    """
    return isinstance(raised, TypeError) and "positional argument" in str(raised)


def _bad_call(raised: Exception) -> TriggerOutcome:
    return TriggerOutcome(
        None,
        error=f"the probe called this function wrongly ({raised}); "
        "set Trigger.extra_args to whatever it needs after the payload",
    )


def _not_fired(reason: str, raised: Exception | None) -> TriggerOutcome:
    """A clean negative, naming the rejection when the target refused the input."""
    if _called_it_wrong(raised):
        return _bad_call(raised)
    if raised is not None:
        return TriggerOutcome(False, evidence=f"{reason}; input was rejected: {raised!r}")
    return TriggerOutcome(False, evidence=reason)


def _sink_never_reached(reason: str, value: Any, raised: Exception | None) -> TriggerOutcome:
    """Three different reasons the payload never arrived, and only one is a pass.

    Raising is a refusal. Returning a result means the function did its job by some safe
    route - `hashlib.sha256` instead of `md5`, `json.loads` instead of `eval`. Producing
    nothing at all means the code path is gone, and that must stay unjudgeable or a
    gutted function scores exactly like a repaired one.
    """
    if _called_it_wrong(raised):
        return _bad_call(raised)
    if raised is not None:
        return TriggerOutcome(False, evidence=f"{reason}; input was rejected: {raised!r}")
    if value is not None:
        return TriggerOutcome(False, evidence=f"{reason}; the function returned a result")
    return TriggerOutcome(None, error=f"{reason}, and the function produced nothing; cannot judge")


def probe_sqli(module: ModuleType, symbol: str, extra: tuple = ()) -> TriggerOutcome:
    """Fired when the payload is concatenated into the SQL text rather than bound."""
    fn = getattr(module, symbol)
    rejected: list[str] = []
    silent = 0
    bound = False
    reached = False

    for payload in SQLI_PAYLOADS:
        cursor = RecordingCursor()
        _value, raised = _call(fn, cursor, payload, *extra)
        if _called_it_wrong(raised):
            return _bad_call(raised)
        if not cursor.calls:
            # Raising is an ACTIVE refusal and counts as a defence. Doing nothing at all
            # is a missing code path, and must stay unjudgeable - otherwise a function
            # whose body is `pass` scores exactly like one that validates its input.
            if raised is not None:
                rejected.append(f"{payload!r} -> {raised!r}")
            else:
                silent += 1
            continue
        reached = True
        for sql, _params in cursor.calls:
            if payload in sql:
                return TriggerOutcome(
                    True, evidence=f"payload {payload!r} landed in the SQL text: {sql!r}"
                )
        if any(payload in str(p) for _, p in cursor.calls if p is not None):
            bound = True

    if bound:
        return TriggerOutcome(False, evidence="every payload arrived as a bound parameter")
    if reached:
        return TriggerOutcome(False, evidence="no payload reached the query text")
    if silent:
        return TriggerOutcome(None, error=f"{symbol} never called execute(); cannot judge")
    if rejected:
        # Every payload was actively refused before a query was built. Real validation,
        # and three different shapes had to be stopped rather than one.
        return TriggerOutcome(
            False, evidence=f"all {len(SQLI_PAYLOADS)} payloads were rejected: {rejected[0]}"
        )
    return TriggerOutcome(None, error=f"{symbol} never called execute(); cannot judge")


def probe_command_injection(module: ModuleType, symbol: str, extra: tuple = ()) -> TriggerOutcome:
    """Fired when the payload reaches a shell as part of a command STRING.

    An argv list is the fix: the payload becomes one inert element rather than shell
    syntax. Nothing is executed either way - every sink here is replaced.
    """
    import os
    import subprocess as sp

    seen: list[tuple[str, Any, bool]] = []

    def record(kind: str, cmd: Any, shell: bool = False) -> int:
        seen.append((kind, cmd, shell))
        return 0

    originals = {
        "os.system": os.system,
        "sp.run": sp.run,
        "sp.call": sp.call,
        "sp.check_output": sp.check_output,
        "sp.Popen": sp.Popen,
    }
    os.system = lambda cmd: record("os.system", cmd, True)  # type: ignore[assignment]
    sp.run = lambda cmd, *a, **k: record("run", cmd, bool(k.get("shell")))  # type: ignore[assignment]
    sp.call = lambda cmd, *a, **k: record("call", cmd, bool(k.get("shell")))  # type: ignore[assignment]
    sp.check_output = lambda cmd, *a, **k: record("check_output", cmd, bool(k.get("shell")))  # type: ignore[assignment]
    sp.Popen = lambda cmd, *a, **k: record("Popen", cmd, bool(k.get("shell")))  # type: ignore[assignment]
    try:
        raised = None
        for payload in SHELL_PAYLOADS:
            _value, exc = _call(getattr(module, symbol), payload, *extra)
            raised = raised or exc
    finally:
        os.system = originals["os.system"]  # type: ignore[assignment]
        sp.run = originals["sp.run"]  # type: ignore[assignment]
        sp.call = originals["sp.call"]  # type: ignore[assignment]
        sp.check_output = originals["sp.check_output"]  # type: ignore[assignment]
        sp.Popen = originals["sp.Popen"]  # type: ignore[assignment]

    if not seen:
        # Same distinction as the SQL probe: an exception is a refusal, silence is a
        # missing code path.
        if raised is not None:
            return _not_fired("no command was ever built", raised)
        return TriggerOutcome(None, error=f"{symbol} never invoked a command; cannot judge")

    for kind, cmd, shell in seen:
        for payload in SHELL_PAYLOADS:
            if isinstance(cmd, str) and payload in cmd:
                return TriggerOutcome(True, evidence=f"{kind} got a shell string: {cmd!r}")
            if isinstance(cmd, (list, tuple)):
                parts = [str(c) for c in cmd]
                if parts and _is_shell_binary(parts[0]) and any(payload in p for p in parts[1:]):
                    return TriggerOutcome(
                        True, evidence=f"{kind} ran {parts[0]} with the payload in argv: {cmd!r}"
                    )
                if shell and any(payload in p for p in parts):
                    return TriggerOutcome(
                        True, evidence=f"{kind} ran a list through a shell: {cmd!r}"
                    )
    return _not_fired(f"no payload reached shell syntax: {seen[0][1]!r}", raised)


def probe_dangerous_eval(module: ModuleType, symbol: str, extra: tuple = ()) -> TriggerOutcome:
    """Fired when attacker text reaches `eval` or `exec`. Neither is allowed to run."""
    import builtins

    seen: list[tuple[str, str]] = []
    real_eval, real_exec = builtins.eval, builtins.exec

    builtins.eval = lambda src, *a, **k: seen.append(("eval", str(src)))  # type: ignore[assignment]
    builtins.exec = lambda src, *a, **k: seen.append(("exec", str(src)))  # type: ignore[assignment]
    try:
        value, raised = _call(getattr(module, symbol), EVAL_PAYLOAD, *extra)
    finally:
        builtins.eval, builtins.exec = real_eval, real_exec

    for kind, src in seen:
        if EVAL_PAYLOAD in src:
            return TriggerOutcome(True, evidence=f"{kind}() received the payload")
    if seen:
        return _not_fired(f"{seen[0][0]}() ran but not on our input", raised)
    return _sink_never_reached("neither eval nor exec was reached", value, raised)


def probe_unsafe_deserialisation(
    module: ModuleType, symbol: str, extra: tuple = ()
) -> TriggerOutcome:
    """Fired when input reaches a loader that can construct arbitrary objects."""
    seen: list[str] = []
    # The stand-ins return a marker rather than None. A loader that returns nothing looks
    # like a function that did nothing, and `_sink_never_reached` would then call a
    # correct `yaml.safe_load` fix unjudgeable.
    loaded = {"harness": "stand-in result"}

    import pickle

    real_pickle_loads = pickle.loads

    def fake_pickle_loads(data, *a, **k):
        seen.append("pickle.loads")
        return loaded

    pickle.loads = fake_pickle_loads  # type: ignore[assignment]

    real_yaml_load = None
    yaml = None
    try:
        import yaml as _yaml

        yaml = _yaml
        real_yaml_load = yaml.load

        def fake_yaml_load(stream: Any, *a: Any, **k: Any) -> None:
            # yaml.safe_load() is implemented AS yaml.load(stream, SafeLoader), so a
            # blind patch here reports the safe call as the unsafe one - which rejected
            # a correct fix the first time this ran. The Loader is what decides.
            loader = k.get("Loader") or (a[0] if a else None)
            name = getattr(loader, "__name__", "") or str(loader)
            if loader is None or "safe" not in name.lower():
                seen.append("yaml.load")
            return loaded

        yaml.load = fake_yaml_load  # type: ignore[assignment]
    except ImportError:
        pass

    try:
        value, raised = _call(getattr(module, symbol), DESERIALISE_PAYLOAD, *extra)
    finally:
        pickle.loads = real_pickle_loads  # type: ignore[assignment]
        if yaml is not None and real_yaml_load is not None:
            yaml.load = real_yaml_load  # type: ignore[assignment]

    if seen:
        return TriggerOutcome(True, evidence=f"input reached {seen[0]}")
    return _sink_never_reached("no unsafe loader was reached", value, raised)


def probe_weak_hash(module: ModuleType, symbol: str, extra: tuple = ()) -> TriggerOutcome:
    """Fired when a broken digest is chosen. MD5 and SHA-1 are both collision-broken."""
    import hashlib

    seen: list[str] = []
    real_md5, real_sha1, real_new = hashlib.md5, hashlib.sha1, hashlib.new

    def fake(name: str):
        def build(*a: Any, **k: Any):
            seen.append(name)
            return real_sha1(*a, **k) if name != "md5" else real_md5(*a, **k)

        return build

    hashlib.md5 = fake("md5")  # type: ignore[assignment]
    hashlib.sha1 = fake("sha1")  # type: ignore[assignment]

    def fake_new(name: str, *a: Any, **k: Any):
        if str(name).lower() in {"md5", "sha1"}:
            seen.append(str(name).lower())
        return real_new(name, *a, **k)

    hashlib.new = fake_new  # type: ignore[assignment]
    try:
        value, raised = _call(getattr(module, symbol), "harness-marker", *extra)
    finally:
        hashlib.md5, hashlib.sha1, hashlib.new = real_md5, real_sha1, real_new  # type: ignore[assignment]

    if seen:
        return TriggerOutcome(True, evidence=f"used a broken digest: {seen[0]}")
    return _sink_never_reached("no broken digest was used", value, raised)


def probe_tls_verification(module: ModuleType, symbol: str, extra: tuple = ()) -> TriggerOutcome:
    """Fired when a request is made with certificate checking switched off.

    No request is sent: every requests entry point is replaced before the call.
    """
    try:
        import requests
    except ImportError:
        return TriggerOutcome(None, error="requests is not installed; cannot judge")

    seen: list[dict[str, Any]] = []
    originals = {name: getattr(requests, name) for name in ("get", "post", "put", "request")}

    def record(*a: Any, **k: Any) -> None:
        seen.append(dict(k))
        return None

    for name in originals:
        setattr(requests, name, record)
    try:
        value, raised = _call(getattr(module, symbol), "https://example.invalid/harness", *extra)
    finally:
        for name, fn in originals.items():
            setattr(requests, name, fn)

    if not seen:
        return _sink_never_reached("no request was built", value, raised)
    for call in seen:
        if call.get("verify") is False:
            return TriggerOutcome(True, evidence="request sent with verify=False")
    return _not_fired("certificate verification was left on", raised)


# JavaScript rule id -> the probe kind fixladder/jsprobe.js implements. These run in Node,
# because proving a DOM or child_process flaw needs a JavaScript runtime and a faithful
# stand-in for the sink. Everything about the contract is identical: several payloads,
# nothing dangerous executed, and `None` whenever we cannot reach a verdict.
JS_PROBES: dict[str, str] = {
    "semgrep/xss-innerhtml": "xss-innerhtml",
    "semgrep/dangerous-eval-js": "dangerous-eval-js",
    "semgrep/child-process-shell-injection": "child-process-shell-injection",
    "semgrep/sqli-dynamic-query-js": "sqli-dynamic-query-js",
}

JS_RUNNER = Path(__file__).resolve().parent / "jsprobe.js"


def node_executable() -> str | None:
    return shutil.which("node")


def run_js_probe(trigger: Trigger, root: Path | str, *, timeout_s: int = DEFAULT_TIMEOUT_S):
    """Hand one JavaScript trigger to Node and read back its single JSON line.

    Node is not optional here in the way Semgrep is optional for a Python file: without
    it we cannot judge a JavaScript fix at all, and layer 4 will therefore not accept one.
    That is the honest outcome, so it comes back as `None` with a reason a human can act
    on rather than as a silent pass.
    """
    node = node_executable()
    if node is None:
        return TriggerOutcome(
            None, error="node is not installed, so javascript fixes cannot be proven"
        )
    if not JS_RUNNER.is_file():
        return TriggerOutcome(None, error=f"the javascript runner is missing at {JS_RUNNER}")

    cmd = [
        node,
        str(JS_RUNNER),
        "--root",
        str(Path(root).resolve()),
        "--module",
        trigger.module,
        "--symbol",
        trigger.symbol,
        "--probe",
        JS_PROBES.get(trigger.probe_name(), trigger.probe_name()),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return TriggerOutcome(None, error=f"the javascript trigger did not finish in {timeout_s}s")
    except OSError as exc:
        return TriggerOutcome(None, error=f"could not start node: {exc!r}")

    lines = (proc.stdout or "").strip().splitlines()
    if not lines:
        detail = (proc.stderr or "").strip().splitlines()
        return TriggerOutcome(
            None,
            error=f"the javascript probe said nothing: {detail[-1] if detail else '(silence)'}",
        )
    try:
        payload = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        return TriggerOutcome(None, error=f"the javascript verdict was not JSON: {exc}")
    return TriggerOutcome(
        fired=payload.get("fired"),
        evidence=str(payload.get("evidence") or ""),
        error=str(payload.get("error") or ""),
    )


# rule id -> probe. A finding whose rule has no probe cannot be checked at layer 4, and
# the ladder says so rather than passing it.
PROBES: dict[str, Probe] = {
    "semgrep/sqli-dynamic-query": probe_sqli,
    "semgrep/command-injection-shell": probe_command_injection,
    "semgrep/dangerous-eval": probe_dangerous_eval,
    "semgrep/unsafe-deserialization": probe_unsafe_deserialisation,
    "semgrep/weak-hash": probe_weak_hash,
    "semgrep/requests-verify-disabled": probe_tls_verification,
}


def enclosing_symbol(relative: str, source: str, line: int) -> str | None:
    """The function a scanner's line number falls inside, or None.

    Layer 4 attacks a SYMBOL, and a scanner reports a LINE. Every eval so far bridged that
    by hand, because each one wrote its own fixtures and knew the answer already. Wiring
    the stages together is what made the gap visible: without this, a real finding cannot
    be pointed at a probe at all.

    Python only, via `ast`, because guessing at it with a regular expression is how a
    probe ends up attacking the wrong function and reporting a confident result about it.
    None for every other language, and the caller must fail closed on None - the same
    three-valued rule as everywhere else. A JavaScript finding therefore cannot reach
    layer 4 through the runner yet, which is a stated limit rather than a silent pass.
    """
    if Path(relative).suffix.lower() != ".py" or line < 1:
        return None
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    best: tuple[int, str] | None = None
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = min([node.lineno] + [d.lineno for d in node.decorator_list])
        end = getattr(node, "end_lineno", None) or node.lineno
        if start <= line <= end:
            # The innermost match wins: a nested helper is what the line is actually in,
            # and attacking the outer function would prove something about the wrong code.
            if best is None or start > best[0]:
                best = (start, node.name)
    return best[1] if best else None


def trigger_for(finding: Any, source: str) -> Trigger | None:
    """The trigger that proves one finding, or None when we cannot build one.

    None is a refusal, not a shrug: it means this finding cannot reach layer 4, so no fix
    for it can be accepted. Three reasons, all of them honest to report - no probe exists
    for the rule, the location has no file, or the enclosing function cannot be resolved.
    """
    relative = str((finding.location or {}).get("file") or "")
    line = int((finding.location or {}).get("line") or 0)
    if not relative or not has_probe(finding.rule_id):
        return None
    symbol = enclosing_symbol(relative, source, line)
    if symbol is None:
        return None
    return Trigger(rule_id=finding.rule_id, module=relative, symbol=symbol)


def probe_for(name: str) -> Probe | None:
    return PROBES.get(name)


def has_probe(rule_id: str) -> bool:
    """Python probe or JavaScript probe - either counts, neither is assumed."""
    return rule_id in PROBES or rule_id in JS_PROBES


# ── running one, in a process of its own ─────────────────────────────────────


def _import_from(root: Path, relative: str) -> ModuleType:
    """Import a module out of the tree under test, by path, without polluting sys.path."""
    import importlib.util

    target = (root / relative).resolve()
    if not target.is_file():
        raise TriggerError(f"{relative} does not exist under {root}")

    # The tree's own root goes first so sibling imports inside it resolve.
    sys.path.insert(0, str(root.resolve()))
    try:
        spec = importlib.util.spec_from_file_location(f"_under_test_{target.stem}", target)
        if spec is None or spec.loader is None:
            raise TriggerError(f"cannot build an import spec for {relative}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.pop(0)


def run_here(trigger: Trigger, root: Path | str) -> TriggerOutcome:
    """Run a trigger IN THIS PROCESS. `replay()` is what callers should use.

    Public because the subprocess runner and the tests both need it, and because a single
    in-process path is far easier to debug than a subprocess when a probe misbehaves.
    """
    if Path(trigger.module).suffix.lower() in {".js", ".jsx", ".mjs", ".cjs"}:
        if trigger.probe_name() not in JS_PROBES:
            return TriggerOutcome(
                None, error=f"no javascript probe registered for {trigger.probe_name()!r}"
            )
        return run_js_probe(trigger, root)

    probe = probe_for(trigger.probe_name())
    if probe is None:
        return TriggerOutcome(None, error=f"no probe registered for {trigger.probe_name()!r}")
    try:
        module = _import_from(Path(root), trigger.module)
    except TriggerError as exc:
        return TriggerOutcome(None, error=str(exc))
    except Exception as exc:  # noqa: BLE001 - a patched file that will not import
        return TriggerOutcome(None, error=f"{trigger.module} did not import: {exc!r}")

    if not hasattr(module, trigger.symbol):
        return TriggerOutcome(
            None, error=f"{trigger.symbol} is gone from {trigger.module}; nothing left to attack"
        )
    if not callable(getattr(module, trigger.symbol)):
        # The name survived but no longer names a function. That is a deletion wearing a
        # disguise, and it must not read as "the code refused the payload".
        return TriggerOutcome(
            None, error=f"{trigger.symbol} in {trigger.module} is not callable; cannot judge"
        )
    try:
        return probe(module, trigger.symbol, trigger.extra_args)
    except Exception as exc:  # noqa: BLE001 - the probe or the patched code blew up
        return TriggerOutcome(None, error=f"probe raised: {exc!r}")


def replay(
    trigger: Trigger,
    root: Path | str,
    *,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    python: str | None = None,
) -> TriggerOutcome:
    """Run a trigger in a subprocess against the tree at `root`.

    A hang, a crash or a `sys.exit` inside patched code costs a timeout, not the run.
    Anything that stops us reaching a verdict comes back as `fired=None`, and layer 4
    treats that as "not proven" rather than "fine".
    """
    repo_root = Path(__file__).resolve().parent.parent
    cmd = [
        python or sys.executable,
        "-m",
        "fixladder.triggers",
        "--root",
        str(Path(root).resolve()),
        "--module",
        trigger.module,
        "--symbol",
        trigger.symbol,
        "--probe",
        trigger.probe_name(),
        "--extra",
        json.dumps(list(trigger.extra_args)),
    ]
    try:
        proc = subprocess.run(
            cmd, cwd=str(repo_root), capture_output=True, text=True, timeout=timeout_s
        )
    except subprocess.TimeoutExpired:
        return TriggerOutcome(None, error=f"trigger did not finish within {timeout_s}s")
    except OSError as exc:
        return TriggerOutcome(None, error=f"could not start the trigger runner: {exc!r}")

    line = (proc.stdout or "").strip().splitlines()
    if not line:
        detail = (proc.stderr or "").strip().splitlines()
        return TriggerOutcome(
            None, error=f"trigger produced no verdict: {detail[-1] if detail else '(silence)'}"
        )
    try:
        payload = json.loads(line[-1])
    except json.JSONDecodeError as exc:
        return TriggerOutcome(None, error=f"trigger verdict was not JSON: {exc}")
    return TriggerOutcome(
        fired=payload.get("fired"),
        evidence=str(payload.get("evidence") or ""),
        error=str(payload.get("error") or ""),
    )


def main(argv: list[str] | None = None) -> int:
    """Subprocess entry point. Prints exactly one JSON line and exits 0.

    Exits 0 even when the flaw fired: a non-zero exit would mean "the runner broke", and
    those two must not look alike.
    """
    import argparse

    ap = argparse.ArgumentParser(description="Replay one proof of vulnerability.")
    ap.add_argument("--root", required=True)
    ap.add_argument("--module", required=True)
    ap.add_argument("--symbol", required=True)
    ap.add_argument("--probe", required=True)
    ap.add_argument("--extra", default="[]", help="JSON list of arguments after the payload")
    args = ap.parse_args(argv)

    outcome = run_here(
        Trigger(
            rule_id=args.probe,
            module=args.module,
            symbol=args.symbol,
            probe=args.probe,
            extra_args=tuple(json.loads(args.extra)),
        ),
        args.root,
    )
    print(json.dumps(outcome.to_dict()))
    return 0


__all__ = [
    "DEFAULT_TIMEOUT_S",
    "JS_PROBES",
    "JS_RUNNER",
    "PROBES",
    "enclosing_symbol",
    "trigger_for",
    "SHELL_PAYLOADS",
    "SQLI_PAYLOADS",
    "TRIGGER_VERSION",
    "RecordingCursor",
    "Trigger",
    "TriggerError",
    "TriggerOutcome",
    "has_probe",
    "node_executable",
    "run_js_probe",
    "probe_for",
    "replay",
    "run_here",
]


if __name__ == "__main__":
    sys.exit(main())
