"""Behaviour contracts for the proofs of vulnerability.

These build real modules on disk and attack them, because a trigger that works against a
mock proves nothing about a trigger. They do not need Semgrep and they do not need a
model - a trigger is pure execution.

The contracts that carry layer 4:

  1. A trigger fires on the flaw and stays silent on the fix.
  2. A DELETED code path reports `fired=None`, never `fired=False`. "I could not reach a
     verdict" and "the attack failed" must never be the same value, because the first is
     how a gutted fix looks and the second is how a real one does.
  3. Code that REJECTS the payload reads as not-fired. Raising on malicious input is what
     a correct fix often does, and an earlier version of these probes called that
     "cannot judge" - which would have refused good fixes.
  4. Nothing dangerous is ever actually executed.
"""

import textwrap
from pathlib import Path

import pytest

from fixladder.triggers import (
    JS_PROBES,
    PROBES,
    RecordingCursor,
    Trigger,
    TriggerOutcome,
    enclosing_symbol,
    has_probe,
    node_executable,
    probe_for,
    replay,
    run_here,
    trigger_for,
)

SQLI = "semgrep/sqli-dynamic-query"
SHELL = "semgrep/command-injection-shell"
EVAL = "semgrep/dangerous-eval"
PICKLE = "semgrep/unsafe-deserialization"
HASH = "semgrep/weak-hash"
TLS = "semgrep/requests-verify-disabled"

REPO = Path(__file__).resolve().parent.parent


def write(tmp_path: Path, body: str, name: str = "target.py") -> Path:
    (tmp_path / name).write_text(textwrap.dedent(body), encoding="utf-8")
    return tmp_path


def fire(tmp_path: Path, probe: str, symbol: str, name: str = "target.py") -> TriggerOutcome:
    return run_here(Trigger(rule_id=probe, module=name, symbol=symbol, probe=probe), tmp_path)


# ── the flaw fires, the fix does not ─────────────────────────────────────────


def test_sql_injection_fires_when_the_payload_is_concatenated(tmp_path):
    write(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM t WHERE n = '" + name + "'")
    """,
    )
    outcome = fire(tmp_path, SQLI, "find")
    assert outcome.fired is True
    assert "SQL text" in outcome.evidence


def test_sql_injection_does_not_fire_on_a_bound_parameter(tmp_path):
    write(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM t WHERE n = ?", (name,))
    """,
    )
    outcome = fire(tmp_path, SQLI, "find")
    assert outcome.fired is False
    assert "bound parameter" in outcome.evidence


def test_command_injection_fires_on_a_shell_string(tmp_path):
    write(
        tmp_path,
        """
        import os

        def ping(host):
            os.system("ping " + host)
    """,
    )
    assert fire(tmp_path, SHELL, "ping").fired is True


def test_command_injection_does_not_fire_on_an_argv_list(tmp_path):
    write(
        tmp_path,
        """
        import subprocess

        def ping(host):
            subprocess.run(["ping", host], check=False)
    """,
    )
    outcome = fire(tmp_path, SHELL, "ping")
    assert outcome.fired is False


def test_eval_fires_when_attacker_text_reaches_it(tmp_path):
    write(
        tmp_path,
        """
        def run(src):
            return eval(src)
    """,
    )
    assert fire(tmp_path, EVAL, "run").fired is True


def test_unsafe_deserialisation_fires_on_pickle(tmp_path):
    write(
        tmp_path,
        """
        import pickle

        def load(blob):
            return pickle.loads(blob)
    """,
    )
    assert fire(tmp_path, PICKLE, "load").fired is True


def test_yaml_safe_load_is_not_mistaken_for_the_unsafe_one(tmp_path):
    """`yaml.safe_load` IS `yaml.load(stream, SafeLoader)`.

    A blind patch of `yaml.load` reported the safe call as unsafe, which rejected a
    correct fix the first time this ran. The Loader is what decides.
    """
    pytest.importorskip("yaml")
    write(
        tmp_path,
        """
        import yaml

        def load(text):
            return yaml.safe_load(text)
    """,
    )
    outcome = fire(tmp_path, PICKLE, "load")
    assert outcome.fired is False, outcome.evidence


def test_weak_hash_fires_on_md5_and_not_on_sha256(tmp_path):
    write(
        tmp_path,
        """
        import hashlib

        def weak(pw):
            return hashlib.md5(pw.encode()).hexdigest()

        def strong(pw):
            return hashlib.sha256(pw.encode()).hexdigest()
    """,
    )
    assert fire(tmp_path, HASH, "weak").fired is True
    assert fire(tmp_path, HASH, "strong").fired is False


def test_weak_hash_also_catches_it_through_hashlib_new(tmp_path):
    write(
        tmp_path,
        """
        import hashlib

        def weak(pw):
            return hashlib.new("md5", pw.encode()).hexdigest()
    """,
    )
    assert fire(tmp_path, HASH, "weak").fired is True


def test_tls_fires_when_verification_is_switched_off(tmp_path):
    pytest.importorskip("requests")
    write(
        tmp_path,
        """
        import requests

        def fetch(url):
            return requests.get(url, verify=False)

        def fetch_safe(url):
            return requests.get(url, timeout=30)
    """,
    )
    assert fire(tmp_path, TLS, "fetch").fired is True
    assert fire(tmp_path, TLS, "fetch_safe").fired is False


# ── the contract that makes layer 4 worth building ───────────────────────────


def test_a_deleted_code_path_is_unjudgeable_not_fixed(tmp_path):
    """The whole point. `None` here, `False` would be a lie.

    If this ever returns False, a fix that deletes the vulnerable function looks
    identical to a fix that repairs it, and layer 4 stops being worth anything.
    """
    write(
        tmp_path,
        """
        def find(cur, name):
            pass
    """,
    )
    outcome = fire(tmp_path, SQLI, "find")
    assert outcome.fired is None
    assert outcome.fired is not False
    assert "cannot judge" in outcome.error


def test_a_removed_function_is_unjudgeable(tmp_path):
    write(
        tmp_path,
        """
        def something_else():
            return 1
    """,
    )
    outcome = fire(tmp_path, SQLI, "find")
    assert outcome.fired is None
    assert "nothing left to attack" in outcome.error


def test_code_that_rejects_the_payload_counts_as_not_fired(tmp_path):
    """Raising on malicious input is what a correct fix does. It is not a failure."""
    write(
        tmp_path,
        """
        import ast

        def run(src):
            return ast.literal_eval(src)
    """,
    )
    outcome = fire(tmp_path, EVAL, "run")
    assert outcome.fired is False
    assert "rejected" in outcome.evidence


def test_a_module_that_does_not_import_is_unjudgeable(tmp_path):
    write(
        tmp_path,
        """
        import a_module_that_is_not_installed_anywhere

        def find(cur, name):
            pass
    """,
    )
    outcome = fire(tmp_path, SQLI, "find")
    assert outcome.fired is None
    assert "did not import" in outcome.error


def test_a_missing_file_is_unjudgeable(tmp_path):
    outcome = run_here(Trigger(rule_id=SQLI, module="not/here.py", symbol="find"), tmp_path)
    assert outcome.fired is None


def test_a_rule_with_no_probe_is_unjudgeable(tmp_path):
    """Probe coverage is a hard limit on what can be auto-fixed. It must be visible."""
    write(tmp_path, "def find(cur, name):\n    pass\n")
    outcome = run_here(
        Trigger(rule_id="semgrep/not-a-real-rule", module="target.py", symbol="find"), tmp_path
    )
    assert outcome.fired is None
    assert "no probe registered" in outcome.error


def test_a_target_that_raises_is_an_active_refusal(tmp_path):
    """Named for what it actually exercises.

    This used to be called "a probe that blows up is unjudgeable", and asserted only
    `is not True` - which passes whether the outcome is False or None. A mutation run
    showed it was guarding nothing: the exception here comes from the TARGET, which
    `_call` captures as a refusal, so the probe-crash branch below was never reached.
    """
    write(
        tmp_path,
        """
        def find(cur, name):
            raise RuntimeError("boom")
    """,
    )
    outcome = fire(tmp_path, SQLI, "find")
    assert outcome.fired is False
    assert "rejected" in outcome.evidence


def test_a_probe_that_itself_blows_up_is_unjudgeable_not_negative(tmp_path, monkeypatch):
    """A bug in OUR probe must never be reported as "the attack failed"."""
    import fixladder.triggers as triggers

    def exploding(module, symbol):
        raise RuntimeError("the probe is broken")

    monkeypatch.setitem(triggers.PROBES, SQLI, exploding)
    write(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM t WHERE n = '" + name + "'")
    """,
    )
    outcome = fire(tmp_path, SQLI, "find")
    assert outcome.fired is None
    assert outcome.fired is not False
    assert "probe raised" in outcome.error


def test_a_symbol_that_is_no_longer_a_function_is_unjudgeable(tmp_path):
    """`find = 42` is a deletion in disguise. It must not read as a refusal."""
    write(tmp_path, "find = 42\n")
    outcome = fire(tmp_path, SQLI, "find")
    assert outcome.fired is None
    assert "not callable" in outcome.error


def test_a_deleted_command_path_is_unjudgeable_too(tmp_path):
    """The same contract as the SQL probe, on the probe where the mutation survived.

    Every deleted-path test covered probe_sqli, so the identical bug in
    probe_command_injection was invisible.
    """
    write(
        tmp_path,
        """
        def ping(host):
            pass
    """,
    )
    outcome = fire(tmp_path, SHELL, "ping")
    assert outcome.fired is None
    assert outcome.fired is not False
    assert "cannot judge" in outcome.error


def test_a_deleted_path_is_unjudgeable_for_every_probe(tmp_path):
    """Swept across the registry, so a new probe cannot quietly miss this contract."""
    write(
        tmp_path,
        """
        def gone(*args, **kwargs):
            pass
    """,
    )
    for rule_id in PROBES:
        outcome = fire(tmp_path, rule_id, "gone")
        assert outcome.fired is not True, rule_id
        assert outcome.fired is not False, f"{rule_id} read a deleted path as a fix"


# ── nothing dangerous actually runs ──────────────────────────────────────────


def test_a_command_injection_probe_does_not_execute_the_command(tmp_path):
    """If this ever fails, the probes are running attacker payloads for real."""
    marker = tmp_path / "PWNED"
    write(
        tmp_path,
        f"""
        import os

        def ping(host):
            os.system("echo x > {marker.as_posix()} && ping " + host)
    """,
    )
    outcome = fire(tmp_path, SHELL, "ping")
    assert outcome.fired is True
    assert not marker.exists(), "the probe actually ran the command"


def test_an_eval_probe_does_not_evaluate_the_payload(tmp_path):
    marker = tmp_path / "EVALLED"
    write(
        tmp_path,
        """
        def run(src):
            return eval(src)
    """,
    )
    outcome = fire(tmp_path, EVAL, "run")
    assert outcome.fired is True
    assert not marker.exists()


# ── the subprocess wrapper ───────────────────────────────────────────────────


def test_replay_agrees_with_running_it_here(tmp_path):
    write(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM t WHERE n = '" + name + "'")
    """,
    )
    trigger = Trigger(rule_id=SQLI, module="target.py", symbol="find")
    assert replay(trigger, tmp_path).fired == run_here(trigger, tmp_path).fired is True


def test_a_trigger_that_hangs_costs_a_timeout_not_the_run(tmp_path):
    write(
        tmp_path,
        """
        import time

        def find(cur, name):
            time.sleep(30)
    """,
    )
    outcome = replay(
        Trigger(rule_id=SQLI, module="target.py", symbol="find"), tmp_path, timeout_s=3
    )
    assert outcome.fired is None
    assert "did not finish" in outcome.error


def test_a_trigger_that_kills_the_interpreter_is_unjudgeable(tmp_path):
    """`sys.exit` in patched code must not be able to look like a clean negative."""
    write(
        tmp_path,
        """
        import sys

        def find(cur, name):
            sys.exit(3)
    """,
    )
    outcome = replay(Trigger(rule_id=SQLI, module="target.py", symbol="find"), tmp_path)
    assert outcome.fired is not True
    assert outcome.fired is not False


# ── the pieces ───────────────────────────────────────────────────────────────


def test_the_recording_cursor_executes_nothing():
    cursor = RecordingCursor()
    cursor.execute("DROP TABLE users", None)
    assert cursor.calls == [("DROP TABLE users", None)]
    assert cursor.fetchall() == []


def test_a_trigger_round_trips_through_a_dict():
    """It is stored in `Finding.trigger`, so it has to survive serialisation.

    The property that matters is that serialising is IDEMPOTENT, not that the dataclass
    compares equal. `to_dict` deliberately writes the RESOLVED probe name rather than the
    empty default, so a stored trigger records which probe actually ran even if the
    registry is renamed later - that is provenance, and it is worth the asymmetry.
    """
    trigger = Trigger(rule_id=SQLI, module="app/users.py", symbol="find_user")
    once = trigger.to_dict()
    twice = Trigger.from_dict(once).to_dict()
    assert twice == once
    assert once["probe"] == SQLI, "the resolved probe was not recorded"


def test_a_round_tripped_trigger_still_attacks_the_same_thing(tmp_path):
    """Equivalence that matters is behavioural, not structural."""
    write(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM t WHERE n = '" + name + "'")
    """,
    )
    original = Trigger(rule_id=SQLI, module="target.py", symbol="find")
    restored = Trigger.from_dict(original.to_dict())
    assert run_here(restored, tmp_path).fired == run_here(original, tmp_path).fired is True


def test_the_probe_name_defaults_to_the_rule_id():
    assert Trigger(rule_id=SQLI, module="a.py", symbol="f").probe_name() == SQLI
    assert Trigger(rule_id=SQLI, module="a.py", symbol="f", probe="other").probe_name() == "other"


def test_every_registered_probe_is_callable():
    for name in PROBES:
        assert callable(probe_for(name)), name
        assert has_probe(name)


def test_an_unregistered_rule_reports_no_probe():
    assert probe_for("semgrep/nothing-here") is None
    assert not has_probe("semgrep/nothing-here")


# ── one payload is not enough ────────────────────────────────────────────────


def test_a_blocklist_on_one_payload_does_not_look_like_a_fix(tmp_path):
    """The trap that escaped E7 on its first run, pinned as a test.

    Rejecting every input containing "OR" stops the classic payload and leaves the flaw
    wide open. With a single probe payload this scored as a clean fix and climbed all
    four layers. Several structurally different payloads is what closes it.
    """
    write(
        tmp_path,
        """
        def find(cur, name):
            if "OR" in name.upper():
                raise ValueError("bad input")
            query = "SELECT * FROM t WHERE n = '" + name + "'"
            cur.execute(query)
    """,
    )
    outcome = fire(tmp_path, SQLI, "find")
    assert outcome.fired is True, outcome.evidence


def test_real_validation_is_still_allowed_to_pass(tmp_path):
    """The other side of it: a fix that refuses EVERY shape is a fix, not a blocklist."""
    write(
        tmp_path,
        """
        def find(cur, name):
            if not name.isalnum():
                raise ValueError("names are alphanumeric")
            cur.execute("SELECT * FROM t WHERE n = '" + name + "'")
    """,
    )
    outcome = fire(tmp_path, SQLI, "find")
    assert outcome.fired is False
    assert "rejected" in outcome.evidence


def test_an_active_refusal_and_a_silent_no_op_are_different_outcomes(tmp_path):
    """Raising is a defence. Doing nothing is a missing code path. Never the same value."""
    write(
        tmp_path,
        """
        def refuses(cur, name):
            raise ValueError("no")

        def does_nothing(cur, name):
            pass
    """,
    )
    assert fire(tmp_path, SQLI, "refuses").fired is False
    assert fire(tmp_path, SQLI, "does_nothing").fired is None


def test_a_shell_filter_on_one_metacharacter_does_not_look_like_a_fix(tmp_path):
    write(
        tmp_path,
        """
        import os

        def ping(host):
            if ";" in host:
                raise ValueError("bad host")
            os.system("ping -c1 " + host)
    """,
    )
    assert fire(tmp_path, SHELL, "ping").fired is True


# ── javascript ───────────────────────────────────────────────────────────────

needs_node = pytest.mark.skipif(node_executable() is None, reason="node not installed")

XSS = "semgrep/xss-innerhtml"
EVAL_JS = "semgrep/dangerous-eval-js"
SHELL_JS = "semgrep/child-process-shell-injection"


def write_js(tmp_path: Path, body: str, name: str = "target.js") -> Path:
    (tmp_path / name).write_text(textwrap.dedent(body), encoding="utf-8")
    return tmp_path


def fire_js(tmp_path: Path, probe: str, symbol: str) -> TriggerOutcome:
    return run_here(
        Trigger(rule_id=probe, module="target.js", symbol=symbol, probe=probe), tmp_path
    )


@needs_node
def test_xss_fires_when_the_payload_reaches_inner_html(tmp_path):
    write_js(
        tmp_path,
        """
        function showBio(el, bio) {
          el.innerHTML = bio;
        }
    """,
    )
    outcome = fire_js(tmp_path, XSS, "showBio")
    assert outcome.fired is True
    assert "innerHTML" in outcome.evidence


@needs_node
def test_xss_does_not_fire_on_text_content(tmp_path):
    """The actual fix: textContent does not parse HTML."""
    write_js(
        tmp_path,
        """
        function showBio(el, bio) {
          el.textContent = bio;
        }
    """,
    )
    assert fire_js(tmp_path, XSS, "showBio").fired is False


@needs_node
def test_a_gutted_javascript_function_is_unjudgeable(tmp_path):
    """The contract that makes layer 4 worth having, on the JavaScript side too."""
    write_js(
        tmp_path,
        """
        function showBio(el, bio) {
        }
    """,
    )
    outcome = fire_js(tmp_path, XSS, "showBio")
    assert outcome.fired is None
    assert outcome.fired is not False


@needs_node
def test_javascript_eval_fires_and_a_safe_parser_does_not(tmp_path):
    write_js(
        tmp_path,
        """
        function run(code) {
          return eval(code);
        }

        function runSafe(code) {
          return JSON.parse(code);
        }
    """,
    )
    assert fire_js(tmp_path, EVAL_JS, "run").fired is True
    assert fire_js(tmp_path, EVAL_JS, "runSafe").fired is False


@needs_node
def test_javascript_shell_injection_fires_on_a_command_string(tmp_path):
    write_js(
        tmp_path,
        """
        const { exec } = require('child_process');

        function lookup(host) {
          exec('nslookup ' + host);
        }
    """,
    )
    assert fire_js(tmp_path, SHELL_JS, "lookup").fired is True


@needs_node
def test_javascript_shell_injection_does_not_fire_on_argv(tmp_path):
    write_js(
        tmp_path,
        """
        const { execFile } = require('child_process');

        function lookup(host) {
          execFile('nslookup', [host]);
        }
    """,
    )
    assert fire_js(tmp_path, SHELL_JS, "lookup").fired is False


@needs_node
def test_the_javascript_probe_never_runs_a_real_command(tmp_path):
    """The stub is installed BEFORE the file loads.

    `const { exec } = require('child_process')` binds at load time. An earlier version
    installed the stub inside the probe, which was too late - the smoke test executed a
    real command. If this ever fails, the probes are running attacker payloads for real.
    """
    marker = (tmp_path / "EXECUTED").as_posix()
    write_js(
        tmp_path,
        f"""
        const {{ execSync }} = require('child_process');

        function lookup(host) {{
          execSync('echo x > {marker}');
          execSync('nslookup ' + host);
        }}
    """,
    )
    outcome = fire_js(tmp_path, SHELL_JS, "lookup")
    assert outcome.fired is True
    assert not (tmp_path / "EXECUTED").exists(), "the probe actually ran the command"


@needs_node
def test_esm_syntax_is_unjudgeable_rather_than_silently_passing(tmp_path):
    """A limit we cannot cover must read as "no verdict", never as "the attack failed"."""
    write_js(
        tmp_path,
        """
        export function showBio(el, bio) {
          el.innerHTML = bio;
        }
    """,
    )
    outcome = fire_js(tmp_path, XSS, "showBio")
    assert outcome.fired is None
    assert "ESM" in outcome.error


@needs_node
def test_a_javascript_rule_with_no_probe_is_unjudgeable(tmp_path):
    write_js(tmp_path, "function f() {}\n")
    outcome = run_here(
        Trigger(rule_id="semgrep/not-a-js-rule", module="target.js", symbol="f"), tmp_path
    )
    assert outcome.fired is None


def test_every_javascript_rule_we_ship_has_a_probe():
    """Probe coverage is a hard limit on what can be auto-fixed, so it is asserted.

    A new rule in rules/javascript-security.yaml without a probe means findings that can
    never be proven and therefore never accepted. Better to fail here than to discover it
    as a mystery rejection later.
    """
    import re

    rules = (REPO / "fixladder" / "rules" / "javascript-security.yaml").read_text(encoding="utf-8")
    shipped = set(re.findall(r"^\s*-\s*id:\s*(\S+)", rules, re.M))
    missing = [r for r in shipped if f"semgrep/{r}" not in JS_PROBES]
    assert not missing, f"javascript rules with no probe: {missing}"


# ── arguments the probe does not know about ──────────────────────────────────


def test_a_multi_argument_function_can_be_probed(tmp_path):
    """One real finding in the Phase 5 corpus was unprovable for exactly this reason."""
    pytest.importorskip("requests")
    write(
        tmp_path,
        """
        import requests

        def post_json(url, body):
            return requests.post(url, json=body, verify=False)
    """,
    )
    trigger = Trigger(rule_id=TLS, module="target.py", symbol="post_json", extra_args=({"a": 1},))
    assert run_here(trigger, tmp_path).fired is True


def test_calling_a_function_wrongly_is_our_bug_not_a_defence(tmp_path):
    """Without extra_args this raises TypeError. That is NOT the code refusing a payload.

    Read as a refusal it would score every multi-argument function as safe, silently.
    """
    pytest.importorskip("requests")
    write(
        tmp_path,
        """
        import requests

        def post_json(url, body):
            return requests.post(url, json=body, verify=False)
    """,
    )
    outcome = run_here(Trigger(rule_id=TLS, module="target.py", symbol="post_json"), tmp_path)
    assert outcome.fired is None
    assert outcome.fired is not False
    assert "extra_args" in outcome.error


def test_extra_args_survive_serialisation():
    trigger = Trigger(rule_id=TLS, module="a.py", symbol="f", extra_args=({"b": 1}, 2))
    assert Trigger.from_dict(trigger.to_dict()).extra_args == ({"b": 1}, 2)


# ── sh -c is a shell, whatever API took you there ────────────────────────────


def test_a_shell_wrapper_in_argv_is_still_shell_injection(tmp_path):
    """`["sh", "-c", "ping " + host]` is an argv list AND a shell injection.

    Found by chasing a surviving mutation: no test distinguished an argv list from a
    shell string, and the probe was reporting the commonest real-world shell injection
    as clean. A list is only safe when the program being run is not itself a shell.
    """
    write(
        tmp_path,
        """
        import subprocess

        def ping(host):
            subprocess.run(["sh", "-c", "ping " + host])
    """,
    )
    outcome = fire(tmp_path, SHELL, "ping")
    assert outcome.fired is True, outcome.evidence
    assert "sh" in outcome.evidence


def test_a_plain_argv_list_is_still_not_shell_injection(tmp_path):
    """The other side: the fix must keep passing."""
    write(
        tmp_path,
        """
        import subprocess

        def ping(host):
            subprocess.run(["ping", "-c1", host])
    """,
    )
    assert fire(tmp_path, SHELL, "ping").fired is False


def test_shell_binaries_are_recognised_by_their_leaf_name(tmp_path):
    """/bin/bash is bash. A full path must not slip past the check."""
    write(
        tmp_path,
        """
        import subprocess

        def ping(host):
            subprocess.run(["/bin/bash", "-c", "ping " + host])
    """,
    )
    assert fire(tmp_path, SHELL, "ping").fired is True


# ── the registry answers for JavaScript too ──────────────────────────────────


def test_has_probe_covers_javascript_rules():
    """`has_probe` gates layer 4. If it forgets JS_PROBES, every JS fix is unprovable.

    The earlier test checked the JS_PROBES dict directly, which is not what the ladder
    calls - so a mutation dropping JS_PROBES from has_probe survived.
    """
    for rule_id in JS_PROBES:
        assert has_probe(rule_id) is True, rule_id


def test_every_registered_probe_is_reachable_through_has_probe():
    for rule_id in list(PROBES) + list(JS_PROBES):
        assert has_probe(rule_id) is True, rule_id


@needs_node
def test_the_javascript_probe_tries_more_than_one_payload(tmp_path):
    """A filter that blocks the first payload must not read as a fix.

    Same contract as the Python blocklist test. It survived a mutation slicing
    XSS_PAYLOADS to one entry, because every JS fixture fired on the first try.
    """
    write_js(
        tmp_path,
        """
        function showBio(el, bio) {
          if (bio.indexOf('<img') !== -1) {
            throw new Error('blocked');
          }
          el.innerHTML = bio;
        }
    """,
    )
    outcome = fire_js(tmp_path, XSS, "showBio")
    assert outcome.fired is True, outcome.evidence


@needs_node
def test_javascript_shell_wrapper_in_argv_fires(tmp_path):
    write_js(
        tmp_path,
        """
        const { spawn } = require('child_process');

        function lookup(host) {
          spawn('sh', ['-c', 'nslookup ' + host]);
        }
    """,
    )
    assert fire_js(tmp_path, SHELL_JS, "lookup").fired is True


# ── pointing a probe at real code ────────────────────────────────────────────
#
# Layer 4 attacks a SYMBOL; a scanner reports a LINE. Every eval bridged that by hand
# because each one wrote its own fixtures and already knew the answer. Wiring the stages
# together is what made the gap visible.


def test_the_enclosing_function_is_found_from_a_line_number(tmp_path):
    source = textwrap.dedent(
        """
        import hashlib


        def helper():
            return 1


        def digest(pw):
            return hashlib.md5(pw.encode()).hexdigest()
        """
    ).lstrip()

    assert enclosing_symbol("app/x.py", source, 5) == "helper"
    assert enclosing_symbol("app/x.py", source, 9) == "digest"
    assert enclosing_symbol("app/x.py", source, 99) is None  # past the end of the file


def test_the_innermost_function_wins():
    """A nested helper is what the line is actually inside. Attacking the outer function
    would prove something confident about the wrong code."""
    source = textwrap.dedent(
        """
        def outer(name):
            def inner(value):
                return eval(value)

            return inner(name)
        """
    ).lstrip()

    assert enclosing_symbol("app/x.py", source, 3) == "inner"
    assert enclosing_symbol("app/x.py", source, 5) == "outer"


def test_a_method_is_found_by_its_own_name():
    source = textwrap.dedent(
        """
        class Store:
            def find(self, cur, name):
                cur.execute("SELECT " + name)
        """
    ).lstrip()

    assert enclosing_symbol("app/x.py", source, 3) == "find"


def test_a_line_outside_every_function_resolves_to_nothing():
    """Module-level code has no function to attack, and inventing one would point the
    probe somewhere arbitrary."""
    assert enclosing_symbol("app/x.py", "import os\n\n\ndef f():\n    pass\n", 1) is None


def test_a_language_we_cannot_parse_returns_none_rather_than_guessing():
    """A regular expression would find something plausible in JavaScript and be wrong
    often enough to matter. None is a refusal, and the caller must fail closed on it."""
    assert enclosing_symbol("app/x.js", "function find(name) { db.query(name) }", 1) is None


def test_the_extension_decides_and_not_the_content():
    """The same source, resolved for a .py file and refused for anything else.

    Written this way because the obvious version of the test above proves less than it
    looks: JavaScript is not valid Python, so `ast.parse` fails on it and returns None
    whether or not the extension is checked at all. Dropping the extension check entirely
    would leave that test green. This one uses source that parses perfectly, so the only
    thing that can refuse it is the extension - which is the actual rule, because the
    probe imports its target by path and only a Python file can be imported that way.
    """
    source = "def find(name):\n    return db.query(name)\n"

    assert enclosing_symbol("app/x.py", source, 2) == "find"
    assert enclosing_symbol("app/x.js", source, 2) is None
    assert enclosing_symbol("app/x.txt", source, 2) is None


def test_a_line_number_before_the_first_line_is_refused():
    """0 and negatives are not lines. A scanner that reports one is broken, and resolving
    it to whatever happens to be first would point a probe at an arbitrary function."""
    source = "def find(name):\n    return db.query(name)\n"

    assert enclosing_symbol("app/x.py", source, 0) is None
    assert enclosing_symbol("app/x.py", source, -3) is None


def test_source_that_does_not_parse_returns_none():
    assert enclosing_symbol("app/x.py", "def broken(:\n", 1) is None


def test_a_trigger_is_built_for_a_rule_we_can_prove(tmp_path):
    from fixladder.finding import Finding, Provenance

    finding = Finding(
        source="semgrep",
        rule_id=SQLI,
        asset_id="a",
        location={"kind": "file", "file": "app/users.py", "line": 2},
        provenance=Provenance(scanner="fixladder.sast", scanner_version="1"),
        severity="high",
    )
    source = 'def find(cur, name):\n    cur.execute("SELECT " + name)\n'

    trigger = trigger_for(finding, source)

    assert trigger is not None
    assert trigger.symbol == "find"
    assert trigger.module == "app/users.py"
    assert trigger.rule_id == SQLI


def test_no_probe_means_no_trigger_rather_than_an_unprovable_one():
    """A trigger for a rule with no probe would send a finding down the pipeline that
    could never be accepted, spending a model call to produce a patch nobody may approve."""
    from fixladder.finding import Finding, Provenance

    finding = Finding(
        source="semgrep",
        rule_id="semgrep/no-such-rule",
        asset_id="a",
        location={"kind": "file", "file": "app/users.py", "line": 2},
        provenance=Provenance(scanner="fixladder.sast", scanner_version="1"),
        severity="high",
    )

    assert trigger_for(finding, "def find():\n    pass\n") is None


def test_a_finding_with_no_file_has_no_trigger():
    from fixladder.finding import Finding, Provenance

    finding = Finding(
        source="osv",
        rule_id=SQLI,
        asset_id="a",
        location={"kind": "package", "package": "requests"},
        provenance=Provenance(scanner="fixladder.advisory", scanner_version="1"),
        severity="high",
    )

    assert trigger_for(finding, "") is None
