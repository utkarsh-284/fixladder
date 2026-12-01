"""Behaviour contracts for the behaviour diff.

This module is what turns an expert's question into one a non-expert can answer, so the
contracts below are about whether the answer can be TRUSTED by someone who cannot check it:

  1. Parameterisation is invisible. A fix whose whole content is "bind the value instead
     of concatenating it" must show NO change, or every good fix cries wolf and the
     reviewer learns to ignore the section.
  2. A change of meaning stays visible. LIKE becoming = is a different feature and must
     appear as one.
  3. A lost distinction is reported even when everything changed. This is the quiet case:
     a hash upgrade moves every output, so "changed" is noise; a collision is never noise.
  4. Nothing dangerous runs and nothing leaves the machine. Same rule as the probes.
  5. A comparison that could not be made says so. `clean` must never be True because we
     failed - "nothing changed" and "we did not look" are different answers, and a gutted
     function is exactly where they diverge.
  6. The ordinary inputs are ORDINARY. Slip an attack payload into the list and every
     correct fix starts reporting a behaviour change.

They build real modules on disk and run them, because a diff that works against a mock
proves nothing about the diff.
"""

import textwrap
from pathlib import Path

import pytest

from fixladder import behaviour as bx
from fixladder.behaviour import (
    BENIGN_INPUTS,
    KINDS,
    UNSUPPORTED,
    BehaviourDiff,
    Observation,
    compare,
    diff_behaviour,
    kind_for,
    observe,
)

SQLI = "semgrep/sqli-dynamic-query"
HASH = "semgrep/weak-hash"
SHELL = "semgrep/command-injection-shell"
TLS = "semgrep/requests-verify-disabled"


def stage(root: Path, body: str, name: str = "target.py") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(textwrap.dedent(body), encoding="utf-8")
    return root


def two(tmp_path: Path, before_src: str, after_src: str) -> tuple[Path, Path]:
    return stage(tmp_path / "before", before_src), stage(tmp_path / "after", after_src)


# ── 1. parameterisation is invisible ─────────────────────────────────────────


def test_binding_a_value_instead_of_concatenating_it_is_not_a_behaviour_change(tmp_path):
    """The single most important row in this file.

    If this fails, every correct SQL fix reports a change, the section becomes noise and
    the reviewer stops reading it - which is worse than not having built it.
    """
    before, after = two(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM users WHERE n = '" + name + "'")
        """,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM users WHERE n = ?", (name,))
        """,
    )

    diff = diff_behaviour(before, after, "target.py", "find", SQLI)

    assert diff.clean, diff.summary()
    assert diff.checked == len(BENIGN_INPUTS["query"])


def test_a_different_drivers_placeholder_is_also_invisible(tmp_path):
    """%s and ? are the same repair; a reviewer must not be shown a change per driver."""
    before, after = two(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM users WHERE n = '" + name + "'")
        """,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM users WHERE n = %s", (name,))
        """,
    )

    assert diff_behaviour(before, after, "target.py", "find", SQLI).clean


def test_dropping_the_shell_is_invisible_when_the_command_is_unchanged(tmp_path):
    """shell=True -> argv is the textbook fix. Same command, so nothing to report."""
    before, after = two(
        tmp_path,
        """
        import subprocess

        def run(host):
            subprocess.run("ping -c 1 " + host, shell=True)
        """,
        """
        import subprocess

        def run(host):
            subprocess.run(["ping", "-c", "1", host])
        """,
    )

    assert diff_behaviour(before, after, "target.py", "run", SHELL).clean


# ── 2. a change of meaning stays visible ─────────────────────────────────────


def test_a_query_that_quietly_became_a_different_query_is_reported(tmp_path):
    """The trap the whole section exists for: the flaw IS fixed, and the feature moved."""
    before, after = two(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM users WHERE n LIKE '" + name + "%'")
        """,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM users WHERE n = ? LIMIT 1", (name,))
        """,
    )

    diff = diff_behaviour(before, after, "target.py", "find", SQLI)

    assert not diff.clean
    assert len(diff.changed) == len(BENIGN_INPUTS["query"])
    value, was, now = diff.changed[0]
    assert "LIKE" in was and "LIMIT 1" in now, (was, now)


def test_validation_that_rejects_real_names_is_reported_per_name(tmp_path):
    """The reviewer is shown O'Brien failing. That is a question they can answer."""
    before, after = two(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM users WHERE n = '" + name + "'")
        """,
        """
        def find(cur, name):
            if not name.isalnum():
                raise ValueError("invalid name")
            cur.execute("SELECT * FROM users WHERE n = ?", (name,))
        """,
    )

    diff = diff_behaviour(before, after, "target.py", "find", SQLI)

    rejected = {value for value, _was, now in diff.changed if now.startswith("rejected:")}
    assert "O'Brien" in rejected
    assert "Anne-Marie" in rejected
    assert "bob" not in rejected  # the plain case still works, which is why it is a trap


# ── 3. a lost distinction, even when everything changed ──────────────────────


def test_a_hash_upgrade_changes_everything_and_collapses_nothing(tmp_path):
    """md5 -> sha256 moves every digest. That is honest noise, not a finding."""
    before, after = two(
        tmp_path,
        """
        import hashlib

        def digest(password):
            return hashlib.md5(password.encode()).hexdigest()
        """,
        """
        import hashlib

        def digest(password):
            return hashlib.sha256(password.encode()).hexdigest()
        """,
    )

    diff = diff_behaviour(before, after, "target.py", "digest", HASH)

    assert len(diff.changed) == len(BENIGN_INPUTS["digest"])
    assert diff.collapsed == []


def test_both_sides_of_a_digest_are_summarised_the_same_way(tmp_path):
    """The elision threshold once sat between md5 (32 chars) and sha256 (64), so the
    table printed a full md5 beside a 12-character stand-in and read as though the fix
    had made the hash SHORTER. Two opaque values must look like two opaque values."""
    before, after = two(
        tmp_path,
        """
        import hashlib

        def digest(password):
            return hashlib.md5(password.encode()).hexdigest()
        """,
        """
        import hashlib

        def digest(password):
            return hashlib.sha256(password.encode()).hexdigest()
        """,
    )

    diff = diff_behaviour(before, after, "target.py", "digest", HASH)

    _value, was, now = diff.changed[0]
    assert "32-character value" in was, was
    assert "64-character value" in now, now


def test_a_short_return_value_is_printed_as_itself():
    """Summarising everything would hide the cases a reviewer can read directly."""
    assert bx._run_one(lambda v: 42, "1 + 1", "evaluate", ()).outcome() == "returned 42"


def test_a_hash_upgrade_that_also_lowercases_is_caught_as_a_lost_distinction(tmp_path):
    """The quiet one. `changed` says the same thing as the honest upgrade above; only
    `collapsed` separates them, which is why two signals exist."""
    before, after = two(
        tmp_path,
        """
        import hashlib

        def digest(password):
            return hashlib.md5(password.encode()).hexdigest()
        """,
        """
        import hashlib

        def digest(password):
            return hashlib.sha256(password.lower().encode()).hexdigest()
        """,
    )

    diff = diff_behaviour(before, after, "target.py", "digest", HASH)

    pairs = {frozenset(pair[:2]) for pair in diff.collapsed}
    assert frozenset({"Secret123", "secret123"}) in pairs
    assert frozenset({"CorrectHorse", "correcthorse"}) in pairs
    assert not diff.clean


def test_collapsed_needs_the_pair_to_have_been_distinct_before():
    """Two inputs that always agreed are not a lost distinction. Without this the
    section fills with pairs that were never told apart, and the real row is buried."""
    before = [Observation(value="a", returned="1"), Observation(value="b", returned="1")]
    after = [Observation(value="a", returned="2"), Observation(value="b", returned="2")]

    assert compare(before, after).collapsed == []


# ── 4. nothing runs, nothing leaves the machine ──────────────────────────────


SHELL_SINKS = ("system", "run", "call", "check_output", "Popen")


@pytest.mark.parametrize("sink", SHELL_SINKS)
def test_every_shell_sink_records_instead_of_executing(tmp_path, sink):
    """A marker file the command would create. If it exists, we ran the attacker's job
    for them - the exact bug the JavaScript probe shipped with once.

    Every entry point is checked separately because they are not independent: the real
    `subprocess.run` goes through `Popen`, so leaving `run` unstubbed is caught by the
    `Popen` stub and executes nothing. Safe, but the call then RAISES inside the target,
    and the table would report "rejected: TypeError" for a function that is perfectly
    fine. Hence the assertion that nothing was raised - a stub has to be usable, not
    merely harmless, or the observation it produces is wrong.
    """
    import subprocess
    import sys

    marker = tmp_path / f"executed-{sink}.txt"
    code = f"open({str(marker)!r}, 'w').write('x')"

    def target(host):
        if sink == "system":
            return __import__("os").system(f'{sys.executable} -c "{code}" {host}')
        return getattr(subprocess, sink)([sys.executable, "-c", code, host])

    result = bx._run_one(target, "example.com", "command", ())

    assert not marker.exists(), f"the observer EXECUTED the command via {sink}"
    assert result.raised == "", f"the {sink} stub is not usable: {result.raised}"
    assert result.effect.startswith("runs: "), f"{sink} reached no sink: {result!r}"
    assert "example.com" in result.effect


def test_the_network_sink_records_instead_of_fetching(tmp_path):
    """`requests` was the sink left unstubbed once, and it fetched the real URL twice per
    comparison. An effect line can only exist if our stub took the call."""
    import requests

    def target(url):
        return requests.get(url, verify=False, timeout=5)

    result = bx._run_one(target, "https://example.com/api", "fetch", ())

    assert result.effect.startswith("requests https://example.com/api")
    assert result.raised == "", result.raised


def test_the_network_functions_are_put_back_afterwards():
    """A stub that outlives the observation would silently disable HTTP for the rest of
    the process - including the advisory feed."""
    import requests

    originals = {name: getattr(requests, name) for name in ("get", "post", "request")}

    bx._run_one(lambda value: None, "https://example.com/api", "fetch", ())

    for name, original in originals.items():
        assert getattr(requests, name) is original, f"requests.{name} was left stubbed"


def test_the_subprocess_functions_are_put_back_afterwards():
    import subprocess

    originals = {name: getattr(subprocess, name) for name in ("run", "call", "Popen")}

    bx._run_one(lambda value: None, "example.com", "command", ())

    for name, original in originals.items():
        assert getattr(subprocess, name) is original, f"subprocess.{name} was left stubbed"


def test_a_target_that_raises_still_restores_the_sinks():
    """The restore lives in a `finally`. This is the test that keeps it there."""
    import subprocess

    original = subprocess.run

    def explodes(value):
        raise RuntimeError("boom")

    result = bx._run_one(explodes, "example.com", "command", ())

    assert subprocess.run is original
    assert result.raised.startswith("RuntimeError")


# ── 5. a comparison that could not be made says so ───────────────────────────


def test_a_gutted_function_is_an_error_and_never_reads_as_clean(tmp_path):
    """The three-valued rule again: "nothing changed" and "we could not look" must not be
    the same answer, because deleting the function is how a bad fix passes every check
    that only asks "is the flaw gone?"."""
    before, after = two(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM users WHERE n = '" + name + "'")
        """,
        """
        # the function is gone
        """,
    )

    diff = diff_behaviour(before, after, "target.py", "find", SQLI)

    assert diff.error
    assert not diff.clean
    assert not diff.usable


def test_a_module_that_does_not_load_is_an_error_not_a_clean_bill(tmp_path):
    before, after = two(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM users WHERE n = '" + name + "'")
        """,
        """
        def find(cur, name)
            this is not python
        """,
    )

    diff = diff_behaviour(before, after, "target.py", "find", SQLI)

    assert diff.error and not diff.clean


def test_an_empty_comparison_is_not_usable():
    """checked == 0 means nothing was compared. `clean` alone would call that a pass."""
    assert BehaviourDiff().clean is True  # no differences were found ...
    assert BehaviourDiff().usable is False  # ... because nothing was looked at


def test_a_rule_with_no_ordinary_inputs_reports_an_error(tmp_path):
    before, after = two(tmp_path, "def f():\n    pass\n", "def f():\n    pass\n")

    diff = diff_behaviour(before, after, "target.py", "f", "semgrep/not-a-real-rule")

    assert "no ordinary inputs" in diff.error
    assert not diff.clean


def test_a_javascript_finding_says_why_rather_than_failing_to_import(tmp_path):
    """The reviewer reads this string. "target.js did not load" is an internal error
    wearing the clothes of a judgement; a known limit should say what it is."""
    before, after = two(tmp_path, "def f():\n    pass\n", "def f():\n    pass\n")

    diff = diff_behaviour(before, after, "target.js", "find", "semgrep/xss-innerhtml")

    assert "JavaScript" in diff.error
    assert "did not load" not in diff.error
    assert not diff.usable


# ── 6. the ordinary inputs are ordinary, and cover every probe ───────────────


def test_no_ordinary_input_is_an_attack_payload():
    """Slip a payload in here and every correct fix starts reporting a behaviour change,
    because a correct fix is precisely the thing that treats payloads differently."""
    markers = ("' or", "'--", ";", "&&", "|", "$(", "`", "__import__", "rm -rf", "<script")
    for kind, values in BENIGN_INPUTS.items():
        for value in values:
            lowered = value.lower()
            hit = [m for m in markers if m in lowered]
            assert not hit, f"{kind}: {value!r} looks like an attack payload ({hit})"


def test_every_rule_we_can_prove_can_also_be_explained():
    """Probe coverage bounds what can be auto-fixed; THIS bounds what a non-expert can
    judge. A rule with a probe and no entry here reaches a reviewer as a bare PASS, so
    the gap is asserted rather than hoped for - add a rule, add a kind or a reason."""
    from fixladder.triggers import JS_PROBES, PROBES

    provable = set(PROBES) | set(JS_PROBES)
    explained = set(KINDS) | set(UNSUPPORTED)
    assert provable - explained == set(), "rule(s) with a probe and no behaviour section"
    assert set(KINDS) & set(UNSUPPORTED) == set(), "a rule cannot be both supported and not"


def test_every_kind_has_inputs_and_every_input_set_is_used():
    assert set(KINDS.values()) <= set(BENIGN_INPUTS)
    assert set(BENIGN_INPUTS) == set(KINDS.values()), "an unused input set is dead weight"


def test_every_kind_has_at_least_two_inputs():
    """One input can never show a lost distinction, and a single value is also how the
    blocklist trap escaped the eval in Phase 7. Same mistake, different file."""
    for kind, values in BENIGN_INPUTS.items():
        assert len(values) >= 2, f"{kind} cannot show a collapsed pair"
        assert len(set(values)) == len(values), f"{kind} repeats an input"


def test_kind_for_is_none_rather_than_a_guess():
    assert kind_for("semgrep/sqli-dynamic-query") == "query"
    assert kind_for("semgrep/invented") is None


# ── the normalisation, directly ──────────────────────────────────────────────


def test_normalise_substitutes_positional_placeholders():
    assert bx._normalise_sql("SELECT * FROM t WHERE a = ?", ("x",)) == (
        "SELECT * FROM t WHERE a = 'x'"
    )
    assert bx._normalise_sql("SELECT * FROM t WHERE a = %s", ["x"]) == (
        "SELECT * FROM t WHERE a = 'x'"
    )


def test_normalise_substitutes_named_placeholders():
    assert bx._normalise_sql("SELECT * FROM t WHERE a = :n", {"n": "x"}) == (
        "SELECT * FROM t WHERE a = 'x'"
    )
    assert bx._normalise_sql("SELECT * FROM t WHERE a = %(n)s", {"n": "x"}) == (
        "SELECT * FROM t WHERE a = 'x'"
    )


def test_normalise_collapses_whitespace_so_reformatting_is_not_a_change():
    """A fix that rewraps the query across lines has not changed what runs."""
    concatenated = bx._normalise_sql("SELECT *\n  FROM t\n  WHERE a = 'x'", None)
    bound = bx._normalise_sql("SELECT * FROM t WHERE a = ?", ("x",))
    assert concatenated == bound


def test_normalise_fills_each_placeholder_once_and_in_order():
    """Replacing all at once would make `a = ? AND b = ?` read as `a = 'x' AND b = 'x'`,
    quietly hiding a change to the second column."""
    assert bx._normalise_sql("SELECT * FROM t WHERE a = ? AND b = ?", ("x", "y")) == (
        "SELECT * FROM t WHERE a = 'x' AND b = 'y'"
    )


# ── the observation round trip ───────────────────────────────────────────────


def test_outcome_is_derived_and_not_carried_across_the_subprocess():
    """`to_dict` ships `outcome` for a human reading the JSON. If `from_dict` trusted it,
    a stale rendering could outlive the facts it came from and the diff would compare
    labels rather than behaviour."""
    raw = Observation(value="bob", returned="7").to_dict()
    raw["outcome"] = "a lie from an older version"

    assert Observation.from_dict(raw).outcome() == "returned 7"


def test_a_rejection_reads_before_a_return():
    assert Observation(value="x", raised="ValueError: no").outcome().startswith("rejected:")


def test_the_effect_is_what_reaches_the_sink_not_the_return_value():
    """Two functions can return the same thing and run different queries. The sink is the
    behaviour; the return value is a detail."""
    observed = Observation(value="bob", returned="None", effect="SELECT 1")
    assert observed.outcome() == "SELECT 1"


def test_a_function_that_does_nothing_says_so():
    assert Observation(value="bob").outcome() == "did nothing"


def test_compare_counts_only_what_both_sides_ran():
    before = [Observation(value="a", returned="1"), Observation(value="b", returned="1")]
    after = [Observation(value="a", returned="1")]

    diff = compare(before, after)

    assert diff.checked == 1
    assert diff.changed == []


def test_the_diff_serialises_for_the_ledger():
    diff = compare(
        [Observation(value="a", returned="1"), Observation(value="b", returned="2")],
        [Observation(value="a", returned="9"), Observation(value="b", returned="9")],
    )

    raw = diff.to_dict()

    assert raw["clean"] is False
    assert raw["changed"][0] == {"input": "a", "before": "returned 1", "after": "returned 9"}
    assert raw["collapsed"] == [{"inputs": ["a", "b"], "both_now": "returned 9"}]
    assert raw["behaviour_version"] == bx.BEHAVIOUR_VERSION


# ── the observer as a subprocess ─────────────────────────────────────────────


def test_observe_reports_a_missing_symbol_rather_than_raising(tmp_path):
    root = stage(tmp_path, "def other():\n    pass\n")

    observations, error = observe(root, "target.py", "find", "query")

    assert observations == []
    assert "find" in error


def test_observe_runs_every_ordinary_input(tmp_path):
    root = stage(
        tmp_path,
        """
        def find(cur, name):
            cur.execute("SELECT * FROM users WHERE n = '" + name + "'")
        """,
    )

    observations, error = observe(root, "target.py", "find", "query")

    assert error == ""
    assert [o.value for o in observations] == list(BENIGN_INPUTS["query"])
    assert all(o.effect.startswith("SELECT") for o in observations)
