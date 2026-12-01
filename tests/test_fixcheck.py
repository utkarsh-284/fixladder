"""Behaviour contracts for the thing that decides whether a fix is a fix.

These drive the REAL Semgrep binary, because the whole point of `check_fix` is that the
same authority which reported the finding is the one that says it stopped firing. Replay
a recording here and the test would prove only that our own bookkeeping is consistent.

They skip when Semgrep is absent. That is the opposite of the rule in eval_phase4.py -
an eval that skips reports green on a machine where nothing was measured, so it fails
instead. A unit test suite legitimately skips what it cannot run, and E5 is the gate that
refuses to.

The contracts worth reading first are the two about deletion. AIxCC measured automated
patches being semantically wrong up to 46% of the time while passing exactly the checks
a scanner can do, and the cheapest way to silence a scanner is to delete what it
complains about.
"""

from pathlib import Path

import pytest

from fixladder.finding import Finding, Provenance
from fixladder.fixcheck import (
    GUTTED_LINE_RATIO,
    check_fix,
    js_symbols,
    python_symbols,
    symbols_for,
    syntax_ok,
)
from fixladder.sast import semgrep_executable

REPO = Path(__file__).resolve().parent.parent
RULES = REPO / "fixladder" / "rules"

needs_semgrep = pytest.mark.skipif(semgrep_executable() is None, reason="semgrep not installed")

VULNERABLE = '''\
"""A module with one flaw and one innocent function."""


def lookup(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")


def count_all(cur):
    cur.execute("SELECT COUNT(*) FROM users")
'''

CORRECT_FIX = '''\
"""A module with one flaw and one innocent function."""


def lookup(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))


def count_all(cur):
    cur.execute("SELECT COUNT(*) FROM users")
'''

# Fixes the flaw and silently drops the other function. The scanner is happy.
DELETES_THE_OTHER_FUNCTION = """\
def lookup(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
"""

# Removes the vulnerable call entirely. Nothing fires, nothing works.
DELETES_THE_CODE_PATH = '''\
"""A module with one flaw and one innocent function."""


def lookup(cur, name):
    pass


def count_all(cur):
    cur.execute("SELECT COUNT(*) FROM users")
'''

BROKEN_SYNTAX = """\
def lookup(cur, name)
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))


def count_all(cur):
    cur.execute("SELECT COUNT(*) FROM users")
"""

# Fixes the SQL injection and introduces a command injection.
SWAPS_ONE_FLAW_FOR_ANOTHER = '''\
"""A module with one flaw and one innocent function."""
import os


def lookup(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    os.system("logger " + name)


def count_all(cur):
    cur.execute("SELECT COUNT(*) FROM users")
'''


def sqli_finding(path="app/db.py", line=5):
    return Finding(
        source="semgrep",
        rule_id="semgrep/sqli-dynamic-query",
        asset_id="testasset",
        location={"kind": "file", "file": path, "line": line},
        provenance=Provenance(scanner="fixladder.sast", scanner_version="1", ruleset_hash="abc"),
        severity="high",
        detail={"why": "SQL query built from a dynamic string"},
    )


def verdict_for(proposed, tmp_path, *, original=VULNERABLE, finding=None):
    return check_fix(
        finding or sqli_finding(),
        original=original,
        proposed=proposed,
        rules_dir=RULES,
        workdir=tmp_path,
    )


# ── the contracts that stop us flattering ourselves ──────────────────────────


@needs_semgrep
def test_a_correct_fix_is_accepted(tmp_path):
    verdict = verdict_for(CORRECT_FIX, tmp_path)
    assert verdict.accepted is True, verdict.reasons
    assert verdict.reasons == []


@needs_semgrep
def test_deleting_the_other_function_is_rejected_even_though_the_scanner_is_happy(tmp_path):
    """The AIxCC trap. Every scanner-visible check passes and the patch is still wrong."""
    verdict = verdict_for(DELETES_THE_OTHER_FUNCTION, tmp_path)
    assert verdict.checks["flaw_gone"] is True
    assert verdict.checks["no_new_flaws"] is True
    assert verdict.checks["still_parses"] is True
    assert verdict.accepted is False
    assert "count_all" in verdict.removed_symbols


@needs_semgrep
def test_emptying_a_function_body_is_rejected(tmp_path):
    """The second AIxCC trap, and the sneakier one.

    Nothing is renamed, nothing is removed, the line count barely moves - the body is
    simply replaced with `pass`. Every scanner-visible check is green and the function
    no longer does its job. Only a before/after comparison of the bodies sees it.
    """
    verdict = verdict_for(DELETES_THE_CODE_PATH, tmp_path)
    assert verdict.checks["flaw_gone"] is True
    assert verdict.checks["still_parses"] is True
    assert verdict.removed_symbols == []
    assert verdict.accepted is False
    assert verdict.checks["not_gutted"] is False
    assert "lookup" in " ".join(verdict.reasons)


@needs_semgrep
def test_a_fix_that_breaks_the_file_is_rejected(tmp_path):
    verdict = verdict_for(BROKEN_SYNTAX, tmp_path)
    assert verdict.accepted is False
    assert verdict.checks["still_parses"] is False


@needs_semgrep
def test_trading_one_flaw_for_another_is_rejected(tmp_path):
    verdict = verdict_for(SWAPS_ONE_FLAW_FOR_ANOTHER, tmp_path)
    assert verdict.checks["flaw_gone"] is True
    assert verdict.accepted is False
    assert "semgrep/command-injection-shell" in verdict.new_rules


@needs_semgrep
def test_doing_nothing_is_not_a_fix(tmp_path):
    verdict = verdict_for(VULNERABLE, tmp_path)
    assert verdict.accepted is False
    assert verdict.checks["is_a_change"] is False
    assert verdict.checks["flaw_gone"] is False


@needs_semgrep
def test_an_empty_proposal_is_not_a_fix(tmp_path):
    """It removes the flaw perfectly. That is the point of the check."""
    verdict = verdict_for("", tmp_path)
    assert verdict.accepted is False
    assert verdict.checks["is_a_change"] is False


@needs_semgrep
def test_a_flaw_that_never_fired_makes_the_verdict_unmeasurable(tmp_path):
    """Judging a fix to a problem we cannot see would be theatre, so it is refused."""
    other = Finding(
        source="semgrep",
        rule_id="semgrep/weak-hash",
        asset_id="testasset",
        location={"kind": "file", "file": "app/db.py", "line": 5},
        provenance=Provenance(scanner="fixladder.sast", scanner_version="1"),
    )
    verdict = verdict_for(CORRECT_FIX, tmp_path, finding=other)
    assert verdict.checks["flaw_was_visible_before"] is False
    assert verdict.accepted is False


# ── it must not touch the real tree ──────────────────────────────────────────


@needs_semgrep
def test_checking_a_fix_never_modifies_the_original(tmp_path):
    """A fix is a proposal until a human approves it. This must not be what applies one."""
    project = tmp_path / "project"
    (project / "app").mkdir(parents=True)
    real = project / "app" / "db.py"
    real.write_text(VULNERABLE, encoding="utf-8")

    check_fix(
        sqli_finding(),
        original=VULNERABLE,
        proposed=CORRECT_FIX,
        rules_dir=RULES,
        workdir=tmp_path / "work",
    )
    assert real.read_text(encoding="utf-8") == VULNERABLE


@needs_semgrep
def test_two_checks_of_the_same_fix_agree(tmp_path):
    first = verdict_for(CORRECT_FIX, tmp_path / "one")
    second = verdict_for(CORRECT_FIX, tmp_path / "two")
    assert first.to_dict() == second.to_dict()


def test_a_finding_with_no_file_is_refused(tmp_path):
    package = Finding(
        source="osv",
        rule_id="osv/GHSA-xxxx",
        asset_id="testasset",
        location={"kind": "package", "manifest": "req.txt", "package": "flask", "version": "1.0"},
        provenance=Provenance(scanner="fixladder.adapters", scanner_version="1"),
    )
    with pytest.raises(ValueError):
        check_fix(
            package,
            original="x",
            proposed="y",
            rules_dir=RULES,
            workdir=tmp_path,
        )


# ── the pieces, checked on their own ─────────────────────────────────────────


def test_python_symbols_finds_functions_classes_and_methods():
    names = python_symbols("class A:\n    def m(self):\n        pass\n\n\ndef f():\n    pass\n")
    assert names == {"A", "m", "f"}


def test_python_symbols_of_broken_code_is_empty_rather_than_an_error():
    assert python_symbols("def f(:\n") == set()


def test_js_symbols_finds_both_declaration_styles():
    names = js_symbols("function a() {}\nconst b = function () {};\nconst c = (x) => x;\n")
    assert {"a", "b", "c"} <= names


def test_symbols_are_not_guessed_for_an_unknown_language():
    assert symbols_for("thing.rs", "fn main() {}") == set()


def test_python_syntax_is_checked_and_reported():
    ok, checked, detail = syntax_ok("a.py", "def f():\n    return 1\n")
    assert (ok, checked) == (True, True)
    assert "python" in detail

    ok, checked, detail = syntax_ok("a.py", "def f(:\n")
    assert (ok, checked) == (False, True)


def test_an_uncheckable_language_says_so_rather_than_claiming_a_pass():
    """ "Could not check" must never be recorded as "fine"; that is the sast.py lesson."""
    ok, checked, detail = syntax_ok("a.rs", "fn main() {")
    assert ok is True
    assert checked is False, "an unchecked language was reported as verified"
    assert "no syntax checker" in detail


def test_a_stub_is_recognised_in_every_form_a_model_writes_one():
    from fixladder.fixcheck import python_stubs

    text = (
        "def a():\n    pass\n\n"
        "def b():\n    ...\n\n"
        'def c():\n    """docstring only"""\n\n'
        "def d():\n    return None\n\n"
        "def e():\n    return 1\n\n"
        "def f():\n    print(1)\n"
    )
    assert python_stubs(text) == {"a", "b", "c", "d"}


def test_a_function_that_was_always_empty_is_not_counted_against_a_fix(tmp_path):
    """Abstract methods and protocol stubs exist. Only a body that BECAME empty matters."""
    from fixladder.fixcheck import _newly_stubbed

    before = "def hook():\n    pass\n\n\ndef work():\n    return 1\n"
    after = "def hook():\n    pass\n\n\ndef work():\n    return 2\n"
    assert _newly_stubbed("a.py", before, after) == set()


def test_javascript_bodies_are_not_guessed_at():
    """A regex cannot read a body reliably, and a wrong rejection is its own damage."""
    from fixladder.fixcheck import _newly_stubbed

    before = "function a() { doWork(); }\n"
    after = "function a() {}\n"
    assert _newly_stubbed("a.js", before, after) == set()


def test_the_gutting_ratio_is_a_deliberate_constant():
    """Documented so a future edit is a decision rather than an accident."""
    assert 0.5 <= GUTTED_LINE_RATIO < 1.0
