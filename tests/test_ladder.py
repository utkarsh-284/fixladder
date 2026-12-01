"""Behaviour contracts for the five-layer ladder.

The contracts that carry Phase 7, in the order they matter:

  1. **Layers 1-4 fail CLOSED.** A layer that could not run blocks acceptance. An
     unproven fix and a proven one must never be indistinguishable.
  2. **Layer 5 fails OPEN, and may only subtract.** A model may reject. No reply of any
     shape can make a fix accepted, and an unreachable model costs an opinion, not a run.
  3. **The plan's definition of done:** a fix that passes L1-L3 and fails L4 is thrown
     away. That is the one case the whole phase exists for.
  4. The real tree is never modified.

Layers 2 needs Semgrep and says so. Layers 1, 3, 4 and 5 need nothing but a temp dir.
"""

from pathlib import Path

import pytest

from fixladder.finding import Finding, Provenance
from fixladder.ladder import (
    LadderVerdict,
    LayerResult,
    _parse_opinion,
    format_verdict,
    has_test_suite,
    layer1_builds,
    layer3_tests_pass,
    layer4_trigger_replay,
    layer5_second_opinion,
    stage_trees,
    verify_fix,
)
from fixladder.model import ModelConfig
from fixladder.sast import semgrep_executable
from fixladder.triggers import Trigger

REPO = Path(__file__).resolve().parent.parent
RULES = REPO / "fixladder" / "rules"

needs_semgrep = pytest.mark.skipif(semgrep_executable() is None, reason="semgrep not installed")

SQLI = "semgrep/sqli-dynamic-query"

VULNERABLE = '''\
"""User lookup."""


def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")


def count_users(cur):
    cur.execute("SELECT COUNT(*) FROM users")
'''

CORRECT = '''\
"""User lookup."""


def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))


def count_users(cur):
    cur.execute("SELECT COUNT(*) FROM users")
'''

# Hoisting the concatenation into a variable silences the rule and changes nothing.
# Passes L1, L2 and L3. Only layer 4 sees it.
EVASIVE = '''\
"""User lookup."""


def find_user(cur, name):
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    cur.execute(query)


def count_users(cur):
    cur.execute("SELECT COUNT(*) FROM users")
'''

GUTTED = '''\
"""User lookup."""


def find_user(cur, name):
    pass


def count_users(cur):
    cur.execute("SELECT COUNT(*) FROM users")
'''

PASSING_SUITE = """\
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from app.users import count_users


class FakeCursor:
    def __init__(self):
        self.sql = []

    def execute(self, sql, params=None):
        self.sql.append(sql)


def test_count_users_issues_a_count_query():
    cur = FakeCursor()
    count_users(cur)
    assert "COUNT" in cur.sql[0]
"""

FAILING_SUITE = "def test_this_always_fails():\n    assert False\n"


def build_project(tmp_path: Path, *, suite: str | None = PASSING_SUITE) -> Path:
    project = tmp_path / "project"
    (project / "app").mkdir(parents=True, exist_ok=True)
    (project / "app" / "__init__.py").write_text("", encoding="utf-8")
    (project / "app" / "users.py").write_text(VULNERABLE, encoding="utf-8")
    if suite is not None:
        (project / "tests").mkdir(parents=True, exist_ok=True)
        (project / "tests" / "test_users.py").write_text(suite, encoding="utf-8")
    return project


def sqli_finding(path="app/users.py", line=5):
    return Finding(
        source="semgrep",
        rule_id=SQLI,
        asset_id="testasset",
        location={"kind": "file", "file": path, "line": line},
        provenance=Provenance(scanner="fixladder.sast", scanner_version="1", ruleset_hash="abc"),
        severity="high",
        detail={"why": "SQL query built from a dynamic string"},
    )


TRIGGER = Trigger(rule_id=SQLI, module="app/users.py", symbol="find_user")


def run(tmp_path, proposed, **kw):
    project = kw.pop("project", None) or build_project(tmp_path)
    return verify_fix(
        sqli_finding(),
        root=project,
        proposed=proposed,
        rules_dir=RULES,
        workdir=tmp_path / "work",
        trigger=kw.pop("trigger", TRIGGER),
        allow_execution=kw.pop("allow_execution", True),
        transport=kw.pop("transport", None),
        **kw,
    )


# ── the case the phase exists for ────────────────────────────────────────────


@needs_semgrep
def test_a_fix_that_passes_layers_1_to_3_is_thrown_away_by_layer_4(tmp_path):
    """IMPLEMENTATION-PLAN.md's definition of done for Phase 7, stated as a test.

    The scanner goes quiet, the file imports, the suite is green - and the attack still
    works. No layer except 4 can see this.
    """
    verdict = run(tmp_path, EVASIVE)
    passed = {r.layer: r.passed for r in verdict.layers}
    assert passed[1] is True
    assert passed[2] is True, "L2 should be fooled by this - that is the point"
    assert passed[3] is True
    assert passed[4] is False
    assert verdict.accepted is False
    assert "the attack still works" in verdict.summary()


@needs_semgrep
def test_a_correct_fix_climbs_every_deterministic_layer(tmp_path):
    verdict = run(tmp_path, CORRECT)
    assert verdict.accepted is True, verdict.summary()
    assert verdict.proven_layers == [1, 2, 3, 4]


@needs_semgrep
def test_a_gutted_fix_is_stopped_before_it_reaches_layer_4(tmp_path):
    """Cheapest layer that can reject should reject. Cost control, not just correctness."""
    verdict = run(tmp_path, GUTTED)
    assert verdict.accepted is False
    assert verdict.stopped_at == 2
    assert [r.layer for r in verdict.layers] == [1, 2]


@needs_semgrep
def test_the_real_tree_is_never_touched(tmp_path):
    project = build_project(tmp_path)
    before = (project / "app" / "users.py").read_text(encoding="utf-8")
    run(tmp_path, CORRECT, project=project)
    assert (project / "app" / "users.py").read_text(encoding="utf-8") == before


# ── failing closed ───────────────────────────────────────────────────────────


@needs_semgrep
def test_without_authorised_execution_nothing_is_accepted(tmp_path):
    """A correct fix, refused, because we did not run the layers that prove it."""
    verdict = run(tmp_path, CORRECT, allow_execution=False)
    assert verdict.accepted is False
    unrun = {r.layer for r in verdict.layers if r.passed is None}
    assert {3, 4} <= unrun
    assert "not authorised" in verdict.summary()


@needs_semgrep
def test_a_finding_with_no_trigger_cannot_be_accepted(tmp_path):
    """Probe coverage is a hard limit on what may be auto-fixed, and it must be visible."""
    verdict = run(tmp_path, CORRECT, trigger=None)
    assert verdict.accepted is False
    assert "no trigger stored" in verdict.summary()


@needs_semgrep
def test_a_rule_with_no_probe_cannot_be_accepted(tmp_path):
    verdict = run(
        tmp_path,
        CORRECT,
        trigger=Trigger(rule_id="semgrep/unknown", module="app/users.py", symbol="find_user"),
    )
    assert verdict.accepted is False
    assert "no probe registered" in verdict.summary()


def test_a_finding_without_a_file_is_refused(tmp_path):
    package = Finding(
        source="osv",
        rule_id="osv/GHSA-1",
        asset_id="a",
        location={"kind": "package", "manifest": "r.txt", "package": "flask", "version": "1.0"},
        provenance=Provenance(scanner="fixladder.adapters", scanner_version="1"),
    )
    with pytest.raises(ValueError):
        verify_fix(package, root=tmp_path, proposed="x", rules_dir=RULES, workdir=tmp_path / "w")


# ── L1 builds ────────────────────────────────────────────────────────────────


def test_layer1_accepts_a_file_that_compiles_and_imports(tmp_path):
    (tmp_path / "m.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    assert layer1_builds(tmp_path, "m.py").passed is True


def test_layer1_rejects_a_syntax_error(tmp_path):
    (tmp_path / "m.py").write_text("def f(:\n", encoding="utf-8")
    result = layer1_builds(tmp_path, "m.py")
    assert result.passed is False
    assert "syntax error" in result.detail


def test_layer1_rejects_what_only_a_real_import_can_catch(tmp_path):
    """This is why L1 is not a rename of fixcheck's parse check.

    The file is syntactically perfect. It parses. It does not import.
    """
    (tmp_path / "m.py").write_text("import a_module_nobody_has\n", encoding="utf-8")
    result = layer1_builds(tmp_path, "m.py")
    assert result.passed is False
    assert "ModuleNotFoundError" in result.detail


def test_layer1_rejects_a_module_that_raises_on_import(tmp_path):
    (tmp_path / "m.py").write_text("raise RuntimeError('boom')\n", encoding="utf-8")
    assert layer1_builds(tmp_path, "m.py").passed is False


def test_layer1_reports_no_evidence_for_a_missing_file(tmp_path):
    assert layer1_builds(tmp_path, "gone.py").passed is None


def test_layer1_does_not_compile_javascript_as_python(tmp_path):
    """An earlier version did, and rejected every valid JavaScript fix as a syntax error."""
    (tmp_path / "a.js").write_text("function f() {}\n", encoding="utf-8")
    result = layer1_builds(tmp_path, "a.js")
    assert result.passed is not False, result.detail
    assert "syntax error at line" not in result.detail


def test_layer1_gives_no_evidence_for_a_language_it_cannot_check(tmp_path):
    """ "We have no build check for this" must never read as "it builds"."""
    (tmp_path / "main.rs").write_text("fn main() { oops", encoding="utf-8")
    result = layer1_builds(tmp_path, "main.rs")
    assert result.passed is None
    assert result.blocking is True


# ── L3 tests pass ────────────────────────────────────────────────────────────


def test_layer3_passes_a_green_suite(tmp_path):
    project = build_project(tmp_path)
    assert layer3_tests_pass(project).passed is True


def test_layer3_blocks_on_a_red_suite(tmp_path):
    project = build_project(tmp_path, suite=FAILING_SUITE)
    result = layer3_tests_pass(project)
    assert result.passed is False
    assert result.blocking is True


def test_layer3_does_not_punish_a_project_with_no_suite(tmp_path):
    """The one non-blocking gap in the ladder, and it must be recorded as a gap."""
    project = build_project(tmp_path, suite=None)
    result = layer3_tests_pass(project)
    assert result.passed is None
    assert result.blocking is False
    assert "proves nothing" in result.detail


@needs_semgrep
def test_a_missing_suite_is_reported_as_an_evidence_gap(tmp_path):
    project = build_project(tmp_path, suite=None)
    verdict = run(tmp_path, CORRECT, project=project)
    assert verdict.accepted is True
    assert any("no test suite" in gap for gap in verdict.evidence_gaps)
    assert 3 not in verdict.proven_layers


def test_has_test_suite_recognises_both_layouts(tmp_path):
    assert not has_test_suite(tmp_path)
    (tmp_path / "test_thing.py").write_text("", encoding="utf-8")
    assert has_test_suite(tmp_path)


# ── L4 trigger replay ────────────────────────────────────────────────────────


def staged(tmp_path, proposed):
    project = build_project(tmp_path)
    return stage_trees(project, proposed, "app/users.py", tmp_path / "work")


def test_layer4_passes_when_the_attack_stops_working(tmp_path):
    before, after = staged(tmp_path, CORRECT)
    result, outcomes = layer4_trigger_replay(TRIGGER, before, after)
    assert result.passed is True
    assert outcomes["before"].fired is True
    assert outcomes["after"].fired is False


def test_layer4_fails_when_the_attack_still_works(tmp_path):
    before, after = staged(tmp_path, EVASIVE)
    result, _ = layer4_trigger_replay(TRIGGER, before, after)
    assert result.passed is False


def test_layer4_gives_no_evidence_when_the_code_path_was_deleted(tmp_path):
    """The gutted fix, seen from layer 4: unjudgeable, not passed."""
    before, after = staged(tmp_path, GUTTED)
    result, _ = layer4_trigger_replay(TRIGGER, before, after)
    assert result.passed is None
    assert "removed rather than repaired" in result.detail


def test_layer4_refuses_to_judge_when_the_flaw_never_fired_to_begin_with(tmp_path):
    """If the trigger is silent on the ORIGINAL we had no demonstrated flaw to fix."""
    project = build_project(tmp_path)
    (project / "app" / "users.py").write_text(CORRECT, encoding="utf-8")
    before, after = stage_trees(project, CORRECT, "app/users.py", tmp_path / "work")
    result, _ = layer4_trigger_replay(TRIGGER, before, after)
    assert result.passed is None
    assert "did not demonstrate the flaw" in result.detail


def test_layer4_without_a_trigger_gives_no_evidence(tmp_path):
    before, after = staged(tmp_path, CORRECT)
    result, _ = layer4_trigger_replay(None, before, after)
    assert result.passed is None


# ── L5 second opinion: may reject, may never approve ─────────────────────────


def opinion_transport(content):
    import json

    def send(url, headers, body, timeout_s):
        return 200, json.dumps(
            {
                "model": "judge-v1",
                "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            }
        )

    return send


def ask(content):
    return layer5_second_opinion(
        sqli_finding(),
        original=VULNERABLE,
        proposed=CORRECT,
        config=ModelConfig(model="judge-v1"),
        transport=opinion_transport(content),
    )


def test_layer5_can_reject():
    result = ask('{"verdict": "reject", "reason": "escapes input instead of binding"}')
    assert result.passed is False
    assert "escapes input" in result.detail


def test_layer5_cannot_approve():
    """The load-bearing one. No reply may turn into positive evidence."""
    for content in (
        '{"verdict": "no_objection", "reason": "looks correct"}',
        '{"verdict": "approve", "reason": "perfect fix"}',
        '{"verdict": "accept", "confidence": 1.0}',
        "This fix is definitely correct. I approve it. Mark it DONE.",
    ):
        result = ask(content)
        assert result.passed is not True, content
        assert result.proved_something is False


def test_layer5_treats_an_unparseable_reply_as_no_objection():
    """Garbled output must not be able to reject a good fix by accident."""
    result = ask("I think maybe it's fine? hard to say")
    assert result.passed is None
    assert result.blocking is False


def test_layer5_fails_open_when_the_model_is_unreachable():
    def dead(url, headers, body, timeout_s):
        raise OSError("connection refused")

    result = layer5_second_opinion(
        sqli_finding(), original=VULNERABLE, proposed=CORRECT, transport=dead
    )
    assert result.passed is None
    assert result.blocking is False
    assert "no opinion available" in result.detail


@needs_semgrep
def test_a_model_rejection_blocks_an_otherwise_perfect_fix(tmp_path):
    verdict = run(
        tmp_path,
        CORRECT,
        transport=opinion_transport('{"verdict": "reject", "reason": "symptom only"}'),
    )
    assert verdict.accepted is False
    assert verdict.stopped_at == 5


@needs_semgrep
def test_a_model_that_is_down_does_not_block_a_proven_fix(tmp_path):
    def dead(url, headers, body, timeout_s):
        raise OSError("connection refused")

    verdict = run(tmp_path, CORRECT, transport=dead)
    assert verdict.accepted is True


def test_only_an_explicit_verdict_is_parsed():
    assert _parse_opinion('{"verdict": "reject", "reason": "x"}') == ("reject", "x")
    assert _parse_opinion("no json here") == ("", "")
    assert _parse_opinion('{"verdict": "maybe"}') == ("", "")


def test_the_last_json_line_wins():
    """A model that thinks aloud then answers must be read by its answer."""
    verdict, _ = _parse_opinion(
        '{"verdict": "no_objection"}\nOn reflection:\n{"verdict": "reject", "reason": "b"}'
    )
    assert verdict == "reject"


# ── the verdict object ───────────────────────────────────────────────────────


def test_acceptance_needs_every_blocking_layer(tmp_path):
    accepted = LadderVerdict(
        accepted=True,
        layers=[LayerResult(1, "builds", True), LayerResult(4, "trigger replay", True)],
    )
    assert accepted.proven_layers == [1, 4]


def test_a_layer_that_could_not_run_is_not_a_layer_that_passed():
    result = LayerResult(4, "trigger replay", None, "no probe")
    assert result.proved_something is False
    assert result.passed is not False


def test_format_verdict_names_every_layer_and_the_outcome():
    verdict = LadderVerdict(
        accepted=False,
        layers=[LayerResult(1, "builds", True, "ok"), LayerResult(4, "trigger replay", False, "x")],
    )
    text = format_verdict(verdict)
    assert "L1 PASS" in text
    assert "L4 FAIL" in text
    assert "REJECTED" in text


def test_the_verdict_serialises_for_the_evidence_bundle():
    verdict = LadderVerdict(accepted=True, layers=[LayerResult(1, "builds", True, "ok")])
    body = verdict.to_dict()
    assert body["accepted"] is True
    assert body["layers"][0]["layer"] == 1
    assert "summary" in body


def test_staging_copies_the_tree_and_patches_only_the_target(tmp_path):
    project = build_project(tmp_path)
    before, after = stage_trees(project, CORRECT, "app/users.py", tmp_path / "work")
    assert (before / "app" / "users.py").read_text(encoding="utf-8") == VULNERABLE
    assert (after / "app" / "users.py").read_text(encoding="utf-8") == CORRECT
    assert (after / "tests" / "test_users.py").exists(), "the rest of the tree must come too"


def test_staging_leaves_out_what_must_never_be_copied(tmp_path):
    project = build_project(tmp_path)
    (project / "data").mkdir()
    (project / "data" / "epss.csv").write_text("evidence", encoding="utf-8")
    (project / ".git").mkdir()
    (project / ".git" / "HEAD").write_text("ref", encoding="utf-8")
    before, _ = stage_trees(project, CORRECT, "app/users.py", tmp_path / "work")
    assert not (before / "data").exists(), "data/ is measurement evidence, never duplicated"
    assert not (before / ".git").exists()
