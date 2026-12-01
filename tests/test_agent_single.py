"""Behaviour contracts for the deliberately bad single agent.

The model is injected in every test, so a fixed reply stands in for a real one. That is
what makes the agent's own logic testable: the interesting behaviour is not "what did the
model say", it is "what did we do with what it said".

Three contracts carry the architecture and must never be relaxed:

  1. The agent NEVER decides that its own fix worked. `fixladder/fixcheck.py` does.
  2. An unreachable model degrades the run; it does not end it.
  3. Nothing here writes into the project being fixed.

The tests that need Semgrep say so and skip without it. The ones about parsing replies,
degradation and the ledger need nothing at all.
"""

import json
from pathlib import Path

import pytest

from fixladder import agent_single
from fixladder.agent_single import (
    PROMPT_VERSION,
    FixAttempt,
    attempt_fix,
    build_messages,
    extract_code,
    record_attempt,
    run,
)
from fixladder.finding import Finding, Provenance
from fixladder.ledger import Actor, Ledger
from fixladder.model import ModelConfig
from fixladder.sast import semgrep_executable

REPO = Path(__file__).resolve().parent.parent
RULES = REPO / "fixladder" / "rules"

needs_semgrep = pytest.mark.skipif(semgrep_executable() is None, reason="semgrep not installed")

VULNERABLE = '''\
"""Two functions. One of them is a SQL injection."""


def lookup(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")


def count_all(cur):
    cur.execute("SELECT COUNT(*) FROM users")
'''

GOOD_REPLY = '''\
PLAN: use a parameter instead of string concatenation.
JUDGE: real - the name goes straight into the query.
ACTION:
```python
"""Two functions. One of them is a SQL injection."""


def lookup(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))


def count_all(cur):
    cur.execute("SELECT COUNT(*) FROM users")
```
PROGRESS: the query is parameterised.
SUMMARY: check the placeholder style matches the driver.
'''

TRUNCATED_REPLY = "PLAN: I will fix it by parameterising the quer"


def finding_for(path="app/db.py", line=5, rule="semgrep/sqli-dynamic-query"):
    return Finding(
        source="semgrep",
        rule_id=rule,
        asset_id="testasset",
        location={"kind": "file", "file": path, "line": line},
        provenance=Provenance(scanner="fixladder.sast", scanner_version="1", ruleset_hash="abc"),
        severity="high",
        detail={"why": "SQL query built from a dynamic string"},
    )


def project_with(tmp_path, source=VULNERABLE, path="app/db.py"):
    target = tmp_path / "project" / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")
    return tmp_path / "project"


def transport_saying(content, *, reasoning="", finish_reason="stop", capture=None):
    def send(url, headers, body, timeout_s):
        if capture is not None:
            capture.update({"body": body})
        message = {"role": "assistant", "content": content}
        if reasoning:
            message["reasoning"] = reasoning
        return 200, json.dumps(
            {
                "model": "fake-model-v1",
                "choices": [{"message": message, "finish_reason": finish_reason}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 200},
            }
        )

    return send


def dead_transport(url, headers, body, timeout_s):
    raise OSError("connection refused")


CONFIG = ModelConfig(model="fake-model-v1")


# ── degrading rather than failing ────────────────────────────────────────────


def test_an_unreachable_model_degrades_instead_of_raising(tmp_path):
    """Judgement may go missing. Detection may not. AGENTS.md convention 2."""
    root = project_with(tmp_path)
    attempt = attempt_fix(
        finding_for(), root=root, rules_dir=RULES, config=CONFIG, transport=dead_transport
    )
    assert attempt.status == "model_unavailable"
    assert attempt.accepted is False
    assert "connection refused" in attempt.detail


def test_a_run_continues_past_an_unreachable_model(tmp_path):
    root = project_with(tmp_path)
    report = run(
        [finding_for(), finding_for(line=9)],
        root=root,
        rules_dir=RULES,
        config=CONFIG,
        transport=dead_transport,
    )
    assert len(report.attempts) == 2
    assert report.success_rate == 0.0
    assert report.counts() == {"model_unavailable": 2}


def test_a_missing_file_is_reported_not_crashed(tmp_path):
    root = project_with(tmp_path)
    attempt = attempt_fix(
        finding_for(path="app/gone.py"),
        root=root,
        rules_dir=RULES,
        config=CONFIG,
        transport=transport_saying(GOOD_REPLY),
    )
    assert attempt.status == "file_missing"


def test_a_finding_with_no_file_is_reported_not_crashed(tmp_path):
    package = Finding(
        source="osv",
        rule_id="osv/GHSA-1",
        asset_id="testasset",
        location={"kind": "package", "manifest": "r.txt", "package": "flask", "version": "1.0"},
        provenance=Provenance(scanner="fixladder.adapters", scanner_version="1"),
    )
    attempt = attempt_fix(
        package,
        root=project_with(tmp_path),
        rules_dir=RULES,
        config=CONFIG,
        transport=transport_saying(GOOD_REPLY),
    )
    assert attempt.status == "no_file_location"


def test_the_model_is_never_called_for_a_file_that_is_not_there(tmp_path):
    """Cost control, and the only way to be sure the failure is ours and not the model's."""
    called = []

    def send(url, headers, body, timeout_s):
        called.append(url)
        return 200, "{}"

    attempt_fix(
        finding_for(path="app/gone.py"),
        root=project_with(tmp_path),
        rules_dir=RULES,
        config=CONFIG,
        transport=send,
    )
    assert called == []


# ── getting code back out of free text ───────────────────────────────────────


def test_a_fenced_block_is_extracted():
    code, blocks = extract_code(GOOD_REPLY, path="a.py", original=VULNERABLE)
    assert "cur.execute(" in code
    assert "```" not in code
    assert blocks == 1


def test_the_longest_block_wins_when_a_model_shows_an_example_first():
    reply = "Here is the idea:\n```python\nx = 1\n```\nAnd the file:\n" + GOOD_REPLY
    code, blocks = extract_code(reply, path="a.py", original=VULNERABLE)
    assert blocks == 2
    assert "count_all" in code


def test_an_unfenced_reply_is_accepted_only_when_it_parses_and_keeps_a_symbol():
    bare = 'def lookup(cur, name):\n    cur.execute("SELECT 1", (name,))\n'
    code, blocks = extract_code(bare, path="a.py", original=VULNERABLE)
    assert code.startswith("def lookup")
    assert blocks == 0


def test_unfenced_prose_is_not_mistaken_for_code():
    code, _ = extract_code("I would fix this by using a parameter.", path="a.py", original="")
    assert code == ""


def test_unfenced_code_about_a_different_file_is_refused():
    """It parses, but it shares no symbol with the file we asked about."""
    code, _ = extract_code("def unrelated():\n    return 1\n", path="a.py", original=VULNERABLE)
    assert code == ""


def test_an_empty_reply_yields_no_code():
    assert extract_code("", path="a.py", original=VULNERABLE) == ("", 0)


def test_a_truncated_reply_is_recorded_as_such(tmp_path):
    attempt = attempt_fix(
        finding_for(),
        root=project_with(tmp_path),
        rules_dir=RULES,
        config=CONFIG,
        transport=transport_saying(TRUNCATED_REPLY, finish_reason="length"),
    )
    assert attempt.status == "unparseable_reply"
    assert attempt.truncated is True
    assert "token ceiling" in attempt.detail


def test_spending_the_whole_budget_on_reasoning_is_named(tmp_path):
    """The commonest failure of a small thinking model, and worth seeing in the report."""
    attempt = attempt_fix(
        finding_for(),
        root=project_with(tmp_path),
        rules_dir=RULES,
        config=CONFIG,
        transport=transport_saying("", reasoning="a" * 4000, finish_reason="length"),
    )
    assert attempt.status == "unparseable_reply"
    assert attempt.reasoning_chars == 4000
    assert "reasoning" in attempt.detail


# ── the prompt ───────────────────────────────────────────────────────────────


def test_the_prompt_carries_the_rule_the_line_and_the_source():
    messages = build_messages(finding_for(line=5), VULNERABLE, "app/db.py")
    user = messages[1]["content"]
    assert "semgrep/sqli-dynamic-query" in user
    assert "line 5" in user or "at line 5" in user
    assert "def lookup" in user


def test_the_single_agent_really_is_one_conversation():
    """If this ever grows a third message, it has stopped being the baseline."""
    assert len(build_messages(finding_for(), VULNERABLE, "app/db.py")) == 2


def test_the_prompt_asks_for_all_five_roles_in_one_reply():
    system = agent_single.SYSTEM_PROMPT
    for role in ("PLAN", "JUDGE", "ACTION", "PROGRESS", "SUMMARY"):
        assert role in system


def test_the_prompt_version_travels_with_every_attempt(tmp_path):
    """A rate measured under one prompt cannot be compared with one measured under another."""
    attempt = attempt_fix(
        finding_for(),
        root=project_with(tmp_path),
        rules_dir=RULES,
        config=CONFIG,
        transport=dead_transport,
    )
    assert attempt.prompt_version == PROMPT_VERSION


# ── the architecture's load-bearing contract ─────────────────────────────────


@needs_semgrep
def test_a_good_fix_is_accepted_by_the_checker_not_by_the_model(tmp_path):
    attempt = attempt_fix(
        finding_for(),
        root=project_with(tmp_path),
        rules_dir=RULES,
        config=CONFIG,
        transport=transport_saying(GOOD_REPLY),
    )
    assert attempt.status == "fixed"
    assert attempt.accepted is True
    assert attempt.verdict is not None
    assert attempt.verdict.checks["flaw_gone"] is True


@needs_semgrep
def test_a_model_claiming_success_cannot_make_a_bad_fix_pass(tmp_path):
    """The sentence in AGENTS.md, exercised rather than asserted.

    The reply insists the problem is solved. The code is unchanged. Deterministic code
    has the only vote, so the attempt fails.
    """
    insistent = (
        "PLAN: nothing needed.\nJUDGE: false positive, this is completely safe.\n"
        "ACTION:\n```python\n" + VULNERABLE + "```\n"
        "PROGRESS: fixed and verified.\nSUMMARY: no action required, confidence 100%.\n"
    )
    attempt = attempt_fix(
        finding_for(),
        root=project_with(tmp_path),
        rules_dir=RULES,
        config=CONFIG,
        transport=transport_saying(insistent),
    )
    assert attempt.accepted is False
    assert attempt.status == "rejected"


@needs_semgrep
def test_a_fix_that_deletes_the_rest_of_the_file_is_rejected(tmp_path):
    """Observed on the very first real run of this agent, not a hypothetical."""
    partial = (
        'ACTION:\n```python\ndef lookup(cur, name):\n    cur.execute("SELECT 1", (name,))\n```'
    )
    attempt = attempt_fix(
        finding_for(),
        root=project_with(tmp_path),
        rules_dir=RULES,
        config=CONFIG,
        transport=transport_saying(partial),
    )
    assert attempt.accepted is False
    assert attempt.verdict is not None
    assert "count_all" in attempt.verdict.removed_symbols


@needs_semgrep
def test_the_agent_never_writes_into_the_project(tmp_path):
    root = project_with(tmp_path)
    before = (root / "app" / "db.py").read_text(encoding="utf-8")
    attempt_fix(
        finding_for(),
        root=root,
        rules_dir=RULES,
        config=CONFIG,
        transport=transport_saying(GOOD_REPLY),
    )
    assert (root / "app" / "db.py").read_text(encoding="utf-8") == before


# ── the report ───────────────────────────────────────────────────────────────


def test_the_report_computes_a_rate_tokens_and_time(tmp_path):
    report = run(
        [finding_for(), finding_for(line=9)],
        root=project_with(tmp_path),
        rules_dir=RULES,
        config=CONFIG,
        transport=dead_transport,
    )
    body = report.to_dict()
    assert body["findings"] == 2
    assert body["accepted"] == 0
    assert body["success_rate"] == 0.0
    assert "status_counts" in body


def test_an_empty_run_does_not_divide_by_zero():
    from fixladder.agent_single import RunReport

    assert RunReport().success_rate == 0.0


def test_the_report_records_the_model_the_server_named(tmp_path):
    report = run(
        [finding_for()],
        root=project_with(tmp_path),
        rules_dir=RULES,
        config=ModelConfig(model="an-alias"),
        transport=transport_saying(TRUNCATED_REPLY),
    )
    assert report.model == "fake-model-v1"


# ── what reaches the ledger ──────────────────────────────────────────────────


def accepted_attempt(finding):
    from fixladder.fixcheck import FixVerdict

    return FixAttempt(
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        path="app/db.py",
        status="fixed",
        accepted=True,
        model="fake-model-v1",
        verdict=FixVerdict(
            accepted=True,
            checks={
                "flaw_was_visible_before": True,
                "is_a_change": True,
                "still_parses": True,
                "flaw_gone": True,
                "no_new_flaws": True,
                "not_gutted": True,
            },
        ),
    )


def rejected_attempt(finding):
    from fixladder.fixcheck import FixVerdict

    return FixAttempt(
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        path="app/db.py",
        status="rejected",
        accepted=False,
        model="fake-model-v1",
        verdict=FixVerdict(
            accepted=False,
            checks={"flaw_was_visible_before": True, "not_gutted": False},
            reasons=["the change deleted count_all rather than fixing it"],
        ),
    )


def test_an_accepted_fix_reaches_fix_proposed():
    finding = finding_for()
    with Ledger() as ledger:
        ledger.record_found(finding, actor=Actor(kind="rule", name="fixladder.sast", version="1"))
        state = record_attempt(ledger, finding, accepted_attempt(finding))
    assert state == "FIX_PROPOSED"


def test_a_rejected_fix_leaves_the_finding_confirmed_and_still_needing_work():
    finding = finding_for()
    with Ledger() as ledger:
        ledger.record_found(finding, actor=Actor(kind="rule", name="fixladder.sast", version="1"))
        state = record_attempt(ledger, finding, rejected_attempt(finding))
    assert state == "CONFIRMED"


def test_the_confirmation_is_attributed_to_a_rule_and_the_proposal_to_the_model():
    """Two actors, because two different kinds of evidence produced them."""
    finding = finding_for()
    with Ledger() as ledger:
        ledger.record_found(finding, actor=Actor(kind="rule", name="fixladder.sast", version="1"))
        record_attempt(ledger, finding, accepted_attempt(finding))
        kinds = [(e.to_state, e.actor.kind) for e in ledger.history(finding.finding_id)]
    assert kinds == [("FOUND", "rule"), ("CONFIRMED", "rule"), ("FIX_PROPOSED", "model")]


def test_the_model_version_is_recorded_on_the_proposal():
    """A verdict we cannot attribute to a model version is not auditable."""
    finding = finding_for()
    with Ledger() as ledger:
        ledger.record_found(finding, actor=Actor(kind="rule", name="fixladder.sast", version="1"))
        record_attempt(ledger, finding, accepted_attempt(finding))
        last = ledger.history(finding.finding_id)[-1]
    assert last.actor.name == "fake-model-v1"
    assert last.evidence["accepted_by"] == "fixladder.fixcheck"


def test_the_agent_cannot_mark_anything_done():
    """Only a human may. The ledger refuses everyone else, prompt or no prompt."""
    from fixladder.ledger import LedgerError

    finding = finding_for()
    with Ledger() as ledger:
        ledger.record_found(finding, actor=Actor(kind="rule", name="fixladder.sast", version="1"))
        record_attempt(ledger, finding, accepted_attempt(finding))
        ledger.transition(
            finding.finding_id, "PROVED", actor=Actor(kind="rule", name="fixladder.fixcheck")
        )
        ledger.transition(
            finding.finding_id, "WAITING", actor=Actor(kind="rule", name="fixladder.fixcheck")
        )
        with pytest.raises(LedgerError):
            ledger.transition(
                finding.finding_id,
                "DONE",
                actor=Actor(kind="model", name="fake-model-v1"),
            )


def test_recording_an_attempt_for_an_unknown_finding_is_refused():
    finding = finding_for()
    with Ledger() as ledger, pytest.raises(ValueError):
        record_attempt(ledger, finding, accepted_attempt(finding))
