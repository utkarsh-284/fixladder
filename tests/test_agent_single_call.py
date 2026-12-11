"""The agent can be told HOW to ask the model, without changing who judges the answer.

`attempt_fix` and `run` take a `call` argument that defaults to the plain `complete`. The
benchmark passes a streaming call so each attempt also records when the first piece
arrived. These tests use a reply with no code block, so the attempt ends as
"unparseable_reply" before any scan: nothing here needs Semgrep or a model.
"""

import json

from fixladder.agent_single import FixAttempt, attempt_fix, run
from fixladder.finding import Finding, Provenance
from fixladder.model import ModelConfig, ModelReply

SOURCE = "def lookup(cur, name):\n    cur.execute('SELECT ' + name)\n"


def finding(path="app/db.py"):
    return Finding(
        source="semgrep",
        rule_id="semgrep/sqli-dynamic-query",
        asset_id="testasset",
        location={"kind": "file", "file": path, "line": 2},
        provenance=Provenance(scanner="fixladder.sast", scanner_version="1", ruleset_hash="abc"),
        severity="high",
        detail={"why": "SQL query built from a dynamic string"},
    )


def project(tmp_path):
    target = tmp_path / "project" / "app" / "db.py"
    target.parent.mkdir(parents=True)
    target.write_text(SOURCE, encoding="utf-8")
    return tmp_path / "project"


def streamed_reply(**overrides):
    values = {
        "text": "I am not sure what to do.",
        "model": "served-v1",
        "finish_reason": "stop",
        "prompt_tokens": 40,
        "completion_tokens": 25,
        "seconds": 3.0,
        "first_reasoning_s": 0.5,
        "first_answer_s": 2.0,
    }
    values.update(overrides)
    return ModelReply(**values)


def test_the_call_that_is_passed_in_is_the_one_used(tmp_path):
    asked = []

    def fake_call(messages, *, config, transport):
        asked.append((messages, config.model))
        return streamed_reply()

    attempt = attempt_fix(
        finding(),
        root=project(tmp_path),
        rules_dir=tmp_path,
        config=ModelConfig(model="m-x"),
        call=fake_call,
    )
    assert len(asked) == 1
    assert asked[0][1] == "m-x"
    assert attempt.status == "unparseable_reply"


def test_timings_and_tokens_from_the_reply_land_on_the_attempt(tmp_path):
    attempt = attempt_fix(
        finding(),
        root=project(tmp_path),
        rules_dir=tmp_path,
        call=lambda messages, *, config, transport: streamed_reply(),
    )
    assert attempt.first_reasoning_s == 0.5
    assert attempt.first_answer_s == 2.0
    assert attempt.prompt_tokens == 40
    assert attempt.completion_tokens == 25
    assert attempt.seconds == 3.0


def test_the_default_call_is_the_plain_one_and_measures_no_timings(tmp_path):
    """No `call` given: behaviour is exactly what it was, and the new fields stay None."""
    body = {
        "model": "served-v1",
        "choices": [
            {"message": {"content": "no code here"}, "finish_reason": "stop"},
        ],
        "usage": {"prompt_tokens": 5, "completion_tokens": 6},
    }

    def transport(url, headers, request_body, timeout_s):
        return 200, json.dumps(body)

    attempt = attempt_fix(
        finding(), root=project(tmp_path), rules_dir=tmp_path, transport=transport
    )
    assert attempt.status == "unparseable_reply"
    assert attempt.first_answer_s is None
    assert attempt.first_reasoning_s is None


def test_unmeasured_timings_stay_none_in_the_written_record():
    attempt = FixAttempt(finding_id="f", rule_id="r", path="p", status="fixed")
    record = attempt.to_dict()
    assert record["first_answer_s"] is None
    assert record["first_reasoning_s"] is None


def test_measured_timings_are_written_rounded():
    attempt = FixAttempt(
        finding_id="f",
        rule_id="r",
        path="p",
        status="fixed",
        first_reasoning_s=0.123456,
        first_answer_s=2.0,
    )
    record = attempt.to_dict()
    assert record["first_reasoning_s"] == 0.123
    assert record["first_answer_s"] == 2.0


def test_run_hands_the_call_to_every_attempt(tmp_path):
    calls = []

    def fake_call(messages, *, config, transport):
        calls.append(1)
        return streamed_reply()

    report = run(
        [finding(), finding()],
        root=project(tmp_path),
        rules_dir=tmp_path,
        call=fake_call,
    )
    assert len(calls) == 2
    assert all(a.first_answer_s == 2.0 for a in report.attempts)
