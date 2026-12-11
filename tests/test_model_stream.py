"""Behaviour contract for reading a streamed model reply.

`read_stream` takes the lines of a server-sent-event response and returns what was said and
WHEN. These tests are the specification. They use no network and no model, and they are
modelled on a real stream captured from Ollama, including its awkward habit: a reasoning
chunk carries `"content": ""`, an empty string, not a missing key.

Time is faked. `timed()` moves a fake clock to each line's time just before yielding it, so
a test states "the first answer word arrived at second 5" and does not depend on how many
times the implementation happens to call the clock.
"""

import json

import pytest

from fixladder.model import ModelUnavailable, StreamResult, read_stream


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def timed(clock, events):
    """Yield each line after moving the clock to its time."""
    for at, line in events:
        clock.now = at
        yield line


def data(*, content=None, reasoning=None, finish=None, model="m-1", choices=True):
    delta = {}
    if content is not None:
        delta["content"] = content
    if reasoning is not None:
        delta["reasoning"] = reasoning
    chunk = {
        "model": model,
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}] if choices else [],
    }
    return "data: " + json.dumps(chunk)


def usage_line(prompt=10, completion=20, model="m-1"):
    usage = {"prompt_tokens": prompt, "completion_tokens": completion}
    return "data: " + json.dumps({"model": model, "choices": [], "usage": usage})


DONE = "data: [DONE]"


def run(events, *, started=0.0):
    clock = Clock()
    return read_stream(timed(clock, events), started=started, clock=clock)


# ── what was said ────────────────────────────────────────────────────────────


def test_text_and_reasoning_are_collected_into_separate_buffers():
    result = run(
        [
            (1.0, data(content="", reasoning="think ")),
            (2.0, data(content="", reasoning="more")),
            (3.0, data(content="Hello")),
            (4.0, data(content=" world")),
            (5.0, data(finish="stop")),
            (5.0, usage_line()),
            (5.0, DONE),
        ]
    )
    assert isinstance(result, StreamResult)
    assert result.text == "Hello world"
    assert result.reasoning == "think more"


def test_model_finish_reason_and_usage_come_from_the_stream():
    result = run(
        [
            (1.0, data(content="hi", model="served-model-v2")),
            (2.0, data(finish="length", model="served-model-v2")),
            (2.0, usage_line(prompt=74, completion=200, model="served-model-v2")),
            (2.0, DONE),
        ]
    )
    assert result.model == "served-model-v2"
    assert result.finish_reason == "length"
    assert result.prompt_tokens == 74
    assert result.completion_tokens == 200


def test_a_server_that_sends_no_usage_gives_zero_tokens_like_complete_does():
    result = run([(1.0, data(content="hi")), (2.0, data(finish="stop")), (2.0, DONE)])
    assert result.prompt_tokens == 0
    assert result.completion_tokens == 0


# ── when it was said ─────────────────────────────────────────────────────────


def test_an_empty_content_string_does_not_start_the_answer_timer():
    """The trap in the real stream.

    Reasoning chunks arrive with `"content": ""`. A reader that asks 'is there a content
    key?' would report the first answer at second 1, which is really the first THOUGHT.
    The first answer is at second 5.
    """
    result = run(
        [
            (1.0, data(content="", reasoning="a")),
            (2.0, data(content="", reasoning="b")),
            (5.0, data(content="Hello")),
            (6.0, data(content=" there")),
            (6.0, DONE),
        ]
    )
    assert result.first_reasoning_s == 1.0
    assert result.first_answer_s == 5.0


def test_times_are_measured_from_started_not_from_zero():
    result = run(
        [(103.0, data(content="Hi")), (104.0, DONE)],
        started=100.0,
    )
    assert result.first_answer_s == 3.0


def test_the_first_piece_wins_later_pieces_do_not_move_the_time():
    result = run(
        [
            (2.0, data(content="a")),
            (9.0, data(content="b")),
            (9.0, DONE),
        ]
    )
    assert result.first_answer_s == 2.0


def test_a_reply_cut_off_while_thinking_has_no_answer_time_not_zero():
    """The 200-token run from lesson 1: the budget ran out inside the reasoning."""
    result = run(
        [
            (1.0, data(content="", reasoning="thinking")),
            (2.0, data(content="", finish="length")),
            (2.0, DONE),
        ]
    )
    assert result.text == ""
    assert result.finish_reason == "length"
    assert result.first_reasoning_s == 1.0
    assert result.first_answer_s is None


def test_a_reply_with_no_reasoning_has_no_reasoning_time():
    result = run([(1.0, data(content="Hi")), (2.0, DONE)])
    assert result.first_reasoning_s is None
    assert result.first_answer_s == 1.0


# ── what to ignore ───────────────────────────────────────────────────────────


def test_blank_lines_and_comment_lines_are_ignored():
    result = run(
        [
            (1.0, ""),
            (1.0, ": keep-alive"),
            (2.0, data(content="Hi")),
            (2.0, ""),
            (3.0, DONE),
        ]
    )
    assert result.text == "Hi"


def test_nothing_after_done_is_read():
    result = run(
        [
            (1.0, data(content="Hi")),
            (2.0, DONE),
            (3.0, data(content=" ignored")),
        ]
    )
    assert result.text == "Hi"


# ── what to refuse ───────────────────────────────────────────────────────────


def test_a_line_that_is_not_json_raises():
    with pytest.raises(ModelUnavailable):
        run([(1.0, data(content="Hi")), (2.0, "data: {this is not json"), (3.0, DONE)])


def test_a_stream_that_never_says_done_is_incomplete_and_raises():
    """The connection dropped mid-answer. Half an answer must not pass for a whole one."""
    with pytest.raises(ModelUnavailable):
        run([(1.0, data(content="Hello, wor"))])


def test_an_empty_stream_raises():
    with pytest.raises(ModelUnavailable):
        run([])
