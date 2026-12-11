"""Behaviour contract for `complete_stream`: one streamed model call, start to finish.

The streaming transport is injected, so nothing here touches a network or a model. The
fake transport hands back a list of event lines, exactly the shape the real one returns,
and a fake clock that the lines move forward, as in test_model_stream.py.
"""

import json

import pytest

from fixladder.model import ModelConfig, ModelReply, ModelUnavailable, complete_stream

MESSAGES = [{"role": "user", "content": "hello"}]


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def chunk(*, content=None, reasoning=None, finish=None, model="served-v1"):
    delta = {}
    if content is not None:
        delta["content"] = content
    if reasoning is not None:
        delta["reasoning"] = reasoning
    body = {"model": model, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
    return "data: " + json.dumps(body)


USAGE = "data: " + json.dumps(
    {"model": "served-v1", "choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 9}}
)
DONE = "data: [DONE]"

GOOD_STREAM = [
    (1.0, chunk(content="", reasoning="hmm")),
    (4.0, chunk(content="Hi")),
    (5.0, chunk(finish="stop")),
    (5.0, USAGE),
    (5.0, DONE),
]


def stream_transport(events, clock, *, status=200, capture=None):
    """Replays timed lines, and optionally records what we sent."""

    def lines():
        for at, line in events:
            clock.now = at
            yield line

    def send(url, headers, body, timeout_s):
        if capture is not None:
            capture.update({"url": url, "headers": headers, "body": body, "timeout": timeout_s})
        return status, lines()

    return send


def call(events=GOOD_STREAM, *, config=None, status=200, capture=None):
    clock = Clock()
    transport = stream_transport(events, clock, status=status, capture=capture)
    return complete_stream(MESSAGES, config=config, transport=transport, clock=clock)


# ── what comes back ──────────────────────────────────────────────────────────


def test_a_good_stream_comes_back_as_a_model_reply():
    reply = call()
    assert isinstance(reply, ModelReply)
    assert reply.text == "Hi"
    assert reply.reasoning == "hmm"
    assert reply.model == "served-v1"
    assert reply.finish_reason == "stop"
    assert reply.prompt_tokens == 7
    assert reply.completion_tokens == 9


def test_the_reply_carries_when_the_first_pieces_arrived():
    reply = call()
    assert reply.first_reasoning_s == 1.0
    assert reply.first_answer_s == 4.0


def test_seconds_is_the_whole_call_taken_after_the_stream_is_read():
    """The last line arrives at second 5, so the whole call took 5 seconds."""
    assert call().seconds == 5.0


# ── what we send ─────────────────────────────────────────────────────────────


def test_the_request_asks_for_a_stream_with_token_counts():
    sent = {}
    call(capture=sent)
    assert sent["url"].endswith("/chat/completions")
    assert sent["body"]["stream"] is True
    assert sent["body"]["stream_options"] == {"include_usage": True}
    assert sent["body"]["messages"] == MESSAGES


def test_model_settings_come_from_the_config():
    sent = {}
    cfg = ModelConfig(
        base_url="http://example.test/v1", model="m-x", api_key="k", max_tokens=77, seed=3
    )
    call(config=cfg, capture=sent)
    assert sent["url"] == "http://example.test/v1/chat/completions"
    assert sent["body"]["model"] == "m-x"
    assert sent["body"]["max_tokens"] == 77
    assert sent["body"]["seed"] == 3
    assert sent["body"]["temperature"] == 0.0
    assert sent["headers"]["Authorization"] == "Bearer k"


def test_no_api_key_means_no_authorization_header():
    sent = {}
    call(config=ModelConfig(api_key=""), capture=sent)
    assert "Authorization" not in sent["headers"]


# ── the failure contract: everything becomes ModelUnavailable ────────────────


def test_no_messages_raises_before_anything_is_sent():
    sent = {}
    clock = Clock()
    with pytest.raises(ModelUnavailable):
        complete_stream(
            [], transport=stream_transport(GOOD_STREAM, clock, capture=sent), clock=clock
        )
    assert sent == {}


def test_a_transport_error_raises():
    def boom(url, headers, body, timeout_s):
        raise OSError("connection refused")

    with pytest.raises(ModelUnavailable) as exc:
        complete_stream(MESSAGES, transport=boom, clock=Clock())
    assert "connection refused" in str(exc.value)


def test_a_non_200_status_raises_and_quotes_what_the_server_said():
    events = [(1.0, "upstream"), (1.0, "exploded")]
    with pytest.raises(ModelUnavailable) as exc:
        call(events, status=502)
    message = str(exc.value)
    assert "502" in message
    assert "upstream" in message


def test_a_stream_that_stops_early_raises_rather_than_returning_half_an_answer():
    with pytest.raises(ModelUnavailable):
        call([(1.0, chunk(content="Hello, wor"))])
