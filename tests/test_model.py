"""Behaviour contracts for the model client.

Every test here runs with an injected transport. Nothing touches the network and nothing
needs a model installed - the same discipline as the injected Semgrep runner in
test_sast.py and the injected clock in test_ledger.py.

The contract that matters most is the mirror image of the scanner's:

    A model that cannot be reached raises, so the caller can DEGRADE.

The scanner fails closed because a missing scan endangers the user. The model fails open
because a missing opinion only costs the user a convenience. Both refuse to invent a
result, which is the part they share.
"""

import json

import pytest

from fixladder.model import (
    BASELINE_MIN_PARAMS_B,
    DEFAULT_BASE_URL,
    DEFAULT_MODEL,
    ModelConfig,
    ModelUnavailable,
    complete,
    is_baseline_grade,
    parameter_count_b,
    probe,
)


def reply_body(
    content="the answer",
    *,
    reasoning="",
    model="test-model-v1",
    finish_reason="stop",
    prompt_tokens=11,
    completion_tokens=22,
):
    message = {"role": "assistant", "content": content}
    if reasoning:
        message["reasoning"] = reasoning
    return {
        "id": "chatcmpl-1",
        "model": model,
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens},
    }


def transport_for(payload, *, status=200, capture=None):
    """Replays a fixed response, and optionally records what we sent."""

    def send(url, headers, body, timeout_s):
        if capture is not None:
            capture.update({"url": url, "headers": headers, "body": body, "timeout": timeout_s})
        text = payload if isinstance(payload, str) else json.dumps(payload)
        return status, text

    return send


MESSAGES = [{"role": "user", "content": "hello"}]


# ── the failure contract ─────────────────────────────────────────────────────


def test_a_transport_error_raises_rather_than_returning_empty_text():
    def boom(url, headers, body, timeout_s):
        raise OSError("connection refused")

    with pytest.raises(ModelUnavailable) as exc:
        complete(MESSAGES, transport=boom)
    assert "connection refused" in str(exc.value)


def test_a_non_200_response_raises():
    with pytest.raises(ModelUnavailable) as exc:
        complete(MESSAGES, transport=transport_for("upstream exploded", status=502))
    assert "502" in str(exc.value)


def test_unparseable_json_raises():
    with pytest.raises(ModelUnavailable):
        complete(MESSAGES, transport=transport_for("not json at all"))


def test_an_error_object_returned_with_http_200_still_raises():
    """Ollama answers 200 with an error body when a quota is exhausted.

    A client that only checks the status code would hand the caller an empty reply and
    call it an answer.

    The body deliberately carries a VALID `choices` array alongside the error. An earlier
    version of this test sent the error alone, and a mutation run proved it passed for the
    wrong reason: with the error check deleted the call still raised, because a body with
    no choices trips the next guard - and that guard quotes the raw response, which
    happened to contain the words this test was asserting on. Two bugs cancelling out.

    With a usable `choices` present, the error branch is the ONLY thing that can raise, so
    deleting it fails this test.
    """
    body = reply_body("ignore me")
    body["error"] = {"message": "you have reached your monthly usage limit"}
    with pytest.raises(ModelUnavailable) as exc:
        complete(MESSAGES, transport=transport_for(body))
    assert "monthly usage limit" in str(exc.value)


def test_an_error_object_is_preferred_over_a_usable_looking_answer():
    """Belt and braces for the trap above: the reply text must not come back instead."""
    body = reply_body("this looks like a real answer")
    body["error"] = {"message": "quota exhausted"}
    with pytest.raises(ModelUnavailable):
        complete(MESSAGES, transport=transport_for(body))


def test_a_response_with_no_choices_raises():
    with pytest.raises(ModelUnavailable):
        complete(MESSAGES, transport=transport_for({"model": "m", "choices": []}))


def test_calling_with_no_messages_is_refused():
    """A request we know is malformed should not reach the server at all."""
    called = []

    def send(url, headers, body, timeout_s):
        called.append(url)
        return 200, json.dumps(reply_body())

    with pytest.raises(ModelUnavailable):
        complete([], transport=send)
    assert called == [], "an empty request was still sent to the model"


# ── what comes back ──────────────────────────────────────────────────────────


def test_a_good_reply_carries_text_tokens_and_wall_time():
    reply = complete(MESSAGES, transport=transport_for(reply_body()))
    assert reply.text == "the answer"
    assert reply.prompt_tokens == 11
    assert reply.completion_tokens == 22
    assert reply.total_tokens == 33
    assert reply.seconds >= 0.0


def test_reasoning_is_kept_out_of_the_answer():
    """A thinking model's private deliberation must never be parsed as its answer."""
    reply = complete(
        MESSAGES,
        transport=transport_for(reply_body("FINAL", reasoning="let me think about this")),
    )
    assert reply.text == "FINAL"
    assert reply.reasoning == "let me think about this"
    assert "think" not in reply.text


def test_reasoning_content_is_also_recognised():
    """Some servers name the same field reasoning_content. Both must be picked up."""
    body = reply_body("FINAL")
    body["choices"][0]["message"]["reasoning_content"] = "deliberation"
    reply = complete(MESSAGES, transport=transport_for(body))
    assert reply.reasoning == "deliberation"


def test_hitting_the_token_ceiling_is_reported_as_truncated():
    """The commonest failure for a small thinking model, and it looks like an empty reply."""
    reply = complete(MESSAGES, transport=transport_for(reply_body("", finish_reason="length")))
    assert reply.truncated is True


def test_a_normal_stop_is_not_truncated():
    reply = complete(MESSAGES, transport=transport_for(reply_body()))
    assert reply.truncated is False


def test_provenance_records_the_model_the_server_reported():
    """Not the alias we asked for. Aliases resolve to different builds."""
    cfg = ModelConfig(model="an-alias")
    reply = complete(MESSAGES, config=cfg, transport=transport_for(reply_body(model="real-v3")))
    assert reply.model == "real-v3"
    assert reply.provenance()["model"] == "real-v3"


# ── what we send ─────────────────────────────────────────────────────────────


def test_the_request_pins_temperature_seed_and_model():
    sent = {}
    cfg = ModelConfig(model="m1", temperature=0.0, seed=7, max_tokens=512)
    complete(MESSAGES, config=cfg, transport=transport_for(reply_body(), capture=sent))
    assert sent["body"]["model"] == "m1"
    assert sent["body"]["temperature"] == 0.0
    assert sent["body"]["seed"] == 7
    assert sent["body"]["max_tokens"] == 512
    assert sent["body"]["stream"] is False


def test_the_url_is_the_openai_chat_completions_path():
    sent = {}
    cfg = ModelConfig(base_url="http://example.invalid/v1")
    complete(MESSAGES, config=cfg, transport=transport_for(reply_body(), capture=sent))
    assert sent["url"] == "http://example.invalid/v1/chat/completions"


def test_a_trailing_slash_on_the_base_url_does_not_double_up():
    sent = {}
    cfg = ModelConfig(base_url="http://example.invalid/v1/")
    complete(MESSAGES, config=cfg, transport=transport_for(reply_body(), capture=sent))
    assert sent["url"] == "http://example.invalid/v1/chat/completions"


def test_no_authorization_header_is_sent_when_there_is_no_key():
    """A local server needs none, and sending an empty bearer token is a bug magnet."""
    sent = {}
    complete(MESSAGES, config=ModelConfig(), transport=transport_for(reply_body(), capture=sent))
    assert "Authorization" not in sent["headers"]


def test_an_api_key_becomes_a_bearer_token():
    sent = {}
    cfg = ModelConfig(api_key="sk-test")
    complete(MESSAGES, config=cfg, transport=transport_for(reply_body(), capture=sent))
    assert sent["headers"]["Authorization"] == "Bearer sk-test"


# ── configuration ────────────────────────────────────────────────────────────


def test_config_from_an_empty_environment_uses_the_documented_defaults():
    cfg = ModelConfig.from_env({})
    assert cfg.base_url == DEFAULT_BASE_URL
    assert cfg.model == DEFAULT_MODEL
    assert cfg.api_key == ""


def test_config_reads_every_documented_variable():
    cfg = ModelConfig.from_env(
        {
            "HARNESS_MODEL_BASE_URL": "http://gpu-box:8000/v1",
            "HARNESS_MODEL": "Qwen3.6-27B",
            "HARNESS_MODEL_API_KEY": "abc",
            "HARNESS_MODEL_MAX_TOKENS": "4096",
            "HARNESS_MODEL_TIMEOUT_S": "90",
        }
    )
    assert cfg.base_url == "http://gpu-box:8000/v1"
    assert cfg.model == "Qwen3.6-27B"
    assert cfg.api_key == "abc"
    assert cfg.max_tokens == 4096
    assert cfg.timeout_s == 90.0


def test_swapping_the_endpoint_needs_no_code_change():
    """The deployment promise: local to hosted is one environment variable."""
    sent = {}
    cfg = ModelConfig.from_env({"HARNESS_MODEL_BASE_URL": "https://vendor.example/v1"})
    complete(MESSAGES, config=cfg, transport=transport_for(reply_body(), capture=sent))
    assert sent["url"].startswith("https://vendor.example/v1")


# ── the model tier a baseline is allowed to come from ────────────────────────


def test_every_model_the_plan_names_reads_as_baseline_grade():
    """IMPLEMENTATION-PLAN.md 10's candidates, in the shapes a server actually reports."""
    for name in (
        "gpt-oss:20b-cloud",
        "gemma4:31b-cloud",
        "Qwen3.6-27B",
        "devstral-small-2:24b-q4_K_M",
        "nemotron-3-nano:30b-cloud",
    ):
        assert is_baseline_grade(name) is True, name


def test_a_small_model_is_not_baseline_grade():
    """Measured, not assumed: a 1.2B model emitted no code at all on the real corpus."""
    assert is_baseline_grade("lfm2.5-thinking:1.2b") is False
    assert is_baseline_grade("qwen2.5-coder:1.5b") is False


def test_a_name_with_no_size_in_it_is_unknown_rather_than_guessed():
    """None means NOT COMPUTED - the same convention as Finding.reachable."""
    assert is_baseline_grade("nemotron-3-super:cloud") is None
    assert parameter_count_b("some-internal-endpoint") is None


def test_the_largest_number_in_the_name_wins():
    """`llama3.1:70b` must read as 70, not 3.1."""
    assert parameter_count_b("llama3.1:70b") == 70.0


def test_the_bar_is_the_deployment_class_not_an_arbitrary_number():
    """20-30B is what the target box holds; the bar sits just below it."""
    assert 10.0 <= BASELINE_MIN_PARAMS_B <= 20.0


def test_the_default_model_is_one_we_would_actually_deploy():
    """A default that cannot produce a valid baseline is a trap for the next person."""
    assert is_baseline_grade(DEFAULT_MODEL) is True


# ── preflight ────────────────────────────────────────────────────────────────


def test_probe_makes_a_real_call_rather_than_only_opening_a_socket():
    sent = {}
    probe(transport=transport_for(reply_body("ready"), capture=sent))
    assert sent["body"]["messages"], "probe sent no messages, so it proved nothing"


def test_probe_raises_when_the_model_is_not_there():
    def boom(url, headers, body, timeout_s):
        raise OSError("no route to host")

    with pytest.raises(ModelUnavailable):
        probe(transport=boom)
