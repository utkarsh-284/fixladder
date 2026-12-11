"""The first model call in this codebase.

Phase 5 of IMPLEMENTATION-PLAN.md. Everything before this file was deterministic.

## What this module is allowed to be

A transport. It sends messages to an OpenAI-compatible endpoint and returns what came
back, with the cost and the wall time attached. It holds no judgement of its own, and it
never decides whether anything is a vulnerability - that is `fixladder/sast.py`'s job and
`fixladder/fixcheck.py`'s job, both deterministic.

## Why OpenAI-compatible rather than a vendor SDK

IMPLEMENTATION-PLAN.md 10 asks for vLLM behind an OpenAI-compatible endpoint so local and
hosted models are swappable by config. Ollama, vLLM, llama.cpp, LM Studio, TGI and every
hosted provider speak that same shape, so one small client covers all of them and we add
no dependency: `requests` is already a core dependency of this project.

That matters for the stated deployment: an organisation that cannot send source code to a
hosted API changes one environment variable, not a line of code.

## Failing open, on purpose

`fixladder/sast.py` fails CLOSED - a scan that could not run must never look clean.
This module is the other half of AGENTS.md convention 2 and fails OPEN: if the model is
unreachable, the deterministic findings still ship, marked un-triaged. Losing judgement
degrades the product. Losing detection endangers the user.

So `complete()` raises `ModelUnavailable`, and callers in the agent layer are expected to
catch it and carry on with less, rather than to abort.

## Provenance

`ModelReply.provenance()` returns the exact model string the server reported, not the one
we asked for. Those differ more often than you would like - an alias resolves to a
different build, a proxy silently reroutes - and a verdict we cannot attribute to a
specific model version is not auditable.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

CLIENT_VERSION = "1"

# Ollama's default. Chosen because it is the runtime already installed on a developer
# laptop more often than not, and it speaks the same API as the deployment target (vLLM).
DEFAULT_BASE_URL = "http://localhost:11434/v1"
DEFAULT_MODEL = "gpt-oss:20b-cloud"
DEFAULT_TIMEOUT_S = 300.0

# ── the model tier this project measures against ─────────────────────────────
#
# IMPLEMENTATION-PLAN.md 10 names Qwen3.6-27B, Devstral Small 2 24B, GLM-5.2 and
# DeepSeek-V4-Pro. Every one of them is in the 20-30B class or above, and that is the
# class the deployment actually gets: an on-premises box holding one or two GPUs.
#
# A 1-2B model is not a smaller version of that. It is a different experiment. Measured
# here on a real corpus, a 1.2B thinking model spent its entire 3000-token budget
# reasoning and emitted no code at all - a 0% baseline that says nothing about harness
# design, because the constraint was never the harness.
#
# That matters more than it looks. COHORT's 10.7% -> 46.7% result is a claim about
# STRUCTURE at a fixed model. Phase 6 beating a baseline that failed for formatting
# reasons would prove nothing and would flatter the five-worker design by exactly the
# amount the baseline was broken.
#
# So: below this size, a run is a smoke test of the plumbing. It is never a baseline.
BASELINE_MIN_PARAMS_B = 14.0

# Names like "gpt-oss:20b-cloud", "Qwen3.6-27B", "devstral-small-2:24b-q4_K_M".
_PARAMS = re.compile(r"[:\-/_ ]v?(\d+(?:\.\d+)?)\s*b\b", re.IGNORECASE)


def parameter_count_b(model: str) -> float | None:
    """Billions of parameters read off the model name, or None when it cannot be read.

    Deliberately returns None rather than guessing. A name we cannot parse is reported as
    unknown and the caller decides - inventing a size would be the same class of mistake
    as a scanner inventing a clean result.
    """
    matches = _PARAMS.findall(model or "")
    return max(float(m) for m in matches) if matches else None


def is_baseline_grade(model: str) -> bool | None:
    """True / False / None, where None means the name did not say.

    The same three-valued convention as `Finding.reachable`: None is NOT COMPUTED, never
    "probably fine".
    """
    size = parameter_count_b(model)
    return None if size is None else size >= BASELINE_MIN_PARAMS_B


Message = dict[str, str]

# (url, headers, json_body, timeout_s) -> (status_code, response_text)
# Injected exactly like the Semgrep runner and the ledger clock, so every test in this
# repository runs with no network and no model.
Transport = Callable[[str, dict[str, str], dict[str, Any], float], tuple[int, str]]

# Same four inputs, but the reply is handed back as an iterable of text LINES instead of one
# string, so the caller can act on each piece as it arrives.
StreamTransport = Callable[
    [str, dict[str, str], dict[str, Any], float], tuple[int, Iterable[str]]
]


class ModelUnavailable(RuntimeError):
    """The model could not be reached, or answered with something unusable.

    Deliberately NOT the same shape as SastUnavailable's contract. A failed scan blocks.
    A failed model call degrades: the caller drops to un-triaged output and continues.
    """


@dataclass(frozen=True)
class ModelConfig:
    """Where the model is and how we call it.

    Temperature defaults to 0 and the seed is fixed. Neither makes a language model
    deterministic - batching and kernel non-determinism still move the output - but both
    remove the variance we can control, and the eval measures the variance that is left
    rather than assuming it away.
    """

    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    api_key: str = ""
    temperature: float = 0.0
    max_tokens: int = 2048
    seed: int = 7
    timeout_s: float = DEFAULT_TIMEOUT_S

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> ModelConfig:
        """Read the four things that change between machines.

        HARNESS_MODEL_BASE_URL   endpoint, e.g. http://localhost:8000/v1 for vLLM
        HARNESS_MODEL            model name as that server knows it
        HARNESS_MODEL_API_KEY    bearer token; empty for a local server
        HARNESS_MODEL_MAX_TOKENS reply budget
        """
        src = os.environ if env is None else env
        return cls(
            base_url=(src.get("HARNESS_MODEL_BASE_URL") or DEFAULT_BASE_URL).rstrip("/"),
            model=src.get("HARNESS_MODEL") or DEFAULT_MODEL,
            api_key=src.get("HARNESS_MODEL_API_KEY", ""),
            max_tokens=int(src.get("HARNESS_MODEL_MAX_TOKENS") or 2048),
            timeout_s=float(src.get("HARNESS_MODEL_TIMEOUT_S") or DEFAULT_TIMEOUT_S),
        )

    def describe(self) -> str:
        return f"{self.model} at {self.base_url}"


@dataclass(frozen=True)
class ModelReply:
    """One answer, with what it cost.

    `reasoning` is kept separate from `text`. Thinking models return it in its own field,
    and a harness that concatenates the two will happily parse a model's private
    deliberation as if it were the answer. It is retained rather than discarded because
    it is charged for, and Phase 5's whole job is to measure cost honestly.
    """

    text: str
    reasoning: str = ""
    model: str = ""
    finish_reason: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0
    raw: dict[str, Any] = field(default_factory=dict, repr=False)
    # Only a streamed reply knows these. None means "not measured", never zero.
    first_reasoning_s: float | None = None
    first_answer_s: float | None = None

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    @property
    def truncated(self) -> bool:
        """The reply hit the token ceiling and stopped mid-sentence.

        Worth naming: for a thinking model with a small budget this is the single most
        common failure, and it looks exactly like an empty answer.
        """
        return self.finish_reason == "length"

    def provenance(self) -> dict[str, str]:
        """What went into `Provenance.model` - the server's answer, not our request."""
        return {"model": self.model, "client": f"fixladder.model/{CLIENT_VERSION}"}


def requests_transport(
    url: str, headers: dict[str, str], body: dict[str, Any], timeout_s: float
) -> tuple[int, str]:
    """The real one. Every other transport in this repository is a test double."""
    import requests  # imported here so the module loads with no network stack present

    resp = requests.post(url, headers=headers, json=body, timeout=timeout_s)
    return resp.status_code, resp.text


def complete(
    messages: Sequence[Message],
    *,
    config: ModelConfig | None = None,
    transport: Transport = requests_transport,
    stop: Sequence[str] | None = None,
) -> ModelReply:
    """One chat completion. Raises ModelUnavailable rather than returning a fake answer.

    Every failure mode collapses to that one exception on purpose: a caller deciding
    whether to degrade does not care whether the socket died or the JSON was malformed,
    and a caller that has to enumerate six exception types will miss one.
    """
    cfg = config or ModelConfig.from_env()
    if not messages:
        raise ModelUnavailable("refusing to call the model with no messages")

    url = f"{cfg.base_url.rstrip('/')}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"

    body: dict[str, Any] = {
        "model": cfg.model,
        "messages": list(messages),
        "temperature": cfg.temperature,
        "max_tokens": cfg.max_tokens,
        "seed": cfg.seed,
        "stream": False,
    }
    if stop:
        body["stop"] = list(stop)

    started = time.perf_counter()
    try:
        status, text = transport(url, headers, body, cfg.timeout_s)
    except Exception as exc:  # noqa: BLE001 - every transport failure is one outcome
        raise ModelUnavailable(f"{cfg.describe()} could not be called: {exc!r}") from exc
    elapsed = time.perf_counter() - started

    if status != 200:
        raise ModelUnavailable(f"{cfg.describe()} returned HTTP {status}: {_snippet(text)}")

    try:
        payload = json.loads(text or "{}")
    except json.JSONDecodeError as exc:
        raise ModelUnavailable(f"{cfg.describe()} returned unparseable JSON: {exc}") from exc

    # Some servers answer 200 with an error object in the body. Ollama does this when a
    # cloud quota is exhausted, which is how this branch earned its place.
    if isinstance(payload.get("error"), dict):
        raise ModelUnavailable(f"{cfg.describe()} reported: {payload['error'].get('message')}")

    choices = payload.get("choices") or []
    if not choices:
        raise ModelUnavailable(f"{cfg.describe()} returned no choices: {_snippet(text)}")

    message = choices[0].get("message") or {}
    usage = payload.get("usage") or {}

    return ModelReply(
        text=str(message.get("content") or ""),
        reasoning=str(message.get("reasoning") or message.get("reasoning_content") or ""),
        model=str(payload.get("model") or cfg.model),
        finish_reason=str(choices[0].get("finish_reason") or ""),
        prompt_tokens=int(usage.get("prompt_tokens") or 0),
        completion_tokens=int(usage.get("completion_tokens") or 0),
        seconds=elapsed,
        raw=payload,
    )


@dataclass(frozen=True)
class StreamResult:
    """Everything one streamed reply tells us, including WHEN things arrived.

    `first_reasoning_s` and `first_answer_s` are seconds since the request started, or None
    when that kind of piece never arrived. None means "did not happen", never zero.
    """

    text: str
    reasoning: str
    model: str
    finish_reason: str
    prompt_tokens: int
    completion_tokens: int
    first_reasoning_s: float | None
    first_answer_s: float | None


def read_stream(
    lines: Iterable[str],
    *,
    started: float,
    clock: Callable[[], float],
) -> StreamResult:
    """Fold a stream of server-sent-event lines into one StreamResult.

    `lines` are the raw text lines of the response, blank lines included. `started` is the
    clock reading taken just before the request was sent. `clock()` is read at the moment
    a piece arrives, so a piece's time is `clock() - started`.

    The contract is pinned by tests/test_model_stream.py. Written by the owner, as a
    learning exercise. Plan:

      1. Walk the lines. Skip any that is not a `data:` line.
      2. `data: [DONE]` ends the stream. Ignore everything after it.
      3. Parse the JSON after `data:`. A line that is not valid JSON raises ModelUnavailable.
      4. Each chunk's delta may carry `content` and/or `reasoning`. Append them to two
         separate buffers. An EMPTY string is not a piece: it must not start the timer.
      5. Remember the first time a non-empty reasoning piece and a non-empty answer piece
         arrived.
      6. Take `model` and `finish_reason` when they appear, and `usage` from the chunk that
         carries it (that chunk has an empty `choices` list).
      7. If the stream ended without `[DONE]`, it is incomplete: raise ModelUnavailable.
    """
    text_parts = []
    reasoning_parts = []
    first_reasoning_s = None
    first_answer_s = None
    model = ""
    finish_reason = ""
    prompt_tokens = 0
    completion_tokens = 0
    finished = False

    for line in lines:
        if not line.startswith("data: "):
            continue
        payload = line[len("data: "):].strip()
        if payload == "[DONE]":
            finished = True
            break
        try:
            chunk = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise ModelUnavailable(f"unreadable line in the model stream: {exc}") from exc
        
        model = chunk.get("model") or model
        usage = chunk.get("usage") or {}
        prompt_tokens = usage.get("prompt_tokens") or prompt_tokens
        completion_tokens = usage.get("completion_tokens") or completion_tokens
        for choice in chunk.get("choices", []):
            delta = choice.get("delta", {})
            content = delta.get("content") or ""
            reasoning = delta.get("reasoning") or ""
            if content and first_answer_s is None:
                first_answer_s = clock() - started
            if reasoning and first_reasoning_s is None:
                first_reasoning_s = clock() - started
            text_parts.append(content)
            reasoning_parts.append(reasoning)
            finish_reason = choice.get("finish_reason") or finish_reason
    if not finished:
        raise ModelUnavailable("the model stream ended before it said it was done")

    return StreamResult(
        text="".join(text_parts),
        reasoning="".join(reasoning_parts),
        model=model,
        finish_reason=finish_reason,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        first_reasoning_s=first_reasoning_s,
        first_answer_s=first_answer_s,
    )


def requests_stream_transport(
    url: str, headers: dict[str, str], body: dict[str, Any], timeout_s: float
) -> tuple[int, Iterable[str]]:
    """The real streaming transport.

    Two details that bite:

    * `stream=True` makes `requests` return as soon as the response HEADERS arrive, and hand
      over the body as it comes. Without it, `requests` waits for the whole reply and there
      is nothing to time.
    * An event stream often declares no character set, and then `iter_lines` hands back
      BYTES instead of text. Setting the encoding explicitly makes it return text.

    `timeout_s` limits the wait for connecting and for each next chunk of bytes, not the
    total time of the reply.
    """
    import requests  # imported here so the module loads with no network stack present

    resp = requests.post(url, headers=headers, json=body, timeout=timeout_s, stream=True)
    resp.encoding = "utf-8"
    return resp.status_code, resp.iter_lines(decode_unicode=True)


def complete_stream(
    messages: Sequence[Message],
    *,
    config: ModelConfig | None = None,
    transport: StreamTransport = requests_stream_transport,
    clock: Callable[[], float] = time.perf_counter,
    stop: Sequence[str] | None = None,
) -> ModelReply:
    """One chat completion, read as a stream, so we learn WHEN each part arrived.

    Same contract as `complete()`: every failure becomes ModelUnavailable.

    Written by the owner, as a learning exercise. Pinned by
    tests/test_model_complete_stream.py. Plan:

      1. Refuse an empty message list (ModelUnavailable), as `complete()` does.
      2. Build the url, the headers and the body like `complete()` does, but with
         "stream": True and "stream_options": {"include_usage": True}. Without the second,
         the server never sends the token counts.
      3. `started = clock()` JUST BEFORE calling the transport. Connecting is part of the
         wait the user feels, so it belongs in time-to-first-token.
      4. Call the transport. Any exception becomes ModelUnavailable.
      5. A status other than 200 is a failure. The lines then hold the server's error text:
         join them and quote a `_snippet` of it in the ModelUnavailable message.
      6. Hand the lines to `read_stream(lines, started=started, clock=clock)`.
      7. Return a ModelReply built from the StreamResult. `seconds` is the whole time,
         `clock() - started`, taken after the stream has been read.
    """
    cfg = config or ModelConfig.from_env()
    if not messages:
        raise ModelUnavailable("refusing to call the model with no messages")

    url = f"{cfg.base_url.rstrip('/')}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"

    body: dict[str, Any] = {
        "model": cfg.model,
        "messages": list(messages),
        "temperature": cfg.temperature,
        "max_tokens": cfg.max_tokens,
        "seed": cfg.seed,
        "stream": True,
        "stream_options": {"include_usage": True}
    }
    if stop:
        body["stop"] = list(stop)

    started = clock()

    try:
        status, lines = transport(url, headers, body, cfg.timeout_s)
    except Exception as exc:  # noqa: BLE001 - every transport failure is one outcome
        raise ModelUnavailable(f"{cfg.describe()} could not be called: {exc!r}") from exc

    if status != 200:
        detail = _snippet(" ".join(lines))
        raise ModelUnavailable(f"{cfg.describe()} returned HTTP {status}: {detail}")

    result = read_stream(lines, started=started, clock=clock)

    return ModelReply(
        text=result.text,
        reasoning=result.reasoning,
        model=result.model,
        finish_reason=result.finish_reason,
        prompt_tokens=result.prompt_tokens,
        completion_tokens=result.completion_tokens,
        seconds=clock() - started,
        first_reasoning_s=result.first_reasoning_s,
        first_answer_s=result.first_answer_s
    )

   
def probe(
    *,
    config: ModelConfig | None = None,
    transport: Transport = requests_transport,
) -> ModelReply:
    """Smallest possible real call, used as an eval preflight.

    A preflight that only opens a socket proves the port is listening. This proves a
    model is loaded and will answer, which is the thing that actually fails.
    """
    cfg = config or ModelConfig.from_env()
    return complete(
        [{"role": "user", "content": "Reply with the single word: ready"}],
        config=cfg,
        transport=transport,
    )


def _snippet(text: str, limit: int = 200) -> str:
    flat = " ".join((text or "").split())
    return flat[:limit] + ("..." if len(flat) > limit else "")


__all__ = [
    "CLIENT_VERSION",
    "DEFAULT_BASE_URL",
    "DEFAULT_MODEL",
    "ModelConfig",
    "ModelReply",
    "ModelUnavailable",
    "BASELINE_MIN_PARAMS_B",
    "StreamResult",
    "StreamTransport",
    "Transport",
    "complete",
    "complete_stream",
    "is_baseline_grade",
    "parameter_count_b",
    "probe",
    "read_stream",
    "requests_stream_transport",
    "requests_transport",
]
