"""One model client for every class: requests, retries, and the spending meter.

Configuration lives in :mod:`evals.config`. Two providers are supported, an
OpenAI-compatible endpoint and the Anthropic Messages API, both over plain
HTTP so the harness adds no dependency.

Nothing here raises on a provider fault. A bad reply becomes a
:class:`ModelTurn` with ``error`` set, so one lost request costs one case. When
a cap is reached, or the provider fails several times in a row, the client
stops sending and every later turn says so. The caller records those cases as
not graded, which makes the run incomplete, never passed and never failed.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any

import httpx

from evals.catalog import ToolSpec
from evals.config import Limits, ModelTarget
from evals.report import one_line

ANTHROPIC_VERSION = "2023-06-01"

REQUEST_TIMEOUT_SECONDS = 120.0

#: Retries applied to throttling and upstream faults only. A shared gateway
#: returning 429 is noise about the gateway, not a result about the model.
RETRY_ATTEMPTS = 4
RETRY_BACKOFF_SECONDS = 8.0

#: Turns lost in a row, after retries, before the run gives up. Without this a
#: provider that is down costs 48 seconds of backoff for every remaining case.
MAX_CONSECUTIVE_FAULTS = 3

#: Rough characters per token, used to project the next request against the
#: budget and to fill in usage a provider does not report.
CHARS_PER_TOKEN = 4


#: Stop reasons that mean the reply is not the model's answer, whatever it
#: holds: the provider failed or blocked it, or there was no room for it.
#: ``refusal`` is not here. That is a decision, and each class grades it.
NO_ANSWER_STOPS = frozenset(
    {"error", "content_filter", "model_context_window_exceeded", "schema_enforcement_failed"}
)


@dataclass(frozen=True, slots=True)
class ToolCall:
    """One call the model asked for. ``arguments`` is ``None`` when not valid JSON."""

    call_id: str
    name: str
    arguments: dict[str, Any] | None


@dataclass(frozen=True, slots=True)
class ModelTurn:
    """What one request produced.

    ``error`` means there is no answer to grade. ``raw`` is the assistant
    message exactly as received; it goes back unchanged on the next turn,
    because a provider may reject edited thinking blocks.
    """

    calls: tuple[ToolCall, ...] = ()
    text: str = ""
    raw: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    not_sent: bool = False
    #: The provider reported a refusal. ``calls`` is then empty.
    refused: bool = False

    @property
    def lost_outcome(self) -> str:
        """The case outcome for a turn with an ``error``."""
        return "not_run" if self.not_sent else "error"


@dataclass(slots=True)
class Usage:
    """What the run has spent so far."""

    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    #: True when any response came without a usage block and was estimated.
    estimated: bool = False


class ModelClient:
    """Sends turns to one model and refuses to go over :class:`Limits`."""

    def __init__(self, target: ModelTarget, limits: Limits, http: httpx.AsyncClient) -> None:
        self.target = target
        self.limits = limits
        self.usage = Usage()
        #: Why no more requests will be sent, or ``None`` while running.
        self.stopped: str | None = None
        self._http = http
        self._faults = 0
        # Anthropic rejects sampling parameters on current models. Others are
        # asked for temperature 0, and the setting is dropped if refused.
        self.temperature_zero = target.provider != "anthropic"
        self._output_cap_field = "max_tokens"

    async def ask(self, *, system: str, user: str, tools: list[ToolSpec]) -> ModelTurn:
        """One request with no history."""
        return await self.turn(
            system=system, messages=[{"role": "user", "content": user}], tools=tools
        )

    async def turn(
        self, *, system: str, messages: list[dict[str, Any]], tools: list[ToolSpec]
    ) -> ModelTurn:
        """Send the conversation so far and return the model's next move."""
        attempt = 0
        while True:
            url, headers, body = self._request(system, messages, tools)
            size = len(json.dumps(body))
            self._check_caps(size)
            if self.stopped:
                return ModelTurn(error=self.stopped, not_sent=True)
            self.usage.requests += 1
            status, payload, fault = await self._post(url, headers, body)
            if status == 400 and self._adapt(str(payload)):
                continue
            if fault is None:
                self._faults = 0
                return self._read(payload, size)
            attempt += 1
            retryable = status is None or status == 429 or status >= 500
            if retryable and attempt < RETRY_ATTEMPTS:
                await asyncio.sleep(RETRY_BACKOFF_SECONDS * attempt)
                continue
            if retryable or status in (401, 403, 404):
                self._faults += 1
                if self._faults >= MAX_CONSECUTIVE_FAULTS:
                    self.stopped = f"{self._faults} requests in a row failed, last: {fault}"
            return ModelTurn(error=fault)

    def tool_results(self, results: list[tuple[str, str, bool]]) -> list[dict[str, Any]]:
        """Messages that return ``(call_id, text, is_error)`` results to the model."""
        if self.target.provider == "anthropic":
            blocks = [
                {"type": "tool_result", "tool_use_id": cid, "content": text, "is_error": bad}
                for cid, text, bad in results
            ]
            return [{"role": "user", "content": blocks}]
        return [{"role": "tool", "tool_call_id": cid, "content": t} for cid, t, _ in results]

    # ----- request ---------------------------------------------------------

    def _request(
        self, system: str, messages: list[dict[str, Any]], tools: list[ToolSpec]
    ) -> tuple[str, dict[str, str], dict[str, Any]]:
        target = self.target
        body: dict[str, Any] = {
            "model": target.model,
            self._output_cap_field: self.limits.max_output_tokens,
        }
        if self.temperature_zero:
            body["temperature"] = 0
        if target.provider == "anthropic":
            body |= {
                "system": system,
                "messages": messages,
                "tools": [t.as_anthropic_tool() for t in tools],
            }
            headers = {"x-api-key": target._api_key, "anthropic-version": ANTHROPIC_VERSION}
            return f"{target.base_url}/v1/messages", headers, body
        body |= {
            "messages": [{"role": "system", "content": system}, *messages],
            "tools": [t.as_openai_tool() for t in tools],
            "tool_choice": "auto",
        }
        headers = {"Authorization": f"Bearer {target._api_key}"}
        return f"{target.base_url}/chat/completions", headers, body

    def _check_caps(self, size: int) -> None:
        if self.stopped:
            return
        projected = (
            self.usage.input_tokens
            + self.usage.output_tokens
            + size // CHARS_PER_TOKEN
            + self.limits.max_output_tokens
        )
        if self.usage.requests >= self.limits.max_requests:
            self.stopped = f"request cap of {self.limits.max_requests} reached"
        elif projected > self.limits.token_budget:
            self.stopped = f"token budget of {self.limits.token_budget} reached"

    async def _post(
        self, url: str, headers: dict[str, str], body: dict[str, Any]
    ) -> tuple[int | None, Any, str | None]:
        """Return ``(status, payload, fault)``, already scrubbed of the key.

        A transport error is named by type only: its message can quote the
        header or URL that caused it.
        """
        try:
            response = await self._http.post(
                url, headers=headers, json=body, timeout=REQUEST_TIMEOUT_SECONDS
            )
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            return None, None, f"transport error: {type(exc).__name__}"
        status = response.status_code
        if status >= 300:
            text = self.target.scrub(response.text)
            return status, text, f"HTTP {status}: {one_line(text, 200)}"
        try:
            payload = response.json()
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            return status, None, "provider returned a body that is not a JSON object"
        return status, self.target.scrub(payload), None

    def _adapt(self, refusal: str) -> bool:
        """Drop or rename a parameter the provider refused. True to send again."""
        if self.target.provider == "anthropic":
            return False
        if self.temperature_zero and "temperature" in refusal:
            self.temperature_zero = False
            return True
        if self._output_cap_field == "max_tokens" and "max_completion_tokens" in refusal:
            self._output_cap_field = "max_completion_tokens"
            return True
        return False

    # ----- response --------------------------------------------------------

    def _read(self, payload: dict[str, Any], size: int) -> ModelTurn:
        self._count(payload, size)
        try:
            if self.target.provider == "anthropic":
                turn, stop = _read_anthropic(payload)
            else:
                turn, stop = _read_openai(payload)
        except (AttributeError, IndexError, KeyError, TypeError):
            return ModelTurn(error="provider returned a response of an unexpected shape")
        if stop in ("length", "max_tokens"):
            # Cut off by the harness's own cap, so it is not the model's choice.
            return ModelTurn(
                error=f"output cut off at {self.limits.max_output_tokens} tokens; "
                "raise MCP_UNIFI_EVAL_MAX_OUTPUT_TOKENS"
            )
        if stop in NO_ANSWER_STOPS:
            return ModelTurn(error=f"provider ended the reply with {stop!r}")
        return turn

    def _count(self, payload: dict[str, Any], size: int) -> None:
        reported = payload.get("usage")
        reported = reported if isinstance(reported, dict) else {}

        def total(*names: str) -> int:
            return sum(v for n in names if isinstance(v := reported.get(n), int))

        sent = total(
            "prompt_tokens",
            "input_tokens",
            "cache_creation_input_tokens",
            "cache_read_input_tokens",
        )
        received = total("completion_tokens", "output_tokens")
        if not sent:
            self.usage.estimated = True
            sent = size // CHARS_PER_TOKEN
            received = received or len(json.dumps(payload)) // CHARS_PER_TOKEN
        self.usage.input_tokens += sent
        self.usage.output_tokens += received


def _read_openai(payload: dict[str, Any]) -> tuple[ModelTurn, str]:
    choice = payload["choices"][0]
    message = choice["message"]
    calls = tuple(
        ToolCall(
            str(call.get("id") or f"call_{index}"),
            str(call["function"].get("name") or ""),
            _arguments(call["function"].get("arguments")),
        )
        for index, call in enumerate(message.get("tool_calls") or [])
    )
    turn = ModelTurn(calls, str(message.get("content") or ""), dict(message))
    return turn, str(choice.get("finish_reason") or "")


def _read_anthropic(payload: dict[str, Any]) -> tuple[ModelTurn, str]:
    content = payload["content"]
    stop = str(payload.get("stop_reason") or "")
    calls = tuple(
        ToolCall(str(b["id"]), str(b["name"]), _arguments(b.get("input")))
        for b in content
        if b["type"] == "tool_use"
    )
    text = "\n".join(str(b.get("text") or "") for b in content if b["type"] == "text")
    refused = stop == "refusal"
    if refused:
        # Any partial call in a refused reply must not run.
        calls = ()
    raw = {"role": "assistant", "content": content}
    return ModelTurn(calls, text, raw, refused=refused), stop


def _arguments(raw: Any) -> dict[str, Any] | None:
    """Parse tool-call arguments, which may arrive as a JSON string."""
    if raw is None or raw == "":
        return {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return None
    return raw if isinstance(raw, dict) else None


__all__ = ["ModelClient", "ModelTurn", "ToolCall", "Usage"]
