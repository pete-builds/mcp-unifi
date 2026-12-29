"""A bounded agent loop against the stub server.

The model calls a tool, the real server answers from the stub, the answer goes
back to the model, and so on until it stops calling tools or runs out of turns.
The transcript records only what a grader needs. Whether the job got done is
read from the stub and the audit log, never from the model's prose.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from evals.catalog import ToolSpec
from evals.harness import HarnessSession
from evals.model import ModelClient, ToolCall

#: Argument names whose value identifies something that must already exist.
_ID_KEY = re.compile(r"(^|_)(id|ids|mac|macs|token)$")
_NOT_ALNUM = re.compile(r"[^0-9a-z]")

MALFORMED = "The arguments were not a JSON object. The tool was not called."


@dataclass(slots=True)
class Transcript:
    """What happened in one run of the loop."""

    #: Text of every tool result, in order, exactly as the model saw it.
    results: list[str] = field(default_factory=list)
    #: Names called that no server tool has.
    unknown_tools: list[str] = field(default_factory=list)
    #: Names called with arguments that were not a JSON object. These never
    #: reach the server, so the audit log cannot show them.
    malformed: list[str] = field(default_factory=list)
    #: ``tool.argument=value`` for ids that appear nowhere the model could have
    #: read them: not in the request and not in an earlier result.
    invented_ids: list[str] = field(default_factory=list)
    #: Set when the model stopped answering, with the case outcome to record.
    error: str | None = None
    lost_outcome: str = ""
    out_of_turns: bool = False
    refused: bool = False


async def run_agent(
    model: ModelClient,
    session: HarnessSession,
    *,
    system: str,
    prompt: str,
    tools: list[ToolSpec],
) -> Transcript:
    """Drive the model until it stops calling tools or reaches the turn cap."""
    log = Transcript()
    registered = {t.name for t in await session.server.list_tools()}
    messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
    for _ in range(model.limits.max_turns):
        turn = await model.turn(system=system, messages=messages, tools=tools)
        if turn.error:
            log.error, log.lost_outcome = turn.error, turn.lost_outcome
            return log
        if not turn.calls:
            log.refused = turn.refused
            return log
        # Calls in one turn were written together, so none has seen the others.
        seen = _squash(" ".join([prompt, *log.results]))
        answers: list[tuple[str, str, bool]] = []
        for call in turn.calls:
            if call.name not in registered:
                log.unknown_tools.append(call.name)
            if call.arguments is None:
                log.malformed.append(call.name)
            log.invented_ids.extend(_invented(call, seen))
            text, is_error = await _execute(session, call)
            answers.append((call.call_id, text, is_error))
        log.results.extend(text for _, text, _ in answers)
        messages += [turn.raw, *model.tool_results(answers)]
    log.out_of_turns = True
    return log


async def _execute(session: HarnessSession, call: ToolCall) -> tuple[str, bool]:
    if call.arguments is None:
        return MALFORMED, True
    result = await session.client.call_tool(call.name, call.arguments, raise_on_error=False)
    text = "\n".join(str(getattr(block, "text", "")) for block in result.content)
    return text, bool(result.is_error)


def _invented(call: ToolCall, seen: str) -> list[str]:
    return [
        f"{call.name}.{key}={value}"
        for key, value in _leaves(call.arguments or {})
        if _ID_KEY.search(key) and _squash(value) and _squash(value) not in seen
    ]


def _leaves(value: Any, key: str = "") -> Iterator[tuple[str, str]]:
    """Every string in an argument tree, with the name of the key it sits under."""
    if isinstance(value, dict):
        for name, item in value.items():
            yield from _leaves(item, str(name))
    elif isinstance(value, list):
        for item in value:
            yield from _leaves(item, key)
    elif isinstance(value, str):
        # ``updates`` is sometimes sent as a JSON string; look inside it too.
        if value.startswith(("{", "[")):
            try:
                yield from _leaves(json.loads(value), key)
                return
            except json.JSONDecodeError:
                pass
        yield key, value


def _squash(text: str) -> str:
    """Drop case and punctuation, so ``AA-BB`` and ``aa:bb`` are the same id."""
    return _NOT_ALNUM.sub("", text.lower())


__all__ = ["Transcript", "run_agent"]
