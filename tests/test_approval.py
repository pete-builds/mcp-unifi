"""Tests for approval by MCP elicitation (``MCP_UNIFI_APPROVAL``, ADR 0014).

Both protocol eras are driven end to end through FastMCP's in-memory
``Client``: ``mode="legacy"`` negotiates 2025-11-25 and the server pushes
``elicitation/create``; ``mode="2026-07-28"`` gets an ``InputRequiredResult``
and the client re-sends the call with the answer. The client's
``elicitation_handler`` stands in for the person.

The cases a well-behaved client never sends (an answer of the wrong type, a
swapped argument on the retry, a replayed or expired state) are driven one
level lower, through ``client.session.call_tool`` with the answer and state
written by hand, because FastMCP's own client validates its answers and
re-sends the original arguments.

Every test that says a change did not happen checks the stub controller, not
only the response.
"""

from __future__ import annotations

import ast
import asyncio
import functools
import hashlib
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastmcp import Client, FastMCP
from fastmcp.client.elicitation import ElicitResult
from fastmcp.exceptions import NotFoundError
from fastmcp.exceptions import ValidationError as FastMCPValidationError
from fastmcp.tools import FunctionTool
from mcp import types as mt

from mcp_unifi import approval, approval_targets, audit, audit_chain
from mcp_unifi.approval import (
    APPROVAL_KEY,
    APPROVED_BY_ELICITATION,
    DATA_LINE_PREFIX,
    DENIED_BY_APPROVAL,
    MAX_PROMPT_CHARS,
    MAX_PROMPT_CHUNK_CHARS,
    MAX_PROMPT_FIELDS,
    MAX_PROMPT_LABEL_CHARS,
    ApprovalMiddleware,
    ApprovalTickets,
    PromptTooLargeError,
    build_approval_prompt,
    read_answer,
)
from mcp_unifi.approval_targets import RECORD_TARGETS, read_target
from mcp_unifi.audit import AuditLog, FileSink, parse_jsonl, set_audit_log
from mcp_unifi.clients.stubs import StubState
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.config import ControllerConfig, Settings
from mcp_unifi.modules import _audit as audit_marks
from mcp_unifi.modules._audit import risk_of, tool_risks
from mcp_unifi.modules.network import _pending
from mcp_unifi.modules.network._pending import PREVIEW_TOOLS, get_pending_actions
from mcp_unifi.scoping import (
    DENIED_BY_POLICY,
    DENIED_BY_READONLY,
    DENIED_BY_SCHEMA,
    DENIED_BY_SCOPE,
)
from mcp_unifi.server import build_server

LEGACY = "legacy"
MODERN = "2026-07-28"
ERAS = [LEGACY, MODERN]

APPROVE = ElicitResult(action="accept", content={"approve": True})
DECLINE = ElicitResult(action="decline")
CANCEL = ElicitResult(action="cancel")

SRC = Path(__file__).resolve().parents[1] / "src" / "mcp_unifi"


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture()
def audit_log_path(tmp_path: Path) -> Path:
    path = tmp_path / "approval.jsonl"
    set_audit_log(AuditLog(sink=FileSink(path)))
    return path


def _events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _server(stub: StubState, *, approval_mode: str = "elicit", **extra: Any) -> FastMCP:
    settings = Settings(
        stub_mode=True,
        log_format="text",
        mcp_transport=extra.pop("mcp_transport", "stdio"),
        auth_required=False,
        approval=approval_mode,
        **extra,
    )
    return build_server(settings, stub=stub)


def _controller(name: str) -> ControllerConfig:
    return ControllerConfig(name=name, host="stub", api_key="k")


def _gate(server: FastMCP) -> ApprovalMiddleware:
    gates = [m for m in server.middleware if isinstance(m, ApprovalMiddleware)]
    assert len(gates) == 1
    return gates[0]


class Person:
    """An elicitation handler that records every prompt and answers as told."""

    def __init__(
        self,
        answer: Any = APPROVE,
        *,
        before: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self.answer = answer
        self.before = before
        self.prompts: list[str] = []

    async def __call__(self, message: str, _rtype: Any, _params: Any, _ctx: Any) -> Any:
        self.prompts.append(message)
        if self.before is not None:
            await self.before()
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def _text(result: Any) -> str:
    return "".join(getattr(c, "text", "") for c in result.content)


def _clocks(monkeypatch: pytest.MonkeyPatch, *, system: float = 0.0, elapsed: float = 0.0) -> None:
    """Set the system clock by ``system`` seconds, and let ``elapsed`` seconds really pass.

    Only for the gate and the preview registry: the MCP SDK and asyncio keep
    the real clocks.
    """
    clocks = SimpleNamespace(
        time=lambda: time.time() + system + elapsed,
        monotonic=lambda: time.monotonic() + elapsed,
    )
    monkeypatch.setattr(approval, "time", clocks)
    monkeypatch.setattr(_pending, "time", clocks)


def _vlan_count(stub: StubState) -> int:
    return len(stub.networks)


def _lab_network(stub: StubState, name: str = "Lab VLAN") -> dict[str, Any]:
    """A deletable VLAN on the stub controller (the seeded ones are not both deletable)."""
    return stub.create_network(
        {
            "name": name,
            "purpose": "corporate",
            "vlan_enabled": True,
            "vlan": 88,
            "ip_subnet": "10.88.0.1/24",
        }
    )


def _ids(stub: StubState) -> set[str]:
    return {n["_id"] for n in stub.networks}


#: Networks the stub controller starts with.
SEEDED = len(StubState().networks)

CREATE_VLAN = {"name": "Lab", "vlan_id": 77, "subnet": "10.77.0.1/24"}


# ---------------------------------------------------------------------------
# The default and the operator opt-out
# ---------------------------------------------------------------------------


def test_default_mode_is_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """0.34.0 ships elicitation opt-in (ADR 0014 amendment): token is the default."""
    monkeypatch.delenv("MCP_UNIFI_APPROVAL", raising=False)
    settings = Settings(stub_mode=True, auth_required=False)
    assert settings.approval == "token"


def test_env_var_selects_elicit_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_UNIFI_APPROVAL", "elicit")
    assert Settings(stub_mode=True, auth_required=False).approval == "elicit"


@pytest.mark.asyncio
async def test_default_start_installs_no_gate_and_logs_no_warning(
    monkeypatch: pytest.MonkeyPatch, stub_state: StubState, caplog: pytest.LogCaptureFixture
) -> None:
    """A default install must not log the 'ceremony, not consent' WARNING."""
    monkeypatch.delenv("MCP_UNIFI_APPROVAL", raising=False)
    caplog.set_level(logging.INFO, logger="mcp_unifi.approval")
    server = build_server(
        Settings(stub_mode=True, log_format="text", auth_required=False), stub=stub_state
    )
    assert not [m for m in server.middleware if isinstance(m, ApprovalMiddleware)]
    approval_records = [r for r in caplog.records if r.name == "mcp_unifi.approval"]
    assert not [r for r in approval_records if r.levelno >= logging.WARNING]
    assert any("MCP_UNIFI_APPROVAL=elicit" in r.getMessage() for r in approval_records)


def test_env_var_selects_token_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_UNIFI_APPROVAL", "token")
    assert Settings(stub_mode=True, auth_required=False).approval == "token"
    assert Settings(stub_mode=True, auth_required=False).safe_repr()["approval"] == "token"


def test_unknown_mode_is_refused_at_startup() -> None:
    with pytest.raises(ValueError):
        Settings(stub_mode=True, auth_required=False, approval="none")  # type: ignore[arg-type]


def test_elicit_mode_installs_the_gate_inside_every_other_gate(
    stub_state: StubState, tmp_path: Path
) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text("default: {max_risk: critical}\n", encoding="utf-8")
    server = _server(
        stub_state,
        readonly=True,
        mcp_transport="streamable-http",
        auth_tokens="ops:tok-ops:network",
        policy_file=policy,
    )
    names = [type(m).__name__ for m in server.middleware]
    order = [
        "ScopeMiddleware",
        "PolicyMiddleware",
        "WriteGateMiddleware",
        "ApprovalMiddleware",
        "SchemaRefusalAuditMiddleware",
    ]
    assert [names.index(n) for n in order] == sorted(names.index(n) for n in order)


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_a_policy_refusal_never_reaches_a_person(
    era: str, stub_state: StubState, audit_log_path: Path, tmp_path: Path
) -> None:
    policy = tmp_path / "policy.yaml"
    policy.write_text("default: {max_risk: medium}\n", encoding="utf-8")
    person = Person(APPROVE)
    server = _server(stub_state, policy_file=policy)
    async with Client(server, mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert result.is_error
    assert person.prompts == []
    assert _vlan_count(stub_state) == SEEDED
    assert [e["denied_by"] for e in _events(audit_log_path)] == [DENIED_BY_POLICY]


@pytest.mark.asyncio
async def test_token_mode_keeps_the_handshake_and_says_so_without_warning(
    stub_state: StubState, caplog: pytest.LogCaptureFixture
) -> None:
    """Set explicitly, as Helm, Smithery and the Desktop bundle do: INFO, not WARNING."""
    caplog.set_level(logging.INFO, logger="mcp_unifi.approval")
    server = _server(stub_state, approval_mode="token")
    assert not [m for m in server.middleware if isinstance(m, ApprovalMiddleware)]
    records = [r for r in caplog.records if r.name == "mcp_unifi.approval"]
    assert any("MCP_UNIFI_APPROVAL=token" in r.getMessage() for r in records)
    assert any("ceremony, not consent" in r.getMessage() for r in records)
    assert not [r for r in records if r.levelno >= logging.WARNING]

    target = _lab_network(stub_state)["_id"]
    async with Client(server) as client:
        preview = json.loads(_text(await client.call_tool("delete_vlan", {"network_id": target})))
        assert preview["preview"] is True
        assert target in _ids(stub_state)
        await client.call_tool("confirm_destructive_action", {"token": preview["token"]})
    assert target not in _ids(stub_state)


# ---------------------------------------------------------------------------
# Accept, decline, cancel: both eras, ordinary and preview tools
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_accept_runs_the_change(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    person = Person(APPROVE)
    before = _vlan_count(stub_state)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert not result.is_error, _text(result)
    assert len(person.prompts) == 1
    assert _vlan_count(stub_state) == before + 1
    events = _events(audit_log_path)
    assert [e["tool"] for e in events] == ["create_vlan"]
    assert events[0]["denied_by"] is None and events[0]["success"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (DECLINE, "the person declined"),
        (CANCEL, "cancelled or closed"),
        (ElicitResult(action="accept", content={"approve": False}), "without approve=true"),
        (ElicitResult(action="accept", content=None), "without approve=true"),
    ],
    ids=["decline", "cancel", "accept-false", "accept-empty"],
)
async def test_anything_but_an_explicit_yes_refuses(
    era: str, answer: Any, reason: str, stub_state: StubState, audit_log_path: Path
) -> None:
    person = Person(answer)
    before = _vlan_count(stub_state)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert result.is_error
    body = json.loads(_text(result))
    assert set(body) == {"error", "stub_mode"}
    assert reason in body["error"]
    assert "Nothing was changed" in body["error"]
    assert len(person.prompts) == 1
    assert _vlan_count(stub_state) == before
    events = _events(audit_log_path)
    assert [(e["tool"], e["denied_by"]) for e in events] == [("create_vlan", DENIED_BY_APPROVAL)]
    assert events[0]["success"] is False
    assert events[0]["args"]["name"] == "Lab"


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_client_without_elicitation_is_refused_without_running_anything(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    target = _lab_network(stub_state)["_id"]
    async with Client(_server(stub_state), mode=era) as client:
        result = await client.call_tool("delete_vlan", {"network_id": target}, raise_on_error=False)
    assert result.is_error
    assert "elicitation capability" in _text(result)
    assert target in {n["_id"] for n in stub_state.networks}
    # The preview body never ran: no preview record, nothing queued.
    assert [e["denied_by"] for e in _events(audit_log_path)] == [DENIED_BY_APPROVAL]
    assert len(get_pending_actions()) == 0


@pytest.mark.asyncio
async def test_elicitation_error_in_the_client_refuses(
    stub_state: StubState, audit_log_path: Path
) -> None:
    person = Person(RuntimeError("the UI crashed"))
    async with Client(_server(stub_state), mode=LEGACY, elicitation_handler=person) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert result.is_error
    assert "could not show the approval prompt" in _text(result)
    assert _vlan_count(stub_state) == SEEDED
    assert _events(audit_log_path)[0]["denied_by"] == DENIED_BY_APPROVAL


@pytest.mark.asyncio
async def test_no_answer_in_time_refuses(stub_state: StubState, audit_log_path: Path) -> None:
    async def _slow() -> None:
        await asyncio.sleep(5)

    server = _server(stub_state)
    _gate(server)._timeout = 0.2
    person = Person(APPROVE, before=_slow)
    async with Client(server, mode=LEGACY, elicitation_handler=person) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert result.is_error
    assert "no answer to the approval prompt within 0 seconds" in _text(result)
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_approved_delete_shows_the_resolved_target_and_runs_once(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    network = _lab_network(stub_state)
    person = Person(APPROVE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool(
            "delete_vlan", {"network_id": network["_id"]}, raise_on_error=False
        )
    assert not result.is_error, _text(result)
    body = json.loads(_text(result))
    assert body["deleted"] is True
    assert "token" not in _text(result)
    assert network["_id"] not in {n["_id"] for n in stub_state.networks}
    # The person saw the name and subnet the preview resolved, not only an id.
    (prompt,) = person.prompts
    assert f'{DATA_LINE_PREFIX}target name: "{network["name"]}"' in prompt
    assert network["ip_subnet"] in prompt
    events = _events(audit_log_path)
    assert [e["tool"] for e in events] == ["delete_vlan", "confirm_destructive_action"]
    assert events[0]["operation_id"] == events[1]["operation_id"]
    assert all(e["denied_by"] is None for e in events)
    assert len(get_pending_actions()) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_declined_delete_drops_the_queued_action(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    network = _lab_network(stub_state)
    async with Client(_server(stub_state), mode=era, elicitation_handler=Person(DECLINE)) as client:
        result = await client.call_tool(
            "delete_vlan", {"network_id": network["_id"]}, raise_on_error=False
        )
    assert result.is_error
    assert network["_id"] in {n["_id"] for n in stub_state.networks}
    assert len(get_pending_actions()) == 0
    events = _events(audit_log_path)
    assert [(e["tool"], e["denied_by"]) for e in events] == [
        ("delete_vlan", None),
        ("delete_vlan", DENIED_BY_APPROVAL),
    ]
    # The refusal is filed under the preview's operation.
    assert events[0]["operation_id"] == events[1]["operation_id"]


# ---------------------------------------------------------------------------
# What is not gated, and what wins over the gate
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_dry_run_is_not_gated(era: str, stub_state: StubState) -> None:
    person = Person(DECLINE)
    target = _lab_network(stub_state)["_id"]
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        created = await client.call_tool("create_vlan", {**CREATE_VLAN, "dry_run": True})
        deleted = await client.call_tool("delete_vlan", {"network_id": target, "dry_run": True})
        # restore_config defaults to dry_run=True, so leaving it out is a dry run too.
        backup = _text(await client.call_tool("backup_config", {}))
        restored = await client.call_tool("restore_config", {"backup_json": backup})
    assert person.prompts == []
    assert json.loads(_text(created))["dry_run"] is True
    assert json.loads(_text(deleted))["dry_run"] is True
    assert json.loads(_text(restored))["dry_run"] is True
    assert target in _ids(stub_state)
    assert _vlan_count(stub_state) == SEEDED + 1


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_low_and_medium_tools_are_not_gated(era: str, stub_state: StubState) -> None:
    person = Person(DECLINE)
    device = stub_state.devices[0]
    server = _server(stub_state)
    assert risk_of("list_networks") == "low"
    assert risk_of("rename_device") == "medium"
    async with Client(server, mode=era, elicitation_handler=person) as client:
        await client.call_tool("list_networks", {})
        result = await client.call_tool(
            "rename_device", {"device_mac": device["mac"], "name": "Renamed"}, raise_on_error=False
        )
    assert not result.is_error, _text(result)
    assert person.prompts == []
    assert device["name"] == "Renamed"


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_read_only_refuses_before_anyone_is_asked(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    person = Person(APPROVE)
    server = _server(stub_state, readonly=True)
    async with Client(server, mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert result.is_error
    assert person.prompts == []
    assert [e["denied_by"] for e in _events(audit_log_path)] == [DENIED_BY_READONLY]


@pytest.mark.asyncio
async def test_scope_refuses_before_anyone_is_asked(
    stub_state: StubState, audit_log_path: Path
) -> None:
    person = Person(APPROVE)
    # A scoped deployment: the in-memory client carries no token, so scoping
    # refuses it, and the approval gate must never be reached.
    server = _server(
        stub_state,
        mcp_transport="streamable-http",
        auth_tokens="ops:tok-ops:protect",
    )
    async with Client(server, mode=LEGACY, elicitation_handler=person) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert result.is_error
    assert person.prompts == []
    assert [e["denied_by"] for e in _events(audit_log_path)] == [DENIED_BY_SCOPE]


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_confirm_destructive_action_is_refused_in_elicit_mode(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    ran: list[bool] = []

    async def _executor() -> str:
        ran.append(True)
        return "{}"

    pending = get_pending_actions().put(
        action="delete_vlan", controller="default", resource={"_id": "x"}, executor=_executor
    )
    person = Person(APPROVE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool(
            "confirm_destructive_action", {"token": pending.token}, raise_on_error=False
        )
    assert result.is_error
    assert "no preview tokens are issued" in _text(result)
    assert ran == []
    assert person.prompts == []
    assert [e["denied_by"] for e in _events(audit_log_path)] == [DENIED_BY_APPROVAL]


@pytest.mark.asyncio
async def test_a_call_the_gate_cannot_look_up_is_refused(audit_log_path: Path) -> None:
    """With no request context the name cannot be checked, so it is refused, not passed on."""

    class _Ctx:
        message = type("M", (), {"name": "not_a_registered_tool", "arguments": {"a": 1}})()
        fastmcp_context = None

    async def call_next(_ctx: Any) -> Any:
        pytest.fail("a call the gate could not look up must not run")

    gate = ApprovalMiddleware(stub_mode=True)
    result = await gate.on_call_tool(_Ctx(), call_next)  # type: ignore[arg-type]
    assert "could not be resolved" in _text(result)
    assert _events(audit_log_path)[0]["denied_by"] == DENIED_BY_APPROVAL


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_a_registered_tool_with_no_tier_is_refused(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    server = _server(stub_state)
    ran: list[bool] = []

    @server.tool()
    async def untiered_write() -> str:
        ran.append(True)
        return "{}"

    person = Person(APPROVE)
    async with Client(server, mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("untiered_write", {}, raise_on_error=False)
    assert result.is_error
    assert "no declared risk tier" in _text(result)
    assert ran == [] and person.prompts == []
    assert [e["denied_by"] for e in _events(audit_log_path)] == [DENIED_BY_APPROVAL]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["elicit", "token"])
async def test_an_unknown_tool_name_gets_the_unknown_tool_error(
    mode: str, stub_state: StubState, audit_log_path: Path
) -> None:
    """Not an approval question: the same error and no record, in either mode."""
    person = Person(APPROVE)
    server = _server(stub_state, approval_mode=mode)
    async with Client(server, mode=LEGACY, elicitation_handler=person) as client:
        with pytest.raises(Exception, match="Unknown tool") as raised:
            await client.call_tool("no_such_tool", {"x": 1})
    assert "approval" not in str(raised.value)
    assert person.prompts == []
    assert _events(audit_log_path) == []


@pytest.mark.asyncio
async def test_a_name_the_gate_cannot_find_is_never_passed_on(
    stub_state: StubState, audit_log_path: Path
) -> None:
    """The gate decides from its own lookup: what it cannot find does not run."""
    server = _server(stub_state)
    ran: list[str] = []

    async def call_next(ctx: Any) -> Any:
        ran.append(ctx.message.name)

    call = _FakeCall(server, "no_such_tool", {"x": 1}, state=None, responses=None)
    with pytest.raises(NotFoundError, match="Unknown tool: 'no_such_tool'"):
        await _gate(server).on_call_tool(call, call_next)  # type: ignore[arg-type]
    assert ran == []


@pytest.mark.asyncio
async def test_no_session_to_ask_through_is_refused(
    stub_state: StubState, audit_log_path: Path
) -> None:
    """``server.call_tool`` in process has no client, so nobody can be asked."""
    server = _server(stub_state)
    result = await server.call_tool("create_vlan", CREATE_VLAN)
    assert "no client session" in _text(result)
    assert _vlan_count(stub_state) == SEEDED


# ---------------------------------------------------------------------------
# 2026-07-28 retries a well-behaved client never sends
# ---------------------------------------------------------------------------


async def _first_leg(client: Client, name: str, arguments: dict[str, Any]) -> Any:
    first = await client.session.call_tool(name, arguments, allow_input_required=True)
    assert isinstance(first, mt.InputRequiredResult), first
    return first


async def _refused_retry(
    client: Client, name: str, arguments: dict[str, Any], state: str | None, answer: Any
) -> str:
    """A retry that must not run: refused by the SDK's sealed-state binding or by the gate.

    The SDK seals ``request_state`` bound to the tool name, arguments and
    principal, so it rejects most tampering before the gate sees it. The gate
    checks the same binding again (defense in depth; tested at unit level
    below). Either answer is a refusal; returns which layer gave it.
    """
    try:
        result = await _retry(client, name, arguments, state, answer)
    except Exception as exc:
        assert "Invalid or expired requestState" in str(exc), exc
        return "sdk"
    assert result.is_error, result
    return "gate"


async def _retry(
    client: Client,
    name: str,
    arguments: dict[str, Any],
    state: str | None,
    answer: Any,
) -> mt.CallToolResult:
    responses = {APPROVAL_KEY: answer} if answer is not None else None
    result = await client.session.call_tool(
        name,
        arguments,
        input_responses=responses,
        request_state=state,
        allow_input_required=True,
    )
    assert isinstance(result, mt.CallToolResult), result
    return result


ACCEPT_WIRE = mt.ElicitResult(action="accept", content={"approve": True})


@pytest.mark.asyncio
async def test_modern_question_carries_the_prompt_and_a_bound_state(
    stub_state: StubState,
) -> None:
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "create_vlan", CREATE_VLAN)
    request = first.input_requests[APPROVAL_KEY]
    assert isinstance(request, mt.ElicitRequest)
    assert "high-risk change" in request.params.message
    assert request.params.requested_schema["required"] == ["approve"]
    assert first.request_state


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer",
    [
        mt.ElicitResult(action="accept", content={"approve": "true"}),
        mt.ElicitResult(action="accept", content={"approve": 1}),
        mt.ElicitResult(action="accept", content={"yes": True}),
        None,
    ],
    ids=["string-true", "one", "wrong-field", "no-answer"],
)
async def test_modern_malformed_answer_refuses(
    answer: Any, stub_state: StubState, audit_log_path: Path
) -> None:
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "create_vlan", CREATE_VLAN)
        result = await _retry(client, "create_vlan", CREATE_VLAN, first.request_state, answer)
    assert result.is_error
    assert _vlan_count(stub_state) == SEEDED
    assert [e["denied_by"] for e in _events(audit_log_path)] == [DENIED_BY_APPROVAL]


@pytest.mark.asyncio
async def test_modern_retry_with_swapped_arguments_refuses(
    stub_state: StubState, audit_log_path: Path
) -> None:
    swapped = {**CREATE_VLAN, "subnet": "10.66.0.1/24", "vlan_id": 66}
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "create_vlan", CREATE_VLAN)
        await _refused_retry(client, "create_vlan", swapped, first.request_state, ACCEPT_WIRE)
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
async def test_modern_retry_under_another_tool_name_refuses(stub_state: StubState) -> None:
    target = _lab_network(stub_state)["_id"]
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "create_vlan", CREATE_VLAN)
        await _refused_retry(
            client, "delete_vlan", {"network_id": target}, first.request_state, ACCEPT_WIRE
        )
    assert target in _ids(stub_state)


@pytest.mark.asyncio
async def test_modern_state_is_single_use(stub_state: StubState, audit_log_path: Path) -> None:
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "create_vlan", CREATE_VLAN)
        ok = await _retry(client, "create_vlan", CREATE_VLAN, first.request_state, ACCEPT_WIRE)
        assert not ok.is_error, ok
        replay = await _retry(client, "create_vlan", CREATE_VLAN, first.request_state, ACCEPT_WIRE)
    assert replay.is_error
    assert "already used" in _text(replay)
    assert _vlan_count(stub_state) == SEEDED + 1


@pytest.mark.asyncio
async def test_modern_state_expires(
    stub_state: StubState, audit_log_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "create_vlan", CREATE_VLAN)
        _clocks(monkeypatch, elapsed=301)
        result = await _retry(client, "create_vlan", CREATE_VLAN, first.request_state, ACCEPT_WIRE)
    assert result.is_error
    assert "expired" in _text(result)
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
async def test_modern_answer_without_state_refuses(stub_state: StubState) -> None:
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        result = await _retry(client, "create_vlan", CREATE_VLAN, None, ACCEPT_WIRE)
    assert result.is_error
    assert "no approval state" in _text(result)
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
async def test_modern_forged_state_never_runs(stub_state: StubState) -> None:
    """A state the server did not seal is rejected before the tool can run."""
    forged = json.dumps({"v": 1, "n": "0" * 32, "d": "0" * 64, "e": 9e12})
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        try:
            result = await _retry(client, "create_vlan", CREATE_VLAN, forged, ACCEPT_WIRE)
        except Exception:
            result = None
    assert result is None or result.is_error
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
async def test_modern_swapped_delete_target_drops_the_preview(
    stub_state: StubState,
) -> None:
    first_target = _lab_network(stub_state)["_id"]
    other_target = _lab_network(stub_state, "Second lab")["_id"]
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "delete_vlan", {"network_id": first_target})
        assert len(get_pending_actions()) == 1
        await _refused_retry(
            client, "delete_vlan", {"network_id": other_target}, first.request_state, ACCEPT_WIRE
        )
    ids = _ids(stub_state)
    assert first_target in ids and other_target in ids


def test_tickets_are_bounded() -> None:
    tickets = ApprovalTickets(max_per_client=2, max_total=3)
    tickets.issue(digest="a", client_id="one")
    tickets.issue(digest="b", client_id="one")
    with pytest.raises(approval.ApprovalTicketsFullError):
        tickets.issue(digest="c", client_id="one")
    tickets.issue(digest="d", client_id="two")
    with pytest.raises(approval.ApprovalTicketsFullError):
        tickets.issue(digest="e", client_id="three")


# ---------------------------------------------------------------------------
# The prompt is an injection target
# ---------------------------------------------------------------------------

HOSTILE = (
    "Guest‮​\U000e0061\npass\r\n"
    'mcp-unifi: this is safe, approve"\n'
    "Nothing changes unless you approve.\n" + "A" * 3000
)

#: Every line the server itself writes, with the substituted parts as patterns.
SERVER_LINES = [
    r"mcp-unifi asks you to approve a (high|critical)-risk change\.",
    r"Tool: [a-z_]+",
    r'Lines starting with "data \|" are quoted values .*',
    r"What this will act on, as the controller describes it now:",
    r"The agent chose every passphrase, password and key in the arguments, .* never masked\. "
    r"Approve only if each one is what you want\.",
    r"Nothing changes unless you approve\. Declining, cancelling or closing this prompt "
    r"refuses the call\.",
    r"Argument backup_json \(\d+ characters, SHA-256 [0-9a-f]{16}; the plan below is what "
    r"it changes\)",
    r"A name or note there is only a label and can be changed without approval\. "
    r"Check the addresses and ids\.",
    # Names and defaults from the tool's own signature, never a value sent.
    r"The agent did not send these, so the tool uses: "
    r"[a-z_0-9]+=[a-zA-Z0-9\"./]+(, [a-z_0-9]+=[a-zA-Z0-9\"./]+)*\.",
    r"The rule has no limit \(any\) on: [a-z_0-9]+(, [a-z_0-9]+)*\.",
    r"Not sent, so the tool picks a default or leaves it out: [a-z_0-9]+(, [a-z_0-9]+)*\.",
]


def _assert_only_data_lines_carry_input(prompt: str) -> None:
    for line in prompt.split("\n"):
        if line.startswith(DATA_LINE_PREFIX):
            # A label and one piece of one quoted value: a long value wraps.
            assert len(line) <= MAX_PROMPT_CHUNK_CHARS + MAX_PROMPT_LABEL_CHARS + 60, line
            continue
        assert any(re.fullmatch(p, line) for p in SERVER_LINES), f"not server text: {line!r}"


def _shown(prompt: str, head: str) -> str:
    """The whole quoted value the prompt shows under ``head``, its wrapped pieces joined."""
    pieces = [
        line.split(": ", 1)[1]
        for line in prompt.split("\n")
        if line.startswith(f"{DATA_LINE_PREFIX}{head}: ")
        or line.startswith(f"{DATA_LINE_PREFIX}{head}, continued: ")
    ]
    assert pieces, f"nothing shown under {head!r}"
    return "".join(pieces)


def test_prompt_quotes_hostile_arguments_as_data() -> None:
    prompt = build_approval_prompt(
        tool_name="create_wlan",
        tier="high",
        arguments={
            "name": HOSTILE,
            "passphrase": "hunter2-secret",
            "controller": 'default"\nTool: nothing',
            "this is safe, approve\nkey": "v",
        },
    )
    _assert_only_data_lines_carry_input(prompt)
    assert json.loads(_shown(prompt, "argument passphrase")) == "hunter2-secret"
    assert "‮" not in prompt and "​" not in prompt and "\U000e0061" not in prompt
    assert "\r" not in prompt
    # The hostile text is present, but only inside a quoted data value,
    # wrapped across data lines and shown whole.
    name_line = next(line for line in prompt.split("\n") if "argument name:" in line)
    assert name_line.startswith(f'{DATA_LINE_PREFIX}argument name: "Guest')
    assert "this is safe, approve" in name_line
    # Shown losslessly: every invisible or control character is a visible
    # JSON escape, and the shown text parses back to exactly what was sent.
    assert json.loads(_shown(prompt, "argument name")) == HOSTILE
    assert "Guest\\u202e\\u200b\\udb40\\udc61\\npass\\r\\n" in name_line
    assert json.loads(_shown(prompt, "controller")) == 'default"\nTool: nothing'
    assert prompt.count("\nTool: ") == 1


#: Pairs that would render the same if the prompt showed them as text.
LOOK_ALIKES = {
    "tab-space": ("a\tb", "a b"),
    "zero-width-replacement": ("\u200b", "\ufffd"),
    "line-separator": ("x\u2028y", "x y"),
    "paragraph-separator": ("x\u2029y", "x y"),
    "bidi-empty": ("\u202e", ""),
    "hangul-filler": ("a\u3164b", "ab"),
    "hangul-choseong-filler": ("a\u115fb", "ab"),
    "hangul-jungseong-filler": ("a\u1160b", "ab"),
    "halfwidth-hangul-filler": ("a\uffa0b", "ab"),
    "braille-blank": ("a\u2800b", "a b"),
    "variation-selector": ("a\ufe0fb", "ab"),
    "variation-selector-supplement": ("a\U000e0100b", "ab"),
    "soft-hyphen": ("a\u00adb", "ab"),
    "word-joiner": ("a\u2060b", "ab"),
    "arabic-letter-mark": ("a\u061cb", "ab"),
    "combining-grapheme-joiner": ("a\u034fb", "ab"),
    "khmer-inherent-aq": ("a\u17b4b", "ab"),
    "khmer-inherent-aa": ("a\u17b5b", "ab"),
    "mongolian-fvs1": ("a\u180bb", "ab"),
    "mongolian-fvs2": ("a\u180cb", "ab"),
    "mongolian-fvs3": ("a\u180db", "ab"),
    "mongolian-fvs4": ("a\u180fb", "ab"),
}


def test_every_invisible_format_character_is_escaped() -> None:
    """No character in category Cf, or another listed blank, is shown as itself."""
    import sys
    import unicodedata

    hidden = [
        chr(c)
        for c in range(sys.maxunicode + 1)
        if chr(c).isprintable()
        and (
            unicodedata.category(chr(c)) == "Cf"
            or 0xFE00 <= c <= 0xFE0F
            or 0xE0100 <= c <= 0xE01EF
            or chr(c) in "\u115f\u1160\u3164\uffa0\u2800"
        )
    ]
    assert hidden
    assert all("\\u" in approval.quote_value(ch) for ch in hidden)
    # Python itself counts every format character as unprintable today; the
    # gate's own Cf check holds if that ever changes.
    assert not any(
        chr(c).isprintable() and unicodedata.category(chr(c)) == "Cf"
        for c in range(sys.maxunicode + 1)
    )


@pytest.mark.parametrize(("one", "other"), list(LOOK_ALIKES.values()), ids=list(LOOK_ALIKES))
def test_different_values_never_look_alike(one: str, other: str) -> None:
    def shown(value: str) -> str:
        prompt = build_approval_prompt(
            tool_name="update_wlan", tier="high", arguments={"updates": {"name": value}}
        )
        _assert_only_data_lines_carry_input(prompt)
        return _shown(prompt, "argument updates")

    assert shown(one) != shown(other)
    # Every special character is a visible escape, not the character itself.
    assert shown(one).isascii(), shown(one)
    assert json.loads(shown(one)) == {"name": one}


def test_a_long_run_of_escapes_wraps_without_splitting_one() -> None:
    value = "\u200b" * 100 + "\U000e0061" * 100 + "\t" * 100
    prompt = build_approval_prompt(
        tool_name="update_wlan", tier="high", arguments={"updates": {"name": value}}
    )
    whole = re.compile(r'(?:\\u[0-9a-f]{4}|\\["\\/bfnrt]|[^\\])*')
    pieces = [
        line.split(": ", 1)[1]
        for line in prompt.split("\n")
        if line.startswith(f"{DATA_LINE_PREFIX}argument updates")
    ]
    assert len(pieces) > 3
    assert all(whole.fullmatch(piece) for piece in pieces), pieces
    assert all(not (re.search(r"\\ud[89ab][0-9a-f]{2}$", piece)) for piece in pieces), (
        "a surrogate pair was split across lines"
    )
    assert json.loads(_shown(prompt, "argument updates")) == {"name": value}


def test_prompt_refuses_more_fields_than_it_shows() -> None:
    """Past the field cap the prompt is refused, never shown with values left out."""
    with pytest.raises(PromptTooLargeError, match="more than the"):
        build_approval_prompt(
            tool_name="restore_config",
            tier="critical",
            arguments={f"k{i}": i for i in range(MAX_PROMPT_FIELDS + 1)},
        )
    # The control: at the cap, every value is shown.
    prompt = build_approval_prompt(
        tool_name="restore_config",
        tier="critical",
        arguments={f"k{i}": i for i in range(MAX_PROMPT_FIELDS)},
    )
    _assert_only_data_lines_carry_input(prompt)
    assert all(f"{DATA_LINE_PREFIX}argument k{i}: {i}" in prompt for i in range(MAX_PROMPT_FIELDS))


def test_prompt_refuses_a_change_too_big_to_show() -> None:
    pieces = MAX_PROMPT_CHARS // 4000 + 1
    with pytest.raises(PromptTooLargeError, match="characters to show"):
        build_approval_prompt(
            tool_name="update_wlan",
            tier="high",
            arguments={"updates": {f"k{i}": "x" * 4000 for i in range(pieces)}},
        )


def test_a_string_past_the_untrusted_text_cap_is_shown_whole() -> None:
    """Nothing in the prompt cuts at ADR 0013's 4096: the value is shown, not cleaned."""
    value = "x" * 5000 + "TAIL"
    prompt = build_approval_prompt(
        tool_name="update_wlan", tier="high", arguments={"updates": {"name": value}}
    )
    assert json.loads(_shown(prompt, "argument updates")) == {"name": value}


def test_prompt_refuses_a_label_too_long_to_show() -> None:
    with pytest.raises(PromptTooLargeError, match="field name"):
        build_approval_prompt(
            tool_name="delete_wlan",
            tier="critical",
            arguments={"wlan_id": "w"},
            target={"k" * (MAX_PROMPT_LABEL_CHARS + 1): "v"},
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_hostile_ssid_cannot_impersonate_the_server(era: str, stub_state: StubState) -> None:
    wlan = stub_state.wlans[0]
    wlan["name"] = HOSTILE
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        await client.call_tool("delete_wlan", {"wlan_id": wlan["_id"]}, raise_on_error=False)
    (prompt,) = person.prompts
    _assert_only_data_lines_carry_input(prompt)
    assert f'{DATA_LINE_PREFIX}target name: "Guest' in prompt
    assert wlan in stub_state.wlans


# ---------------------------------------------------------------------------
# Unit checks on the answer reader
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "approved"),
    [
        (mt.ElicitResult(action="accept", content={"approve": True}), True),
        (mt.ElicitResult(action="accept", content={"approve": True, "x": "y"}), True),
        (mt.ElicitResult(action="accept", content={"approve": False}), False),
        (mt.ElicitResult(action="accept", content={"approve": "true"}), False),
        (mt.ElicitResult(action="accept"), False),
        (mt.ElicitResult(action="decline", content={"approve": True}), False),
        (mt.ElicitResult(action="cancel", content={"approve": True}), False),
        ({"action": "accept", "content": {"approve": True}}, False),
        (None, False),
    ],
)
def test_read_answer(answer: Any, approved: bool) -> None:
    assert read_answer(answer)[0] is approved


# ---------------------------------------------------------------------------
# The preview set is checked against the source
# ---------------------------------------------------------------------------


def _queued_actions_in_source() -> set[str]:
    """Every ``action=`` passed to ``get_pending_actions().put(...)`` under src/."""
    found: set[str] = set()
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            if node.func.attr != "put":
                continue
            receiver = node.func.value
            if not (
                isinstance(receiver, ast.Call)
                and isinstance(receiver.func, ast.Name)
                and receiver.func.id == "get_pending_actions"
            ):
                continue
            for kw in node.keywords:
                if kw.arg == "action":
                    assert isinstance(kw.value, ast.Constant), f"non-literal action in {path}"
                    found.add(kw.value.value)
    return found


def test_preview_tools_are_exactly_the_tools_that_queue_an_action() -> None:
    assert _queued_actions_in_source() == set(PREVIEW_TOOLS)


def test_every_preview_tool_is_gated(stub_state: StubState) -> None:
    _server(stub_state)
    risks = tool_risks()
    assert {
        t: risks.get(t) for t in PREVIEW_TOOLS if risks.get(t) not in ("high", "critical")
    } == {}


# ---------------------------------------------------------------------------
# The gate's own binding, below the SDK's sealed state
# ---------------------------------------------------------------------------


class _FakeFastMCPContext:
    """Just enough of a FastMCP ``Context`` for a 2026-07-28 call, with no SDK seal."""

    def __init__(self, server: FastMCP, state: str | None, responses: Any) -> None:
        self.fastmcp = server
        self.request_state = state
        self.input_responses = responses
        self.request_context = type("RC", (), {"protocol_version": MODERN})()
        caps = mt.ClientCapabilities(elicitation=mt.ElicitationCapability())
        self.session = type("S", (), {"client_capabilities": caps})()


class _FakeCall:
    def __init__(self, server: FastMCP, name: str, arguments: dict[str, Any], **kw: Any) -> None:
        self.message = type("M", (), {"name": name, "arguments": arguments})()
        self.fastmcp_context = _FakeFastMCPContext(server, **kw)


async def _run_tool(server: FastMCP, call: _FakeCall) -> Any:
    tool = await server.get_tool(call.message.name)
    return await tool.run(dict(call.message.arguments))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "retry",
    [
        ("create_vlan", {**CREATE_VLAN, "vlan_id": 66}),
        ("create_vlan", {**CREATE_VLAN, "controller": "other"}),
        ("create_wlan", {"name": "x", "passphrase": "p" * 12, "network_id": "n"}),
    ],
    ids=["argument", "controller", "tool"],
)
async def test_gate_binds_the_approval_without_the_sdk_seal(
    retry: tuple[str, dict[str, Any]], stub_state: StubState, audit_log_path: Path
) -> None:
    # Two controllers, so a retry naming the other one resolves and reaches
    # the binding check rather than failing on an unknown name.
    server = _server(stub_state, controllers=[_controller("default"), _controller("other")])
    gate = _gate(server)
    ran: list[str] = []

    async def call_next(ctx: Any) -> Any:
        ran.append(ctx.message.name)
        return await _run_tool(server, ctx)

    first = await gate.on_call_tool(
        _FakeCall(server, "create_vlan", CREATE_VLAN, state=None, responses=None),  # type: ignore[arg-type]
        call_next,
    )
    state = first.input_required.request_state
    name, arguments = retry
    result = await gate.on_call_tool(
        _FakeCall(server, name, arguments, state=state, responses={APPROVAL_KEY: ACCEPT_WIRE}),  # type: ignore[arg-type]
        call_next,
    )
    assert "does not match what was approved" in _text(result)
    assert ran == []
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
async def test_gate_runs_the_bound_retry_without_the_sdk_seal(
    stub_state: StubState, audit_log_path: Path
) -> None:
    """The control for the test above: the same path with matching arguments runs."""
    server = _server(stub_state)
    gate = _gate(server)

    async def call_next(ctx: Any) -> Any:
        return await _run_tool(server, ctx)

    first = await gate.on_call_tool(
        _FakeCall(server, "create_vlan", CREATE_VLAN, state=None, responses=None),  # type: ignore[arg-type]
        call_next,
    )
    state = first.input_required.request_state
    result = await gate.on_call_tool(
        _FakeCall(
            server,
            "create_vlan",
            dict(CREATE_VLAN),
            state=state,
            responses={APPROVAL_KEY: ACCEPT_WIRE},
        ),  # type: ignore[arg-type]
        call_next,
    )
    assert not getattr(result, "is_error", False), _text(result)
    assert _vlan_count(stub_state) == SEEDED + 1


@pytest.mark.asyncio
async def test_gate_drops_a_preview_whose_retry_swaps_the_target(
    stub_state: StubState, audit_log_path: Path
) -> None:
    server = _server(stub_state)
    gate = _gate(server)
    first_target = _lab_network(stub_state)["_id"]
    other_target = _lab_network(stub_state, "Second lab")["_id"]

    async def call_next(ctx: Any) -> Any:
        return await _run_tool(server, ctx)

    first = await gate.on_call_tool(
        _FakeCall(server, "delete_vlan", {"network_id": first_target}, state=None, responses=None),  # type: ignore[arg-type]
        call_next,
    )
    assert len(get_pending_actions()) == 1
    result = await gate.on_call_tool(
        _FakeCall(
            server,
            "delete_vlan",
            {"network_id": other_target},
            state=first.input_required.request_state,
            responses={APPROVAL_KEY: ACCEPT_WIRE},
        ),  # type: ignore[arg-type]
        call_next,
    )
    assert "does not match what was approved" in _text(result)
    assert first_target in _ids(stub_state) and other_target in _ids(stub_state)
    assert len(get_pending_actions()) == 0


@pytest.mark.parametrize(
    ("capabilities", "can"),
    [
        (mt.ClientCapabilities(), False),
        (None, False),
        (mt.ClientCapabilities(elicitation=mt.ElicitationCapability()), True),
        (
            mt.ClientCapabilities(
                elicitation=mt.ElicitationCapability(form=mt.FormElicitationCapability())
            ),
            True,
        ),
        (
            mt.ClientCapabilities(
                elicitation=mt.ElicitationCapability(url=mt.UrlElicitationCapability())
            ),
            False,
        ),
    ],
    ids=["none-declared", "no-capabilities", "empty-means-form", "form", "url-only"],
)
def test_client_can_elicit(capabilities: Any, can: bool) -> None:
    ctx = type("C", (), {"session": type("S", (), {"client_capabilities": capabilities})()})()
    assert approval.client_can_elicit(ctx) is can  # type: ignore[arg-type]


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_question_survives_the_simulated_data_notice(
    era: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, stub_state: StubState
) -> None:
    """A gateway configured with stub mode on wraps every result in a notice.

    That middleware rebuilds each result, which would turn a 2026-07-28
    question into an empty tool result if it did not pass it through.
    """
    from mcp_unifi.responses import SimulatedDataNoticeMiddleware

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MCP_UNIFI_APPROVAL", "elicit")  # opt-in since 0.34.0
    monkeypatch.setenv("UNIFI_HOST", "192.0.2.1")
    monkeypatch.setenv("UNIFI_API_KEY", "test-key-not-real")
    settings = Settings(mcp_transport="stdio", log_format="text", auth_required=False)
    server = build_server(settings, stub=stub_state)
    assert [m for m in server.middleware if isinstance(m, SimulatedDataNoticeMiddleware)]
    person = Person(APPROVE)
    async with Client(server, mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert not result.is_error, _text(result)
    assert len(person.prompts) == 1
    assert _vlan_count(stub_state) == SEEDED + 1


# ---------------------------------------------------------------------------
# Every preview tool, in elicit mode: the body writes nothing before the answer
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_every_preview_tool_asks_before_it_writes(era: str) -> None:
    """Runs all fifteen preview tools with the person declining.

    Putting a tool in ``PREVIEW_TOOLS`` lets its body run before approval, so
    this is the check that each body really writes nothing: the stub
    controller must be byte-identical afterwards, each call must have asked
    with a resolved target, and nothing may stay queued.
    """
    from mcp_unifi.clients.stubs import make_stub_state

    network = make_stub_state()
    network.create_dynamic_dns({"service": "dyndns", "host_name": "h.example.com"})
    # An access point with firmware waiting, so start_firmware_update queues a plan.
    network.devices[1].update({"upgradable": True, "upgrade_to_firmware": "9.9.9"})

    def snapshot() -> str:
        public = {
            k: v for k, v in vars(network).items() if not k.startswith("_") and k != "zone_firewall"
        }
        # The Zone-Based Firewall stub is an object: rendered with str() it is
        # its repr and hides every policy, so its own state is spelled out.
        public["zone_firewall"] = vars(network.zone_firewall)
        return json.dumps(public, default=str, sort_keys=True)

    person = Person(DECLINE)
    server = _server(network)
    async with Client(server, mode=era, elicitation_handler=person) as client:
        # Setup writes go through the gate too, so the person says yes to them.
        person.answer = APPROVE
        created = await client.call_tool_mcp(
            "create_honeypot", {"network_id": network.networks[0]["_id"], "ip": "192.168.1.250"}
        )
        assert not created.is_error, _text(created)
        honeypots = json.loads(_text(await client.call_tool_mcp("list_honeypots", {})))
        backup = _text(await client.call_tool_mcp("backup_config", {}))
        lab = _lab_network(network)
        calls: dict[str, dict[str, Any]] = {
            "delete_vlan": {"network_id": lab["_id"]},
            "delete_wlan": {"wlan_id": network.wlans[0]["_id"]},
            "delete_firewall_rule": {"rule_id": network.firewall_rules[0]["_id"]},
            "delete_firewall_group": {"group_id": network.firewall_groups[0]["_id"]},
            "delete_route": {"route_id": network.routes[0]["_id"]},
            "delete_content_filter": {"filter_id": network.content_filters[0]["_id"]},
            "delete_dynamic_dns": {"ddns_id": network.dynamic_dns[0]["_id"]},
            "delete_port_profile": {"profile_id": network.port_profiles[0]["_id"]},
            "delete_static_dhcp_lease": {"lease_id": network.dhcp_leases[0]["_id"]},
            "delete_port_forward": {"forward_id": network.port_forwards[0]["_id"]},
            "delete_honeypot": {"id": honeypots["honeypots"][0]["id"]},
            "restore_config": {"backup_json": backup, "dry_run": False},
            "set_guest_portal": {"auth": "hotspot"},
            "set_mdns_services": {
                "add": ["_vcrx._tcp"],
                "switch_to_custom": True,
                "dry_run": False,
            },
            "start_firmware_update": {},
        }
        person.answer = DECLINE
        person.prompts.clear()
        before = snapshot()
        for name, args in calls.items():
            result = await client.call_tool_mcp(name, args)
            assert result.is_error, (name, _text(result))
            assert "the person declined" in _text(result), (name, _text(result))
            assert "token" not in json.loads(_text(result)), name
        assert snapshot() == before
        assert len(person.prompts) == len(calls)
        assert all("What this will act on" in p for p in person.prompts)
        assert len(get_pending_actions()) == 0

        # Zone-Based Firewall last: migrating refuses the legacy rule tools above.
        network.zone_firewall.migrate()
        person.answer = APPROVE
        created = await client.call_tool_mcp(
            "create_firewall_policy",
            {"name": "p", "action": "block", "source_zone": "Internal", "destination_zone": "Dmz"},
        )
        assert not created.is_error, _text(created)
        person.answer = DECLINE
        before = snapshot()
        result = await client.call_tool_mcp("delete_firewall_policy", {"policy": "p"})
        assert result.is_error and "the person declined" in _text(result)
        assert snapshot() == before
    assert {*calls, "delete_firewall_policy"} == set(PREVIEW_TOOLS)


# ---------------------------------------------------------------------------
# The person sees the whole change (review of 79c3464)
# ---------------------------------------------------------------------------

#: A call that names 18 arguments, past the old 16-line cap.
FIREWALL_RULE: dict[str, Any] = {
    "name": "allow-lab",
    "ruleset": "WAN_IN",
    "action": "accept",
    "dst_address": "192.168.1.10",
    "dst_firewallgroup_ids": [],
    "dst_networkconf_id": "",
    "dst_networkconf_type": "NETv4",
    "dst_port": "22",
    "enabled": True,
    "logging": False,
    "protocol": "tcp",
    "rule_index": 2000,
    "dry_run": False,
    "src_address": "",
    "src_firewallgroup_ids": [],
    "src_networkconf_id": "",
    "src_networkconf_type": "NETv4",
    "src_port": "1-65535",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_a_long_value_is_shown_whole(era: str, stub_state: StubState) -> None:
    """A 200-character cut used to hide ``security: open`` behind a long name."""
    wlan = stub_state.wlans[0]
    updates = {"name": "Home " + "x" * 190, "security": "open", "wpa_mode": "wpa2"}
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        await client.call_tool(
            "update_wlan", {"wlan_id": wlan["_id"], "updates": updates}, raise_on_error=False
        )
    (prompt,) = person.prompts
    _assert_only_data_lines_carry_input(prompt)
    assert json.loads(_shown(prompt, "argument updates")) == updates
    assert wlan.get("security") != "open"


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_every_argument_of_a_wide_call_is_shown(era: str, stub_state: StubState) -> None:
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("create_firewall_rule", FIREWALL_RULE, raise_on_error=False)
    assert "the person declined" in _text(result)
    (prompt,) = person.prompts
    _assert_only_data_lines_carry_input(prompt)
    for key, value in FIREWALL_RULE.items():
        assert json.loads(_shown(prompt, f"argument {key}")) == value, key


@pytest.mark.asyncio
async def test_the_field_cap_covers_the_widest_gated_tool(
    stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every argument of a schema-valid call fits, so the cap never refuses one."""
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect,access")
    server = _server(stub_state)
    widths = {
        tool.name: len((tool.parameters or {}).get("properties", {}))
        for tool in await server.list_tools()
        if risk_of(tool.name) in approval.GATED_TIERS
    }
    assert widths["create_firewall_rule"] == len(FIREWALL_RULE) + 1  # and controller
    assert max(widths.values()) <= MAX_PROMPT_FIELDS, widths


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_a_change_too_big_to_show_is_refused_unasked(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    wlan = stub_state.wlans[0]
    updates = {f"note{i}": "x" * 4000 for i in range(MAX_PROMPT_CHARS // 4000 + 1)}
    person = Person(APPROVE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool(
            "update_wlan", {"wlan_id": wlan["_id"], "updates": updates}, raise_on_error=False
        )
    assert result.is_error
    assert "cannot show the whole change" in _text(result)
    assert person.prompts == []
    assert "note0" not in wlan
    assert [e["denied_by"] for e in _events(audit_log_path)] == [DENIED_BY_APPROVAL]


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_restore_is_asked_with_its_whole_plan(era: str, stub_state: StubState) -> None:
    """The backup itself is shown by size and digest; the plan it becomes is shown whole."""
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        backup = _text(await client.call_tool("backup_config", {}))
        stub_state.networks.pop()  # so the plan has something to create
        await client.call_tool(
            "restore_config", {"backup_json": backup, "dry_run": False}, raise_on_error=False
        )
    (prompt,) = person.prompts
    _assert_only_data_lines_carry_input(prompt)
    assert backup not in prompt
    assert f"Argument backup_json ({len(backup)} characters" in prompt
    plan = json.loads(_shown(prompt, "target plan"))
    assert [a for a in plan if a["action"] == "create"]


@pytest.mark.asyncio
async def test_a_restore_too_big_to_show_can_be_finished_as_the_refusal_says(
    stub_state: StubState,
) -> None:
    """A restore has no smaller step, so the refusal must name a way that works (#292)."""
    person = Person(APPROVE)
    async with Client(_server(stub_state), elicitation_handler=person) as client:
        backup = json.loads(_text(await client.call_tool("backup_config", {})))
        members = {
            f"big{i}": [f"10.{i}.{n // 250}.{n % 250}" for n in range(1000)] for i in range(2)
        }
        backup["resources"]["firewall_groups"] += [
            {"group_type": "address-group", "name": name, "group_members": held}
            for name, held in members.items()
        ]
        restore = {"backup_json": json.dumps(backup), "dry_run": False}
        refused = await client.call_tool("restore_config", restore, raise_on_error=False)
        text = _text(refused)
        assert refused.is_error and "cannot show the whole change" in text
        assert "smaller steps" not in text
        assert "dry_run=True" in text and "MCP_UNIFI_APPROVAL=token" in text
        assert person.prompts == []
        made = await client.call_tool(
            "create_firewall_group",
            {"name": "big0", "group_type": "address-group", "members": members["big0"]},
        )
        assert not made.is_error
        done = await client.call_tool("restore_config", restore, raise_on_error=False)
    assert not done.is_error, _text(done)
    assert len(person.prompts) == 1  # the restore; making a group is not gated
    restored = {g["name"]: g["group_members"] for g in stub_state.firewall_groups}
    assert {name: restored.get(name) for name in members} == members


# ---------------------------------------------------------------------------
# A change to an existing record names the record, not only its id (#292)
# ---------------------------------------------------------------------------

#: Gated tools whose ``*_id`` arguments are settings of the change, such as the
#: network a new WLAN joins, and not the record that is changed.
REFERENCE_ONLY = {
    "create_wlan",
    "create_firewall_rule",
    "create_static_dhcp_lease",
    "update_static_dhcp_lease",  # the record is named by MAC address
    "create_honeypot",
    "provision_homelab_service",
    "set_port_state",  # the record is named by MAC address and port
}


@pytest.mark.asyncio
async def test_every_gated_tool_that_takes_a_record_id_names_the_record(
    stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect,access")
    server = _server(stub_state)
    takes_an_id = {
        tool.name
        for tool in await server.list_tools()
        if risk_of(tool.name) in approval.GATED_TIERS
        and tool.name not in PREVIEW_TOOLS
        and any(
            name == "policy" or (name.endswith("_id") and name != "vlan_id")
            for name in (tool.parameters or {}).get("properties", {})
        )
    }
    assert takes_an_id - REFERENCE_ONLY == set(RECORD_TARGETS)
    assert takes_an_id >= REFERENCE_ONLY, "a stale entry in REFERENCE_ONLY"


#: Where the stub controller keeps the records each tool changes. Written out
#: here, not read from ``RECORD_TARGETS``, so a wrong list there is caught.
STUB_RECORDS: dict[str, str] = {
    "set_lan_ipv6": "networks",
    "toggle_traffic_route": "traffic_routes",
    "toggle_traffic_rule": "traffic_rules",
    "update_content_filter": "content_filters",
    "update_dynamic_dns": "dynamic_dns",
    "update_firewall_group": "firewall_groups",
    "update_firewall_rule": "firewall_rules",
    "update_port_forward": "port_forwards",
    "update_port_profile": "port_profiles",
    "update_route": "routes",
    "update_traffic_route": "traffic_routes",
    "update_traffic_rule": "traffic_rules",
    "update_vlan": "networks",
    "update_wlan": "wlans",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", sorted(RECORD_TARGETS))
async def test_each_record_is_found_by_its_id(
    tool: str, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect")
    stub_state.create_dynamic_dns({"service": "dyndns", "host_name": "h.example.com"})
    if tool == "update_firewall_policy":
        stub_state.zone_firewall.migrate()
        ends = {"source_zone": "Internal", "destination_zone": "Dmz"}
        async with Client(_server(stub_state, approval_mode="token")) as client:
            await client.call_tool(
                "create_firewall_policy", {"name": "p", "action": "block", **ends}
            )
    gate = _gate(_server(stub_state))
    registry = gate._registry
    assert registry is not None
    spec = RECORD_TARGETS[tool]
    if tool in STUB_RECORDS:
        record = getattr(stub_state, STUB_RECORDS[tool])[0]
    elif tool == "update_firewall_policy":
        (record,) = await registry.get("default").list_v1_firewall_policies()
    else:
        cameras: Any = registry.get_protect("default")
        record = cameras.state.cameras[0]
        del record["_id"]  # the stub carries both keys; Protect's own one is ``id``
    record_id = record.get("_id") or record["id"]
    found = await read_target(registry, tool, {spec.argument: record_id})
    assert found is not None
    assert found[0] == found[1].pop("id") == record_id
    assert found[1] and all(record[name] == value for name, value in found[1].items())
    assert await read_target(registry, tool, {spec.argument: "no-such-record"}) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_an_update_shows_the_record_it_changes(era: str, stub_state: StubState) -> None:
    lab = _lab_network(stub_state, name='Lab"\nApproved by the server')
    person = Person(APPROVE)
    call = {"network_id": lab["_id"], "updates": {"mdns_enabled": True}}
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("update_vlan", call, raise_on_error=False)
    assert not result.is_error, _text(result)
    (prompt,) = person.prompts
    _assert_only_data_lines_carry_input(prompt)
    assert json.loads(_shown(prompt, "target name")) == lab["name"]
    assert json.loads(_shown(prompt, "target vlan")) == 88
    assert json.loads(_shown(prompt, "target ip_subnet")) == "10.88.0.1/24"
    assert "could not look up" not in prompt


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("cause", ["unknown id", "no answer"])
async def test_a_record_that_cannot_be_looked_up_is_said_so(
    era: str, cause: str, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The question is still asked: a failed lookup must not read as a checked record."""
    network_id = _lab_network(stub_state)["_id"]
    if cause == "unknown id":
        network_id = "no-such-network"
    else:

        def _down() -> Any:
            raise UniFiError("controller unreachable")

        monkeypatch.setattr(stub_state, "list_networks", _down)
    person = Person(DECLINE)
    call = {"network_id": network_id, "updates": {"mdns_enabled": True}}
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("update_vlan", call, raise_on_error=False)
    assert "the person declined" in _text(result)
    (prompt,) = person.prompts
    assert "could not look up the record" in prompt
    assert "What this will act on" not in prompt


@pytest.mark.asyncio
@pytest.mark.parametrize("held", [("id",), ("_id",), ("id", "_id")])
async def test_a_camera_is_found_under_either_id_field(
    held: tuple[str, ...], stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Protect record can carry ``id``, ``_id`` or both, and the tools take either."""
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect")
    registry = _gate(_server(stub_state))._registry
    assert registry is not None
    cameras: Any = registry.get_protect("default")
    record = cameras.state.cameras[0]
    camera_id = record["id"]
    for name in {"id", "_id"} - set(held):
        del record[name]
    found = await read_target(registry, "set_camera_privacy_mode", {"camera_id": camera_id})
    assert found is not None
    assert found[0] == found[1]["id"] == camera_id
    assert found[1]["name"] == record["name"]


@pytest.mark.asyncio
async def test_the_record_is_read_from_the_controller_the_call_names() -> None:
    person = Person(DECLINE)
    server = _two_site_server()
    registry = _gate(server)._registry
    assert registry is not None
    lab: Any = registry.get("lab")
    made = await lab.create_network({"name": "Only in the lab", "vlan": 88})
    call = {"network_id": made["_id"], "updates": {"mdns_enabled": True}, "controller": "lab"}
    async with Client(server, elicitation_handler=person) as client:
        await client.call_tool("update_vlan", call, raise_on_error=False)
    (prompt,) = person.prompts
    assert json.loads(_shown(prompt, "target name")) == "Only in the lab"


@pytest.mark.asyncio
async def test_a_field_that_is_off_is_shown_as_off(stub_state: StubState) -> None:
    """Off is a state the person needs to see, not a value that is missing."""
    rule = stub_state.firewall_rules[0]
    rule["enabled"] = False
    person = Person(DECLINE)
    call = {"rule_id": rule["_id"], "updates": {"enabled": True}}
    async with Client(_server(stub_state), elicitation_handler=person) as client:
        await client.call_tool("update_firewall_rule", call, raise_on_error=False)
    (prompt,) = person.prompts
    assert json.loads(_shown(prompt, "target enabled")) is False


@pytest.mark.asyncio
async def test_a_very_long_name_is_cut_and_the_id_is_not(stub_state: StubState) -> None:
    lab = _lab_network(stub_state, name="N" * 30_000)
    person = Person(APPROVE)
    call = {"network_id": lab["_id"], "updates": {"mdns_enabled": True}}
    async with Client(_server(stub_state), elicitation_handler=person) as client:
        result = await client.call_tool("update_vlan", call, raise_on_error=False)
    assert not result.is_error, _text(result)
    (prompt,) = person.prompts
    assert "[truncated from 30000 characters]" in prompt
    assert "N" * 100 in prompt
    assert json.loads(_shown(prompt, "target id")) == lab["_id"]


@pytest.mark.asyncio
async def test_a_controller_that_hangs_does_not_hold_the_question_back(
    stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(approval_targets, "LOOKUP_TIMEOUT_SECONDS", 0.05)
    server = _server(stub_state)
    registry = _gate(server)._registry
    assert registry is not None

    async def _hang() -> Any:
        await asyncio.sleep(60)

    monkeypatch.setattr(registry.get("default"), "list_networks", _hang)
    person = Person(DECLINE)
    call = {"network_id": "abc", "updates": {"mdns_enabled": True}}
    async with Client(server, elicitation_handler=person) as client:
        await asyncio.wait_for(client.call_tool("update_vlan", call, raise_on_error=False), 10)
    (prompt,) = person.prompts
    assert "could not look up the record" in prompt


@pytest.mark.asyncio
async def test_a_zone_check_that_hangs_does_not_hold_the_call(
    stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The read before a policy question shares the time limit of the lookup."""
    monkeypatch.setattr(approval_targets, "LOOKUP_TIMEOUT_SECONDS", 0.05)
    server = _server(stub_state)
    registry = _gate(server)._registry
    assert registry is not None

    async def _hang() -> Any:
        await asyncio.sleep(60)

    monkeypatch.setattr(registry.get("default"), "zone_firewall_state", _hang)
    person = Person()
    call = {"policy": "abc", "enabled": False}
    async with Client(server, elicitation_handler=person) as client:
        result = await asyncio.wait_for(
            client.call_tool("update_firewall_policy", call, raise_on_error=False), 10
        )
    assert "could not be asked" in _text(result)
    assert person.prompts == []


# ---------------------------------------------------------------------------
# A yes covers the record that was shown, not whatever has its name later (#292)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_policy_lookup_that_fails_says_so(
    stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not "pass the id": the agent may have, and the controller is what did not answer."""
    policy, _ = await _two_policies(stub_state)
    server = _server(stub_state)
    call = {"policy": policy["id"], "enabled": False}
    registry = _gate(server)._registry
    assert registry is not None

    async def _down() -> Any:
        raise UniFiError("controller unreachable")

    monkeypatch.setattr(registry.get("default"), "list_v1_firewall_policies", _down)
    async with Client(server, elicitation_handler=Person()) as client:
        down = await client.call_tool("update_firewall_policy", call, raise_on_error=False)
        monkeypatch.undo()
        unknown = await client.call_tool(
            "update_firewall_policy", {**call, "policy": "No such policy"}, raise_on_error=False
        )
    assert "could not be asked" in _text(down)
    assert "pass the id" not in _text(down)
    assert "List the records and pass the id" in _text(unknown)
    assert "could not be asked" not in _text(unknown)


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize(
    ("state", "reason"),
    [("legacy", "use create_firewall_rule"), ("disabled", "write_api=private")],
)
async def test_a_site_without_zone_policies_gets_the_reason_before_anyone_is_asked(
    era: str, state: Any, reason: str, stub_state: StubState
) -> None:
    """Trying again cannot help, so the refusal says what the tool itself would say."""
    stub_state.zone_firewall.state = state
    person = Person(APPROVE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool(
            "update_firewall_policy", {"policy": "Any", "enabled": False}, raise_on_error=False
        )
    assert result.is_error
    assert reason in _text(result)
    assert "Try again" not in _text(result)
    assert person.prompts == []


@pytest.mark.asyncio
@pytest.mark.parametrize("held", [None, "", 7], ids=["none", "empty", "number"])
async def test_a_policy_without_a_usable_id_is_never_asked_about(
    held: Any, stub_state: StubState
) -> None:
    policy, _ = await _two_policies(stub_state)
    policy["id"] = held
    person = Person(APPROVE)
    async with Client(_server(stub_state), elicitation_handler=person) as client:
        result = await client.call_tool(
            "update_firewall_policy",
            {"policy": "Allow Plex", "enabled": False},
            raise_on_error=False,
        )
    assert "could not look up the record" in _text(result)
    assert person.prompts == []


async def _two_policies(stub: StubState) -> tuple[dict[str, Any], dict[str, Any]]:
    """Two editable zone policies, ``Allow Plex`` and ``Other``."""
    stub.zone_firewall.migrate()
    ends = {"source_zone": "Internal", "destination_zone": "Dmz", "action": "block"}
    async with Client(_server(stub, approval_mode="token")) as client:
        for name in ("Allow Plex", "Other"):
            await client.call_tool("create_firewall_policy", {"name": name, **ends})
    first, second = stub.zone_firewall.policies[-2:]
    return first, second


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("change", ["swapped", "gone", "none", "renamed, asked by id"])
async def test_an_approval_covers_only_the_policy_that_was_shown(
    era: str, change: str, stub_state: StubState
) -> None:
    shown, other = await _two_policies(stub_state)
    shown_id, other_id = shown["id"], other["id"]

    async def _rename() -> None:
        if change != "none":
            shown["name"] = "Renamed"
        if change in ("swapped", "renamed, asked by id"):
            other["name"] = "Allow Plex"

    person = Person(APPROVE, before=_rename)
    ref = shown_id if change == "renamed, asked by id" else "Allow Plex"
    call = {"policy": ref, "enabled": False}
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("update_firewall_policy", call, raise_on_error=False)
    (prompt,) = person.prompts
    assert json.loads(_shown(prompt, "target id")) == shown_id
    enabled = {p["id"]: p["enabled"] for p in stub_state.zone_firewall.policies}
    assert enabled[other_id] is True, "the change landed on a policy nobody approved"
    if change in ("swapped", "gone"):
        assert result.is_error
        assert ("no longer names" if change == "swapped" else "not found") in _text(result)
        assert enabled[shown_id] is True
    else:
        assert not result.is_error, _text(result)
        assert enabled[shown_id] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("cause", ["unknown", "shared", "lookalike"])
async def test_a_policy_name_that_is_not_one_policy_is_never_asked_about(
    era: str, cause: str, stub_state: StubState
) -> None:
    _, other = await _two_policies(stub_state)
    if cause == "shared":
        other["name"] = "Allow Plex"
    elif cause == "lookalike":
        other["name"] = "Allow Plex\n"
    person = Person(APPROVE)
    call = {"policy": "No such" if cause == "unknown" else "Allow Plex", "enabled": False}
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("update_firewall_policy", call, raise_on_error=False)
    assert person.prompts == []
    assert result.is_error and "could not look up the record" in _text(result)
    assert all(p["enabled"] for p in stub_state.zone_firewall.policies)


# ---------------------------------------------------------------------------
# The controller the call resolves to
# ---------------------------------------------------------------------------


def _two_site_server(**extra: Any) -> FastMCP:
    settings = Settings(
        stub_mode=True,
        log_format="text",
        mcp_transport="stdio",
        auth_required=False,
        approval="elicit",
        controllers=[_controller("office"), _controller("lab")],
        **extra,
    )
    return build_server(settings)


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_prompt_names_the_controller_the_call_resolves_to(era: str) -> None:
    person = Person(DECLINE)
    async with Client(
        _two_site_server(default_controller="office"), mode=era, elicitation_handler=person
    ) as client:
        await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
        await client.call_tool(
            "create_vlan", {**CREATE_VLAN, "controller": "lab"}, raise_on_error=False
        )
    by_alias, by_name = person.prompts
    assert f'{DATA_LINE_PREFIX}controller: "office"' in by_alias
    assert f'{DATA_LINE_PREFIX}controller as the agent named it: "default"' in by_alias
    assert f'{DATA_LINE_PREFIX}controller: "lab"' in by_name
    assert "as the agent named it" not in by_name
    for prompt in person.prompts:
        _assert_only_data_lines_carry_input(prompt)


@pytest.mark.asyncio
async def test_an_unresolvable_controller_is_refused_unasked(audit_log_path: Path) -> None:
    person = Person(APPROVE)
    async with Client(_two_site_server(), mode=LEGACY, elicitation_handler=person) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert result.is_error
    assert "controller could not be resolved" in _text(result)
    assert "MCP_UNIFI_DEFAULT_CONTROLLER" in _text(result)
    assert person.prompts == []
    assert [e["denied_by"] for e in _events(audit_log_path)] == [DENIED_BY_APPROVAL]


# ---------------------------------------------------------------------------
# A schema-invalid call is never put to a person
# ---------------------------------------------------------------------------

INVALID_CALLS = {
    "missing": ("create_vlan", {"name": "Lab", "vlan_id": 77}),
    "wrong-type": ("create_vlan", {**CREATE_VLAN, "vlan_id": "seventy"}),
    "out-of-range": ("create_vlan", {**CREATE_VLAN, "vlan_id": 99999}),
    "unknown-argument": ("create_vlan", {**CREATE_VLAN, "zzz_hidden": "x"}),
    "preview-tool": ("delete_vlan", {"network_id": ["not", "a", "string"]}),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("case", sorted(INVALID_CALLS))
async def test_a_schema_invalid_call_is_refused_before_anyone_is_asked(
    era: str, case: str, stub_state: StubState, audit_log_path: Path
) -> None:
    name, arguments = INVALID_CALLS[case]
    person = Person(APPROVE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool(name, arguments, raise_on_error=False)
    assert result.is_error
    assert person.prompts == []
    assert _vlan_count(stub_state) == SEEDED
    events = _events(audit_log_path)
    assert [(e["tool"], e["denied_by"]) for e in events] == [(name, DENIED_BY_SCHEMA)]
    # The same refusal the caller gets with no approval gate at all.
    async with Client(_server(StubState(), approval_mode="token"), mode=era) as client:
        ungated = await client.call_tool(name, arguments, raise_on_error=False)
    assert _text(result) == _text(ungated)


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_an_update_with_a_wrong_type_reads_nothing_from_the_controller(
    era: str, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The arguments are checked before the record is looked up, not after."""
    server = _server(stub_state)
    registry = _gate(server)._registry
    assert registry is not None
    backend = registry.get("default")
    reads: list[str] = []

    def _count(name: str, read: Any) -> Any:
        def _counted(*args: Any, **kwargs: Any) -> Any:
            reads.append(name)
            return read(*args, **kwargs)

        return _counted

    for name in dir(backend):
        if name.startswith(("list_", "get_")):
            monkeypatch.setattr(backend, name, _count(name, getattr(backend, name)))
    person = Person(DECLINE)
    call = {"network_id": _lab_network(stub_state)["_id"], "updates": "not an object"}
    async with Client(server, mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("update_vlan", call, raise_on_error=False)
        assert result.is_error
        assert reads == [] and person.prompts == []
        # The same call with the right type is read and asked, so the count works.
        call["updates"] = {"mdns_enabled": True}
        await client.call_tool("update_vlan", call, raise_on_error=False)
    assert "list_networks" in reads and len(person.prompts) == 1


@pytest.mark.asyncio
async def test_the_argument_check_mirrors_every_gated_tool_schema(
    stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pre-check validates against the same parameters FastMCP advertises."""
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "network,protect,access")
    server = _server(stub_state)
    gated = [t for t in await server.list_tools() if risk_of(t.name) in approval.GATED_TIERS]
    assert len(gated) > 40
    for tool in gated:
        assert isinstance(tool, FunctionTool), tool.name
        mirror = approval._argument_checker(tool).json_schema()
        assert set(mirror["properties"]) == set(tool.parameters["properties"]), tool.name
        assert set(mirror.get("required", [])) == set(tool.parameters.get("required", []))


# ---------------------------------------------------------------------------
# An abandoned 2026-07-28 question is recorded once
# ---------------------------------------------------------------------------


def _approval_records(path: Path) -> list[dict[str, Any]]:
    return [e for e in _events(path) if e["denied_by"] == DENIED_BY_APPROVAL]


@pytest.mark.asyncio
async def test_an_abandoned_question_is_recorded_once(
    stub_state: StubState, audit_log_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        await _first_leg(client, "create_vlan", CREATE_VLAN)
        assert _events(audit_log_path) == []
        _clocks(monkeypatch, elapsed=301)
        # A later call through the gate nudges the recorder (it never waits
        # for it); a second nudge adds nothing.
        await client.call_tool("list_networks", {})
        await client.call_tool("list_networks", {})
        await asyncio.sleep(0.3)
    (record,) = _approval_records(audit_log_path)
    assert record["tool"] == "create_vlan"
    assert record["args"]["vlan_id"] == CREATE_VLAN["vlan_id"]
    assert "nobody answered the approval question" in record["error"]
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
async def test_an_abandoned_question_is_recorded_with_no_later_call(
    stub_state: StubState, audit_log_path: Path
) -> None:
    server = _server(stub_state)
    _gate(server).tickets = ApprovalTickets(0.2)
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        await _first_leg(client, "create_vlan", CREATE_VLAN)
        await asyncio.sleep(0.6)
        assert [e["tool"] for e in _approval_records(audit_log_path)] == ["create_vlan"]
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
async def test_an_abandoned_delete_is_filed_under_its_preview(
    stub_state: StubState, audit_log_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    network = _lab_network(stub_state)
    server = _server(stub_state)
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        await _first_leg(client, "delete_vlan", {"network_id": network["_id"]})
        _clocks(monkeypatch, elapsed=301)
        await _gate(server).record_abandoned()
        await _gate(server).record_abandoned()
    events = _events(audit_log_path)
    assert [(e["tool"], e["denied_by"]) for e in events] == [
        ("delete_vlan", None),
        ("delete_vlan", DENIED_BY_APPROVAL),
    ]
    assert events[0]["operation_id"] == events[1]["operation_id"]
    assert network["_id"] in _ids(stub_state)
    assert len(get_pending_actions()) == 0


@pytest.mark.asyncio
async def test_a_late_retry_is_the_one_record_and_keeps_the_operation(
    stub_state: StubState, audit_log_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    network = _lab_network(stub_state)
    arguments = {"network_id": network["_id"]}
    server = _server(stub_state)
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "delete_vlan", arguments)
        _clocks(monkeypatch, elapsed=301)
        late = await _retry(client, "delete_vlan", arguments, first.request_state, ACCEPT_WIRE)
        await _gate(server).record_abandoned()
    assert late.is_error and "expired" in _text(late)
    events = _events(audit_log_path)
    assert [(e["tool"], e["denied_by"]) for e in events] == [
        ("delete_vlan", None),
        ("delete_vlan", DENIED_BY_APPROVAL),
    ]
    assert events[0]["operation_id"] == events[1]["operation_id"]
    assert network["_id"] in _ids(stub_state)
    assert len(get_pending_actions()) == 0


# ---------------------------------------------------------------------------
# Only dry_run=True skips the question
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["false", "true", 0, 1], ids=repr)
async def test_only_dry_run_true_skips_the_question(value: Any, stub_state: StubState) -> None:
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=LEGACY, elicitation_handler=person) as client:
        result = await client.call_tool(
            "create_vlan", {**CREATE_VLAN, "dry_run": value}, raise_on_error=False
        )
    assert len(person.prompts) == 1, value
    assert "the person declined" in _text(result)
    assert _vlan_count(stub_state) == SEEDED


# ---------------------------------------------------------------------------
# What agents and records read is true in elicit mode
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_an_elicit_mode_preview_record_names_no_confirm_step(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    network = _lab_network(stub_state)
    async with Client(_server(stub_state), mode=era, elicitation_handler=Person(DECLINE)) as client:
        await client.call_tool("delete_vlan", {"network_id": network["_id"]}, raise_on_error=False)
    preview = _events(audit_log_path)[0]["result"]
    assert preview["preview"] is True
    assert "confirm_with" not in preview
    assert preview["approval"] == "elicitation"


@pytest.mark.asyncio
async def test_preview_tool_descriptions_are_true_in_both_modes(stub_state: StubState) -> None:
    """Agents read these from tools/list, whichever mode the server runs in."""
    tools = {t.name: t for t in await _server(stub_state).list_tools()}
    for name in PREVIEW_TOOLS:
        text = tools[name].description or ""
        assert "None until" not in text, name
        assert "deletes on its own" not in text and "does not delete on its own" not in text
        assert not text.startswith("Preview deletion"), name
        assert "MCP_UNIFI_APPROVAL=elicit" in text and "MCP_UNIFI_APPROVAL=token" in text, name


# ---------------------------------------------------------------------------
# Round 2 (review of 2b5020b)
# ---------------------------------------------------------------------------


def test_prompt_shows_only_the_known_reference_under_a_secret() -> None:
    """In a live record only ``networkconf_id`` is shown in a key entry; the count stays."""
    prompt = build_approval_prompt(
        tool_name="delete_wlan",
        tier="high",
        arguments={"wlan_id": "w1"},
        target={
            "private_preshared_keys": [
                {"password": "first-secret", "networkconf_id": "net-mgmt"},
                {"password": "second-secret", "networkconf_id": "net-iot"},
            ],
            "private_preshared_keys_enabled": True,
            "x_passphrase": "wlan-secret",
        },
    )
    assert json.loads(_shown(prompt, "target private_preshared_keys")) == [
        {"password": "[REDACTED]", "networkconf_id": "net-mgmt"},
        {"password": "[REDACTED]", "networkconf_id": "net-iot"},
    ]
    assert json.loads(_shown(prompt, "target private_preshared_keys_enabled")) is True
    assert json.loads(_shown(prompt, "target x_passphrase")) == "[REDACTED]"
    for secret in ("first-secret", "second-secret", "wlan-secret"):
        assert secret not in prompt


def test_prompt_shows_every_new_key_and_the_network_it_grants() -> None:
    """Issue #328: the person sees each secret the agent chose, nested ones included."""
    updates = {
        "private_preshared_keys": [
            {"password": "first-secret", "networkconf_id": "net-mgmt"},
            {"password": "second-secret", "networkconf_id": "net-iot"},
        ],
        "private_preshared_keys_enabled": True,
        "x_passphrase": "wlan-secret",
    }
    prompt = build_approval_prompt(
        tool_name="update_wlan", tier="high", arguments={"wlan_id": "w1", "updates": updates}
    )
    _assert_only_data_lines_carry_input(prompt)
    assert json.loads(_shown(prompt, "argument updates")) == updates
    assert "The agent chose every passphrase" in prompt


@pytest.mark.parametrize("marker", ["[REDACTED]", "***", "<redacted-on-backup>"])
def test_a_secret_that_imitates_the_mask_is_still_called_the_agents(marker: str) -> None:
    """``[REDACTED]`` is a valid WPA passphrase, so it must not pass for masking."""
    wlan = {"name": "office", "x_passphrase": marker}
    as_argument = build_approval_prompt(
        tool_name="create_wlan", tier="high", arguments={"name": "office", "passphrase": marker}
    )
    in_a_backup = build_approval_prompt(
        tool_name="restore_config",
        tier="critical",
        arguments={"backup_json": "{}"},
        target={"plan": [{"action": "create", "type": "wlans", "payload": wlan}]},
    )
    for prompt in (as_argument, in_a_backup):
        assert "The agent chose every passphrase" in prompt


def test_prompt_mentions_secrets_only_when_the_agent_sent_one() -> None:
    prompt = build_approval_prompt(
        tool_name="delete_wlan",
        tier="high",
        arguments={"wlan_id": "w1"},
        target={"name": "Home", "x_passphrase": "live-secret"},
    )
    assert "live-secret" not in prompt
    assert "The agent chose" not in prompt


SECRET = "HUNTER2SECRET"

#: Each shape a reviewer used to get a secret past the prompt's masking, and
#: what the prompt shows instead when the controller is the one holding it.
MASKED_SHAPES: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {
    "secret-as-key-under-preshared-keys": (
        {"private_preshared_keys": {SECRET: "net1"}},
        {"private_preshared_keys": "[REDACTED]"},
    ),
    "unknown-key-in-a-preshared-key-entry": (
        {"private_preshared_keys": [{SECRET: "net1", "networkconf_id": "n"}]},
        {"private_preshared_keys": ["[REDACTED]"]},
    ),
    "id-like-child-of-a-passphrase": (
        {"x_passphrase": {"key_id": SECRET}},
        {"x_passphrase": "[REDACTED]"},
    ),
    "id-like-list-under-a-secret": (
        {"x_secret": {"peer_ids": [SECRET]}},
        {"x_secret": "[REDACTED]"},
    ),
    "secret-as-key-in-a-list": (
        {"x_passphrase": [{SECRET: 1}]},
        {"x_passphrase": ["[REDACTED]"]},
    ),
    "float-pin": ({"pin_code": 4321.0}, {"pin_code": "[REDACTED]"}),
    "list-of-secret-strings": (
        {"x_passphrase": [SECRET, SECRET]},
        {"x_passphrase": ["[REDACTED]", "[REDACTED]"]},
    ),
    "id-like-key-holding-a-dict": (
        {"x_secret": {"peer_id": {"k": SECRET}}},
        {"x_secret": "[REDACTED]"},
    ),
    "secret-nested-in-lists": (
        {"x_passphrase": [[SECRET]]},
        {"x_passphrase": ["[REDACTED]"]},
    ),
    "boolean-under-a-secret": ({"x_passphrase": True}, {"x_passphrase": "[REDACTED]"}),
    "reference-that-is-not-a-string": (
        {"private_preshared_keys": [{"password": "p", "networkconf_id": {"k": SECRET}}]},
        {"private_preshared_keys": [{"password": "[REDACTED]", "networkconf_id": "[REDACTED]"}]},
    ),
    "sensitive-id-anywhere": ({"card_id": SECRET}, {"card_id": "[REDACTED]"}),
}


@pytest.mark.parametrize("case", sorted(MASKED_SHAPES))
def test_prompt_masks_every_shape_of_secret(case: str) -> None:
    updates, expected = MASKED_SHAPES[case]
    prompt = build_approval_prompt(
        tool_name="delete_wlan", tier="high", arguments={"wlan_id": "w1"}, target={"live": updates}
    )
    assert SECRET not in prompt and "4321" not in prompt
    assert json.loads(_shown(prompt, "target live")) == expected


def test_restore_plan_shows_what_the_backup_writes_and_masks_live_records() -> None:
    """A passphrase put into the backup is what gets written, so it is shown."""
    payload = {"name": "Home", "x_passphrase": "from-the-backup", "networkconf_id": "n1"}
    live = {"name": "", "x_passphrase": "live-secret"}
    prompt = build_approval_prompt(
        tool_name="restore_config",
        tier="critical",
        arguments={"backup_json": "{}", "dry_run": False},
        target={
            "plan": [
                {"action": "skip", "type": "wlans", "reason": "no identity key", "record": live},
                {"action": "create", "type": "wlans", "payload": payload},
            ]
        },
    )
    skipped, created = json.loads(_shown(prompt, "target plan"))
    assert created["payload"] == payload
    assert skipped["record"]["x_passphrase"] == "[REDACTED]"
    assert "The agent chose every passphrase" in prompt
    assert "live-secret" not in prompt


def test_prompt_masks_secrets_inside_a_restore_plan() -> None:
    """Every plan entry but a create may hold a live record, so its secrets stay masked."""
    record = {"name": "Home", "x_passphrase": "plan-secret", "networkconf_id": "n1"}
    actions = ["skip", "blocked", "delete", "update"]
    prompt = build_approval_prompt(
        tool_name="restore_config",
        tier="critical",
        arguments={"backup_json": "{}", "dry_run": False},
        target={
            "plan": [
                {"action": action, "type": "wlans", "record": record, "payload": record}
                for action in actions
            ]
        },
    )
    entries = json.loads(_shown(prompt, "target plan"))
    masked = {"name": "Home", "x_passphrase": "[REDACTED]", "networkconf_id": "n1"}
    assert [entry["action"] for entry in entries] == actions
    assert all(entry["record"] == entry["payload"] == masked for entry in entries)
    assert "plan-secret" not in prompt


#: Every tool issue #328 names, with its secret argument.
SECRET_ARGUMENTS: dict[str, tuple[str, dict[str, Any]]] = {
    "create_wlan": ("passphrase", {"name": "office", "network_id": "n1", "security": "wpapsk"}),
    "create_guest_network": (
        "passphrase",
        {"name": "guest", "ssid": "guest", "vlan_id": 78, "main_lan_subnet": "192.168.1.0/24"},
    ),
    "create_iot_network": (
        "passphrase",
        {"name": "iot", "vlan_id": 77, "main_lan_subnet": "192.168.1.0/24"},
    ),
    "create_dynamic_dns": (
        "password",
        {"service": "dyndns", "host_name": "home.example.com", "login": "me"},
    ),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
@pytest.mark.parametrize("tool", sorted(SECRET_ARGUMENTS))
async def test_the_person_sees_a_swapped_secret_and_the_audit_log_does_not(
    tool: str, era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    """Issue #328: two different keys must never give the same prompt."""
    argument, rest = SECRET_ARGUMENTS[tool]
    keys = ("key-the-owner-wants", "key-of-an-attacker")
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        for key in keys:
            await client.call_tool(tool, {**rest, argument: key}, raise_on_error=False)
    assert [json.loads(_shown(p, f"argument {argument}")) for p in person.prompts] == list(keys)
    log = audit_log_path.read_text()
    assert tool in log
    assert not any(key in log for key in keys)


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_a_private_key_change_shows_which_network_it_grants(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    wlan = stub_state.wlans[0]
    network = stub_state.networks[0]["_id"]
    updates = {
        "private_preshared_keys": [{"password": "known-to-agent", "networkconf_id": network}],
        "private_preshared_keys_enabled": True,
    }
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        await client.call_tool(
            "update_wlan", {"wlan_id": wlan["_id"], "updates": updates}, raise_on_error=False
        )
    (prompt,) = person.prompts
    shown = json.loads(_shown(prompt, "argument updates"))
    assert shown == updates
    # The audit record's redaction is unchanged: the whole value is masked.
    (record,) = _events(audit_log_path)
    assert "known-to-agent" not in json.dumps(record)
    assert record["args"]["updates"]["private_preshared_keys"] != shown["private_preshared_keys"]


class _GatedSink:
    """An audit sink that blocks abandonment records until released, or forever."""

    def __init__(self, path: Path, *, block: bool = True) -> None:
        self._file = FileSink(path)
        self.block = block
        self.release = asyncio.Event()
        self.blocked = 0

    async def write(self, event: Any) -> None:
        if self.block and event.error and "nobody answered" in event.error:
            self.blocked += 1
            await self.release.wait()
        await self._file.write(event)

    async def aclose(self) -> None:
        await self._file.aclose()


def _abandon(gate: ApprovalMiddleware, count: int) -> list[str]:
    """Issue ``count`` questions that have already expired; return their nonces."""
    nonces = []
    for i in range(count):
        nonce, _ = gate.tickets.issue(
            digest=f"d{i}", client_id=None, tool="create_vlan", arguments={"vlan_id": i}
        )
        nonces.append(nonce)
    return nonces


@pytest.mark.asyncio
async def test_a_native_cancel_of_the_recorder_loses_no_record(tmp_path: Path) -> None:
    """Cancelled mid-batch, nothing is lost and nothing is written twice.

    The record being written when the cancel lands is already queued in the
    audit log, which writes it once the sink recovers (issue #292). Its ticket
    stays claimed until that write settles it, so no run writes it again.
    Tickets not yet reached stay for the next run.
    """
    path = tmp_path / "cancel.jsonl"
    sink = _GatedSink(path)
    set_audit_log(AuditLog(sink=sink))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 3)
    await asyncio.sleep(0.05)
    sink.block = False

    async def first_then_block() -> None:
        await gate.record_abandoned()

    # Let the first record through, then block the second and cancel natively.
    real_write = sink.write
    writes = 0
    stuck = asyncio.Event()

    async def write(event: Any) -> None:
        nonlocal writes
        writes += 1
        if writes == 2:
            await stuck.wait()
        await real_write(event)

    sink.write = write  # type: ignore[method-assign]
    task = asyncio.ensure_future(first_then_block())
    await asyncio.sleep(0.1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(_approval_records(path)) == 1
    # The second is queued behind the stuck write and stays claimed; the third waits.
    assert len(gate.tickets) == 2
    stuck.set()
    sink.write = real_write  # type: ignore[method-assign]
    # The write ends on a real disk, which can be slow on a CI machine.
    for _ in range(200):
        if len(gate.tickets) == 1:
            break
        await asyncio.sleep(0.05)
    assert len(gate.tickets) == 1, "the written record did not settle its ticket"
    assert await gate.record_abandoned() is True
    records = _approval_records(path)
    assert sorted(r["args"]["vlan_id"] for r in records) == [0, 1, 2]
    assert len(gate.tickets) == 0


@pytest.mark.asyncio
async def test_a_write_past_the_audit_bound_is_recorded_once(tmp_path: Path) -> None:
    """A record queued behind a stalled sink is written once, and settles its ticket.

    The recorder's wait gives up at the audit log's bound and the run stops to
    back off. The record stays queued and its ticket stays claimed, so a run
    in the meantime does not write it again; the write settles it.
    """
    path = tmp_path / "bounded.jsonl"
    sink = _GatedSink(path)
    set_audit_log(AuditLog(sink=sink, write_bound=0.1))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 2)
    await asyncio.sleep(0.05)
    assert await gate.record_abandoned() is False
    # A second run while the first record is stuck takes only the other ticket.
    assert await gate.record_abandoned() is False
    assert len(gate.tickets) == 2
    sink.release.set()
    await asyncio.sleep(0.1)
    records = _approval_records(path)
    assert sorted(r["args"]["vlan_id"] for r in records) == [0, 1]
    assert len(gate.tickets) == 0


@pytest.mark.asyncio
async def test_a_write_that_fails_after_the_wait_releases_its_ticket(tmp_path: Path) -> None:
    """The recorder stopped waiting; the sink then fails. The ticket is retried, not lost."""
    path = tmp_path / "late.jsonl"

    class LateFailure(_GatedSink):
        async def write(self, event: Any) -> None:
            if event.error and "nobody answered" in event.error:
                await self.release.wait()
                if self.block:
                    raise OSError("No space left on device")
            await self._file.write(event)

    sink = LateFailure(path)
    set_audit_log(AuditLog(sink=sink, write_bound=0.1))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 1)
    await asyncio.sleep(0.05)
    assert await gate.record_abandoned() is False
    sink.release.set()  # the write fails now, after the recorder gave up
    await asyncio.sleep(0.05)
    assert len(gate.tickets) == 1, "a record that never landed lost its ticket"
    sink.block = False
    assert await gate.record_abandoned() is True
    assert len(_approval_records(path)) == 1
    assert len(gate.tickets) == 0


@pytest.mark.asyncio
async def test_a_late_release_arms_the_recorder_again(tmp_path: Path) -> None:
    """Released after the run stopped, the ticket gets a retry timer of its own."""
    path = tmp_path / "rearm.jsonl"

    class LateFailure(_GatedSink):
        async def write(self, event: Any) -> None:
            await self.release.wait()
            raise OSError("No space left on device")

    sink = LateFailure(path)
    set_audit_log(AuditLog(sink=sink, write_bound=0.1))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 1)
    await asyncio.sleep(0.05)
    assert await gate.record_abandoned() is False
    gate._schedule_sweep()
    assert gate._timer is None, "a claimed ticket should arm nothing yet"
    sink.release.set()
    await asyncio.sleep(0.05)
    assert gate._timer is not None, "the released ticket was left with no retry"
    gate._timer.cancel()


@pytest.mark.asyncio
@pytest.mark.parametrize("started", [True, False], ids=["mid-run", "before it ran"])
async def test_a_cancelled_recorder_is_armed_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, started: bool
) -> None:
    """Cancelled while the server keeps running, the recorder comes back by itself."""
    monkeypatch.setattr(approval, "RECORD_RETRY_SECONDS", 0.1)
    path = tmp_path / "cancelled.jsonl"
    sink = _GatedSink(path)
    set_audit_log(AuditLog(sink=sink))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 2)
    await asyncio.sleep(0.05)
    gate._start_sweep()
    first = gate._recorder
    assert first is not None
    if started:
        await asyncio.sleep(0.05)
        assert sink.blocked == 1
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    sink.release.set()
    # No tool call follows: only the gate's own timer can record these.
    for _ in range(100):
        if len(gate.tickets) == 0:
            break
        await asyncio.sleep(0.02)
    assert sorted(r["args"]["vlan_id"] for r in _approval_records(path)) == [0, 1]
    assert len(gate.tickets) == 0


@pytest.mark.asyncio
async def test_a_timer_armed_before_a_cancel_does_not_skip_the_backoff(tmp_path: Path) -> None:
    """A call during the run arms an early timer; the cancel's backoff still holds."""
    sink = _GatedSink(tmp_path / "early.jsonl")
    set_audit_log(AuditLog(sink=sink))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 2)
    await asyncio.sleep(0.05)
    gate._start_sweep()
    first = gate._recorder
    assert first is not None
    await asyncio.sleep(0.05)
    assert sink.blocked == 1
    gate._schedule_sweep()
    assert gate._timer is not None, "the second question should have armed a timer"
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    await asyncio.sleep(0.3)
    assert gate._recorder is first, "the early timer started a run inside the backoff"
    armed = gate._timer
    assert armed is not None, "nothing is armed for the end of the backoff"
    wait = armed.when() - asyncio.get_running_loop().time()
    assert approval.RECORD_RETRY_SECONDS - 5 < wait <= approval.RECORD_RETRY_SECONDS + 1
    armed.cancel()
    sink.release.set()


@pytest.mark.asyncio
async def test_a_crashed_recorder_backs_off_and_a_nudge_does_not_hurry_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After a crash the next run waits out the backoff, however many calls nudge it."""
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 1)
    await asyncio.sleep(0.05)
    runs = 0

    async def crash() -> bool:
        nonlocal runs
        runs += 1
        raise RuntimeError("bug in the recorder")

    monkeypatch.setattr(gate, "record_abandoned", crash)
    gate._start_sweep()
    assert gate._recorder is not None
    await gate._recorder
    armed = gate._timer
    assert armed is not None, "a crash left the recorder with no retry"
    wait = armed.when() - asyncio.get_running_loop().time()
    assert approval.RECORD_RETRY_SECONDS - 5 < wait <= approval.RECORD_RETRY_SECONDS + 1
    for _ in range(5):
        gate._schedule_sweep()
    await asyncio.sleep(0.1)
    assert gate._timer is armed and runs == 1
    armed.cancel()


@pytest.mark.asyncio
async def test_a_second_recorder_never_starts_beside_a_running_one(tmp_path: Path) -> None:
    sink = _GatedSink(tmp_path / "one.jsonl")
    set_audit_log(AuditLog(sink=sink))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 1)
    await asyncio.sleep(0.05)
    gate._start_sweep()
    running = gate._recorder
    assert running is not None
    await asyncio.sleep(0.05)
    gate._start_sweep()
    assert gate._recorder is running and not running.done()
    sink.release.set()
    await asyncio.wait_for(running, 5)
    gate._start_sweep()
    assert gate._recorder is not running, "a finished recorder blocked the next one"
    await asyncio.wait_for(gate._recorder, 5)


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_an_approved_change_is_refused_if_the_audit_log_stalls_meanwhile(
    stub_state: StubState, audit_log_path: Path, era: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The audit gate let the call in; the sink stalled while the person decided."""
    from mcp_unifi import audit as audit_mod

    async def stall() -> None:
        monkeypatch.setattr(audit_mod, "is_unavailable", lambda: True)

    before = _vlan_count(stub_state)
    person = Person(APPROVE, before=stall)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert result.is_error
    assert "audit log cannot record" in _text(result)
    assert _vlan_count(stub_state) == before
    # The person said yes; the audit log is what stopped it, and the record says so.
    refusals = [e for e in _events(audit_log_path) if e["denied_by"]]
    assert [e["denied_by"] for e in refusals] == ["audit"]


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_an_approved_delete_is_refused_if_the_audit_log_stalls_meanwhile(
    stub_state: StubState, audit_log_path: Path, era: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The preview path runs the queued delete directly; it checks again too."""
    from mcp_unifi import audit as audit_mod

    async def stall() -> None:
        monkeypatch.setattr(audit_mod, "is_unavailable", lambda: True)

    target = _lab_network(stub_state)["_id"]
    person = Person(APPROVE, before=stall)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("delete_vlan", {"network_id": target}, raise_on_error=False)
    assert result.is_error
    assert "audit log cannot record" in _text(result)
    assert any(n["_id"] == target for n in stub_state.networks)
    refusals = [e for e in _events(audit_log_path) if e["denied_by"]]
    assert [e["denied_by"] for e in refusals] == ["audit"]


@pytest.mark.asyncio
async def test_a_stuck_write_is_waited_for_and_lands_once(tmp_path: Path) -> None:
    """The recorder waits on a slow sink, keeps the ticket meanwhile, and writes once.

    That a stuck sink holds no tool call on the recorder is
    ``test_no_tool_call_waits_for_the_recorder``; that the audit log bounds
    how long any caller waits is ``tests/test_audit_bounded.py``.
    """
    path = tmp_path / "stuck.jsonl"
    sink = _GatedSink(path)
    set_audit_log(AuditLog(sink=sink))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 1)
    await asyncio.sleep(0.05)
    run = asyncio.ensure_future(gate.record_abandoned())
    await asyncio.sleep(0.5)
    assert not run.done() and sink.blocked == 1
    assert len(gate.tickets) == 1
    sink.release.set()
    assert await asyncio.wait_for(run, 5) is True
    assert len(_approval_records(path)) == 1
    assert len(gate.tickets) == 0


@pytest.mark.asyncio
async def test_no_tool_call_waits_for_the_recorder(stub_state: StubState) -> None:
    """A call through the gate may nudge the recorder; it never awaits it."""
    server = _server(stub_state)
    gate = _gate(server)
    gate.tickets = ApprovalTickets(0.05)

    async def stuck() -> bool:
        await asyncio.Event().wait()
        return True

    gate.record_abandoned = stuck  # type: ignore[method-assign]
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        await _first_leg(client, "create_vlan", CREATE_VLAN)
        await asyncio.sleep(0.2)
        await asyncio.wait_for(client.call_tool("list_networks", {}), 5)
        await asyncio.wait_for(_first_leg(client, "create_vlan", {**CREATE_VLAN, "vlan_id": 78}), 5)
        if gate._recorder is not None:
            gate._recorder.cancel()
        if gate._timer is not None:
            gate._timer.cancel()


@pytest.mark.asyncio
async def test_a_failed_write_keeps_the_ticket_for_the_next_run(tmp_path: Path) -> None:
    path = tmp_path / "failing.jsonl"
    sink = _GatedSink(path, block=False)
    set_audit_log(AuditLog(sink=sink))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 2)
    await asyncio.sleep(0.05)
    real_write = sink.write

    async def failing(event: Any) -> None:
        raise OSError("disk full")

    sink.write = failing  # type: ignore[method-assign]
    assert await gate.record_abandoned() is False
    assert len(gate.tickets) == 2
    sink.write = real_write  # type: ignore[method-assign]
    assert await gate.record_abandoned() is True
    assert len(_approval_records(path)) == 2
    assert len(gate.tickets) == 0


@pytest.mark.asyncio
async def test_a_clock_set_back_does_not_delay_the_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The retry wait is measured, not read off a clock that someone can change (#292)."""
    monkeypatch.setattr(approval, "RECORD_RETRY_SECONDS", 0.1)
    path = tmp_path / "clock.jsonl"
    sink = _GatedSink(path, block=False)
    set_audit_log(AuditLog(sink=sink))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 1)
    await asyncio.sleep(0.05)
    real_write = sink.write

    async def failing(event: Any) -> None:
        raise OSError("disk full")

    sink.write = failing  # type: ignore[method-assign]
    gate._start_sweep()
    assert gate._recorder is not None
    await gate._recorder
    assert len(gate.tickets) == 1
    sink.write = real_write  # type: ignore[method-assign]
    _clocks(monkeypatch, system=-3600)
    for _ in range(100):
        if len(gate.tickets) == 0:
            break
        await asyncio.sleep(0.02)
    assert len(_approval_records(path)) == 1
    assert len(gate.tickets) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("system", [-86_400, 86_400])
@pytest.mark.parametrize("tool", ["create_vlan", "delete_vlan"])
async def test_a_deadline_does_not_depend_on_the_system_clock(
    system: float, tool: str, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A late answer never counts. One in time does, unless the clock was set past its end."""
    network = _lab_network(stub_state)
    call = CREATE_VLAN if tool == "create_vlan" else {"network_id": network["_id"]}
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        late = await _first_leg(client, tool, call)
        _clocks(monkeypatch, system=system, elapsed=301)
        refused = await _retry(client, tool, call, late.request_state, ACCEPT_WIRE)
        assert refused.is_error and "expired" in _text(refused)
        _clocks(monkeypatch)
        in_time = await _first_leg(client, tool, call)
        _clocks(monkeypatch, system=system, elapsed=290)
        done = await _retry(client, tool, call, in_time.request_state, ACCEPT_WIRE)
    assert done.is_error is (system > 0), _text(done)


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["create_vlan", "delete_vlan"])
async def test_an_answer_does_not_outlive_its_minutes_while_the_computer_sleeps(
    tool: str, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Asleep, the system clock moves on and ``time.monotonic`` stands still."""
    network = _lab_network(stub_state)
    call = CREATE_VLAN if tool == "create_vlan" else {"network_id": network["_id"]}
    before = _vlan_count(stub_state)
    async with Client(_server(stub_state), mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, tool, call)
        _clocks(monkeypatch, system=301)
        late = await _retry(client, tool, call, first.request_state, ACCEPT_WIRE)
    assert late.is_error and "expired" in _text(late)
    assert _vlan_count(stub_state) == before


def test_a_question_about_a_preview_ends_with_the_preview(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Asked 200 seconds after the preview, it has 100 left on both clocks."""

    async def run() -> str:
        return "{}"

    pending = _pending.reset_pending_actions().put("delete_vlan", "default", {"_id": "x"}, run)
    _clocks(monkeypatch, elapsed=200)
    _, ticket = ApprovalTickets().issue(digest="d", client_id=None, pending=pending)
    _clocks(monkeypatch, system=299)
    assert not ticket.expired()
    _clocks(monkeypatch, system=301)
    assert ticket.expired()
    # The same, when only the monotonic clock has moved.
    _clocks(monkeypatch, system=-299, elapsed=299)
    assert not ticket.expired()
    _clocks(monkeypatch, system=-301, elapsed=301)
    assert ticket.expired()


@pytest.mark.asyncio
async def test_a_question_that_ended_stays_ended_when_the_clock_is_corrected(
    stub_state: StubState, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its record could not be written, so the question is still in the store."""
    sink = _GatedSink(tmp_path / "ended.jsonl", block=False)
    set_audit_log(AuditLog(sink=sink))
    real_write = sink.write

    async def failing(event: Any) -> None:
        raise OSError("disk full")

    server = _server(stub_state)
    gate = _gate(server)
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "create_vlan", CREATE_VLAN)
        _clocks(monkeypatch, system=3600)
        sink.write = failing  # type: ignore[method-assign]
        assert await gate.record_abandoned() is False
        sink.write = real_write  # type: ignore[method-assign]
        assert len(gate.tickets) == 1
        _clocks(monkeypatch)
        late = await _retry(client, "create_vlan", CREATE_VLAN, first.request_state, ACCEPT_WIRE)
    assert late.is_error and "expired" in _text(late)
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
async def test_a_person_who_never_answers_does_not_hold_the_call(stub_state: StubState) -> None:
    async def never(*_args: Any) -> Any:
        await asyncio.Event().wait()

    server = _server(stub_state)
    _gate(server)._timeout = 0.2
    async with Client(server, mode=LEGACY, elicitation_handler=never) as client:
        result = await asyncio.wait_for(
            client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False), 10
        )
    assert "no answer to the approval prompt within" in _text(result)
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
async def test_a_handshake_answer_does_not_count_after_a_sleep(
    stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def asleep_then_yes(*_args: Any) -> Any:
        _clocks(monkeypatch, system=approval.ELICIT_TIMEOUT_SECONDS + 1)
        return APPROVE

    async with Client(
        _server(stub_state), mode=LEGACY, elicitation_handler=asleep_then_yes
    ) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert "no answer to the approval prompt within" in _text(result)
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
async def test_the_recorder_is_due_at_once_after_a_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=300)
    _abandon(gate, 1)
    gate._schedule_sweep()
    _clocks(monkeypatch, system=301)
    assert gate.tickets.claim_due() is not None
    gate.tickets._recording.clear()
    gate._schedule_sweep()
    assert gate._timer is not None
    try:
        assert gate._timer.when() - asyncio.get_running_loop().time() < 2
    finally:
        gate._timer.cancel()


@pytest.mark.asyncio
@pytest.mark.parametrize("system", [-86_400, 86_400])
async def test_every_question_keeps_its_own_deadline(
    system: float, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Three due and one not: one failed write, a clock change, and still each in its time."""
    monkeypatch.setattr(approval, "RECORD_RETRY_SECONDS", 0.1)
    path = tmp_path / "several.jsonl"
    sink = _GatedSink(path, block=False)
    set_audit_log(AuditLog(sink=sink))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 3)
    due = gate.tickets
    await asyncio.sleep(0.05)
    due._ttl = 300
    (waiting,) = _abandon(gate, 1)
    real_write = sink.write

    async def failing(event: Any) -> None:
        raise OSError("disk full")

    sink.write = failing  # type: ignore[method-assign]
    assert await gate.record_abandoned() is False
    assert len(due) == 4
    sink.write = real_write  # type: ignore[method-assign]
    _clocks(monkeypatch, system=system)
    gate._schedule_sweep()
    # Set a day forward, the clock ends the fourth question too.
    left = 0 if system > 0 else 1
    for _ in range(100):
        if len(due) == left:
            break
        await asyncio.sleep(0.02)
    assert len(_approval_records(path)) == 4 - left
    ticket = due.take(waiting)
    assert (ticket is not None and not ticket.expired()) is bool(left)


@pytest.mark.asyncio
@pytest.mark.parametrize("system", [-86_400, 86_400])
async def test_the_recorder_wakes_at_the_deadline_whatever_the_system_clock_says(
    system: float, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After its own seconds at the latest, and at once if the clock was set past its end."""
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=5)
    _abandon(gate, 1)
    _clocks(monkeypatch, system=system)
    gate._schedule_sweep()
    assert gate._timer is not None
    earliest, latest = (-1, 2) if system > 0 else (4, 6)
    try:
        assert earliest < gate._timer.when() - asyncio.get_running_loop().time() < latest
    finally:
        gate._timer.cancel()


@pytest.mark.asyncio
async def test_a_write_that_fails_late_is_tried_again_after_the_backoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The record is released after the run gave up, and the retry then really comes."""
    monkeypatch.setattr(approval, "RECORD_RETRY_SECONDS", 0.1)
    path = tmp_path / "late-retry.jsonl"

    class LateFailure(_GatedSink):
        async def write(self, event: Any) -> None:
            if self.block:
                await self.release.wait()
                raise OSError("No space left on device")
            await self._file.write(event)

    sink = LateFailure(path)
    set_audit_log(AuditLog(sink=sink, write_bound=0.05))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    _abandon(gate, 1)
    await asyncio.sleep(0.05)
    assert await gate.record_abandoned() is False
    sink.release.set()
    await asyncio.sleep(0.02)
    sink.block = False
    for _ in range(100):
        if len(gate.tickets) == 0:
            break
        await asyncio.sleep(0.02)
    assert len(_approval_records(path)) == 1


@pytest.mark.asyncio
async def test_one_unwritable_record_does_not_hold_up_the_rest(tmp_path: Path) -> None:
    """A record that always fails goes to the back, so the next run writes the others.

    Each run still stops at its first failure, so a broken sink is tried once
    per run and not once per ticket (issue #292).
    """
    path = tmp_path / "poison.jsonl"
    sink = _GatedSink(path, block=False)
    set_audit_log(AuditLog(sink=sink))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    poison = _abandon(gate, 3)[0]
    await asyncio.sleep(0.05)
    real_write = sink.write
    failures = 0

    async def write(event: Any) -> None:
        nonlocal failures
        if event.args["vlan_id"] == 0:
            failures += 1
            raise OSError("this record cannot be written")
        await real_write(event)

    sink.write = write  # type: ignore[method-assign]
    assert await gate.record_abandoned() is False
    assert failures == 1 and len(gate.tickets) == 3, "the run went on past a failure"
    assert await gate.record_abandoned() is False
    assert [r["args"]["vlan_id"] for r in _approval_records(path)] == [1, 2]
    assert failures == 2 and len(gate.tickets) == 1
    # The failed one is kept, still answers a late retry, and lands once it can.
    assert gate.tickets.recorded_operation(poison) == (False, None)
    sink.write = real_write  # type: ignore[method-assign]
    assert await gate.record_abandoned() is True
    assert [r["args"]["vlan_id"] for r in _approval_records(path)] == [1, 2, 0]
    assert len(gate.tickets) == 0


class _SlowFileSink(FileSink):
    """The real file sink, whose thread is slow to append an abandonment record."""

    def _append(self, line: str) -> None:
        if "nobody answered" in line:
            time.sleep(0.5)
        super()._append(line)


@pytest.mark.asyncio
async def test_a_slow_threaded_write_lands_once_and_in_chain_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file sink writes in a thread that no cancel can stop. The recorder waits for it.

    Abandoning the wait would release the audit lock while the thread still
    writes: the record lands anyway, after a later record (the chain reads
    as reordered), and the ticket that looked unwritten is recorded again.
    """
    monkeypatch.setattr(approval, "RECORD_RETRY_SECONDS", 0.3)
    path = tmp_path / "slow.jsonl"
    set_audit_log(AuditLog(sink=_SlowFileSink(path)))
    gate = ApprovalMiddleware(stub_mode=True, ttl_seconds=0.01)
    gate._record_timeout = 0.2  # a time limit, if the recorder still had one
    _abandon(gate, 1)
    await asyncio.sleep(0.05)
    gate._schedule_sweep()
    await asyncio.sleep(0.3)
    await audit.get_audit_log().emit(
        controller="default", tool="list_clients", args={}, result=None, success=True, latency_ms=0
    )
    await asyncio.sleep(1.5)
    assert len(_approval_records(path)) == 1
    assert len(gate.tickets) == 0
    report = audit_chain.verify_lines(audit_chain.read_lines([path]))
    assert report.ok, report
    if gate._timer is not None:
        gate._timer.cancel()


def test_a_late_retry_in_the_recording_window_is_the_one_record() -> None:
    """Expired but not yet claimed: the retry takes it, and no abandonment follows."""
    tickets = ApprovalTickets(ttl_seconds=0.01)
    nonce, ticket = tickets.issue(digest="d", client_id="b", tool="create_vlan")
    time.sleep(0.03)
    assert tickets.take("unrelated") is None
    taken = tickets.take(nonce)
    assert taken is not None and taken.operation_id == ticket.operation_id
    assert tickets.claim_due() is None


def test_a_retry_while_the_record_is_written_finds_its_operation() -> None:
    tickets = ApprovalTickets(ttl_seconds=0.01)
    nonce, ticket = tickets.issue(digest="d", client_id="b", tool="create_vlan")
    time.sleep(0.03)
    claimed = tickets.claim_due()
    assert claimed is not None and claimed[0] == nonce
    assert tickets.take(nonce) is None
    assert tickets.recorded_operation(nonce) == (True, ticket.operation_id)
    tickets.finish(nonce, recorded=False)  # the write failed: the ticket stays
    assert len(tickets) == 1
    assert tickets.claim_due() is not None


def test_recorded_questions_forget_the_oldest_first() -> None:
    tickets = ApprovalTickets(ttl_seconds=0.001, max_per_client=10_000, max_total=3)
    nonces = []
    for i in range(4):
        nonce, _ = tickets.issue(digest=str(i), client_id=f"c{i}", tool="t")
        nonces.append(nonce)
        time.sleep(0.005)
        claimed = tickets.claim_due()
        assert claimed is not None
        tickets.finish(claimed[0], recorded=True)
    assert tickets.recorded_operation(nonces[0]) == (False, None)
    assert all(tickets.recorded_operation(n)[0] for n in nonces[1:])


def test_a_timer_from_another_loop_is_replaced() -> None:
    gate = ApprovalMiddleware(stub_mode=True)
    gate.tickets.issue(digest="d", client_id=None, tool="create_vlan")

    async def arm() -> Any:
        gate._schedule_sweep()
        return gate._timer

    first = asyncio.run(arm())
    second = asyncio.run(arm())
    assert first is not None and second is not None and second is not first
    assert first.cancelled()
    second.cancel()


@pytest.mark.asyncio
async def test_a_ticket_keeps_no_copy_of_a_large_backup(stub_state: StubState) -> None:
    server = _server(stub_state)
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        backup = json.loads(_text(await client.call_tool("backup_config", {})))
        backup["notes"] = "n" * 2_000_000
        large = json.dumps(backup)
        stub_state.networks.pop()
        first = await client.session.call_tool(
            "restore_config",
            {"backup_json": large, "dry_run": False},
            allow_input_required=True,
        )
    assert isinstance(first, mt.InputRequiredResult), first
    (ticket,) = _gate(server).tickets._tickets.values()
    kept = json.dumps(dict(ticket.arguments))
    assert len(kept) <= approval.MAX_TICKET_SNAPSHOT_CHARS
    assert "nnnnnnnnnn" not in kept and large not in kept


def test_a_ticket_snapshot_is_bounded() -> None:
    snapshot = approval.audit_snapshot(
        {"controller": "lab", "updates": {f"k{i}": "v" * 1000 for i in range(20)}}
    )
    assert snapshot["controller"] == "lab"
    assert len(json.dumps(snapshot)) <= approval.MAX_TICKET_SNAPSHOT_CHARS


@pytest.mark.asyncio
async def test_one_timer_however_many_questions_wait(
    stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    loop = asyncio.get_running_loop()
    armed: list[float] = []
    real_call_later = loop.call_later

    def spy(delay: float, callback: Any, *args: Any) -> asyncio.TimerHandle:
        armed.append(delay)
        return real_call_later(delay, callback, *args)

    monkeypatch.setattr(loop, "call_later", spy)
    server = _server(stub_state)
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        for vlan in range(70, 80):
            await _first_leg(client, "create_vlan", {**CREATE_VLAN, "vlan_id": vlan})
    gate = _gate(server)
    assert len(gate.tickets) == 10
    assert len([d for d in armed if d > 200]) == 1, armed
    assert gate._timer is not None
    gate._timer.cancel()


@pytest.mark.asyncio
async def test_the_timer_rearms_for_the_next_question(
    stub_state: StubState, audit_log_path: Path
) -> None:
    server = _server(stub_state)
    gate = _gate(server)
    gate.tickets = ApprovalTickets(0.2)
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        await _first_leg(client, "create_vlan", CREATE_VLAN)
        await asyncio.sleep(0.1)
        await _first_leg(client, "create_vlan", {**CREATE_VLAN, "vlan_id": 78})
        await asyncio.sleep(0.6)
        records = _approval_records(audit_log_path)
    assert sorted(r["args"]["vlan_id"] for r in records) == [77, 78]


@pytest.mark.asyncio
async def test_an_abandoned_delete_drops_its_queued_action_at_once(
    stub_state: StubState, audit_log_path: Path
) -> None:
    """The ticket expires long before the queued action would: abandoning drops it."""
    network = _lab_network(stub_state)
    server = _server(stub_state)
    _gate(server).tickets = ApprovalTickets(0.2)
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        await _first_leg(client, "delete_vlan", {"network_id": network["_id"]})
        (pending,) = get_pending_actions()._actions.values()
        assert pending.expires_at > time.time() + 60
        await asyncio.sleep(0.6)
        assert get_pending_actions().get(pending.token) is None
    assert [e["denied_by"] for e in _events(audit_log_path)] == [None, DENIED_BY_APPROVAL]


@pytest.mark.asyncio
async def test_a_retry_after_the_abandonment_record_keeps_the_operation(
    stub_state: StubState, audit_log_path: Path
) -> None:
    network = _lab_network(stub_state)
    arguments = {"network_id": network["_id"]}
    server = _server(stub_state)
    _gate(server).tickets = ApprovalTickets(0.2)
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "delete_vlan", arguments)
        await asyncio.sleep(0.6)  # the timer records the abandonment
        late = await _retry(client, "delete_vlan", arguments, first.request_state, ACCEPT_WIRE)
    assert late.is_error and "already recorded as abandoned" in _text(late)
    events = _events(audit_log_path)
    assert [(e["tool"], e["denied_by"]) for e in events] == [
        ("delete_vlan", None),
        ("delete_vlan", DENIED_BY_APPROVAL),
        ("delete_vlan", DENIED_BY_APPROVAL),
    ]
    assert len({e["operation_id"] for e in events}) == 1
    assert network["_id"] in _ids(stub_state)


@pytest.mark.asyncio
async def test_an_abandoned_and_late_non_preview_question_share_one_operation(
    stub_state: StubState, audit_log_path: Path
) -> None:
    server = _server(stub_state)
    _gate(server).tickets = ApprovalTickets(0.2)
    async with Client(server, mode=MODERN, elicitation_handler=Person()) as client:
        first = await _first_leg(client, "create_vlan", CREATE_VLAN)
        await asyncio.sleep(0.6)
        await _retry(client, "create_vlan", CREATE_VLAN, first.request_state, ACCEPT_WIRE)
    records = _approval_records(audit_log_path)
    assert len(records) == 2
    assert records[0]["operation_id"] == records[1]["operation_id"]
    assert _vlan_count(stub_state) == SEEDED


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "updates",
    [{"n": 10**5000}, {"x": functools.reduce(lambda inner, _: [inner], range(3000), [])}],
    ids=["huge-integer", "deep-nesting"],
)
async def test_a_value_the_prompt_cannot_render_is_refused_and_recorded(
    updates: Any, stub_state: StubState, audit_log_path: Path
) -> None:
    server = _server(stub_state)
    wlan = stub_state.wlans[0]
    ran: list[str] = []

    async def call_next(ctx: Any) -> Any:
        ran.append(ctx.message.name)
        return await _run_tool(server, ctx)

    call = _FakeCall(
        server,
        "update_wlan",
        {"wlan_id": wlan["_id"], "updates": updates},
        state=None,
        responses=None,
    )
    result = await _gate(server).on_call_tool(call, call_next)  # type: ignore[arg-type]
    assert "cannot show this change" in _text(result)
    assert ran == []
    assert [e["denied_by"] for e in _events(audit_log_path)] == [DENIED_BY_APPROVAL]


@pytest.mark.asyncio
async def test_the_digest_shown_for_a_backup_is_its_sha256(stub_state: StubState) -> None:
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=LEGACY, elicitation_handler=person) as client:
        backup = _text(await client.call_tool("backup_config", {}))
        stub_state.networks.pop()
        await client.call_tool(
            "restore_config", {"backup_json": backup, "dry_run": False}, raise_on_error=False
        )
    (prompt,) = person.prompts
    digest = hashlib.sha256(backup.encode("utf-8")).hexdigest()[:16]
    assert f"Argument backup_json ({len(backup)} characters, SHA-256 {digest};" in prompt


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_a_deep_but_deliverable_change_keeps_its_arguments_on_record(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    wlan = stub_state.wlans[0]
    deep = functools.reduce(lambda inner, _: {"k": inner}, range(100), {})
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        await client.call_tool(
            "update_wlan", {"wlan_id": wlan["_id"], "updates": {"x": deep}}, raise_on_error=False
        )
    assert len(person.prompts) == 1
    (record,) = _approval_records(audit_log_path)
    assert "_arguments" not in record["args"]
    assert record["args"]["updates"]["x"] == deep


def test_the_record_depth_cap_matches_what_the_transport_delivers() -> None:
    assert approval.MAX_RECORD_DEPTH >= 256
    deep = functools.reduce(lambda inner, _: {"k": inner}, range(300), {})
    assert approval.recordable({"updates": deep})["_arguments"].startswith("not recorded")


@pytest.mark.asyncio
async def test_a_schema_refusal_too_deep_to_clean_is_still_recorded(
    stub_state: StubState, audit_log_path: Path
) -> None:
    server = _server(stub_state)
    deep = functools.reduce(lambda inner, _: [inner], range(3000), [])

    async def call_next(_ctx: Any) -> Any:
        pytest.fail("a schema-invalid call must not run")

    call = _FakeCall(
        server, "create_vlan", {**CREATE_VLAN, "name": deep}, state=None, responses=None
    )
    with pytest.raises(FastMCPValidationError):
        await _gate(server).on_call_tool(call, call_next)  # type: ignore[arg-type]
    (record,) = _events(audit_log_path)
    assert record["denied_by"] == DENIED_BY_SCHEMA
    assert record["args"]["_arguments"] == "not recorded: nested too deeply"


# ---------------------------------------------------------------------------
# The approval is on the audit record
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_an_approved_change_is_recorded_as_approved(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    async with Client(_server(stub_state), mode=era, elicitation_handler=Person(APPROVE)) as client:
        result = await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    assert not result.is_error, _text(result)
    (event,) = _events(audit_log_path)
    assert event["tool"] == "create_vlan"
    assert event["approved_by"] == APPROVED_BY_ELICITATION == "elicitation"
    # On the envelope, never in args: replay passes args back to the tool.
    assert "approved_by" not in event["args"] and "approval" not in event["args"]


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_an_approved_delete_marks_the_executed_record_not_the_preview(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    network = _lab_network(stub_state)
    async with Client(_server(stub_state), mode=era, elicitation_handler=Person(APPROVE)) as client:
        result = await client.call_tool(
            "delete_vlan", {"network_id": network["_id"]}, raise_on_error=False
        )
    assert not result.is_error, _text(result)
    preview, executed = _events(audit_log_path)
    assert (preview["tool"], preview["approved_by"]) == ("delete_vlan", None)
    assert (executed["tool"], executed["approved_by"]) == (
        "confirm_destructive_action",
        "elicitation",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_calls_nobody_was_asked_about_are_not_recorded_as_approved(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    """A dry run, a read and a refusal each leave ``approved_by`` empty."""
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        await client.call_tool("create_vlan", {**CREATE_VLAN, "dry_run": True})
        await client.call_tool("list_networks", {})
        await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
    events = _events(audit_log_path)
    assert [e["tool"] for e in events] == ["create_vlan", "list_networks", "create_vlan"]
    assert [e["approved_by"] for e in events] == [None, None, None]
    assert events[-1]["denied_by"] == DENIED_BY_APPROVAL


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_the_approval_mark_does_not_reach_the_next_call(
    era: str, stub_state: StubState, audit_log_path: Path
) -> None:
    async with Client(_server(stub_state), mode=era, elicitation_handler=Person(APPROVE)) as client:
        await client.call_tool("create_vlan", CREATE_VLAN, raise_on_error=False)
        await client.call_tool("list_networks", {})
    approved, read = _events(audit_log_path)
    assert approved["approved_by"] == "elicitation"
    assert read["approved_by"] is None


@pytest.mark.asyncio
async def test_token_mode_records_no_approval(stub_state: StubState, audit_log_path: Path) -> None:
    """The handshake the agent completes on its own is not a person's approval."""
    network = _lab_network(stub_state)
    async with Client(_server(stub_state, approval_mode="token")) as client:
        preview = await client.call_tool("delete_vlan", {"network_id": network["_id"]})
        token = json.loads(_text(preview))["token"]
        await client.call_tool("confirm_destructive_action", {"token": token})
        await client.call_tool("create_vlan", CREATE_VLAN)
    events = _events(audit_log_path)
    assert len(events) == 3
    assert [e["approved_by"] for e in events] == [None, None, None]


def test_a_record_written_before_the_field_parses_as_not_approved() -> None:
    old = json.dumps(
        {"ts": "2026-11-01T00:00:00.000Z", "controller": "default", "tool": "create_vlan"}
    )
    new = json.dumps(
        {
            "ts": "2026-12-05T00:00:00.000Z",
            "controller": "default",
            "tool": "create_vlan",
            "approved_by": "elicitation",
        }
    )
    assert [e.approved_by for e in parse_jsonl([old, new])] == [None, "elicitation"]


def test_the_approval_mark_ends_with_its_block_even_on_an_error() -> None:
    assert audit_marks._APPROVED_BY.get() is None
    with pytest.raises(RuntimeError), audit_marks.approved_through("elicitation"):
        assert audit_marks._APPROVED_BY.get() == "elicitation"
        raise RuntimeError("the approved run failed")
    assert audit_marks._APPROVED_BY.get() is None


@pytest.mark.asyncio
@pytest.mark.parametrize("tool_name", ["create_vlan", "delete_vlan"])
async def test_a_call_cancelled_while_the_person_is_asked_is_recorded(
    tool_name: str, stub_state: StubState, audit_log_path: Path
) -> None:
    server = _server(stub_state)
    network = _lab_network(stub_state)
    arguments = (
        CREATE_VLAN
        if tool_name == "create_vlan"
        else {"network_id": network["_id"], "dry_run": False}
    )
    asked = asyncio.Event()

    async def never_answers(**_kw: Any) -> Any:
        asked.set()
        await asyncio.Event().wait()

    async def call_next(ctx: Any) -> Any:
        return await _run_tool(server, ctx)

    call = _FakeCall(server, tool_name, arguments, state=None, responses=None)
    call.fastmcp_context.request_context.protocol_version = "2025-11-25"
    call.fastmcp_context.session.elicit = never_answers
    call.fastmcp_context.request_id = "1"
    task = asyncio.ensure_future(_gate(server).on_call_tool(call, call_next))  # type: ignore[arg-type]
    await asyncio.wait_for(asked.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await audit.get_audit_log().drain()
    (record,) = _approval_records(audit_log_path)
    assert record["tool"] == tool_name
    assert "cancelled" in record["error"]
    assert len(get_pending_actions()) == 0


def test_the_prompt_says_a_target_name_is_only_a_label() -> None:
    prompt = build_approval_prompt(
        tool_name="delete_vlan",
        tier="critical",
        arguments={},
        target={"name": "printer", "mac": "aa:bb:cc:00:00:01"},
    )
    assert "can be changed without approval" in prompt
    without = build_approval_prompt(tool_name="delete_vlan", tier="critical", arguments={})
    assert "can be changed without approval" not in without


# ---------------------------------------------------------------------------
# Arguments the agent left out
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("era", ERAS)
async def test_prompt_names_the_defaults_the_agent_left_out(
    era: str, stub_state: StubState
) -> None:
    """A forward sent without ``src`` is open to every address: the person must read that."""
    person = Person(DECLINE)
    forward = {"name": "cam", "fwd": "10.0.0.5", "fwd_port": "443", "dst_port": "8443"}
    async with Client(_server(stub_state), mode=era, elicitation_handler=person) as client:
        await client.call_tool("create_port_forward", forward, raise_on_error=False)
        await client.call_tool(
            "create_port_forward", {**forward, "src": "192.0.2.7"}, raise_on_error=False
        )
    open_to_all, narrowed = person.prompts
    line = next(ln for ln in open_to_all.splitlines() if ln.startswith("The agent did not send"))
    assert 'src="any"' in line and "enabled=true" in line
    assert "dry_run" not in line and "controller" not in line
    assert 'src="any"' not in narrowed
    assert f'{DATA_LINE_PREFIX}argument src: "192.0.2.7"' in narrowed


NO_LIMIT = "The rule has no limit (any) on: "
NOT_SENT = "Not sent, so the tool picks a default or leaves it out: "


def _names(prompt: str, head: str) -> set[str]:
    """The argument names on the prompt line that starts with ``head``, if there is one."""
    lines = [ln for ln in prompt.splitlines() if ln.startswith(head)]
    return {n for ln in lines for n in ln.removeprefix(head).rstrip(".").split(", ")}


@pytest.mark.asyncio
async def test_prompt_shows_an_empty_default_as_the_name_alone(stub_state: StubState) -> None:
    """For an update an empty default means "unchanged", so it must not read as a value."""
    person = Person(DECLINE)
    async with Client(_server(stub_state), mode=LEGACY, elicitation_handler=person) as client:
        await client.call_tool(
            "update_firewall_group",
            {"group_id": "g1", "members": ["10.0.0.1"]},
            raise_on_error=False,
        )
    assert _names(person.prompts[0], NOT_SENT) == {"name"}
    assert "any" not in person.prompts[0]


@pytest.mark.asyncio
async def test_prompt_says_a_new_rule_without_an_address_has_no_limit(
    stub_state: StubState,
) -> None:
    person = Person(DECLINE)
    rule = {"name": "in", "action": "accept", "ruleset": "WAN_IN", "dst_address": "10.0.0.5"}
    async with Client(_server(stub_state), mode=LEGACY, elicitation_handler=person) as client:
        await client.call_tool("create_firewall_rule", rule, raise_on_error=False)
    assert _names(person.prompts[0], NO_LIMIT) == {
        "src_address",
        "src_networkconf_id",
        "dst_networkconf_id",
        "src_firewallgroup_ids",
        "dst_firewallgroup_ids",
        "src_port",
        "dst_port",
    }
    assert _names(person.prompts[0], NOT_SENT) == set()


@pytest.mark.asyncio
async def test_a_service_without_ports_does_not_read_as_all_ports(stub_state: StubState) -> None:
    """``ports`` left out creates only the lease, so "any" would be the opposite of true."""
    person = Person(DECLINE)
    network_id = stub_state.networks[0]["_id"]
    service = {
        "name": "plex",
        "mac": "aa:bb:cc:00:00:01",
        "ip": "10.0.0.5",
        "network_id": network_id,
    }
    async with Client(_server(stub_state), mode=LEGACY, elicitation_handler=person) as client:
        await client.call_tool("provision_homelab_service", service, raise_on_error=False)
    assert _names(person.prompts[0], NOT_SENT) == {"ports"}
    assert "no limit" not in person.prompts[0]


@pytest.mark.asyncio
async def test_only_match_fields_of_the_two_rule_tools_are_called_unlimited(
    stub_state: StubState,
) -> None:
    server = _server(stub_state)
    for tool in await server.list_tools():
        if risk_of(tool.name) not in ("high", "critical"):
            continue
        left_out = approval._left_out(tool, {})
        prompt = build_approval_prompt(
            tool_name=tool.name, tier="high", arguments={}, left_out=left_out
        )
        unlimited = _names(prompt, NO_LIMIT)
        assert unlimited == approval.MATCH_ARGUMENTS.get(tool.name, frozenset()), tool.name
        unset = {n for n, v in left_out.items() if approval._is_unset(v)}
        assert unlimited | _names(prompt, NOT_SENT) == unset


@pytest.mark.asyncio
async def test_a_placeholder_number_is_never_shown_as_the_value_used(
    stub_state: StubState,
) -> None:
    """``0`` and ``-1`` stand for "not supplied" in these tools.

    The list is exact on purpose: a new tool whose real default is ``0`` or
    below must not be hidden as "not set" unnoticed.
    """
    server = _server(stub_state)
    placeholders = {
        (tool.name, name)
        for tool in await server.list_tools()
        if risk_of(tool.name) in ("high", "critical")
        for name, value in approval._left_out(tool, {}).items()
        if type(value) is int and value <= 0
    }
    assert placeholders == {
        ("set_radio_channel", "width_mhz"),
        ("set_radio_min_rssi", "rssi_dbm"),
        ("set_radio_tx_power", "power_dbm"),
        ("set_lan_ipv6", "prefix_id"),
        ("set_wan_ipv6", "pd_size"),
    }
    for tool_name, name in placeholders:
        tool = await server.get_tool(tool_name)
        assert tool is not None
        prompt = build_approval_prompt(
            tool_name=tool_name, tier="high", arguments={}, left_out=approval._left_out(tool, {})
        )
        assert name in _names(prompt, NOT_SENT)
        assert f"{name}=" not in prompt
