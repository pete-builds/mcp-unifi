"""Tool-level audit emission tests.

These exercise the ``@audited`` decorator wired into every Network tool. The
unit tests in :mod:`tests.test_audit` cover the audit module in isolation;
this file verifies the integration:

* Read-only and destructive tools both emit an audit event per call.
* Dry-run calls emit an event whose ``result`` carries ``dry_run: true``.
* Sensitive arg keys (``passphrase``, ``api_key``, etc.) are scrubbed.
* When a tool body raises, the decorator records ``success=false`` with the
  error string and re-raises.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client, FastMCP

from mcp_unifi.audit import REDACTED, AuditEvent, AuditLog, FileSink, set_audit_log
from mcp_unifi.clients.stubs import StubState
from mcp_unifi.config import Settings
from mcp_unifi.modules import _audit
from mcp_unifi.modules._audit import audited
from mcp_unifi.server import build_server


def _text(result: Any) -> str:
    return result.content[0].text


async def _call(server: FastMCP, name: str, args: dict[str, Any] | None = None) -> Any:
    raw = await server.call_tool(name, args or {})
    return json.loads(_text(raw))


@pytest.fixture
def file_sink_audit_log(tmp_path: Path) -> tuple[Path, AuditLog]:
    """Pin the singleton at a per-test FileSink and yield (path, log)."""
    log_path = tmp_path / "tool-audit.jsonl"
    sink = FileSink(log_path)
    log = AuditLog(sink=sink)
    set_audit_log(log)
    return log_path, log


@pytest.fixture
def stub_server(stub_settings: Settings, stub_state: StubState) -> FastMCP:
    return build_server(stub_settings, stub=stub_state)


def _read_events(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# Every tool emits one event per call
# ---------------------------------------------------------------------------


async def test_read_only_tool_emits_one_audit_event(
    stub_server: FastMCP,
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    log_path, _ = file_sink_audit_log
    await _call(stub_server, "list_networks")

    events = _read_events(log_path)
    assert len(events) == 1
    ev = events[0]
    assert ev["tool"] == "list_networks"
    assert ev["controller"] == "default"
    assert ev["success"] is True
    assert isinstance(ev["latency_ms"], float | int)
    assert ev["error"] is None


async def test_destructive_tool_real_apply_emits_event(
    stub_server: FastMCP,
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    log_path, _ = file_sink_audit_log
    await _call(
        stub_server,
        "create_vlan",
        {"name": "Office", "vlan_id": 51, "subnet": "10.0.51.0/24"},
    )

    events = _read_events(log_path)
    assert len(events) == 1
    ev = events[0]
    assert ev["tool"] == "create_vlan"
    assert ev["success"] is True
    # Real apply: result should NOT be flagged as dry_run.
    result = ev["result"]
    assert isinstance(result, dict)
    assert result.get("dry_run") is not True


async def test_destructive_tool_dry_run_emits_event_marked_dry_run(
    stub_server: FastMCP,
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    log_path, _ = file_sink_audit_log
    await _call(
        stub_server,
        "create_vlan",
        {
            "name": "Office",
            "vlan_id": 51,
            "subnet": "10.0.51.0/24",
            "dry_run": True,
        },
    )

    events = _read_events(log_path)
    assert len(events) == 1
    ev = events[0]
    assert ev["tool"] == "create_vlan"
    assert ev["success"] is True
    assert ev["args"]["dry_run"] is True
    # Result envelope is the dry-run preview itself.
    assert ev["result"]["dry_run"] is True
    assert "would_create" in ev["result"]


# ---------------------------------------------------------------------------
# Secret scrubbing
# ---------------------------------------------------------------------------


async def test_create_wlan_passphrase_redacted_in_audit(
    stub_server: FastMCP,
    stub_state: StubState,
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    log_path, _ = file_sink_audit_log
    net_id = stub_state.list_networks()[0]["_id"]
    secret = "ohno-do-not-leak-this-passphrase"
    await _call(
        stub_server,
        "create_wlan",
        {"name": "WhisperNet", "passphrase": secret, "network_id": net_id},
    )

    raw = log_path.read_text()
    assert secret not in raw, "raw passphrase leaked into audit log"
    events = _read_events(log_path)
    ev = events[0]
    assert ev["args"]["passphrase"] == REDACTED


async def test_create_wlan_dry_run_passphrase_redacted_in_audit(
    stub_server: FastMCP,
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    """Even on dry-run the passphrase must be redacted in the audit envelope.

    The result block carries ``would_create.wlan.x_passphrase`` which the
    scrubber's substring match catches via the ``passphrase`` pattern.
    """
    log_path, _ = file_sink_audit_log
    secret = "another-secret-that-must-not-leak"
    await _call(
        stub_server,
        "create_wlan",
        {
            "name": "WhisperNet",
            "passphrase": secret,
            "network_id": "net-x",
            "dry_run": True,
        },
    )

    raw = log_path.read_text()
    assert secret not in raw


# ---------------------------------------------------------------------------
# Failure path
# ---------------------------------------------------------------------------


async def test_audit_records_failure_and_reraises(
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    """A tool that raises must produce a success=false audit entry and re-raise."""
    log_path, _ = file_sink_audit_log

    # ``mutates`` is required (v0.21.0 write gate); this synthetic tool is
    # never registered with FastMCP, so the value only has to be declared.
    @audited("synthetic_tool", mutates=True, risk="medium")
    async def boom(controller: str = "default", thing: str = "x") -> str:
        raise RuntimeError("explosive disassembly")

    with pytest.raises(RuntimeError, match="explosive disassembly"):
        await boom(thing="y")

    events = _read_events(log_path)
    assert len(events) == 1
    ev = events[0]
    assert ev["tool"] == "synthetic_tool"
    assert ev["success"] is False
    assert ev["error"] == "explosive disassembly"
    assert ev["result"] is None
    assert ev["args"]["thing"] == "y"


async def test_a_returned_error_envelope_is_recorded_as_a_failure(
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    """A tool that returns the error envelope failed, and its record says so.

    Until 0.36.0 it was recorded ``success: true`` because the body returned,
    so a write the controller rejected read as a successful write.
    """
    log_path, _ = file_sink_audit_log

    @audited("synthetic_rejected_tool", mutates=True, risk="medium")
    async def rejected(controller: str = "default") -> str:
        return json.dumps({"error": "HTTP 400: api.err.InvalidPayload", "stub_mode": False})

    await rejected()

    ev = _read_events(log_path)[0]
    assert ev["success"] is False
    assert ev["error"] == "HTTP 400: api.err.InvalidPayload"
    assert ev["result"]["error"] == "HTTP 400: api.err.InvalidPayload"
    assert ev["denied_by"] is None


async def test_a_result_with_its_own_error_field_is_still_a_success(
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    """Only the envelope (``error`` plus ``stub_mode``) marks a failure."""
    log_path, _ = file_sink_audit_log

    @audited("synthetic_error_field_tool", mutates=False, risk="low")
    async def reads(controller: str = "default") -> str:
        return json.dumps({"events": [], "error": "last poll timed out"})

    await reads()

    ev = _read_events(log_path)[0]
    assert ev["success"] is True
    assert ev["error"] is None


# ---------------------------------------------------------------------------
# Many tools => many events, in order
# ---------------------------------------------------------------------------


async def test_sequence_of_tool_calls_produces_one_event_per_call(
    stub_server: FastMCP,
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    log_path, _ = file_sink_audit_log
    await _call(stub_server, "list_networks")
    await _call(stub_server, "list_wlans")
    await _call(
        stub_server,
        "create_vlan",
        {"name": "Office", "vlan_id": 52, "subnet": "10.0.52.0/24"},
    )
    await _call(
        stub_server,
        "delete_vlan",
        {"network_id": "ghost", "dry_run": True},
    )

    events = _read_events(log_path)
    tools = [e["tool"] for e in events]
    assert tools == ["list_networks", "list_wlans", "create_vlan", "delete_vlan"]
    # The dry-run call must be flagged distinctly.
    assert events[3]["args"]["dry_run"] is True
    assert events[3]["result"]["dry_run"] is True


# ---------------------------------------------------------------------------
# Confirm events name their controller and link to their preview
# (review 2026-09-08, finding 5)
# ---------------------------------------------------------------------------


async def test_annotate_audit_overrides_controller_and_adds_args(
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    from mcp_unifi.modules._audit import annotate_audit

    log_path, _ = file_sink_audit_log

    @audited("synthetic_annotated_tool", mutates=True, risk="medium")
    async def synthetic_annotated_tool(token: str) -> str:
        annotate_audit(controller="office", preview_id="3f1a2b4c", action="delete_vlan")
        return json.dumps({"deleted": True})

    await synthetic_annotated_tool(token="3f1a2b4c-secret-rest")

    ev = _read_events(log_path)[0]
    assert ev["controller"] == "office"
    assert ev["args"]["preview_id"] == "3f1a2b4c"
    assert ev["args"]["action"] == "delete_vlan"
    assert ev["args"]["token"] == REDACTED


async def test_annotate_audit_survives_a_raising_tool(
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    from mcp_unifi.modules._audit import annotate_audit

    log_path, _ = file_sink_audit_log

    @audited("synthetic_annotated_raiser", mutates=True, risk="medium")
    async def synthetic_annotated_raiser() -> str:
        annotate_audit(controller="office")
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        await synthetic_annotated_raiser()

    ev = _read_events(log_path)[0]
    assert ev["success"] is False
    assert ev["controller"] == "office"


async def test_confirm_event_links_to_preview_without_the_token(
    stub_server: FastMCP,
    file_sink_audit_log: tuple[Path, AuditLog],
) -> None:
    log_path, _ = file_sink_audit_log
    created = await _call(
        stub_server, "create_vlan", {"name": "Doomed", "vlan_id": 72, "subnet": "10.0.72.0/24"}
    )
    preview = await _call(stub_server, "delete_vlan", {"network_id": created["_id"]})
    assert preview["preview_id"] == preview["token"][:8]
    await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})

    events = {ev["tool"]: ev for ev in _read_events(log_path)}
    preview_ev = events["delete_vlan"]
    confirm_ev = events["confirm_destructive_action"]
    # The token stays a secret in both halves...
    assert preview_ev["result"]["token"] == REDACTED
    assert confirm_ev["args"]["token"] == REDACTED
    # ...and preview_id is the link between them.
    assert preview_ev["result"]["preview_id"] == preview["preview_id"]
    assert confirm_ev["args"]["preview_id"] == preview["preview_id"]
    assert confirm_ev["args"]["action"] == "delete_vlan"
    assert confirm_ev["controller"] == preview_ev["controller"]
    assert confirm_ev["result"]["deleted"] is True


# ---------------------------------------------------------------------------
# A cancelled call is still recorded (review 2026-11, finding A1)
# ---------------------------------------------------------------------------


class _SlowSink:
    """Sink whose write yields to the loop, the way a real file or syslog write does.

    The pause is what makes the test honest: an emit that is not shielded from
    the cancellation is interrupted right here and never lands.
    """

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    async def write(self, event: AuditEvent) -> None:
        await asyncio.sleep(0.05)
        self.events.append(event)

    async def aclose(self) -> None:
        return None


async def _wait_for(predicate: Any, timeout: float = 3.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate() and loop.time() < deadline:
        await asyncio.sleep(0.02)


async def test_cancelled_call_through_client_is_recorded_once() -> None:
    """The cancel_e2e shape: a real FastMCP Client cancels a write mid-flight.

    The tool has sent its request (``sent`` is recorded) when the client
    cancels. Before the fix the decorator only caught ``Exception``, so the
    ``CancelledError`` skipped the emit and the write left no audit line.
    """
    sink = _SlowSink()
    set_audit_log(AuditLog(sink=sink))
    side_effects: list[str] = []
    mcp = FastMCP("cancel-test")

    @mcp.tool()
    @audited("synthetic_cancelled_delete", mutates=True, risk="medium")
    async def synthetic_cancelled_delete(rule_id: str) -> str:
        side_effects.append("sent")
        await asyncio.sleep(2)
        side_effects.append("answered")
        return json.dumps({"deleted": True})

    async with Client(mcp) as client:
        call = asyncio.create_task(client.call_tool("synthetic_cancelled_delete", {"rule_id": "x"}))
        await _wait_for(lambda: bool(side_effects))
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        await _wait_for(lambda: bool(sink.events))
        # Give a second, wrongly duplicated record time to land too.
        await asyncio.sleep(0.2)

    assert side_effects == ["sent"], "the server-side call should have been cancelled"
    assert len(sink.events) == 1
    event = sink.events[0]
    assert event.tool == "synthetic_cancelled_delete"
    assert event.success is False
    assert event.error == _audit.CANCELLED_ERROR
    assert "unknown" in event.error
    assert event.result is None
    assert event.args["rule_id"] == "x"


async def test_cancelled_call_is_recorded_and_cancellation_propagates() -> None:
    """Direct task cancellation: one record, then the CancelledError comes back out."""
    sink = _SlowSink()
    set_audit_log(AuditLog(sink=sink))
    started = asyncio.Event()

    @audited("synthetic_cancelled_write", mutates=True, risk="medium")
    async def synthetic_cancelled_write(controller: str = "default") -> str:
        started.set()
        await asyncio.sleep(2)
        return "{}"

    task = asyncio.create_task(synthetic_cancelled_write(controller="office"))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert task.cancelled()
    assert len(sink.events) == 1
    assert sink.events[0].success is False
    assert sink.events[0].error == _audit.CANCELLED_ERROR
    assert sink.events[0].controller == "office"


async def test_an_approved_call_that_raises_is_still_recorded_as_approved() -> None:
    """The person said yes and the change failed: the record must say both."""
    sink = _SlowSink()
    set_audit_log(AuditLog(sink=sink))

    @audited("synthetic_approved_failure", mutates=True, risk="medium")
    async def synthetic_approved_failure(controller: str = "default") -> str:
        raise RuntimeError("the controller hung up")

    with pytest.raises(RuntimeError), _audit.approved_through("elicitation"):
        await synthetic_approved_failure()

    (event,) = sink.events
    assert event.success is False
    assert event.approved_by == "elicitation"


async def test_an_approved_call_that_is_cancelled_is_still_recorded_as_approved() -> None:
    """A cancelled approved write may have landed, so the approval stays on its record."""
    sink = _SlowSink()
    set_audit_log(AuditLog(sink=sink))
    started = asyncio.Event()

    @audited("synthetic_approved_cancel", mutates=True, risk="medium")
    async def synthetic_approved_cancel(controller: str = "default") -> str:
        started.set()
        await asyncio.sleep(2)
        return "{}"

    async def approved_run() -> str:
        with _audit.approved_through("elicitation"):
            return await synthetic_approved_cancel()

    task = asyncio.create_task(approved_run())
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    (event,) = sink.events
    assert event.error == _audit.CANCELLED_ERROR
    assert event.approved_by == "elicitation"
