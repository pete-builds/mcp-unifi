"""Audit writes are bounded (issue #292).

A sink write that never returns (an audit file on a hung NFS mount, a stdout
pipe nobody reads) used to hold ``AuditLog.emit``'s lock forever, so every
later audited call waited behind it. Worse, the change a write tool made had
already landed on the controller before its record was written, so the caller
saw a hang after the fact and could retry a change that had happened.

What these tests pin:

* a call waits at most ``write_bound`` seconds for its own record;
* records keep their order: the stuck write is never cancelled, and records
  that arrive behind it are written after it, in the order they were emitted,
  so the hash chain verifies once the sink recovers;
* while a write is stuck past the bound, a tool that changes state is refused
  before its body runs, and read tools keep working;
* the backlog is bounded, and a record that overflows it leaves a gap the
  verifier reports instead of vanishing.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client

from mcp_unifi import audit
from mcp_unifi.audit import AuditLog, AuditWriteTimeoutError, FileSink
from mcp_unifi.audit_chain import read_lines, verify_lines
from mcp_unifi.clients.stubs import StubState
from mcp_unifi.config import Settings
from mcp_unifi.scoping import DENIED_BY_AUDIT
from mcp_unifi.server import build_server

BOUND = 0.2


class HangingSink(FileSink):
    """A file sink whose writes block in their thread until released.

    Blocks inside ``to_thread`` like a real hung mount does, so the blocked
    write cannot be cancelled from the event loop either.
    """

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.gate = threading.Event()
        self.gate.set()

    def _append(self, line: str) -> None:
        self.gate.wait(timeout=30)
        super()._append(line)


async def _emit(log: AuditLog, i: int, **extra: Any) -> audit.AuditEvent:
    return await log.emit(
        controller="default",
        tool="list_devices",
        args={"i": i},
        result={"i": i},
        success=True,
        latency_ms=0.0,
        **extra,
    )


async def _until(predicate: Any, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "condition never became true"
        await asyncio.sleep(0.01)


def _records(path: Path) -> list[int]:
    import json

    return [json.loads(line)["args"]["i"] for line in path.read_text().splitlines()]


async def test_a_hung_write_does_not_block_later_calls(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    sink = HangingSink(path)
    log = AuditLog(sink=sink, write_bound=BOUND)
    await _emit(log, 0)
    sink.gate.clear()

    started = time.monotonic()
    await asyncio.gather(*(_emit(log, i) for i in range(1, 6)))
    elapsed = time.monotonic() - started

    # Each call waits for its own record at most the bound, concurrently.
    assert elapsed < BOUND * 4, f"emits took {elapsed:.2f}s with a hung sink"
    await _until(lambda: log.stalled)
    assert log.status()["backlog"] == 5

    sink.gate.set()
    await _until(lambda: log.status()["backlog"] == 0)
    assert not log.stalled
    # Nothing lost, nothing reordered, and the chain verifies.
    assert _records(path) == [0, 1, 2, 3, 4, 5]
    report = verify_lines(read_lines([path]))
    assert report.ok, report.broken


async def test_emit_waits_for_its_own_record_when_the_sink_is_healthy(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    log = AuditLog(sink=FileSink(path), write_bound=BOUND)
    event = await _emit(log, 0)
    # Returned only once the line is on disk and sealed.
    assert event.hash is not None
    assert _records(path) == [0]


async def test_raise_errors_reports_a_write_that_did_not_finish(tmp_path: Path) -> None:
    sink = HangingSink(tmp_path / "a.jsonl")
    log = AuditLog(sink=sink, write_bound=BOUND)
    sink.gate.clear()
    with pytest.raises(AuditWriteTimeoutError):
        await _emit(log, 0, raise_errors=True)
    sink.gate.set()
    await _until(lambda: log.status()["backlog"] == 0)


async def test_raise_errors_still_reports_a_failing_sink(tmp_path: Path) -> None:
    class Broken(FileSink):
        async def write(self, event: Any) -> None:
            raise OSError("No space left on device")

    log = AuditLog(sink=Broken(tmp_path / "a.jsonl"), write_bound=BOUND)
    with pytest.raises(OSError, match="No space"):
        await _emit(log, 0, raise_errors=True)
    # Without raise_errors the failure is logged and swallowed, as before.
    await _emit(log, 1)


async def test_a_write_tool_is_refused_while_the_audit_log_is_stalled(
    tmp_path: Path, stub_state: StubState
) -> None:
    """Over a real MCP session: refused with the normal envelope, recorded once."""
    path = tmp_path / "a.jsonl"
    sink = HangingSink(path)
    log = AuditLog(sink=sink, write_bound=BOUND)
    audit.set_audit_log(log)
    settings = Settings(stub_mode=True, log_format="text", auth_required=False)
    server = build_server(settings, stub=stub_state)
    vlan = {"name": "Stalled", "vlan_id": 77, "subnet": "10.0.77.0/24"}
    try:
        async with Client(server) as client:
            sink.gate.clear()
            await client.call_tool("list_networks", {})  # its record hangs
            await _until(lambda: log.stalled)

            started = time.monotonic()
            refused = await client.call_tool("create_vlan", vlan, raise_on_error=False)
            assert time.monotonic() - started < BOUND, "a refusal waited out the bound"
            assert refused.is_error is True
            assert "audit log cannot record it" in refused.structured_content["error"]
            assert "stub_mode" in refused.structured_content
            assert not any(n.get("name") == "Stalled" for n in stub_state.networks)

            # Reads keep working, and do not wait out the bound either.
            started = time.monotonic()
            read = await client.call_tool("list_networks", {})
            assert read.is_error is False
            assert time.monotonic() - started < BOUND

            sink.gate.set()
            await _until(lambda: not log.stalled and log.status()["backlog"] == 0)
            created = await client.call_tool("create_vlan", vlan)
            assert created.is_error is False
    finally:
        sink.gate.set()
        audit.set_audit_log(None)

    import json

    lines = [json.loads(x) for x in path.read_text().splitlines()]
    refusals = [x for x in lines if x["denied_by"] == DENIED_BY_AUDIT]
    assert [x["tool"] for x in refusals] == ["create_vlan"]
    assert verify_lines(read_lines([path])).ok


async def test_a_full_backlog_drops_records_and_the_gap_is_visible(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    sink = HangingSink(path)
    log = AuditLog(sink=sink, write_bound=BOUND, max_backlog=3)
    await _emit(log, 0)
    sink.gate.clear()

    await asyncio.gather(*(_emit(log, i) for i in range(1, 6)))
    assert log.status()["dropped"] == 2

    sink.gate.set()
    await _until(lambda: log.status()["backlog"] == 0)
    assert _records(path) == [0, 1, 2, 3]
    report = verify_lines(read_lines([path]))
    # The verifier only sees what reached the file; the dropped tail is counted
    # on /health and in the ERROR log. A later record makes the gap a break.
    await _emit(log, 6)
    report = verify_lines(read_lines([path]))
    assert report.broken is not None
    assert report.broken.reason.startswith("a record is missing")


class SlowSink(FileSink):
    """A file sink whose writes take ``delay`` seconds in their thread."""

    def __init__(self, path: Path, delay: float) -> None:
        super().__init__(path)
        self.delay = delay

    def _append(self, line: str) -> None:
        time.sleep(self.delay)
        super()._append(line)


def test_a_write_cut_off_by_the_loop_ending_is_not_written_twice(tmp_path: Path) -> None:
    """Two event loops in turn (tests, the replay CLI): no record lands twice."""
    path = tmp_path / "a.jsonl"
    log = AuditLog(sink=SlowSink(path, 0.3), write_bound=0.05)
    asyncio.run(_emit(log, 1))  # the loop ends while the write is in its thread
    time.sleep(0.4)  # the thread finishes and the line lands
    log._sink = FileSink(path)  # type: ignore[assignment]
    asyncio.run(_emit(log, 2))
    assert _records(path) == [1, 2]


async def test_shutdown_writes_the_queued_records(tmp_path: Path) -> None:
    """Records still queued when the server stops are written, one slow write at a time."""
    path = tmp_path / "a.jsonl"
    # Far enough apart that a slow disk on a CI machine does not make one write
    # pass the bound.
    log = AuditLog(sink=SlowSink(path, 0.4), write_bound=1.2)
    audit.set_audit_log(log)
    try:
        # Queued, nobody waiting: the backlog (1.6s) is longer than the bound,
        # but no single write is, so the log is slow, not stalled.
        callers = [asyncio.ensure_future(_emit(log, i)) for i in range(4)]
        await asyncio.sleep(0)
        assert log.status()["backlog"] == 4
        await audit.drain_on_shutdown()
    finally:
        audit.set_audit_log(None)
    assert _records(path) == [0, 1, 2, 3]
    assert log.status()["backlog"] == 0
    await asyncio.gather(*callers)


async def test_shutdown_does_not_wait_on_a_hung_write(tmp_path: Path) -> None:
    sink = HangingSink(tmp_path / "a.jsonl")
    log = AuditLog(sink=sink, write_bound=BOUND)
    sink.gate.clear()
    try:
        await _emit(log, 0)
        started = time.monotonic()
        await log.aclose()
        assert time.monotonic() - started < BOUND * 3
    finally:
        sink.gate.set()


async def test_the_server_shutdown_drains_the_audit_log(
    stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    drained: list[bool] = []

    async def drain() -> None:
        drained.append(True)

    monkeypatch.setattr(audit, "drain_on_shutdown", drain)
    settings = Settings(stub_mode=True, log_format="text", auth_required=False)
    async with Client(build_server(settings, stub=stub_state)) as client:
        await client.call_tool("list_networks", {})
        assert drained == []
    assert drained == [True]


async def test_on_written_reports_a_failure_that_comes_after_the_wait(tmp_path: Path) -> None:
    """The caller stopped waiting; the late sink failure still reaches it."""

    class LateFailure(HangingSink):
        def _append(self, line: str) -> None:
            self.gate.wait(timeout=30)
            raise OSError("No space left on device")

    sink = LateFailure(tmp_path / "a.jsonl")
    log = AuditLog(sink=sink, write_bound=BOUND)
    outcomes: list[BaseException | None] = []
    sink.gate.clear()
    with pytest.raises(AuditWriteTimeoutError):
        await _emit(log, 0, raise_errors=True, on_written=outcomes.append)
    assert outcomes == []
    sink.gate.set()
    await _until(lambda: outcomes)
    assert isinstance(outcomes[0], OSError)


def test_runtime_status_never_builds_the_log() -> None:
    audit.set_audit_log(None)
    assert audit.runtime_status() == {
        "stalled": False,
        "backlog": 0,
        "backlog_bytes": 0,
        "dropped": 0,
    }
    assert audit._AUDIT_LOG is None
    assert audit.is_unavailable() is False


async def test_a_full_backlog_refuses_writes_before_any_write_stalls(
    tmp_path: Path, stub_state: StubState
) -> None:
    """A sink that keeps up per write but not with the call rate drops records."""
    log = AuditLog(sink=SlowSink(tmp_path / "a.jsonl", 0.05), write_bound=1.0, max_backlog=2)
    audit.set_audit_log(log)
    settings = Settings(stub_mode=True, log_format="text", auth_required=False)
    try:
        queued = [asyncio.ensure_future(_emit(log, i)) for i in range(2)]
        await asyncio.sleep(0)
        assert log.unavailable and not log.stalled
        result = await build_server(settings, stub=stub_state).call_tool(
            "create_vlan", {"name": "Full", "vlan_id": 78, "subnet": "10.0.78.0/24"}
        )
        assert "cannot record it" in json.loads(result.content[0].text)["error"]
        assert not any(n.get("name") == "Full" for n in stub_state.networks)
        await asyncio.gather(*queued)
    finally:
        audit.set_audit_log(None)


async def test_a_cut_off_write_leaves_on_written_unsettled(tmp_path: Path) -> None:
    """Its line may still land from the thread, so nobody is told it failed."""
    outcomes: list[BaseException | None] = []
    log = AuditLog(sink=SlowSink(tmp_path / "a.jsonl", 0.2), write_bound=0.05)

    async def one() -> None:
        await _emit(log, 1, on_written=outcomes.append)

    asyncio.get_running_loop()  # inside pytest's loop: run the cut-off in a fresh one
    import threading

    thread = threading.Thread(target=lambda: asyncio.run(one()))
    thread.start()
    thread.join()
    time.sleep(0.3)
    assert outcomes == []


async def test_the_audit_gate_refuses_a_tool_it_cannot_resolve(tmp_path: Path) -> None:
    """While the log cannot record, only a tool known to be a read goes through."""
    from mcp_unifi.scoping import AuditStallMiddleware

    class _Ctx:
        def __init__(self) -> None:
            self.message = type("M", (), {"name": "create_vlan", "arguments": {}})()
            self.fastmcp_context = None

    called = False

    async def call_next(_ctx: Any) -> Any:
        nonlocal called
        called = True
        return "SHOULD NOT HAPPEN"

    sink = HangingSink(tmp_path / "a.jsonl")
    log = AuditLog(sink=sink, write_bound=BOUND)
    audit.set_audit_log(log)
    sink.gate.clear()
    try:
        await _emit(log, 0)
        await _until(lambda: log.stalled)
        result = await AuditStallMiddleware(stub_mode=True).on_call_tool(_Ctx(), call_next)  # type: ignore[arg-type]
        assert called is False
        assert "cannot record it" in json.loads(result.content[0].text)["error"]
    finally:
        sink.gate.set()
        audit.set_audit_log(None)


async def test_changes_are_refused_a_tenth_short_of_a_full_backlog(tmp_path: Path) -> None:
    """Calls already running when the gate said yes still have room for their records."""
    sink = HangingSink(tmp_path / "a.jsonl")
    log = AuditLog(sink=sink, write_bound=10.0, max_backlog=10)
    sink.gate.clear()
    try:
        queued = [asyncio.ensure_future(_emit(log, i)) for i in range(9)]
        await asyncio.sleep(0)
        assert not log.stalled
        assert log.unavailable, "9 of 10 waiting should already refuse changes"
    finally:
        sink.gate.set()
    await asyncio.gather(*queued)


async def test_shutdown_drain_leaves_the_sink_open(tmp_path: Path) -> None:
    """The process-wide log outlives one server lifespan; its sink must keep working."""
    closed: list[bool] = []

    class Tracked(FileSink):
        async def aclose(self) -> None:
            closed.append(True)

    log = AuditLog(sink=Tracked(tmp_path / "a.jsonl"), write_bound=BOUND)
    audit.set_audit_log(log)
    try:
        await _emit(log, 0)
        await audit.drain_on_shutdown()
        assert closed == []
        await _emit(log, 1)
    finally:
        audit.set_audit_log(None)
    assert _records(tmp_path / "a.jsonl") == [0, 1]


async def _emit_big(log: AuditLog, i: int, blob: str) -> audit.AuditEvent:
    return await log.emit(
        controller="default",
        tool="get_snapshot",
        args={"i": i},
        result={"i": i, "jpeg": blob},
        success=True,
        latency_ms=0.0,
    )


async def test_the_backlog_is_bounded_by_bytes_as_well_as_records(tmp_path: Path) -> None:
    """A few megabyte-sized records (camera snapshots) must not grow memory without limit."""
    path = tmp_path / "a.jsonl"
    sink = HangingSink(path)
    log = AuditLog(sink=sink, write_bound=10.0, max_backlog=1000, max_backlog_bytes=10_000)
    big = "x" * 4_500
    sink.gate.clear()
    try:
        queued = [asyncio.ensure_future(_emit_big(log, i, big)) for i in range(4)]
        await asyncio.sleep(0)
        assert log.status()["dropped"] == 2, log.status()
        assert log.status()["backlog_bytes"] <= 10_000
        assert log.unavailable
    finally:
        sink.gate.set()
    await asyncio.gather(*queued)
    await _until(lambda: log.status()["backlog"] == 0)
    assert log.status()["backlog_bytes"] == 0


async def test_one_record_bigger_than_the_budget_is_still_written(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    log = AuditLog(sink=FileSink(path), write_bound=BOUND, max_backlog_bytes=100)
    await _emit_big(log, 0, "x" * 1_000)
    assert _records(path) == [0]
    assert log.status()["dropped"] == 0
