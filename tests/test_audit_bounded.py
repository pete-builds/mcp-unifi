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
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from mcp_unifi import audit
from mcp_unifi.audit import AuditLog, AuditStalledError, AuditWriteTimeoutError, FileSink
from mcp_unifi.audit_chain import read_lines, verify_lines
from mcp_unifi.modules._audit import audited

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


async def test_a_write_tool_is_refused_while_the_audit_log_is_stalled(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    sink = HangingSink(path)
    log = AuditLog(sink=sink, write_bound=BOUND)
    audit.set_audit_log(log)
    ran: list[str] = []

    @audited("synthetic_bounded_write", mutates=True, risk="medium")
    async def write_tool(controller: str = "default") -> str:
        ran.append("write")
        return "{}"

    @audited("synthetic_bounded_read", mutates=False, risk="low")
    async def read_tool(controller: str = "default") -> str:
        ran.append("read")
        return "{}"

    try:
        sink.gate.clear()
        await read_tool()  # its record hangs; the call returns after the bound
        await _until(lambda: log.stalled)

        with pytest.raises(AuditStalledError, match="audit log"):
            await write_tool()
        assert ran == ["read"], "the write tool's body ran while the audit log was stalled"

        await read_tool()  # reads keep working
        assert ran == ["read", "read"]

        sink.gate.set()
        await _until(lambda: not log.stalled and log.status()["backlog"] == 0)
        await write_tool()
        assert ran == ["read", "read", "write"]
    finally:
        sink.gate.set()
        audit.set_audit_log(None)

    import json

    lines = [json.loads(x) for x in path.read_text().splitlines()]
    refused = [x for x in lines if x["tool"] == "synthetic_bounded_write" and not x["success"]]
    assert len(refused) == 1
    assert refused[0]["denied_by"] == "audit"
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
