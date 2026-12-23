"""Every audit record is written, and stays small, whatever the arguments are."""

from __future__ import annotations

import asyncio
import functools
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from mcp_unifi import audit, scoping
from mcp_unifi.audit import AuditEvent, AuditLog, FileSink
from mcp_unifi.cli.replay import replay_events
from mcp_unifi.modules._audit import audited

DEEP: Any = functools.reduce(lambda inner, _: [inner], range(3000), [])


@pytest.fixture
def log_path(tmp_path: Path) -> Path:
    path = tmp_path / "audit.jsonl"
    audit.set_audit_log(AuditLog(sink=FileSink(path)))
    return path


def _records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


@pytest.mark.parametrize("value", [DEEP, 10**5000], ids=["deep", "huge-integer"])
async def test_a_call_that_ran_is_recorded_whatever_its_arguments(
    value: Any, log_path: Path
) -> None:
    @audited("update_thing", mutates=True, risk="high")
    async def update_thing(updates: dict[str, Any], controller: str = "default") -> str:
        return "{}"

    await update_thing(updates={"x": value})
    (record,) = _records(log_path)
    assert record["tool"] == "update_thing"
    assert record["success"] is True
    assert record["args"]["_arguments"].startswith("not recorded")


async def test_a_result_too_deep_to_write_is_noted(log_path: Path) -> None:
    await audit.get_audit_log().emit(
        controller="default", tool="t", args={}, result=DEEP, success=True, latency_ms=0.0
    )
    (record,) = _records(log_path)
    assert record["result"]["_result"].startswith("not recorded")


@pytest.mark.parametrize("controller", ["default", DEEP], ids=["plain", "deep-controller"])
async def test_a_refusal_of_deeply_nested_arguments_is_recorded(
    controller: Any, log_path: Path
) -> None:
    context = SimpleNamespace(
        message=SimpleNamespace(arguments={"controller": controller, "x": DEEP})
    )
    await scoping._record_refusal(
        context,  # type: ignore[arg-type]
        tool_name="delete_vlan",
        denied_by=scoping.DENIED_BY_READONLY,
        error="refused",
    )
    (record,) = _records(log_path)
    assert record["denied_by"] == scoping.DENIED_BY_READONLY


async def test_a_record_is_bounded_however_large_the_call(log_path: Path) -> None:
    await audit.get_audit_log().emit(
        controller="c" * 100_000,
        tool="t" * 100_000,
        args={"one": "a" * 4_000_000},
        result={"many": ["b" * 1000] * 4000},
        success=False,
        latency_ms=0.0,
        error="e" * 4_000_000,
    )
    assert log_path.stat().st_size < 64_000
    (record,) = _records(log_path)
    assert "4000000 characters, sha256 " in record["args"]["one"]
    assert record["result"]["_result"].startswith("not recorded")


async def test_replay_skips_a_record_whose_arguments_were_cut(log_path: Path) -> None:
    for args in ({"name": "a" * 100_000}, {"updates": {"x": DEEP}}):
        await audit.get_audit_log().emit(
            controller="default",
            tool="create_vlan",
            args=args,
            result=None,
            success=True,
            latency_ms=0.0,
        )
    events = [AuditEvent(**record) for record in _records(log_path)]
    results = await replay_events(events, stub_mode=True, target_controller=None, i_mean_it=False)
    assert [r.skipped for r in results] == [True, True]


async def test_a_refusal_cancelled_while_the_sink_is_slow_is_still_recorded(
    log_path: Path,
) -> None:
    context = SimpleNamespace(message=SimpleNamespace(arguments={}))
    task = asyncio.ensure_future(
        scoping._record_refusal(
            context,  # type: ignore[arg-type]
            tool_name="delete_vlan",
            denied_by=scoping.DENIED_BY_READONLY,
            error="refused",
        )
    )
    await asyncio.sleep(0)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    await audit.get_audit_log().drain()
    assert len(_records(log_path)) == 1
