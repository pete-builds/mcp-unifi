"""Every audit record names what the call was about, on a line any JSON parser reads.

A call whose arguments no record can hold (nested past the limit, a number too
long to write, or ``NaN`` and the infinities) is refused before the tool runs.
Whatever the size of the arguments of a call that did run, its record keeps the
ones that fit, the target included.
"""

from __future__ import annotations

import ast
import functools
import json
import logging
import tracemalloc
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client, FastMCP

from mcp_unifi import approval, audit, strict_json
from mcp_unifi.audit import AuditEvent, AuditLog, FileSink
from mcp_unifi.cli import audit_verify, replay
from mcp_unifi.clients.stubs import StubState
from mcp_unifi.config import Settings
from mcp_unifi.logging_setup import JsonFormatter
from mcp_unifi.modules._audit import audited
from mcp_unifi.scoping import DENIED_BY_SCHEMA
from mcp_unifi.server import build_server

SRC = Path(audit.__file__).parent

NAN = float("nan")
INF = float("inf")
DEEP: Any = functools.reduce(lambda inner, _: {"k": inner}, range(260), 1)

#: Values no record can hold, one per reason.
UNRECORDABLE = {
    "deep": DEEP,
    "long-integer": 10**5000,
    "nan": NAN,
    "infinity": INF,
    "minus-infinity": -INF,
    "overflowing-number": json.loads("1e999"),
}


@pytest.fixture
def log_path(tmp_path: Path) -> Path:
    path = tmp_path / "audit.jsonl"
    audit.set_audit_log(AuditLog(sink=FileSink(path)))
    return path


def _strict(line: str) -> dict[str, Any]:
    """Parse one line as JSON.parse and Go's encoding/json would."""

    def refuse(token: str) -> Any:
        raise ValueError(f"{token} is not JSON")

    record: dict[str, Any] = json.loads(line, parse_constant=refuse)
    return record


def _records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [_strict(line) for line in path.read_text().splitlines()]


def _server(state: StubState, **overrides: Any) -> FastMCP:
    options: dict[str, Any] = {"mcp_transport": "stdio", "approval": "token", **overrides}
    return build_server(Settings(stub_mode=True, log_format="text", **options), stub=state)


async def _accept(*_args: Any) -> Any:
    return {"approve": True}


class _Asked:
    """Answers yes, and keeps what it was asked."""

    def __init__(self) -> None:
        self.prompts: list[str] = []

    async def __call__(self, message: str, *_args: Any) -> Any:
        self.prompts.append(message)
        return {"approve": True}


def _text(result: Any) -> str:
    return str(result.content[0].text)


# ---------------------------------------------------------------------------
# Refused before the tool runs, and recorded with the arguments that can be kept
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("dry_run", [False, True], ids=["apply", "dry-run"])
@pytest.mark.parametrize("value", UNRECORDABLE.values(), ids=UNRECORDABLE.keys())
async def test_arguments_that_cannot_be_recorded_are_refused(
    value: Any, dry_run: bool, stub_state: StubState, log_path: Path
) -> None:
    server = _server(stub_state)
    rule = stub_state.firewall_rules[0]
    before = dict(rule)
    result = await server.call_tool(
        "update_firewall_rule",
        {
            "rule_id": rule["_id"],
            "updates": {"enabled": False, "name": "changed", "zz": value},
            "dry_run": dry_run,
        },
    )
    assert result.is_error
    assert "audit log" in json.loads(_text(result))["error"]
    assert stub_state.firewall_rules[0] == before
    (record,) = _records(log_path)
    assert record["tool"] == "update_firewall_rule"
    assert record["denied_by"] == DENIED_BY_SCHEMA
    assert record["success"] is False
    assert record["args"]["rule_id"] == rule["_id"]
    assert record["args"]["dry_run"] is dry_run
    assert record["args"]["updates"].startswith("not recorded")
    assert record["args"]["_arguments"].startswith("not recorded")


async def test_a_call_that_would_fail_anyway_leaves_a_strict_line(
    stub_state: StubState, log_path: Path
) -> None:
    await _server(stub_state).call_tool(
        "update_firewall_rule", {"rule_id": "no-such-rule", "updates": {"zz": NAN}}
    )
    (record,) = _records(log_path)
    assert record["args"]["rule_id"] == "no-such-rule"


WIREGUARD = "[Interface]\nPrivateKey = " + "A" * 43 + "=\n[Peer]\nPresharedKey = " + "B" * 43 + "="


@pytest.mark.parametrize("approval_mode", ["token", "elicit"])
@pytest.mark.parametrize(
    "beside", [{"zz": NAN}, {"no_such_argument": 1}], ids=["unrecordable", "schema"]
)
async def test_a_refused_call_is_recorded_without_the_keys_in_its_text(
    beside: dict[str, Any], approval_mode: str, stub_state: StubState, log_path: Path
) -> None:
    """The keys are found by the line they stand on, so they go before line breaks do."""
    args = {"rule_id": "r1", "updates": {"config_text": WIREGUARD, "name": "kept"}, **beside}
    server = _server(stub_state, approval=approval_mode)
    result: Any
    if "zz" in beside:  # the test client would send null in its place
        result = await server.call_tool("update_firewall_rule", args)
    else:
        async with Client(server, elicitation_handler=_accept) as client:
            result = await client.call_tool("update_firewall_rule", args, raise_on_error=False)
    assert result.is_error
    (record,) = _records(log_path)
    assert record["denied_by"] == DENIED_BY_SCHEMA
    assert ("zz" in beside) == ("audit log" in _text(result))
    assert record["args"]["updates"] == {"config_text": "***", "name": "kept"}
    assert "AAAA" not in log_path.read_text() and "BBBB" not in log_path.read_text()


async def test_a_refused_call_is_recorded_as_cleaned_text(
    stub_state: StubState, log_path: Path
) -> None:
    args = {"rule_id": "r1\u202e\u200bx\ny", "updates": {"zz": NAN}}
    await _server(stub_state).call_tool("update_firewall_rule", args)
    (record,) = _records(log_path)
    assert record["args"]["rule_id"] == "r1\ufffdx y"


@pytest.mark.parametrize("approval_mode", ["token", "elicit"])
@pytest.mark.parametrize("dry_run", [False, True], ids=["apply", "dry-run"])
@pytest.mark.parametrize("number", ["1e999", "-1e999", "NaN", "Infinity"])
async def test_a_backup_with_a_number_json_cannot_hold_is_refused(
    number: str, dry_run: bool, approval_mode: str, stub_state: StubState, log_path: Path
) -> None:
    """Refused as it is read: a preview would show ``null`` and the write send infinity."""
    networks = [dict(network) for network in stub_state.networks]
    person = _Asked()
    async with Client(
        _server(stub_state, approval=approval_mode), elicitation_handler=person
    ) as client:
        backup = json.loads((await client.call_tool("backup_config", {})).content[0].text)
        backup["resources"]["networks"][0]["vlan"] = "NUMBER"
        text = json.dumps(backup).replace('"NUMBER"', number)
        result = await client.call_tool(
            "restore_config", {"backup_json": text, "dry_run": dry_run}, raise_on_error=False
        )
    assert result.is_error
    assert "malformed backup_json" in _text(result)
    assert "confirm_token" not in _text(result)
    assert person.prompts == []
    assert stub_state.networks == networks


async def test_a_read_is_refused_the_same_way(stub_state: StubState, log_path: Path) -> None:
    result = await _server(stub_state).call_tool("list_networks", {"controller": NAN})
    assert result.is_error
    (record,) = _records(log_path)
    assert record["controller"] == "(not a string)"


async def test_the_refusal_runs_before_the_scope_and_read_only_gates(
    stub_state: StubState, log_path: Path
) -> None:
    server = _server(
        stub_state,
        readonly=True,
        mcp_transport="streamable-http",
        auth_tokens="cams:tok-cams:protect",
    )
    result = await server.call_tool("delete_vlan", {"network_id": "n1", "x": NAN})
    # Says nothing about the tool, so it tells a scoped client nothing either.
    assert "delete_vlan" not in _text(result)
    (record,) = _records(log_path)
    assert record["denied_by"] == DENIED_BY_SCHEMA
    assert record["args"]["network_id"] == "n1"


async def test_a_secret_beside_an_unrecordable_argument_stays_hidden(
    stub_state: StubState, log_path: Path
) -> None:
    await _server(stub_state).call_tool(
        "create_wlan", {"name": "x", "passphrase": "hunter2-hunter2", "network_id": DEEP}
    )
    assert "hunter2" not in log_path.read_text()
    (record,) = _records(log_path)
    assert record["args"]["name"] == "x"


async def test_a_deep_argument_within_the_limit_is_kept_beside_one_that_is_not(
    stub_state: StubState, log_path: Path
) -> None:
    kept = functools.reduce(lambda inner, _: {"k": inner}, range(250), 1)
    await _server(stub_state).call_tool(
        "update_firewall_rule", {"rule_id": NAN, "updates": kept, "dry_run": True}
    )
    (record,) = _records(log_path)
    assert record["args"]["updates"] == kept


async def test_an_ordinary_change_still_runs(stub_state: StubState, log_path: Path) -> None:
    """The control: depth within the limit, and large but finite numbers."""
    deep = functools.reduce(lambda inner, _: {"k": inner}, range(100), 1)
    rule = stub_state.firewall_rules[0]
    async with Client(_server(stub_state)) as client:
        await client.call_tool(
            "update_firewall_rule",
            {"rule_id": rule["_id"], "updates": {"name": "changed", "zz": [1e308, deep]}},
        )
    assert stub_state.firewall_rules[0]["name"] == "changed"
    (record,) = _records(log_path)
    assert record["success"] is True
    assert record["args"]["updates"]["zz"] == [1e308, deep]


# ---------------------------------------------------------------------------
# The record of a call that ran
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", UNRECORDABLE.values(), ids=UNRECORDABLE.keys())
async def test_the_record_of_a_call_that_ran_names_its_target(value: Any, log_path: Path) -> None:
    @audited("update_thing", mutates=True, risk="high")
    async def update_thing(thing_id: str, updates: dict[str, Any]) -> str:
        return "{}"

    await update_thing(thing_id="t-1", updates={"x": value})
    (record,) = _records(log_path)
    assert record["success"] is True
    assert record["args"]["thing_id"] == "t-1"


async def test_arguments_over_the_size_limit_keep_the_target(log_path: Path) -> None:
    args = {"thing_id": "t-1", "updates": {f"k{i}": "v" * 200 for i in range(5000)}}
    await audit.get_audit_log().emit(
        controller="default", tool="t", args=args, result=None, success=True, latency_ms=0.0
    )
    (record,) = _records(log_path)
    assert record["args"]["thing_id"] == "t-1"
    assert "not recorded in full: updates" in record["args"]["_arguments"]
    assert len(json.dumps(record["args"])) <= audit.MAX_RECORD_CHARS


async def test_many_arguments_over_the_size_limit_stay_bounded(log_path: Path) -> None:
    args = {"thing_id": "t-1", **{f"argument-{i:06}": "v" * 100 for i in range(20_000)}}
    await audit.get_audit_log().emit(
        controller="default", tool="t", args=args, result=None, success=False, latency_ms=0.0
    )
    (record,) = _records(log_path)
    assert record["args"]["thing_id"] == "t-1"
    assert len(json.dumps(record["args"])) <= audit.MAX_RECORD_CHARS


async def test_a_full_batch_of_client_updates_names_every_client(
    stub_state: StubState, log_path: Path
) -> None:
    """The widest call the schema allows, in a script JSON writes six characters a letter."""
    macs = [f"aa:bb:cc:00:10:{i:02x}" for i in range(100)]
    updates = [{"mac": mac, "name": "é" * 128, "note": "é" * 1024} for mac in macs]
    await _server(stub_state).call_tool("update_clients", {"updates": updates, "dry_run": True})
    (record,) = _records(log_path)
    assert record["denied_by"] is None
    assert [item["mac"] for item in record["args"]["updates"]] == macs


@pytest.mark.parametrize("letter", ["\U00020000", "\U0001f600"], ids=["ideograph", "emoji"])
async def test_a_full_batch_in_characters_outside_the_bmp_names_every_client(
    letter: str, stub_state: StubState, log_path: Path
) -> None:
    """The same, in characters JSON writes as twelve."""
    macs = [f"aa:bb:cc:00:10:{i:02x}" for i in range(100)]
    updates = [{"mac": mac, "name": letter * 128, "note": letter * 1024} for mac in macs]
    await _server(stub_state).call_tool("update_clients", {"updates": updates, "dry_run": True})
    (record,) = _records(log_path)
    assert record["denied_by"] is None
    assert [item["mac"] for item in record["args"]["updates"]] == macs


async def test_padding_in_an_argument_does_not_hide_its_short_fields(log_path: Path) -> None:
    padding = {f"k{i}": "v" * 200 for i in range(5000)}
    args = {"rule_id": "r-1", "updates": {"zz": list(padding) * 9, **padding, "enabled": False}}
    await audit.get_audit_log().emit(
        controller="default", tool="t", args=args, result=None, success=True, latency_ms=0.0
    )
    (record,) = _records(log_path)
    assert record["args"]["rule_id"] == "r-1"
    assert record["args"]["updates"]["enabled"] is False
    assert record["args"]["updates"]["_arguments"].startswith("not recorded in full")
    assert record["args"]["_arguments"].startswith("not recorded in full: updates (")
    assert len(json.dumps(record["args"])) <= audit.MAX_RECORD_CHARS


@pytest.mark.parametrize("limit", [1100, 2048, 8192, 40_000])
def test_fitted_arguments_never_pass_the_limit(limit: int) -> None:
    args = {
        **{f"a{i}": "v" * 30 for i in range(20)},
        "x": {f"{'k' * 40}{i}": {"y": "v" * 200} for i in range(5000)},
    }
    assert len(json.dumps(audit.fit_arguments(args, limit))) <= limit


def test_two_long_notes_stay_within_the_limit() -> None:
    inner = {f"{'i' * 38}{i:02}": ["v" * 200] * 50 for i in range(12)}
    args = {f"{'o' * 38}{i:02}": inner for i in range(12)}
    assert len(json.dumps(audit.fit_arguments(args, 1100))) <= 1100


def test_an_unanswered_question_keeps_its_target_when_the_change_is_large() -> None:
    snapshot = approval.audit_snapshot(
        {"network_id": "n1", "updates": {f"k{i}": "v" * 1000 for i in range(200)}}
    )
    assert snapshot["network_id"] == "n1"
    assert "updates" in snapshot["_arguments"]
    assert len(json.dumps(snapshot)) <= approval.MAX_TICKET_SNAPSHOT_CHARS


# ---------------------------------------------------------------------------
# Strict JSON everywhere this server writes JSON
# ---------------------------------------------------------------------------


async def test_a_result_with_a_non_finite_number_leaves_a_strict_line(log_path: Path) -> None:
    await audit.get_audit_log().emit(
        controller="default", tool="t", args={}, result={"x": NAN}, success=True, latency_ms=0.0
    )
    (record,) = _records(log_path)
    assert record["result"]["_result"].startswith("not recorded")


def test_a_log_line_is_kept_when_a_key_is_not_finite() -> None:
    record = logging.makeLogRecord({"msg": "hello", "seen": {NAN: 1, INF: NAN, "a": 2}})
    line = _strict(JsonFormatter().format(record))
    assert line["extra"]["seen"] == {"nan": 1, "inf": None, "a": 2}


def test_a_record_is_never_written_with_a_non_finite_number() -> None:
    event = AuditEvent("t", "default", "t", {}, {"x": NAN}, True, 0.0)
    with pytest.raises(ValueError, match="not JSON compliant"):
        event.to_json()


def test_a_non_finite_number_is_written_as_null() -> None:
    value = {"a": [NAN, INF, -INF, 1.5], "b": (NAN,), "when": Path("x")}
    assert _strict(strict_json.dumps(value)) == {
        "a": [None, None, None, 1.5],
        "b": [None],
        "when": "x",
    }


async def test_a_tool_answer_is_strict_json(stub_state: StubState) -> None:
    stub_state.networks[0]["zz"] = NAN
    async with Client(_server(stub_state)) as client:
        result = await client.call_tool("list_networks", {})
    assert _strict(_text(result))


def test_every_json_writer_refuses_non_finite_numbers() -> None:
    """Each ``json.dumps`` in the package says ``allow_nan=False``.

    The chain's canonical form is the exception: it has to read the lines
    older versions wrote (ADR 0011).
    """
    writers, loose = 0, []
    for path in sorted(SRC.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "dumps"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "json"
            ):
                continue
            writers += 1
            strict = any(
                kw.arg == "allow_nan" and isinstance(kw.value, ast.Constant) and not kw.value.value
                for kw in node.keywords
            )
            if not strict and path.name != "audit_chain.py":
                loose.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert writers > 5
    assert loose == []


# ---------------------------------------------------------------------------
# Lines written before this
# ---------------------------------------------------------------------------

#: Written by 0.37.0: bare ``NaN`` and ``Infinity`` in the arguments.
OLD_LINE = (
    '{"approved_by": null, "args": {"controller": "default", "dry_run": false, '
    '"rule_id": "r1", "updates": {"a": NaN, "b": Infinity, "c": -Infinity}}, '
    '"chain_start": "new_log", "client_id": null, "controller": "default", '
    '"denied_by": null, "error": null, "event_id": "e1", "hash": "@HASH@", '
    '"latency_ms": 1.5, "operation_id": "e1", "prev_hash": "' + "0" * 64 + '", '
    '"result": {"ok": true}, "schema": "2", "success": true, '
    '"tool": "update_firewall_rule", "ts": "2026-12-30T00:00:00.000Z"}\n'
)
#: SHA-256 of that record's canonical bytes, worked out with 0.37.0.
OLD_HASH = "5d90ed7700b8b28cadb18123d90e56f90755c68d074e062956f583535c935d02"


async def test_a_file_with_old_non_finite_numbers_verifies_and_is_continued(
    log_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path.write_text(OLD_LINE.replace("@HASH@", OLD_HASH))
    await audit.get_audit_log().emit(
        controller="default", tool="t", args={}, result=None, success=True, latency_ms=0.0
    )
    lines = log_path.read_text().splitlines()
    assert len(lines) == 2
    assert _strict(lines[1])["prev_hash"] == OLD_HASH
    assert audit_verify.main([str(log_path)]) == 0
    capsys.readouterr()
    # The control: the same file with one of those numbers changed does not.
    log_path.write_text(log_path.read_text().replace('"b": Infinity', '"b": 1'))
    assert audit_verify.main([str(log_path)]) == 1


async def test_replaying_an_old_record_with_a_non_finite_number_changes_nothing(
    log_path: Path,
) -> None:
    event = AuditEvent(**json.loads(OLD_LINE))
    (result,) = await replay.replay_events(
        [event], stub_mode=True, target_controller=None, i_mean_it=False
    )
    assert result.success is False


def test_a_cut_never_makes_a_string_longer() -> None:
    """The note a cut leaves is longer than a short name, so such a name stays whole."""
    name = "n" * 64
    members = [f"10.0.{i // 256}.{i % 256}" for i in range(20_000)]
    kept = audit.fit_arguments({"name": name, "members": members})
    assert kept["name"] == name
    assert "not recorded in full: members" in kept["_arguments"]


def test_checking_a_wide_value_takes_little_memory() -> None:
    """A backup may hold millions of items; the check keeps its place, not a copy."""
    wide = {"rows": [1] * 1_000_000}
    tracemalloc.start()
    try:
        assert audit._depth(wide) == 3
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 1_000_000


@pytest.mark.parametrize("make", [lambda v: [v], lambda v: {"k": v}, lambda v: (0, v, 0)])
def test_the_depth_limit_is_exact(make: Any) -> None:
    value: Any = 1
    for _ in range(audit.MAX_RECORD_DEPTH - 1):
        value = make(value)
    assert audit.is_recordable(value)
    assert not audit.is_recordable(make(value))


def test_a_key_that_is_not_finite_replaces_no_other_key() -> None:
    value = {"nan": "original", NAN: 1, float("nan"): 2, INF: 3}
    line = _strict(strict_json.dumps(value))
    assert line["nan"] == "original"
    assert sorted(v for v in line.values() if v != "original") == [1, 2, 3]


def test_many_keys_that_are_not_finite_are_all_kept() -> None:
    value = {float("nan"): i for i in range(20_000)}
    assert sorted(strict_json._finite(value).values()) == list(range(20_000))
