"""Tests for ``mcp_unifi.modules.network.firmware`` (rolling firmware update)."""

from __future__ import annotations

import asyncio
import copy
import json
import re
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
import respx
from fastmcp import Client, FastMCP

from mcp_unifi.clients.stubs import StubState
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.modules.network import firmware
from tests.network.conftest import BASE, _call
from tests.test_approval import APPROVE, DECLINE, ERAS, Person, _server
from tests.test_approval import _text as _result_text

GW = "f4:e2:c6:00:00:01"
AP = "f4:e2:c6:00:00:02"
SW = "f4:e2:c6:00:00:03"
AP2 = "f4:e2:c6:00:00:09"


@pytest.fixture(autouse=True)
def _fast_jobs(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(firmware, "POLL_SECONDS", 0.0)
    monkeypatch.setattr(firmware, "DEVICE_TIMEOUT_SECONDS", 0.05)
    firmware.reset_firmware_jobs()
    yield
    firmware.reset_firmware_jobs()


def _offer(state: StubState, mac: str, to_version: str) -> dict[str, Any]:
    dev = state.find_device_by_mac(mac)
    assert dev is not None
    dev.update({"upgradable": True, "upgrade_to_firmware": to_version, "state": 1})
    return dev


def _add_second_ap(state: StubState) -> dict[str, Any]:
    ap = copy.deepcopy(state.find_device_by_mac(AP))
    assert ap is not None
    ap.update({"_id": "ap-2", "mac": AP2, "name": "A Bedroom AP"})
    state.devices.append(ap)
    return ap


def _upgrade_calls(state: StubState) -> list[str]:
    return [e["mac"] for e in state.audit_log if e.get("action") == "upgrade_device"]


async def _start(server: FastMCP) -> dict[str, Any]:
    preview = await _call(server, "start_firmware_update")
    assert preview["preview"] is True, preview
    started: dict[str, Any] = await _call(
        server, "confirm_destructive_action", {"token": preview["token"]}
    )
    return started


async def _finish(job_id: str) -> None:
    job = firmware._JOBS[job_id]
    assert job.task is not None
    await asyncio.wait_for(job.task, timeout=5)


async def test_dry_run_orders_aps_before_switches_and_skips_the_gateway(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    _offer(stub_state, SW, "7.1.26")
    _offer(stub_state, AP, "8.0.1")
    _add_second_ap(stub_state)
    _offer(stub_state, AP2, "8.0.1")
    _offer(stub_state, GW, "5.0.0")

    result = await _call(stub_server, "start_firmware_update", {"dry_run": True})

    assert result["dry_run"] is True
    assert [s["mac"] for s in result["plan"]] == [AP2, AP, SW]
    assert result["plan"][2]["to_version"] == "7.1.26"
    assert [s["mac"] for s in result["not_included"]] == [GW]
    assert "gateway" in result["not_included"][0]["reason"]
    assert _upgrade_calls(stub_state) == []


async def test_nothing_waiting_asks_nothing(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "start_firmware_update")
    assert result["nothing_to_update"] is True
    assert "token" not in result


async def test_one_confirm_updates_every_device_in_order(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    _offer(stub_state, SW, "7.1.26")
    _offer(stub_state, AP, "8.0.1")

    started = await _start(stub_server)
    assert started["started"] is True
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "succeeded", status
    assert [s["status"] for s in status["steps"]] == ["done", "done"]
    assert _upgrade_calls(stub_state) == [AP, SW]
    sw = stub_state.find_device_by_mac(SW)
    assert sw is not None and sw["version"] == "7.1.26"
    assert "all 2 devices updated" in status["summary"]


async def test_a_failed_command_stops_the_job_and_leaves_the_rest(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    _offer(stub_state, SW, "7.1.26")
    _offer(stub_state, AP, "8.0.1")
    stub_state.fail_next("upgrade_device", UniFiError("controller said no"))

    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status", {"job_id": started["job_id"]})
    assert status["status"] == "failed"
    assert [s["status"] for s in status["steps"]] == ["failed", "not_started"]
    assert "controller said no" in status["steps"][0]["detail"]
    assert _upgrade_calls(stub_state) == []  # the failed call never landed
    sw = stub_state.find_device_by_mac(SW)
    assert sw is not None and sw["version"] != "7.1.26"


async def test_a_device_that_never_comes_back_times_out_and_stops(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    _offer(stub_state, SW, "7.1.26")
    _offer(stub_state, AP, "8.0.1")
    stub_state.stuck_upgrades = {AP}

    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert "did not come back on a new version" in status["steps"][0]["detail"]
    assert status["steps"][1]["status"] == "not_started"
    assert _upgrade_calls(stub_state) == [AP]


async def test_controller_outage_while_polling_is_ridden_out(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(firmware, "DEVICE_TIMEOUT_SECONDS", 5.0)
    _offer(stub_state, AP, "8.0.1")
    real_find = stub_state.find_device_by_mac
    outages = {"left": 3}

    def flaky(mac: str) -> dict[str, Any] | None:
        # The outage starts once the upgrade command has gone out.
        if _upgrade_calls(stub_state) and outages["left"]:
            outages["left"] -= 1
            raise httpx.ConnectError("network is down")
        return real_find(mac)

    monkeypatch.setattr(stub_state, "find_device_by_mac", flaky)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "succeeded", status
    assert outages["left"] == 0


async def test_only_one_job_runs_at_a_time(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(firmware, "POLL_SECONDS", 30.0)  # job parks in its first wait
    _offer(stub_state, AP, "8.0.1")
    started = await _start(stub_server)
    await asyncio.sleep(0)

    again = await _call(stub_server, "start_firmware_update", {"dry_run": True})

    assert "already running" in again["error"]
    assert started["job_id"] in again["error"]


async def test_status_with_no_job(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "get_firmware_update_status")
    assert result["job"] is None
    unknown = await _call(stub_server, "get_firmware_update_status", {"job_id": "nope"})
    assert "error" in unknown


async def test_descriptions_carry_the_return_shape(stub_server: FastMCP) -> None:
    """FastMCP drops everything from ``Args:`` on: the shape must sit above it."""
    tools = {t.name: t for t in await stub_server.list_tools()}
    start = tools["start_firmware_update"].description or ""
    assert "get_firmware_update_status" in start
    assert '"job_id"' in start
    assert "not_included" in start
    # 0.34.0 default: token mode, one confirm starts the run; elicit is opt-in.
    assert "by default (``MCP_UNIFI_APPROVAL=token``)" in start
    assert "single prompt" in start
    status = tools["get_firmware_update_status"].description or ""
    assert "not_started" in status


def test_build_plan_needs_a_named_target_version() -> None:
    plan = firmware.build_plan(
        [{"mac": AP, "type": "uap", "name": "AP", "upgradable": True, "version": "1"}]
    )
    assert plan["steps"] == []
    assert plan["not_included"][0]["reason"] == "controller names no target version"


@respx.mock
async def test_real_upgrade_sends_the_devmgr_upgrade_command(real_server: FastMCP) -> None:
    captured: dict[str, Any] = {}
    record = {
        "_id": "ap-1",
        "mac": AP,
        "type": "uap",
        "name": "AP",
        "upgradable": True,
        "version": "8.0.0",
        "upgrade_to_firmware": "8.0.1",
        "state": 1,
    }
    after = {**record, "version": "8.0.1", "upgradable": False}
    reads = {"n": 0}

    def stat(_request: httpx.Request) -> httpx.Response:
        reads["n"] += 1
        # preview read, confirm re-read, the job's pre-upgrade check, then the
        # job's polling sees the new version
        return httpx.Response(200, json={"data": [record if reads["n"] <= 3 else after]})

    def capture(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"data": []})

    respx.get(f"{BASE}/stat/device").mock(side_effect=stat)
    respx.post(f"{BASE}/cmd/devmgr").mock(side_effect=capture)

    started = await _start(real_server)
    await _finish(started["job_id"])

    assert captured["body"] == {"cmd": "upgrade", "mac": AP}
    status = await _call(real_server, "get_firmware_update_status")
    assert status["status"] == "succeeded", status


async def test_an_unwrapped_transport_error_on_the_command_is_named(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """REGRESSION: a non-UniFiError from the command crashed the job blank.

    The job ended "failed" with an empty step detail and a summary reading
    "at <device>: ." because only UniFiError was caught around the command.
    """
    _offer(stub_state, AP, "8.0.1")
    stub_state.fail_next("upgrade_device", httpx.ConnectError("network is down"))

    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert status["steps"][0]["detail"] == "the upgrade command failed (ConnectError)"


async def test_status_only_shows_jobs_on_the_named_controller(
    multi_site_server: FastMCP, two_controller_states: dict[str, StubState]
) -> None:
    """The policy file scopes clients by controller; status must not leak across."""
    _offer(two_controller_states["home"], AP, "8.0.1")
    preview = await _call(multi_site_server, "start_firmware_update", {"controller": "home"})
    started = await _call(
        multi_site_server, "confirm_destructive_action", {"token": preview["token"]}
    )
    await _finish(started["job_id"])

    home = await _call(multi_site_server, "get_firmware_update_status", {"controller": "home"})
    office = await _call(multi_site_server, "get_firmware_update_status", {"controller": "office"})
    by_id = await _call(
        multi_site_server,
        "get_firmware_update_status",
        {"controller": "office", "job_id": started["job_id"]},
    )

    assert home["status"] == "succeeded"
    assert office["job"] is None
    assert "error" in by_id


async def test_two_racing_confirms_start_one_job(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REGRESSION (Codex P1): both confirms passed running_job() before either
    finished its re-read, so two jobs could reboot devices side by side."""
    from mcp_unifi.backends import StubBackend

    monkeypatch.setattr(firmware, "POLL_SECONDS", 30.0)  # the first job stays running
    _offer(stub_state, AP, "8.0.1")
    first = await _call(stub_server, "start_firmware_update")
    second = await _call(stub_server, "start_firmware_update")

    async def yielding_list(self: StubBackend) -> list[dict[str, Any]]:
        await asyncio.sleep(0)  # a real controller read suspends here
        return self.state.list_devices()

    monkeypatch.setattr(StubBackend, "list_devices", yielding_list)
    results = await asyncio.gather(
        _call(stub_server, "confirm_destructive_action", {"token": first["token"]}),
        _call(stub_server, "confirm_destructive_action", {"token": second["token"]}),
    )

    assert sum(1 for r in results if r.get("started")) == 1, results
    assert sum(1 for r in results if "already running" in r.get("error", "")) == 1
    assert len(firmware._JOBS) == 1


async def test_a_device_already_on_the_approved_version_is_not_sent_again(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    _offer(stub_state, AP, "8.0.1")
    _offer(stub_state, SW, "7.1.26")
    real_upgrade = stub_state.upgrade_device

    def upgrade_and_switch_updates_itself(mac: str) -> bool:
        done = real_upgrade(mac)
        if mac == AP:
            sw = stub_state.find_device_by_mac(SW)
            assert sw is not None
            sw.update({"version": "7.1.26", "upgradable": False, "state": 1})
        return done

    monkeypatch.setattr(stub_state, "upgrade_device", upgrade_and_switch_updates_itself)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "succeeded", status
    assert status["steps"][1]["detail"] == "no update needed any more (now on 7.1.26)"
    assert status["steps"][1]["final_version"] == "7.1.26"
    assert _upgrade_calls(stub_state) == [AP]


# ---------------------------------------------------------------------------
# Approval modes. Token (the default from 0.34.0): the preview returns a token
# and ONE confirm_destructive_action starts the whole run, which the tests
# above exercise. Elicit (opt-in): ONE prompt shows the whole plan.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("era", ERAS)
async def test_elicit_mode_asks_once_for_the_whole_plan(era: str, stub_state: StubState) -> None:
    _offer(stub_state, SW, "7.1.26")
    _offer(stub_state, AP, "8.0.1")
    person = Person(APPROVE)

    server = _server(stub_state, approval_mode="elicit")
    async with Client(server, mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("start_firmware_update", {}, raise_on_error=False)
        assert not result.is_error, _result_text(result)
        started = json.loads(_result_text(result))
        assert started["started"] is True
        await _finish(started["job_id"])
        status = json.loads(_result_text(await client.call_tool("get_firmware_update_status", {})))

    assert len(person.prompts) == 1  # one approval, two devices
    # The gate splits long values into "continued" lines; read them joined.
    prompt = re.sub(r"\ndata \| target [a-z_]+, continued: ", "", person.prompts[0])
    # The person sees what they consent to: every device, from and to, and the reboot.
    for text in ("U7 Pro - Living Room", "7.0.92", "8.0.1", "Switch - Office", "7.0.50", "7.1.26"):
        assert text in prompt, (text, prompt)
    assert "reboots" in prompt
    # What the yes covers is said in the prompt itself (Codex r5 P1).
    assert "approves the DEVICES" in prompt
    assert "can differ from the version shown in the plan" in prompt
    # Codex r6: the plan is the one roster; the summary does not list it again,
    # so a large site still fits under the gate's prompt cap.
    assert prompt.count("Switch - Office") == 1
    assert status["status"] == "succeeded", status
    assert _upgrade_calls(stub_state) == [AP, SW]


@pytest.mark.parametrize("era", ERAS)
async def test_elicit_mode_decline_starts_nothing(era: str, stub_state: StubState) -> None:
    _offer(stub_state, AP, "8.0.1")
    person = Person(DECLINE)

    server = _server(stub_state, approval_mode="elicit")
    async with Client(server, mode=era, elicitation_handler=person) as client:
        result = await client.call_tool("start_firmware_update", {}, raise_on_error=False)

    assert result.is_error
    assert "the person declined" in _result_text(result)
    assert len(person.prompts) == 1
    assert firmware.latest_job() is None
    assert _upgrade_calls(stub_state) == []


# ---------------------------------------------------------------------------
# Independent review notes (MERGE WITH NOTE on 68abdbe)
# ---------------------------------------------------------------------------


async def test_only_the_approved_devices_run(stub_server: FastMCP, stub_state: StubState) -> None:
    """A device that becomes upgradable after the approval is not in the run."""
    _offer(stub_state, AP, "8.0.1")
    preview = await _call(stub_server, "start_firmware_update")
    _offer(stub_state, SW, "7.1.26")  # appears after the plan was shown

    started = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert [s["mac"] for s in status["steps"]] == [AP]
    assert _upgrade_calls(stub_state) == [AP]


async def test_a_planned_device_that_disappears_starts_nothing(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    _offer(stub_state, AP, "8.0.1")
    preview = await _call(stub_server, "start_firmware_update")
    stub_state.devices = [d for d in stub_state.devices if d["mac"] != AP]

    result = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})

    assert "is no longer adopted" in result["error"]
    assert firmware.latest_job() is None


async def test_right_version_but_not_online_is_not_done(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The poll needs the device connected (state 1), not just reporting the version."""
    _offer(stub_state, AP, "8.0.1")
    real_upgrade = stub_state.upgrade_device

    def installs_but_stays_provisioning(mac: str) -> bool:
        done = real_upgrade(mac)
        dev = stub_state.find_device_by_mac(mac)
        assert dev is not None
        dev["state"] = 5
        return done

    monkeypatch.setattr(stub_state, "upgrade_device", installs_but_stays_provisioning)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert "did not come back on a new version" in status["steps"][0]["detail"]


async def test_a_device_not_online_yet_is_waited_for_before_its_turn(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """After a switch reboots, the devices behind it reconnect: wait, then go."""
    monkeypatch.setattr(firmware, "READY_TIMEOUT_SECONDS", 5.0)
    _offer(stub_state, AP, "8.0.1")
    ap = stub_state.find_device_by_mac(AP)
    assert ap is not None
    real_find = stub_state.find_device_by_mac
    reads = {"n": 0}

    def reconnecting(mac: str) -> dict[str, Any] | None:
        reads["n"] += 1
        if reads["n"] == 1:
            raise httpx.ConnectError("no route yet")
        dev = real_find(mac)
        if dev is not None and reads["n"] == 2:
            return {**dev, "state": 0}  # adopted, not connected yet
        return dev

    monkeypatch.setattr(stub_state, "find_device_by_mac", reconnecting)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "succeeded", status
    assert _upgrade_calls(stub_state) == [AP]


async def test_a_device_never_ready_is_not_sent_the_command(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(firmware, "READY_TIMEOUT_SECONDS", 0.05)
    _offer(stub_state, AP, "8.0.1")
    real_find = stub_state.find_device_by_mac

    def offline(mac: str) -> dict[str, Any] | None:
        dev = real_find(mac)
        return {**dev, "state": 0} if dev is not None else None

    # Preview and confirm read the list (online); the job's per-device read
    # sees it offline, as after its upstream switch dropped.
    monkeypatch.setattr(stub_state, "find_device_by_mac", offline)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert status["steps"][0]["detail"].startswith("nothing was sent")
    assert _upgrade_calls(stub_state) == []


async def test_an_unexpected_crash_ends_the_job_and_frees_the_server(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    _offer(stub_state, AP, "8.0.1")
    _offer(stub_state, SW, "7.1.26")

    async def boom(*_args: Any) -> tuple[str, str]:
        raise RuntimeError("bug")

    monkeypatch.setattr(firmware, "_ready_check", boom)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert status["stopped_because"] == "unexpected error: RuntimeError"
    assert [s["status"] for s in status["steps"]] == ["failed", "not_started"]
    assert firmware.running_job() is None  # a new run is not blocked forever


async def test_an_interrupted_job_does_not_leave_a_device_updating(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(firmware, "POLL_SECONDS", 30.0)
    _offer(stub_state, AP, "8.0.1")
    stub_state.stuck_upgrades = {AP}
    started = await _start(stub_server)
    job = firmware._JOBS[started["job_id"]]
    for _ in range(5):
        await asyncio.sleep(0)  # let it send the command and park in its wait
    assert job.task is not None
    job.task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await job.task

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert status["steps"][0]["status"] == "failed"
    assert "may still be installing" in status["steps"][0]["detail"]


async def test_the_default_alias_and_the_real_name_find_the_same_job(
    two_controller_states: dict[str, StubState], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Jobs are stored under the resolved controller name, not the alias."""
    from mcp_unifi.backends import StubBackend
    from mcp_unifi.config import ControllerConfig, Settings
    from mcp_unifi.dispatcher import build_registry, register_modules

    for var in ("STUB_MODE", "UNIFI_HOST", "UNIFI_API_KEY", "MCP_UNIFI_CONTROLLERS_FILE"):
        monkeypatch.delenv(var, raising=False)
    settings = Settings(
        stub_mode=True,
        log_format="text",
        default_controller="home",
        controllers=[
            ControllerConfig(name="home", host="stub-home", api_key="k1"),
            ControllerConfig(name="office", host="stub-office", api_key="k2"),
        ],
    )
    overrides = {n: StubBackend(st) for n, st in two_controller_states.items()}
    server = FastMCP("alias-test")
    register_modules(server, settings, build_registry(settings, stub_overrides=overrides))
    _offer(two_controller_states["home"], AP, "8.0.1")

    preview = await _call(server, "start_firmware_update")  # controller="default"
    started = await _call(server, "confirm_destructive_action", {"token": preview["token"]})
    await _finish(started["job_id"])

    by_name = await _call(server, "get_firmware_update_status", {"controller": "home"})
    by_alias = await _call(server, "get_firmware_update_status")
    assert by_name["job_id"] == by_alias["job_id"] == started["job_id"]
    assert by_name["controller"] == "home"


def test_a_device_offered_its_own_version_is_left_out() -> None:
    plan = firmware.build_plan(
        [
            {
                "mac": AP,
                "type": "uap",
                "name": "AP",
                "upgradable": True,
                "version": "8.0.1",
                "upgrade_to_firmware": "8.0.1",
            }
        ]
    )
    assert plan["steps"] == []
    assert plan["not_included"][0]["reason"] == "already on the offered version"


async def test_a_device_that_moved_versions_while_waiting_is_not_misread(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex round 3: the success baseline is the version read just before the
    command, not the previewed one. A device that moved 7.0.92 -> 7.0.95 while
    waiting, still offered 8.0.1, must not read as "came back on 7.0.95"."""
    monkeypatch.setattr(firmware, "DEVICE_TIMEOUT_SECONDS", 5.0)
    _offer(stub_state, AP, "8.0.1")
    preview = await _call(stub_server, "start_firmware_update")
    ap = stub_state.find_device_by_mac(AP)
    assert ap is not None
    ap["version"] = "7.0.95"  # moved on its own, target unchanged
    polls = {"n": 0}
    real_find = stub_state.find_device_by_mac

    def slow_install(mac: str) -> bool:
        stub_state.audit_log.append({"action": "upgrade_device", "mac": mac})
        return True

    def find(mac: str) -> dict[str, Any] | None:
        polls["n"] += 1
        if polls["n"] == 3:  # pre-check, one poll still on 7.0.95, then installed
            dev = real_find(mac)
            assert dev is not None
            dev.update({"version": "8.0.1", "upgradable": False, "state": 1})
        return real_find(mac)

    monkeypatch.setattr(stub_state, "upgrade_device", slow_install)
    monkeypatch.setattr(stub_state, "find_device_by_mac", find)
    started = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "succeeded", status


def test_a_device_marked_not_adopted_is_left_out() -> None:
    plan = firmware.build_plan(
        [
            {
                "mac": AP,
                "type": "uap",
                "name": "AP",
                "adopted": False,
                "upgradable": True,
                "version": "8.0.0",
                "upgrade_to_firmware": "8.0.1",
            }
        ]
    )
    assert plan["steps"] == []
    assert plan["not_included"][0]["reason"] == "not adopted"


async def test_a_connected_device_with_no_version_yet_is_waited_for(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty version while connected is "not known yet", not "another version"."""
    monkeypatch.setattr(firmware, "DEVICE_TIMEOUT_SECONDS", 5.0)
    _offer(stub_state, AP, "8.0.1")
    real_find = stub_state.find_device_by_mac
    polls = {"n": 0}

    def find(mac: str) -> dict[str, Any] | None:
        dev = real_find(mac)
        if dev is not None and _upgrade_calls(stub_state) and polls["n"] == 0:
            polls["n"] += 1  # the first poll after the command: no version yet
            return {**dev, "version": "", "state": 1}
        return dev

    monkeypatch.setattr(stub_state, "find_device_by_mac", find)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "succeeded", status
    assert polls["n"] == 1
    assert status["steps"][0]["final_version"] == "8.0.1"  # not the empty reading


# ---------------------------------------------------------------------------
# The approval is the device list (Pete, 2026-12-05): each device takes
# whatever firmware the controller offers on its turn; the final version is
# reported and flagged when it is not what was offered at approval.
# ---------------------------------------------------------------------------


async def test_a_newer_offer_after_approval_still_runs_and_is_flagged(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    _offer(stub_state, AP, "8.0.1")
    preview = await _call(stub_server, "start_firmware_update")
    _offer(stub_state, AP, "8.0.2")  # a newer build lands before the yes

    started = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "succeeded", status
    step = status["steps"][0]
    assert step["to_version"] == "8.0.1" and step["final_version"] == "8.0.2"
    assert step["detail"] == "online on 8.0.2 (8.0.1 was offered when approved)"
    assert "Not the version offered at approval" in status["summary"]
    assert "8.0.2 (8.0.1 was offered)" in status["summary"]


async def test_a_planned_device_with_no_update_left_starts_nothing(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """The plan is checked once: the same devices, each still with an update."""
    _offer(stub_state, AP, "8.0.1")
    preview = await _call(stub_server, "start_firmware_update")
    ap = stub_state.find_device_by_mac(AP)
    assert ap is not None
    ap["upgradable"] = False  # it updated itself in the meantime

    result = await _call(stub_server, "confirm_destructive_action", {"token": preview["token"]})

    assert "no longer offers an update" in result["error"]
    assert firmware.latest_job() is None
    assert _upgrade_calls(stub_state) == []


async def test_an_exact_match_reports_no_flag(stub_server: FastMCP, stub_state: StubState) -> None:
    _offer(stub_state, AP, "8.0.1")
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["steps"][0]["detail"] == "online on 8.0.1"
    assert status["summary"] == "Finished: all 1 devices updated."


async def test_back_online_on_the_old_version_is_not_done(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """Connected again on the pre-command version means the update did not take."""
    _offer(stub_state, AP, "8.0.1")
    stub_state.stuck_upgrades = {AP}  # comes back, same version

    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert "did not come back on a new version" in status["steps"][0]["detail"]


async def test_a_device_with_no_reported_version_is_never_sent_the_command(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex r5 P1: with no version there is no baseline, so any later version
    would read as success. Wait for one; send nothing if it never comes."""
    monkeypatch.setattr(firmware, "READY_TIMEOUT_SECONDS", 0.05)
    _offer(stub_state, AP, "8.0.1")
    real_find = stub_state.find_device_by_mac

    def no_version(mac: str) -> dict[str, Any] | None:
        dev = real_find(mac)
        return {**dev, "version": ""} if dev is not None else None

    monkeypatch.setattr(stub_state, "find_device_by_mac", no_version)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert "reported no firmware version" in status["steps"][0]["detail"]
    assert _upgrade_calls(stub_state) == []


async def test_a_withdrawn_offer_with_no_version_change_stops_the_run(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Codex r5 P2: an update that disappears while the device waits its turn,
    with the firmware unchanged, is not "done"."""
    _offer(stub_state, AP, "8.0.1")
    _offer(stub_state, SW, "7.1.26")
    real_upgrade = stub_state.upgrade_device

    def upgrade_then_withdraw(mac: str) -> bool:
        done = real_upgrade(mac)
        if mac == AP:
            sw = stub_state.find_device_by_mac(SW)
            assert sw is not None
            sw.update({"upgradable": False})  # offer pulled, still on 7.0.50
            sw.pop("upgrade_to_firmware", None)
        return done

    monkeypatch.setattr(stub_state, "upgrade_device", upgrade_then_withdraw)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert [s["status"] for s in status["steps"]] == ["done", "failed"]
    assert (
        "no longer offers it an update and it is still on 7.0.50" in (status["steps"][1]["detail"])
    )
    assert _upgrade_calls(stub_state) == [AP]


async def test_the_dry_run_plan_says_offered_not_promised(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    _offer(stub_state, AP, "8.0.1")
    result = await _call(stub_server, "start_firmware_update", {"dry_run": True})
    assert "U7 Pro - Living Room (on 7.0.92, offered 8.0.1)" in result["summary"]


async def test_back_on_an_older_image_is_a_rollback_not_a_success(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review of 82a519a: a failed flash can boot a backup on an older version;
    "different" is not "updated". Stop at once, touch nothing after it."""
    monkeypatch.setattr(firmware, "DEVICE_TIMEOUT_SECONDS", 60.0)
    _offer(stub_state, AP, "8.0.1")
    _offer(stub_state, SW, "7.1.26")

    def boots_backup(mac: str) -> bool:
        dev = stub_state.find_device_by_mac(mac)
        assert dev is not None
        stub_state.audit_log.append({"action": "upgrade_device", "mac": mac})
        dev.update({"version": "6.9.9", "state": 1})
        return True

    monkeypatch.setattr(stub_state, "upgrade_device", boots_backup)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert status["steps"][0]["detail"] == (
        "came back on 6.9.9, older than the 7.0.92 it had before the update (a possible rollback)"
    )
    assert status["steps"][1]["status"] == "not_started"
    assert _upgrade_calls(stub_state) == [AP]


@pytest.mark.parametrize(
    ("new", "old", "older"),
    [
        ("6.9.9", "7.0.92", True),
        ("8.0.1", "7.0.92", False),
        ("8.0.1.17079", "8.0.1", False),
        ("8.0", "8.0.0", False),
        ("8.0.1-rc1", "8.0.2", False),  # not orderable: judged by "changed" alone
    ],
)
def test_older_compares_dotted_numbers_only(new: str, old: str, older: bool) -> None:
    assert firmware._older(new, old) is older


async def test_a_device_downgraded_before_its_turn_is_not_done(
    stub_server: FastMCP, stub_state: StubState, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Final review note: "no update offered any more" only counts as done when
    the device moved FORWARD; a downgrade before its turn stops the run."""
    _offer(stub_state, AP, "8.0.1")
    _offer(stub_state, SW, "7.1.26")
    real_upgrade = stub_state.upgrade_device

    def upgrade_then_downgrade_switch(mac: str) -> bool:
        done = real_upgrade(mac)
        if mac == AP:
            sw = stub_state.find_device_by_mac(SW)
            assert sw is not None
            sw.update({"version": "6.0.0", "upgradable": False})
        return done

    monkeypatch.setattr(stub_state, "upgrade_device", upgrade_then_downgrade_switch)
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status")
    assert status["status"] == "failed"
    assert status["steps"][1]["status"] == "failed"
    assert "nothing was sent" in status["steps"][1]["detail"]
    assert _upgrade_calls(stub_state) == [AP]


async def test_an_upgrade_command_of_unknown_outcome_is_watched_not_resent(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """The command timed out after sending; the AP is updating anyway.

    The job used to stop, saying the rest were not touched, while the AP
    flashed. Now it watches the device, which settles the outcome, and never
    sends the command twice.
    """
    _offer(stub_state, AP, "8.0.1")
    original = stub_state.upgrade_device

    def landed_then_lost(mac: str) -> Any:
        stub_state.upgrade_device = original  # type: ignore[method-assign]
        original(mac)
        exc = UniFiError("UniFi POST failed after the request was sent. The outcome is unknown")
        exc.outcome_unknown = True
        raise exc

    stub_state.upgrade_device = landed_then_lost  # type: ignore[method-assign]
    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status", {"job_id": started["job_id"]})
    assert status["status"] == "succeeded", status
    assert _upgrade_calls(stub_state) == [AP]


async def test_an_unknown_command_that_never_landed_says_so(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """Watched to the deadline and unchanged: the report names the unknown command."""
    _offer(stub_state, AP, "8.0.1")
    exc = UniFiError("UniFi POST failed after the request was sent. The outcome is unknown")
    exc.outcome_unknown = True
    stub_state.fail_next("upgrade_device", exc)

    started = await _start(stub_server)
    await _finish(started["job_id"])

    status = await _call(stub_server, "get_firmware_update_status", {"job_id": started["job_id"]})
    assert status["status"] == "failed"
    assert "outcome was unknown" in status["steps"][0]["detail"]
    assert _upgrade_calls(stub_state) == []
