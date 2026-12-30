"""Tests for ``mcp_unifi.modules.network.lighting``."""

from __future__ import annotations

import asyncio
import copy
import json
from typing import Any

import httpx
import pytest
import respx
from fastmcp import FastMCP

from mcp_unifi.clients.stubs import StubState
from mcp_unifi.clients.unifi import UniFiError
from tests.network.conftest import BASE, _call

AP = "f4:e2:c6:00:00:02"
SWITCH = "f4:e2:c6:00:00:03"
GATEWAY = "f4:e2:c6:00:00:01"


def _device(state: StubState, mac: str) -> dict[str, Any]:
    device = state.find_device_by_mac(mac)
    assert device is not None
    return device


def _overrides(state: StubState, kind: str) -> dict[str, str]:
    return {
        e["key"]: e["raw_color_hex"] for e in state.settings["ether_lighting"][f"{kind}_overrides"]
    }


# ---------------------------------------------------------------------------
# set_device_led
# ---------------------------------------------------------------------------


async def test_led_changes_only_what_was_passed(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    before = copy.deepcopy(_device(stub_state, AP))
    result = await _call(
        stub_server, "set_device_led", {"device_mac": AP, "state": "on", "color": "A252E3"}
    )
    assert result["before"] == {"led_override": "default", "led_override_color": "#0000ff"}
    assert result["after"] == {"led_override": "on", "led_override_color": "#a252e3"}
    assert _device(stub_state, AP) == {**before, **result["after"]}


async def test_led_brightness_zero_is_a_value(stub_server: FastMCP, stub_state: StubState) -> None:
    result = await _call(stub_server, "set_device_led", {"device_mac": AP, "brightness": 0})
    assert result["updated"] is True
    assert _device(stub_state, AP)["led_override_color_brightness"] == 0


async def test_led_never_reported_is_set_with_a_note(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    """Two USW-Flex on one site: only the one set before reports ``led_override``."""
    args = {"device_mac": GATEWAY, "state": "off"}
    preview = await _call(stub_server, "set_device_led", {**args, "dry_run": True})
    result = await _call(stub_server, "set_device_led", args)
    assert result["before"] == {"led_override": None}
    assert _device(stub_state, GATEWAY)["led_override"] == "off"
    assert "did not report led_override" in result["note"]
    assert preview["note"] == result["note"]
    again = await _call(stub_server, "set_device_led", args)
    assert "note" not in again


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({"device_mac": AP}, "at least one"),
        ({"device_mac": AP, "color": "blue"}, "invalid color"),
        ({"device_mac": AP, "color": "#0000ff\n#"}, "invalid color"),
        ({"device_mac": "00:00:5e:00:53:99", "state": "off"}, "not found"),
    ],
)
async def test_led_refusals_write_nothing(
    stub_server: FastMCP, stub_state: StubState, args: dict[str, Any], message: str
) -> None:
    before = copy.deepcopy(stub_state.devices)
    assert message in (await _call(stub_server, "set_device_led", args))["error"]
    assert stub_state.devices == before


# ---------------------------------------------------------------------------
# set_etherlighting
# ---------------------------------------------------------------------------


async def test_etherlighting_keeps_the_other_settings(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    result = await _call(
        stub_server, "set_etherlighting", {"device_mac": SWITCH, "mode": "network"}
    )
    assert result["before"]["ether_lighting"]["mode"] == "speed"
    assert _device(stub_state, SWITCH)["ether_lighting"] == {
        "mode": "network",
        "brightness": 100,
        "behavior": "breath",
    }


@pytest.mark.parametrize("value", [None, {}], ids=["absent", "empty"])
async def test_etherlighting_refused_without_the_hardware(
    stub_server: FastMCP, stub_state: StubState, value: dict[str, Any] | None
) -> None:
    """A USW-Flex sends ``ether_lighting: {}``; other models leave it out."""
    device = _device(stub_state, SWITCH)
    del device["ether_lighting"]
    if value is not None:
        device["ether_lighting"] = value
    before = copy.deepcopy(device)
    result = await _call(stub_server, "set_etherlighting", {"device_mac": SWITCH, "brightness": 5})
    assert "does not report Etherlighting" in result["error"]
    assert device == before


async def test_etherlighting_needs_a_setting(stub_server: FastMCP) -> None:
    result = await _call(stub_server, "set_etherlighting", {"device_mac": SWITCH})
    assert "at least one" in result["error"]


async def test_two_changes_at_once_both_land(stub_server: FastMCP, stub_state: StubState) -> None:
    """The object is written back whole, so neither call may start from a stale copy."""
    await asyncio.gather(
        _call(stub_server, "set_etherlighting", {"device_mac": SWITCH, "mode": "network"}),
        _call(stub_server, "set_etherlighting", {"device_mac": SWITCH, "brightness": 20}),
    )
    stored = _device(stub_state, SWITCH)["ether_lighting"]
    assert (stored["mode"], stored["brightness"]) == ("network", 20)


# ---------------------------------------------------------------------------
# Etherlighting colors
# ---------------------------------------------------------------------------


async def test_colors_show_override_over_default(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    result = await _call(stub_server, "get_etherlighting_colors")
    speeds = {c["key"]: c for c in result["speed"]}
    assert speeds["GbE"] == {
        "key": "GbE",
        "color": "#00ff2d",
        "default": "#ffffff",
        "overridden": True,
    }
    assert speeds["FE"]["overridden"] is False
    assert [c["name"] for c in result["network"]] == ["Default", None]


async def test_set_colors_adds_replaces_and_drops(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    network_id = stub_state.networks[0]["_id"]
    await _call(
        stub_server,
        "set_etherlighting_colors",
        {"speed": {"10GbE": "#FF0000"}, "network": {network_id: "#123456"}},
    )
    assert _overrides(stub_state, "speed") == {"GbE": "00ff2d", "10GbE": "ff0000"}
    assert _overrides(stub_state, "network") == {network_id: "123456"}

    await _call(stub_server, "set_etherlighting_colors", {"speed": {"GbE": "default"}})
    assert _overrides(stub_state, "speed") == {"10GbE": "ff0000"}
    assert _overrides(stub_state, "network") == {network_id: "123456"}


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({}, "at least one color"),
        ({"speed": {}}, "at least one color"),
        ({"speed": {"3GbE": "#ff0000"}}, "unknown speed key"),
        ({"network": {"Default": "#ff0000"}}, "unknown network key"),
        ({"speed": {"GbE": "red"}}, "invalid color"),
        # One bad half refuses the whole call.
        ({"speed": {"GbE": "#ff0000"}, "network": {"none": "red"}}, "invalid color"),
    ],
)
async def test_set_colors_refusals_write_nothing(
    stub_server: FastMCP, stub_state: StubState, args: dict[str, Any], message: str
) -> None:
    before = copy.deepcopy(stub_state.settings)
    assert message in (await _call(stub_server, "set_etherlighting_colors", args))["error"]
    assert stub_state.settings == before


@pytest.mark.parametrize(
    ("tool", "args"),
    [("get_etherlighting_colors", {}), ("set_etherlighting_colors", {"speed": {"GbE": "#ff0000"}})],
)
async def test_colors_without_a_setting_record(
    stub_server: FastMCP, stub_state: StubState, tool: str, args: dict[str, Any]
) -> None:
    del stub_state.settings["ether_lighting"]
    assert "no 'ether_lighting' setting" in (await _call(stub_server, tool, args))["error"]
    assert "ether_lighting" not in stub_state.settings


# ---------------------------------------------------------------------------
# Touchscreens
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("args", "after"),
    [
        ({"brightness": 40}, {"lcm_brightness": 40, "lcm_brightness_override": True}),
        ({"idle_timeout": 60}, {"lcm_idle_timeout": 60, "lcm_idle_timeout_override": True}),
        (
            {"night_mode": "23:30-06:00"},
            {"lcm_night_mode_begins": "23:30", "lcm_night_mode_ends": "06:00"},
        ),
        ({"night_mode": "OFF"}, {"lcm_night_mode_begins": "", "lcm_night_mode_ends": ""}),
        ({"rotation": 0}, {"lcm_orientation_override": 0}),
        (
            {"follow_site": True},
            {"lcm_brightness_override": False, "lcm_idle_timeout_override": False},
        ),
    ],
)
async def test_screen_changes_only_what_was_passed(
    stub_server: FastMCP, stub_state: StubState, args: dict[str, Any], after: dict[str, Any]
) -> None:
    before = copy.deepcopy(_device(stub_state, SWITCH))
    result = await _call(stub_server, "set_device_screen", {"device_mac": SWITCH, **args})
    assert result["after"] == after
    assert "note" not in result
    assert _device(stub_state, SWITCH) == {**before, **after}


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({"device_mac": SWITCH}, "at least one"),
        ({"device_mac": AP, "brightness": 40}, "does not report a screen"),
        ({"device_mac": SWITCH, "night_mode": "22:00"}, "invalid night_mode"),
        ({"device_mac": SWITCH, "night_mode": "24:00-08:00"}, "invalid night_mode"),
        ({"device_mac": SWITCH, "follow_site": True, "brightness": 4}, "cannot be combined"),
        ({"device_mac": SWITCH, "follow_site": True, "idle_timeout": 40}, "cannot be combined"),
    ],
)
async def test_screen_refusals_write_nothing(
    stub_server: FastMCP, stub_state: StubState, args: dict[str, Any], message: str
) -> None:
    before = copy.deepcopy(stub_state.devices)
    assert message in (await _call(stub_server, "set_device_screen", args))["error"]
    assert stub_state.devices == before


async def test_screen_defaults_keep_the_other_settings(
    stub_server: FastMCP, stub_state: StubState
) -> None:
    before = copy.deepcopy(stub_state.settings["lcm"])
    result = await _call(
        stub_server, "set_screen_defaults", {"enabled": False, "touch": False, "idle_timeout": 60}
    )
    assert result["before"] == {"enabled": True, "touch_event": True, "idle_timeout": 300}
    changed = {"enabled": False, "touch_event": False, "idle_timeout": 60}
    assert stub_state.settings["lcm"] == {**before, **changed}


async def test_screen_defaults_refusals(stub_server: FastMCP, stub_state: StubState) -> None:
    assert "at least one" in (await _call(stub_server, "set_screen_defaults"))["error"]
    del stub_state.settings["lcm"]
    result = await _call(stub_server, "set_screen_defaults", {"brightness": 5})
    assert "no 'lcm' setting" in result["error"]
    assert "lcm" not in stub_state.settings


# ---------------------------------------------------------------------------
# All writes
# ---------------------------------------------------------------------------

WRITES: list[tuple[str, dict[str, Any], str]] = [
    ("set_device_led", {"device_mac": AP, "state": "off"}, "update_device"),
    ("set_etherlighting", {"device_mac": SWITCH, "behavior": "steady"}, "update_device"),
    ("set_etherlighting_colors", {"speed": {"GbE": "#ff0000"}}, "set_setting"),
    ("set_device_screen", {"device_mac": SWITCH, "brightness": 30}, "update_device"),
    ("set_screen_defaults", {"brightness": 30}, "set_setting"),
]


@pytest.mark.parametrize(("tool", "args", "_method"), WRITES, ids=[w[0] for w in WRITES])
async def test_dry_run_writes_nothing_and_matches_the_write(
    stub_server: FastMCP, stub_state: StubState, tool: str, args: dict[str, Any], _method: str
) -> None:
    before = copy.deepcopy((stub_state.devices, stub_state.settings))
    preview = await _call(stub_server, tool, {**args, "dry_run": True})
    assert (stub_state.devices, stub_state.settings) == before
    assert preview["dry_run"] is True

    shown = preview.get("would_apply", preview)
    result = await _call(stub_server, tool, args)
    assert (shown["before"], shown["after"]) == (result["before"], result["after"])


@pytest.mark.parametrize(("tool", "args", "method"), WRITES, ids=[w[0] for w in WRITES])
async def test_a_controller_error_is_reported(
    stub_server: FastMCP, stub_state: StubState, tool: str, args: dict[str, Any], method: str
) -> None:
    stub_state.fail_next(method, UniFiError("boom"))
    assert (await _call(stub_server, tool, args))["error"] == "boom"


# ---------------------------------------------------------------------------
# Real mode
# ---------------------------------------------------------------------------

DEVICE = {
    "_id": "dev1",
    "mac": SWITCH,
    "ether_lighting": {"mode": "speed", "brightness": 100, "behavior": "steady"},
}


@respx.mock
async def test_real_write_sends_only_the_light_settings(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/stat/device").mock(return_value=httpx.Response(200, json={"data": [DEVICE]}))
    wanted = {"mode": "speed", "brightness": 40, "behavior": "steady"}
    put = respx.put(f"{BASE}/rest/device/dev1").mock(
        return_value=httpx.Response(200, json={"data": [{**DEVICE, "ether_lighting": wanted}]})
    )
    result = await _call(real_server, "set_etherlighting", {"device_mac": SWITCH, "brightness": 40})
    assert result["updated"] is True
    assert json.loads(put.calls[0].request.content) == {"ether_lighting": wanted}


@respx.mock
async def test_real_a_setting_the_console_ignored_is_an_error(real_server: FastMCP) -> None:
    respx.get(f"{BASE}/stat/device").mock(return_value=httpx.Response(200, json={"data": [DEVICE]}))
    respx.put(f"{BASE}/rest/device/dev1").mock(
        return_value=httpx.Response(200, json={"data": [DEVICE]})
    )
    result = await _call(
        real_server, "set_etherlighting", {"device_mac": SWITCH, "led_mode": "standard"}
    )
    assert "ether_lighting.led_mode" in result["error"]
    assert "not confirmed" in result["error"]


@respx.mock
async def test_real_colors_the_console_ignored_are_an_error(real_server: FastMCP) -> None:
    record = {
        "_id": "s1",
        "key": "ether_lighting",
        "speed_defaults": [{"key": "GbE", "raw_color_hex": "FFFFFF"}],
        "speed_overrides": [],
    }
    respx.get(f"{BASE}/rest/setting/ether_lighting").mock(
        return_value=httpx.Response(200, json={"data": [record]})
    )
    post = respx.post(f"{BASE}/set/setting/ether_lighting").mock(
        return_value=httpx.Response(200, json={"data": [record]})
    )
    result = await _call(real_server, "set_etherlighting_colors", {"speed": {"GbE": "#ff0000"}})
    assert "not confirmed" in result["error"]
    assert json.loads(post.calls[0].request.content) == {
        "speed_overrides": [{"key": "GbE", "raw_color_hex": "ff0000"}]
    }


@respx.mock
async def test_real_an_empty_answer_is_read_back(real_server: FastMCP) -> None:
    """Network 11.1.65 can answer a device write with ``data: []``."""
    screen = {"lcm_brightness": 40, "lcm_brightness_override": True}
    device = {**DEVICE, "lcm_brightness": 80}
    get = respx.get(f"{BASE}/stat/device").mock(
        side_effect=[
            httpx.Response(200, json={"data": [device]}),
            httpx.Response(200, json={"data": [{**device, **screen}]}),
        ]
    )
    put = respx.put(f"{BASE}/rest/device/dev1").mock(
        return_value=httpx.Response(200, json={"data": []})
    )
    result = await _call(real_server, "set_device_screen", {"device_mac": SWITCH, "brightness": 40})
    assert result["updated"] is True
    assert get.call_count == 2
    assert json.loads(put.calls[0].request.content) == screen


@respx.mock
@pytest.mark.parametrize("sticks", [True, False])
async def test_real_a_dropped_brightness_is_sent_once_more(
    real_server: FastMCP, sticks: bool
) -> None:
    """Network 11.1.65 drops the brightness from the write that sets its flag."""
    device = {**DEVICE, "lcm_brightness": 80}
    dropped = {**device, "lcm_brightness_override": True}
    second = {**dropped, "lcm_brightness": 40} if sticks else dropped
    respx.get(f"{BASE}/stat/device").mock(return_value=httpx.Response(200, json={"data": [device]}))
    put = respx.put(f"{BASE}/rest/device/dev1").mock(
        side_effect=[httpx.Response(200, json={"data": [r]}) for r in (dropped, second)]
    )
    result = await _call(real_server, "set_device_screen", {"device_mac": SWITCH, "brightness": 40})
    assert put.call_count == 2
    if sticks:
        assert result["updated"] is True
    else:
        assert "lcm_brightness" in result["error"]
        assert "not confirmed" in result["error"]


@respx.mock
async def test_real_screen_defaults_the_console_ignored_are_an_error(real_server: FastMCP) -> None:
    record = {"_id": "s1", "key": "lcm", "brightness": 80}
    respx.get(f"{BASE}/rest/setting/lcm").mock(
        return_value=httpx.Response(200, json={"data": [record]})
    )
    post = respx.post(f"{BASE}/set/setting/lcm").mock(
        return_value=httpx.Response(200, json={"data": [record]})
    )
    result = await _call(real_server, "set_screen_defaults", {"brightness": 40})
    assert "not confirmed" in result["error"]
    assert json.loads(post.calls[0].request.content) == {"brightness": 40}
