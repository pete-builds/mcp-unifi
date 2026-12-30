"""Tests for ``mcp_unifi.modules.protect.chimes``."""

from __future__ import annotations

import asyncio
import copy
import json
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest
import respx
from fastmcp import FastMCP

from mcp_unifi.clients.protect import ProtectClient
from mcp_unifi.clients.protect_stubs import ProtectStubState
from mcp_unifi.clients.unifi import UniFiError
from mcp_unifi.config import Settings
from mcp_unifi.server import build_server
from tests.protect.conftest import _call

INTERNAL = "https://gateway.test:443/proxy/protect/api"
INTEGRATION = "https://gateway.test:443/proxy/protect/integration/v1"

ENTRY = {"cameraId": "cam1", "ringtoneId": "tone1", "volume": 80, "repeatTimes": 2}
CHIME = {"id": "chime1", "name": "Hall", "cameraIds": ["cam1"], "ringSettings": [ENTRY]}


def _pair_second_doorbell(state: ProtectStubState) -> dict[str, Any]:
    """Pair the chime with a second camera and return the chime record."""
    chime = state.chimes[0]
    second = {**chime["ringSettings"][0], "cameraId": state.cameras[1]["id"], "volume": 30}
    chime["ringSettings"].append(second)
    return chime


async def test_list_chimes(protect_registry: FastMCP, stub_protect_state: ProtectStubState) -> None:
    result = await _call(protect_registry, "list_chimes")
    chime = result["chimes"][0]
    assert chime["name"] == "Hallway Chime"
    assert chime["ringSettings"] == stub_protect_state.chimes[0]["ringSettings"]
    assert "mac" not in chime
    assert [r["name"] for r in result["ringtones"]] == ["Default", "Bells"]


async def test_list_chimes_survives_a_failed_ringtone_read(
    protect_registry: FastMCP, stub_protect_state: ProtectStubState
) -> None:
    stub_protect_state.fail_next("list_ringtones", UniFiError("boom"))
    result = await _call(protect_registry, "list_chimes")
    assert len(result["chimes"]) == 1
    assert result["ringtones"] is None
    assert "boom" in result["note"]


async def test_ringtone_changes_for_every_doorbell(
    protect_registry: FastMCP, stub_protect_state: ProtectStubState
) -> None:
    chime = _pair_second_doorbell(stub_protect_state)
    bells = stub_protect_state.ringtones[1]["id"]
    result = await _call(
        protect_registry, "set_chime_ring", {"chime_id": chime["id"], "ringtone_id": bells}
    )
    assert result["updated"] is True
    stored = stub_protect_state.chimes[0]["ringSettings"]
    assert [e["ringtoneId"] for e in stored] == [bells, bells]
    assert [e["volume"] for e in stored] == [100, 30]


async def test_one_doorbell_leaves_the_others(
    protect_registry: FastMCP, stub_protect_state: ProtectStubState
) -> None:
    chime = _pair_second_doorbell(stub_protect_state)
    first, second = copy.deepcopy(chime["ringSettings"])
    await _call(
        protect_registry,
        "set_chime_ring",
        {
            "chime_id": chime["id"],
            "camera_id": second["cameraId"],
            "volume": 0,
            "repeat_times": 3,
        },
    )
    assert stub_protect_state.chimes[0]["ringSettings"] == [
        first,
        {**second, "volume": 0, "repeatTimes": 3},
    ]


async def test_two_changes_at_once_both_land(
    protect_registry: FastMCP, stub_protect_state: ProtectStubState
) -> None:
    chime_id = stub_protect_state.chimes[0]["id"]
    await asyncio.gather(
        _call(protect_registry, "set_chime_ring", {"chime_id": chime_id, "volume": 10}),
        _call(protect_registry, "set_chime_ring", {"chime_id": chime_id, "repeat_times": 4}),
    )
    entry = stub_protect_state.chimes[0]["ringSettings"][0]
    assert (entry["volume"], entry["repeatTimes"]) == (10, 4)


async def test_dry_run_writes_nothing_and_matches_the_write(
    protect_registry: FastMCP, stub_protect_state: ProtectStubState
) -> None:
    before = copy.deepcopy(stub_protect_state.chimes)
    args = {"chime_id": before[0]["id"], "volume": 25}
    preview = await _call(protect_registry, "set_chime_ring", {**args, "dry_run": True})
    assert stub_protect_state.chimes == before
    result = await _call(protect_registry, "set_chime_ring", args)
    shown = preview["would_update"]
    assert (shown["before"], shown["after"]) == (result["before"], result["after"])


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ({}, "at least one"),
        ({"chime_id": "ghost", "volume": 1}, "not found"),
        ({"camera_id": "ghost", "volume": 1}, "not paired"),
        ({"ringtone_id": "ghost"}, "ringtone ghost not found"),
    ],
)
async def test_refusals_write_nothing(
    protect_registry: FastMCP,
    stub_protect_state: ProtectStubState,
    args: dict[str, Any],
    message: str,
) -> None:
    before = copy.deepcopy(stub_protect_state.chimes)
    result = await _call(protect_registry, "set_chime_ring", {"chime_id": before[0]["id"], **args})
    assert message in result["error"]
    assert stub_protect_state.chimes == before


async def test_a_chime_without_ring_settings_is_refused(
    protect_registry: FastMCP, stub_protect_state: ProtectStubState
) -> None:
    chime = stub_protect_state.chimes[0]
    del chime["ringSettings"]
    result = await _call(protect_registry, "set_chime_ring", {"chime_id": chime["id"], "volume": 5})
    assert "no ring settings" in result["error"]


async def test_an_entry_without_a_ringtone_needs_one(
    protect_registry: FastMCP, stub_protect_state: ProtectStubState
) -> None:
    chime = stub_protect_state.chimes[0]
    del chime["ringSettings"][0]["ringtoneId"]
    args = {"chime_id": chime["id"], "volume": 5}
    assert "pass ringtone_id" in (await _call(protect_registry, "set_chime_ring", args))["error"]
    args["ringtone_id"] = stub_protect_state.ringtones[0]["id"]
    assert (await _call(protect_registry, "set_chime_ring", args))["updated"] is True


@pytest.mark.parametrize(
    ("tool", "method"), [("list_chimes", "list_chimes"), ("set_chime_ring", "update_chime")]
)
async def test_a_controller_error_is_reported(
    protect_registry: FastMCP, stub_protect_state: ProtectStubState, tool: str, method: str
) -> None:
    stub_protect_state.fail_next(method, UniFiError("boom"))
    args = (
        {"chime_id": stub_protect_state.chimes[0]["id"], "volume": 1}
        if tool == "set_chime_ring"
        else {}
    )
    assert (await _call(protect_registry, tool, args))["error"] == "boom"


# ---------------------------------------------------------------------------
# Real mode
# ---------------------------------------------------------------------------


@pytest.fixture
def real_settings(protect_settings: Settings) -> Iterator[Settings]:
    yield Settings(
        stub_mode=False,
        unifi_host="gateway.test",
        unifi_api_key="test-key",
        log_format="text",
        auth_required=False,
    )


@pytest.fixture
async def internal(real_settings: Settings) -> AsyncIterator[FastMCP]:
    client = ProtectClient(host="gateway.test", api_key="test-key")
    yield build_server(real_settings, protect=client)
    await client.aclose()


@pytest.fixture
async def integration(real_settings: Settings) -> AsyncIterator[FastMCP]:
    client = ProtectClient(host="gateway.test", api_key="test-key", api_mode="integration")
    yield build_server(real_settings, protect=client)
    await client.aclose()


@respx.mock
async def test_internal_api_shows_ringtones_and_nothing_else_from_bootstrap(
    internal: FastMCP,
) -> None:
    respx.get(f"{INTERNAL}/chimes").mock(return_value=httpx.Response(200, json=[CHIME]))
    respx.get(f"{INTERNAL}/bootstrap").mock(
        return_value=httpx.Response(
            200,
            json={
                "accessKey": "secret-value",
                "ringtones": [{"id": "tone1", "name": "Default", "isDefault": True, "size": 1}],
            },
        )
    )
    result = await _call(internal, "list_chimes")
    assert result == {
        "chimes": [CHIME],
        "ringtones": [{"id": "tone1", "name": "Default", "isDefault": True}],
    }


@respx.mock
async def test_integration_api_writes_without_a_ringtone_list(integration: FastMCP) -> None:
    respx.get(f"{INTEGRATION}/chimes").mock(return_value=httpx.Response(200, json=[CHIME]))
    respx.get(f"{INTEGRATION}/chimes/chime1").mock(return_value=httpx.Response(200, json=CHIME))
    wanted = [{**ENTRY, "ringtoneId": "tone2"}]
    patch = respx.patch(f"{INTEGRATION}/chimes/chime1").mock(
        return_value=httpx.Response(200, json={**CHIME, "ringSettings": wanted})
    )
    listed = await _call(integration, "list_chimes")
    assert listed["ringtones"] is None
    assert "does not list ringtones" in listed["note"]

    result = await _call(
        integration, "set_chime_ring", {"chime_id": "chime1", "ringtone_id": "tone2"}
    )
    assert result["updated"] is True
    assert json.loads(patch.calls[0].request.content) == {"ringSettings": wanted}


@respx.mock
async def test_an_empty_answer_is_read_back_and_an_ignored_change_is_an_error(
    integration: FastMCP,
) -> None:
    respx.get(f"{INTEGRATION}/chimes/chime1").mock(return_value=httpx.Response(200, json=CHIME))
    respx.patch(f"{INTEGRATION}/chimes/chime1").mock(return_value=httpx.Response(204))
    result = await _call(integration, "set_chime_ring", {"chime_id": "chime1", "volume": 5})
    assert "volume for camera cam1" in result["error"]
    assert "not confirmed" in result["error"]
