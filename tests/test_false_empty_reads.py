"""A read that did not answer the question is an error, never "nothing there".

``[]`` and "off" are claims about the network. An agent acts on them, so a
reply in an unexpected shape, or a page that was cut short, must not turn into
one (issues #112 and #327 were this class).
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import httpx
import pytest
import respx
from fastmcp import FastMCP

from mcp_unifi.clients.integration import IntegrationWrites
from mcp_unifi.clients.protect import ProtectClient
from mcp_unifi.clients.unifi import UniFiClient, UniFiError
from mcp_unifi.config import Settings
from mcp_unifi.server import build_server
from tests.network.conftest import _call

HOST = "gateway.test"
MAC = "aa:bb:cc:00:00:01"
#: What the controller sends when it answers without a list of records.
NO_LIST = {"meta": {"rc": "ok"}}

Read = Callable[[UniFiClient], Awaitable[Any]]
READS: dict[str, Read] = {
    "devices": lambda c: c.list_devices(),
    "networks": lambda c: c.list_networks(),
    "wlans": lambda c: c.list_wlans(),
    "firewall rules": lambda c: c.list_firewall_rules(),
    "firewall groups": lambda c: c.list_firewall_groups(),
    "port profiles": lambda c: c.list_port_profiles(),
    "port forwards": lambda c: c.list_port_forwards(),
    "clients": lambda c: c.list_clients(),
    "routes": lambda c: c.list_routes(),
    "dynamic dns": lambda c: c.list_dynamic_dns(),
    "dhcp leases": lambda c: c.list_dhcp_leases(),
    "user by mac": lambda c: c.find_user_by_mac(MAC),
    "user records": lambda c: c.list_user_records(),
    "site health": lambda c: c.get_site_health(),
    "speed tests": lambda c: c.get_speedtest_results(5),
    "top talkers": lambda c: c.list_top_talkers(5),
    "client by mac": lambda c: c.get_client_by_mac(MAC),
    "client sessions": lambda c: c.get_client_sessions(MAC, 0, 1, 5),
    "setting": lambda c: c.get_setting("ips"),
}


@pytest.fixture
async def client() -> AsyncIterator[UniFiClient]:
    c = UniFiClient(host=HOST, api_key="k")
    yield c
    await c.aclose()


@pytest.mark.parametrize("name", READS)
@respx.mock
async def test_a_reply_that_is_not_a_list_is_an_error(client: UniFiClient, name: str) -> None:
    respx.route(host=HOST).mock(return_value=httpx.Response(200, json=NO_LIST))
    with pytest.raises(UniFiError, match="a list was expected"):
        await READS[name](client)


@pytest.mark.parametrize("name", READS)
@respx.mock
async def test_an_empty_list_is_still_an_empty_answer(client: UniFiClient, name: str) -> None:
    """The control: the check above must not turn a truly empty site into an error."""
    respx.route(host=HOST).mock(return_value=httpx.Response(200, json={**NO_LIST, "data": []}))
    assert not await READS[name](client)


@respx.mock
async def test_the_site_wide_network_settings_must_be_an_object(client: UniFiClient) -> None:
    respx.route(host=HOST).mock(return_value=httpx.Response(200, json=[]))
    with pytest.raises(UniFiError, match="an object was expected"):
        await client.get_global_network_config()


@respx.mock
async def test_an_odd_site_list_does_not_pass_for_a_legacy_site(client: UniFiClient) -> None:
    """Answering "unsupported" let a legacy rule be written to a zone-based site."""
    respx.route(host=HOST).mock(return_value=httpx.Response(200, json={"sites": []}))
    with pytest.raises(UniFiError, match="no list of sites"):
        await IntegrationWrites(client).zone_firewall_state()


@pytest.fixture
async def network_server(real_settings: Settings, client: UniFiClient) -> FastMCP:
    return build_server(real_settings, unifi=client)


SWITCH_ON = [
    ("set_threat_management", {"enabled": True, "mode": "ips"}, {"ips_mode": "ips"}),
    ("set_teleport_enabled", {"enabled": True}, {"enabled": True}),
]
#: A 2xx that carries no record: an empty list, no ``data`` at all, no body.
NO_RECORD = [
    httpx.Response(200, json={**NO_LIST, "data": []}),
    httpx.Response(200, json=NO_LIST),
    httpx.Response(200),
]


@pytest.mark.parametrize("reply", NO_RECORD, ids=["empty-list", "no-data", "no-body"])
@pytest.mark.parametrize(("tool", "args", "stored"), SWITCH_ON)
@respx.mock
async def test_a_setting_saved_with_an_empty_reply_is_read_back(
    network_server: FastMCP,
    tool: str,
    args: dict[str, Any],
    stored: dict[str, Any],
    reply: httpx.Response,
) -> None:
    """Turning Threat Management or Teleport on was answered with "off"."""
    respx.post(host=HOST).mock(return_value=reply)
    respx.get(host=HOST).mock(return_value=httpx.Response(200, json={**NO_LIST, "data": [stored]}))
    assert (await _call(network_server, tool, args))["enabled"] is True


@pytest.mark.parametrize(("tool", "args", "stored"), SWITCH_ON)
@respx.mock
async def test_a_saved_setting_that_cannot_be_read_back_says_it_was_accepted(
    network_server: FastMCP, tool: str, args: dict[str, Any], stored: dict[str, Any]
) -> None:
    respx.post(host=HOST).mock(return_value=httpx.Response(200, json=NO_LIST))
    respx.get(host=HOST).mock(return_value=httpx.Response(403))
    result = await _call(network_server, tool, args)
    assert "The write was accepted" in result["error"]
    assert "returned 403" in result["error"]
    assert "The outcome is unknown" in result["error"]


# --- Protect ------------------------------------------------------------------


@pytest.fixture
async def protect_server(
    real_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[FastMCP]:
    monkeypatch.setenv("MCP_UNIFI_MODULES_ENABLED", "protect")
    c = ProtectClient(host=HOST, api_key="k")
    yield build_server(real_settings, protect=c)
    await c.aclose()


def _events(count: int) -> httpx.Response:
    events = [
        {"id": str(i), "camera": "busy", "start": i, "smartDetectTypes": ["vehicle"]}
        for i in range(count)
    ]
    return httpx.Response(200, json=events)


QUIET = [
    ("list_motion_events", {"camera_id": "quiet"}),
    ("list_smart_detections", {"detection_type": "person"}),
]


@pytest.mark.parametrize(("tool", "args"), QUIET)
@respx.mock
async def test_a_full_page_without_a_match_is_not_a_quiet_camera(
    protect_server: FastMCP, tool: str, args: dict[str, Any]
) -> None:
    respx.get(host=HOST).mock(return_value=_events(1000))
    result = await _call(protect_server, tool, args)
    assert "older events" in result["error"]


@pytest.mark.parametrize(("tool", "args"), QUIET)
@respx.mock
async def test_a_short_page_without_a_match_is_a_quiet_camera(
    protect_server: FastMCP, tool: str, args: dict[str, Any]
) -> None:
    respx.get(host=HOST).mock(return_value=_events(999))
    assert await _call(protect_server, tool, args) == []


@respx.mock
async def test_protect_answering_with_an_object_is_not_an_empty_list(
    protect_server: FastMCP,
) -> None:
    respx.get(host=HOST).mock(return_value=httpx.Response(200, json={"message": "starting"}))
    for tool in ("list_cameras", "list_motion_events"):
        result = await _call(protect_server, tool)
        assert "a list was expected" in result["error"]


@respx.mock
async def test_cameras_without_the_doorbell_field_are_not_reported_as_no_doorbells(
    protect_server: FastMCP,
) -> None:
    respx.get(host=HOST).mock(return_value=httpx.Response(200, json=[{"id": "c1", "name": "Door"}]))
    result = await _call(protect_server, "list_doorbell_messages")
    assert "isDoorbell" in result["error"]
